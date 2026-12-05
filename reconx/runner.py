"""Subprocess runner with resource caps, streaming output and cancellation.

Large outputs (200k-URL lists) are streamed straight to disk, never buffered in
Python — that is the difference between a 40 MB working set and a 2 GB one.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .governor import Governor


class RunCancelled(BaseException):
    """Raised to unwind a run when the operator hits Stop.

    Inherits ``BaseException`` on purpose: phase code that guards with
    ``except Exception`` must not swallow a stop request.
    """


# Tools that stop at an interactive prompt for an API key (asnmap, some PD builds).
NEEDS_KEY = re.compile(
    r"Enter .*API Key|no credentials found|API key.*not found|Invalid API key"
    r"|Could not read input from terminal",
    re.I)


@dataclass
class Result:
    argv: list[str]
    returncode: int
    out_path: Path | None
    lines: int
    seconds: float
    stderr_tail: str = ""
    skipped: str = ""
    timed_out: bool = False
    windowed: bool = False          # stopped on purpose (a live feed given a time box)
    capped: bool = False            # stopped because it wrote an unreasonable amount
    bytes_out: int = 0
    killed_rss: bool = False
    cancelled: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.skipped and not self.timed_out

    @property
    def state(self) -> str:
        """One word the UI and CLI can show: what actually happened to this tool."""
        if self.cancelled:
            return "stopped"
        if self.skipped:
            return "skipped"
        if self.windowed:
            return "window"
        if self.timed_out:
            return "timeout"
        if self.capped:
            return "capped"
        if self.killed_rss:
            return "killed"
        if self.stderr_tail and NEEDS_KEY.search(self.stderr_tail):
            # e.g. asnmap: "Enter PDCP API Key" on a terminal it does not have
            return "needs-key"
        if self.returncode == 0:
            return "empty" if not self.lines else "ok"
        # a fetch that 404s, cannot connect, or times out is not a failure of the run:
        # the URL was discovered, the host simply does not answer it. 204 curls against
        # http://-only historical URLs were counted as tool failures before this.
        return ("nofetch" if self.returncode in (7, 22, 28, 52, 63) and not self.lines
                else "failed")

    def as_dict(self) -> dict:
        return {
            "argv": self.argv, "returncode": self.returncode,
            "out": str(self.out_path) if self.out_path else None,
            "lines": self.lines, "seconds": round(self.seconds, 2),
            "stderr_tail": self.stderr_tail, "skipped": self.skipped,
            "timed_out": self.timed_out, "killed_rss": self.killed_rss,
            "windowed": self.windowed, "capped": self.capped,
            "cancelled": self.cancelled, "state": self.state,
            "ok": self.ok,
        }


class Runner:
    """Runs tools. One instance per phase run; keeps a command log."""

    def cancelled(self) -> bool:
        return bool(self.cancel is not None and self.cancel.is_set())

    # One crawl or directory brute-force can otherwise fill the disk: 13.7M lines of
    # katana output was 1.4 GB. The cap is generous — no legitimate artifact is this big.
    max_output_bytes: int = int(os.environ.get("RECONX_MAX_OUTPUT_MB", "256")) * 1024 * 1024

    def skip(self, argv: list[str], reason: str) -> Result:
        """A result that says "not run, and why" — never a silent gap."""
        return Result(list(argv), 0, None, 0, 0.0, skipped=reason)

    def __init__(self, governor: Governor, log_dir: Path, artifacts: Path,
                 on_event=None, dry_run: bool = False, extra_env: dict | None = None,
                 cancel: "threading.Event | None" = None):
        self.gov = governor
        self.extra_env = dict(extra_env or {})
        self.cancel = cancel
        self.log_dir = Path(log_dir)
        self.artifacts = Path(artifacts)
        self._on_event = on_event
        self.dry_run = dry_run
        self.commands_path = self.log_dir / "commands.jsonl"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ events
    def _emit(self, kind: str, **payload) -> None:
        if self._on_event:
            try:
                self._on_event({"kind": kind, **payload})
            except Exception:
                pass

    # -------------------------------------------------------------------- core
    def run(self, argv: list[str], out_name: str | None = None, *,
            stdin_path: Path | None = None, timeout: int | None = None,
            env: dict | None = None, cwd: Path | None = None,
            expect_nonzero: bool = False, label: str = "", append: bool = False,
            window: bool = False, max_output_bytes: int | None = None) -> Result:
        """Run one tool.

        ``window`` marks a tool that is *meant* to be cut off after ``timeout`` (a live
        certificate-transparency feed). It is reported as "window", not as a timeout, so
        a deliberate time box stops looking like a fault.
        """
        """Run one tool, streaming stdout into ``artifacts/<out_name>``.

        ``append=False`` (default) replaces the artifact so a re-run is clean;
        ``append=True`` keeps prior content (per-host loops, resumed batches).
        """
        started = time.time()
        if self.cancelled():
            raise RunCancelled()
        label = label or (os.path.basename(argv[0]) if argv else "?")
        if not argv:
            return Result(argv, 0, None, 0, 0.0, skipped="empty command")

        if shutil.which(argv[0]) is None:
            res = Result(argv, 127, None, 0, 0.0, skipped=f"{argv[0]} not installed")
            self._log_command(res, phase=label)
            self._emit("skip", label=label, reason=res.skipped)
            return res

        out_path = (self.artifacts / out_name) if out_name else None
        if self.dry_run:
            res = Result(argv, 0, out_path, 0, 0.0, skipped="dry-run")
            self._log_command(res, phase=label)
            self._emit("plan", label=label, argv=argv, out=str(out_path) if out_path else None)
            return res

        wrapped = self.gov.wrap(argv)
        timeout = timeout or self.gov.profile.default_timeout
        self._emit("start", label=label, argv=argv, out=str(out_path) if out_path else None,
                   phase=label)

        tmp_out = None
        stdout_handle = subprocess.DEVNULL
        if out_path:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".part-", dir=str(out_path.parent))
            tmp_out = Path(tmp_name)
            stdout_handle = os.fdopen(fd, "wb")

        stdin_handle = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
        stderr_file = self.log_dir / f"{label.replace('/', '_')}.stderr.log"

        full_env = {**os.environ, **self.extra_env, "TERM": "dumb", "NO_COLOR": "1",
                    "HTTPX_DISABLE_UPDATE_CHECK": "true"}
        # systemd (and many cron setups) do not export HOME; Go tools such as
        # katana then die with "could not get home directory" before starting.
        if not full_env.get("HOME"):
            try:
                import pwd

                full_env["HOME"] = pwd.getpwuid(os.getuid()).pw_dir
            except (ImportError, KeyError):
                full_env["HOME"] = os.path.expanduser("~") or "/tmp"
        full_env.setdefault("TMPDIR", tempfile.gettempdir())
        if env:
            full_env.update(env)

        proc = None
        timed_out = False
        windowed = False
        capped = False
        killed_rss = False
        stopped = False
        cap_bytes = max_output_bytes if max_output_bytes is not None else self.max_output_bytes
        err_tail = ""
        try:
            with open(stderr_file, "wb") as err_fh:
                proc = subprocess.Popen(
                    wrapped, stdin=stdin_handle, stdout=stdout_handle,
                    stderr=err_fh, env=full_env,
                    cwd=str(cwd) if cwd else None,
                    preexec_fn=self.gov.limits(),
                    start_new_session=True,
                )
                deadline = time.time() + timeout
                limit = self.gov.max_rss_bytes
                # a browser under gowitness legitimately needs multi-GB
                try:
                    from . import registry as registry_mod

                    tool = registry_mod.for_binary(argv[0])
                    if tool is not None:
                        limit = int(limit * tool.rss_multiplier())
                except Exception:  # noqa: BLE001 - never break a run over a lookup
                    pass
                while True:
                    try:
                        proc.wait(timeout=0.25)
                        break
                    except subprocess.TimeoutExpired:
                        pass
                    if self.cancelled():
                        stopped = True
                        self._kill_group(proc)
                        proc.wait(timeout=10)
                        break
                    if time.time() > deadline:
                        if window:
                            windowed = True
                        else:
                            timed_out = True
                        self._kill_group(proc)
                        proc.wait(timeout=10)
                        break
                    if cap_bytes and tmp_out is not None:
                        try:
                            if tmp_out.stat().st_size > cap_bytes:
                                # 13.7M lines from one crawl was 1.4 GB of stdout and an
                                # artifact nobody can read; stop and keep what we have.
                                capped = True
                                self._kill_group(proc, grace=8.0)
                                proc.wait(timeout=10)
                                break
                        except OSError:
                            pass
                    rss = tree_rss_bytes(proc.pid)
                    if rss and rss > limit:
                        # One runaway tool must not push the box into swap.
                        killed_rss = True
                        self._kill_group(proc)
                        proc.wait(timeout=10)
                        break
            err_tail = self._tail(stderr_file, 1500)
        except FileNotFoundError:
            rc_missing = 127
            err_tail = f"{argv[0]} vanished before launch"
            proc = None
            return Result(argv, rc_missing, out_path, 0, time.time() - started,
                          stderr_tail=err_tail, skipped=err_tail)
        finally:
            if stdin_handle not in (subprocess.DEVNULL, None):
                stdin_handle.close()
            if stdout_handle not in (subprocess.DEVNULL, None):
                stdout_handle.close()

        lines = 0
        size = 0
        if tmp_out and tmp_out.exists():
            if tmp_out.stat().st_size:
                if append and out_path and out_path.exists() and out_path.stat().st_size:
                    with open(tmp_out, "rb") as src, open(out_path, "ab") as dst:
                        shutil.copyfileobj(src, dst)
                    tmp_out.unlink()
                else:
                    tmp_out.replace(out_path)
            else:
                tmp_out.unlink(missing_ok=True)
            if out_path and out_path.exists():
                lines = count_lines(out_path)
                size = out_path.stat().st_size

        res = Result(argv, proc.returncode if proc else -1, out_path, lines,
                     time.time() - started, err_tail, timed_out=timed_out,
                     bytes_out=size, killed_rss=killed_rss, cancelled=stopped,
                     windowed=windowed, capped=capped)
        if window and not res.windowed and res.returncode not in (0,) and res.lines:
            # feroxbuster exits 1 when its own --time-limit trips, with no message; that
            # is the tool stopping on purpose, not a failure to report
            res.windowed = True
        if stopped:
            self._log_command(res, phase=label)
            self._emit("cancel", label=label, rc=res.returncode)
            raise RunCancelled()
        if killed_rss:
            self._emit("warn", label=label,
                       rc=res.returncode,
                       stderr=f"killed: exceeded {self.gov.profile.max_rss_mb}MB RSS cap")
        if res.returncode not in (0,) and not expect_nonzero and not timed_out and not killed_rss:
            self._emit("warn", label=label, rc=res.returncode, stderr=err_tail[:400])
        self._log_command(res, phase=label)
        self._emit("done", label=label, rc=res.returncode, lines=lines,
                   seconds=round(res.seconds, 1), out=str(out_path) if out_path else None,
                   timed_out=timed_out, state=res.state)
        return res

    def pipeline(self, argv_list: list[list[str]], out_name: str, *,
                 timeout: int | None = None, env: dict | None = None,
                 label: str = "") -> Result:
        """Chain commands stdin->stdout through on-disk temp files (low RAM).

        Stage *i* writes ``.pipe/<label>-<i>.txt`` and stage *i+1* reads it as
        stdin, so nothing large is ever held in a Python buffer.
        """
        if self.dry_run:
            joined = " | ".join(" ".join(a) for a in argv_list)
            res = Result([joined], 0, None, 0, 0.0, skipped="dry-run")
            self._log_command(res, phase=label or "pipeline")
            self._emit("plan", label=label or "pipeline", argv=[joined])
            return res

        label = label or "pipe"
        started = time.time()
        stage_in: Path | None = None
        last = Result([], 0, None, 0, 0.0)
        for idx, argv in enumerate(argv_list):
            is_last = idx == len(argv_list) - 1
            stage_out = out_name if is_last else f".pipe/{label}-{idx}.txt"
            last = self.run(argv, out_name=stage_out, stdin_path=stage_in,
                            timeout=timeout, env=env,
                            label=f"{label}-{idx}-{os.path.basename(argv[0])}")
            stage_in = self.artifacts / stage_out
            if not stage_in.exists():
                # Upstream produced nothing: stop rather than feed an empty tool.
                if not is_last:
                    self._emit("warn", label=label, reason=f"stage {idx} produced no output")
                break
        last.seconds = time.time() - started
        return last

    # ----------------------------------------------------------------- helpers
    @staticmethod
    def _kill_group(proc: subprocess.Popen, grace: float = 2.0) -> None:
        """Ask, then insist.

        Two seconds was not enough for tools that buffer their output: feroxbuster and
        nuclei were being SIGKILLed with a full stdout buffer and the artifact came back
        empty after 40 minutes of scanning. A longer grace lets them flush and exit 0.
        """
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        deadline = time.time() + max(0.5, grace)
        while time.time() < deadline:
            if proc.poll() is not None:
                return
            time.sleep(0.2)
        try:
            if proc.poll() is None:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            pass

    @staticmethod
    def _tail(path: Path, limit: int) -> str:
        try:
            size = path.stat().st_size
            with open(path, "rb") as fh:
                if size > limit:
                    fh.seek(-limit, os.SEEK_END)
                data = fh.read()
            return data.decode("utf-8", "replace").strip()
        except OSError:
            return ""

    def _log_command(self, res: Result, phase: str) -> None:
        try:
            with open(self.commands_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "ts": time.time(), "phase": phase, **res.as_dict(),
                }) + "\n")
        except OSError:
            pass


# --------------------------------------------------------------------- file utils
def tree_rss_bytes(pid: int) -> int:
    """Resident set size of a process plus its children, in bytes.

    Reads /proc so it works without psutil, and sums children because tools
    like nuclei/massdns fork workers.
    """
    total = 0
    stack = [pid]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            with open(f"/proc/{current}/status", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        total += int(line.split()[1]) * 1024
                        break
        except (OSError, ValueError):
            continue
        try:
            with open(f"/proc/{current}/task/{current}/children", encoding="utf-8") as fh:
                for child in fh.read().split():
                    stack.append(int(child))
        except (OSError, ValueError):
            pass
    return total


def count_lines(path: Path) -> int:
    total = 0
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                total += chunk.count(b"\n")
    except OSError:
        return 0
    return total


def dedupe_append(src: Path, dst: Path) -> int:
    """anew semantics: append only lines not already present. Returns added."""
    if not src.exists():
        return 0
    existing: set[str] = set()
    if dst.exists():
        with open(dst, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                existing.add(line.rstrip("\n"))
    added = 0
    with open(src, "r", encoding="utf-8", errors="replace") as fh, \
            open(dst, "a", encoding="utf-8") as out:
        for line in fh:
            value = line.rstrip("\n")
            if not value or value in existing:
                continue
            existing.add(value)
            out.write(value + "\n")
            added += 1
    return added


def read_lines(path: Path, limit: int | None = None) -> list[str]:
    out: list[str] = []
    if not path.exists():
        return out
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            value = line.strip()
            if value:
                out.append(value)
            if limit and len(out) >= limit:
                break
    return out


def write_lines(path: Path, lines, ) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(path, "w", encoding="utf-8") as fh:
        for line in lines:
            value = str(line).strip()
            if value:
                fh.write(value + "\n")
                count += 1
    return count
