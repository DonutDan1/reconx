"""Local dashboard — stdlib only (http.server + vanilla JS), no CDN, no build.

Serves one page with: engagement picker, phase grid with live status, artifact
browser with previews, and a streaming run log. Binds 127.0.0.1 by default; the
run API is POST-only and one run at a time so a stray click cannot stack tools.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import subprocess
import threading
import time
import webbrowser
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus, urlparse

from . import __version__, engine, phases as phases_mod, report as report_mod, registry
from . import scope as scope_mod
from . import explain as explain_mod
from . import catalog as catalog_mod
from . import shots as shots_mod
from . import notes as notes_mod
from . import plan as plan_mod
from . import workflow as workflow_mod
from . import ingest as ingest_mod
from . import extension as extension_mod
from . import attacktools as attacktools_mod
from . import toollib as toollib_mod
from . import tips as tips_mod
from . import wordlists as wordlists_mod
from . import settings as settings_mod
from .auth import Auth, AuthError, parse_cookie
from .scope import normalise
from .governor import Governor, current_load
from .runner import Runner, count_lines
from .state import Engagement

MAX_PREVIEW = 400_000


class RunManager:
    """Exactly one run at a time, with a bounded event ring for the UI."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.events: deque[dict] = deque(maxlen=3000)
        self.current: dict | None = None
        self.last: dict | None = None
        self.running_tool: str = ""
        self._seq = 0
        self.cancel = threading.Event()

    # ------------------------------------------------------------------ events
    def emit(self, event: dict) -> None:
        self._seq += 1
        event = {**event, "seq": self._seq, "ts": time.time()}
        self.events.append(event)
        # What holds the single job slot right now. The UI cannot infer this from the
        # event *delta* it receives (a poll with no new events would say "nothing runs"),
        # so the server tracks it.
        kind = event.get("kind")
        if kind == "start" and event.get("label"):
            self.running_tool = str(event["label"])
        elif kind == "tool_start":
            self.running_tool = str(event.get("name") or event.get("tool") or "")
        elif kind in ("done", "cancel", "skip") and event.get("label"):
            if self.running_tool == str(event["label"]):
                self.running_tool = ""
        if event.get("kind") in ("phase_done", "phase_cancelled") and self.current is not None:
            # "phases" holds the requested phase numbers (a list) — keep run
            # results under their own key or the lookup raises TypeError.
            self.current.setdefault("phase_events", {})[str(event["phase"])] = event

    # ------------------------------------------------------------------- state
    def start_install(self, entries: list[dict], label: str, username: str | None = None) -> tuple[bool, str]:
        """Install tools one after another in the background.

        Installing is long (clones, compiles) and lives outside the recon governor on
        purpose: it talks to package managers, not to a target.
        """
        with self._lock:
            if self.busy():
                return False, "a run is already in progress"
            self.cancel.clear()
            self.current = {"kind": "install", "label": label, "started": time.time(),
                            "total": len(entries), "done": 0, "user": username, "name": ""}
            self._thread = threading.Thread(target=self._install_worker, args=(entries,), daemon=True)
            self._thread.start()
        return True, "started"

    def _install_worker(self, entries: list[dict]) -> None:
        failed: list[str] = []
        sudo = [] if os.geteuid() == 0 else (["sudo"] if shutil.which("sudo") else [])
        try:
            for index, entry in enumerate(entries, 1):
                if self.cancel.is_set():
                    self.emit({"kind": "install_cancelled", "message": "stopped by operator"})
                    break
                argv = list(entry["argv"])
                if entry.get("manager") in ("debian", "arch", "fedora", "suse", "alpine", "void", "gentoo", "solus"):
                    argv = sudo + argv
                if self.current is not None:
                    self.current["name"] = entry["tool"]
                    self.current["n"] = index
                self.emit({"kind": "install_start", "tool": entry["tool"],
                           "argv": " ".join(argv), "n": index,
                           "total": self.current["total"] if self.current else len(entries)})
                try:
                    proc = subprocess.run(argv, timeout=1800, stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT, text=True)
                    output = (proc.stdout or "").strip().splitlines()[-3:]
                    if proc.returncode != 0:
                        failed.append(entry["tool"])
                        self.emit({"kind": "install_failed", "tool": entry["tool"],
                                   "rc": proc.returncode, "tail": " · ".join(output)[:300]})
                        continue
                    for step in entry.get("steps") or []:
                        step_argv = sudo + step if step and step[0] == "install" else step
                        sub = subprocess.run(step_argv, timeout=1800, cwd=entry.get("cwd") or None)
                        if sub.returncode != 0:
                            failed.append(entry["tool"])
                            self.emit({"kind": "install_failed", "tool": entry["tool"],
                                       "rc": sub.returncode, "tail": "build step failed"})
                            break
                except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
                    failed.append(entry["tool"])
                    self.emit({"kind": "install_failed", "tool": entry["tool"], "rc": -1,
                               "tail": str(exc)[:200]})
                    continue
                if self.current is not None:
                    self.current["done"] = index
                self.emit({"kind": "install_done", "tool": entry["tool"]})
        finally:
            self.last = {"kind": "install", "at": time.time(),
                         "installed": [e["tool"] for e in entries if e["tool"] not in failed],
                         "failed": failed}
            self.current = None
            self.emit({"kind": "install_finished", "failed": failed,
                       "installed": len(entries) - len(failed)})

    def busy(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stopping(self) -> bool:
        return self.busy() and self.cancel.is_set()

    def stop(self) -> tuple[bool, str]:
        """Ask the running phase to unwind: kill the child, stop the run."""
        if not self.busy():
            return False, "nothing is running"
        if self.cancel.is_set():
            return False, "already stopping"
        self.cancel.set()
        if self.current is not None:
            self.current["stopping"] = True
        self.emit({"kind": "stop_requested", "message": "stop requested by operator"})
        return True, "stopping"

    def snapshot(self, since: int = 0) -> dict:
        return {
            "busy": self.busy(),
            "stopping": self.stopping(),
            "current": self.current,
            "last": self.last,
            "events": [e for e in self.events if e.get("seq", 0) > since][-400:],
            "running_tool": self.running_tool if self.busy() else "",
            "seq": self._seq,
        }

    # --------------------------------------------------------------------- run
    def start(self, eng: Engagement, numbers: list[int], *, profile: str,
              jobs: int | None, deep: bool, active: bool, inject: bool,
              username: str | None = None) -> tuple[bool, str]:
        if self.busy():
            return False, "a run is already in progress"
        self.cancel.clear()
        # The log panel shows this run. Keeping the previous run's 3,000 events made a
        # single-phase run look like it executed every tool that ever ran in the project.
        self.events.clear()
        # keep _seq monotonic: the client resumes from `since=<last seq it saw>`, and a
        # reset would make the new run's events look older than the cursor
        self.started_at = time.time()
        cfg = settings_mod.load()
        if profile in (None, "", "auto"):
            profile = cfg.preferred_profile()
        if jobs is None:
            jobs = cfg.preferred_jobs()
        gov = Governor.auto(profile, jobs, overrides=cfg.governor_overrides())
        self.current = {
            "eng": eng.name, "domain": eng.domain, "phases": numbers,
            "owner": eng.owner,
            "profile": gov.profile.name, "started": time.time(),
            "jobs": gov.jobs, "active": active, "deep": deep,
        }

        def _target() -> None:
            try:
                report = engine.run(
                    eng, numbers, profile=profile, jobs=jobs, deep=deep,
                    active=active, inject=inject, on_event=self.emit,
                    cancel=self.cancel, username=username,
                )
                self.last = report.as_dict()
                try:
                    report_mod.write(eng)
                except Exception:
                    pass
                # a phase that was interrupted mid-run must not stay "running"
                try:
                    eng.reconcile_running(set())
                except Exception:
                    pass
            except Exception as exc:  # noqa: BLE001
                self.emit({"kind": "error", "message": f"{type(exc).__name__}: {exc}"})
            finally:
                self.running_tool = ""
                self.events.append({"kind": "idle", "seq": self._seq + 1, "ts": time.time()})
                self.current = None
                self.cancel.clear()

        self._thread = threading.Thread(target=_target, name="reconx-run", daemon=True)
        self._thread.start()
        return True, "started"

    # ------------------------------------------------------------ single tool run
    def start_attack(self, eng: Engagement, tool_key: str, target: str | None = None,
                     username: str | None = None) -> tuple[bool, str]:
        """Run ONE attack tool on its own, under the same governor as a phase run.

        Every attack tool is independent: no shared queue, no ordering, its own
        artifact. This is the path the per-tool Run buttons take, and it deliberately
        reuses ``phases.run_attack_tool`` so a single-tool run and a phase-14 sweep
        cannot behave differently.
        """
        if self.busy():
            return False, "a run is already in progress"
        tool = attacktools_mod.TOOLS.get(tool_key)
        if tool is None:
            return False, f"unknown attack tool {tool_key!r}"
        if not tool.runnable:
            return False, f"{tool.name} has no verified invocation yet — run it by hand"
        binary = tool.bins[0] if tool.bins else ""
        if not binary or not registry.available(binary):
            return False, f"{tool.name} is not installed ({binary or 'no binary'})"

        self.cancel.clear()
        # same rule as a phase run: the log panel shows this run, not the previous one
        self.events.clear()
        # keep _seq monotonic: the client resumes from `since=<last seq it saw>`, and a
        # reset would make the new run's events look older than the cursor
        self.started_at = time.time()
        cfg = settings_mod.load()
        profile = cfg.preferred_profile()
        jobs = cfg.preferred_jobs()
        gov = Governor.auto(profile, jobs, overrides=cfg.governor_overrides())
        self.current = {
            "kind": "attack", "eng": eng.name, "domain": eng.domain, "tool": tool_key,
            "name": tool.name, "target": target or "", "owner": eng.owner,
            "profile": gov.profile.name, "started": time.time(), "jobs": gov.jobs,
        }
        user_env = settings_mod.store_for(username).env() if username else {}

        def _target() -> None:
            try:
                self.emit({"kind": "attack_start", "tool": tool_key, "name": tool.name,
                           "eng": eng.name, "target": target or ""})
                runner = Runner(gov, eng.logs, eng.artifacts, on_event=self.emit,
                                extra_env=user_env, cancel=self.cancel)
                ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=False,
                                     active=True, inject=False, opts={})
                result = phases_mod.run_attack_tool(ctx, tool_key, target)
                self.last = {"kind": "attack", "tool": tool_key, "name": tool.name, **result}
                self.emit({"kind": "attack_done", "tool": tool_key, "name": tool.name,
                           "count": result.get("count", 0),
                           "artifacts": result.get("artifacts", []),
                           "notes": result.get("notes", [])})
                try:
                    report_mod.write(eng)
                except Exception:
                    pass
            except Exception as exc:  # noqa: BLE001
                self.emit({"kind": "error", "message": f"{type(exc).__name__}: {exc}"})
            finally:
                self.running_tool = ""
                self.events.append({"kind": "idle", "seq": self._seq + 1, "ts": time.time()})
                self.current = None
                self.cancel.clear()

        self._thread = threading.Thread(target=_target, name="reconx-attack", daemon=True)
        self._thread.start()
        return True, "started"

    # ------------------------------------------------------- any single tool (both kinds)
    def start_tool(self, eng: Engagement, kind: str, key: str,
                   target: str | None = None,
                   username: str | None = None) -> tuple[bool, str]:
        """Run one recon tool or one attack tool, on its own.

        ``kind`` selects the runner (``recon`` -> toollib, ``attack`` -> phases), but
        everything else — governor, cancel token, event stream, "one job at a time" —
        is identical, so the UI can treat both kinds the same way.
        """
        if self.busy():
            return False, "a run is already in progress"
        phase_for_tool = None
        if kind == "recon":
            recipe = toollib_mod.TOOLS.get(key)
            if recipe is None:
                # No single-tool recipe: run the phase that owns the tool, restricted to
                # that tool. Same order, same artifacts, same notes — just narrower.
                phase_for_tool = plan_mod.phase_of(key)
                if phase_for_tool is None:
                    return False, f"unknown recon tool {key!r}"
                if not registry.available(key):
                    return False, f"{key} is not installed"
            elif not recipe.installed:
                return False, f"{key} is not installed"
            name = key
        elif kind == "attack":
            tool = attacktools_mod.TOOLS.get(key)
            if tool is None:
                return False, f"unknown attack tool {key!r}"
            if not tool.runnable:
                return False, f"{tool.name} has no verified invocation yet — run it by hand"
            binary = tool.bins[0] if tool.bins else ""
            if not binary or not registry.available(binary):
                return False, f"{tool.name} is not installed ({binary or 'no binary'})"
            name = tool.name
        else:
            return False, f"unknown tool kind {kind!r}"

        self.cancel.clear()
        # same rule as a phase run: the log panel shows this run, not the previous one
        self.events.clear()
        # keep _seq monotonic: the client resumes from `since=<last seq it saw>`, and a
        # reset would make the new run's events look older than the cursor
        self.started_at = time.time()
        cfg = settings_mod.load()
        profile = cfg.preferred_profile()
        jobs = cfg.preferred_jobs()
        gov = Governor.auto(profile, jobs, overrides=cfg.governor_overrides())
        self.current = {
            "kind": kind, "eng": eng.name, "domain": eng.domain, "tool": key,
            "name": name, "target": target or "", "owner": eng.owner,
            "profile": gov.profile.name, "started": time.time(), "jobs": gov.jobs,
        }
        user_env = settings_mod.store_for(username).env() if username else {}

        def _target() -> None:
            try:
                self.emit({"kind": "run_start", "mode": "tool", "tool": key,
                           "domain": eng.domain, "phases": [],
                           "gov": {"profile": gov.profile.name},
                           "label": f"single tool — {name}"})
                self.emit({"kind": "tool_start", "tool": key, "name": name,
                           "tool_kind": kind, "eng": eng.name, "target": target or ""})
                runner = Runner(gov, eng.logs, eng.artifacts, on_event=self.emit,
                                extra_env=user_env, cancel=self.cancel)
                ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=False,
                                     active=True, inject=False, opts={})
                if kind == "recon" and phase_for_tool is None:
                    result = toollib_mod.run(ctx, key, target)
                elif kind == "recon":
                    report = engine.run(eng, [phase_for_tool], profile=profile,
                                            jobs=jobs, active=True, only=key,
                                            on_event=self.emit, cancel=self.cancel,
                                            username=username)
                    first = (report.results or [{}])[0]
                    result = {"count": first.get("count", 0),
                              "artifacts": first.get("artifacts", []),
                              "notes": first.get("notes", []),
                              "tool_states": first.get("tool_states", {})}
                else:
                    result = phases_mod.run_attack_tool(ctx, key, target)
                self.last = {"kind": kind, "tool": key, "name": name, **result}
                self.emit({"kind": "tool_done", "tool": key, "name": name,
                           "tool_kind": kind, "count": result.get("count", 0),
                           "artifacts": result.get("artifacts", []),
                           "notes": result.get("notes", [])})
                try:
                    report_mod.write(eng)
                except Exception:
                    pass
            except Exception as exc:  # noqa: BLE001
                self.emit({"kind": "error", "message": f"{type(exc).__name__}: {exc}"})
            finally:
                self.running_tool = ""
                self.events.append({"kind": "idle", "seq": self._seq + 1, "ts": time.time()})
                self.current = None
                self.cancel.clear()

        self._thread = threading.Thread(target=_target, name=f"reconx-{kind}", daemon=True)
        self._thread.start()
        return True, "started"


MANAGER = RunManager()


PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>reconx</title>
<style>
:root{
  --bg:#0b0e13; --surface:#11161f; --surface2:#151c27; --surface3:#1a2331;
  --line:#1e2733; --line2:#27333f;
  --text:#e6edf6; --muted:#8b9bb0; --faint:#63748a;
  --accent:#34d399; --accent-dim:#0f2b22;
  --blue:#60a5fa; --blue-dim:#132133;
  --warn:#fbbf24; --warn-dim:#2e2410;
  --danger:#f87171; --danger-dim:#2e1414;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --r:10px;
}
*{box-sizing:border-box}
html,body{min-height:100%}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 var(--sans);
  -webkit-font-smoothing:antialiased}
a{color:var(--blue);text-decoration:none}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:#243040;border-radius:8px}
::-webkit-scrollbar-track{background:transparent}

/* ---------- header ---------- */
header{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:18px;
  padding:0 20px;height:60px;background:rgba(11,14,19,.92);backdrop-filter:blur(8px);
  border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:baseline;gap:2px;font:600 17px/1 var(--sans);letter-spacing:-.2px}
.brand em{font-style:normal;color:var(--accent)}
.brand small{font:500 10px/1 var(--mono);color:var(--faint);margin-left:8px;letter-spacing:.8px;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:34ch}
.tabs{display:flex;gap:2px;margin-left:6px;background:var(--surface);padding:3px;border-radius:9px;
  border:1px solid var(--line)}
.tabs button{background:none;border:0;color:var(--muted);font:500 13px var(--sans);
  padding:7px 14px;border-radius:7px;cursor:pointer;transition:.12s}
.tabs button:hover{color:var(--text)}
.tabs button.on{background:var(--surface3);color:var(--text);box-shadow:0 1px 0 #2c3846 inset}
.spacer{margin-left:auto}
.actions{display:flex;gap:8px;align-items:center}
button{font:500 13px var(--sans);background:var(--surface);color:var(--text);border:1px solid var(--line2);
  border-radius:8px;padding:8px 13px;cursor:pointer;transition:.12s;white-space:nowrap}
button:hover{background:var(--surface3);border-color:#33414f}
button:active{transform:translateY(1px)}
button.primary{background:var(--accent-dim);border-color:#1c5a44;color:#a7f3d0}
button.primary:hover{background:#143a2c}
button.warn{background:var(--warn-dim);border-color:#6b521a;color:#fde68a}
button.warn:hover{background:#3a2d12}
button.danger{background:#3a1618;border-color:#7f2a30;color:#fca5a5}
button.danger:hover{background:#4a1a1d}
button.danger:disabled{opacity:.55;cursor:not-allowed}
button.ghost{background:transparent}
button:disabled{opacity:.45;cursor:not-allowed;transform:none}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:99px;white-space:nowrap;
  border:1px solid var(--line2);background:var(--surface);font:500 11.5px var(--mono);color:var(--muted)}
.pill b{color:var(--text);font-weight:500}

/* ---------- layout ---------- */
main{max-width:1560px;margin:0 auto;padding:20px 20px 40px}
.view{display:none}
.view.on{display:block}

/* ---------- what's new (click the version) ---------- */
#ver{cursor:pointer;border-bottom:1px dotted transparent}
#ver:hover{color:var(--text);border-bottom-color:var(--line2)}
.wn-overlay{position:fixed;inset:0;z-index:60;display:flex;align-items:flex-start;
  justify-content:center;padding:8vh 20px 40px;background:rgba(4,7,11,.62);
  backdrop-filter:blur(3px)}
.wn-overlay[hidden]{display:none}
.wn-panel{width:100%;max-width:760px;max-height:78vh;display:flex;flex-direction:column;
  background:var(--surface);border:1px solid var(--line2);border-radius:14px;
  box-shadow:0 30px 80px rgba(0,0,0,.55)}
.wn-hd{display:flex;align-items:center;gap:10px;padding:14px 16px;border-bottom:1px solid var(--line)}
.wn-hd h3{margin:0;font:600 15px var(--sans)}
.wn-hd .tag{font:500 10px var(--mono);color:var(--faint);letter-spacing:.6px;
  border:1px solid var(--line2);border-radius:20px;padding:2px 8px}
.wn-x{margin-left:auto;background:none;border:1px solid var(--line2);color:var(--muted);
  border-radius:8px;width:28px;height:28px;font-size:15px;line-height:1;cursor:pointer}
.wn-x:hover{color:var(--text);border-color:var(--accent)}
.wn-body{padding:6px 18px 18px;overflow:auto;font:400 13px/1.6 var(--sans);color:#cbd7e6}
.wn-body h3{margin:18px 0 6px;font:600 13px var(--mono);color:var(--accent);
  letter-spacing:.4px;text-transform:uppercase}
.wn-body h4{margin:14px 0 4px;font:600 12.5px var(--sans);color:var(--text)}
.wn-body p{margin:8px 0}
.wn-body ul{margin:6px 0 10px;padding-left:20px}
.wn-body li{margin:3px 0}
.wn-body code{background:var(--surface2);border:1px solid var(--line);border-radius:5px;
  padding:1px 5px;font:400 12px var(--mono);color:#9fd0ff}
.wn-body b{color:var(--text)}
.wn-body pre{background:var(--surface2);border:1px solid var(--line);border-radius:8px;
  padding:10px 12px;overflow:auto;font:400 12px var(--mono)}
.wn-ft{display:flex;align-items:center;gap:10px;padding:10px 16px;
  border-top:1px solid var(--line);color:var(--faint);font:400 11.5px var(--sans)}
.wn-ft button{margin-left:auto;background:var(--surface2);border:1px solid var(--line2);
  color:var(--muted);border-radius:8px;padding:5px 10px;font:500 11.5px var(--sans);cursor:pointer}
.wn-ft button:hover{color:var(--text);border-color:var(--accent)}
@media (max-width:700px){.wn-overlay{padding:4vh 10px}.wn-panel{max-height:88vh}}

/* ---------- stats ---------- */
/* the strip travels with the nav bar: both stay put while the page scrolls under them */
.stats{display:grid;grid-template-columns:repeat(7,1fr);gap:12px;margin:0 -20px 18px;
  padding:12px 20px 13px;position:sticky;top:var(--hh,60px);z-index:24;
  background:var(--bg);box-shadow:0 12px 16px -14px rgba(0,0,0,.95)}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);padding:14px 16px;
  position:relative;overflow:hidden}
.stat .n{font:600 26px/1.1 var(--mono);letter-spacing:-.5px}
.stat .l{font:500 11px/1.3 var(--sans);text-transform:uppercase;letter-spacing:.7px;
  color:var(--muted);margin-top:7px}
.stat.hot .n{color:var(--accent)}
.stat.warn .n{color:var(--warn)}
.stat.zero .n{color:var(--faint)}

/* ---------- panels ---------- */
.split{display:grid;grid-template-columns:1fr 400px;gap:18px;align-items:start}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;overflow:hidden}
.panel > h2{margin:0;padding:14px 16px;font:600 13px var(--sans);letter-spacing:.2px;
  border-bottom:1px solid var(--line);display:flex;align-items:center;gap:8px;color:var(--text)}
.panel > h2 .sub{margin-left:auto;font:400 11.5px var(--sans);color:var(--faint)}
.panel .body{padding:14px 16px}

/* ---------- phases ---------- */
.phases{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.phase .rno-chip{font:500 10px/1 var(--mono);letter-spacing:.8px;color:var(--accent);
  background:var(--accent-dim);padding:3px 6px;border-radius:5px}
.phase .rounds-note{font:500 10px/1 var(--mono);color:var(--faint)}
.phase .top{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.phase .name{display:block;margin:7px 0 0;font:600 13.5px/1.35 var(--sans);color:var(--text)}
.phase .tstates{display:flex;flex-wrap:wrap;gap:5px;margin:8px 0 0}
.phase .tchip{font:500 10px/1.5 var(--mono);padding:2px 6px;border-radius:5px;
  border:1px solid var(--line);color:var(--faint);background:#0d1218;white-space:nowrap}
.phase .tchip.st-done{color:#8ee7b8;border-color:#1c4a3a}
.phase .tchip.st-fail{color:#fca5a5;border-color:#7f2a30;background:#2e1414}
.phase .tchip.st-skip{color:#fde68a;border-color:#5c4718}
.st-off{color:#b9a26a;border-color:#5c4718;background:#241d10}
.phase .fails{margin:9px 0 0;padding:8px 9px;background:#1a1214;border:1px solid #3a2024;border-radius:7px}
.phase .fails-hd{font:500 10px/1 var(--mono);letter-spacing:.6px;text-transform:uppercase;color:#fca5a5;margin-bottom:6px}
.phase .fail-row{display:flex;gap:8px;font:11px/1.5 var(--mono);color:var(--muted)}
.phase .fail-row .t{color:var(--danger);flex:0 0 auto;max-width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.phase .fail-row .r{color:var(--faint);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.phase .fail-more{font:10.5px/1.4 var(--mono);color:var(--faint);margin-top:4px}
.phases .notes-hd{font:500 10px/1 var(--mono);letter-spacing:.6px;text-transform:uppercase;color:var(--warn);margin-bottom:5px}
.phases .note-row{font:11px/1.5 var(--mono);color:var(--muted);overflow:hidden;text-overflow:ellipsis;
  display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}
.phase button.ghost{font-size:11px;padding:4px 8px}
.phase{background:var(--surface2);border:1px solid var(--line);border-radius:var(--r);
  padding:12px 13px;display:flex;flex-direction:column;gap:6px;transition:.14s}
.phase:hover{border-color:var(--line2);background:var(--surface3)}
.phase .top{display:flex;align-items:center;gap:8px}
.phase .num{font:600 11px var(--mono);color:var(--faint);background:#0d1218;border:1px solid var(--line);
  border-radius:5px;padding:2px 6px;min-width:24px;text-align:center}
.phase .name{font:600 13.5px var(--sans);flex:1;line-height:1.3}
.phase .desc{font:400 12.5px/1.5 var(--sans);color:var(--muted);min-height:36px}
.phase .foot{display:flex;align-items:center;gap:8px;margin-top:2px}
.phase .foot button{padding:5px 10px;font-size:12px}
.phase .meta{margin-left:auto;font:500 11px var(--mono);color:var(--faint);display:flex;
  align-items:center;gap:6px}
.status{display:inline-flex;align-items:center;gap:6px;font:600 10.5px var(--mono);
  letter-spacing:.6px;text-transform:uppercase}
.dot{width:7px;height:7px;border-radius:50%;background:#3a4756;flex:none}
.status.done{color:var(--accent)} .status.done .dot{background:var(--accent)}
.status.running{color:var(--blue)} .status.running .dot{background:var(--blue);animation:pulse 1.1s infinite}
.status.interrupted{color:var(--warn)} .status.interrupted .dot{background:var(--warn)}
.status.failed{color:var(--danger)} .status.failed .dot{background:var(--danger)}
.status.skipped{color:var(--warn)} .status.skipped .dot{background:var(--warn)}
@keyframes pulse{50%{opacity:.3}}
.phase.gated{border-style:dashed}

/* ---------- log ---------- */
#log{height:min(66vh,620px);overflow:auto;padding:10px 12px;background:#090c11;
  border-radius:0 0 12px 12px;font:12px/1.65 var(--mono)}
#log .ln{white-space:pre-wrap;word-break:break-word;padding:1px 0;color:#9fb0c4}
#log .ln b{color:var(--faint);font-weight:400}
#log .ln.start{color:var(--blue)}
#log .ln.done{color:var(--accent)}
#log .ln.note{color:var(--muted)}
#log .ln.warn{color:var(--warn)}
#log .ln.err{color:var(--danger)}
#log .ln.ok{color:#8ee7b8}
#log .ln.run{color:var(--blue)}
#log .ln.stop{color:var(--warn)}
#log .ln .tag{font:10px var(--mono);letter-spacing:.5px;text-transform:uppercase;
  padding:0 5px;border-radius:4px;margin-right:6px}
#log .ln.ok .tag{background:var(--accent-dim);color:#8ee7b8}
#log .ln.err .tag{background:#3a1618;color:#fca5a5}
#log .ln.run .tag{background:#12212e;color:#7dd3fc}
#log .ln.stop .tag{background:#3a2d12;color:#fde68a}
#log .ln.phase_start{color:#cfe0f5;font-weight:600;margin-top:6px}
#log .empty{color:var(--faint);font-family:var(--sans);text-align:center;padding:30px 0}

/* ---------- artifacts ---------- */
.files{max-height:calc(100vh - 240px);overflow:auto}
.art-group{margin-bottom:6px}
.art-gh{display:flex;align-items:center;gap:8px;padding:7px 10px;position:sticky;top:0;z-index:2;
  background:#101720;border-top:1px solid var(--line);border-bottom:1px solid var(--line);
  font:600 10.5px var(--mono);color:var(--muted);letter-spacing:.4px;text-transform:uppercase}
.art-group:first-child .art-gh{border-top:0}
.art-gh .num{color:var(--accent);font-weight:700}
.art-gh .nm{flex:1;text-transform:none;letter-spacing:0;font:600 11.5px var(--sans);color:var(--text)}
.art-gh .rno{font:600 9px var(--mono);color:var(--faint);border:1px solid var(--line);
  border-radius:4px;padding:1px 4px}
.art-gh .cnt{font:600 10px var(--mono);color:var(--faint)}
#prevPhase{font:600 10px var(--mono);color:var(--accent);letter-spacing:.4px;
  text-transform:uppercase;border:1px solid #1c4a3a;border-radius:5px;padding:2px 7px}
.file{display:flex;align-items:center;justify-content:flex-start;gap:10px;padding:9px 14px;
  border-bottom:1px solid #161e28;cursor:pointer;font:400 13px var(--mono);color:#c8d6e6;text-align:left}
.file:hover{background:var(--surface2)}
.file.sel{background:var(--surface3);box-shadow:inset 2px 0 0 var(--accent)}
.art-group.rel .file{display:grid;grid-template-columns:auto 1fr auto;gap:2px 8px;
  align-items:baseline}
.art-group.rel .file .star{grid-area:1/1}
.art-group.rel .file .nm{grid-area:1/2;min-width:0;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
.art-group.rel .file .cnt{grid-area:1/3;text-align:right}
.art-group.rel .file .why{grid-area:2/2/3/4;color:var(--faint);font:400 11px/1.35 var(--sans);
  overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}
.file .star{color:var(--accent);font-size:11px}
.file.flash{animation:flashRow 1.6s ease-out}
.art-link{cursor:pointer;color:var(--text);text-decoration:underline dotted rgba(88,166,255,.35);
  text-underline-offset:3px}
.art-link:hover{color:var(--accent);text-decoration:underline}
tr.art-row:hover{background:var(--surface2)}
tr.art-row:hover .art-link{text-decoration:underline}
@keyframes flashRow{0%{background:rgba(88,166,255,.28);box-shadow:inset 2px 0 0 var(--accent)}
  100%{background:transparent;box-shadow:none}}
/* the strip that holds the artifacts an operator reads first */
.art-group.rel{margin-bottom:14px;border:1px solid #22405f;border-radius:10px;overflow:hidden;
  background:linear-gradient(180deg,rgba(88,166,255,.07),rgba(88,166,255,.02))}
.art-group.rel .art-gh{border-bottom:1px solid #22405f;background:rgba(88,166,255,.10)}
.art-group.rel .art-gh .nm{color:var(--accent)}
.art-group.rel .file{border-bottom:1px solid #182636}
.art-group.rel .file:last-child{border-bottom:0}
.file .nm{flex:1;min-width:0;text-align:left;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.file .cnt{font:500 11px var(--mono);color:var(--faint);background:#0d1218;border:1px solid var(--line);
  border-radius:5px;padding:1px 7px}
.preview-head{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--line)}
.preview-head .t{font:500 13px var(--mono);color:var(--text)}
.preview-head .s{font:400 11.5px var(--sans);color:var(--faint)}
pre.preview{margin:0;padding:16px;overflow:auto;max-height:calc(100vh - 300px);
  font:12.5px/1.7 var(--mono);color:#c3d1e2;white-space:pre-wrap;word-break:break-word;background:#090c11}
.empty-state{padding:48px 20px;text-align:center;color:var(--faint);font-size:13.5px}

/* ---------- tips ---------- */
.tips-head{display:flex;align-items:flex-end;gap:16px;margin-bottom:18px}
.tips-head h1{margin:0;font:600 20px var(--sans);letter-spacing:-.2px}
.tips-head p{margin:6px 0 0;color:var(--muted);font-size:13px;max-width:70ch}
.tips-head input{margin-left:auto;width:320px}
input[type=text],input[type=search],input[type=number],input[type=password],textarea,select{
  background:#0d1218;color:var(--text);border:1px solid var(--line2);border-radius:8px;
  padding:9px 11px;font:13px var(--sans);outline:none}
input[type=number]{-moz-appearance:textfield}
input[type=number]::-webkit-outer-spin-button,input[type=number]::-webkit-inner-spin-button{
  -webkit-appearance:none;margin:0}
input:focus,textarea:focus,select:focus{border-color:#3a4b5e;background:#0f151d}
.tips{display:block}
.tip-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(430px,1fr));gap:14px}
.group{display:flex;align-items:center;gap:10px;margin:22px 0 10px;font:600 11px var(--mono);
  text-transform:uppercase;letter-spacing:1.2px;color:var(--faint)}
.group:first-child{margin-top:0}
.group::after{content:"";flex:1;height:1px;background:var(--line)}
.group .n{color:var(--deeper,#4a5a6d)}
.tip{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.tip:hover{border-color:var(--line2)}
.tip .kicker{display:flex;align-items:center;gap:8px;margin-bottom:6px}
.chip{font:600 10px var(--mono);text-transform:uppercase;letter-spacing:.8px;padding:3px 7px;
  border-radius:5px;background:var(--surface3);color:var(--muted);border:1px solid var(--line2)}
.chip.wstg{background:var(--blue-dim);color:#93c5fd;border-color:#1e3a5f}
.tip h3{margin:0 0 3px;font:600 15px var(--sans);letter-spacing:-.1px}
.tip .seen{font:400 11.5px var(--mono);color:var(--faint);margin-bottom:12px}
.tip dl{margin:0;display:grid;grid-template-columns:88px 1fr;gap:9px 12px;font-size:13px}
.tip dt{font:600 10.5px var(--mono);text-transform:uppercase;letter-spacing:.7px;color:var(--faint);padding-top:2px}
.tip dd{margin:0;color:#cbd8e8;line-height:1.55}
.tip dd.mono{font-family:var(--mono);font-size:12px;color:#a9bacd}

/* ---------- explain ---------- */
.wrap{max-width:980px}
.wrap h1{font:600 20px var(--sans);margin:0 0 6px}
.wrap .lede{color:#9db0c6;font-size:14px;line-height:1.65;margin:0 0 20px;max-width:80ch}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:18px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
#exOut{margin-top:16px;background:var(--surface);border:1px solid var(--line);border-radius:12px;
  padding:22px 26px;font-size:14px;line-height:1.72;color:#d3dfee}
#exOut h2{font:600 12px var(--sans);text-transform:uppercase;letter-spacing:1.1px;color:var(--accent);
  margin:22px 0 8px;padding-bottom:6px;border-bottom:1px solid var(--line)}
#exOut h2:first-child{margin-top:0}
#exOut code{background:#0d1218;border:1px solid var(--line);border-radius:5px;padding:1px 5px;
  font:12.5px var(--mono);color:#9fd9c4}
#exOut strong{color:#fff}
#exOut h3{font:600 13px var(--sans);color:#e7eef7;margin:18px 0 6px}
#exOut h4{font:600 12.5px var(--sans);color:#c3d1e2;margin:14px 0 4px}
#exOut p{margin:0 0 12px}
#exOut ul,#exOut ol{margin:0 0 12px;padding-left:22px}
#exOut li{margin:3px 0}
#exOut li::marker{color:var(--accent)}
#exOut a{color:#7dd3fc;text-decoration:none;border-bottom:1px solid #1f4f63}
#exOut a:hover{color:#bae6fd}
#exOut pre{margin:0 0 14px;padding:12px 14px;background:#0a0f14;border:1px solid var(--line);
  border-radius:9px;overflow-x:auto}
#exOut pre code{background:none;border:0;padding:0;color:#a7e8cf;font:12.5px var(--mono);line-height:1.6}
#exOut blockquote{margin:0 0 14px;padding:8px 14px;border-left:3px solid #1c5a44;
  background:var(--accent-dim);color:#b9d8cc;border-radius:0 8px 8px 0}
#exOut hr{border:0;border-top:1px solid var(--line);margin:18px 0}
#exOut .mdtable{overflow-x:auto;margin:0 0 14px}
#exOut table{border-collapse:collapse;font-size:13px;min-width:60%}
#exOut th,#exOut td{border:1px solid var(--line2);padding:6px 10px;text-align:left}
#exOut th{background:var(--surface2);color:#dbe6f2;font-weight:600}
#exOut em{color:#b9c9dc}
.ask-thread{display:flex;flex-direction:column;gap:12px;max-height:60vh;overflow-y:auto;
  padding-right:4px}
.ask-thread .msg{padding:12px 15px;border-radius:11px;font-size:13.5px;line-height:1.7}
.ask-thread .msg.user{background:var(--surface2);border:1px solid var(--line2);
  align-self:flex-end;max-width:78%;color:#dbe6f2;white-space:pre-wrap}
.ask-thread .msg.ai{background:var(--surface);border:1px solid var(--line);max-width:100%}
.ask-thread .msg.ai.refused{border-color:#7f2a30;background:#1d1113}
.ask-thread .msg .who{font:600 10px var(--mono);letter-spacing:.9px;text-transform:uppercase;
  color:var(--faint);margin-bottom:7px}
.ask-thread .msg.ai .md h3{font:600 12px var(--sans);text-transform:uppercase;letter-spacing:1px;
  color:var(--accent);margin:14px 0 6px}
.ask-thread .msg.ai .md h3:first-child{margin-top:0}
.ask-thread .msg.ai .md p{margin:0 0 10px}
.ask-thread .msg.ai .md ul,.ask-thread .msg.ai .md ol{margin:0 0 10px;padding-left:20px}
.ask-thread .msg.ai .md code{background:#0d1218;border:1px solid var(--line);border-radius:5px;
  padding:1px 5px;font:12px var(--mono);color:#9fd9c4}
.ask-thread .msg.ai .md pre{background:#0a0f14;border:1px solid var(--line);border-radius:8px;
  padding:10px 12px;overflow-x:auto;margin:0 0 10px}
.ask-thread .msg.ai .md pre code{background:none;border:0;padding:0}
.ask-thread .msg.ai .md table{border-collapse:collapse;font-size:12.5px;margin:0 0 10px}
.ask-thread .msg.ai .md th,.ask-thread .msg.ai .md td{border:1px solid var(--line2);padding:5px 9px}
.ask-thread .msg.ai .md blockquote{margin:0 0 10px;padding:6px 12px;border-left:3px solid #1c5a44;
  background:var(--accent-dim);border-radius:0 8px 8px 0}
.ask-thread .msg.ai .md a{color:#7dd3fc}
.ask-thread .msg .meta{font:11px var(--mono);color:var(--faint);margin-top:8px}
.chips{display:flex;flex-wrap:wrap;gap:7px}
.chips button{font-size:11.5px;padding:5px 10px;border-radius:999px;background:var(--surface2);
  border:1px solid var(--line2);color:#9fb0c4}
.chips button:hover{border-color:#31404f;color:#dbe6f2}
.projects{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:14px}
.proj{position:relative;background:var(--surface);border:1px solid var(--line);border-radius:12px;
  padding:16px 16px 13px;display:flex;flex-direction:column;gap:10px;transition:border-color .12s,transform .12s}
.proj:hover{border-color:#31404f;transform:translateY(-1px)}
.proj.on{border-color:#2f6f57;box-shadow:0 0 0 1px #1c5a44 inset}
.proj .dom{font:600 15.5px var(--mono);color:#e7eef7;word-break:break-all;letter-spacing:-.2px}
.proj .sub{font-size:11.5px;color:var(--faint);display:flex;gap:8px;align-items:center}
.proj .chips{display:flex;flex-wrap:wrap;gap:6px}
.proj .chip{font:11px var(--mono);padding:2px 7px;border-radius:6px;background:var(--surface2);
  color:#9fb0c4;border:1px solid var(--line2)}
.proj .chip.hot{color:#8ee7b8;border-color:#1c5a44;background:var(--accent-dim)}
.proj .acts{display:flex;gap:7px;margin-top:auto;padding-top:6px}
.proj .acts button{font-size:12px;padding:7px 11px}
.proj .badge{position:absolute;top:12px;right:12px;font:10px var(--mono);letter-spacing:.6px;
  text-transform:uppercase;color:#8ee7b8}
.grid2{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px 14px}
.field label{display:block;font:600 10.5px var(--mono);text-transform:uppercase;letter-spacing:.8px;
  color:var(--faint);margin-bottom:5px}
.field input,.field select{width:100%}
.field .hintline{font-size:11px;color:var(--faint);margin-top:4px}
.keyrow{display:grid;grid-template-columns:190px 1fr auto auto;gap:8px;align-items:center;
  padding:9px 0;border-bottom:1px solid #161e28}
.keyrow .nm{font:500 12px var(--mono);color:#c3d1e2}
.keyrow .state{font:11px var(--mono);color:var(--faint);justify-self:start}
.keyrow input{min-width:0}
.good{color:var(--accent)}
.tokenbox{margin-top:12px;padding:12px 14px;border-radius:9px;background:var(--accent-dim);
  border:1px solid #1c5a44;font:12.5px var(--mono);color:#a7f3d0;word-break:break-all;display:none}
.hint{margin-top:14px;padding:14px 16px;border-radius:10px;background:var(--warn-dim);
  border:1px solid #5c4718;color:#fde68a;font:12.5px/1.6 var(--mono);white-space:pre-wrap}

/* ---------- workflow: rounds, decision points, attack tools ---------- */
.wf{display:flex;flex-direction:column;gap:16px}
.wf-target{position:sticky;top:var(--hh,60px);z-index:20;
  background:rgba(11,14,19,.94);backdrop-filter:blur(8px);
  margin:0 -4px 4px;padding-left:10px;padding-right:10px;border-radius:10px;
display:flex;align-items:center;gap:12px;flex-wrap:wrap;background:var(--surface);
  border:1px solid var(--line2);border-radius:var(--r);padding:16px 18px}
.wf-target .lbl{font:500 10.5px/1 var(--mono);letter-spacing:1.2px;text-transform:uppercase;color:var(--faint)}
.wf-target .dn{font:600 19px/1.25 var(--sans);color:var(--text)}
.wf-target .badge{font:500 10.5px/1 var(--mono);color:var(--accent);background:var(--accent-dim);
  border:1px solid #1c4a3a;border-radius:6px;padding:5px 8px;letter-spacing:.4px}
.wf-round{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);padding:14px 16px 16px}
.wf-round > .hd{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.wf-round h3{margin:0;font:600 15px/1.3 var(--sans);color:var(--text)}
.wf-round h3 .rno{font:500 10.5px/1 var(--mono);color:var(--accent);background:var(--accent-dim);
  border-radius:5px;padding:4px 6px;margin-right:8px;vertical-align:2px}
.wf-round .blurb{font:12px/1.5 var(--sans);color:var(--faint);margin:6px 0 0}
.wf-help{margin-left:auto;font:11.5px/1 var(--mono);color:var(--muted);cursor:pointer;
  border:1px solid var(--line2);border-radius:7px;padding:6px 9px;background:var(--surface2)}
.wf-help:hover{color:var(--text);border-color:#33414f}
.wf-why{display:none;margin:10px 0 0;font:12.5px/1.65 var(--sans);color:var(--muted);
  border-left:2px solid var(--accent);padding:2px 0 2px 12px}
.wf-why.on{display:block}
.wf-empty{grid-column:1/-1;padding:10px 12px;border:1px dashed var(--line);border-radius:10px;
  color:var(--faint);font:400 12px var(--sans)}
.wf-hid{grid-column:1/-1;color:var(--faint);font:400 11px var(--sans);margin-top:2px}
.wf-tools{display:grid;grid-template-columns:repeat(auto-fill,minmax(228px,1fr));gap:10px;margin-top:12px}
.wf-tool{border:1px solid var(--line);background:var(--surface2);border-radius:9px;padding:11px 13px;
  display:flex;flex-direction:column;gap:6px;min-height:96px}
.wf-tool.miss{opacity:.5}
.wf-tool .nm{font:600 13.5px/1.3 var(--sans);color:var(--text)}
.wf-tool .ds{font:11.5px/1.5 var(--sans);color:var(--faint);flex:1}
.wf-tool .ft{display:flex;align-items:center;gap:7px;font:10.5px/1 var(--mono);color:var(--faint)}
.wf-dot{width:6px;height:6px;border-radius:50%;background:var(--accent);flex:0 0 auto}
.wf-dot.off{background:var(--faint)}
.wf-tool.live{border-color:#1c4a3a;box-shadow:0 0 0 1px #1c4a3a inset}
.wf-tool.flat{min-height:0;gap:4px}

/* ---------- metadata / screenshots ---------- */
.shots-head{display:flex;align-items:flex-start;gap:14px;flex-wrap:wrap;margin-bottom:14px}
.shots-head input[type=text],.shots-head input:not([type]){background:#0d1218;
  border:1px solid var(--line);border-radius:7px;color:var(--text);font:12px var(--mono);
  padding:6px 9px}
.shots-split{display:grid;grid-template-columns:1fr 340px;gap:14px;align-items:start}
.shots-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px}
.shot{background:var(--surface);border:1px solid var(--line);border-radius:10px;
  overflow:hidden;cursor:pointer;transition:.15s}
.shot:hover{border-color:var(--accent);transform:translateY(-1px)}
.shot.on{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset}
.shot .thumb{height:132px;background:#0b0f14;display:flex;align-items:center;justify-content:center;
  overflow:hidden}
.shot .thumb img{width:100%;height:100%;object-fit:cover;display:block}
.shot .thumb .none{font:10.5px var(--mono);color:var(--faint);text-align:center;padding:10px}
.shot .meta{padding:8px 10px}
.shot .u{font:600 11.5px var(--mono);color:var(--text);overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
.shot .t2{font:10.5px var(--sans);color:var(--faint);overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap;margin-top:2px;min-height:14px}
.shot .ft{display:flex;gap:5px;align-items:center;margin-top:6px;flex-wrap:wrap}
.shot .ft .del{margin-left:auto;background:transparent;border:1px solid var(--line);color:var(--faint);
  border-radius:5px;font:600 10px var(--mono);padding:1px 5px;cursor:pointer}
.shot .ft .del:hover{color:#fca5a5;border-color:#7f2a30;background:#2e1414}
.catbar{display:flex;gap:5px}
.catchip{background:#0d1218;border:1px solid var(--line);color:var(--muted);border-radius:6px;
  font:600 10.5px var(--mono);padding:4px 8px;cursor:pointer}
.catchip b{color:var(--faint);font-weight:600}
.catchip:hover{border-color:var(--accent)}
.catchip.on{color:var(--accent);border-color:var(--accent);background:var(--accent-dim)}
.catchip.on b{color:var(--accent)}
#shotsCatDel{white-space:nowrap;font-size:11px}
.sectbar{display:flex;gap:4px;background:var(--surface);padding:3px;border-radius:9px}
.sectbar button{background:none;border:0;color:var(--muted);font:500 12.5px var(--sans);
  padding:6px 12px;border-radius:7px;cursor:pointer}
.sectbar button b{color:var(--faint);font:600 10.5px var(--mono);margin-left:4px}
.sectbar button.on{background:var(--surface3);color:var(--text)}
.sectbar button.on b{color:var(--accent)}
.sectpane{min-height:200px}
table.ftab{width:100%;border-collapse:collapse;font-size:12px}
table.ftab th{text-align:left;font:600 10.5px var(--mono);letter-spacing:.08em;
  text-transform:uppercase;color:var(--faint);padding:6px 8px;border-bottom:1px solid var(--line)}
table.ftab td{padding:6px 8px;border-bottom:1px solid #161d26;vertical-align:top}
table.ftab td.mono{font-family:var(--mono);font-size:11.5px;word-break:break-all}
table.ftab tr:hover td{background:#0f151c}
.chip-s{font:600 9.5px var(--mono);padding:2px 5px;border-radius:4px;border:1px solid var(--line);
  color:var(--muted)}
.chip-s.s2{color:#8ee7b8;border-color:#1c4a3a}
.chip-s.s3{color:#7dd3fc;border-color:#1e3a5f}
.chip-s.s4{color:#fde68a;border-color:#5c4718}
.chip-s.s5{color:#fca5a5;border-color:#7f2a30}
.shots-detail{position:sticky;top:calc(var(--hh,60px) + 12px);background:var(--surface);
  border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.shots-detail img{width:100%;border-radius:8px;border:1px solid var(--line);margin-bottom:10px}
.shots-detail dl{margin:0;display:grid;grid-template-columns:76px 1fr;gap:4px 10px;
  font-size:11.5px}
.shots-detail dt{color:var(--faint);font-family:var(--mono);font-size:10.5px}
.shots-detail dd{margin:0;word-break:break-all}
#shotsMore{grid-column:1/-1}
@media (max-width:1100px){.shots-split{grid-template-columns:1fr}
  .shots-detail{position:static}}

/* ---------- notes ---------- */
.notes-wrap{display:grid;grid-template-columns:272px 1fr;gap:16px;align-items:start}
.notes-list{background:var(--surface);border:1px solid var(--line);border-radius:12px;
  overflow:hidden;position:sticky;top:calc(var(--hh,60px) + 12px)}
.notes-head{display:flex;align-items:center;gap:8px;padding:12px 14px;border-bottom:1px solid var(--line)}
.notes-head h2{margin:0;font:600 13px var(--sans);flex:1}
.notes-filter{padding:8px 10px;border-bottom:1px solid var(--line)}
.notes-filter input{width:100%;background:#0d1218;border:1px solid var(--line);border-radius:7px;
  color:var(--text);font:12px var(--mono);padding:6px 8px}
.note-items{max-height:calc(100vh - 220px);overflow:auto}
.note-item{padding:10px 12px;border-bottom:1px solid var(--line);cursor:pointer}
.note-item:hover{background:#121821}
.note-item.on{background:#151d27;box-shadow:inset 2px 0 0 var(--accent)}
.note-item .t{font:600 12.5px var(--sans);color:var(--text);display:flex;gap:6px;align-items:center}
.note-item .p{font:11px/1.45 var(--mono);color:var(--faint);margin-top:4px;
  display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.note-item .d{font:10px var(--mono);color:var(--faint);margin-top:5px;opacity:.75}
.note-item .ph{font:600 9px var(--mono);color:var(--accent);border:1px solid #1c4a3a;
  border-radius:4px;padding:1px 4px;flex:0 0 auto}
.notes-main{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.note-toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding-bottom:10px;
  border-bottom:1px solid var(--line)}
.note-title{flex:1;min-width:200px;background:transparent;border:0;color:var(--text);
  font:600 17px var(--sans);padding:4px 0}
.note-title:focus{outline:none;border-bottom:1px solid var(--accent)}
.note-meta{display:flex;align-items:center;gap:10px;font:10.5px var(--mono);color:var(--faint)}
.note-tags{color:var(--blue)}
.keyrow{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.keyrow .keyhint{flex:1 0 100%;font:10.5px/1.5 var(--mono);color:var(--faint);
  margin:-2px 0 6px 4px}
.keyrow .keyhint b{color:var(--accent);font-weight:600}
/* settings accordion */
details.acc.card > summary{list-style:none;cursor:pointer;display:flex;align-items:center;
  gap:8px;font:600 14px var(--sans);padding:2px 0}
details.acc.card > summary::-webkit-details-marker{display:none}
details.acc.card > summary::before{content:'▸';color:var(--faint);font-size:11px;
  transition:transform .15s}
details.acc.card[open] > summary::before{transform:rotate(90deg)}
details.acc.card > summary:hover{color:var(--accent)}
details.acc.card > *:not(summary){margin-top:10px}
/* tool plan */
.planphase{border-top:1px solid var(--line);padding:10px 0 6px}
.planphase:first-child{border-top:0}
.planphase .ph-h{font:600 12px var(--sans);margin-bottom:6px;color:var(--text)}
.planphase .ph-h .small{font-weight:400;color:var(--faint);margin-left:6px}
.planrow{display:flex;align-items:center;gap:8px;padding:2px 0}
.planrow .pl-n{font:10px var(--mono);color:var(--faint);width:16px;text-align:right}
.planrow .pl-k{font:12px var(--mono);color:var(--muted);flex:1}
.planrow.off .pl-k{color:var(--faint);text-decoration:line-through}
.planrow input{accent-color:var(--accent)}
.planrow .btn.sm{padding:1px 6px;font-size:11px}
.note-actions{display:flex;gap:5px;flex-wrap:wrap}
.note-actions select{background:#0d1218;border:1px solid var(--line);color:var(--muted);
  border-radius:6px;font:11px var(--mono);padding:4px 6px}
.note-split{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:12px}
.note-editor{width:100%;min-height:min(62vh,620px);background:#090c11;border:1px solid var(--line);
  border-radius:9px;color:var(--text);font:12.5px/1.6 var(--mono);padding:12px 14px;resize:vertical}
.note-editor:focus{outline:none;border-color:var(--accent)}
.note-preview{min-height:min(62vh,620px);max-height:min(62vh,620px);overflow:auto;
  border:1px solid var(--line);border-radius:9px;padding:12px 16px;background:#0b0f14}
.note-foot{display:flex;justify-content:space-between;gap:10px;margin-top:8px;
  font:10.5px var(--mono);color:var(--faint)}
.md h1,.md h2,.md h3,.md h4{margin:14px 0 8px;line-height:1.25}
.md h1{font-size:20px}.md h2{font-size:16px}.md h3{font-size:14px}
.md p{margin:8px 0;line-height:1.6}
.md ul,.md ol{margin:8px 0 8px 20px;padding:0}
.md li{margin:3px 0}
.md li input{margin:0}
.md ul.md-tasks{list-style:none;margin-left:2px}
.md ul.md-tasks li{display:flex;gap:7px;align-items:flex-start}
.md code{background:#141b24;border:1px solid var(--line);border-radius:4px;
  padding:1px 4px;font:11.5px var(--mono)}
.md pre{background:#090c11;border:1px solid var(--line);border-radius:8px;padding:10px 12px;
  overflow:auto;margin:10px 0}
.md pre code{border:0;background:transparent;padding:0;font-size:11.5px;line-height:1.5}
.md blockquote{margin:10px 0;padding:6px 12px;border-left:2px solid var(--accent);
  color:var(--muted);background:#0d1218}
.md hr{border:0;border-top:1px solid var(--line);margin:14px 0}
.md a{color:var(--blue)}
.md .md-blocked{color:var(--danger);text-decoration:underline dotted}
.md img{max-width:100%;border-radius:6px}
@media (max-width:1000px){.notes-wrap{grid-template-columns:1fr}
  .note-split{grid-template-columns:1fr}.notes-list{position:static}}
.wf-tool .nm{display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.tstate{font:600 9.5px/1 var(--mono);letter-spacing:.5px;text-transform:uppercase;
  padding:3px 6px;border-radius:5px;border:1px solid var(--line2);color:var(--faint)}
.tstate.st-done{color:#8ee7b8;border-color:#1c5a44;background:var(--accent-dim)}
.tstate.st-fail{color:#fca5a5;border-color:#7f2a30;background:#2e1414}
.tstate.st-skip{color:#fde68a;border-color:#6b521a;background:var(--warn-dim)}
.tstate.st-run{color:#7dd3fc;border-color:#1e3a5f;background:#12212e;animation:pulse 1.2s infinite}
.tstate.st-idle{color:var(--faint);border-color:var(--line);background:#0d1218}
.tstate.st-miss{color:#8b9bb0;border-color:var(--line);background:transparent;border-style:dashed}
.wf-live{font:500 10.5px/1 var(--mono);color:var(--accent);letter-spacing:.4px}
.wf-tool .go{align-self:flex-start;font:500 11.5px var(--sans);padding:5px 9px;border-radius:6px}
.wf-count{display:flex;align-items:baseline;gap:22px;flex-wrap:wrap;margin-top:14px;
  padding-top:12px;border-top:1px solid var(--line)}
.wf-count .cell{display:flex;flex-direction:column;gap:3px}
.wf-count .cell b{font:600 21px/1 var(--sans);color:var(--text)}
.wf-count .cell span{font:10px/1 var(--mono);letter-spacing:.8px;text-transform:uppercase;color:var(--faint)}
.wf-btns{display:flex;gap:8px;flex-wrap:wrap;margin-left:auto}
.wf-btns button{font:500 12px var(--sans);padding:7px 12px}
.wf-btns button.primary{background:var(--accent-dim);border-color:#1c4a3a;color:var(--accent)}
.wf-round button.install,.wf-btns button.install{font:500 11.5px var(--sans);padding:6px 10px;
  background:#151c27;border-color:#2a3947;color:var(--muted);border-radius:7px;cursor:pointer}
.wf-round button.install:hover,.wf-btns button.install:hover{color:var(--text);border-color:#3a4c5e}
.wf-decision{border:1px solid var(--line2);border-radius:var(--r);padding:16px 18px;text-align:center;
  background:linear-gradient(180deg,var(--surface2),var(--surface))}
.wf-decision h4{margin:0 0 8px;font:600 15px/1.3 var(--sans);color:var(--warn)}
.wf-decision p{margin:0 auto;max-width:760px;font:12.5px/1.65 var(--sans);color:var(--muted)}
.wf-decision .kpi{display:flex;justify-content:center;gap:22px;margin-top:12px}
.wf-sec{margin-top:6px;padding:10px 2px 0;border-top:1px solid var(--line);
  font:600 11px/1 var(--mono);letter-spacing:1.4px;text-transform:uppercase;color:var(--faint)}
@media(max-width:760px){.wf-tools{grid-template-columns:1fr}.wf-btns{width:100%;margin-left:0}}

/* ---------- misc ---------- */
.toast{position:fixed;right:20px;bottom:20px;background:var(--surface3);border:1px solid var(--line2);
  border-radius:10px;padding:12px 16px;font-size:13px;box-shadow:0 12px 32px rgba(0,0,0,.45);
  opacity:0;transform:translateY(8px);transition:.18s;pointer-events:none;z-index:50}
.toast.on{opacity:1;transform:none}
.small{font-size:12px;color:var(--faint)}
@media(max-width:1250px){
  .stats{grid-template-columns:repeat(4,1fr)}
  .split{grid-template-columns:1fr}
  .phases{grid-template-columns:1fr}
}
@media(max-width:1080px){
  header{height:auto;flex-wrap:wrap;padding:10px 16px;gap:12px}
  .tabs{order:3;width:100%;margin-left:0;overflow:auto}
  .actions{margin-left:auto}
  .brand small{display:none}
}
@media(max-width:760px){
  .stats{grid-template-columns:repeat(2,1fr);position:static;background:none;backdrop-filter:none}
  #govPill{display:none}
  main{padding:16px 14px 32px}
  .stats{margin-left:-14px;margin-right:-14px;padding-left:14px;padding-right:14px}
  .phase .foot{flex-wrap:wrap}
}
</style></head><body>
<header>
  <div class="brand">re<em>con</em>x<small id="ver" role="button" tabindex="0"
    title="what changed in this version"></small></div>
  <div class="tabs">
    <button id="tab-workflow" data-view="workflow">Workflow</button>
    <button id="tab-capture" data-view="capture">Capture</button>
    <button id="tab-projects" data-view="projects">Projects</button>
    <button id="tab-home" data-view="home">Overview</button>
    <button id="tab-shots" data-view="shots">Metadata</button>
    <button id="tab-notes" data-view="notes">Notes</button>
    <button id="tab-artifacts" data-view="artifacts">Artifacts</button>
    <button id="tab-tips" data-view="tips">Tips</button>
    <button id="tab-explain" data-view="explain">Explain</button>
    <button id="tab-settings" data-view="settings">Settings</button>
  </div>
  <div class="spacer"></div>
  <div class="actions">
    <span class="pill" id="engPill">no engagement</span>
    <span class="pill" id="govPill" title="resource governor">—</span>
    <select id="profSel" title="governor profile — how hard this host works"
            style="width:auto;padding:5px 8px;font-size:11.5px">
      <option value="auto">auto</option>
      <option value="light">light</option>
      <option value="normal">normal</option>
      <option value="aggressive">aggressive</option>
    </select>
    <button id="btn-recon" class="primary"
            title="every passive phase, in workflow order">Recon</button>
    <button id="btn-active" class="warn">Active</button>
    <button id="btn-all" class="warn" title="every phase, in order">Run all</button>
    <button id="btn-stop" class="danger" style="display:none" title="cancel the running phase">■ Stop</button>
    <span class="pill" id="userPill" title="signed in">—</span>
    <a class="pill" href="logout" id="signout" title="sign out">Sign out</a>
  </div>
</header>

<div class="wn-overlay" id="wnOverlay" hidden>
  <div class="wn-panel" role="dialog" aria-modal="true" aria-labelledby="wnTitle" tabindex="-1">
    <div class="wn-hd">
      <h3 id="wnTitle">What's new</h3>
      <span class="tag" id="wnTag"></span>
      <button class="wn-x" id="wnClose" aria-label="close" title="close (Esc)">✕</button>
    </div>
    <div class="wn-body" id="wnBody"></div>
    <div class="wn-ft"><span id="wnFoot"></span>
      <button id="wnMore" style="display:none">Show older releases</button></div>
  </div>
</div>
<main>
  <!-- ============ WORKFLOW (rounds) ============ -->
  <section class="view" id="view-workflow">
    <div class="wf" id="wfRoot">
      <div class="empty">Pick or create a project to see the workflow.</div>
    </div>
  </section>

  <!-- ============ CAPTURE (browser extension) ============ -->
  <section class="view" id="view-capture">
    <div class="wf" id="capRoot">
      <div class="empty">Pick a project to see what the browser extension captured.</div>
    </div>
  </section>

  <!-- ============ OVERVIEW ============ -->
  <section class="view on" id="view-home">
    <div class="stats" id="stats"></div>

    <div class="panel" style="margin-bottom:18px">
      <h2>Scope <span class="sub" id="scopeSub"></span></h2>
      <div class="body">
        <div class="row" id="scopeChips"></div>
        <form class="row" id="scopeForm" style="margin-top:14px">
          <select id="scopeKind" style="min-width:250px">
            <option value="wildcard">Wildcard domain — *.example.com</option>
            <option value="subdomain">Specific subdomain — api.example.com</option>
            <option value="cidr">IP range — 203.0.113.0/24</option>
          </select>
          <input type="text" id="scopeValue"
                 placeholder="example.com, *.other.io, 203.0.113.0/24"
                 style="flex:1;min-width:220px">
          <button type="submit" class="primary">Add to scope</button>
          <a href="#" class="small" style="color:var(--muted);align-self:center"
             onclick="showView('projects');return false">New project →</a>
        </form>
        <div class="row" style="margin-top:10px;gap:8px">
          <input type="text" id="filterValue"
                 placeholder="exclusions: *.dev.example.com, test*, *-staging-*, */admin/*"
                 style="flex:1;min-width:260px">
          <button type="button" class="ghost" id="filterSave">Save exclusions</button>
        </div>
        <div class="small" id="filterHint" style="margin-top:6px;color:var(--faint)">
          Wildcards are matched against the host, the URL and the path. Excluded entries are
          dropped before any tool sees them.</div>
        <div class="small" id="scopeHint" style="margin-top:10px">
          Scope gates every phase — out-of-scope hosts are dropped before another tool sees
          them. Paste a list: commas, semicolons or spaces all separate entries, and several
          wildcards at once are fine.
        </div>
        <label class="small" id="openRegWrap" style="display:none;margin-top:10px;cursor:pointer">
          <input type="checkbox" id="openReg" style="width:auto;margin-right:6px">
          Allow anyone to register (admin)
        </label>
        <details style="margin-top:12px">
          <summary class="small" style="cursor:pointer;color:var(--muted)">Change password</summary>
          <form class="row" id="pwForm" style="margin-top:10px">
            <input type="password" id="pwCurrent" placeholder="current password" style="min-width:200px" autocomplete="current-password">
            <input type="password" id="pwNew" placeholder="new password (min 10 chars)" style="min-width:220px" autocomplete="new-password">
            <button type="submit">Update</button>
          </form>
        </details>
      </div>
    </div>

    <div class="split">
      <div class="panel">
        <h2>Phases <span class="sub" id="phaseSummary"></span></h2>
        <div class="body"><div class="phases" id="phases"></div></div>
      </div>
      <div class="panel">
        <h2>Run log <span class="sub" id="logSub">idle</span></h2>
        <div id="log"><div class="empty">No run yet. Pick an engagement, then press Recon.</div></div>
      </div>
    </div>
  </section>

  <!-- ============ ARTIFACTS ============ -->
  <section class="view" id="view-shots">
    <div class="row" style="gap:6px;margin-bottom:12px">
      <div class="sectbar" id="metaSect">
        <button data-sect="captures" class="on">Captures</button>
        <button data-sect="params">Parameters <b id="cntParams">0</b></button>
        <button data-sect="secrets">Secrets <b id="cntSecrets">0</b></button>
        <button data-sect="other">Other metadata <b id="cntOther">0</b></button>
        <button data-sect="session">Session <b id="cntSession">·</b></button>
      </div>
    </div>
    <div id="sectCaptures">
    <div class="shots-head">
      <div>
        <h1 style="margin:0;font:600 17px var(--sans)">Captures</h1>
        <p class="small" id="shotsSub" style="margin:4px 0 0;color:var(--faint)">loading…</p>
      </div>
      <div class="row" style="margin-left:auto;gap:8px">
        <div id="shotsCats" class="catbar"></div>
        <button id="shotsCatDel" class="danger sm" style="display:none">Delete all</button>
        <input id="shotsQ" placeholder="filter url, title, tech…" autocomplete="off" style="min-width:240px">
        <label class="small" style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" id="shotsFailed"> only failed / missing</label>
        <button id="shotsReload" class="ghost sm">Reload</button>
      </div>
    </div>
    <div class="shots-split">
      <div id="shotsGrid" class="shots-grid"></div>
      <aside class="shots-detail" id="shotsDetail">
        <div class="small" style="color:var(--faint)">Pick a capture to see its metadata.</div>
      </aside>
    </div>
    </div>
    <div id="sectParams" class="sectpane" style="display:none">
      <div class="row" style="gap:8px;margin-bottom:10px">
        <input id="paramQ" placeholder="filter endpoint or parameter…" style="min-width:280px">
        <div id="paramCats" class="catbar"></div>
      </div>
      <table class="ftab" id="paramTable"></table>
    </div>
    <div id="sectSecrets" class="sectpane" style="display:none">
      <p class="small" style="color:var(--faint);margin:0 0 10px">
        Values are redacted: enough to recognise a key, never enough to use one.</p>
      <div class="row" style="gap:8px;margin-bottom:10px">
        <input id="secretQ" placeholder="filter rule, file or value…" style="min-width:280px">
        <div id="secretCats" class="catbar"></div>
      </div>
      <table class="ftab" id="secretTable"></table>
    </div>
    <div id="sectOther" class="sectpane" style="display:none">
      <table class="ftab" id="otherTable"></table>
    </div>
    <div id="sectSession" class="sectpane" style="display:none">
      <p class="small" style="color:var(--faint);margin:0 0 12px">
        Used by every tool that can carry headers — httpx, katana, nuclei, feroxbuster,
        dirsearch, ffuf. Stored per project, mode 600, and <b>never read back in full</b>:
        this page only ever shows a mask. Scope still applies.</p>
      <div class="grid2">
        <div class="field"><label for="sessCookie">Cookie header</label>
          <input id="sessCookie" type="password" autocomplete="off"
                 placeholder="session=…; csrf=…">
          <div class="hintline" id="sessCookieNow">no cookie saved</div></div>
        <div class="field"><label for="sessUA">User-Agent (optional)</label>
          <input id="sessUA" placeholder="leave empty to keep the tool default">
          <div class="hintline">tools that set their own UA override this one</div></div>
      </div>
      <div class="field" style="margin-top:10px"><label for="sessHeaders">Extra headers</label>
        <textarea id="sessHeaders" rows="3"
          placeholder="Authorization: Bearer …&#10;X-API-Key: …"></textarea>
        <div class="hintline" id="sessHeadersNow">no headers saved</div></div>
      <div class="row" style="margin-top:12px">
        <button class="primary" id="sessSave">Save session</button>
        <button class="danger" id="sessClear">Clear</button>
        <span class="small" id="sessHint"></span>
      </div>
    </div>
  </section>

  <section class="view" id="view-notes">
    <div class="notes-wrap">
      <aside class="notes-list">
        <div class="notes-head">
          <h2>Notes</h2>
          <button id="noteNew" class="btn ghost sm" title="New note">+ New</button>
        </div>
        <div class="notes-filter">
          <input id="noteSearch" placeholder="filter notes…" autocomplete="off">
        </div>
        <div id="noteList" class="note-items"></div>
      </aside>
      <div class="notes-main">
        <div class="note-toolbar">
          <input id="noteTitle" class="note-title" placeholder="Untitled note" autocomplete="off">
          <div class="note-meta">
            <span id="noteTags" class="note-tags"></span>
            <span id="noteSaved" class="note-saved">—</span>
          </div>
          <div class="note-actions">
            <select id="noteTemplate" title="Insert template">
              <option value="">template…</option>
            </select>
            <button class="btn ghost sm" data-md="bold" title="Bold">B</button>
            <button class="btn ghost sm" data-md="italic" title="Italic"><i>I</i></button>
            <button class="btn ghost sm" data-md="code" title="Inline code">&lt;/&gt;</button>
            <button class="btn ghost sm" data-md="h2" title="Heading">H</button>
            <button class="btn ghost sm" data-md="list" title="Bullet list">•</button>
            <button class="btn ghost sm" data-md="task" title="Task">☐</button>
            <button class="btn ghost sm" data-md="link" title="Link">↗</button>
            <button class="btn ghost sm" data-md="codeblock" title="Code block">▤</button>
            <button id="noteExport" class="btn ghost sm" title="Download .md">⭳</button>
            <button id="noteDelete" class="btn danger sm" title="Delete note">✕</button>
          </div>
        </div>
        <div class="note-split">
          <textarea id="noteBody" class="note-editor" spellcheck="true"
            placeholder="# Start writing&#10;&#10;Markdown works here — headings, lists, tasks, code fences, links."></textarea>
          <div id="notePreview" class="note-preview md"></div>
        </div>
        <div class="note-foot">
          <span id="noteCount">0 words</span>
          <span id="noteHint">autosaves · ⌘/Ctrl+S saves now</span>
        </div>
      </div>
    </div>
  </section>

  <section class="view" id="view-artifacts">
    <div class="split" style="grid-template-columns:380px 1fr">
      <div class="panel">
        <h2>Artifacts <span class="sub" id="artCount"></span></h2>
        <div class="files" id="files"></div>
      </div>
      <div class="panel">
        <div class="preview-head">
          <span class="t" id="prevName">Select an artifact</span>
          <span class="phase" id="prevPhase"></span>
          <span class="s" id="prevMeta"></span>
          <button class="ghost" id="btn-explain-art" style="margin-left:auto;display:none">Explain with AI</button>
        </div>
        <pre class="preview" id="preview">Artifacts appear here as each phase finishes. Click a file to read it.</pre>
      </div>
    </div>
  </section>

  <!-- ============ TIPS ============ -->
  <section class="view" id="view-tips">
    <div class="tips-head">
      <div>
        <h1>What each finding means</h1>
        <p>Every class reconx can surface, with why it matters, how to confirm it safely,
        what it escalates to, and where triagers push back. No API key needed.</p>
      </div>
      <input type="search" id="tipSearch" placeholder="Filter — takeover, idor, secrets…">
    </div>
    <div class="tips" id="tipsList"></div>
  </section>

  <!-- ============ PROJECTS ============ -->
  <section class="view" id="view-projects">
    <div class="wrap" style="max-width:1180px">
      <div class="row" style="align-items:flex-end;margin-bottom:6px">
        <div>
          <h1 style="margin:0">Projects</h1>
          <p class="lede" id="projLede">Your projects — newest at the top. They are private to
        this account: another account on the same host cannot list, open or run them.</p>
        </div>
        <button id="newProjectBtn" class="primary" style="margin-left:auto">+ New project</button>
      </div>

      <form class="card" id="projForm" style="display:none;margin-bottom:16px">
        <div class="grid2">
          <div class="field"><label for="npDomain">Target domain(s)</label>
            <input id="npDomain" placeholder="example.com, *.other.io, 10.0.0.0/24, localhost:8080"
                   autocomplete="off">
            <div class="hintline">one or many, comma separated — a domain, <code>*.domain</code>,
              <code>10.0.0.5</code>, <code>10.0.0.0/24</code>, <code>localhost</code>,
              <code>127.0.0.1:8080</code> or <code>http://localhost:8080/</code>. A port is
              kept and probed/port-scanned; the first entry names the project</div></div>
          <div class="field"><label for="npName">Label (optional)</label>
            <input id="npName" placeholder="client-a" autocomplete="off"></div>
          <div class="field"><label for="npScope">Extra scope (optional)</label>
            <input id="npScope" placeholder="api.example.com, 203.0.113.0/24" autocomplete="off">
            <div class="hintline">subdomains, more wildcards and CIDR ranges — comma or
              space separated</div></div>
        </div>
        <div class="row" style="margin-top:14px">
          <button class="primary" type="submit">Create project</button>
          <button type="button" class="ghost" id="npCancel">Cancel</button>
          <span class="small" id="npHint"></span>
        </div>
      </form>

      <div class="projects" id="projectGrid"></div>
    </div>
  </section>

  <!-- ============ SETTINGS ============ -->
  <section class="view" id="view-settings">
    <div class="wrap" style="max-width:1080px">
      <h1>Settings</h1>
      <p class="lede">Rate limits, provider keys and your automation tokens. Zero in a limit field
      means "use the governor profile default". Only admins can change the global settings.</p>

      <div class="card" style="margin-bottom:16px" id="apiKeysCard">
        <h2 style="margin:0 0 4px;font:600 14px var(--sans)">API keys for scripts, MCP and the browser extension</h2>
        <p class="small" style="margin:0 0 4px">A key is your account without a cookie: any request
        carrying <code>Authorization: Bearer &lt;key&gt;</code> acts as you, on projects you own only.</p>
        <p class="small" style="margin:0 0 12px;color:var(--faint)">The browser extension asks for
        <b>exactly this key</b> — name it <code>browser</code>. Shown once, stored hashed.</p>
        <div class="row">
          <input id="newKeyName" placeholder="label, e.g. browser" value="browser" style="max-width:280px">
          <button id="newKeyBtn" class="primary">Create key</button>
        </div>
        <div class="tokenbox" id="tokenBox"></div>
        <div id="keyList" style="margin-top:12px"></div>
      </div>

      <div class="card" style="margin-bottom:16px" id="wordlistsCard">
        <h2 style="margin:0 0 4px;font:600 14px var(--sans)">Wordlists</h2>
        <p class="small" style="margin:0 0 12px;color:var(--faint)">A curated SecLists subset ships with
        reconx; anything else it finds on this machine is listed too. Pick a list per kind — the
        choice applies to every phase and every tool that asks for that kind. Admin only.</p>
        <div id="wlRoot"><div class="small">loading…</div></div>
      </div>
      <div class="card" style="margin-bottom:16px" id="extCard">
        <h2 style="margin:0 0 4px;font:600 14px var(--sans)">Browser extension</h2>
        <p class="small" style="margin:0 0 4px">Captures the pages and XHR endpoints <b>you</b>
        browse and posts them into the selected project — the fastest way to feed phase 7 and the
        attack-tool sweep with what a session sees and a crawler cannot.</p>
        <p class="small" style="margin:0 0 12px;color:var(--faint)">Chrome, Edge and Brave (Manifest V3).
        Sends URL, page title and XHR method/status/type — never cookies, headers or bodies.</p>
        <div class="row">
          <a class="ghost" id="extDownload" href="#" style="text-decoration:none">Download .zip</a>
          <button class="ghost" id="extSteps">How to install</button>
          <span class="small" id="extInfo" style="margin-left:auto"></span>
        </div>
        <div id="extHelp" style="display:none;margin-top:12px">
          <ol class="small" style="margin:0;padding-left:20px;line-height:1.9">
            <li>Download the zip and unzip it anywhere.</li>
            <li>Open <code>chrome://extensions</code>, enable <b>Developer mode</b>, press
                <b>Load unpacked</b> and pick the unzipped folder.</li>
            <li>Create an API key above (label <code>browser</code>), then paste it into the
                extension along with this address + <code>/reconx</code> and the project slug.</li>
          </ol>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <div class="row" style="margin-bottom:14px">
          <h2 style="margin:0;font:600 14px var(--sans)">Rate limiting &amp; resources <span class="small" style="font-weight:400">(host-wide, admin)</span></h2>
          <span class="pill" id="govNow" style="margin-left:auto">—</span>
        </div>
        <div class="grid2" id="rlFields"></div>
        <div class="row" style="margin-top:16px">
          <button id="rlSave" class="primary">Save rate limits</button>
          <span class="small" id="rlMeta"></span>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <h2 style="margin:0 0 4px;font:600 14px var(--sans)">Provider API keys</h2>
        <p class="small" style="margin:0 0 4px">Your keys, stored per account (mode 600) and injected
        only into the runs and questions you start. Another account cannot read them, and its runs never
        see them. Reads show a mask — the full value is never returned.</p>
        <p class="small" id="keyScope" style="margin:0 0 12px;color:var(--faint)"></p>
        <div id="keyRows"></div>
        <div class="grid2" style="margin-top:16px">
          <div class="field"><label for="llmProvider">LLM provider</label>
            <select id="llmProvider">
              <option value="">(auto-detect)</option>
              <option value="openai">openai</option><option value="deepseek">deepseek</option>
              <option value="anthropic">anthropic</option><option value="ollama">ollama</option>
              <option value="openrouter">openrouter</option>
            </select></div>
          <div class="field"><label for="llmModel">LLM model</label>
            <input id="llmModel" placeholder="e.g. gpt-4o-mini"></div>
          <div class="field"><label for="llmBase">Base URL</label>
            <input id="llmBase" placeholder="https://api.openai.com/v1"></div>
        </div>
        <div class="row" style="margin-top:12px"><button id="llmSave" class="primary">Save LLM settings</button></div>
      </div>

      <div class="card" style="margin-bottom:16px" id="planCard">
        <div class="row" style="margin-bottom:6px">
          <h2 style="margin:0;font:600 14px var(--sans)">Tool plan — which tools run, and in what order</h2>
          <span class="pill" id="planMeta" style="margin-left:auto">—</span>
        </div>
        <p class="small" style="margin:0 0 4px">Unticking a tool means reconx never invokes it —
        in the phase, in a single-tool run, anywhere. The arrows reorder the tools of phases
        whose tools are independent (1, 9, 11, 12, 13); the rest keep their dependency order
        and say so. This is what Overview and Workflow display.</p>
        <div class="row" style="margin:10px 0 12px">
          <button id="planUseful" class="ghost">Use most useful chain</button>
          <button id="planDefault" class="ghost">Reset to default</button>
          <button id="planSave" class="primary">Save plan</button>
          <span class="small" id="planHint" style="margin-left:auto"></span>
        </div>
        <div id="planPhases"><div class="small">loading…</div></div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <h2 style="margin:0 0 4px;font:600 14px var(--sans)">Agent skill</h2>
        <p class="small" style="margin:0 0 12px">Install reconx as a Hermes skill so an agent
        reaches for it on its own: when to run phases, which artifacts mean what, what it must
        never do (out-of-scope hosts, unrequested active scans, claiming findings). Generated from
        the running version, so it cannot drift from the code.</p>
        <div class="row">
          <span class="pill" id="skillState">checking…</span>
          <button id="skillInstall" class="primary">Install / update</button>
          <button id="skillView" class="ghost">View markdown</button>
        </div>
        <div class="small" id="skillPath" style="margin-top:8px;color:var(--faint)"></div>
        <pre id="skillPreview" style="display:none;max-height:40vh;overflow:auto;margin-top:12px;
          background:#0a0f14;border:1px solid var(--line);border-radius:9px;padding:12px 14px;
          font:11.5px var(--mono);color:#a7e8cf;white-space:pre-wrap"></pre>
      </div>

          </div>
  </section>

  <!-- ============ EXPLAIN ============ -->
  <section class="view" id="view-explain">
    <div class="wrap">
      <h1>Explain a finding</h1>
      <p class="lede">Send one artifact or a pasted finding to your configured model.
      The answer is grounded in the tip cards and in the exact lines you see here —
      and cached, so asking again costs nothing.</p>
      <div class="card">
        <div class="row" style="margin-bottom:14px">
          <span class="small" style="letter-spacing:.7px">MODEL</span>
          <span class="pill" id="llmPill">checking…</span>
        </div>
        <label class="small" for="exArtifact">Explain one of this run's artifacts</label>
        <div class="row" style="margin:6px 0 20px">
          <select id="exArtifact" style="flex:1;min-width:280px"><option value="">Choose an artifact…</option></select>
          <button id="exArtifactBtn" class="primary">Explain artifact</button>
          <button id="exSummaryBtn">Triage whole engagement</button>
        </div>
        <label class="small" for="exText">Or paste a single finding</label>
        <div style="margin-top:6px">
          <textarea id="exText" rows="2" style="width:100%"
            placeholder="GET /.git/config returned 200 ref: refs/heads/main"></textarea>
          <div class="row" style="margin-top:10px">
            <button id="exTextBtn">Explain this finding</button>
            <span class="small" id="exMeta"></span>
          </div>
        </div>
      </div>
      <div class="card" id="askCard" style="margin-top:16px">
        <div class="row" style="margin-bottom:12px">
          <h2 style="margin:0;font:600 14px var(--sans)">Ask about this engagement</h2>
          <span class="pill" id="askScope" style="margin-left:auto">scope: —</span>
          <button class="ghost" id="askClear" style="font-size:12px">Clear</button>
        </div>
        <div class="ask-thread" id="askThread">
          <div class="small" id="askEmpty">Ask a follow-up: what to test first, how to confirm a
          candidate, what is missing. Answers are grounded in this engagement's artifacts and
          restricted to its scope — out-of-scope hosts are refused before any model call.</div>
        </div>
        <div class="row" style="margin-top:12px;align-items:flex-end">
          <textarea id="askInput" rows="2" style="flex:1;min-width:260px"
            placeholder="e.g. which of these should I test first, and why?  (Enter sends, Shift+Enter = newline)"></textarea>
          <button id="askSend" class="primary">Ask</button>
        </div>
        <div class="chips" id="askChips" style="margin-top:10px"></div>
      </div>

      <div class="hint" id="exHint" style="display:none"></div>
      <div id="exOut"><p class="small">Nothing yet — pick an artifact or paste a finding above.
        Every explanation is cached per engagement and cites the lines it was given.</p></div>
    </div>
  </section>
</main>
<div class="toast" id="toast"></div>

<script>
const $=s=>document.querySelector(s);
const BUILD={version:'',built:''};
const TOKEN=new URLSearchParams(location.search).get('token')||'';
/* Works at / and behind a sub-path proxy (/reconx/): every API call is relative. */
const BASE=(()=>{const p=location.pathname;return p.endsWith('/')?p:p.replace(/[^/]*$/,'')})();
const SAME_ORIGIN='same-origin';
const state={eng:null,seq:0,arts:[],statuses:{},counts:{},view:'home',csrf:'',me:null};
const esc=s=>String(s==null?'':s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
/* Bind a click handler only if the element exists. A single `$('#x').onclick=…` on a
   missing element throws at parse time and silently kills every handler defined
   after it — which is how "Create key" can stop responding with no error at all. */
const on=(sel,fn)=>{const el=$(sel); if(el) el.onclick=fn;};
const val=(sel,fallback)=>{const el=$(sel); return el?String(el.value||''):(fallback||'')};

async function api(path,opts){
  opts=opts||{};
  opts.headers=Object.assign({'x-reconx-token':TOKEN},opts.headers||{});
  if(state.csrf) opts.headers['x-reconx-csrf']=state.csrf;
  opts.credentials=SAME_ORIGIN;
  if(path.startsWith('/')) path=BASE.replace(/\/$/,'')+path;
  if(TOKEN) path+=(path.includes('?')?'&':'?')+'token='+encodeURIComponent(TOKEN);
  let r=await fetch(path,opts);
  /* A tab left open across a re-login, a second tab, or a service restart holds a
     stale CSRF token, so every write comes back 403 and the feature looks broken.
     Re-read the token once and replay the request before surfacing an error. */
  if(r.status===403 && (opts.method||'GET').toUpperCase()!=='GET'){
    const detail=await r.clone().text().catch(()=> '');
    if(/csrf/i.test(detail)){
      try{
        const me=await fetch(BASE.replace(/\/$/,'')+'/api/me',{credentials:'same-origin'});
        if(me.ok){
          const d=await me.json();
          state.csrf=d.csrf||''; state.me=d.user||null;
          opts.headers['x-reconx-csrf']=state.csrf;
          r=await fetch(path,opts);
        }
      }catch(e){}
    }
  }
  if(r.status===401){ location.href='login'; throw new Error('not signed in'); }
  if(!r.ok){
    let msg='HTTP '+r.status;
    try{ const body=await r.clone().json(); msg=body.message||body.error||msg; }
    catch(e){ try{ msg=(await r.text()).slice(0,200)||msg; }catch(e2){} }
    throw new Error(msg);
  }
  return r.json();
}
function toast(msg){const t=$('#toast');t.textContent=msg;t.classList.add('on');
  setTimeout(()=>t.classList.remove('on'),2600)}

/* ---------------- view switching ---------------- */
// ------------------------------------------------------------------ tool plan
let planState=null, planSteps={}, planOrdering=new Set();
async function loadPlan(){
  const r=await api('/api/plan');
  if(!r||!r.ok){document.getElementById('planPhases').innerHTML='<div class="small">plan unavailable</div>';return;}
  planState=r.plan||{}; planSteps=r.steps||{};
  planOrdering=new Set((r.ordering_phases||[]).map(String));
}
function planPhaseName(n){
  const p=(phasesCache||[]).find(x=>String(x.id)===String(n));
  return p?p.name:'';
}
function renderPlan(){
  const box=document.getElementById('planPhases');
  const rows=[];
  Object.keys(planSteps).sort((a,b)=>a-b).forEach(n=>{
    const keys=planSteps[n]||[];
    if(!keys.length) return;
    const entry=planState[n]||{order:keys.slice(),enabled:keys.slice()};
    entry.order=entry.order.filter(k=>keys.includes(k));
    keys.forEach(k=>{if(!entry.order.includes(k))entry.order.push(k);});
    entry.enabled=entry.enabled.filter(k=>keys.includes(k));
    planState[n]=entry;
    const canOrder=planOrdering.has(String(n));
    const rowHtml=entry.order.map((key,i)=>{
      const on=entry.enabled.includes(key);
      return `<div class="planrow ${on?'':'off'}">
        <input type="checkbox" data-plan-chk="${n}|${key}" ${on?'checked':''}>
        <span class="pl-n">${i+1}</span><span class="pl-k">${esc(key)}</span>
        ${canOrder?`<button class="btn ghost sm" data-plan-move="${n}|${key}|-1" title="Move up">↑</button>
        <button class="btn ghost sm" data-plan-move="${n}|${key}|1" title="Move down">↓</button>`:''}
      </div>`;
    }).join('');
    rows.push(`<div class="planphase"><div class="ph-h">Phase ${n} — ${esc(planPhaseName(n))}
      <span class="small">${entry.enabled.length}/${keys.length} on${canOrder?'':' · fixed dependency order'}</span></div>${rowHtml}</div>`);
  });
  box.innerHTML=rows.join('')||'<div class="small">no tools in the catalogue</div>';
  box.querySelectorAll('[data-plan-chk]').forEach(el=>el.onchange=()=>{
    const [n,key]=el.dataset.planChk.split('|');
    const entry=planState[n]; const on=entry.enabled.includes(key);
    entry.enabled = el.checked ? [...entry.enabled,key] : entry.enabled.filter(k=>k!==key);
    renderPlan();
  });
  box.querySelectorAll('[data-plan-move]').forEach(el=>el.onclick=()=>{
    const [n,key,delta]=el.dataset.planMove.split('|');
    const order=planState[n].order; const i=order.indexOf(key); const j=i+Number(delta);
    if(i<0||j<0||j>=order.length) return;
    [order[i],order[j]]=[order[j],order[i]]; renderPlan();
  });
  const total=Object.values(planState).reduce((a,e)=>a+e.enabled.length,0);
  document.getElementById('planMeta').textContent=total+' tools on';
}
async function planSave(){
  const r=await api('/api/plan',{method:'POST',body:JSON.stringify({plan:planState})});
  if(!r||!r.ok) return toast((r&&r.message)||'could not save the plan','err');
  planState=r.plan; renderPlan(); toast('tool plan saved','ok');
  document.getElementById('planHint').textContent='saved '+new Date().toLocaleTimeString();
  if(state.view==='workflow') loadWorkflow();
  if(state.view==='home'&&phasesCache.length) renderPhases(phasesCache);
  refresh(true);
}
async function planReset(preset){
  const r=await api('/api/plan/reset',{method:'POST',body:JSON.stringify({preset})});
  if(!r||!r.ok) return toast((r&&r.message)||'reset failed','err');
  planState=r.plan; renderPlan();
  toast(preset==='useful'?'loaded the most useful chain':'reset to the default order','ok');
  document.getElementById('planHint').textContent='saved '+new Date().toLocaleTimeString();
  await refresh(true);
}
function planInit(){
  const save=document.getElementById('planSave');
  if(!save) return;
  save.onclick=planSave;
  document.getElementById('planUseful').onclick=()=>planReset('useful');
  document.getElementById('planDefault').onclick=()=>planReset('default');
  loadPlan().then(renderPlan).catch(()=>{});
}

// Settings sections collapse into <details>; the first one stays open.
function settingsAccordion(){
  const view=document.getElementById('view-settings');
  if(!view||view.dataset.acc) return;
  const wrap=view.querySelector('.wrap')||view;
  [...wrap.children].filter(el=>el.classList&&el.classList.contains('card')).forEach((card,i)=>{
    const h2=card.querySelector('h2');
    const title=h2?h2.textContent.trim():'Section';
    const det=document.createElement('details');
    det.className='acc card';
    det.style.cssText=card.style.cssText;
    det.open=(i===0);
    const summary=document.createElement('summary');
    summary.innerHTML='<span class="acc-t">'+noteEsc(title)+'</span>';
    det.appendChild(summary);
    if(h2) h2.remove();
    [...card.childNodes].forEach(node=>det.appendChild(node));
    card.replaceWith(det);
  });
  view.dataset.acc='1';
}

function showView(v){
  state.view=v;
  ['workflow','capture','shots','notes','projects','home','artifacts','tips','explain','settings'].forEach(x=>{
    $('#view-'+x).classList.toggle('on',x===v);
    $('#tab-'+x).classList.toggle('on',x===v);
  });
  if(v==='home' && phasesCache.length) renderPhases(phasesCache);
  if(v==='workflow') loadWorkflow();
  if(v==='capture') loadCapture();
  if(v==='tips'&&!state.tipsLoaded) loadTips();
  if(v==='explain'){ loadLlmStatus(); loadAskThread(); }
  if(v==='settings'){ settingsAccordion(); loadSettings(); loadKeys(); loadExtension();
    loadWordlists(); planInit(); }
  if(v==='projects') loadProjects();
  if(v==='artifacts'&&state.eng) loadFiles();
  if(v==='notes') notesLoad();
  if(v==='shots'){ shotsInit(); shotsLoad(false); findingsLoad();
    // the Metadata tab opens on the section you left, not always on captures
    let last='captures';
    try{ last=localStorage.getItem('reconx.metasect')||'captures' }catch(e){}
    metaSect(last);
  }
  restorePosition(v);
  // views that render asynchronously are shorter at this point; restore again once the
  // content is there, so the scroll offset is not clamped to the empty page
  setTimeout(()=>restorePosition(v), 300);
  history.replaceState(null,'','#'+(v==='home'?'overview':v));
}
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>showView(b.dataset.view));
if(document.getElementById('noteBody')) noteToolbarInit();

/* ---------------- workflow (rounds) ---------------- */
function wfEsc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
async function loadWorkflow(){
  const root=$('#wfRoot');
  if(!state.eng){
    root.innerHTML='<div class="empty">Pick or create a project to see the workflow.</div>';
    return;
  }
  try{
    renderWorkflow(await api('/api/workflow?eng='+encodeURIComponent(state.eng)));
  }catch(e){
    root.innerHTML='<div class="empty">'+wfEsc(String(e.message||e))+'</div>';
  }
}
// The header wraps on narrow screens, so the sticky sub-bar needs its live height.
function syncHeaderHeight(){
  const h=document.querySelector('header');
  if(h) document.documentElement.style.setProperty('--hh', h.offsetHeight+'px');
}
addEventListener('resize', syncHeaderHeight);
if(document.readyState!=='loading') syncHeaderHeight();
else addEventListener('DOMContentLoaded', syncHeaderHeight);

function wfIsRunning(key){
  const r=state.running||{};
  if(!r.busy) return false;
  if(r.key) return r.key===key;
  return false;
}
// One vocabulary for tool state across both views: what the last run did, or where it
// stands right now. "running" wins over a stale stored state.
const TOOL_STATE_LABEL={ok:'done',empty:'done (empty)',failed:'failed',timeout:'timeout',
  killed:'killed',skipped:'skipped',stopped:'stopped',nofetch:'not fetchable',
  window:'time box reached',capped:'output cap','off-in-plan':'off in plan',
  'needs-key':'needs API key',pending:'pending',missing:'not installed'};
function toolStatePill(t){
  const running=wfIsRunning(t.key);
  const live=liveStateFor(t.key)||liveStateFor(t.name)||'';
  const raw=running?'running':(live||t.state||(t.installed?'pending':'missing'));
  const label=TOOL_STATE_LABEL[raw]||raw;
  const cls={'done':'st-done','done (empty)':'st-done','failed':'st-fail','timeout':'st-fail',
    'killed':'st-fail','not fetchable':'st-fail','skipped':'st-skip','stopped':'st-skip',
    // a time box or an output cap is not a failure: the tool stopped on purpose and the
    // phase kept what it produced
    'time box reached':'st-done','output cap':'st-done','off in plan':'st-off',
    'needs API key':'st-skip','running':'st-run','pending':'st-idle',
    'not installed':'st-miss'}[label]||'st-idle';
  return '<span class="tstate '+cls+'">'+wfEsc(label)+'</span>';
}

function wfToolCard(t){
  const bins=(t.bins||[]).join(' ')||'not installed';
  const running=wfIsRunning(t.key);
  return '<div class="wf-tool'+(t.installed?'':' miss')+(running?' live':'')+'">'
    +'<div class="nm">'+wfEsc(t.key||t.name)+toolStatePill(t)+'</div>'
    +'<div class="ds">'+wfEsc(t.description||t.purpose||'')+'</div>'
    +'<div class="ft"><span class="wf-dot'+(t.installed?'':' off')+'"></span>'+wfEsc(bins)+'</div>'
    +(t.runnable
        ?'<button class="go" '+(running||(state.running||{}).busy?'disabled':'')
          +' title="'+wfEsc(t.recipe
              ? 'run this tool on its own'
              : 'run phase '+(t.phase||'?')+' with only this tool enabled')+'"'
          +' onclick="runTool(\'recon\',\''+wfEsc(t.key)+'\','+(t.phase||0)+')">'
          +(running?'running…':'Run')+'</button>'
        :(t.installed?'<span class="small" style="color:var(--faint)">no binary</span>':''))
    +'</div>';
}
function wfAttackCard(t){
  const state_=t.installed?(t.runnable?'can run':'installed, run by hand'):'not installed';
  const busy = wfIsRunning(t.key);
  return '<div class="wf-tool'+(t.installed?'':' miss')+'">'
    +'<div class="nm">'+wfEsc(t.name)+toolStatePill(t)+'</div>'
    +'<div class="ds">'+wfEsc(t.description)+'</div>'
    +'<div class="ft"><span class="wf-dot'+(t.installed?'':' off')+'"></span>'+wfEsc(state_)+'</div>'
    +(t.recipe?'<code class="small" style="font-size:10.5px;color:var(--faint)">'+wfEsc(t.recipe)+'</code>':'')
    +(t.runnable
        ?'<button class="go" '+(busy||(state.running||{}).busy?'disabled':'')
          +' onclick="runTool(\'attack\',\''+wfEsc(t.key)+'\')">'
          +(busy?'running…':'Run')+'</button>'
        :(t.installed?'<span class="small" style="color:var(--faint)">manual</span>':''))
    +'</div>';
}
async function runTool(kind, key, phase){
  if(!state.eng){toast('pick a project first'); return;}
  const what = kind==='recon' ? 'recon tool' : 'attack tool';
  if(!confirm('Run the '+what+' "'+key+'" now on '+state.eng+'?\n\n'
    +(phase?'It runs inside phase '+phase+' with only this tool enabled.\n\n':'')
    +'Scope is enforced server-side; only one job runs at a time.')) return;
  try{
    const d=await api('/api/tool/run',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({eng:state.eng,tool:key,kind:kind,phase:phase||null})});
    if(!d.ok){toast(d.message||'refused');return}
    toast(key+' started — watch it on the card and in the log');
    setTimeout(loadWorkflow,1200);
  }catch(e){toast(String(e.message||e))}
}

async function installMissing(scope, rounds){
  toast('checking what is missing…');
  try{
    const d=await api('/api/install',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({scope:scope,rounds:rounds||[]})});
    if(d.started){
      toast('installing '+d.started+' tool(s) — the header shows progress');
      setTimeout(()=>{ if(state.eng) loadWorkflow(); }, 2000);
    } else {
      toast(d.message||'nothing to install');
    }
  }catch(e){ toast('install failed: '+(e.message||e)); }
}

function renderWorkflow(d){
  const root=$('#wfRoot');
  const rounds=d.rounds||[], decs=d.decisions||[], attack=d.attack||[];
  if(!rounds.length){root.innerHTML='<div class="empty">No workflow data yet — create a project first.</div>';return}
  const decFor={}; decs.forEach(x=>{decFor[x.after_round]=x});
  let h='<div class="wf-target"><div><div class="lbl">Active scope target</div>'
    +'<div class="dn">'+wfEsc(d.engagement||'—')+'</div></div>'
    +'<span class="badge">'+(d.engagement?'scope enforced':'no target')+'</span>'
    +((state.running||{}).busy
        ?'<span class="wf-live" style="margin-left:14px">▶ '
          +wfEsc((state.running.name||state.running.key||'working'))
          +(state.running.kind?' ('+wfEsc(state.running.kind)+')':'')+'</span>':'')
    +'<div class="wf-btns">'
    +'<button class="install" onclick="installMissing(\'all\',[])" title="install every missing recon and attack tool">Install all missing</button>'
    +'<button class="primary" onclick="runPhase(14)">Run all attack tools</button></div></div>';

  rounds.forEach(r=>{
    const id='why-'+r.key;
    h+='<div class="wf-round" id="wfRound-'+r.round+'"><div class="hd"><h3><span class="rno">ROUND '+r.round+'</span>'
      +wfEsc(r.title)+'</h3>'
      +'<button class="wf-help" onclick="document.getElementById(\''+id+'\').classList.toggle(\'on\')">Help me learn!</button>'
      +((r.missing||0)>0
          ?'<button class="install" style="margin-left:auto" title="install the tools this round needs" '
            +'onclick="installMissing(\'round\',['+r.round+'])">Install missing ('+r.missing+')</button>'
          :'')
      +'</div>'
      +'<div class="wf-why" id="'+id+'">'+wfEsc(r.why)+'</div>'
      +'<div class="wf-tools">'+(r.tools.length?r.tools.map(wfToolCard).join('')
          :'<div class="wf-empty">every tool in this phase is switched off — '
            +'<a href="#" onclick="showView(\'settings\');return false">enable them in Settings → Plan</a></div>')
      +(r.hidden_tools?('<div class="wf-hid">'+r.hidden_tools+' more switched off in Settings → Plan</div>'):'')
      +'</div>'
      +'<div class="wf-count"><div class="cell"><b>'+(r.counter.value||0)+'</b><span>'+wfEsc(r.counter.label)+'</span></div>'
      +'<div class="wf-btns">'
      +'<button class="primary" onclick="runPhase('+r.phase+')">Scan — phase '+r.phase+'</button>'
      +'<button onclick="showView(\'artifacts\')">Results</button></div></div></div>';

    const dec=decFor[r.round];
    if(dec){
      h+='<div class="wf-decision"><h4>DECISION POINT — '+wfEsc(dec.title)+'</h4>'
        +'<p>'+wfEsc(dec.body)+'</p>'
        +'<div class="wf-count" style="border:0;padding:0;justify-content:center">'
        +'<div class="cell"><b>'+(dec.value||0)+'</b><span>'+wfEsc(dec.label)+'</span></div></div></div>';
    }
  });

  attack.forEach(sec=>{
    const miss=(sec.tools||[]).filter(t=>!t.installed).length;
    h+='<div class="wf-sec">Attack tools — '+wfEsc(sec.title)
      +(miss?'<button class="install" style="margin-left:10px" '
           +'onclick="installMissing(\'attack\',[])">Install missing ('+miss+')</button>':'')
      +'</div>'
      +'<div class="wf-round"><div class="wf-tools">'+sec.tools.map(wfAttackCard).join('')+'</div></div>';
  });
  root.innerHTML=h;
}

/* ---------------- stats ---------------- */
// [source, key, label, tone, tooltip] — "lines" counts an artifact, "rows" counts the
// parsed table the Metadata tab shows. The tooltip says which, so the two can never
// disagree silently: they are different measurements and now say so.
const STAT_DEFS=[
  ['lines','subs_all.txt','Subdomains','','lines in subs_all.txt'],
  ['lines','alive.txt','Live hosts','','lines in alive.txt'],
  ['lines','urls_all.txt','URLs','','lines in urls_all.txt'],
  ['rows','params','Parameters','','rows in Metadata → Parameters'],
  ['rows','secrets','Secrets','warn','rows in Metadata → Secrets'],
  ['lines','takeover_candidates.txt','Takeover candidates','warn',
   'candidate CNAMEs in takeover_candidates.txt'],
  ['lines','nuclei.txt','Scanner hits','hot','lines in nuclei.txt'],
];
function statValue(src,key){
  if(src==='rows'){ const f=state.findings||{}; return f[key]||0; }
  const c=state.counts||{}; return c[key]||0;
}
function renderStats(){
  $('#stats').innerHTML=STAT_DEFS.map(([src,key,label,cls,tip])=>{
    const n=statValue(src,key);
    return `<div class="stat ${n?cls:'zero'}" title="${esc(tip)}"><div class="n">${n.toLocaleString()}</div>
      <div class="l">${label}</div></div>`;
  }).join('');
}

/* ---------------- phases ---------------- */
// Why a tool did not deliver, in the phase card: the run stores one line per tool with
// the state the runner decided (not installed / timeout / killed / exit code + stderr).
function failBlock(st){
  const fails=(st&&st.tool_failures)||[];
  // Phase notes explain the things that never produced a tool event at all
  // ("subfinder missing — passive coverage relies on crt.sh only").
  const notes=((st&&st.notes)||[]).filter(n=>n&&!/^phase failed/.test(n));
  if(!fails.length&&!notes.length) return '';
  const shown=fails.slice(0,4), nshown=notes.slice(0,2);
  let h='<div class="fails">';
  if(fails.length){
    h+='<div class="fails-hd">'+fails.length+' tool'+(fails.length>1?'s':'')+' did not deliver</div>';
    h+=shown.map(f=>'<div class="fail-row" title="'+esc(f.reason||'')+'">'
        +'<span class="t">'+esc(f.tool)+'</span>'
        +'<span class="r">'+esc(f.reason||f.state||'')+'</span></div>').join('');
    if(fails.length>shown.length) h+='<div class="fail-more">+'+(fails.length-shown.length)+' more</div>';
  }
  if(nshown.length){
    h+='<div class="notes-hd"'+(fails.length?' style="margin-top:7px"':'')+'>why</div>';
    h+=nshown.map(n=>'<div class="note-row" title="'+esc(n)+'">'+esc(n)+'</div>').join('');
  }
  return h+'</div>';
}

// Compact per-tool state line for the Overview card: the same words the Workflow cards
// use, so "done / skipped / failed" mean one thing in both views.
function toolStatesRow(st,planned){
  const states=(st&&st.tool_states)||{};
  const names=(planned&&planned.length)?planned:Object.keys(states);
  if(!names.length) return '';
  return '<div class="tstates">'+names.slice(0,10).map(name=>{
    const raw=(liveStateFor(name)||states[name]||'pending');
    const label=TOOL_STATE_LABEL[raw]||raw;
    const cls={'done':'st-done','done (empty)':'st-done','failed':'st-fail','timeout':'st-fail',
      'killed':'st-fail','not fetchable':'st-fail','skipped':'st-skip','stopped':'st-skip'}[label]||'st-idle';
    return '<span class="tchip '+cls+'">'+esc(name)+' · '+esc(label)+'</span>';
  }).join('')+(names.length>10?'<span class="tchip st-idle">+'+(names.length-10)+' more</span>':'')
    +'</div>';
}

// ------------------------------------------------------------------ metadata (screenshots)
const shotsState={rows:[],offset:0,limit:120,total:0,current:null,cats:{},cls:''};
function shotImg(name,stamp){
  const base=(BASE||'').replace(/\/$/,'');
  return base+'/api/shot?eng='+encodeURIComponent(state.eng)+
    '&name='+encodeURIComponent(name)+(stamp?'&v='+encodeURIComponent(stamp):'')+
    (TOKEN?'&token='+encodeURIComponent(TOKEN):'');
}
function shotClass(s){ return s>=200&&s<300?'s2':s>=300&&s<400?'s3':s>=400&&s<500?'s4':s>=500?'s5':''; }
function shotsRenderCats(){
  const box=document.getElementById('shotsCats');
  const cats=shotsState.cats||{};
  const order=['2xx','3xx','4xx','5xx','failed','other'];
  const total=Object.values(cats).reduce((a,b)=>a+b,0);
  box.innerHTML=[['','all',total],...order.filter(k=>cats[k]).map(k=>[k,k,cats[k]])]
    .map(([key,label,n])=>`<button class="catchip${shotsState.cls===key?' on':''}"
       data-cat="${esc(key)}">${esc(label)} <b>${n}</b></button>`).join('');
  box.querySelectorAll('[data-cat]').forEach(b=>b.onclick=()=>{
    shotsState.cls=b.dataset.cat||''; shotsLoad(false);
  });
  const del=document.getElementById('shotsCatDel');
  if(del){
    const n=shotsState.total||0;
    del.style.display=shotsState.cls?'inline-flex':'none';
    del.textContent=`Delete all ${n} in ${shotsState.cls}`;
    del.disabled=!n;
    del.onclick=()=>shotDeleteCategory();
  }
}
async function shotDeleteCategory(){
  const cls=shotsState.cls; if(!cls) return;
  const n=shotsState.total||0; if(!n) return;
  const typed=prompt(`Delete all ${n} capture(s) in ${cls}?\n\n`
    +`This removes the image files and their gowitness rows. It cannot be undone.\n\n`
    +`Type ${cls} to confirm:`);
  if(typed===null) return;
  if(typed.trim().toLowerCase()!==cls) return toast('not deleted — confirmation did not match','err');
  const q=document.getElementById('shotsQ').value.trim();
  const r=await api('/api/shot/delete',{method:'POST',body:JSON.stringify({
    eng:state.eng, class:cls, q, failed:document.getElementById('shotsFailed').checked?1:0})});
  if(!r||!r.ok) return toast((r&&r.message)||'delete failed','err');
  toast(r.message||'deleted','ok');
  document.getElementById('shotsDetail').innerHTML='';
  shotsState.current=null;
  shotsLoad(false);
}
async function shotDelete(name, ev){
  if(ev) ev.stopPropagation();
  if(!confirm('Delete this capture?\n\n'+name+'\n\nThe image file and its gowitness row are removed.')) return;
  const r=await api('/api/shot/delete',{method:'POST',body:JSON.stringify({eng:state.eng,name})});
  if(!r||!r.ok) return toast((r&&r.message)||'delete failed','err');
  toast('capture deleted','ok');
  document.getElementById('shotsDetail').innerHTML='<div class="small" style="color:var(--faint)">Pick a capture to see its metadata.</div>';
  shotsState.current=null; shotsLoad(false);
}

/* ---- Metadata sections: captures (above) plus parameters, secrets, other ------ */
const findState={params:[],paramCats:{},paramFilter:'',secrets:[],secretCats:{},secretFilter:'',
  other:[],sect:'captures',loaded:false,loadedFor:'',error:''};
// One load per engagement, and a failure says why instead of leaving three zeros on screen.
async function findingsLoad(force){
  if(!state.eng) return;                 // the first state poll sets it; then this runs
  if(!force && findState.loadedFor===state.eng && !findState.error) return;
  const who=state.eng;                       // a late reply for a project you left is noise
  let d;
  try{ d=await api('/api/findings?eng='+encodeURIComponent(who)); }
  catch(e){
    if(state.eng!==who) return;
    findStateError((e&&e.message)||String(e)||'request failed'); return;
  }
  if(state.eng!==who) return;
  if(!d||!d.ok){
    findStateError((d&&(d.message||d.error))||'the server returned no data'); return;
  }
  findState.error=''; findState.loadedFor=state.eng; findState.loaded=true;
  try{ findState.countsAtLoad=JSON.stringify(state.counts||{}); }catch(e){}
  findState.params=d.params||[]; findState.paramCats=d.param_categories||{};
  findState.secrets=d.secrets||[]; findState.secretCats=d.secret_categories||{};
  findState.other=d.other||[];
  findState.counts=d.counts||{};
  findingsRender();
}
function findingCats(box,cats,current,onPick){
  const order=Object.keys(cats);
  box.innerHTML=[['','all',Object.values(cats).reduce((a,b)=>a+b,0)],
    ...order.map(k=>[k,k,cats[k]])]
    .map(([k,l,n])=>`<button class="catchip${current===k?' on':''}" data-cat="${esc(k)}">${esc(l)} <b>${n}</b></button>`).join('');
  box.querySelectorAll('[data-cat]').forEach(b=>b.onclick=()=>onPick(b.dataset.cat||''));
}
// A failed load must not leave the previous project's rows on screen looking current.
function findStateError(message){
  findState.error=message||'request failed';
  findState.params=[]; findState.secrets=[]; findState.other=[];
  findState.paramCats={}; findState.secretCats={};
  findingsRender();
}
function findingsErrorRow(cols,fallback){
  if(!findState.error) return null;
  return `<tr><td colspan="${cols}" class="small" style="color:var(--warn)">
    could not load metadata — ${esc(findState.error)}
    <button class="btn xs" id="findRetry" style="margin-left:8px">Retry</button></td></tr>`;
}
function findingsRender(){
  const errRow=(cols,empty)=>findingsErrorRow(cols)||empty;
  const c=findState.counts||{};
  const chip=(id,n)=>document.getElementById(id).textContent=findState.error?'—':(n||0);
  chip('cntParams',c.params); chip('cntSecrets',c.secrets); chip('cntOther',c.other);
  if(findState.error) setTimeout(()=>{
    const b=document.getElementById('findRetry');
    if(b) b.onclick=()=>{findState.loadedFor='';findingsLoad(true);};
  },0);
  // parameters
  const pq=findState.paramFilter.toLowerCase();
  const prows=findState.params.filter(r=>!pq||
    (r.url+' '+r.names.join(' ')).toLowerCase().includes(pq));
  findingCats(document.getElementById('paramCats'),findState.paramCats,
    findState.paramHost||'',(v)=>{findState.paramHost=v;findingsRender();});
  document.getElementById('paramTable').innerHTML=
    '<thead><tr><th>Endpoint</th><th>Parameters</th><th>Found by</th></tr></thead><tbody>'+
    (prows.length?prows.slice(0,400).map(r=>`<tr><td class="mono">${esc(r.url)}</td>
      <td>${r.names.map(n=>`<span class="chip-s">${esc(n)}</span>`).join(' ')||'—'}</td>
      <td class="small">${esc((r.sources||[]).join(', '))}</td></tr>`).join('')
     :errRow(3,'<tr><td colspan="3" class="small" style="color:var(--faint)">no parameterised endpoints yet — run phase 4</td></tr>'))+
    '</tbody>';
  // secrets
  const sq=findState.secretFilter.toLowerCase();
  const srows=findState.secrets.filter(r=>!sq||
    (r.rule+' '+r.source+' '+r.value).toLowerCase().includes(sq));
  findingCats(document.getElementById('secretCats'),findState.secretCats,
    findState.secretRule||'',(v)=>{findState.secretRule=v;findingsRender();});
  document.getElementById('secretTable').innerHTML=
    '<thead><tr><th>Rule</th><th>Source</th><th>Value</th><th>Severity</th></tr></thead><tbody>'+
    (srows.length?srows.slice(0,400).map(r=>`<tr><td>${esc(r.rule)}</td>
      <td class="mono small">${esc(r.source)}</td><td class="mono">${esc(r.value)}</td>
      <td><span class="chip-s ${r.severity==='critical'?'s5':r.severity==='high'?'s4':''}">${esc(r.severity)}</span></td></tr>`).join('')
     :errRow(4,'<tr><td colspan="4" class="small" style="color:var(--faint)">no secrets found yet — run phase 5</td></tr>'))+
    '</tbody>';
  // other
  document.getElementById('otherTable').innerHTML=
    '<thead><tr><th>Artifact</th><th>What it is</th><th>Phase</th><th>Lines</th><th>Size</th></tr></thead><tbody>'+
    (findState.other.length?findState.other.map(r=>`<tr class="art-row" data-art="${esc(r.artifact)}"
        title="open ${esc(r.artifact)} in Artifacts">
      <td class="mono art-link">${r.relevant?'<span class="star">★</span> ':''}${esc(r.artifact)}</td>
      <td class="small">${esc(r.note)}</td><td>${r.phase??'—'}</td>
      <td>${(r.lines||0).toLocaleString()}</td><td class="small">${sizeFmt(r.bytes)}</td></tr>`).join('')
     :errRow(5,'<tr><td colspan="5" class="small" style="color:var(--faint)">nothing yet — run a phase</td></tr>'))+
    '</tbody>';
}
document.addEventListener('click',e=>{
  const row=e.target.closest&&e.target.closest('[data-art]');
  if(row) gotoArtifact(row.dataset.art);
});
/* Metadata → the artifact it names, opened in the Artifacts view */
async function gotoArtifact(name){
  if(!name) return;
  showView('artifacts');
  try{location.hash='artifacts'}catch(e){}
  if(!state.arts.some(a=>a.name===name)){
    try{ await loadArtifacts(); }catch(e){}
  }
  await preview(name);
  document.querySelectorAll('#files .file').forEach(
    f=>f.classList.toggle('sel', f.dataset.f===name));
  const row=[...document.querySelectorAll('#files .file')].find(f=>f.dataset.f===name);
  if(row){
    row.scrollIntoView({block:'center',behavior:'smooth'});
    row.classList.add('flash');
    setTimeout(()=>row.classList.remove('flash'),1700);
  } else {
    toast(name+' is not in this project any more','err');
  }
}
function sizeFmt(b){b=b||0;const u=['B','KB','MB','GB'];let i=0;while(b>=1024&&i<u.length-1){b/=1024;i++;}
  return (i?b.toFixed(1):b)+' '+u[i];}
function metaSect(which){
  findState.sect=which;
  try{localStorage.setItem('reconx.metasect',which)}catch(e){}
  savePosition('shots',window.scrollY);
  document.querySelectorAll('#metaSect button').forEach(b=>b.classList.toggle('on',b.dataset.sect===which));
  for(const [sect,id] of [['captures','sectCaptures'],['params','sectParams'],
                          ['secrets','sectSecrets'],['other','sectOther'],
                          ['session','sectSession']]){
    const el=document.getElementById(id);
    if(el) el.style.display = sect===which?'':'none';
  }
  if(which==='session') sessLoad();
  if(which!=='captures'&&which!=='session') findingsLoad();
}
document.querySelectorAll('#metaSect button').forEach(b=>b.onclick=()=>metaSect(b.dataset.sect));
const _pq=document.getElementById('paramQ');
if(_pq) _pq.oninput=()=>{findState.paramFilter=_pq.value;findingsRender();};
const _sq=document.getElementById('secretQ');
if(_sq) _sq.oninput=()=>{findState.secretFilter=_sq.value;findingsRender();};



async function filtersLoad(){
  if(!state.eng) return;
  const d=await api('/api/filters?eng='+encodeURIComponent(state.eng));
  if(!d||!d.ok) return;
  const box=document.getElementById('filterValue');
  if(box&&!box.dataset.touched) box.value=(d.patterns||[]).join(', ');
  const hint=document.getElementById('filterHint');
  if(hint) hint.textContent=d.patterns&&d.patterns.length
    ?(d.summary+' — excluded entries never reach a tool')
    :'No exclusions. Wildcards are matched against host, URL and path.';
}
document.getElementById('filterSave')?.addEventListener('click',async()=>{
  if(!state.eng){toast('pick a project first');return}
  const raw=document.getElementById('filterValue').value;
  const d=await api('/api/filters',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({eng:state.eng,patterns:raw})});
  if(!d||!d.ok){toast((d&&d.message)||'could not save');return}
  document.getElementById('filterValue').dataset.touched='1';
  toast(d.patterns.length?('Excluding '+d.patterns.length+' pattern(s)'):'Exclusions cleared');
  filtersLoad();
});
const _fb=document.getElementById('filterValue');
if(_fb) _fb.addEventListener('input',()=>{_fb.dataset.touched='1'});

async function sessLoad(){
  if(!state.eng) return;
  const d=await api('/api/session?eng='+encodeURIComponent(state.eng));
  if(!d||!d.ok) return;
  const badge=document.getElementById('cntSession');
  if(badge) badge.textContent=d.active?'on':'off';
  const c=document.getElementById('sessCookieNow');
  if(c) c.textContent=d.cookies?('saved: '+d.cookies):'no cookie saved';
  const h=document.getElementById('sessHeadersNow');
  if(h) h.textContent=d.header_names&&d.header_names.length
    ?('saved: '+d.header_names.join(', ')):'no headers saved';
  const ua=document.getElementById('sessUA');
  if(ua&&!ua.dataset.touched) ua.value=d.user_agent||'';
}
document.getElementById('sessSave')?.addEventListener('click',async()=>{
  const hint=document.getElementById('sessHint');
  if(!state.eng){hint.textContent='pick a project first';return}
  const cookies=document.getElementById('sessCookie').value.trim();
  const headers=document.getElementById('sessHeaders').value.split('\n').filter(Boolean);
  const user_agent=document.getElementById('sessUA').value.trim();
  if(!cookies&&!headers.length&&!user_agent){hint.textContent='nothing to save';return}
  const d=await api('/api/session',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({eng:state.eng,cookies,headers,user_agent})});
  if(!d||!d.ok){hint.textContent=(d&&d.message)||'could not save';return}
  document.getElementById('sessCookie').value='';
  document.getElementById('sessHeaders').value='';
  hint.textContent='saved — later phases will scan signed in';
  sessLoad();
});
document.getElementById('sessClear')?.addEventListener('click',async()=>{
  if(!confirm('Clear this project\'s session? Scans go back to anonymous.')) return;
  await api('/api/session',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({eng:state.eng,clear:true})});
  document.getElementById('sessHint').textContent='cleared';
  sessLoad();
});
const _ua=document.getElementById('sessUA');
if(_ua) _ua.addEventListener('input',()=>{_ua.dataset.touched='1'});

async function shotsLoad(more){
  if(!state.eng){document.getElementById('shotsGrid').innerHTML='<div class="small">no engagement selected</div>';return;}
  if(!more){ shotsState.offset=0; shotsState.rows=[]; }
  const q=encodeURIComponent(document.getElementById('shotsQ').value||'');
  const failed=document.getElementById('shotsFailed').checked?'&failed=1':'';
  const cls=shotsState.cls?'&class='+encodeURIComponent(shotsState.cls):'';
  const d=await api(`/api/shots?eng=${encodeURIComponent(state.eng)}&q=${q}&limit=${shotsState.limit}&offset=${shotsState.offset}${failed}${cls}`);
  if(!d||!d.ok){document.getElementById('shotsGrid').innerHTML='<div class="small">screenshots unavailable</div>';return;}
  shotsState.total=d.total; shotsState.cats=d.categories||{};
  shotsState.rows=shotsState.rows.concat(d.shots||[]);
  shotsRenderCats();
  shotsState.offset=shotsState.rows.length;
  document.getElementById('shotsSub').textContent=
    `${d.total} of ${d.all} captures · ${d.captured} with an image · ${d.failed} failed`+
    (d.db?'':' · no gowitness DB yet');
  shotsRender();
}
function shotsRender(){
  const grid=document.getElementById('shotsGrid');
  const rows=shotsState.rows;
  if(!rows.length){grid.innerHTML='<div class="small" style="color:var(--faint)">No captures yet — run phase 5 with gowitness.</div>';return;}
  grid.innerHTML=rows.map((s,i)=>`
    <div class="shot${shotsState.current===s.name?' on':''}" data-shot="${i}">
      <div class="thumb">${s.image
        ? `<img loading="lazy" src="${shotImg(s.name, s.probed_at||s.bytes)}" alt="">`
        : `<div class="none">no image<br>${esc(s.failed_reason||'capture failed')}</div>`}</div>
      <div class="meta">
        <div class="u" title="${esc(s.url)}">${esc(s.url.replace(/^https?:\/\//,''))}</div>
        <div class="t2">${esc(s.title||'')}</div>
        <div class="ft">
          ${s.status!=null?`<span class="chip-s ${shotClass(s.status)}">${s.status}</span>`:''}
          <span class="chip-s">${esc(s.class||'')}</span>
          ${s.tech.slice(0,2).map(t=>`<span class="chip-s">${esc(t)}</span>`).join('')}
          <button class="del" data-del="${esc(s.name)}" title="Delete this capture">✕</button>
        </div>
      </div>
    </div>`).join('')
    + (shotsState.rows.length<shotsState.total
        ? '<button id="shotsMore" class="ghost">Load '+Math.min(shotsState.limit,shotsState.total-shotsState.rows.length)+' more</button>':'');
  grid.querySelectorAll('[data-shot]').forEach(el=>el.onclick=()=>shotOpen(rows[+el.dataset.shot]));
  grid.querySelectorAll('[data-del]').forEach(el=>el.onclick=(ev)=>shotDelete(el.dataset.del,ev));
  const more=document.getElementById('shotsMore');
  if(more) more.onclick=()=>shotsLoad(true);
}
function shotOpen(s){
  shotsState.current=s.name;
  shotsRender();
  const bits=[
    ['url',s.final_url||s.url],['status',s.status!=null?String(s.status):'—'],
    ['title',s.title||'—'],['protocol',s.protocol||'—'],
    ['size',s.bytes?(s.bytes<1024?s.bytes+' B':Math.round(s.bytes/1024)+' KB'):'—'],
    ['tech',(s.tech||[]).join(', ')||'—'],['probed',s.probed_at||'—'],
    ['file',s.name],['note',s.failed?(s.failed_reason||'capture failed'):''],
  ].filter(([,v])=>v);
  document.getElementById('shotsDetail').innerHTML=
    (s.image?`<img src="${shotImg(s.name, s.probed_at||s.bytes)}" alt="">`:'<div class="small" style="color:var(--danger)">no image captured</div>')
    +'<dl>'+bits.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')+'</dl>'
    +`<div class="row" style="margin-top:10px"><button class="danger sm" id="shotDelBtn">Delete capture</button></div>`;
  const del=document.getElementById('shotDelBtn');
  if(del) del.onclick=()=>shotDelete(s.name);
}
function shotsInit(){
  const q=document.getElementById('shotsQ');
  if(!q||q.dataset.init) return;
  q.dataset.init='1';
  let timer=null;
  q.addEventListener('input',()=>{clearTimeout(timer);timer=setTimeout(()=>shotsLoad(false),250);});
  document.getElementById('shotsFailed').addEventListener('change',()=>shotsLoad(false));
  document.getElementById('shotsReload').onclick=()=>shotsLoad(false);
}

// ------------------------------------------------------------------ notes
const notesState={list:[],current:null,dirty:false,timer:null,savedAt:''};
const TEMPLATE_SEED={};
// From an Overview card straight into a note that already knows its phase.
async function noteForPhase(n){
  if(!state.eng) return toast('select an engagement first','err');
  const p=phasesCache.find(x=>x.id===n)||{};
  const title='Phase '+n+(p.name?' — '+p.name:'');
  const body='# '+title+'\n\n## Observations\n\n- \n\n## Follow-ups\n\n- [ ] \n';
  const r=await api('/api/notes/save',{method:'POST',body:JSON.stringify({
    eng:state.eng,title:title,body:body,phase:String(n),tags:['phase-'+n]})});
  if(!r||!r.ok) return toast((r&&r.message)||'could not create note','err');
  toast('note created for phase '+n,'ok');
  showView('notes');
  await notesLoad(r.note.id);
}
function noteEsc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function noteStamp(iso){
  if(!iso) return '—';
  const d=new Date(iso);
  if(isNaN(d)) return iso;
  const today=new Date();
  const same=d.toDateString()===today.toDateString();
  return same?d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}):d.toLocaleDateString();
}
async function notesLoad(select){
  if(!state.eng){document.getElementById('noteList').innerHTML='<div class="note-item"><div class="p">no engagement selected</div></div>';return;}
  const r=await api('/api/notes?eng='+encodeURIComponent(state.eng));
  if(!r||!r.ok){document.getElementById('noteList').innerHTML='<div class="note-item"><div class="p">'+(r&&r.message?noteEsc(r.message):'notes unavailable')+'</div></div>';return;}
  notesState.list=r.notes||[];
  const sel=document.getElementById('noteTemplate');
  const templates=r.templates||{};
  Object.keys(templates).forEach(name=>{TEMPLATE_SEED[name]=templates[name];});
  if(sel.options.length<=1){
    Object.keys(templates).forEach(name=>{const o=document.createElement('option');o.value=name;o.textContent=name;sel.appendChild(o);});
  }
  notesRenderList();
  const wanted=select||notesState.current&&notesState.current.id;
  if(wanted && notesState.list.some(n=>n.id===wanted)) noteOpen(wanted);
  else if(notesState.list.length) noteOpen(notesState.list[0].id,true);
  else noteBlank();
}
function notesRenderList(){
  const q=(document.getElementById('noteSearch').value||'').toLowerCase();
  const rows=notesState.list.filter(n=>!q||(n.title+' '+n.preview+' '+(n.tags||[]).join(' ')).toLowerCase().includes(q));
  const box=document.getElementById('noteList');
  if(!rows.length){box.innerHTML='<div class="note-item"><div class="p">'+(q?'no note matches “'+noteEsc(q)+'”':'no notes yet — press + New')+'</div></div>';return;}
  box.innerHTML=rows.map(n=>'<div class="note-item'+(notesState.current&&notesState.current.id===n.id?' on':'')+'" data-note="'+noteEsc(n.id)+'">'
    +'<div class="t">'+(n.phase?'<span class="ph">P'+noteEsc(n.phase)+'</span>':'')+noteEsc(n.title||n.id)+'</div>'
    +'<div class="p">'+noteEsc(n.preview||'empty')+'</div>'
    +'<div class="d">'+noteStamp(n.updated)+' · '+Math.max(1,Math.round((n.bytes||0)/1024))+' KB</div></div>').join('');
  box.querySelectorAll('[data-note]').forEach(el=>el.onclick=()=>noteOpen(el.dataset.note));
}
async function noteOpen(id,quiet){
  if(notesState.dirty && !quiet && !confirm('Discard unsaved changes?')) return;
  const r=await api('/api/notes/get?eng='+encodeURIComponent(state.eng)+'&id='+encodeURIComponent(id));
  if(!r||!r.ok) return toast(r&&r.message||'could not open note','err');
  notesState.current=r.note; notesState.dirty=false;
  document.getElementById('noteTitle').value=r.note.title||'';
  document.getElementById('noteBody').value=r.note.body||'';
  document.getElementById('noteTags').textContent=(r.note.tags||[]).join(' · ');
  document.getElementById('noteSaved').textContent='saved '+noteStamp(r.note.updated);
  notesRenderList(); notePreview(); noteCount();
}
function noteBlank(){
  notesState.current={id:null,title:'',body:'',tags:[]}; notesState.dirty=false;
  document.getElementById('noteTitle').value='';
  document.getElementById('noteBody').value='';
  document.getElementById('noteTags').textContent='';
  document.getElementById('noteSaved').textContent='new note — starts saving when you type';
  notePreview(); noteCount(); notesRenderList();
}
let previewTimer=null;
function notePreview(){
  clearTimeout(previewTimer);
  previewTimer=setTimeout(async()=>{
    const body=document.getElementById('noteBody').value;
    const r=await api('/api/notes/preview',{method:'POST',body:JSON.stringify({body})});
    document.getElementById('notePreview').innerHTML=r&&r.ok?r.html:'<p class="md-blocked">preview unavailable</p>';
  },220);
}
function noteCount(){
  const body=document.getElementById('noteBody').value;
  const words=body.trim()?body.trim().split(/\s+/).length:0;
  document.getElementById('noteCount').textContent=words+' word'+(words===1?'':'s')+' · '+body.length+' chars';
}
function noteDirty(){
  notesState.dirty=true;
  document.getElementById('noteSaved').textContent='unsaved…';
  clearTimeout(notesState.timer);
  notesState.timer=setTimeout(noteSave,900);
}
async function noteSave(){
  if(!state.eng) return toast('select an engagement first','err');
  const title=document.getElementById('noteTitle').value.trim();
  const body=document.getElementById('noteBody').value;
  if(!notesState.current) notesState.current={id:null};
  if(!notesState.current.id && !title && !body.trim()) return;
  const r=await api('/api/notes/save',{method:'POST',body:JSON.stringify({
    eng:state.eng,id:notesState.current.id,title,body,
    tags:notesState.current.tags||[]})});
  if(!r||!r.ok) return toast((r&&r.message)||'save failed','err');
  notesState.current=r.note; notesState.dirty=false; notesState.savedAt=r.note.updated;
  document.getElementById('noteSaved').textContent='saved '+noteStamp(r.note.updated);
  document.getElementById('noteTags').textContent=(r.note.tags||[]).join(' · ');
  await notesRefreshList();
}
async function notesRefreshList(){
  const r=await api('/api/notes?eng='+encodeURIComponent(state.eng));
  if(r&&r.ok){notesState.list=r.notes||[];notesRenderList();}
}
function noteInsert(kind){
  const ta=document.getElementById('noteBody');
  const s=ta.selectionStart,e=ta.selectionEnd,sel=ta.value.slice(s,e);
  const wrap=(a,b)=>a+(sel||'text')+b;
  let out=sel;
  switch(kind){
    case 'bold': out=wrap('**','**'); break;
    case 'italic': out=wrap('*','*'); break;
    case 'code': out=wrap('`','`'); break;
    case 'h2': out='\n## '+(sel||'Heading')+'\n'; break;
    case 'list': out='\n- '+(sel||'item')+'\n'; break;
    case 'task': out='\n- [ ] '+(sel||'todo')+'\n'; break;
    case 'link': out='['+(sel||'label')+'](https://)'; break;
    case 'codeblock': out='\n```\n'+(sel||'')+'\n```\n'; break;
  }
  ta.value=ta.value.slice(0,s)+out+ta.value.slice(e);
  ta.focus(); ta.setSelectionRange(s+out.length,s+out.length);
  noteDirty(); notePreview(); noteCount();
}
function noteToolbarInit(){
  document.querySelectorAll('[data-md]').forEach(b=>b.onclick=()=>noteInsert(b.dataset.md));
  const ta=document.getElementById('noteBody');
  ['input'].forEach(ev=>ta.addEventListener(ev,()=>{noteDirty();notePreview();noteCount();}));
  document.getElementById('noteTitle').addEventListener('input',noteDirty);
  document.getElementById('noteSearch').addEventListener('input',notesRenderList);
  document.getElementById('noteNew').onclick=async()=>{
    const tpl=document.getElementById('noteTemplate').value;
    const seed=tpl&&tpl!=='blank'?TEMPLATE_SEED[tpl]:'';
    notesState.current=null; noteBlank();
    if(seed){document.getElementById('noteBody').value=seed; noteDirty(); notePreview(); noteCount();}
    document.getElementById('noteTitle').focus();
  };
  document.getElementById('noteTemplate').onchange=e=>{
    const seed=TEMPLATE_SEED[e.target.value]||'';
    if(!seed) return;
    const ta=document.getElementById('noteBody');
    const cur=ta.value;
    ta.value=(cur.trim()?'':seed);
    if(cur.trim() && !confirm('Replace the current text with the '+e.target.value+' template?')) {ta.value=cur; e.target.value=''; return;}
    ta.value=seed; noteDirty(); notePreview(); noteCount(); e.target.value='';
  };
  document.getElementById('noteDelete').onclick=async()=>{
    if(!notesState.current||!notesState.current.id) return noteBlank();
    if(!confirm('Delete “'+(notesState.current.title||notesState.current.id)+'”?')) return;
    const r=await api('/api/notes/delete',{method:'POST',body:JSON.stringify({eng:state.eng,id:notesState.current.id})});
    if(!r||!r.ok) return toast((r&&r.message)||'delete failed','err');
    toast('note deleted','ok'); notesState.current=null; await notesLoad();
  };
  document.getElementById('noteExport').onclick=()=>{
    const id=notesState.current&&notesState.current.id;
    if(!id) return toast('save the note first','err');
    window.open('/api/notes/export?eng='+encodeURIComponent(state.eng)+'&id='+encodeURIComponent(id),'_blank');
  };
  addEventListener('keydown',e=>{
    if((e.metaKey||e.ctrlKey)&&e.key==='s' && state.view==='notes'){e.preventDefault();noteSave();}
  });
  addEventListener('beforeunload',e=>{if(notesState.dirty){e.preventDefault();e.returnValue='';}});
}


function renderPhases(phases){
  $('#phases').innerHTML=phases.map(p=>{
    const st=state.statuses[String(p.id)]||{};
    const status=st.status||'pending';
    const count=(st.counts&&st.counts.count)||0;
    const gated=p.active;
    // Same vocabulary as the Workflow view: a phase is the unit that runs, the round is
    // the name the workflow gives it. Phases are labelled by round so the two views agree.
    const rounds=p.rounds||[];
    const label=rounds.length?rounds.map(r=>'ROUND '+r.round).join(' · '):'PHASE '+p.id;
    const title=rounds.length?rounds[0].title:p.name;
    const extra=rounds.length>1
      ?'<span class="rounds-note" title="'+esc(rounds.map(r=>'Round '+r.round).join(', '))+'">'
        +'+'+(rounds.length-1)+' round'+(rounds.length>2?'s':'')+'</span>':'';
    return `<div class="phase ${gated?'gated':''}" id="phase-${p.id}">
      <div class="top"><span class="rno-chip">${esc(label)}</span>${extra}</div>
      <div class="name">${esc(title)}</div>
      <div class="desc">${esc(p.name)}${p.desc?' — '+esc(p.desc):''}</div>
      ${toolStatesRow(st,p.tools)}
      ${failBlock(st)}
      <div class="foot">
        <button data-run="${p.id}" class="${gated?'warn':''}">${status==='done'?'Re-run':'Run'}</button>
        ${rounds.length?`<button class="ghost" data-round="${rounds[0].round}">Round ${rounds[0].round}</button>`:''}
        <button class="ghost" data-note-phase="${p.id}" title="Write a note about this phase">Note</button>
        ${st.more_hosts?`<button class="ghost deep-more" data-deep="${p.id}"
           title="Re-run with --deep: cap ${st.deep_cap||40} hosts">Scan ${st.more_hosts} more</button>`:''}
        ${gated?'<span class="small" title="needs Active">target traffic</span>':''}
        <span class="meta"><span class="status ${status}"><span class="dot"></span>${status}</span>
        ${count?`<span>${count.toLocaleString()}</span>`:''}
        ${st.elapsed_s?`<span title="duration">${st.elapsed_s}s</span>`:''}</span>
      </div></div>`;
  }).join('');
  document.querySelectorAll('[data-run]').forEach(b=>b.onclick=()=>runPhase(+b.dataset.run));
  document.querySelectorAll('[data-note-phase]').forEach(b=>b.onclick=()=>noteForPhase(+b.dataset.notePhase));
  document.querySelectorAll('[data-deep]').forEach(b=>b.onclick=()=>{
    if(!confirm('Deep re-run of phase '+b.dataset.deep+': scan the remaining hosts too. Continue?')) return;
    runPhases([+b.dataset.deep], true, true);
  });
  document.querySelectorAll('[data-round]').forEach(b=>b.onclick=()=>{
    showView('workflow');
    setTimeout(()=>{const el=document.getElementById('wfRound-'+b.dataset.round); if(el) el.scrollIntoView({behavior:'smooth',block:'center'});},400);
  });
  const done=Object.values(state.statuses).filter(s=>s.status==='done').length;
  $('#phaseSummary').textContent=`${done} / ${phases.length} complete`;
}

/* ---------------- run ---------------- */
async function runPhases(list,allowActive,deep){
  if(!state.eng){toast('Create an engagement first: reconx init -d example.com');return}
  try{
    const d=await api('/api/run',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({eng:state.eng,phases:list,allow_active:!!allowActive,active:!!allowActive,
        deep:deep||($('#deep')?$('#deep').checked:false)})});
    if(!d.ok) toast(d.message||'run refused'); else toast('Run started');
  }catch(e){toast(String(e.message||e))}
}
function runPhase(n){
  const gated=!!(phasesCache.find(p=>p.id===n)||{}).active;
  if(gated && !confirm('Phase '+n+' sends bruteforce/scan traffic to the target. Continue?')) return;
  runPhases([n],gated);
}
// both run sets come from the phase table, so they cannot drift from what exists
const passiveIds=()=>phasesCache.filter(p=>!p.active).map(p=>p.id);
const activeIds=()=>phasesCache.filter(p=>p.active).map(p=>p.id);
$('#btn-recon').onclick=()=>runPhases(passiveIds(),false);
$('#btn-stop').onclick=async()=>{
  if(!confirm('Stop the running phase? The current tool is terminated and the run ends.')) return;
  const b=$('#btn-stop'); b.disabled=true; b.textContent='Stopping…';
  try{
    const d=await api('/api/stop',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});
    toast(d.ok?(d.message==='stopping'?'Stop requested — killing the current tool':'Nothing is running')
              :(d.message||'could not stop'));
  }catch(e){toast(String(e.message||e))}
};
$('#btn-active').onclick=()=>{
  if(confirm('Active phases brute-force and scan the target. Scope is enforced, but only run this where you may test.'))
    runPhases(activeIds(),true);
};
$('#btn-all').onclick=()=>{
  if(!confirm('Run every phase (1-'+phasesCache.length+') on this project?\n\n'
    +'That includes active work: DNS bruteforce, vhost fuzzing, directory fuzzing, '
    +'port scanning and nuclei templates. Scope is enforced at every step, and this '
    +'can take a long time on a real target — you can press Stop at any point.')) return;
  runPhases(phasesCache.map(p=>p.id),true);
};


/* ---- remember where you were: view, scroll position and Metadata section -------- */
const POS_KEY='reconx.pos';
function savedPositions(){ try{return JSON.parse(localStorage.getItem(POS_KEY)||'{}')}catch(e){return{}} }
function savePosition(view,scroll){
  const all=savedPositions(); all[view]=scroll;
  try{localStorage.setItem(POS_KEY,JSON.stringify(all))}catch(e){}
}
function restorePosition(view){
  const y=(savedPositions()||{})[view];
  if(typeof y==='number'&&y>0) requestAnimationFrame(()=>window.scrollTo(0,y));
}
window.addEventListener('scroll',()=>{ if(state.view) savePosition(state.view,window.scrollY); },{passive:true});

/* ---------------- log ---------------- */
const seenLog=new Set();
function logKey(e){
  return [e.seq||0,e.kind||'',e.label||e.phase||'',e.message||'',Math.round(e.ts||0)].join('|');
}
function logLine(e){
  const k=logKey(e);
  if(seenLog.has(k)) return;
  seenLog.add(k);
  _logLine(e);
}
const TOOL_STATE={
  ok:      {icon:'✔', cls:'ok',   word:'done'},
  empty:   {icon:'·', cls:'note', word:'done, no output'},
  failed:  {icon:'✖', cls:'err',  word:'failed'},
  nofetch: {icon:'·', cls:'note', word:'no response'},
  timeout: {icon:'⏱', cls:'stop', word:'timed out'},
  stopped: {icon:'■', cls:'stop', word:'stopped'},
  killed:  {icon:'⚠', cls:'stop', word:'killed (memory cap)'},
  skipped: {icon:'–', cls:'note', word:'skipped'},
};
const liveRows=new Map();       // tool label -> log row while it runs
/* What each tool is doing *right now*, from the event stream: `start` -> running,
   `done`/`cancel`/`skip` -> its final state. This is what makes a card go green the
   moment a tool finishes instead of waiting for the phase to end. */
const liveTools=new Map();      // tool label -> {state, ts}
function liveStateFor(key){
  const hit=liveTools.get(key);
  return hit?hit.state:'';
}
function rememberLive(e){
  const label=e.label||e.tool;
  if(!label) return;
  if(e.kind==='start'){ liveTools.set(label,{state:'running',ts:e.ts||Date.now()/1000}); return; }
  if(e.kind==='done'||e.kind==='cancel'){
    liveTools.set(label,{state:e.kind==='cancel'?'stopped':(e.state||(e.rc===0?'ok':'failed')),
                         ts:e.ts||Date.now()/1000});
    return;
  }
  if(e.kind==='skip'){ liveTools.set(label,{state:'skipped',ts:e.ts||Date.now()/1000}); }
}
function _logLine(e){
  const kind=e.kind||'ln';
  if(kind==='plan') return;
  const d=document.createElement('div');
  d.className='ln '+(kind==='phase_done'?'done':kind);
  const when=new Date((e.ts||0)*1000);
  const ts=[when.getHours(),when.getMinutes(),when.getSeconds()]
    .map(n=>String(n).padStart(2,'0')).join(':');
  let t='';
  switch(kind){
    case 'start': {
      const label=e.label||'tool';
      d.className='ln run';
      d.innerHTML=`<b>${ts}</b>  <span class="tag">running</span> ${esc(label)} …`;
      $('#log').appendChild(d);
      liveRows.set(label,d);
      return;
    }
    case 'done': {
      const label=e.label||'tool';
      const meta=TOOL_STATE[e.state|| (e.rc===0?'ok':'failed')]||TOOL_STATE.ok;
      const bits=[`${e.lines||0} lines`];
      if(e.seconds) bits.push(`${e.seconds}s`);
      if(meta.cls==='err') bits.push(`exit ${e.rc}`);
      const text=`<span class="tag">${meta.word}</span> ${esc(label)} — ${bits.join(' · ')}`;
      const row=liveRows.get(label);
      if(row){
        row.className='ln '+meta.cls;
        row.innerHTML=`<b>${ts}</b>  ${meta.icon} ${text}`;
        liveRows.delete(label);
      }else{
        d.className='ln '+meta.cls;
        d.innerHTML=`<b>${ts}</b>  ${meta.icon} ${text}`;
        $('#log').appendChild(d);
      }
      return;
    }
    case 'cancel': {
      const label=e.label||'tool';
      const row=liveRows.get(label);
      const html=`<span class="tag">stopped</span> ${esc(label)} — killed by Stop`;
      if(row){ row.className='ln stop'; row.innerHTML=`<b>${ts}</b>  ■ ${html}`; liveRows.delete(label); }
      else { d.className='ln stop'; d.innerHTML=`<b>${ts}</b>  ■ ${html}`; $('#log').appendChild(d); }
      return;
    }
    case 'tool_start': {
      const label=e.name||e.tool||'tool';
      d.className='ln run';
      d.innerHTML=`<b>${ts}</b>  <span class="tag">running</span> ${esc(label)} …`;
      liveRows.set(label, d);
      $('#log').appendChild(d);
      return;
    }
    case 'tool_done': {
      const label=e.name||e.tool||'tool';
      const bits=[`${e.count||0} results`];
      if((e.notes||[]).length) bits.push(esc(String(e.notes[0]).slice(0,120)));
      const row=liveRows.get(label);
      const html=`<b>${ts}</b>  ✔ <span class="tag">done</span> ${esc(label)} — ${bits.join(' · ')}`;
      if(row){ row.className='ln ok'; row.innerHTML=html; liveRows.delete(label); }
      else { d.className='ln ok'; d.innerHTML=html; $('#log').appendChild(d); }
      return;
    }
    case 'phase_start': t=`Phase ${e.phase} — ${e.name}`; break;
    case 'phase_done': t=`${e.status==='done'?'✔':e.status==='skipped'?'⤼':'✖'} phase ${e.phase} ${e.status}`
      +`${e.count!=null?` · ${e.count} results`:''}${e.elapsed_s?` · ${e.elapsed_s}s`:''}`; break;
    case 'note': t=`· ${e.message}`; break;
    case 'warn': t=`! ${e.label||''} ${String(e.stderr||e.reason||'').slice(0,220)}`; break;
    case 'skip': t=`– ${e.label||'tool'} skipped: ${e.reason}`; break;
    case 'run_start': {
      if(e.mode==='tool'){
        d.className='ln run';
        d.innerHTML=`<b>${ts}</b>  <span class="tag">single tool</span> ${esc(e.label||e.tool||'')} on ${esc(e.domain||'')}`;
        $('#log').appendChild(d);
        return;
      }
      t=`Run started — ${e.domain} · phases ${(e.phases||[]).join(', ')} · ${(e.gov||{}).profile||''}`;
      break;
    }
    case 'run_done': {
      const tools=e.tools||{};
      const parts=['ok','failed','timeout','stopped','skipped','empty']
        .filter(k=>tools[k]).map(k=>`${tools[k]} ${k}`);
      t=`Run finished in ${e.elapsed_s}s`+(parts.length?` — ${parts.join(' · ')}`:'');
      d.className='ln done';
      break;
    }
    case 'cmd': {
      // history replay: same vocabulary as a live run
      // rc -15/-9 without a cancel flag = the process was signalled (Stop, or a
      // supervisor kill); calling that "failed" made stops look like bugs.
      const signalled = e.cancelled || e.rc===-15 || e.rc===-9;
      const state=e.state||(signalled?'stopped':e.timed_out?'timeout':
        e.rc===0?(e.lines?'ok':'empty'):(e.rc===22||e.rc===63?'nofetch':'failed'));
      const meta=TOOL_STATE[state]||TOOL_STATE.ok;
      d.className='ln '+meta.cls;
      const bits=[`${e.lines||0} lines`];
      if(e.seconds) bits.push(`${e.seconds}s`);
      if(meta.cls==='err') bits.push(`exit ${e.rc}`);
      d.innerHTML=`<b>${ts}</b>  ${meta.icon} <span class="tag">${meta.word}</span> `
        +`${esc(e.label||'tool')} — ${bits.join(' · ')}`;
      $('#log').appendChild(d);
      return;
    }
    case 'error': t=`✖ ${e.message}`; break;
    default: return;
  }
  d.innerHTML=`<b>${ts}</b>  ${esc(t)}`;
  $('#log').appendChild(d);
  $('#log').scrollTop=$('#log').scrollHeight;
}

/* ---------------- artifacts ---------------- */
async function loadFiles(){
  if(!state.eng) return;
  const d=await api('/api/artifacts?eng='+encodeURIComponent(state.eng));
  state.arts=d.files||[];
  const byPhase={};
  state.arts.forEach(f=>{
    const key=f.phase==null?'0':String(f.phase);
    (byPhase[key]=byPhase[key]||{label:f.phase_label||'Unassigned',items:[]}).items.push(f);
  });
  const phaseKeys=Object.keys(byPhase).sort((a,b)=>{
    if(a==='0') return 1; if(b==='0') return -1; return Number(a)-Number(b);
  });
  const phaseNames=Object.fromEntries(state.arts.map(f=>[String(f.phase),f.phase_label]));
  $('#artCount').textContent=`${state.arts.length} files · ${phaseKeys.length} phase${phaseKeys.length===1?'':'s'}`;
  const rel=d.relevant||[];
  const relGroup=rel.length?`<div class="art-group rel">
      <div class="art-gh"><span class="nm">★ Relevant — read these first</span>
        <span class="cnt">${rel.length}</span></div>
      ${rel.map(f=>`
        <div class="file rel${f.name===state.previewName?' sel':''}" data-f="${esc(f.name)}" title="${esc(f.why||'')}">
          <span class="star">★</span>
          <span class="nm">${esc(f.name)}</span>
          <span class="why">${esc(f.why||'')}</span>
          <span class="cnt">${(f.lines!=null?f.lines.toLocaleString():f.size+' B')}</span>
        </div>`).join('')}
    </div>`:'';
  $('#files').innerHTML=state.arts.length?relGroup+phaseKeys.map(key=>{
    const group=byPhase[key];
    const rounds=(phasesCache||[]).find(p=>String(p.id)===key);
    const title=group.label;
    return `<div class="art-group">
      <div class="art-gh" data-g="${key}">
        <span class="nm">${esc(title.replace(/^Phase \d+ — /,''))}</span>
        ${rounds?`<span class="rno">${(rounds.rounds||[]).map(r=>'R'+r.round).join(' ')}</span>`:''}
        <span class="cnt">${group.items.length}</span>
      </div>
      ${group.items.map(f=>`
        <div class="file${f.name===state.previewName?' sel':''}" data-f="${esc(f.name)}" title="${esc(f.phase_label||'')}">
          <span class="nm">${esc(f.name)}</span>
          <span class="cnt">${(f.lines!=null?f.lines.toLocaleString():f.size+' B')}</span>
        </div>`).join('')}
    </div>`;
  }).join(''):'<div class="empty-state">No artifacts yet — run a phase.</div>';
  document.querySelectorAll('[data-f]').forEach(el=>el.onclick=()=>preview(el.dataset.f));
  if(!state.previewed && state.arts.length){
    const preferred=['alive.txt','subs_all.txt','urls_all.txt','secrets.txt','nuclei.txt'];
    const pick=preferred.map(n=>state.arts.find(a=>a.name===n)).find(Boolean)||state.arts[0];
    if(pick && state.view==='artifacts'){ state.previewed=true; preview(pick.name); }
  }
  const sel=$('#exArtifact');
  if(sel) sel.innerHTML='<option value="">Choose an artifact…</option>'+state.arts
    .filter(f=>/\.(txt|jsonl|json|log)$/.test(f.name))
    .map(f=>`<option value="${esc(f.name)}">${esc(f.name)} (${f.lines!=null?f.lines:f.size})</option>`).join('');
}
async function preview(name){
  state.previewName=name;
  document.querySelectorAll('.file').forEach(f=>f.classList.toggle('sel',f.dataset.f===name));
  const d=await api(`/api/artifact?eng=${encodeURIComponent(state.eng)}&name=${encodeURIComponent(name)}`);
  const art=state.arts.find(a=>a.name===name)||{};
  $('#prevName').textContent=name;
  $('#prevPhase').textContent=art.phase_label?art.phase_label:'';
  $('#prevMeta').textContent=art.lines!=null?`${art.lines.toLocaleString()} lines`:
    (art.size?`${art.size} bytes`:'');
  $('#preview').textContent=d.preview||'(empty file)';
  const btn=$('#btn-explain-art');
  btn.style.display=name.match(/\.(txt|jsonl|json)$/)?'':'none';
  btn.onclick=()=>{showView('explain');const s=$('#exArtifact');
    if(s) s.value=name; explain({artifact:name});};
}

/* ---------------- tips ---------------- */
async function loadTips(){
  const d=await api('/api/tips');
  state.tips=d.tips||[]; state.tipsLoaded=true; renderTips(state.tips);
}
function renderTips(list){
  if(!list.length){$('#tipsList').innerHTML='<div class="empty-state">No card matched that filter.</div>';return}
  const groups=new Map();
  list.forEach(t=>{if(!groups.has(t.category))groups.set(t.category,[]);groups.get(t.category).push(t)});
  $('#tipsList').innerHTML=[...groups.entries()].map(([cat,cards])=>
    `<div class="group"><span>${esc(cat)}</span><span class="n">${cards.length}</span></div><div class="tip-grid">`+
    cards.map(t=>`<div class="tip">
    <div class="kicker"><span class="chip">${esc(t.category)}</span>
      ${t.wstg?`<span class="chip wstg">${esc(t.wstg)}</span>`:''}</div>
    <h3>${esc(t.title)}</h3>
    <div class="seen">seen in ${esc(t.signal)}</div>
    <dl>
      <dt>What</dt><dd>${esc(t.what)}</dd>
      <dt>Why it matters</dt><dd>${esc(t.why)}</dd>
      <dt>Verify</dt><dd class="mono">${esc(t.verify)}</dd>
      <dt>Escalates to</dt><dd>${esc(t.escalate)}</dd>
      <dt>False positives</dt><dd>${esc(t.fp)}</dd>
      ${t.bounty?`<dt>Typical bounty</dt><dd>${esc(t.bounty)}</dd>`:''}
    </dl></div>`).join('')+`</div>`).join('');
}
$('#tipSearch').oninput=e=>{
  const q=e.target.value.toLowerCase().trim();
  renderTips(q?state.tips.filter(t=>JSON.stringify(t).toLowerCase().includes(q)):state.tips);
};

/* ---------------- explain ---------------- */
async function loadLlmStatus(){
  try{
    const d=await api('/api/explain/status');
    const p=$('#llmPill');
    p.innerHTML=d.ready?`<b>${esc(d.provider)}</b> · ${esc(d.model)}`:'no API key configured';
    p.style.color=d.ready?'#8b9bb0':'#fbbf24';
    p.title=d.ready?`key ${d.api_key} from ${d.source}`:`need ${d.key_env||'an API key'} — Settings → Provider API keys`;
    if(!d.ready){
      const h=$('#exHint');
      if(!h.dataset.shown){
        h.style.display='block'; h.dataset.shown='1';
        h.textContent='No API key configured yet — the static Tips page works without one.\n'
          +'Add it here:  Settings → Provider API keys  → paste '+(d.key_env||'OPENAI_API_KEY')
          +'\nThen come back to this tab; nothing needs restarting.';
        $('#exOut').style.display='none';
      }
    }
  }catch(e){}
}
/* ---------------- ask (scope-aware chat) ---------------- */
const ASK_SUGGESTIONS=[
  'What should I test first on this engagement, and why?',
  'Which candidate here is the cheapest to confirm?',
  'Explain the takeover candidates and what would make them real',
  "What is missing from this recon that would unlock the next finding?",
  'Turn the highest-value finding into a step-by-step verification plan',
];
let askThread=[];        // [{role, content, refused?, model?}]
function askKey(){ return 'reconx.ask.'+(state.eng||'none'); }
function loadAskThread(){
  askThread=[];
  try{ const raw=localStorage.getItem(askKey()); if(raw) askThread=JSON.parse(raw)||[] }catch(e){}
  renderAskThread();
}
function saveAskThread(){
  try{ localStorage.setItem(askKey(), JSON.stringify(askThread.slice(-20))) }catch(e){}
}
function renderAskThread(){
  const box=$('#askThread');
  if(!askThread.length){
    box.innerHTML='<div class="small" id="askEmpty">Ask a follow-up: what to test first, how to '
      +'confirm a candidate, what is missing. Answers are grounded in this engagement\'s '
      +'artifacts and restricted to its scope — out-of-scope hosts are refused before any '
      +'model call.</div>';
    return;
  }
  box.innerHTML=askThread.map(m=>m.role==='user'
    ? `<div class="msg user"><div class="who">you</div>${esc(m.content)}</div>`
    : `<div class="msg ai ${m.refused?'refused':''}"><div class="who">${m.refused?'scope guard':'ai'}</div>
         <div class="md">${mdToHtml(m.content)}</div>
         ${m.model?`<div class="meta">${esc(m.model)}${m.cached?' · cached':''}</div>`:''}</div>`
  ).join('');
  box.scrollTop=box.scrollHeight;
}
function renderAskChips(){
  $('#askChips').innerHTML=ASK_SUGGESTIONS.map(q=>
    `<button data-ask="${esc(q)}">${esc(q.length>52?q.slice(0,50)+'…':q)}</button>`).join('');
  document.querySelectorAll('[data-ask]').forEach(b=>b.onclick=()=>{
    $('#askInput').value=b.dataset.ask; sendAsk();
  });
}
async function sendAsk(){
  const input=$('#askInput');
  const question=(input.value||'').trim();
  if(!question) return;
  if(!state.eng){toast('Pick a project first');return}
  askThread.push({role:'user',content:question});
  input.value='';
  renderAskThread(); saveAskThread();
  const box=$('#askThread');
  const pending=document.createElement('div');
  pending.className='msg ai'; pending.innerHTML='<div class="who">ai</div><span class="small">Thinking…</span>';
  box.appendChild(pending); box.scrollTop=box.scrollHeight;
  $('#askSend').disabled=true;
  try{
    const history=askThread.slice(0,-1).slice(-8).map(m=>({role:m.role==='user'?'user':'assistant',
      content:m.content}));
    const d=await api('/api/ask',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({eng:state.eng,question,history})});
    pending.remove();
    if(!d.ok){askThread.push({role:'assistant',content:'**Request failed.** '+(d.message||''),refused:true})}
    else if(d.ready===false){
      askThread.push({role:'assistant',content:'**No model configured.**\n\n'+
        '```\n'+(d.hint||'add an API key under Settings → Provider API keys')+'\n```',refused:true});
    }else{
      askThread.push({role:'assistant',content:d.text,refused:!!d.refused,model:d.model});
      if(d.scope) $('#askScope').textContent='scope: '+d.scope;
    }
  }catch(e){
    pending.remove();
    askThread.push({role:'assistant',content:'**Request failed.** '+String(e.message||e),refused:true});
  }finally{
    $('#askSend').disabled=false;
    renderAskThread(); saveAskThread();
  }
}
$('#askSend').onclick=sendAsk;
$('#askInput').addEventListener('keydown',e=>{
  if(e.key==='Enter'&&!e.shiftKey){ e.preventDefault(); sendAsk(); }
});
$('#askClear').onclick=()=>{
  if(!confirm('Clear this conversation?')) return;
  askThread=[]; saveAskThread(); renderAskThread();
};
renderAskChips();

function mdToHtml(text){
  /* Small, dependency-free Markdown renderer for the Explain tab.
     Everything is HTML-escaped first, so a model that emits markup cannot
     inject any: only the transforms below add tags back. */
  const safeUrl=u=>/^(https?:\/\/|\/|#)/i.test(u)?u:'#';
  const inline=s=>esc(s)
    .replace(/`([^`\n]+)`/g,'<code>$1</code>')
    .replace(/\*\*([^*\n]+)\*\*/g,'<strong>$1</strong>')
    .replace(/(^|[\s(])\*([^*\n]+)\*/g,'$1<em>$2</em>')
    .replace(/(^|[\s(])_([^_\n]+)_/g,'$1<em>$2</em>')
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g,(m,t,u)=>`<a href="${esc(safeUrl(u))}" target="_blank" rel="noopener">${t}</a>`)
    .replace(/(^|\s)(https?:\/\/[^\s<]+)/g,(m,a,u)=>a+`<a href="${esc(safeUrl(u))}" target="_blank" rel="noopener">${u}</a>`);

  const lines=String(text||'').replace(/\r\n?/g,'\n').split('\n');
  const out=[];
  let i=0, para=[], list=null;

  const flushPara=()=>{ if(para.length){out.push('<p>'+inline(para.join(' '))+'</p>');para=[]} };
  const flushList=()=>{ if(list){out.push(`<${list.tag}>`+list.items.map(x=>'<li>'+inline(x)+'</li>').join('')+`</${list.tag}>`);list=null} };
  const flushAll=()=>{flushPara();flushList()};

  while(i<lines.length){
    const line=lines[i];

    // fenced code
    if(/^\s*```/.test(line)){
      flushAll();
      const lang=(line.match(/```\s*([\w+-]+)/)||[])[1]||'';
      const body=[]; i++;
      while(i<lines.length && !/^\s*```/.test(lines[i])) body.push(lines[i++]);
      i++;
      out.push(`<pre${lang?` data-lang="${esc(lang)}"`:''}><code>`+esc(body.join('\n'))+'</code></pre>');
      continue;
    }
    // blank line
    if(!line.trim()){ flushAll(); i++; continue; }
    // heading
    let m=line.match(/^\s{0,3}(#{1,6})\s+(.*)$/);
    if(m){ flushAll(); const lvl=Math.min(m[1].length+1,4);
      out.push(`<h${lvl}>`+inline(m[2].replace(/\s*#+\s*$/,''))+`</h${lvl}>`); i++; continue; }
    // hr
    if(/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(line)){ flushAll(); out.push('<hr>'); i++; continue; }
    // table
    if(/^\s*\|/.test(line) && i+1<lines.length && /^\s*\|?[\s:-]*-[\s|:-]*$/.test(lines[i+1])){
      flushAll();
      const cell=r=>r.replace(/^\s*\||\|\s*$/g,'').split('|').map(c=>c.trim());
      const head=cell(line); i+=2;
      const rows=[];
      while(i<lines.length && /^\s*\|/.test(lines[i])) rows.push(cell(lines[i++]));
      out.push('<div class="mdtable"><table><thead><tr>'+head.map(h=>'<th>'+inline(h)+'</th>').join('')+'</tr></thead><tbody>'
        +rows.map(r=>'<tr>'+r.map(c=>'<td>'+inline(c)+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>');
      continue;
    }
    // blockquote
    if(/^\s*>\s?/.test(line)){
      flushAll(); const body=[];
      while(i<lines.length && /^\s*>\s?/.test(lines[i])) body.push(lines[i++].replace(/^\s*>\s?/,''));
      out.push('<blockquote>'+inline(body.join(' '))+'</blockquote>'); continue;
    }
    // lists
    m=line.match(/^\s*([-*+])\s+(.*)$/);
    if(m){ flushPara();
      if(!list||list.tag!=='ul'){ flushList(); list={tag:'ul',items:[]} }
      list.items.push(m[2]); i++; continue; }
    m=line.match(/^\s*(\d+)[.)]\s+(.*)$/);
    if(m){ flushPara();
      if(!list||list.tag!=='ol'){ flushList(); list={tag:'ol',items:[]} }
      list.items.push(m[2]); i++; continue; }
    // paragraph text
    flushList(); para.push(line.trim()); i++;
  }
  flushAll();
  return out.join('');
}
async function explain(body){
  const out=$('#exOut'), hint=$('#exHint'), meta=$('#exMeta');
  out.style.display='block'; out.innerHTML='<p class="small">Thinking…</p>';
  hint.style.display='none'; meta.textContent='';
  const t0=Date.now();
  try{
    const d=await api('/api/explain',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify(Object.assign({eng:state.eng},body))});
    if(d.hint){hint.textContent=d.hint;hint.style.display='block';out.style.display='none';return}
    if(d.error){hint.textContent=d.error;hint.style.display='block';out.style.display='none';return}
    out.innerHTML=mdToHtml(d.text||'');
    meta.textContent=[d.model,d.cached?'cached':null,
      'cards: '+((d.cards||[]).join(', ')||'none'),
      ((Date.now()-t0)/1000).toFixed(1)+'s'].filter(Boolean).join(' · ');
  }catch(e){hint.textContent=String(e.message||e);hint.style.display='block';out.style.display='none'}
}
$('#exArtifactBtn').onclick=()=>{
  const n=$('#exArtifact').value;
  if(!n){toast('Pick an artifact first');return}
  explain({artifact:n});
};
$('#exSummaryBtn').onclick=()=>explain({summary:true});
$('#exTextBtn').onclick=()=>{
  const t=$('#exText').value.trim();
  if(!t){toast('Paste a finding first');return}
  explain({text:t});
};

/* ---------------- account ---------------- */
async function loadMe(){
  try{
    const d=await api('/api/me');
    state.me=d.user; state.csrf=d.csrf||'';
    $('#userPill').innerHTML=`<b>${esc(d.user.username)}</b>${d.user.role==='admin'?' · admin':''}`;
    if(d.user.role==='admin'){
      $('#openRegWrap').style.display='block';
      $('#openReg').checked=!!d.settings.allow_open_registration;
    }
  }catch(e){}
}
$('#pwForm').onsubmit=async e=>{
  e.preventDefault();
  const current=$('#pwCurrent').value, next=$('#pwNew').value;
  if(!current||!next){toast('Fill both password fields');return}
  try{
    const d=await api('/api/password',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({current,new:next})});
    if(!d.ok){toast(d.message||'failed');return}
    $('#pwCurrent').value='';$('#pwNew').value='';
    toast('Password updated — other sessions were signed out');
  }catch(ex){toast(String(ex.message||ex))}
};
$('#openReg').onchange=async e=>{
  try{
    const d=await api('/api/settings',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({allow_open_registration:e.target.checked})});
    if(!d.ok){toast(d.message||'failed');e.target.checked=!e.target.checked}
    else toast('Registration '+(e.target.checked?'open':'closed'));
  }catch(ex){toast(String(ex.message||ex));e.target.checked=!e.target.checked}
};

/* ---------------- scope ---------------- */
const KIND_LABEL={wildcard:'wildcard',subdomain:'subdomain',cidr:'ip range'};
async function loadScope(){
  filtersLoad();
  if(!state.eng){$('#scopeChips').innerHTML='<span class="small">No engagement yet — create one below.</span>';return}
  try{
    const d=await api('/api/scope?eng='+encodeURIComponent(state.eng));
    const pill=$('#askScope');
    if(pill) pill.textContent='scope: '+(d.entries.length?d.entries.join(', '):'empty');
    $('#scopeSub').textContent=d.domain?`for ${d.domain} · ${d.entries.length} entries`:'';
    $('#scopeChips').innerHTML=d.entries.length?d.entries.map(e=>{
      const kind=e.includes('/')?'cidr':(e.startsWith('*.')?'wildcard':'host');
      return `<span class="chip" style="display:inline-flex;align-items:center;gap:6px;padding:5px 8px;font-size:12px;text-transform:none;letter-spacing:0">
        <span style="font:600 9.5px var(--mono);color:var(--faint);text-transform:uppercase">${kind}</span>
        <span style="font:500 12.5px var(--mono);color:#c8d6e6">${esc(e)}</span>
        <button data-del="${esc(e)}" title="remove" style="border:0;background:none;color:var(--faint);padding:0 2px;font-size:14px;line-height:1;cursor:pointer">×</button>
      </span>`}).join(''):'<span class="small">Scope is empty — add a wildcard or a subdomain.</span>';
    document.querySelectorAll('[data-del]').forEach(b=>b.onclick=()=>removeScope(b.dataset.del));
  }catch(e){}
}
async function removeScope(entry){
  if(!confirm('Remove '+entry+' from scope?')) return;
  try{
    const d=await api('/api/scope/remove',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({eng:state.eng,entry})});
    if(!d.ok){toast(d.message||'failed');return}
    toast('Removed '+entry); loadScope();
  }catch(e){toast(String(e.message||e))}
}
$('#scopeForm').onsubmit=async e=>{
  e.preventDefault();
  if(!state.eng){toast('Create an engagement first');return}
  const kind=$('#scopeKind').value, value=$('#scopeValue').value.trim();
  if(!value){toast('Enter a '+KIND_LABEL[kind]);return}
  try{
    const d=await api('/api/scope',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({eng:state.eng,value,kind})});
    if(!d.ok){toast(d.message||'failed');return}
    $('#scopeValue').value='';
    const ignored=(d.rejected||[]).length?` · ignored ${d.rejected.join(', ')}`:'';
    toast(d.added.length?`Added ${d.added.length} entr${d.added.length===1?'y':'ies'}`
      +(d.added.length<=3?': '+d.added.join(', '):'')+ignored
      :('Already covered by '+(d.covered_by||'existing scope')+ignored));
    loadScope(); refresh(false);
  }catch(ex){toast(String(ex.message||ex))}
};
/* ---------------- governor profile switcher ---------------- */
async function loadProfileChoice(){
  try{
    const d=await api('/api/settings');
    const sel=$('#profSel');
    if(!sel) return;
    sel.value=(d.settings.ratelimit.profile)||'auto';
    sel.disabled=!d.admin;
    const autoOpt=[...sel.options].find(o=>o.value==='auto');
    if(autoOpt) autoOpt.textContent = d.effective_profile
      ? `auto (${d.effective_profile})` : 'auto';
    sel.title = d.effective_profile
      ? `saved: ${d.requested_profile||'auto'} — this host runs ${d.effective_profile}`
      : sel.title;
    sel.title=d.admin
      ? 'governor profile: auto derives from cores/RAM; light, normal and aggressive are fixed budgets'
      : 'admin sets the host-wide profile';
  }catch(e){}
}
$('#profSel').onchange=async e=>{
  const value=e.target.value;
  const prev=e.target.dataset.prev||'auto';
  e.target.disabled=true;
  try{
    const d=await api('/api/settings',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({ratelimit:{profile:value}})});
    if(!d.ok){ toast(d.message||'could not change profile'); e.target.value=prev; return }
    e.target.dataset.prev=value;
    const g=d.governor;
    toast(g?`Profile ${g.profile} — ${g.jobs} job(s), ${g.knobs.ffuf_threads} ffuf threads, ${g.max_rss_mb} MB per child`:'Profile saved');
    await refresh(false);
    if(state.view==='settings') loadSettings();
  }catch(ex){ toast(String(ex.message||ex)); e.target.value=prev }
  finally{ e.target.disabled=false }
};

/* ---------------- projects ---------------- */
function ago(ts){
  if(!ts) return 'never';
  const s=Math.max(0,Math.floor(Date.now()/1000-ts));
  if(s<90) return 'just now';
  if(s<5400) return Math.round(s/60)+'m ago';
  if(s<172800) return Math.round(s/3600)+'h ago';
  return Math.round(s/86400)+'d ago';
}
function renderProjects(rows){
  if(!rows.length){
    $('#projectGrid').innerHTML='<div class="card empty" style="grid-column:1/-1">'
      +'No projects yet. Press <b>+ New project</b> and give it a domain — a wildcard scope is created for you.</div>';
    return;
  }
  $('#projectGrid').innerHTML=rows.map(p=>{
    const st=p.stats||{}, chips=[];
    if(st.subdomains) chips.push(`<span class="chip">${st.subdomains} subdomains</span>`);
    if(st.live) chips.push(`<span class="chip hot">${st.live} live</span>`);
    if(st.urls) chips.push(`<span class="chip">${st.urls} urls</span>`);
    if(st.params) chips.push(`<span class="chip">${st.params} params</span>`);
    if(st.secrets) chips.push(`<span class="chip">${st.secrets} secrets</span>`);
    if(st.takeovers) chips.push(`<span class="chip">${st.takeovers} takeover</span>`);
    if(!chips.length) chips.push('<span class="chip">no artifacts yet</span>');
    if(p.scope.length>1) chips.push(`<span class="chip">${p.scope.length} scope</span>`);
    const created=p.created?new Date(p.created*1000).toLocaleDateString():'—';
    return `<div class="proj ${p.selected?'on':''}">
      ${p.selected?'<span class="badge">open</span>':''}
      <div class="dom">${esc(p.domain||p.slug)}</div>
      <div class="sub"><span>${esc(p.name||p.slug)}</span> · <span>created ${created}</span> · <span>${ago(p.last_activity)}</span></div>
      <div class="chips">${chips.join('')}</div>
      <div class="acts">
        <button class="primary" data-open="${esc(p.slug)}">Open</button>
        <button data-run="${esc(p.slug)}">Recon</button>
        <button class="ghost" data-archive="${esc(p.slug)}" ${state.me&&state.me.role==='admin'?'':'style="display:none"'}>Archive</button>
      </div></div>`;
  }).join('');
  document.querySelectorAll('[data-open]').forEach(b=>b.onclick=()=>openProject(b.dataset.open));
  document.querySelectorAll('[data-run]').forEach(b=>b.onclick=async()=>{
    await openProject(b.dataset.run,false); runPhases([1,3,4,5,7,8,10,13],false);
  });
  document.querySelectorAll('[data-archive]').forEach(b=>b.onclick=()=>archiveProject(b.dataset.archive));
}
async function loadProjects(){
  try{
    const d=await api('/api/projects'+(state.eng?'?eng='+encodeURIComponent(state.eng):''));
    renderProjects(d.projects||[]);
    $('#projLede').textContent=`${d.total} project${d.total===1?'':'s'} on this host — newest at the top.`;
  }catch(e){toast('could not load projects: '+(e.message||e))}
}
async function openProject(slug,go=true){
  state.eng=slug;
  try{localStorage.setItem('reconx.eng',slug)}catch(e){}
  await refresh(true);
  await loadScope();
  await loadProjects();
  if(go){showView('home');toast('Opened '+slug)}
}
async function archiveProject(slug){
  if(!confirm('Archive '+slug+'?\n\nThe project folder is moved to engagements/.trash — recoverable, but it leaves the list and stops being selectable.')) return;
  try{
    const d=await api('/api/projects/archive',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({eng:slug})});
    if(!d.ok){toast(d.message||'could not archive');return}
    if(state.eng===slug){state.eng=null; try{localStorage.removeItem('reconx.eng')}catch(e){}}
    toast('Archived '+slug+' → .trash');
    await refresh(true); loadProjects();
  }catch(e){toast(String(e.message||e))}
}
$('#newProjectBtn').onclick=()=>{
  const f=$('#projForm');
  f.style.display=f.style.display==='none'?'':'none';
  if(f.style.display==='') $('#npDomain').focus();
};
$('#npCancel').onclick=()=>{$('#projForm').style.display='none';};
$('#projForm').onsubmit=async e=>{
  e.preventDefault();
  const domain=$('#npDomain').value.trim();
  if(!domain){toast('Enter a domain or a list of them');return}
  const split=v=>v.split(/[,;\s]+/).map(x=>x.trim()).filter(Boolean);
  const scope=split($('#npScope').value);
  $('#npHint').textContent='creating…';
  try{
    const d=await api('/api/engagement',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({domain,name:$('#npName').value.trim(),scope})});
    if(!d.ok){$('#npHint').textContent=d.message||'failed';return}
    $('#npHint').textContent='';
    $('#npDomain').value='';$('#npName').value='';$('#npScope').value='';
    $('#projForm').style.display='none';
    const rejected=(d.rejected||[]).length?` (ignored: ${d.rejected.join(', ')})`:'';
    toast('Project '+d.domain+' created'+rejected);
    state.eng=d.eng;
    try{localStorage.setItem('reconx.eng',d.eng)}catch(e){}
    await refresh(true); await loadScope(); await loadProjects();
  }catch(e){$('#npHint').textContent=String(e.message||e)}
};

/* ---------------- settings ---------------- */
const RL_FIELDS=[
  ['profile','Governor profile','select',['auto','light','normal','aggressive'],'brakes or headroom'],
  ['jobs','Concurrent tools','int','','0 = profile default'],
  ['ffuf_threads','ffuf threads','int','','directory/vhost fuzzing'],
  ['httpx_threads','httpx threads','int','','probing concurrency'],
  ['naabu_rate','naabu rate (pps)','int','','port scan packets per second'],
  ['nuclei_rate','nuclei req/s','int','','template scan rate limit'],
  ['katana_concurrency','katana concurrency','int','','crawler parallelism'],
  ['katana_depth','katana depth','int','','crawl depth'],
  ['max_rss_mb','Per-tool RAM cap (MB)','int','','kills a runaway child'],
  ['tool_timeout_s','Tool timeout (s)','int','','0 = profile default'],
  ['api_requests_per_min','Dashboard API req/min','int','','per client IP, 0 = unlimited'],
  ['login_attempts_per_5min','Login attempts / 5 min','int','','brute-force brake'],
  ['max_concurrent_runs','Concurrent runs','int','','serial by design — one run at a time'],
];
let settingsState=null;
async function loadWordlists(){
  const root=$('#wlRoot'); if(!root) return;
  let d;
  try{ d=await api('/api/wordlists'); }
  catch(e){ root.innerHTML='<div class="small">'+esc(String(e.message||e))+'</div>'; return; }
  const kinds=d.kinds||[];
  if(!kinds.length){ root.innerHTML='<div class="small">no wordlist kinds configured</div>'; return; }
  let h='<div class="wl">';
  kinds.forEach(k=>{
    const cur=k.resolved||'';
    const base=cur?cur.split('/').pop():'none found';
    const opts=(k.candidates||[]).map(c=>'<option value="'+esc(c.path)+'"'+(c.path===cur?' selected':'')+'>'
      +esc(c.name)+' · '+c.lines.toLocaleString()+' lines'+(c.bundled?' · bundled':'')+'</option>').join('');
    h+='<div class="wl-row"><div class="wl-kind">'+esc(k.kind)+'</div>'
      +'<select data-wl="'+esc(k.kind)+'"><option value="">auto — '+esc(base)+'</option>'+opts+'</select>'
      +'<div class="wl-res" title="'+esc(cur)+'">'+(cur?esc(cur):'<span style="color:var(--danger)">not found</span>')
      +(cur&&k.lines?' · '+k.lines.toLocaleString()+' lines':'')+'</div></div>';
  });
  h+='</div>'
    +'<div class="row" style="margin-top:12px"><button id="wlSave" class="primary">Save wordlists</button>'
    +'<span class="small" id="wlHint" style="color:var(--faint)"></span></div>'
    +'<div class="row" style="margin-top:8px">'
    +'<select id="wlCustomKind">'+kinds.map(k=>'<option value="'+esc(k.kind)+'">'+esc(k.kind)+'</option>').join('')+'</select>'
    +'<input type="text" id="wlCustomPath" placeholder="/path/to/your/list.txt" style="flex:1;min-width:260px">'
    +'<button id="wlCustomBtn" class="ghost">Use this file</button></div>';
  root.innerHTML=h;
  const custom=$('#wlCustomBtn');
  if(custom) custom.onclick=async()=>{
    const path=($('#wlCustomPath').value||'').trim();
    const hint=$('#wlHint');
    if(!path){ hint.textContent='give a path first'; return; }
    try{
      await api('/api/wordlists',{method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify({kind:$('#wlCustomKind').value,path:path})});
      hint.textContent='saved';
      loadWordlists();
    }catch(e){ hint.textContent='failed: '+(e.message||e); }
  };

  const save=$('#wlSave');
  if(save) save.onclick=async()=>{
    const hint=$('#wlHint');
    hint.textContent='saving…';
    try{
      const selects=[...root.querySelectorAll('select[data-wl]')];
      for(const sel of selects){
        await api('/api/wordlists',{method:'POST',headers:{'content-type':'application/json'},
          body:JSON.stringify({kind:sel.dataset.wl,path:sel.value})});
      }
      hint.textContent='saved';
      loadWordlists();
    }catch(e){ hint.textContent='failed: '+(e.message||e); }
  };
}

async function loadSettings(){
  const d=await api('/api/settings');
  settingsState=d; const rl=d.settings.ratelimit; const admin=d.admin;
  $('#govNow').textContent=`${d.governor.profile} · ${d.governor.jobs} job(s) · ${d.governor.max_rss_mb} MB`;
  $('#rlFields').innerHTML=RL_FIELDS.map(([name,label,kind,opts,hint])=>{
    const val=rl[name];
    const input = kind==='select'
      ? `<select id="rl_${name}" ${admin?'':'disabled'}>`+opts.map(o=>`<option ${o===val?'selected':''}>${o}</option>`).join('')+`</select>`
      : `<input id="rl_${name}" type="number" min="0" value="${val}" ${admin?'':'disabled'}>`;
    return `<div class="field"><label for="rl_${name}">${label}</label>${input}
      <div class="hintline">${hint}</div></div>`;
  }).join('');
  $('#rlSave').style.display=admin?'':'none';
  $('#rlMeta').textContent=admin?'':'admin only';
  const keyHints=d.settings.key_hints||{};
  $('#keyRows').innerHTML=d.settings.key_names.map(name=>{
    const k=d.settings.keys[name]||{set:false,masked:''};
    const hint=keyHints[name]||'';
    return `<div class="keyrow">
      <span class="nm">${name}</span>
      <input type="password" id="k_${name}" placeholder="${k.set?'stored — paste a new value to replace':'not set'}" ${admin?'':'disabled'}>
      <span class="state ${k.set?'good':''}">${k.set?('set '+k.masked):'unset'}</span>
      <span><button data-save="${name}" ${admin?'':'disabled'}>Save</button>
      <button data-clear="${name}" ${admin&&k.set?'':'disabled'} class="ghost">Clear</button></span>
      ${hint?`<div class="keyhint">${name==='PDCP_API_KEY'?'<b>asnmap</b> · ':''}${hint}</div>`:''}
    </div>`;
  }).join('');
  document.querySelectorAll('[data-save]').forEach(b=>b.onclick=()=>saveKey(b.dataset.save));
  document.querySelectorAll('[data-clear]').forEach(b=>b.onclick=()=>saveKey(b.dataset.clear,true));
  const keyScope=$('#keyScope');
  if(keyScope) keyScope.textContent = (d.scope==='host')
    ? 'showing host-level keys (used by CLI runs and the API token) — signed-in accounts keep their own set'
    : 'showing keys for account '+d.account;
  $('#llmProvider').value=d.settings.llm.provider||'';
  $('#llmModel').value=d.settings.llm.model||'';
  $('#llmBase').value=d.settings.llm.base_url||'';
  document.querySelectorAll('#llmProvider,#llmModel,#llmBase,#llmSave').forEach(el=>el.disabled=!admin);
  document.querySelector('#skillInstall').style.display=admin?'':'none';
  loadSkill();
  loadKeys();
}
$('#rlSave').onclick=async()=>{
  const payload={};
  RL_FIELDS.forEach(([name])=>{const el=document.getElementById('rl_'+name);
    payload[name]=el.type==='number'?(+el.value||0):el.value});
  try{
    const d=await api('/api/settings',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({ratelimit:payload})});
    if(!d.ok){toast(d.message||'failed');return}
    toast('Rate limits saved'); loadSettings();
  }catch(e){toast(String(e.message||e))}
};
$('#llmSave').onclick=async()=>{
  try{
    const d=await api('/api/settings',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({llm:{provider:$('#llmProvider').value,model:$('#llmModel').value,
        base_url:$('#llmBase').value}})});
    if(!d.ok){toast(d.message||'failed');return}
    toast('LLM settings saved'); loadLlmStatus();
  }catch(e){toast(String(e.message||e))}
};
async function saveKey(name,clear){
  const el=document.getElementById('k_'+name);
  const value=clear?'':(el?el.value.trim():'');
  if(!clear&&!value){toast('Paste a value first');return}
  try{
    const d=await api('/api/settings',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({keys:{[name]:value}})});
    if(!d.ok){toast(d.message||'failed');return}
    toast(clear?name+' cleared':name+' saved'); loadSettings();
  }catch(e){toast(String(e.message||e))}
}
async function loadSkill(){
  try{
    const d=await api('/api/skill');
    const st=d.status||{};
    const pill=$('#skillState');
    if(!st.installed){ pill.textContent='not installed'; pill.style.color='#fbbf24'; }
    else if(st.current){ pill.textContent='installed · up to date'; pill.style.color='#8ee7b8'; }
    else { pill.textContent='installed · outdated'; pill.style.color='#fbbf24'; }
    $('#skillPath').textContent=st.path?('path: '+st.path+'  ·  reconx v'+(st.version||'?')):'';
  }catch(e){}
}
$('#skillInstall').onclick=async()=>{
  const b=$('#skillInstall'); b.disabled=true; b.textContent='Installing…';
  try{
    const d=await api('/api/skill/install',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({force:true})});
    if(!d.ok){toast(d.message||'failed');return}
    toast(d.created?'Skill installed':(d.changed?'Skill updated':'Skill already up to date'));
    loadSkill();
  }catch(e){toast(String(e.message||e))}
  finally{ b.disabled=false; b.textContent='Install / update'; }
};
on('#skillView',async()=>{
  const pre=$('#skillPreview');
  if(pre.style.display!=='none'){ pre.style.display='none'; return; }
  try{
    const d=await api('/api/skill?markdown=1');
    pre.textContent=d.markdown||'unavailable';
    pre.style.display='block';
  }catch(e){toast(String(e.message||e))}
});
async function loadKeys(){
  try{
    const d=await api('/api/keys');
    $('#keyList').innerHTML=d.keys.length?d.keys.map(k=>`<div class="keyrow">
      <span class="nm">${esc(k.name)}</span>
      <span class="state">${esc(k.prefix)}… · used ${k.last_used?new Date(k.last_used*1000).toLocaleString():'never'}</span>
      <span></span>
      <button data-revoke="${k.id}">Revoke</button></div>`).join('')
      :'<div class="small">No keys yet — name one above and press Create key.</div>';
    document.querySelectorAll('[data-revoke]').forEach(b=>b.onclick=()=>revokeKey(b.dataset.revoke));
  }catch(e){
    $('#keyList').innerHTML='<div class="small" style="color:var(--danger)">could not load keys: '
      +esc(String(e.message||e))+'</div>';
  }
}
async function revokeKey(id){
  if(!confirm('Revoke this API key? Scripts using it will stop working.')) return;
  try{
    const d=await api('/api/keys/revoke',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({id})});
    if(!d.ok){toast('not found');return}
    toast('Key revoked'); loadKeys();
  }catch(e){toast(String(e.message||e))}
}
on('#newKeyBtn',async()=>{
  try{
    const d=await api('/api/keys',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({name:$('#newKeyName').value.trim()||'automation'})});
    if(!d.ok){toast(d.message||'failed');return}
    const box=$('#tokenBox'); box.style.display='block';
    box.innerHTML='<b>Shown once — copy it now.</b><br><code id="newToken">'+esc(d.token)+'</code> '
      +'<button id="copyToken" class="ghost" style="margin-left:8px">Copy</button>'
      +'<div class="small" style="margin-top:6px;color:var(--faint)">Use the <b>Copy</b> button \u2014 selecting the text by hand copies masked characters the browser refuses to send. Paste into the browser extension '
      +'(server = this address + /reconx) or use it as <code>curl -H \'Authorization: Bearer …\'</code>.</div>';
    const copy=$('#copyToken');
    if(copy) copy.onclick=async()=>{
      try{ await navigator.clipboard.writeText(d.token); copy.textContent='copied'; }
      catch(err){ copy.textContent='select + copy'; }
    };
    $('#newKeyName').value=''; loadKeys();
  }catch(e){toast(String(e.message||e))}
});

/* ---------------- browser extension download ---------------- */
async function loadExtension(){
  const info=$('#extInfo'), link=$('#extDownload'), card=$('#extCard');
  try{
    const d=await api('/api/extension/info');
    if(!d.available){
      if(info) info.textContent=d.reason||'not bundled in this install';
      if(link){ link.setAttribute('aria-disabled','true'); link.style.opacity='.45'; link.style.pointerEvents='none'; }
      return;
    }
    if(link) link.href=BASE.replace(/\/$/,'')+'/api/extension'+(TOKEN?'?token='+encodeURIComponent(TOKEN):'');
    if(info) info.textContent=`v${d.version} · ${d.files} files · ${d.filename}`;
    if(card) card.style.display='';
  }catch(e){
    if(info) info.textContent=String(e.message||e);
  }
}
on('#extSteps',()=>{ const h=$('#extHelp'); if(h) h.style.display = h.style.display==='none'?'block':'none'; });

/* ---------------- capture (browser extension) ---------------- */
function capAgo(ts){
  if(!ts) return 'never';
  const s=Math.max(0, Math.round(Date.now()/1000 - ts));
  if(s<60) return s+'s ago';
  if(s<3600) return Math.round(s/60)+'m ago';
  if(s<86400) return Math.round(s/3600)+'h ago';
  return Math.round(s/86400)+'d ago';
}
async function loadCapture(){
  const root=$('#capRoot');
  if(!state.eng){root.innerHTML='<div class="empty">Pick a project to see what the browser extension captured.</div>';return}
  let d;
  try{ d=await api('/api/capture?eng='+encodeURIComponent(state.eng)); }
  catch(e){ root.innerHTML='<div class="empty">'+wfEsc(String(e.message||e))+'</div>'; return }

  const empty = !d.urls_total && !d.requests_total;
  let h='<div class="wf-target"><div><div class="lbl">Browser capture</div>'
    +'<div class="dn">'+wfEsc(d.engagement||'—')+'</div></div>'
    +'<span class="badge">'+(empty?'nothing captured yet':'recording')+'</span>'
    +'<span class="wf-live" style="margin-left:14px">last '+capAgo(d.last_received)+'</span>'
    +'<div class="wf-btns"><button onclick="showView(\'workflow\')">Workflow</button>'
    +'<button onclick="showView(\'settings\')">Get the extension</button></div></div>';

  h+='<div class="wf-count" style="border:1px solid var(--line);border-radius:var(--r);'
    +'padding:14px 16px;background:var(--surface)">'
    +'<div class="cell"><b>'+(d.urls_total||0)+'</b><span>urls captured</span></div>'
    +'<div class="cell"><b>'+(d.params_total||0)+'</b><span>with params</span></div>'
    +'<div class="cell"><b>'+(d.hosts_total||0)+'</b><span>hosts</span></div>'
    +'<div class="cell"><b>'+(d.requests_total||0)+'</b><span>xhr records</span></div>'
    +'<div class="cell"><b>'+(d.scope||[]).length+'</b><span>scope entries</span></div></div>';

  if(empty){
    h+='<div class="wf-round"><div class="hd"><h3>Nothing has arrived yet</h3></div>'
      +'<div class="wf-why on">Load the extension, paste an API key from '
      +'<a href="#" onclick="showView(\'settings\');return false">Settings</a>, set the server to '
      +'<code>'+wfEsc(location.origin+BASE.replace(/\/$/,''))+'</code> and this project\'s slug, then browse the target. '
      +'Keep <b>auto-send: on</b> in the extension footer — the queue drains on a schedule, '
      +'when 15 items pile up, and whenever you open the extension popup.</div></div>';
  }

  if((d.top_hosts||[]).length){
    h+='<div class="wf-round"><div class="hd"><h3>Hosts seen with the browser</h3></div>'
      +'<div class="wf-tools" style="grid-template-columns:1fr">';
    h+=(d.top_hosts||[]).map(r=>'<div class="wf-tool flat"><div class="nm">'+wfEsc(r.host)+'</div>'
      +'<div class="ft"><span class="wf-dot"></span>'+r.urls+' urls · '+r.params+' with params</div></div>').join('');
    h+='</div></div>';
  }

  if((d.methods&&Object.keys(d.methods).length)){
    h+='<div class="wf-round"><div class="hd"><h3>Requests by method</h3></div><div class="wf-tools">';
    h+=Object.entries(d.methods).map(([m,n])=>'<div class="wf-tool flat"><div class="nm">'+wfEsc(m)+'</div>'
      +'<div class="ft"><span class="wf-dot"></span>'+n+' records</div></div>').join('');
    h+='</div></div>';
  }

  if((d.recent||[]).length){
    h+='<div class="wf-round"><div class="hd"><h3>Most recent captures</h3></div><div class="wf-tools" '
      +'style="grid-template-columns:1fr">';
    h+=(d.recent||[]).slice().reverse().map(r=>'<div class="wf-tool flat">'
      +'<div class="nm">'+wfEsc(r.method||'GET')+'</div>'
      +'<div class="ds" style="word-break:break-all">'+wfEsc(r.url||'')+'</div>'
      +'<div class="ft"><span class="wf-dot"></span>'+capAgo(r.ts)+'</div></div>').join('');
    h+='</div></div>';
  }
  root.innerHTML=h;
}


/* ---------------- what's new (click the version) ---------------- */
const wnState={open:false, n:1, loaded:false, restoreFocus:null};
function wnOpen(){
  const overlay=document.getElementById('wnOverlay');
  if(!overlay) return;
  wnState.restoreFocus=document.activeElement;
  overlay.hidden=false; wnState.open=true;
  const panel=overlay.querySelector('.wn-panel'); if(panel) panel.focus();
  document.addEventListener('keydown', wnKeys, true);
  if(!wnState.loaded) wnLoad(wnState.n);
}
function wnClose(){
  const overlay=document.getElementById('wnOverlay');
  if(!overlay || overlay.hidden) return;
  overlay.hidden=true; wnState.open=false;
  document.removeEventListener('keydown', wnKeys, true);
  // focus goes back to the trigger, always: document.body has a focus() too, and landing
  // there leaves the keyboard user nowhere
  const back=document.getElementById('ver');
  if(back && back.focus) try{back.focus()}catch(e){}
}
function wnKeys(e){
  if(e.key==='Escape'){ e.stopPropagation(); wnClose(); }
}
async function wnLoad(n){
  const body=document.getElementById('wnBody');
  body.innerHTML='<p style="color:var(--faint)">loading…</p>';
  let d;
  try{ d=await api('/api/whatsnew?n='+(n||1)); }
  catch(e){ body.innerHTML='<p style="color:var(--warn)">could not load the notes — '+esc(String(e.message||e))+'</p>'; return; }
  if(!d || !d.ok){ body.innerHTML='<p style="color:var(--warn)">could not load the notes</p>'; return; }
  wnState.loaded=true; wnState.n=n||1;
  document.getElementById('wnTag').textContent='v'+(d.current||BUILD.version||'');
  body.innerHTML=(d.html||[]).map(entry=>
      '<h3>'+esc(entry.version)+' — '+esc(entry.title||'')+'</h3>'+(entry.html||'')).join('')
    +((d.intro_html&&wnState.n===1)?('<h4>How to update</h4>'+d.intro_html):'');
  body.scrollTop=0;
  const foot=document.getElementById('wnFoot');
  foot.textContent = d.older ? (d.older+' older release(s)') : 'newest release';
  const more=document.getElementById('wnMore');
  more.style.display = d.older ? '' : 'none';
  more.textContent = 'Show older releases';
}
document.getElementById('wnMore')?.addEventListener('click',()=>{
  wnLoad((wnState.n||1)+3);
});
document.getElementById('wnClose')?.addEventListener('click', wnClose);
document.getElementById('wnOverlay')?.addEventListener('mousedown',(e)=>{
  // the backdrop closes it; a click inside the panel does not
  if(e.target===document.getElementById('wnOverlay')) wnClose();
});
(function bindVersion(){
  const v=document.getElementById('ver');
  if(!v) return;
  v.addEventListener('click', wnOpen);
  v.addEventListener('keydown',(e)=>{
    if(e.key==='Enter'||e.key===' '){ e.preventDefault(); wnOpen(); }
  });
})();

/* ---------------- refresh loop ---------------- */
let lastSeq=0, phasesCache=[];
let wasBusy=false;   // used to re-render the Workflow view on the busy→idle edge
async function refresh(first){
  let s;
  if(first && !BUILD.version){
    try{ const ping=await api('/api/ping'); BUILD.version=ping.version||''; BUILD.built=ping.built||'';
      const v=document.querySelector('#ver'); if(v) v.dataset.version=BUILD.version; }catch(e){}
  }
  try{ s=await api('/api/state?since='+(first?0:lastSeq)
      +(state.eng?'&eng='+encodeURIComponent(state.eng):'')); }catch(e){ return }
  lastSeq=s.manager.seq||0;
  state.eng=s.selected||state.eng;
  state.statuses=s.statuses||{};
  state.counts=s.counts||{};
  state.findings=s.findings||{};
  // an open Metadata tab follows the run: a new engagement or a rewritten artifact reloads it
  const metaPane=document.getElementById('view-shots');
  if(metaPane && metaPane.classList.contains('on') && state.eng){
    const sig=JSON.stringify(state.counts);
    if(findState.loadedFor!==state.eng || (findState.countsAtLoad && findState.countsAtLoad!==sig)){
      findingsLoad(true);
    }
  }
  phasesCache=s.phases||[];
  const cur=s.manager&&s.manager.current;
  state.attackRunning=(cur&&cur.kind==='attack')?cur.tool:'';
  state.running=s.running||{};
  if(!(state.running.busy) && liveTools.size){
    // the run ended: stored phase states are authoritative again, but keep the last
    // known result so a finished card stays green instead of flickering back to pending
    liveTools.forEach((v,k)=>{ if(v.state==='running') liveTools.delete(k); });
  }
  $('#engPill').innerHTML=state.eng?`<b>${esc(s.domain||state.eng)}</b>`:'no engagement';
  const g=s.gov;
  const requested=g.requested||'auto';
  // one source of truth: the pill shows the governor that is actually in force, and names
  // the setting when it differs ("auto → light")
  const label=(requested!==g.profile)?`${esc(requested)} → <b>${esc(g.profile)}</b>`
                                      :`<b>${esc(g.profile)}</b>`;
  $('#govPill').innerHTML=`${label} · ${g.jobs} job${g.jobs>1?'s':''} · ${g.max_rss_mb} MB`;
  $('#govPill').dataset.auto=(requested!==g.profile)?'1':'0';
  // keep the selector in step with the setting the pill is reporting, unless the user is
  // operating it right now
  const sel=$('#profSel');
  if(sel && document.activeElement!==sel && sel.value!==requested){ sel.value=requested; }
  if(sel){ const ao=[...sel.options].find(o=>o.value==='auto');
    if(ao) ao.textContent=`auto (${g.profile})`; }
  $('#govPill').title=(requested!==g.profile
      ?`setting: ${requested} — this host resolves to ${g.profile} (cores/RAM or saved overrides)\n`
      :`setting: ${requested}\n`)
    +`nice ${g.nice} · ionice ${g.ionice_class} · ffuf -t ${g.knobs.ffuf_threads} · `
    +`httpx ${g.knobs.httpx_threads} · nuclei -rl ${g.knobs.nuclei_rate} · load ${(s.load.loadavg||[]).join(' ')}`;
  $('#logSub').textContent=s.manager.busy?'running…':'idle';
  // the brand line carries the version too: "v0.34.0 · 14 phases"
  $('#ver').textContent=`v${BUILD.version||'?'} · ${phasesCache.length} phases`;
  $('#ver').title=`reconx ${BUILD.version||''}${BUILD.built?' · '+BUILD.built:''} — ${phasesCache.length} phases, ${phasesCache.reduce((n,p)=>n+(p.tools||[]).length,0)} tools`;
  renderStats(); renderPhases(phasesCache);
  if(first){ await loadMe(); await loadProfileChoice(); }
  if(first) await loadScope();
  if(first||state.view==='artifacts') await loadFiles();
  const busy=!!s.manager.busy, stopping=!!s.manager.stopping;
  // The Workflow cards read live per-tool state; they must repaint while a run is going
  // and once more when it ends, or a finished tool keeps showing "pending".
  if(state.view==='workflow' && (busy || busy!==wasBusy)) loadWorkflow();
  wasBusy=busy;
  ['#btn-recon','#btn-active','#btn-all','#btn-stop'].forEach(sel=>{const el=$(sel); if(el) el.disabled=busy});
  const stopBtn=$('#btn-stop');
  stopBtn.style.display=busy?'':'none';
  stopBtn.disabled=stopping;
  stopBtn.textContent=stopping?'Stopping…':'■ Stop';
  const before=$('#log').children.length;
  (s.manager.events||[]).forEach(e=>{rememberLive(e); logLine(e);});
  if(first && !s.manager.events.length){
    $('#log').innerHTML='<div class="empty">No run yet. Pick an engagement, then press Recon.</div>';
  } else if($('#log').children.length>before){
    const empty=$('#log .empty');
    if(empty) empty.remove();          // history arrived: drop the placeholder
  }
}
const VIEWS=['workflow','capture','shots','notes','home','projects','artifacts','tips','explain','settings'];
// the tab reads "Overview" but the view id is `home`; accept both in a URL
const VIEW_ALIASES={overview:'home',phases:'home',settings:'settings'};
function normaliseView(v){
  v=String(v||'').toLowerCase();
  return VIEW_ALIASES[v]||v;
}
const initial=normaliseView((location.hash||'').replace('#',''));
try{state.eng=localStorage.getItem('reconx.eng')||null}catch(e){}
refresh(true).then(()=>{
  showView(VIEWS.includes(initial)?initial:(state.eng?'workflow':'projects'));
  if(!initial||initial==='projects') loadProjects();
  // ?new=1 opens the create form straight away (bookmarkable "add project")
  if(new URLSearchParams(location.search).get('new')==='1') $('#newProjectBtn').click();
  // ?q=… asks a question on load (shareable "ask this engagement" links)
  const seedQ=new URLSearchParams(location.search).get('q');
  if(seedQ && state.eng){ showView('explain'); $('#askInput').value=seedQ; sendAsk(); }
});
setInterval(()=>refresh(false),2500);
window.addEventListener('hashchange',()=>{
  const h=normaliseView((location.hash||'').replace('#',''));
  showView(VIEWS.includes(h)?h:(h==='home'?'home':'workflow'));
});
</script></body></html>"""



AUTH_STYLE = """
:root{--bg:#0b0e13;--surface:#11161f;--surface2:#171f2b;--line:#1e2733;--line2:#27333f;
--text:#e6edf6;--muted:#8b9bb0;--faint:#63748a;--accent:#34d399;--danger:#f87171;
--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;
--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:
radial-gradient(1200px 600px at 50% -10%,#12202c 0%,#0b0e13 55%);color:var(--text);
font:14px/1.55 var(--sans);padding:24px}
.card{width:100%;max-width:420px;background:var(--surface);border:1px solid var(--line);
border-radius:16px;padding:30px 30px 26px;box-shadow:0 24px 70px rgba(0,0,0,.45)}
.brand{display:flex;align-items:baseline;gap:2px;font:600 19px/1 var(--sans);margin-bottom:6px}
.brand em{font-style:normal;color:var(--accent)}
h1{font:600 17px var(--sans);margin:16px 0 4px}
p.sub{color:var(--muted);font-size:13px;margin:0 0 22px;line-height:1.6}
label{display:block;font:600 11px var(--mono);text-transform:uppercase;letter-spacing:.9px;
color:var(--faint);margin:14px 0 6px}
input{width:100%;background:#0d1218;border:1px solid var(--line2);border-radius:9px;
padding:11px 12px;color:var(--text);font:14px var(--sans);outline:none}
input:focus{border-color:#3d5064;background:#0f151d}
button{width:100%;margin-top:20px;padding:11px 14px;border-radius:9px;cursor:pointer;
background:#12351f;border:1px solid #1f6f3f;color:#b8f5cd;font:600 14px var(--sans)}
button:hover{background:#15452a}
button:disabled{opacity:.6;cursor:progress}
.err{margin-top:14px;padding:10px 12px;border-radius:8px;background:#2e1414;border:1px solid #5c2626;
color:#fca5a5;font-size:12.5px;display:none}
.ok{margin-top:14px;padding:10px 12px;border-radius:8px;background:#0f2b22;border:1px solid #1c5a44;
color:#a7f3d0;font-size:12.5px;display:none}
.foot{margin-top:18px;color:var(--faint);font-size:12.5px;text-align:center}
a{color:var(--accent);text-decoration:none}
.hintline{font-size:12px;color:var(--faint);margin-top:6px}
"""


def auth_page(mode: str, settings: dict | None = None) -> str:
    """Login or register page. Self-contained: no JS framework, no CDN."""
    settings = settings or {}
    register = mode == "register"
    first = bool(settings.get("bootstrap"))
    title = "Create the first account" if (register and first) else (
        "Create an account" if register else "Sign in")
    lead = ("This dashboard has no accounts yet. The account you create now is the "
            "admin and owns this instance."
            if (register and first) else
            "Register to use this dashboard." if register else
            "Sign in to reconx. Sessions last 7 days.")
    invite_field = ""
    if register and not first:
        invite_field = ('<label for="invite">Invite code</label>'
                        '<input id="invite" name="invite" autocomplete="off" placeholder="required unless the admin opened registration">')
    email_field = ('<label for="email">Email (optional)</label>'
                   '<input id="email" name="email" type="email" autocomplete="email" placeholder="you@example.com">'
                   if register else "")
    button = "Create account" if register else "Sign in"
    alt = ('<div class="foot">Already have an account? <a href="login">Sign in</a></div>'
           if register else
           '<div class="foot">No account? <a href="register">Register</a></div>')
    action = "register" if register else "login"
    extra = ('<div class="hintline">Passwords are hashed with scrypt. Minimum 10 characters, '
             'usernames 3-32 chars (a-z 0-9 _ . -).</div>' if register else "")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · reconx</title><style>{AUTH_STYLE}</style></head><body>
<form class="card" id="f" autocomplete="on">
  <div class="brand">re<em>con</em>x</div>
  <h1>{title}</h1>
  <p class="sub">{lead}</p>
  <label for="username">Username</label>
  <input id="username" name="username" autocapitalize="none" autocomplete="username" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="{'new-password' if register else 'current-password'}" required>
  {email_field}
  {invite_field}
  {extra}
  <button id="go" type="submit">{button}</button>
  <div class="err" id="err"></div>
  <div class="ok" id="ok"></div>
  {alt}
</form>
<script>
const f=document.getElementById('f'),err=document.getElementById('err'),ok=document.getElementById('ok'),
      go=document.getElementById('go');
f.addEventListener('submit',async e=>{{
  e.preventDefault();err.style.display='none';ok.style.display='none';go.disabled=true;
  const body={{username:f.username.value.trim(),password:f.password.value,
    email:(f.email?f.email.value:''),invite:(f.invite?f.invite.value:'')}};
  try{{
    const r=await fetch('api/{action}',{{method:'POST',headers:{{'content-type':'application/json'}},
      body:JSON.stringify(body),credentials:'same-origin'}});
    const d=await r.json().catch(()=>({{}}));
    if(!r.ok||!d.ok){{err.textContent=d.message||('request failed ('+r.status+')');err.style.display='block';go.disabled=false;return}}
    ok.textContent='Signed in as '+d.user.username+' — loading…';ok.style.display='block';
    location.href='./';
  }}catch(ex){{err.textContent=String(ex.message||ex);err.style.display='block';go.disabled=false}}
}});
</script></body></html>"""


def classify_many(text) -> tuple[list[tuple[str, str]], list[str]]:
    """Parse a pasted list of entries — the real implementation lives in scope.py."""
    return scope_mod.parse_many(text)


def classify_scope(value: str) -> tuple[str, str]:
    """Classify one scope entry: ('wildcard'|'subdomain'|'cidr', normalised)."""
    return scope_mod.classify(value)


COUNT_KEYS = {
    "subdomains": "subs_all.txt", "live": "alive.txt", "urls": "urls_all.txt",
    "params": "params.txt", "secrets": "secrets.txt",
    "takeovers": "takeover_candidates.txt", "ports": "ports_open.txt",
    "dirs": "dirs.txt",
}


def project_rows(base: Path, current: str | None = None,
                 owner: str | None = None) -> list[dict]:
    """One row per project for the Projects tab: identity, scope, quick stats."""
    rows = []
    for entry in Engagement.list_all(base):
        if owner is not None and (entry.get("owner") or "local") != owner.lower():
            continue          # projects are private to the account that made them
        slug = entry.get("slug")
        try:
            eng = Engagement.find(base, slug)
        except FileNotFoundError:
            continue
        counts = eng.counts()
        stats = {key: counts.get(name, 0)
                 for key, name in COUNT_KEYS.items() if counts.get(name)}
        try:
            size = sum(f.stat().st_size for f in eng.artifacts.rglob("*") if f.is_file())
        except OSError:
            size = 0
        rows.append({
            **entry,
            "scope": eng.scope.as_list(),
            "stats": stats,
            "artifacts_bytes": size,
            "counts": counts,
            "phases_done": len(entry.get("phases_done") or []),
            "selected": slug == current,
        })
    return rows


def _parse_rounds(raw) -> list[int]:
    """Accept "1,3,5", "1-6", "3" or a list; return the round numbers."""
    if isinstance(raw, (list, tuple)):
        return [int(r) for r in raw if str(r).strip()]
    rounds: list[int] = []
    for chunk in str(raw or "").replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            try:
                start, end = chunk.split("-", 1)
                rounds.extend(range(int(start), int(end) + 1))
            except ValueError:
                continue
        else:
            try:
                rounds.append(int(chunk))
            except ValueError:
                continue
    return sorted(set(r for r in rounds if 1 <= r <= 11))


def _install_groups(scope: str, rounds: list[int]) -> list[dict]:
    """Missing tools grouped the way the workflow presents them."""
    groups: list[dict] = []
    if scope in ("round", "rounds", "workflow", "all"):
        wanted = rounds or list(range(1, 12))
        for spec in workflow_mod.ROUNDS:
            if spec["round"] not in wanted:
                continue
            keys = [k for k in spec["tools"] if registry.installable(k)]
            plan = registry.plan_install(keys)
            present = [{"tool": k, "bins": list(registry.get(k).bins)}
                       for k in keys if registry.available(k)]
            groups.append({
                "kind": "round", "round": spec["round"], "title": spec["title"],
                "entries": plan, "present": present,
            })
    if scope in ("attack", "all"):
        from . import attacktools as attack_mod

        keys = [k for k in attack_mod.TOOLS if registry.installable(k)]
        plan = registry.plan_install(keys)
        present = [{"tool": k} for k in keys if registry.available(k)]
        groups.append({"kind": "attack", "round": 14,
                       "title": "Attack tools", "entries": plan, "present": present})
    return groups


def _reconcile_engagements(base: Path, slug: str | None = None,
                           owner: str | None = None) -> list[str]:
    """Clear "running" markers left behind by a dead run, on demand.

    Only the engagement being looked at (plus everything at boot) is touched; the phases
    of a run that is actually in progress are kept, so the UI does not flicker.
    """
    keep: set[int] = set()
    current = MANAGER.current or {}
    if current.get("eng") and MANAGER.busy():
        keep = {int(n) for n in (current.get("phases") or []) if str(n).isdigit()}
    touched: list[str] = []
    targets = []
    if slug:
        eng = _selected_eng(base, slug, owner=owner)
        if eng:
            targets = [eng]
    else:
        for row in Engagement.list_all(base):
            if owner and str(row.get("owner") or "local").lower() != str(owner).lower():
                continue
            try:
                targets.append(Engagement.find(base, row["slug"]))
            except FileNotFoundError:
                continue
    for eng in targets:
        active = keep if (current.get("eng") == eng.name) else set()
        if eng.reconcile_running(active):
            touched.append(eng.name)
    return touched


def _selected_eng(base: Path, slug: str | None,
                  owner: str | None = None) -> Engagement | None:
    """Resolve an engagement, refusing anything the caller does not own.

    ``owner=None`` is the CLI/background path (no account); every HTTP handler
    passes the signed-in username so one account can never open another's
    project — not even by guessing the slug.
    """
    if slug:
        try:
            eng = Engagement.find(base, slug)
        except FileNotFoundError:
            return None
        if owner is not None and not eng.owned_by(owner):
            return None                     # indistinguishable from "not found"
        return eng
    engs = [e for e in Engagement.list_all(base)
            if owner is None or (e.get("owner") or "local") == owner.lower()]
    if not engs:
        return None
    try:
        return Engagement.find(base, engs[0]["slug"])
    except FileNotFoundError:
        return None

class RateLimiter:
    """Sliding-window limiter for /api/* so a runaway script cannot hammer the box."""

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, per_min: int) -> tuple[bool, int]:
        if per_min <= 0:
            return True, 0
        now = time.time()
        with self._lock:
            window = [t for t in self._hits.get(key, []) if now - t < 60]
            if len(window) >= per_min:
                retry = max(1, int(60 - (now - window[0])) + 1)
                self._hits[key] = window
                return False, retry
            window.append(now)
            self._hits[key] = window
            return True, 0


LIMITER = RateLimiter()


class Handler(BaseHTTPRequestHandler):
    """HTTP surface: auth pages, session-gated API, and the SPA."""

    server_version = "reconx"
    base: Path = Path(".").resolve()
    profile: str = "auto"
    jobs: int | None = None
    token: str | None = None          # API token (automation); bypasses login
    auth: Auth | None = None
    cookie_path: str = "/"

    # ------------------------------------------------------------------ auth
    def _client_ip(self) -> str:
        return (self.headers.get("x-real-ip")
                or (self.headers.get("x-forwarded-for") or "").split(",")[0].strip()
                or self.client_address[0])

    def _session_cookie(self) -> str | None:
        return parse_cookie(self.headers.get("cookie"), "reconx_session")

    def _user(self, qs: dict | None = None):
        """Session cookie first, then the API token. Returns (user|None, session_row|None)."""
        token = self._session_cookie()
        if token and self.auth:
            row = self.auth.session(token)
            user = self.auth.user_for_token(token) if row else None
            if user:
                return user.public | {"via": "session", "owner": user.username}, row
        api = self.headers.get("x-reconx-token")
        if not api:
            query_token = (qs or {}).get("token")
            api = query_token[0] if isinstance(query_token, list) else query_token
        if not api:
            auth_header = self.headers.get("authorization") or ""
            if auth_header.lower().startswith("bearer "):
                api = auth_header.split(" ", 1)[1].strip()
        if api:
            if self.token and hmac.compare_digest(api, self.token):
                # an operator credential, not a person: it operates "local" work
                return {"username": "api", "role": "admin", "email": "",
                        "via": "token", "owner": "local"}, None
            if self.auth:
                user, key_id = self.auth.user_for_api_key(api)
                if user:
                    return (user.public | {"via": "api-key", "key": key_id,
                                       "owner": user.username}), None
        return None, None

    def _csrf_ok(self, row: dict | None) -> bool:
        if row is None:                       # token-authenticated call: no CSRF needed
            return True
        sent = self.headers.get("x-reconx-csrf") or ""
        return bool(sent) and hmac.compare_digest(sent, row.get("csrf", ""))

    def _gate(self, qs: dict | None = None, api: bool = True):
        user, row = self._user(qs)
        if user:
            self._row = row
            return user
        if api:
            self._json({"error": "authentication required", "login": "login"}, 401)
        else:
            self._redirect("login")
        return None

    def _prefix(self) -> str:
        """Reverse-proxy mount point, e.g. /reconx (set by nginx)."""
        raw = (self.headers.get("x-forwarded-prefix") or "").rstrip("/")
        return raw if raw.startswith("/") and "//" not in raw else ""

    def _base(self) -> str:
        """Absolute URL prefix for redirects and cookies."""
        return (self._prefix() or "") + "/"

    def _redirect(self, where: str) -> None:
        self.send_response(302)
        self.send_header("location", f"{self._base()}{where.lstrip('/')}")
        self.send_header("content-length", "0")
        self.end_headers()

    def _set_session_header(self) -> tuple[str, str]:
        return ("set-cookie", f"reconx_session={{token}}; HttpOnly; SameSite=Lax; "
                              f"Path={self._base()}; Max-Age={7*24*3600}")

    def _cookie_headers(self, token: str | None) -> list[tuple[str, str]]:
        if token is None:
            return [("set-cookie", f"reconx_session=; Path={self._base()}; Max-Age=0")]
        return [("set-cookie", f"reconx_session={token}; HttpOnly; SameSite=Lax; "
                               f"Path={self._base()}; Max-Age={7*24*3600}")]

    # ------------------------------------------------------------------ output
    # A browser extension's popup and service worker are a different origin
    # (moz-extension:// / chrome-extension://). Without these headers a cross-origin
    # fetch with an Authorization header is a preflight the browser never gets an
    # answer to, and the extension reports a connection failure with no clue why.
    EXTENSION_SCHEMES = ("moz-extension://", "chrome-extension://", "safari-web-extension://")

    def _cors_headers(self) -> list[tuple[str, str]]:
        origin = (self.headers.get("origin") or "").strip()
        if not origin:
            return []
        if not origin.lower().startswith(self.EXTENSION_SCHEMES):
            return []
        return [
            ("access-control-allow-origin", origin),
            ("access-control-allow-credentials", "true"),
            ("vary", "origin"),
        ]

    def _json(self, payload: dict, status: int = 200, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        for header, value in (extra_headers or []) + self._cors_headers():
            self.send_header(header, value)
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802
        """Answer CORS preflights from the extension instead of BaseHTTPRequestHandler's 501."""
        self.send_response(204)
        headers = self._cors_headers() + [
            ("access-control-allow-methods", "GET, POST, OPTIONS"),
            ("access-control-allow-headers", "authorization, content-type, x-csrf-token, accept"),
            ("access-control-max-age", "600"),
            ("content-length", "0"),
        ]
        for header, value in headers:
            self.send_header(header, value)
        self.end_headers()

    def _bytes(self, data: bytes, filename: str,
               content_type: str = "application/octet-stream") -> None:
        """Ship a file to the browser (the extension zip)."""
        self.send_response(200)
        self.send_header("content-type", content_type)
        self.send_header("content-disposition", f'attachment; filename="{filename}"')
        self.send_header("cache-control", "no-store, max-age=0")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _html(self, text: str) -> None:
        body = text.encode()
        self.send_response(200)
        self.send_header("content-type", "text/html; charset=utf-8")
        # The whole UI ships in this response: a cached copy means a tab runs an older
        # dashboard than the server it talks to, which is how "Create key" can vanish.
        self.send_header("cache-control", "no-store, max-age=0")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:  # keep the journal clean
        pass

    # --------------------------------------------------------------------- GET
    def _rate_gate(self, path: str) -> bool:
        """One sliding-window check for every /api call, login included."""
        if not path.startswith("/api/"):
            return True
        ok, retry = LIMITER.allow(self._client_ip(), settings_mod.load().api_rate())
        if ok:
            return True
        self._json({"ok": False, "error": "rate limited", "retry_after": retry}, 429,
                   extra_headers=[("retry-after", str(retry))])
        return False

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        path = parsed.path.rstrip("/") or "/"
        if not self._rate_gate(path):
            return

        if path in ("/login", "/register"):
            settings = self.auth.settings() if self.auth else {}
            if not settings.get("bootstrap") and path == "/register":
                # second account on: still allowed, the page explains the invite rule
                pass
            return self._html(auth_page("register" if path == "/register" else "login", settings))

        if path == "/logout":
            if self.auth:
                self.auth.end_session(self._session_cookie() or "")
            self.send_response(302)
            for header, value in self._cookie_headers(None):
                self.send_header(header, value)
            self.send_header("location", self._base())
            self.send_header("content-length", "0")
            self.end_headers()
            return

        if path == "/api/ping":
            # No auth on purpose: the extension must be able to prove the server URL is
            # reachable before blaming the API key for everything.
            return self._json({"ok": True, "service": "reconx", "version": __version__,
                               "phase_count": len(phases_mod.PHASES)})

        user = self._gate(qs, api=path.startswith("/api/"))
        if user is None:
            return

        if path in ("/", "/index.html"):
            return self._html(PAGE)

        if path == "/api/projects":
            mine = _selected_eng(self.base, qs.get("eng", [None])[0], owner=user.get("owner") or user["username"])
            current = mine.name if mine else None
            rows = project_rows(self.base, current, owner=user.get("owner") or user["username"])
            return self._json({"projects": rows, "selected": current,
                               "total": len(rows)})
        if path == "/api/plan":
            return self._json({"ok": True, **plan_mod.summary(),
                               "plan": plan_mod.load()})
        if path == "/api/filters":
            eng = _selected_eng(self.base, qs.get("eng", [""])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            from . import filters as filters_mod
            patterns = filters_mod.load(Path(eng.artifacts) / filters_mod.FILTER_FILE)
            return self._json({"ok": True, "patterns": patterns,
                               "summary": filters_mod.summary(patterns)})
        if path == "/api/session":
            eng = _selected_eng(self.base, qs.get("eng", [""])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            from . import sessions as sessions_mod
            return self._json({"ok": True, **sessions_mod.for_display(eng),
                               "eng": eng.name})
        if path == "/api/whatsnew":
            from . import whatsnew as whatsnew_mod

            count = 1
            try:
                count = max(1, min(20, int(qs.get("n", ["1"])[0])))
            except (TypeError, ValueError):
                count = 1
            entries = whatsnew_mod.sections(whatsnew_mod.read())
            latest = whatsnew_mod.latest(count)
            return self._json({
                "ok": True, "current": __version__,
                "entries": latest,
                "older": max(0, len(entries) - len(latest)),
                # pre-rendered so the panel needs no markdown parser of its own
                "html": [{"version": e["version"], "title": e["title"],
                          "html": whatsnew_mod.render_markdown(e["body"])} for e in latest],
                "intro_html": whatsnew_mod.render_markdown(whatsnew_mod.intro()),
            })

        if path == "/api/findings":
            from . import findings as findings_mod
            eng = _selected_eng(self.base, qs.get("eng", [""])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            data = findings_mod.summary_cached(eng)
            kind = (qs.get("kind", [""])[0] or "").lower()
            if kind in ("secrets", "params", "other"):
                data = {"ok": True, "kind": kind, "rows": data[kind],
                        "categories": data.get(f"{kind[:-1] if kind != 'other' else 'other'}_categories") or {},
                        "count": data["counts"].get(kind, 0)}
            return self._json({"ok": True, **data})
        if path == "/api/shots":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "shots": [], "total": 0,
                                   "message": "no engagement"}, 404)
            data = shots_mod.summary(eng)
            needle = (qs.get("q", [""])[0] or "").lower()
            only_failed = qs.get("failed", [""])[0] in ("1", "true")
            want_class = (qs.get("class", [""])[0] or "").lower()
            rows = [r for r in data["shots"]
                    if shots_mod.matches(r, needle=needle, want_class=want_class,
                                         only_failed=only_failed)]
            try:
                limit = max(1, min(500, int(qs.get("limit", ["120"])[0])))
                offset = max(0, int(qs.get("offset", ["0"])[0]))
            except ValueError:
                limit, offset = 120, 0
            return self._json({"ok": True, "shots": rows[offset:offset + limit],
                               "total": len(rows), "all": data["total"],
                               "captured": data["captured"], "failed": data["failed"],
                               "categories": data.get("categories") or {},
                               "directory": data["directory"], "db": data["db"],
                               "offset": offset, "limit": limit})
        if path == "/api/shot":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            image = shots_mod.shot_path(eng, qs.get("name", [""])[0])
            if image is None:
                return self._json({"ok": False, "message": "no such screenshot"}, 404)
            ctype = shots_mod.content_type(image)
            body = image.read_bytes()
            self.send_response(200)
            self.send_header("content-type", ctype)
            self.send_header("cache-control", "no-store, max-age=0")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return None

        if path == "/api/notes":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "notes": [], "templates": notes_mod.TEMPLATES,
                               "message": "no engagement"}, 404)
            notes_mod.ensure_example(eng)
            return self._json({"ok": True, "notes": notes_mod.list_notes(eng),
                               "templates": notes_mod.TEMPLATES,
                               "limit": notes_mod.MAX_BODY})
        if path == "/api/notes/get":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            try:
                return self._json({"ok": True, "note": notes_mod.read(eng, qs.get("id", [""])[0])})
            except (FileNotFoundError, ValueError) as exc:
                return self._json({"ok": False, "message": str(exc)}, 404)
        if path == "/api/notes/export":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            try:
                note = notes_mod.read(eng, qs.get("id", [""])[0])
            except (FileNotFoundError, ValueError) as exc:
                return self._json({"ok": False, "message": str(exc)}, 404)
            raw = notes_mod._dump({"id": note["id"], "title": note["title"],
                                   "tags": note["tags"], "created": note["created"],
                                   "updated": note["updated"], "phase": note["phase"],
                                   "host": note["host"]}, note["body"])
            return self._bytes(raw.encode("utf-8"), f'{note["id"]}.md',
                               "text/markdown; charset=utf-8")

        if path == "/api/workflow":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"engagement": "", "rounds": [], "decisions": [],
                                   "attack": []}, 404)
            return self._json(workflow_mod.build(eng))
        if path == "/api/wordlists":
            return self._json({"ok": True, "kinds": wordlists_mod.options()})

        if path == "/api/install/plan":
            scope = (qs.get("scope", ["all"])[0] or "all").lower()
            rounds = _parse_rounds(qs.get("rounds", qs.get("round", [""]))[0])
            groups = _install_groups(scope, rounds)
            return self._json({"ok": True, "scope": scope, "rounds": rounds,
                               "groups": groups,
                               "missing": sum(len(g["entries"]) for g in groups),
                               "installed": sum(1 for g in groups for e in g.get("present", []))})

        if path == "/api/capture":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            return self._json({"ok": True, **ingest_mod.overview(eng)})
        if path == "/api/ingest/status":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0],
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            return self._json({"ok": True, **ingest_mod.status(eng)})
        if path == "/api/extension/info":
            return self._json({"ok": True, **extension_mod.available()})
        if path == "/api/extension":
            try:
                data = extension_mod.build_zip()
            except FileNotFoundError as exc:
                return self._json({"ok": False, "message": str(exc)}, 404)
            return self._bytes(data, extension_mod.filename(), "application/zip")
        if path == "/api/state":
            _reconcile_engagements(self.base, qs.get("eng", [None])[0],
                                   owner=user.get("owner") or user["username"])
            return self._json(self._state(int(qs.get("since", ["0"])[0] or 0),
                                          qs.get("eng", [None])[0],
                                          owner=user.get("owner") or user["username"]))
        if path == "/api/artifacts":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0], owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"files": []}, 404)
            files = []
            for file_path in sorted(eng.artifacts.rglob("*")):
                if file_path.is_file() and not file_path.name.startswith("."):
                    rel = str(file_path.relative_to(eng.artifacts))
                    entry = {"name": rel, "size": file_path.stat().st_size}
                    if file_path.suffix in (".txt", ".jsonl", ".json", ".log"):
                        entry["lines"] = count_lines(file_path)
                    entry.update(catalog_mod.describe(rel))
                    files.append(entry)
            files.sort(key=lambda f: (f["phase"] if f["phase"] is not None else 99, f["name"]))
            return self._json({"files": files[:400],
                               "relevant": catalog_mod.relevant(files),
                               "relevant_names": [f["name"] for f in catalog_mod.relevant(files)],
                               "groups": catalog_mod.grouped([f["name"] for f in files[:400]]),
                               "phases": {str(n): phases_mod.PHASES[n]["name"]
                                          for n in sorted(phases_mod.PHASES)}})
        if path == "/api/artifact":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0], owner=user.get("owner") or user["username"])
            name = qs.get("name", [""])[0]
            if not eng:
                return self._json({"preview": "", "error": "not found"}, 404)
            if not name:
                return self._json({"preview": ""}, 400)
            target = (eng.artifacts / name).resolve()
            if not str(target).startswith(str(eng.artifacts.resolve())):
                return self._json({"preview": "", "error": "path outside engagement"}, 403)
            if not target.is_file():
                return self._json({"preview": "", "error": "not found"}, 404)
            with target.open("rb") as fh:
                data = fh.read(MAX_PREVIEW)
            return self._json({"preview": data.decode("utf-8", "replace"),
                               "truncated": target.stat().st_size > MAX_PREVIEW})
        if path == "/api/tips":
            return self._json({"tips": [card.as_dict() for card in tips_mod.TIPS]})
        if path == "/api/explain/status":
            return self._json(explain_mod.resolve_config(
                username=user.get("owner") or user["username"]).describe())
        if path == "/api/report":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0], owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"report": ""}, 404)
            return self._json({"report": report_mod.build(eng)})
        if path == "/api/me":
            settings = self.auth.settings() if self.auth else {}
            return self._json({"user": user, "settings": settings,
                               "csrf": (self._row or {}).get("csrf"),
                               "users": self.auth.list_users() if user.get("role") == "admin" else []})
        if path == "/api/scope":
            eng = _selected_eng(self.base, qs.get("eng", [None])[0], owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"error": "unknown engagement"}, 404)
            return self._json({"eng": eng.name, "domain": eng.domain,
                               "entries": eng.scope.as_list()})
        if path == "/api/settings":
            host = settings_mod.load()
            mine = settings_mod.user_store(user.get("owner") or user["username"])
            public = mine.public()
            public["ratelimit"] = host.ratelimit()      # limits are host policy
            owner = user.get("owner") or user["username"]
            preview = engine.governor_preview(host.preferred_profile(), host.preferred_jobs())
            return self._json({
                "settings": public,
                "governor": preview,
                "effective_profile": preview.get("profile"),
                "requested_profile": host.ratelimit().get("profile") or "auto",
                "admin": user.get("role") == "admin",
                "account": owner,
                "scope": "host" if owner in settings_mod.LOCAL_OWNERS else "account",
            })
        if path == "/api/skill":
            from . import skills as skills_mod

            state = skills_mod.status()
            markdown = skills_mod.render_skill() if qs.get("markdown", ["0"])[0] == "1" else ""
            return self._json({"status": state, "name": skills_mod.SKILL_NAME,
                               "markdown": markdown})
        if path == "/api/keys":
            return self._json({"keys": self.auth.list_keys(user["username"])
                               if user.get("via") != "token" else self.auth.list_keys(),
                               "all": user.get("role") == "admin"})
        return self._json({"error": "not found"}, 404)

    # -------------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/") or "/"
        if not self._rate_gate(path):
            return
        length = int(self.headers.get("content-length", "0") or 0)
        # A browser batch is bulk data, not a form post: allow 2 MB on the ingest path
        # and keep every other write at 200 kB.
        cap = 2_000_000 if path == "/api/ingest" else 200_000
        if length > cap:
            return self._json({"ok": False, "message": "payload too large"}, 413)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json({"ok": False, "message": "bad json"}, 400)

        # ---- open endpoints
        if path == "/api/login":
            try:
                user = self.auth.verify(str(body.get("username", "")),
                                        str(body.get("password", "")), self._client_ip())
            except AuthError as exc:
                return self._json({"ok": False, "message": str(exc)}, 401)
            token, csrf = self.auth.start_session(user, self._client_ip())
            return self._json({"ok": True, "user": user.public, "csrf": csrf},
                              extra_headers=self._cookie_headers(token))
        if path == "/api/register":
            try:
                user = self.auth.register(str(body.get("username", "")),
                                          str(body.get("password", "")),
                                          str(body.get("email", "")),
                                          str(body.get("invite", "")), self._client_ip())
            except AuthError as exc:
                return self._json({"ok": False, "message": str(exc)}, 400)
            token, csrf = self.auth.start_session(user, self._client_ip())
            return self._json({"ok": True, "user": user.public, "csrf": csrf},
                              extra_headers=self._cookie_headers(token))

        # ---- everything else needs a session or an API key
        user = self._gate(None, api=True)
        if user is None:
            return
        write_actions = {"/api/run", "/api/explain", "/api/logout", "/api/engagement",
                         "/api/scope", "/api/scope/remove", "/api/settings", "/api/password",
                         "/api/keys", "/api/keys/revoke", "/api/stop",
                         "/api/projects/archive", "/api/ask", "/api/skill/install",
                         "/api/ingest", "/api/attack/run", "/api/tool/run", "/api/install",
                         "/api/notes/save", "/api/notes/delete", "/api/notes/preview",
                         "/api/plan", "/api/plan/reset", "/api/shot/delete", "/api/session",
                         "/api/filters",
                         "/api/wordlists"}
        if path in write_actions and not self._csrf_ok(self._row):
            return self._json({"ok": False, "message": "missing or invalid CSRF token"}, 403)

        if path == "/api/logout":
            self.auth.end_session(self._session_cookie() or "")
            return self._json({"ok": True}, extra_headers=self._cookie_headers(None))
        if path == "/api/password":
            try:
                self.auth.change_password(user["username"], str(body.get("current", "")),
                                          str(body.get("new", "")))
            except AuthError as exc:
                return self._json({"ok": False, "message": str(exc)}, 400)
            self.auth.audit("password_change", user["username"], self._client_ip())
            return self._json({"ok": True})
        if path == "/api/tool/run":
            owner = user.get("owner") or user["username"]
            eng = _selected_eng(self.base, str(body.get("eng") or "") or None, owner=owner)
            if eng is None:
                return self._json({"ok": False, "message": "no engagement for this account"}, 404)
            kind = str(body.get("kind") or "attack").strip()
            key = str(body.get("tool") or "").strip()
            target = str(body.get("target") or "").strip() or None
            if target:
                try:
                    eng.scope.require(normalise(target))
                except Exception as exc:  # noqa: BLE001
                    return self._json({"ok": False, "message": str(exc)}, 400)
            ok, message = MANAGER.start_tool(eng, kind, key, target,
                                             username=user["username"])
            if ok:
                self.auth.audit(f"{kind}_tool_run", user["username"], self._client_ip())
            return self._json({"ok": ok, "message": message, "tool": key, "kind": kind,
                               "target": target or ""}, 200 if ok else 409)
        if path == "/api/wordlists":
            kind = str(body.get("kind") or "").strip()
            if kind not in wordlists_mod.ALIASES:
                return self._json({"ok": False, "message": f"unknown wordlist kind {kind!r}"}, 400)
            path = str(body.get("path") or "").strip()
            if path and not Path(path).expanduser().is_file():
                return self._json({"ok": False, "message": "that file does not exist"}, 400)
            if user.get("role") != "admin":
                return self._json({"ok": False, "message": "admin only — wordlists are host policy"}, 403)
            settings_mod.load().set_wordlist(kind, path or None)
            wordlists_mod.clear_cache()
            self.auth.audit("wordlists", user["username"], self._client_ip())
            return self._json({"ok": True, "kinds": wordlists_mod.options()})

        if path == "/api/install":
            scope = str(body.get("scope") or "all").lower()
            rounds = body.get("rounds") or []
            if isinstance(rounds, str):
                rounds = _parse_rounds(rounds)
            groups = _install_groups(scope, [int(r) for r in rounds])
            entries = [e for group in groups for e in group["entries"]]
            if not entries:
                return self._json({"ok": True, "started": 0,
                                   "message": "everything needed is already installed"})
            if body.get("dry_run"):
                return self._json({"ok": True, "dry_run": True, "entries": entries})
            started, message = self.manager.start_install(entries, label=f"install ({scope})",
                                                          username=user["username"])
            if not started:
                return self._json({"ok": False, "message": message}, 409)
            return self._json({"ok": True, "started": len(entries)})

        if path == "/api/attack/run":
            owner = user.get("owner") or user["username"]
            eng = _selected_eng(self.base, str(body.get("eng") or "") or None, owner=owner)
            if eng is None:
                return self._json({"ok": False, "message": "no engagement for this account"}, 404)
            tool_key = str(body.get("tool") or "").strip()
            target = str(body.get("target") or "").strip() or None
            if target:                       # refuse out-of-scope before anything runs
                try:
                    eng.scope.require(normalise(target))
                except Exception as exc:     # noqa: BLE001
                    return self._json({"ok": False, "message": str(exc)}, 400)
            ok, message = MANAGER.start_tool(eng, "attack", tool_key, target,
                                             username=user["username"])
            if ok:
                self.auth.audit("attack_run", user["username"], self._client_ip())
            return self._json({"ok": ok, "message": message,
                               "tool": tool_key, "target": target or ""},
                              200 if ok else 409)
        if path == "/api/ingest":
            return self._handle_ingest(body, user)
        if path == "/api/projects/archive":
            return self._handle_archive(body, user)
        if path == "/api/stop":
            ok, message = MANAGER.stop()
            self.auth.audit("run_stop", user["username"], self._client_ip(), ok=ok)
            return self._json({"ok": ok, "message": message}, 200 if ok else 409)
        if path == "/api/settings":
            host = settings_mod.load()
            mine = settings_mod.user_store(user.get("owner") or user["username"])
            changed: list[str] = []

            # API keys and the LLM choice belong to the signed-in account: a
            # non-admin can set their own key and never touches another's.
            if isinstance(body.get("keys"), dict):
                for name, value in body["keys"].items():
                    if mine.set_key(str(name), str(value or "")):
                        changed.append(f"key:{name}")
            if isinstance(body.get("llm"), dict):
                mine.update_llm(body["llm"])
                changed.append("llm")

            # Everything that affects the host needs admin: limits and policy.
            host_changes = isinstance(body.get("ratelimit"), dict) or \
                "allow_open_registration" in body
            if host_changes and user.get("role") != "admin":
                if changed:
                    self.auth.audit("settings_update", user["username"],
                                    self._client_ip(), changed=changed, scope="account")
                    return self._json({"ok": True, "changed": changed,
                                       "settings": mine.public(), "account": user["username"],
                                       "note": "host limits are admin-only; your keys were saved"})
                return self._json({"ok": False,
                                   "message": "host limits are admin-only — your API keys are "
                                              "personal and can be saved from this page"}, 403)

            if isinstance(body.get("ratelimit"), dict):
                host.update_ratelimit(body["ratelimit"])
                changed.append("ratelimit")
            if "allow_open_registration" in body:
                self.auth.set_open_registration(bool(body["allow_open_registration"]))
                changed.append("allow_open_registration")

            self.auth.audit("settings_update", user["username"], self._client_ip(),
                            changed=changed)
            public = mine.public()
            public["ratelimit"] = host.ratelimit()
            return self._json({"ok": True, "changed": changed, "settings": public,
                               "account": user["username"],
                               "governor": engine.governor_preview(host.preferred_profile(),
                                                                   host.preferred_jobs())})
        if path == "/api/skill":
            from . import skills as skills_mod

            state = skills_mod.status()
            markdown = skills_mod.render_skill() if qs.get("markdown", ["0"])[0] == "1" else ""
            return self._json({"status": state, "name": skills_mod.SKILL_NAME,
                               "markdown": markdown})
        if path == "/api/keys":
            token, record = self.auth.create_key(user["username"],
                                                 str(body.get("name") or "automation"))
            return self._json({"ok": True, "token": token, "key": record,
                               "note": "this token is shown once — store it now"})
        if path == "/api/keys/revoke":
            ok = self.auth.revoke_key(str(body.get("id", "")),
                                      None if user.get("role") == "admin" else user["username"])
            return self._json({"ok": ok}, 200 if ok else 404)
        if path == "/api/shot/delete":
            if user.get("role") != "admin":
                return self._json({"ok": False, "message": "admin only"}, 403)
            eng = _selected_eng(self.base, body.get("eng"),
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            name = str(body.get("name") or "")
            names = body.get("names") or ([name] if name else [])
            klass = str(body.get("class") or "").lower().strip()
            if klass or body.get("all"):
                # "delete everything that answered 403" - resolved here against the same
                # rows the UI shows, never a list sent from the browser
                names = shots_mod.filtered_names(
                    eng, needle=str(body.get("q") or ""), want_class=klass,
                    only_failed=bool(body.get("failed")))
            names = [str(n) for n in names if str(n).strip()]
            if not names:
                return self._json({"ok": False, "deleted": 0,
                                   "message": "nothing matched to delete"})
            if len(names) == 1:
                result = shots_mod.delete(eng, names[0])
                payload = {"ok": result["deleted"], **result,
                           "message": "" if result["deleted"]
                           else (result["reason"] or "nothing to delete")}
            else:
                result = shots_mod.delete_many(eng, names)
                payload = {"ok": result["deleted"] > 0, **result,
                           "message": f"deleted {result['files']} capture(s)"}
            self.auth.audit("screenshot_delete", user["username"], self._client_ip(),
                            eng=eng.name, names=names[:50], class_=klass,
                            count=len(names), **{k: v for k, v in result.items()
                                                 if k in ("files", "rows", "skipped")})
            return self._json(payload)

        if path == "/api/plan":
            if user.get("role") != "admin":
                return self._json({"ok": False, "message": "admin only"}, 403)
            saved = plan_mod.save(body.get("plan") or {})
            self.auth.audit("plan_update", user["username"], self._client_ip(),
                            phases=len(saved))
            return self._json({"ok": True, "plan": saved})
        if path == "/api/plan/reset":
            if user.get("role") != "admin":
                return self._json({"ok": False, "message": "admin only"}, 403)
            preset = str(body.get("preset") or "default")
            saved = plan_mod.reset(useful=(preset == "useful"))
            self.auth.audit("plan_reset", user["username"], self._client_ip(),
                            preset=preset)
            return self._json({"ok": True, "plan": saved, "preset": preset})
        if path == "/api/notes/save":
            eng = _selected_eng(self.base, body.get("eng"),
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            try:
                note = notes_mod.save(eng, body.get("id") or None, body.get("body") or "",
                                      title=body.get("title"), tags=body.get("tags"),
                                      phase=str(body.get("phase") or ""),
                                      host=str(body.get("host") or ""),
                                      template=str(body.get("template") or ""))
            except ValueError as exc:
                return self._json({"ok": False, "message": str(exc)}, 400)
            return self._json({"ok": True, "note": note})
        if path == "/api/notes/delete":
            eng = _selected_eng(self.base, body.get("eng"),
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            try:
                gone = notes_mod.delete(eng, str(body.get("id") or ""))
            except ValueError as exc:
                return self._json({"ok": False, "message": str(exc)}, 400)
            return self._json({"ok": gone, "message": "" if gone else "no such note"})
        if path == "/api/notes/preview":
            return self._json({"ok": True, "html": notes_mod.render(str(body.get("body") or ""))})
        if path == "/api/engagement":
            return self._handle_new_engagement(body, user)
        if path == "/api/filters":
            eng = _selected_eng(self.base, body.get("eng"),
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            from . import filters as filters_mod
            saved = filters_mod.save(Path(eng.artifacts) / filters_mod.FILTER_FILE,
                                     body.get("patterns") or [])
            self.auth.audit("filters_set", user["username"], self._client_ip(),
                            eng=eng.name, count=len(saved))
            return self._json({"ok": True, "patterns": saved,
                               "summary": filters_mod.summary(saved)})

        if path == "/api/session":
            eng = _selected_eng(self.base, body.get("eng"),
                                owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "no engagement"}, 404)
            from . import sessions as sessions_mod
            if body.get("clear"):
                sessions_mod.clear(eng)
                self.auth.audit("session_clear", user["username"], self._client_ip(),
                                eng=eng.name)
                return self._json({"ok": True, **sessions_mod.for_display(eng)})
            try:
                sessions_mod.save(eng, cookies=body.get("cookies") or "",
                                  headers=body.get("headers") or [],
                                  user_agent=body.get("user_agent") or "")
            except sessions_mod.SessionError as exc:
                return self._json({"ok": False, "message": str(exc)}, 400)
            display = sessions_mod.for_display(eng)
            # the audit line records names only: an authenticated session is a credential
            self.auth.audit("session_set", user["username"], self._client_ip(),
                            eng=eng.name, headers=display["header_names"],
                            cookies=bool(body.get("cookies")),
                            user_agent=bool(body.get("user_agent")))
            return self._json({"ok": True, **display})

        if path == "/api/scope":
            return self._handle_scope(body, user)
        if path == "/api/scope/remove":
            return self._handle_scope_remove(body, user)
        if path == "/api/skill/install":
            if user.get("role") != "admin":
                return self._json({"ok": False, "message": "admin only"}, 403)
            from . import skills as skills_mod

            target = body.get("dir") or None
            result = skills_mod.install(target, force=bool(body.get("force", True)))
            self.auth.audit("skill_install", user["username"], self._client_ip(),
                            path=result.get("path"), written=result.get("written"))
            return self._json({"ok": True, **result,
                               "status": skills_mod.status(target)})

        if path == "/api/ask":
            eng = _selected_eng(self.base, body.get("eng"), owner=user.get("owner") or user["username"])
            if not eng:
                return self._json({"ok": False, "message": "unknown engagement"}, 404)
            history = body.get("history") or []
            if not isinstance(history, list):
                history = []
            try:
                result = explain_mod.ask(eng, str(body.get("question", "")), history,
                                         username=user.get("owner") or user["username"])
            except explain_mod.LLMError as exc:
                return self._json({"ok": True, "ready": False, "hint": str(exc),
                                   "scope": eng.scope.summary()})
            except ValueError as exc:
                return self._json({"ok": False, "message": str(exc)}, 400)
            self.auth.audit("ask", user["username"], self._client_ip(),
                            eng=eng.name, refused=result.get("refused", False),
                            blocked=result.get("blocked"))
            return self._json({"ok": True, **result})

        if path == "/api/explain":
            return self._handle_explain(body, user)

        if path != "/api/run":
            return self._json({"ok": False, "message": "not found"}, 404)

        eng = _selected_eng(self.base, body.get("eng"), owner=user.get("owner") or user["username"])
        if not eng:
            return self._json({"ok": False, "message": "unknown engagement"}, 404)
        raw = body.get("phases") or [1, 3, 5, 7]
        if not isinstance(raw, (list, tuple)):
            raw = [raw]
        numbers = []
        for item in raw:
            # accept 3, "3" and "3,5"; ignore nulls and junk rather than failing the run
            for chunk in str(item).replace(" ", "").split(","):
                if not chunk:
                    continue
                try:
                    value = int(float(chunk))
                except (TypeError, ValueError):
                    continue
                if value in phases_mod.PHASES and value not in numbers:
                    numbers.append(value)
        if not numbers:
            return self._json({"ok": False,
                               "message": f"no valid phase numbers in {raw!r} (expected 1-{max(phases_mod.PHASES)})"},
                              400)
        bad = [n for n in numbers if n not in phases_mod.PHASES]
        if bad:
            return self._json({"ok": False, "message": f"unknown phases {bad}"}, 400)
        active = bool(body.get("active")) or any(phases_mod.PHASES[n]["active"] for n in numbers)
        if active and not body.get("allow_active"):
            return self._json({"ok": False, "message": "active phases need allow_active:true"}, 403)

        self.auth.audit("run", user["username"], self._client_ip(), eng=eng.name,
                        phases=sorted(numbers), active=active)
        cfg = settings_mod.load()
        ok, message = MANAGER.start(
            eng, sorted(numbers),
            profile=body.get("profile") or cfg.preferred_profile(),
            jobs=body.get("jobs") or cfg.preferred_jobs(), deep=bool(body.get("deep")),
            active=active, inject=bool(body.get("inject")),
            username=user["username"],
        )
        return self._json({"ok": ok, "message": message}, 200 if ok else 409)

    # ------------------------------------------------------------- scope helpers
    def _handle_new_engagement(self, body: dict, user: dict) -> None:
        """Create a project from one target or a pasted list of them.

        ``*.a.com, *.b.com 10.0.0.0/24`` used to be rejected as one malformed domain. Now
        the first domain becomes the project's own domain and everything else becomes
        scope, so a bug-bounty programme with several wildcards is one project.
        """
        raw = str(body.get("domain", "")).strip()
        accepted, rejected = classify_many(raw)
        scope_raw = body.get("scope") or []
        if isinstance(scope_raw, str):
            scope_raw = [scope_raw]
        scope_accepted, scope_rejected = classify_many(list(scope_raw) if
                                                       isinstance(scope_raw, (list, tuple))
                                                       else [scope_raw])
        rejected += scope_rejected
        accepted += [e for e in scope_accepted if e not in accepted]

        if not accepted:
            return self._json({"ok": False,
                               "message": "nothing usable as a target"
                                          + (f" (ignored: {', '.join(rejected[:4])})"
                                             if rejected else "")}, 400)
        kind, host = accepted[0]
        # keep the wildcard marker for the same reason the CLI does
        extras = [(f"*.{h}" if k == "wildcard" else h)
                  for k, h in accepted[1:] if (k, h) != (kind, host)]
        try:
            eng = Engagement.create(raw or host, self.base, body.get("name") or None, extras,
                                    owner=user.get("owner") or user["username"])
        except ValueError as exc:
            return self._json({"ok": False, "message": str(exc)}, 400)
        self.auth.audit("engagement_create", user["username"], self._client_ip(),
                        eng=eng.name, domain=eng.domain, kind=kind,
                        extra=len(extras), rejected=len(rejected))
        current = user.get("username")
        rows = project_rows(self.base, eng.name, owner=user.get("owner") or user["username"])
        new_row = next((r for r in rows if r["slug"] == eng.name), None)
        return self._json({"ok": True, "eng": eng.name, "domain": eng.domain,
                           "scope": eng.scope.as_list(), "rejected": rejected,
                           "project": new_row, "projects": rows, "user": current,
                           "engagements": Engagement.list_all(self.base)})

    def _handle_ingest(self, body: dict, user: dict) -> None:
        """Store browser-extension traffic for one engagement (scope enforced here)."""
        owner = user.get("owner") or user["username"]
        slug = str(body.get("engagement") or "").strip()
        eng = _selected_eng(self.base, slug or None, owner=owner)
        if eng is None:
            return self._json({"ok": False,
                               "message": "no engagement for this account "
                                          f"(asked for {slug or 'the default one'})"}, 404)
        urls = body.get("urls") or []
        requests = body.get("requests") or []
        if not isinstance(urls, list) or not isinstance(requests, list):
            return self._json({"ok": False, "message": "urls and requests must be arrays"}, 400)
        result = ingest_mod.ingest(
            eng, urls, requests,
            source=str(body.get("source") or "browser")[:32],
            note=str(body.get("note") or "")[:200],
        )
        if result.accepted or result.requests_stored:
            self.auth.audit("ingest", user["username"], self._client_ip())
        return self._json({"ok": True, **result.as_dict(),
                           "engagement": eng.domain, "slug": eng.name})

    def _handle_archive(self, body: dict, user: dict) -> None:
        if user.get("role") != "admin":
            return self._json({"ok": False, "message": "admin only"}, 403)
        eng = _selected_eng(self.base, str(body.get("eng") or ""), owner=user.get("owner") or user["username"])
        if not eng:
            return self._json({"ok": False, "message": "unknown engagement"}, 404)
        if MANAGER.busy() and (MANAGER.current or {}).get("eng") == eng.name:
            return self._json({"ok": False, "message": "stop the run before archiving"}, 409)
        trash = self.base / ".trash"
        trash.mkdir(parents=True, exist_ok=True)
        target = trash / f"{eng.name}-{int(time.time())}"
        try:
            eng.root.replace(target)
        except OSError as exc:
            return self._json({"ok": False, "message": f"could not move: {exc}"}, 500)
        self.auth.audit("engagement_archive", user["username"], self._client_ip(),
                        eng=eng.name, moved_to=str(target))
        return self._json({"ok": True, "archived": eng.name, "moved_to": str(target),
                           "projects": project_rows(self.base, owner=user.get("owner") or user["username"])})

    def _handle_scope(self, body: dict, user: dict) -> None:
        eng = _selected_eng(self.base, body.get("eng"), owner=user.get("owner") or user["username"])
        if not eng:
            return self._json({"ok": False, "message": "unknown engagement"}, 404)
        raw = body.get("values") or body.get("value") or ""
        accepted, rejected = classify_many(raw)
        if not accepted:
            return self._json({"ok": False,
                               "message": "nothing usable in that list"
                               + (f" (rejected: {', '.join(rejected[:4])})" if rejected else "")},
                              400)
        added: list[str] = []
        for kind, host in accepted:
            added += eng.scope.add_entry(kind, host)
        eng.save_scope()
        covered_by = ""
        if not added:
            first = accepted[0][1]
            for existing in eng.scope.as_list():
                if existing.startswith("*.") and first.endswith(existing[2:]):
                    covered_by = existing
                    break
            covered_by = covered_by or "an existing entry"
        self.auth.audit("scope_add", user["username"], self._client_ip(),
                        eng=eng.name, entries=[h for _, h in accepted],
                        added=added, rejected=rejected)
        return self._json({"ok": True, "added": added, "covered_by": covered_by,
                           "rejected": rejected, "count": len(accepted),
                           "entries": eng.scope.as_list(), "eng": eng.name})

    def _handle_scope_remove(self, body: dict, user: dict) -> None:
        eng = _selected_eng(self.base, body.get("eng"), owner=user.get("owner") or user["username"])
        if not eng:
            return self._json({"ok": False, "message": "unknown engagement"}, 404)
        entry = str(body.get("entry", "")).strip().lower()
        before = len(eng.scope.as_list())
        eng.scope.entries = [e for e in eng.scope.entries if e != entry]
        eng.scope.nets = [n for n in eng.scope.nets if str(n) != entry]
        if len(eng.scope.as_list()) == before:
            return self._json({"ok": False, "message": "entry not in scope"}, 404)
        if not eng.scope.as_list():
            return self._json({"ok": False, "message": "refusing to empty the scope"}, 400)
        eng.save_scope()
        self.auth.audit("scope_remove", user["username"], self._client_ip(),
                        eng=eng.name, entry=entry)
        return self._json({"ok": True, "entries": eng.scope.as_list()})

    # --------------------------------------------------------------- API detail
    def _handle_explain(self, body: dict, user: dict) -> None:
        eng = _selected_eng(self.base, body.get("eng"), owner=user.get("owner") or user["username"])
        if not eng:
            return self._json({"error": "unknown engagement"}, 404)
        try:
            if body.get("artifact"):
                result = explain_mod.explain_artifact(eng, str(body["artifact"]),
                                                      username=user.get("owner") or user["username"])
            elif body.get("text"):
                result = explain_mod.explain_finding(eng, str(body["text"])[:20000],
                                                     username=user.get("owner") or user["username"])
            else:
                result = explain_mod.explain_summary(eng, username=user.get("owner") or user["username"])
        except FileNotFoundError as exc:
            return self._json({"error": str(exc)}, 404)
        except ValueError as exc:
            return self._json({"error": str(exc)}, 403)
        except explain_mod.LLMError as exc:
            return self._json({"error": f"provider error: {exc}"}, 502)
        payload = {k: result.get(k) for k in ("text", "cached", "model", "cards", "usage")}
        if result.get("ready") is False:
            payload["hint"] = result.get("hint")
        return self._json(payload)

    def _history(self, eng: Engagement, limit: int = 25) -> list[dict]:
        """Recent tool calls, so the log pane is not empty before the first run."""
        path = eng.logs / "commands.jsonl"
        if not path.exists():
            return []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()[-limit:]
        except OSError:
            return []
        out = []
        for line in lines:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("skipped"):
                continue
            out.append({"kind": "cmd", "label": row.get("phase"), "rc": row.get("returncode"),
                        "lines": row.get("lines"), "seconds": row.get("seconds"),
                        "ts": row.get("ts", 0)})
        out.sort(key=lambda row: row.get("ts") or 0)     # oldest first, never interleaved
        return out

    def _state(self, since: int, eng_slug: str | None, owner: str | None = None) -> dict:
        eng = _selected_eng(self.base, eng_slug, owner=owner)
        statuses = eng.meta.get("phases", {}) if eng else {}
        # Read the profile from settings *now*, not from the value the server started
        # with: after a change in Settings the header pill kept showing the old profile
        # while the selector showed the new one.
        cfg = settings_mod.load()
        requested = (cfg.ratelimit() or {}).get("profile") or "auto"
        gov = Governor.auto(cfg.preferred_profile(), cfg.preferred_jobs(),
                            overrides=cfg.governor_overrides())
        snapshot = MANAGER.snapshot(since)
        if not snapshot["events"] and eng and since == 0:
            # Replay the on-disk log only for a fresh page; the client also
            # de-duplicates, so a repeated poll cannot duplicate the feed.
            snapshot["events"] = self._history(eng)
        return {
            "host": {"os": os.uname().sysname + " " + os.uname().release,
                     "cores": os.cpu_count()},
            "gov": {**gov.describe(), "requested": requested},
            "load": current_load(),
            "engagements": [row for row in Engagement.list_all(self.base)
                            if owner is None or (row.get("owner") or "local") == owner.lower()],
            "selected": eng.name if eng else None,
            "domain": eng.domain if eng else None,
            # Overview lists the same units the Workflow view shows: a phase is what runs,
            # a round is how the workflow names it. A phase can serve several rounds
            # (5 is rounds 2, 4 and 6), so carry every round it backs.
            "phases": _phases_in_workflow_order(),
            "statuses": statuses,
            "counts": eng.counts() if eng else {},
            # parsed-row counts, so the overview strip and the Metadata chips cannot disagree
            "findings": (findings_summary_counts(eng) if eng else
                         {"params": 0, "secrets": 0, "other": 0}),
            "manager": snapshot,
            "running": _running_info(snapshot),
        }


def findings_summary_counts(eng) -> dict:
    """Parsed-row counters for the state payload; a parse error must not kill the poll."""
    try:
        from . import findings as findings_mod

        return findings_mod.counts_cached(eng)
    except Exception:                                   # noqa: BLE001 - never fatal
        return {"params": 0, "secrets": 0, "other": 0}


def _phases_in_workflow_order() -> list[dict]:
    """Phases in the order the engine runs them, each carrying the round it backs.

    Overview and Workflow describe the same list in the same order; the engine's
    ``_canonical_order`` is the single source of that order, so a card can never promise a
    sequence the run would not follow.
    """
    from . import engine as engine_mod

    ordered = engine_mod._canonical_order(sorted(phases_mod.PHASES))
    return [_phase_with_rounds(n) for n in ordered]


def _phase_with_rounds(number: int) -> dict:
    """Phase metadata plus the workflow round(s) that use it."""
    meta = phases_mod.meta(number)
    rounds = [{"round": spec["round"], "title": spec["title"], "key": spec["key"]}
              for spec in workflow_mod.ROUNDS if spec["phase"] == number]
    meta["rounds"] = rounds
    # the tools this phase will actually run, in order — the plan, not the code order
    meta["tools"] = plan_mod.order_keys(number, list(plan_mod.STEPS.get(number, ())))
    if rounds:
        # the first round is the one this phase is "about"; the rest reuse it
        meta["round"] = rounds[0]["round"]
        meta["round_title"] = rounds[0]["title"]
    return meta


def _running_info(snapshot: dict) -> dict:
    """What is executing right now, for the Workflow cards.

    A single-tool run says so directly (``current.tool``). A phase run is a sequence
    of tools, so the most recent ``start`` event names the one holding the slot — that
    is what lets a card show "running" without polling a second endpoint.
    """
    current = snapshot.get("current") or {}
    if current.get("tool"):
        return {"key": current["tool"], "kind": current.get("kind", "attack"),
                "name": current.get("name") or current["tool"], "busy": True}
    if snapshot.get("busy"):
        tool = snapshot.get("running_tool") or ""
        if tool:
            # the label *is* the tool key for recon tools, so the card can match it
            return {"key": tool, "kind": "phase", "name": tool, "busy": True}
        return {"key": "", "kind": "phase", "name": "", "busy": True}
    return {"key": "", "kind": "", "name": "", "busy": False}


def _open_dashboard(url: str) -> None:
    """Open the dashboard in a browser, falling back across the desktop launchers.

    ``webbrowser.open`` returns False and stays quiet when no opener is configured —
    common on minimal Arch installs without xdg-utils — so try the usual launchers and
    fall back to printing the URL.
    """
    try:
        if webbrowser.open(url):
            return
    except Exception:  # noqa: BLE001 - webbrowser raises a zoo of errors
        pass
    for argv in (["xdg-open", url], ["gio", "open", url],
                 ["sensible-browser", url], ["x-www-browser", url]):
        if not shutil.which(argv[0]):
            continue
        try:
            done = subprocess.run(argv, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=10)
            if done.returncode == 0:
                return
        except (OSError, subprocess.SubprocessError):
            continue
    print(f"no browser launcher found — open this URL yourself: {url}")
    print("  (install xdg-utils on Arch/Debian, or copy the address into your browser)")


def serve(host: str = "127.0.0.1", port: int = 8787, base: Path | None = None,
          open_browser: bool = False, profile: str = "auto", jobs: int | None = None,
          token: str | None = None) -> int:
    """Start the dashboard.

    Accounts are required: the first one is created from /register and becomes
    admin. ``token`` is an optional API credential for automation (it bypasses
    login for /api/* calls) — handy for scripts, not for humans.
    """
    base = (base or Path.cwd()).resolve()
    loopback = host in ("127.0.0.1", "localhost", "::1")
    auth = Auth()

    Handler.base = base
    # A server that comes back after a crash or a restart must not present the phases of
    # the dead run as live: clear those markers once, before anyone connects.
    try:
        for row in Engagement.list_all(base):
            Engagement.find(base, row["slug"]).reconcile_running(set())
    except Exception:
        pass
    Handler.profile = profile
    Handler.jobs = jobs
    Handler.token = token
    Handler.auth = auth

    try:
        httpd = ThreadingHTTPServer((host, port), Handler)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print(f"port {port} is already in use — the dashboard may already be running.")
            print(f"  see what holds it : ss -ltnp | grep :{port}")
            print(f"  or use another one: reconx serve --port {port + 1}")
            return 2
        if exc.errno == errno.EACCES:
            print(f"permission denied binding {host}:{port} — ports below 1024 need root.")
            print("  use reconx serve --port 8787 and put a TLS proxy in front.")
            return 2
        raise
    url = f"http://{host}:{port}/"
    print(f"reconx dashboard → {url}")
    print(f"engagements      → {base}")
    print(f"accounts         → {auth.user_count} registered"
          + ("  (first run: register the admin account)" if not auth.user_count else ""))
    gov = engine.governor_preview(profile, jobs)
    print(f"governor         → {gov['profile']} (jobs {gov['jobs']}, "
          f"rss/child {gov['max_rss_mb']}MB)")
    if token:
        print("api token        → set (x-reconx-token bypasses login for /api/*)")
    if not loopback:
        print("note             → bound off-loopback: put it behind a TLS proxy")
    print("ctrl-c to stop")
    if open_browser:
        # Deferred so the server is accepting before the tab connects.
        threading.Timer(0.8, lambda: _open_dashboard(f"http://{'127.0.0.1' if loopback else host}:{port}/")).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
    return 0
