"""Prove the tools actually work, not just that a binary exists on PATH.

``reconx doctor`` answers "is it installed". This answers "does it run": every candidate
is invoked with a cheap argument (``--version`` or ``--help``), and the output is judged —
a Python traceback, a missing shared library or an "unrecognised argument" crash is a
broken install even though ``which`` found the file.

Nothing here touches a target: probes are version/help calls only.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from . import attacktools as attack_mod
from . import registry

#: Arguments tried in order; a tool only needs one of them to answer.
PROBES: tuple[tuple[str, ...], ...] = (
    ("--version",), ("-version",), ("version",), ("--help",), ("-h",),
)

#: Output that means the install is broken no matter the exit code.
BROKEN = re.compile(
    r"Traceback \(most recent call last\)"
    r"|ModuleNotFoundError|ImportError: |No module named"
    r"|cannot open shared object file|error while loading shared libraries"
    r"|command not found|No such file or directory"
    r"|Permission denied|Exec format error|bad ELF magic"
    r"|SyntaxError|IndentationError|AttributeError: |TypeError: ",
    re.I,
)

#: Output that looks like a healthy answer to a version/help probe.
ANSWERED = re.compile(r"\bv?\d+\.\d+(\.\d+)?\b|usage:|Usage:|options:|flags:|help", re.I)

#: Output that only means "this probe cannot work without a terminal", not "broken".
INCONCLUSIVE = re.compile(r"Input is not a terminal|EOFError|prompt_toolkit"
                          r"|stdin is not a tty|no TTY|Terminal required", re.I)

#: When several lines match, the one naming the actual cause is more useful than
#: "Traceback (most recent call last):".
CAUSE = re.compile(r"ModuleNotFoundError|ImportError|error while loading"
                   r"|No such file or directory|Permission denied|Exec format"
                   r"|SyntaxError|AttributeError|TypeError|cannot open", re.I)

TIMEOUT_S = 20


def _judge(result: subprocess.CompletedProcess | None, output: str, seconds: float) -> dict:
    """Turn one invocation into a state, the way the runner judges recon tools."""
    if result is None:
        return {"state": "hung", "reason": f"no answer within {TIMEOUT_S}s", "seconds": seconds}
    if INCONCLUSIVE.search(output or ""):
        return {"state": "inconclusive", "reason": "needs a terminal — probe skipped",
                "seconds": seconds}
    bad = BROKEN.search(output or "")
    if bad:
        cause = next((line.strip() for line in (output or "").splitlines()
                      if CAUSE.search(line)), "")
        return {"state": "broken", "reason": (cause or bad.group(0))[:180],
                "seconds": seconds}
    if result.returncode in (126, 127):
        return {"state": "broken", "reason": f"cannot execute (rc {result.returncode})",
                "seconds": seconds}
    if result.returncode == 0:
        return {"state": "ok", "reason": _version_line(output) or "exit 0", "seconds": seconds}
    if ANSWERED.search(output or ""):
        # plenty of tools print usage and exit non-zero for an unknown flag
        return {"state": "ok", "reason": _version_line(output) or "printed usage", "seconds": seconds}
    tail = [line for line in (output or "").splitlines() if line.strip()]
    return {"state": "failed", "reason": (tail[-1][:180] if tail else f"rc {result.returncode}"),
            "seconds": seconds}


def _version_line(output: str) -> str:
    for line in (output or "").splitlines():
        if re.search(r"\bv?\d+\.\d+", line):
            return line.strip()[:120]
    return ""


def probe(key: str) -> dict:
    """Run one tool through the probes and report what happened."""
    tool = registry.get(key)
    if tool is None:
        attack = attack_mod.TOOLS.get(key)
        if attack is None:
            return {"tool": key, "state": "unknown", "reason": "not in the catalogue"}
        bins = attack.bins or (key,)
    else:
        bins = tool.bins

    def _locate(name: str) -> str | None:
        found = shutil.which(name)
        if found:
            return found
        if "/" in name:                      # "Finder/gitfinder.py": repo-relative
            root = registry.TOOLS_DIR / key
            candidate = root / name
            if candidate.is_file():
                return str(candidate)
        return None

    binary = next((path for path in (_locate(name) for name in bins) if path), None)
    if not binary:
        return {"tool": key, "state": "missing", "reason": "no binary on PATH",
                "path": None, "seconds": 0.0}

    last = None
    for args in PROBES:
        started = time.time()
        try:
            result = subprocess.run([binary, *args], capture_output=True, text=True,
                                    timeout=TIMEOUT_S, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            last = _judge(None, "", round(time.time() - started, 2))
            continue
        except (OSError, ValueError) as exc:
            return {"tool": key, "state": "broken", "reason": str(exc)[:160],
                    "path": binary, "seconds": round(time.time() - started, 2)}
        output = (result.stdout or "") + (result.stderr or "")
        verdict = _judge(result, output, round(time.time() - started, 2))
        verdict.update({"tool": key, "path": binary, "args": " ".join(args)})
        if verdict["state"] == "ok":
            return verdict
        if verdict["state"] == "inconclusive":
            last = verdict
            continue
        last = verdict
    last = last or {"state": "failed", "reason": "no probe answered", "seconds": 0.0}
    last.update({"tool": key, "path": binary})
    return last


def run(keys: list[str] | None = None, jobs: int = 8) -> list[dict]:
    """Probe every installed tool in the catalogue (or the keys given)."""
    if keys:
        targets = list(dict.fromkeys(keys))
    else:
        targets = list(dict.fromkeys([tool.key for tool in registry.TOOLS]
                                     + list(attack_mod.TOOLS)))

    def _one(key: str) -> dict:
        return probe(key)

    with ThreadPoolExecutor(max_workers=max(1, min(jobs, 16))) as pool:
        rows = list(pool.map(_one, targets))
    return sorted(rows, key=lambda row: (row["state"] != "ok", row["tool"]))
