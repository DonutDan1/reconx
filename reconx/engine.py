"""Run engine: builds a context, runs phases in order, streams events.

Shared by the CLI and the dashboard so both behave identically (same governor,
same scope enforcement, same artifact layout).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from . import phases as phases_mod, settings as settings_mod
from .governor import Governor
from .runner import RunCancelled, Runner
from .state import Engagement


@dataclass
class RunReport:
    eng: str
    domain: str
    profile: str
    requested: list[int]
    results: list[dict] = field(default_factory=list)
    tools: dict = field(default_factory=dict)
    tool_lines: dict = field(default_factory=dict)
    started: float = field(default_factory=time.time)
    finished: float | None = None

    def as_dict(self) -> dict:
        return {
            "eng": self.eng, "domain": self.domain, "profile": self.profile,
            "requested": self.requested, "results": self.results,
            "tools": self.tools, "tool_lines": self.tool_lines,
            "started": self.started, "finished": self.finished,
            "elapsed_s": round((self.finished or time.time()) - self.started, 1),
            "ok": all(r.get("status") in ("done", "skipped") for r in self.results),
        }


def resolve_phases(spec: str | None, active: bool, deep: bool) -> list[int]:
    """Translate a phase spec into an ordered list.

    ``passive`` -> 1,3,4,10      zero packets to the target (OSINT + archives)
    ``recon``   -> +5,7,8,13     in-scope HTTP probes, crawling, takeover DNS
    ``active``  -> +2,6,9,11,12  bruteforce, fuzzing, port/vuln scanning
    ``all``     -> 1..13         active phases still need --active to run
    """
    if not spec or spec in ("recon", "default"):
        return [1, 3, 4, 5, 7, 8, 10, 13]
    if spec == "passive":
        return [1, 3, 4, 10]
    if spec == "all":
        return list(range(1, 15))
    if spec == "active":
        return [1, 2, 3, 5, 6, 7, 8, 9, 11, 13]
    out: list[int] = []
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(chunk))
    bad = [n for n in out if n not in phases_mod.PHASES]
    if bad:
        raise ValueError(f"unknown phases: {bad}; valid range 1-14")
    return sorted(dict.fromkeys(out))


def run(
    eng: Engagement,
    numbers: list[int],
    *,
    profile: str = "auto",
    jobs: int | None = None,
    deep: bool = False,
    active: bool = False,
    inject: bool = False,
    dry_run: bool = False,
    caps: dict | None = None,
    on_event=None,
    cancel=None,
    username: str | None = None,
) -> RunReport:
    cfg = settings_mod.load()
    if (profile in (None, "", "auto")):
        profile = cfg.preferred_profile()
    if jobs is None:
        jobs = cfg.preferred_jobs()
    gov = Governor.auto(profile, jobs, overrides=cfg.governor_overrides())
    eng.meta["profile"] = gov.profile.name
    eng.meta["active"] = bool(active)
    eng.save()

    def emit(event: dict) -> None:
        if on_event:
            on_event(event)

    # Child tools get the *run owner's* keys, never another account's.
    user_env = settings_mod.store_for(username).env()
    tool_states: dict[str, int] = {}
    tool_lines: dict[str, int] = {}
    tool_seconds: float = 0.0

    def _tally(event: dict) -> None:
        nonlocal tool_seconds
        if event.get("kind") != "done":
            return
        state = event.get("state") or "done"
        tool_states[state] = tool_states.get(state, 0) + 1
        tool_lines[state] = tool_lines.get(state, 0) + int(event.get("lines") or 0)
        tool_seconds += float(event.get("seconds") or 0)

    def emit(event: dict) -> None:
        _tally(event)
        on_event(event)

    runner = Runner(gov, eng.logs, eng.artifacts, on_event=emit, dry_run=dry_run,
                    extra_env=user_env, cancel=cancel)
    ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=deep, active=active,
                         inject=inject, opts={"caps": caps or {}})
    report = RunReport(eng=eng.name, domain=eng.domain, profile=gov.profile.name,
                       requested=numbers)
    emit({"kind": "run_start", "eng": eng.name, "domain": eng.domain,
          "phases": numbers, "gov": gov.describe(), "dry_run": dry_run})

    for number in numbers:
        if cancel is not None and cancel.is_set():
            break
        emit({"kind": "phase_start", "phase": number,
              "name": phases_mod.PHASES[number]["name"]})
        try:
            result = phases_mod.run_phase(ctx, number)
        except RunCancelled:
            emit({"kind": "phase_cancelled", "phase": number,
                  "name": phases_mod.PHASES[number]["name"]})
            report.results.append({"phase": number, "status": "cancelled",
                                   "count": 0, "elapsed_s": 0.0})
            break
        report.results.append(result)
        emit({"kind": "phase_done", "phase": number, "status": result.get("status"),
              "count": result.get("count", 0), "elapsed_s": result.get("elapsed_s")})
    report.finished = time.time()
    report.tools = dict(tool_states)
    report.tool_lines = dict(tool_lines)
    emit({"kind": "run_done", **report.as_dict(),
          "tools": dict(tool_states), "tool_lines": dict(tool_lines),
          "tool_seconds": round(tool_seconds, 1)})
    return report


def governor_preview(profile: str = "auto", jobs: int | None = None) -> dict:
    cfg = settings_mod.load()
    if profile in (None, "", "auto"):
        profile = cfg.preferred_profile()
    if jobs is None:
        jobs = cfg.preferred_jobs()
    return Governor.auto(profile, jobs, overrides=cfg.governor_overrides()).describe()
