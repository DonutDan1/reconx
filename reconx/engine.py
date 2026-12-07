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


def tool_failures(done: dict, warns: dict) -> list[dict]:
    """Turn a phase's tool events into "what failed and why", for the Overview.

    ``done`` maps a tool label to its ``done`` event (state, rc, seconds); ``warns`` maps
    the label to the stderr tail the runner captured. States that mean "ran fine, nothing
    to say" (ok, empty) are not failures — reporting them would be noise.
    """
    out: list[dict] = []
    for label, event in done.items():
        state = event.get("state") or "done"
        if state in ("ok", "empty"):
            continue
        reason = {
            "skipped": "not installed (no binary on PATH)",
            "timeout": f"timed out after {event.get('seconds', '?')}s",
            "killed": "killed — exceeded the memory cap",
            "stopped": "stopped by the operator",
            "nofetch": "endpoint not fetchable over HTTP",
        }.get(state)
        if reason is None:
            reason = f"exit code {event.get('rc')}"
            tail = [line.strip() for line in (warns.get(label) or "").splitlines() if line.strip()]
            if tail:
                reason += " — " + tail[-1][:160]
        out.append({"tool": label, "state": state, "reason": reason})
    return out[:20]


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


# For an IP or CIDR project the shape of the work is different: there are no names to
# scrape, so the sweep has to come first and the probe/port rounds follow it.
ADDRESS_ORDER = (7, 3, 9, 6, 4, 5, 8, 10, 11, 12, 13, 14, 1, 2)


def _canonical_order(numbers, address_target: bool = False) -> list[int]:
    """The order phases actually run in: the workflow's, then anything it does not list."""
    try:
        from . import workflow

        order = list(ADDRESS_ORDER) if address_target else [
            int(spec["phase"]) for spec in workflow.ROUNDS]
    except Exception:                                     # noqa: BLE001 - never fatal
        order = []
    wanted = list(numbers)
    out: list[int] = []
    for number in order:
        if number in wanted and number not in out:
            out.append(number)
    for number in sorted(n for n in wanted if n not in out):
        out.append(number)
    return out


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
    only: str | None = None,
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

    # What each tool did inside the phase currently running: "done" carries the state,
    # "warn" carries the reason the runner already worked out (exit code, memory cap,
    # stderr tail). Persisted per phase so the Overview can explain a failure instead of
    # just showing a zero.
    phase_tools: dict = {"done": {}, "warn": {}}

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
        kind = event.get("kind")
        if kind == "phase_start":
            phase_tools["done"] = {}
            phase_tools["warn"] = {}
        elif kind == "done" and event.get("label"):
            phase_tools["done"][str(event["label"])] = event
        elif kind == "skip" and event.get("label"):
            # the runner emits `skip` when the binary is not on PATH — that is exactly
            # the "why did this phase deliver nothing" answer the Overview needs
            phase_tools["done"][str(event["label"])] = {
                "state": "skipped", "tool": event["label"],
                "reason": (event.get("reason") or "")[:160],
            }
        elif kind == "warn" and event.get("label"):
            phase_tools["warn"].setdefault(str(event["label"]), event.get("stderr") or "")
        elif kind == "phase_done":
            failures = tool_failures(phase_tools["done"], phase_tools["warn"])
            states = {label: (info.get("state") or "done")
                      for label, info in phase_tools["done"].items()}
            # A tool switched off in the plan never reaches the runner, so it used to show
            # up as "pending" forever. Name it, so the round explains itself.
            from . import plan as plan_mod, registry as registry_mod
            for key in plan_mod.STEPS.get(int(event["phase"]), ()):
                if key in states:
                    continue
                entry = registry_mod.get(key)
                if entry is None or not entry.available:
                    continue
                if not plan_mod.allows(key, int(event["phase"])):
                    states[key] = "off-in-plan"
            if failures or states:
                eng.set_phase(int(event["phase"]), event.get("status") or "done",
                              tool_failures=failures,
                              tool_states=states)
                event = {**event, "tool_failures": failures, "tool_states": states}
        _tally(event)
        if on_event is not None:      # engine.run(on_event=None) is legal: CLI and tests
            on_event(event)

    runner = Runner(gov, eng.logs, eng.artifacts, on_event=emit, dry_run=dry_run,
                    extra_env=user_env, cancel=cancel)
    ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=deep, active=active,
                         inject=inject, opts={"caps": caps or {}}, only=only)
    # one budget for the whole phase: a phase whose tools each run to their own ceiling
    # can block a whole engagement (nuclei alone timed out at 3600 s five times)
    ctx.budget = float(getattr(gov.profile, "phase_budget", 1800))
    # Phases depend on each other (5 merges what 1 found, 4 needs 5's live hosts), so the
    # order is fixed no matter what order a caller passes. It is the *workflow* order now,
    # not 1..14: numeric put origin-IP (4) before alive detection (5) and ports (11)
    # before the ASN/CIDR map (3) that feeds it.
    # A CIDR anywhere in scope makes this an address workflow too: the sweep has to run
    # before anything probes hosts, or phase 5 finds nothing to probe.
    scope_nets = getattr(getattr(eng, "scope", None), "nets", None) or []
    address_target = (str((getattr(eng, "meta", {}) or {}).get("target_kind") or "")
                      in ("ip", "cidr")) or bool(scope_nets)
    numbers = _canonical_order(dict.fromkeys(int(n) for n in numbers), address_target)
    # A previous run that died left phases "running". Clear those before we start, but
    # keep the phases of *this* run as they are (they are about to be set again anyway).
    try:
        eng.reconcile_running(set(numbers))
    except Exception:
        pass
    report = RunReport(eng=eng.name, domain=eng.domain, profile=gov.profile.name,
                       requested=numbers)
    emit({"kind": "run_start", "eng": eng.name, "domain": eng.domain,
          "phases": numbers, "gov": gov.describe(), "dry_run": dry_run})

    for number in numbers:
        if cancel is not None and cancel.is_set():
            break
        # the plan is per phase: which tools are on, and in what order
        ctx.phase = number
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
