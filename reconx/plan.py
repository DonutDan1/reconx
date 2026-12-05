"""Which tools run, in which order — per phase, per host.

The default is the order the phase code itself uses, which is the order that has been
tested: discovery before consolidation, what the next step needs before what it does not.
The plan lets an operator switch a tool off (it is broken on their box, or they do not
want to send that traffic) and move the independent ones around.

Two different things are configurable here:

* ``enabled`` is honoured everywhere — a disabled tool is never invoked, in any phase.
* ``order`` is honoured by the phases whose tools are independent of each other
  (1, 9, 11, 12, 13). Phases that feed one tool into the next keep their dependency order
  no matter what the plan says; :func:`ordering_phases` names them for the UI.
"""
from __future__ import annotations

import re

# The order each phase invokes its tools today (read from the phase source).
STEPS: dict[int, tuple[str, ...]] = {
    1: ("subfinder", "assetfinder", "crt.sh", "chaos", "findomain", "github-subdomains", "amass"),
    2: ("puredns", "massdns", "dnsx", "dnscan", "gungnir", "gotator", "ffuf"),
    3: ("asnmap", "spk", "dnsx", "tldbrute"),
    4: ("favirecon", "httpx", "analyticsrelationships", "cdncheck", "favfreak"),
    5: ("anew", "dnsx", "httpx", "whatweb", "gowitness"),
    6: ("ffuf", "hosthunter"),
    7: ("waybackurls", "gau", "gauplus", "katana", "gospider", "hakrawler",
        "arjun", "x8", "qsreplace"),
    8: ("subjs", "jsluice", "jsleak", "mantra", "js-recon", "gitleaks", "trufflehog"),
    9: ("feroxbuster", "dirsearch", "ffuf", "bfac", "roboxtractor", "github-endpoints"),
    10: ("gitdorker", "trufflehog", "metafinder", "shhgit"),
    11: ("naabu", "nmap"),
    12: ("nuclei", "sqlmap", "dalfox"),
    13: ("subzy", "subjack", "dnsx"),
    14: (),
}

# Phases that can honour a custom order (their tools do not consume one another's output).
ORDERING_PHASES = (1, 9, 11, 12, 13)

# The chain most runs want: everything that makes the next phase possible, nothing that
# merely adds volume. This is what the "Most useful chain" preset selects.
USEFUL_CHAIN: dict[int, tuple[str, ...]] = {
    1: ("subfinder", "assetfinder", "crt.sh"),
    2: ("puredns", "dnsx"),
    3: ("asnmap", "dnsx"),
    4: ("favirecon", "cdncheck"),
    5: ("anew", "dnsx", "httpx", "whatweb"),
    6: ("ffuf",),
    7: ("katana", "gau", "arjun"),
    8: ("subjs", "jsluice", "js-recon", "gitleaks", "trufflehog"),
    9: ("feroxbuster", "bfac"),
    10: ("gitdorker", "trufflehog"),
    11: ("naabu", "nmap"),
    12: ("nuclei",),
    13: ("subzy",),
    14: (),
}


def defaults() -> dict[str, dict]:
    return {str(phase): {"order": list(keys), "enabled": list(keys)}
            for phase, keys in STEPS.items()}


def useful_chain() -> dict[str, dict]:
    out = {}
    for phase, keys in STEPS.items():
        chosen = list(USEFUL_CHAIN.get(phase, keys))
        out[str(phase)] = {"order": chosen, "enabled": chosen}
    return out


def normalise(raw: dict | None) -> dict[str, dict]:
    """Every phase present, every key that phase knows, unknown keys dropped."""
    base = defaults()
    for phase, keys in STEPS.items():
        entry = (raw or {}).get(str(phase)) if isinstance(raw, dict) else None
        if not isinstance(entry, dict):
            continue
        order = [k for k in (entry.get("order") or []) if k in keys]
        order += [k for k in keys if k not in order]
        enabled = [k for k in (entry.get("enabled") or []) if k in keys]
        base[str(phase)] = {"order": order, "enabled": enabled}
    return base


def load() -> dict[str, dict]:
    from . import settings as settings_mod

    try:
        raw = settings_mod.load().data.get("plan")
    except Exception:
        raw = None
    return normalise(raw)


def save(raw: dict) -> dict:
    from . import settings as settings_mod

    store = settings_mod.load()
    store.data["plan"] = normalise(raw)
    store.save()
    return store.data["plan"]


def reset(useful: bool = False) -> dict:
    return save(useful_chain() if useful else defaults())


def phase_plan(phase: int | None) -> dict:
    if not phase:
        return {}
    return load().get(str(phase), {})


def allows(key: str, phase: int | None = None) -> bool:
    """Is this tool switched on for this phase? Unknown phases allow everything."""
    if not phase:
        return True
    entry = load().get(str(phase))
    if not entry:
        return True
    enabled = entry.get("enabled") or []
    return key in enabled


def order_keys(phase: int | None, keys) -> list[str]:
    """Given candidate keys, return the enabled ones in the plan's order.

    A key the plan does not track (the Workflow view names some tools the phase calls
    through a helper, e.g. ``anew``/``dnsx`` in the consolidation round) is kept where
    the caller had it — dropping it would make a round look emptier than it runs.
    """
    if not phase:
        return list(keys)
    entry = load().get(str(phase), {})
    order = entry.get("order") or []
    enabled = set(entry.get("enabled", []))
    known = set(order)
    # tracked keys keep their positions in the caller's list but take the plan's ranking;
    # untracked keys keep both their position and their neighbours
    ranked = iter([k for k in order if k in keys and k in enabled])
    out: list[str] = []
    for key in keys:
        if key not in known:
            out.append(key)
        elif key in enabled:
            out.append(next(ranked, key))
    return out


def summary() -> dict:
    plan = load()
    return {
        "plan": plan,
        "steps": {str(k): list(v) for k, v in STEPS.items()},
        "ordering_phases": list(ORDERING_PHASES),
        "presets": {"default": defaults(), "useful": useful_chain()},
    }


def enabled_count(phase: int | None) -> tuple[int, int]:
    plan = phase_plan(phase)
    return len(plan.get("enabled") or []), len(plan.get("order") or [])
