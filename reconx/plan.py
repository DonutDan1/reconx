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
# The order the code in :mod:`reconx.phases` actually executes each phase's tools in.
# It is dependency order first (discovery before anything that consumes it, cheap local
# work before slow network work), frequency-of-yield second. A test in
# ``tests/test_plan.py`` derives this from the phase source, so the plan the UI shows and
# the order the engine runs cannot drift apart.
STEPS: dict[int, tuple[str, ...]] = {
    1: ("subfinder", "assetfinder", "crt.sh", "chaos", "findomain", "github-subdomains", "amass"),
    # brute force first (that is the phase's job), then the resolver-based fallbacks
    2: ("puredns", "massdns", "dnsx", "dnscan", "gungnir", "gotator", "ffuf"),
    # ASN map before the DNS pass it feeds, keyword search, then TLD expansion
    3: ("httpx", "whatweb", "gowitness"),
    4: ("waybackurls", "gau", "gauplus", "katana", "gospider", "hakrawler", "arjun"),
    # find the files, scan them locally (instant), then the tools that re-fetch the web
    5: ("subjs", "jsluice", "gitleaks", "trufflehog", "js-recon", "jsleak", "mantra"),
    6: ("feroxbuster", "dirsearch", "ffuf", "bfac", "roboxtractor", "github-endpoints"),
    7: ("asnmap", "spk", "dnsx", "tldbrute"),
    # favicon pivots need the hosts; the favicon fallback and CDN check come after
    8: ("favirecon", "httpx", "analyticsrelationships", "cdncheck", "favfreak"),
    # probe, fingerprint what answered, screenshot what is left
    9: ("naabu", "nmap"),
    10: ("nuclei", "sqlmap", "dalfox"),
    # the CNAME map is one DNS pass and narrows what the checkers probe
    11: ("dnsx", "subzy", "subjack"),
    12: ("gitdorker", "trufflehog", "metafinder", "shhgit"),
    13: ("ffuf", "hosthunter"),
    # archives (cheap, no traffic to the target) then active crawl, alternates, params last
    14: (),
}

# Phases whose tools can honour a custom order because they do not consume one another's
# output. Phases 2, 5, 7, 8 and 14 are chains: 2's permutations need 2's brute force, 5
# probes what 5 merged, 7's params need 7's crawl, 8's scans need 8's downloads, 14 sweeps
# one endpoint set.
ORDERING_PHASES = (1, 3, 4, 6, 9, 10, 11, 12, 13)

# The chain most runs want: everything that makes the next phase possible, nothing that
# merely adds volume. This is what the "Most useful chain" preset selects.
USEFUL_CHAIN: dict[int, tuple[str, ...]] = {
    1: ("subfinder", "assetfinder", "crt.sh"),
    2: ("puredns", "dnsx"),
    3: ("httpx", "whatweb"),
    4: ("katana", "gau", "arjun"),
    5: ("subjs", "jsluice", "js-recon", "gitleaks", "trufflehog"),
    6: ("feroxbuster", "bfac"),
    7: ("asnmap", "dnsx"),
    8: ("favirecon", "cdncheck"),
    9: ("naabu", "nmap"),
    10: ("nuclei",),
    11: ("subzy",),
    12: ("gitdorker", "trufflehog"),
    13: ("ffuf",),
    14: (),
}


def phase_of(key: str) -> int | None:
    """The phase that runs this tool, from the plan's own tool table."""
    for phase, keys in STEPS.items():
        if key in keys:
            return phase
    return None


def defaults() -> dict[str, dict]:
    return {str(phase): {"order": list(keys), "enabled": list(keys)}
            for phase, keys in STEPS.items()}


def useful_chain() -> dict[str, dict]:
    out = {}
    for phase, keys in STEPS.items():
        chosen = list(USEFUL_CHAIN.get(phase, keys))
        out[str(phase)] = {"order": chosen, "enabled": chosen}
    return out


# Phase ids used to be historical; they are now the execution position. A plan saved
# before that change is keyed by the old ids, and applying it verbatim hides whole rounds
# (old 6 = virtual hosts, new 6 = directories: the intersection is `ffuf` and every other
# directory tool disappears). Bumping the schema is what tells us to translate.
LIVE_SCHEMA = 3
# schema 1 -> 2: historical ids became execution position
LEGACY_PHASE_MAP = {1: 1, 2: 2, 3: 7, 4: 13, 5: 3, 6: 12, 7: 4, 8: 5,
                    9: 6, 10: 11, 11: 8, 12: 9, 13: 10, 14: 14}
# schema 2 -> 3: origin IP/CDN moved ahead of ports (you cannot port-scan the origin you
# have not found — scanning a CDN edge gives you the CDN's ports)
ORIGIN_BEFORE_PORTS = {8: 9, 9: 10, 10: 11, 11: 12, 12: 13, 13: 8}


def _remap(raw: dict, mapping: dict[int, int]) -> dict:
    """Re-key a plan through one migration step."""
    out: dict[str, dict] = {}
    for key, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        try:
            old = int(key)
        except (TypeError, ValueError):
            continue                                # comments and other keys stay put
        out[str(mapping.get(old, old))] = entry
    return out


def _migrate(raw: dict, schema: int) -> dict:
    """Bring a stored plan up to the current numbering, one step at a time."""
    if schema <= 1:
        raw = _remap(raw, LEGACY_PHASE_MAP)
    if schema <= 2:
        raw = _remap(raw, ORIGIN_BEFORE_PORTS)
    return raw


def normalise(raw: dict | None) -> dict[str, dict]:
    """Every phase present, every key that phase knows, unknown keys dropped.

    ``raw`` may carry ``plan_schema``; a plan without the current schema is translated
    from the legacy phase numbering first, and a phase whose stored tools all belong to a
    *different* phase falls back to the defaults instead of silently running nothing.
    """
    raw = dict(raw or {}) if isinstance(raw, dict) else {}
    schema = int(raw.get("plan_schema") or 1)
    legacy = schema != LIVE_SCHEMA
    if legacy:
        raw = _migrate({k: v for k, v in raw.items() if k != "plan_schema"}, schema)
    base = defaults()
    for phase, keys in STEPS.items():
        entry = raw.get(str(phase))
        if not isinstance(entry, dict):
            continue
        order = [k for k in (entry.get("order") or []) if k in keys]
        order += [k for k in keys if k not in order]
        stored = [k for k in (entry.get("enabled") or []) if isinstance(k, str)]
        enabled = [k for k in stored if k in keys]
        if stored and not enabled:
            # every tool it named belongs to another phase: this entry is from another
            # numbering (or another phase entirely). Defaults beat "run nothing".
            continue
        if legacy and not enabled:
            # A pre-schema file cannot have disabled a whole phase on purpose: an empty
            # list there is what a mismatched numbering leaves behind once it is saved.
            continue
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
    # stamp first: a caller passing a plan is already in the current numbering, and
    # normalise() would otherwise treat it as a legacy file and re-key it
    plan = normalise({**dict(raw or {}), "plan_schema": LIVE_SCHEMA})
    plan["plan_schema"] = LIVE_SCHEMA         # stored, so load() will not migrate it again
    store.data["plan"] = plan
    store.save()
    return plan


def reset(useful: bool = False) -> dict:
    return save(useful_chain() if useful else defaults())


def phase_plan(phase: int | None) -> dict:
    if not phase:
        return {}
    return load().get(str(phase), {})


def allows(key: str, phase: int | None = None) -> bool:
    """Is this tool switched on for this phase?

    A saved plan only knows the tools that existed when it was saved. A tool added to the
    phase afterwards used to be treated as switched off, so it appeared in the round and
    never ran — indistinguishable from a skip. A key the plan has never seen is therefore
    allowed; an explicit ``disabled`` list (written by the current UI) always wins.
    """
    if not phase:
        return True
    entry = load().get(str(phase))
    if not entry:
        return True
    disabled = entry.get("disabled")
    if isinstance(disabled, list):
        return key not in disabled
    enabled = entry.get("enabled")
    if not isinstance(enabled, list):
        return True
    if key in enabled:
        return True
    known_back_then = set(entry.get("order") or []) | set(enabled)
    return key not in known_back_then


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
