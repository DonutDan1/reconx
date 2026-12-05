"""The guided workflow: reconx's phases presented as Ars0n's rounds and decision points.

Why this exists
---------------
The 13-phase engine is right; a flat list of 13 buttons is not a methodology. The
Ars0n framework's insight is that the *UI* forces the order: scrape, consolidate,
discover live hosts, then repeat for brute-force and JavaScript, and only then move on
to URLs. Each block shows how many results it produced and offers exactly the next
action.

This module is the data behind that view. It owns no execution logic -- every step
points at a phase number in :mod:`reconx.phases`, so what the UI offers and what the
engine runs can never diverge.

Design rules
------------
* A round names the artifacts it produced, so its counter is read from disk, never
  remembered in the browser.
* A "decision point" is a place where the book and the framework both say stop and
  look: after live hosts, after URLs, before triage. It renders as a checkpoint with
  the numbers that justify the decision.
* Nothing here is a hard requirement. A round whose phase is missing from the engine
  is skipped at build time, not silently shown as runnable.
"""

from __future__ import annotations

from pathlib import Path

from . import attacktools, phases, registry, toollib

# --------------------------------------------------------------------------------------
# Rounds
# --------------------------------------------------------------------------------------
# counter: (artifact filename, label) -- read from the engagement's artifacts/ dir.
ROUNDS: tuple[dict, ...] = (
    {
        "key": "scrape",
        "round": 1,
        "title": "Subdomain Scraping",
        "phase": 1,
        "why": (
            "Passive sources give you the subdomains the target has already published "
            "somewhere: certificates, DNS datasets, search engines. No packet reaches the "
            "target, so this is the round you can run first, always."
        ),
        "tools": ("subfinder", "assetfinder", "crt.sh", "findomain", "chaos", "github-subdomains"),
        "counter": ("subs_passive.txt", "Subdomains"),
    },
    {
        "key": "consolidate1",
        "round": 2,
        "title": "Consolidate Subdomains & Discover Live Web Servers (pass 1 of 3)",
        "phase": 5,
        "why": (
            "Each source returned its own list. Merge them into one deduplicated set, then "
            "probe it: what answers HTTP is the real attack surface, and everything after "
            "this point works on live hosts only."
        ),
        "tools": ("anew", "dnsx", "httpx"),
        "counter": ("alive.txt", "Live Web Servers"),
    },
    {
        "key": "brute",
        "round": 3,
        "title": "Brute Force",
        "phase": 2,
        "why": (
            "Passive sources only know names somebody else already saw. Brute force asks "
            "the resolver directly for candidate names -- this is the round that finds the "
            "internal-sounding hosts, and it is the round that touches the target."
        ),
        "tools": ("shuffledns", "puredns", "massdns", "dnsx", "gotator", "dnscan"),
        "counter": ("subs_active.txt", "Subdomains"),
    },
    {
        "key": "consolidate2",
        "round": 4,
        "title": "Consolidate Subdomains & Discover Live Web Servers (pass 2 of 3)",
        "phase": 5,
        "why": (
            "Brute force adds names to the map. Merge again and re-probe: hosts that were "
            "unresolvable an hour ago are often live now, and you only pay for the new ones."
        ),
        "tools": ("anew", "dnsx", "httpx"),
        "counter": ("alive.txt", "Live Web Servers"),
    },
    {
        "key": "js",
        "round": 5,
        "title": "JavaScript Discovery",
        "phase": 8,
        "why": (
            "Modern apps ship their API surface inside JavaScript. Crawl the live hosts, pull "
            "the bundles, and read endpoints, parameters and keys out of them -- this is where "
            "undocumented routes surface."
        ),
        "tools": ("subjs", "jsluice", "jsleak", "mantra", "js-recon", "gitleaks",
                  "trufflehog"),
        "counter": ("js_files.txt", "JS files"),
    },
    {
        "key": "consolidate3",
        "round": 6,
        "title": "Consolidate Subdomains & Discover Live Web Servers (pass 3 of 3)",
        "phase": 5,
        "why": (
            "JavaScript analysis also yields hostnames the DNS rounds never saw. Fold them in, "
            "probe, and only then decide the URL scope target."
        ),
        "tools": ("anew", "dnsx", "httpx"),
        "counter": ("alive.txt", "Live Web Servers"),
    },
    {
        "key": "urls",
        "round": 7,
        "title": "URL & Endpoint Discovery",
        "phase": 7,
        "why": (
            "With live hosts known, harvest every URL that has ever existed for them: CDX "
            "archives, crawlers, and the app's own links. URLs are the raw material for every "
            "later test."
        ),
        "tools": ("waybackurls", "gau", "gauplus", "katana", "gospider", "hakrawler"),
        "counter": ("urls_all.txt", "Unique URLs"),
    },
    {
        "key": "params",
        "round": 8,
        "title": "Parameter Discovery",
        "phase": 7,
        "why": (
            "A URL without parameters is a page; a URL with parameters is a test case. Hidden-"
            "parameter discovery turns a few thousand URLs into the handful of endpoints worth "
            "fuzzing."
        ),
        "tools": ("arjun", "x8", "qsreplace"),
        # this round is a slice of phase 7, not the whole phase: never union it
        "subset": True,
        "counter": ("params.txt", "Parameterised URLs"),
    },
    {
        "key": "content",
        "round": 9,
        "title": "Content & Directory Discovery",
        "phase": 9,
        "why": (
            "Not everything is linked. Directory and file brute force finds the admin panels, "
            "backups and staging copies nobody meant to publish."
        ),
        "tools": ("feroxbuster", "dirsearch", "bfac"),
        "counter": ("dirs.txt", "Directories"),
    },
    {
        "key": "infra",
        "round": 10,
        "title": "Infrastructure, Ports & Takeover",
        "phase": 11,
        "why": (
            "The web ports are one view of the target. Ports, services and dangling DNS records "
            "are how a web finding becomes an infrastructure finding."
        ),
        "tools": ("naabu", "nmap", "dnsx", "subzy", "subjack", "cdncheck"),
        "counter": ("ports_open.txt", "Open ports"),
    },
    {
        "key": "vuln",
        "round": 11,
        "title": "Automated Vulnerability Scanning",
        "phase": 12,
        "why": (
            "Templates cover the classes you cannot hand-test at scale. Treat the output as "
            "leads, not findings: every hit is verified by hand before it is reported."
        ),
        "tools": ("nuclei",),
        "counter": ("nuclei.txt", "Template hits"),
    },
)

# --------------------------------------------------------------------------------------
# Decision points
# --------------------------------------------------------------------------------------
# after_round: the round whose completion raises the checkpoint.
DECISIONS: tuple[dict, ...] = (
    {
        "key": "url-scope",
        "title": "Add URL Scope Target",
        "after_round": 6,
        "body": (
            "You now have a list of unique subdomains pointing to live web servers. The next "
            "step is to determine which hosts are in scope and decide which ones to focus your "
            "testing on. This is a DECISION POINT: the URL scope target is what every later "
            "phase is allowed to touch."
        ),
        "confirm_artifact": "alive.txt",
        "label": "Live Web Servers",
    },
    {
        "key": "triage",
        "title": "Triage Before You Report",
        "after_round": 11,
        "body": (
            "Scanning produces leads. A lead is a finding only when you can name the impact and "
            "replay the proof. Sort by reachability first, then by severity, and close the ones "
            "you cannot reproduce."
        ),
        "confirm_artifact": "urls_all.txt",
        "label": "Unique URLs",
    },
)


# --------------------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------------------
def _count(path: Path) -> int:
    try:
        with path.open("rb") as handle:
            return sum(1 for line in handle if line.strip())
    except OSError:
        return 0


ALIASES = {"nuclei-dast": "nuclei"}   # nuclei -dast is a mode, not a binary


def _plan_order(keys: tuple[str, ...], phase: int | None, subset: bool = False) -> list[str]:
    """Enabled tools for a phase, in the order the plan puts them.

    The round's own tuple is not the whole story: a tool added to the phase (gitleaks,
    js-recon) must appear in the round even though the tuple predates it. Union first,
    then let the plan order and filter it.
    """
    from . import plan as plan_mod

    if not phase:
        return list(keys)
    if subset:
        return plan_mod.order_keys(phase, list(keys))
    planned = list(plan_mod.STEPS.get(int(phase), ()))
    merged = list(keys) + [k for k in planned if k not in keys]
    return plan_mod.order_keys(phase, merged)


def _tool_rows(keys: tuple[str, ...], phase: int | None = None,
               states: dict | None = None, ran: bool = False) -> list[dict]:
    """Availability for a round's tools, plus whether it can run on its own.

    ``runnable`` is true only when a single-tool recipe exists in ``toollib`` — that is
    what the per-tool Run button calls. A tool without one still shows in the round
    (the phase runs it); it just has no button of its own.
    """
    rows = []
    for key in keys:
        tool = registry.get(ALIASES.get(key, key))
        if tool is None:                      # a name the registry does not know: skip loudly
            continue
        single = toollib.TOOLS.get(key)
        rows.append({
            "key": key,
            "bins": list(tool.bins),
            "purpose": tool.purpose,
            "installed": tool.available,
            "weight": tool.weight,
            "runnable": bool(single and tool.available),
            "kind": "recon",
            "phase": phase,
            # what the last run of this phase did with this tool: ok / empty / failed /
            # timeout / killed / skipped, or "pending" when the phase has not run yet
            "state": _tool_state(key, tool, states or {}, ran),
            "target_artifact": single.target if single else "",
        })
    return rows


def _tool_state(key: str, tool, states: dict, ran: bool) -> str:
    """Resolve one tool's state from a phase's stored per-tool map."""
    if not ran:
        return "pending"
    for name in (key, *tool.bins):
        if name in states:
            return states[name]
    # the phase ran but never invoked this tool: it has no state of its own
    return "pending"


def build(eng) -> dict:
    """Render-ready workflow for one engagement.

    ``eng`` is a :class:`reconx.state.Engagement`; only its artifact directory and
    engagement metadata are read, so this is safe to call on a dashboard refresh.
    """
    artifacts = Path(eng.artifacts)
    phase_meta = eng.meta.get("phases", {}) if getattr(eng, "meta", None) else {}
    rounds = []
    for spec in ROUNDS:
        phase_no = spec["phase"]
        meta = phases.PHASES.get(phase_no)
        if meta is None:                      # engine dropped a phase: hide the round
            continue
        filename, label = spec["counter"]
        rounds.append({
            "key": spec["key"],
            "round": spec["round"],
            "title": spec["title"],
            "why": spec["why"],
            "phase": phase_no,
            "phase_name": meta["name"],
            "active": bool(meta["active"]),
            "tools": _tool_rows(_plan_order(spec["tools"], phase_no,
                                            bool(spec.get("subset"))), phase_no,
                                (phase_meta.get(str(phase_no)) or {}).get("tool_states"),
                                ran=(phase_meta.get(str(phase_no)) or {}).get("status")
                                    in ("done", "failed", "skipped")),
            "counter": {"label": label, "value": _count(artifacts / filename), "artifact": filename},
            "done": _count(artifacts / filename) > 0,
            # how many of this round's tools are missing but installable — drives the
            # per-round "Install missing (n)" button
            "missing": sum(1 for row in _tool_rows(_plan_order(spec["tools"], phase_no,
                                                              bool(spec.get("subset"))), phase_no,
                                                   (phase_meta.get(str(phase_no)) or {}).get("tool_states"),
                                                   ran=(phase_meta.get(str(phase_no)) or {}).get("status")
                                                       in ("done", "failed", "skipped"))
                           if not row["installed"] and registry.installable(row["key"])),
        })

    decisions = []
    for spec in DECISIONS:
        decisions.append({
            **spec,
            "value": _count(artifacts / spec["confirm_artifact"]),
        })

    # Attack tools: the twelve classes, each with installed/runnable state.
    attack = []
    for key, title in attacktools.SECTIONS:
        tools = []
        for tool in attacktools.tools_for(key):
            rows = _tool_rows((tool.key,), 14,
                              (phase_meta.get("14") or {}).get("tool_states"),
                              ran=(phase_meta.get("14") or {}).get("status")
                                  in ("done", "failed", "skipped"))
            installed = bool(rows and rows[0]["installed"])
            tools.append({
                "key": tool.key,
                "name": tool.name,
                "url": tool.url,
                "description": tool.description,
                "installed": installed,
                "runnable": bool(tool.runnable and installed),
                "kind": "attack",
                "state": rows[0]["state"] if rows else "pending",
                "recipe": " ".join(tool.recipe) if tool.recipe else "",
            })
        attack.append({"key": key, "title": title, "tools": tools})

    return {
        "engagement": getattr(eng, "domain", ""),
        "rounds": rounds,
        "decisions": decisions,
        "attack": attack,
    }
