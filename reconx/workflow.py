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
        "key": "brute",
        "round": 2,
        "title": "DNS Brute Force & Permutations",
        "phase": 2,
        "why": (
            "Passive sources only know names somebody else already saw. Brute force asks "
            "the resolver directly for candidate names, then permutes what it found -- this "
            "is the round that finds the internal-sounding hosts, and the round that "
            "touches the target."
        ),
        "tools": ("puredns", "massdns", "dnsx", "dnscan", "gotator", "gungnir", "ffuf"),
        "counter": ("subs_active.txt", "Subdomains"),
    },
    {
        "key": "alive",
        "round": 3,
        "title": "Consolidate & Live Web Servers",
        "phase": 3,
        "why": (
            "Merge every source into one deduplicated set and probe it. What answers HTTP "
            "is the real attack surface, and everything after this point works on live "
            "hosts only. One pass, after scraping and brute force have both contributed."
        ),
        "tools": ("anew", "dnsx", "httpx", "whatweb", "gowitness"),
        "counter": ("alive.txt", "Live Web Servers"),
    },
    {
        "key": "urls",
        "round": 4,
        "title": "URLs, Endpoints & Parameters",
        "phase": 4,
        "why": (
            "Harvest every URL that has ever existed for the live hosts (archives first: "
            "they cost the target nothing), then crawl, then ask arjun which parameters "
            "are actually live. A URL without parameters is a page; a URL with parameters "
            "is a test case."
        ),
        "tools": ("waybackurls", "gau", "gauplus", "katana", "gospider", "hakrawler", "arjun"),
        "counter": ("urls_all.txt", "Unique URLs"),
    },
    {
        "key": "js",
        "round": 5,
        "title": "JavaScript & Secrets",
        "phase": 5,
        "why": (
            "Modern apps ship their API surface inside JavaScript. Find the bundles, scan "
            "them locally first (jsluice, gitleaks, trufflehog), then hand what is left to "
            "the scanners that re-fetch the web."
        ),
        "tools": ("subjs", "jsluice", "gitleaks", "trufflehog", "js-recon", "jsleak", "mantra"),
        "counter": ("js_files.txt", "JS files"),
    },
    {
        "key": "content",
        "round": 6,
        "title": "Content & Directory Discovery",
        "phase": 6,
        "why": (
            "Not everything is linked. Directory and file brute force finds the admin "
            "panels, backups and staging copies nobody meant to publish."
        ),
        "tools": ("feroxbuster", "dirsearch", "ffuf", "bfac", "roboxtractor", "github-endpoints"),
        "counter": ("dirs.txt", "Directories"),
    },
    {
        "key": "infra",
        "round": 7,
        "title": "Infrastructure: ASN, CIDR & PTR",
        "phase": 7,
        "why": (
            "Ownership is the difference between one host and an organisation's whole "
            "address space. ASN and PTR pivots turn a domain list into IP ranges -- which "
            "is also the input the port round needs."
        ),
        "tools": ("asnmap", "dnsx", "spk", "tldbrute"),
        "counter": ("infra_ips.txt", "IPs"),
    },
    {
        "key": "origin",
        "round": 8,
        "title": "Origin IP & CDN",
        "phase": 8,
        "why": (
            "A CDN in front of the target hides the origin. Favicon hashes, analytics ids "
            "and CDN checks are the cheapest way to find the address the WAF is protecting."
        ),
        "tools": ("favirecon", "httpx", "analyticsrelationships", "cdncheck"),
        "counter": ("origin_candidates.txt", "Candidates"),
    },
    {
        "key": "ports",
        "round": 9,
        "title": "Ports & Services",
        "phase": 9,
        "why": (
            "The web ports are one view of the target. Ports and service banners are how a "
            "web finding becomes an infrastructure finding -- and the ports already known "
            "from live hosts are scanned explicitly, so a host:port target is not missed."
        ),
        "tools": ("naabu", "nmap"),
        "counter": ("ports_open.txt", "Open ports"),
    },
    {
        "key": "vuln",
        "round": 10,
        "title": "Automated Vulnerability Scanning",
        "phase": 10,
        "why": (
            "Templates cover the classes you cannot hand-test at scale. Treat the output as "
            "leads, not findings: every hit is verified by hand before it is reported."
        ),
        "tools": ("nuclei",),
        "counter": ("nuclei.txt", "Template hits"),
    },
    {
        "key": "takeover",
        "round": 11,
        "title": "Subdomain Takeover",
        "phase": 11,
        "why": (
            "A CNAME pointing at a provider nobody claimed is free real estate. The CNAME "
            "map runs first (one DNS pass, it names the provider), then the checkers; "
            "reconx reports the dangling record and never registers the resource."
        ),
        "tools": ("dnsx", "subzy", "subjack"),
        "counter": ("takeover_candidates.txt", "Dangling CNAMEs"),
    },
    {
        "key": "source",
        "round": 12,
        "title": "Source Code & Secrets",
        "phase": 12,
        "why": (
            "Code that leaked to a public repo often names the internal host, the staging "
            "key and the API nobody documented. This round hunts the target's own "
            "footprint in public code."
        ),
        "tools": ("gitdorker", "metafinder", "shhgit", "trufflehog"),
        "counter": ("source_findings.txt", "Findings"),
    },
    {
        "key": "vhost",
        "round": 13,
        "title": "Virtual Hosts",
        "phase": 13,
        "why": (
            "One IP, many sites: a vhost that is not in DNS is still reachable with the "
            "right Host header, and it is often the internal one."
        ),
        "tools": ("ffuf", "hosthunter"),
        "counter": ("vhosts.txt", "Virtual hosts"),
    },
    {
        "key": "attack",
        "round": 14,
        "title": "Attack Surface Tools",
        "phase": 14,
        "why": (
            "Recon stops at \"here is the surface\". This round points the class-specific "
            "tools at the endpoint list -- active, and gated behind explicit consent."
        ),
        "tools": ("nuclei-dast",),
        "counter": ("urls_all.txt", "Endpoints"),
        "active": True,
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
        "after_round": 3,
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
        "after_round": 9,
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


def _steps_for(phase: int) -> tuple[str, ...]:
    from . import plan as plan_mod

    return plan_mod.STEPS.get(int(phase), ())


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

    ``runnable`` is true for any installed tool: the Run button uses the single-tool
    recipe when ``toollib`` has one, and otherwise runs the phase through ``Ctx.only``,
    which keeps the phase's order and artifacts but runs nothing else.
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
            # every installed tool can be run on its own: with a single-tool recipe when
            # one exists, otherwise through the phase restricted to this tool (Ctx.only)
            "runnable": bool(tool.available),
            "recipe": bool(single),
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
        rows = _tool_rows(_plan_order(spec["tools"], phase_no, bool(spec.get("subset"))),
                          phase_no,
                          (phase_meta.get(str(phase_no)) or {}).get("tool_states"),
                          ran=(phase_meta.get(str(phase_no)) or {}).get("status")
                          in ("done", "failed", "skipped"))
        every = set(spec["tools"]) | set(_steps_for(phase_no))
        rounds.append({
            "key": spec["key"],
            "round": spec["round"],
            "title": spec["title"],
            "why": spec["why"],
            "phase": phase_no,
            "phase_name": meta["name"],
            "active": bool(meta["active"]),
            "tools": rows,
            # how many of the phase's tools the plan hides: a short round must say so
            "hidden_tools": max(0, len(every) - len(rows)),
            "counter": {"label": label, "value": _count(artifacts / filename), "artifact": filename},
            "done": _count(artifacts / filename) > 0,
            # how many of this round's tools are missing but installable — drives the
            # per-round "Install missing (n)" button
            "missing": sum(1 for row in rows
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
