"""Which phase produced which artifact.

The Artifacts view used to be a flat alphabetical list, which is useless when the
question is "what did round 3 actually give me". This module answers that from a
table that mirrors the phase source; a test walks ``phases.py`` and fails if a phase
writes a file this table does not know about, so the two cannot drift silently.
"""
from __future__ import annotations

# Artifact -> the phase that creates it. Where two phases touch the same file the owner
# is the one that *writes* it; the others read it (alive.txt is written by phase 5 and
# read by 7, 9, 11, 12 -- so it belongs to 5).
OWNER: dict[str, int] = {
    # 1 - passive subdomains
    "subs_subfinder.txt": 1,
    "subs_assetfinder.txt": 1,
    "subs_crtsh_raw.json": 1,
    "subs_crtsh.txt": 1,
    "subs_chaos.txt": 1,
    "subs_findomain.txt": 1,
    "subs_github.txt": 1,
    "subs_amass.txt": 1,
    "subs_passive.txt": 1,
    # 2 - active brute force
    "subs_puredns.txt": 2,
    "subs_dnsx.txt": 2,
    "subs_dnscan.txt": 2,
    "subs_active.txt": 2,
    "subs_permuted_raw.txt": 2,
    "subs_permuted.txt": 2,
    "subs_ffuf_raw.txt": 2,
    "subs_ffuf.txt": 2,
    # 3 - infrastructure
    "asnmap_raw.txt": 7,
    "nmap_sweep.txt": 7,
    "asnmap_ips.txt": 7,
    "spk.json": 7,
    "asns.txt": 7,
    "cidrs.txt": 7,
    "infra_ips.txt": 7,
    "ptr_domains.txt": 7,
    "tld_variants.txt": 7,
    # 4 - origin / WAF
    "favicon_hash.txt": 8,
    "analytics_related.txt": 8,
    "cdn_classification.txt": 8,
    "origin_candidates.txt": 8,
    # 5 - consolidation + live hosts
    "subs_all.txt": 3,
    "alive_raw.txt": 3,
    "alive.txt": 3,
    "alive_enriched.txt": 3,
    "whatweb.txt": 3,
    # 6 - virtual hosts
    "vhost_hosthunter.txt": 13,
    "vhosts.txt": 13,
    # 7 - URLs and parameters
    "urls_cdx.txt": 4,
    "urls_cdx.json": 4,
    "urls_wayback.txt": 4,
    "urls_gau.txt": 4,
    "urls_gauplus.txt": 4,
    "urls_katana.txt": 4,
    "urls_gospider.txt": 4,
    "urls_hakrawler.txt": 4,
    "urls_all.txt": 4,
    "js_urls.txt": 4,
    "params.txt": 4,
    "arjun_params.txt": 4,
    # 8 - JavaScript
    "js_files.txt": 5,
    "js_subjs.txt": 5,
    "js_jsluice_secrets.txt": 5,
    "js_jsluice_urls.txt": 5,
    "js_jsleak.txt": 5,
    "js_mantra.txt": 5,
    "js_sourcemaps.txt": 5,
    "js_links.txt": 5,
    "secrets.txt": 5,
    "secrets_trufflehog.jsonl": 5,
    "secrets_gitleaks.json": 5,
    "js_recon_strings.json": 5,
    "js_recon_extracted.json": 5,
    "js_recon.txt": 5,
    "js_endpoints.txt": 5,
    # 9 - content discovery
    "dirs_ferox.txt": 6,
    "dirs.txt": 6,
    "backup_files.txt": 6,
    "robots_history.txt": 6,
    "github_endpoints.txt": 6,
    # 10 - source intelligence
    "gitdorker.txt": 12,
    "github_secrets.jsonl": 12,
    "metadata.txt": 12,
    # 11 - ports
    "ports_open.txt": 9,
    "nmap_versions.txt": 9,
    # 12 - vulnerability scanning
    "nuclei.txt": 10,
    "nuclei_exposures.txt": 10,
    "param_fuzz.txt": 10,
    "dalfox.txt": 10,
    # 13 - takeover
    "takeover_subzy.txt": 11,
    "takeover_candidates.txt": 11,
    "dns_cnames.txt": 11,
    # phase 14 - attack sweep writes one file per class
    "idor_candidates.txt": 14,
}

# Names that carry a host or a tool suffix: ``dirs_203.0.113.10.txt``, ``backup_host.txt``.
PREFIX_OWNER: tuple[tuple[str, int], ...] = (
    ("dirs_", 6),
    ("backup_", 6),
    ("subs_", 1),          # anything else the passive round invents
    ("js_", 5),
    ("urls_", 4),
    ("nuclei_", 10),
    ("vhost", 13),
    ("metafinder_", 12),
    ("screenshots/", 3),
)

# Sub-directories a phase owns outright (screenshots, downloads, per-host folders).
DIR_OWNER: tuple[tuple[str, int], ...] = (
    ("screenshots", 3),
    ("downloads", 5),
)


def phase_for(name: str) -> int | None:
    """The phase that produced this artifact, or None when it is hand-made."""
    clean = (name or "").lstrip("./")
    if clean in OWNER:
        return OWNER[clean]
    for directory, phase in DIR_OWNER:
        if clean.startswith(directory + "/"):
            return phase
    base = clean.rsplit("/", 1)[-1]
    if base in OWNER:
        return OWNER[base]
    for prefix, phase in PREFIX_OWNER:
        if clean.startswith(prefix) or base.startswith(prefix):
            return phase
    return None


def label(phase: int | None) -> str:
    from . import phases as phases_mod

    if phase is None:
        return "Unassigned"
    entry = phases_mod.PHASES.get(phase) or {}
    return f"Phase {phase} — {entry.get('name', 'unknown')}" if entry else f"Phase {phase}"


def describe(name: str) -> dict:
    phase = phase_for(name)
    return {"phase": phase, "phase_label": label(phase)}


def grouped(names: list[str]) -> dict[str, list[str]]:
    """Artifact names bucketed by phase, in phase order, unassigned last."""
    from . import phases as phases_mod

    buckets: dict[int | None, list[str]] = {}
    for name in names:
        buckets.setdefault(phase_for(name), []).append(name)
    order = [p for p in sorted(phases_mod.PHASES) if p in buckets]
    if None in buckets:
        order.append(None)
    return {label(p): sorted(buckets[p]) for p in order}


# The artifacts an operator reads first. Ordered: each entry builds on the one above it,
# so "relevant" means "what the next decision needs", not "the biggest file".
RELEVANT: tuple[tuple[str, str], ...] = (
    ("alive.txt", "what answered HTTP — every later phase keys off this list"),
    ("subs_all.txt", "every subdomain found, merged and de-duplicated"),
    ("urls_all.txt", "crawl + archive URLs, the endpoint surface"),
    ("dirs.txt", "paths found by content discovery"),
    ("ports_open.txt", "open ports and the services behind them"),
    ("js_files.txt", "JavaScript bundles worth reading"),
    ("secrets.txt", "secrets found in JavaScript and responses"),
    ("params.txt", "parameters worth fuzzing, de-duplicated"),
    ("nuclei.txt", "automated scanner hits"),
    ("takeover_candidates.txt", "dangling CNAMEs sitting at claimable providers"),
    ("vhosts.txt", "virtual hosts that answer on an address but not in DNS"),
)

_WHY = dict(RELEVANT)


def why(name: str) -> str:
    """One line explaining why an artifact is worth opening (empty when it is not)."""
    return _WHY.get(name, "")


def relevant(files) -> list[dict]:
    """The relevant subset of ``files``, in :data:`RELEVANT` order.

    ``files`` is the list the API already builds (``name``, ``lines``, ``size``,
    ``phase``, ``phase_label``); anything absent or empty is dropped, so the section
    never advertises a file that has nothing in it.
    """
    by_name = {str(f.get("name")): f for f in (files or [])}
    out: list[dict] = []
    for name, reason in RELEVANT:
        entry = by_name.get(name)
        if not entry:
            continue
        lines = entry.get("lines")
        if lines == 0:
            continue
        out.append({**entry, "why": reason})
    return out
