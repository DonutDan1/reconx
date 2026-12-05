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
    "asnmap_raw.txt": 3,
    "asnmap_ips.txt": 3,
    "spk.json": 3,
    "asns.txt": 3,
    "cidrs.txt": 3,
    "infra_ips.txt": 3,
    "ptr_domains.txt": 3,
    "tld_variants.txt": 3,
    # 4 - origin / WAF
    "favicon_hash.txt": 4,
    "analytics_related.txt": 4,
    "cdn_classification.txt": 4,
    "origin_candidates.txt": 4,
    # 5 - consolidation + live hosts
    "subs_all.txt": 5,
    "alive_raw.txt": 5,
    "alive.txt": 5,
    "alive_enriched.txt": 5,
    "whatweb.txt": 5,
    # 6 - virtual hosts
    "vhost_hosthunter.txt": 6,
    "vhosts.txt": 6,
    # 7 - URLs and parameters
    "urls_cdx.txt": 7,
    "urls_cdx.json": 7,
    "urls_wayback.txt": 7,
    "urls_gau.txt": 7,
    "urls_gauplus.txt": 7,
    "urls_katana.txt": 7,
    "urls_gospider.txt": 7,
    "urls_hakrawler.txt": 7,
    "urls_all.txt": 7,
    "js_urls.txt": 7,
    "params.txt": 7,
    "arjun_params.txt": 7,
    # 8 - JavaScript
    "js_files.txt": 8,
    "js_subjs.txt": 8,
    "js_jsluice_secrets.txt": 8,
    "js_jsluice_urls.txt": 8,
    "js_jsleak.txt": 8,
    "js_mantra.txt": 8,
    "js_sourcemaps.txt": 8,
    "js_links.txt": 8,
    "secrets.txt": 8,
    "secrets_trufflehog.jsonl": 8,
    "secrets_gitleaks.json": 8,
    "js_recon_strings.json": 8,
    "js_recon_extracted.json": 8,
    "js_recon.txt": 8,
    "js_endpoints.txt": 8,
    # 9 - content discovery
    "dirs_ferox.txt": 9,
    "dirs.txt": 9,
    "backup_files.txt": 9,
    "robots_history.txt": 9,
    "github_endpoints.txt": 9,
    # 10 - source intelligence
    "gitdorker.txt": 10,
    "github_secrets.jsonl": 10,
    "metadata.txt": 10,
    # 11 - ports
    "ports_open.txt": 11,
    "nmap_versions.txt": 11,
    # 12 - vulnerability scanning
    "nuclei.txt": 12,
    "nuclei_exposures.txt": 12,
    "param_fuzz.txt": 12,
    "dalfox.txt": 12,
    # 13 - takeover
    "takeover_subzy.txt": 13,
    "takeover_candidates.txt": 13,
    "dns_cnames.txt": 13,
    # phase 14 - attack sweep writes one file per class
    "idor_candidates.txt": 14,
}

# Names that carry a host or a tool suffix: ``dirs_203.0.113.10.txt``, ``backup_host.txt``.
PREFIX_OWNER: tuple[tuple[str, int], ...] = (
    ("dirs_", 9),
    ("backup_", 9),
    ("subs_", 1),          # anything else the passive round invents
    ("js_", 8),
    ("urls_", 7),
    ("nuclei_", 12),
    ("vhost", 6),
    ("metafinder_", 10),
    ("screenshots/", 5),
)

# Sub-directories a phase owns outright (screenshots, downloads, per-host folders).
DIR_OWNER: tuple[tuple[str, int], ...] = (
    ("screenshots", 5),
    ("downloads", 8),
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
