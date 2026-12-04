"""Export reconx as a Hermes agent skill.

Why a generator instead of a static file: the skill has to stay true to the
framework it describes. Phase names, artifact names, profiles and the curated tip
ids are read from the live modules, so installing the skill after an upgrade
cannot leave an agent following instructions the code no longer implements.

The output is a plain ``SKILL.md`` with YAML frontmatter, installable into any
Hermes skills directory (``reconx skill install``, or the Settings tab).
"""

from __future__ import annotations

import os
from pathlib import Path

from . import __version__, phases as phases_mod, registry, tips as tips_mod
from .governor import PROFILES

SKILL_NAME = "reconx"
DEFAULT_DIRS = (
    Path.home() / ".hermes" / "skills",
    Path.home() / ".config" / "hermes" / "skills",
)

# Artifact -> what an agent should conclude from it. Kept short on purpose: the
# skill is a routing table, the detail lives in `reconx tips`.
ARTIFACTS = [
    ("subs_passive.txt", "passive subdomains (subfinder, crt.sh, findomain, chaos)"),
    ("subs_all.txt", "every subdomain after merge + scope filter"),
    ("alive.txt", "hosts answering HTTP/HTTPS (phase 5)"),
    ("urls_all.txt", "crawled + archived URLs, scope filtered"),
    ("params.txt", "URLs carrying parameters — injection surface"),
    ("js_urls.txt", "JavaScript files — secret and endpoint hunting"),
    ("secrets.txt", "regex hits for keys/tokens in JS and responses"),
    ("dirs.txt", "discovered paths from directory fuzzing"),
    ("ports_open.txt", "open ports per in-scope IP"),
    ("takeover_candidates.txt", "CNAMEs pointing at claimable third-party services"),
    ("origin_candidates.txt", "possible origin IPs behind a WAF/CDN"),
    ("nuclei.txt", "template scan hits (informational, verify before reporting)"),
    ("browser_urls.txt", "URLs a human browsed, captured by the browser extension"),
    ("browser_params.txt", "parameterised subset of the above — phase 14's input"),
    ("browser_requests.jsonl", "XHR metadata captured by the extension (no bodies/headers)"),
]


def _phase_table() -> str:
    rows = ["| # | phase | active | what it does |", "| - | - | - | - |"]
    for number in sorted(phases_mod.PHASES):
        meta = phases_mod.PHASES[number]
        rows.append(f"| {number} | {meta['name']} | {'yes' if meta['active'] else 'no'} "
                    f"| {meta['desc']} |")
    return "\n".join(rows)


def _artifact_table() -> str:
    rows = ["| artifact | meaning |", "| - | - |"]
    for name, meaning in ARTIFACTS:
        rows.append(f"| `{name}` | {meaning} |")
    return "\n".join(rows)


def _tip_ids() -> str:
    ids = [card.id for card in tips_mod.TIPS]
    return ", ".join(f"`{i}`" for i in ids)


def _profile_table() -> str:
    rows = ["| profile | jobs | ffuf | httpx | naabu | nuclei |", "| - | - | - | - | - | - |"]
    for name, prof in PROFILES.items():
        rows.append(f"| {name} | {prof.jobs} | {prof.ffuf_threads} | {prof.httpx_threads} "
                    f"| {prof.naabu_rate} | {prof.nuclei_rate} |")
    return "\n".join(rows)


def _tool_state() -> str:
    inv = registry.inventory()
    have = [t["key"] for t in inv if t["available"]]
    missing = [t["key"] for t in inv if not t["available"]]
    lines = [f"- installed: {len(have)}/{len(inv)}"]
    if missing:
        lines.append("- missing: " + ", ".join(f"`{m}`" for m in missing[:14]))
        lines.append("- fix: `reconx install --missing` (add `--dry-run` to preview)")
    return "\n".join(lines)


def render_skill(version: str = __version__) -> str:
    """Return the SKILL.md text for this install."""
    return f"""---
name: {SKILL_NAME}
description: Recon with reconx — scope-guarded recon runs, triage and reporting.
version: {version}
metadata:
  hermes:
    tags: [bug-bounty, recon, reconx, scope-guard]
    related_skills: [bb-methodology, bb-local-toolkit, reporting-security-findings]
---

# reconx

A scope-guarded recon framework with a governor, 13 phases, a findings explainer
and a dashboard. This skill tells you when to reach for it and how to drive it
without breaking its rules.

## When to use

- Any authorized web-asset recon: "enumerate subdomains of X", "map this target",
  "which of these hosts is interesting", "what should I test first".
- Continuing someone else's engagement: the artifacts are already on disk and
  each phase is resumable.
- Turning recon output into a triage order rather than a raw tool dump.

Do **not** use it to attack: reconx collects evidence. It refuses to scan outside
an engagement's scope and it never writes exploits.

## Hard rules (violating these is a bad answer)

1. **Scope comes first.** Every engagement has an explicit scope list. reconx
   filters each phase's output through it; you must not ask it to reach a host
   that is not listed. Widen scope only when the operator says they are
   authorized: `reconx scope --eng <slug> --add <host|cidr>`.
2. **Active phases need consent.** Phase 2 (bruteforce), 6 (vhost), 9 (dirs),
   11 (ports), 12 (vuln scan) send real traffic. They do not run unless
   `--active` is passed. Never pass it on your own initiative.
3. **Evidence is not a finding.** `subs_all.txt` lines are DNS names; a
   `takeover_candidates.txt` line is a CNAME pointing at a provider, not a
   takeover. Say "candidate" and give the verification step.
4. **No secrets in output.** If `secrets.txt` holds something live, report the
   location and the type, not the value.

## Quick start

```
reconx init -d example.com                  # create the engagement (scope = apex + *)
reconx run --eng example-com --phases recon  # passive + in-scope HTTP, no bruteforce
reconx hunt example.com                      # init + recon + report in one shot
reconx status                                # phase status for every engagement
reconx report --eng example-com               # markdown report on disk
```

Progression: `--phases passive` (zero packets to the target) → `--phases recon`
(default: 1,3,4,5,7,8,10,13) → `--active` (adds 2,6,9,11,12) → `reconx hunt
example.com --all --active --yes` for the full pipeline.

## Phases

{_phase_table()}

## Reading the output

Artifacts live in `~/.local/share/reconx/engagements/<slug>/artifacts/`:

{_artifact_table()}

## Triage without a model

`reconx tips` explains every finding class (what it is, why it matters, how to
verify, false-positive traps, where triagers push back):

```
reconx tips                     # all cards
reconx tips takeover idor        # only matching classes
reconx tips --json               # machine-readable
```

Available classes: {_tip_ids()}

## Triage with a model (optional)

```
reconx config --set-key <KEY>          # or Settings → Provider API keys in the dashboard
reconx explain --eng example-com --artifact takeover_candidates.txt
reconx ask "which candidate should I confirm first?" --eng example-com
```

`reconx ask` is scope-aware in code: a question naming an out-of-scope host is
refused before any request is made. Answers are Markdown; treat them as a
prioritisation aid, not evidence.

## Resource governor

Small hosts are the default: `light` on ≤2 cores, `normal` up to 8, `aggressive`
above. jobs, per-child RSS cap, `nice`/`ionice` and per-tool timeouts are
enforced by the runner — a tool that exceeds its budget is killed and the result
is marked `killed_rss` / `timed_out`. Do not raise limits to "make it faster"
unless the operator asks; over-parallel scanning is also a scope problem.

{_profile_table()}

## Dashboard / API (when `reconx serve` is running)

- `GET /api/state?eng=<slug>` — phases, counts, run status
- `POST /api/run` — `{{"eng":…, "phases":[…], "allow_active":false}}`
- `POST /api/stop` — cancel the running phase
- `POST /api/ask` — scope-aware question about an engagement
- `GET /api/projects`, `GET /api/artifacts?eng=…`, `GET /api/preview?eng=…&name=…`
- `POST /api/ingest` — browser-extension traffic (`Authorization: Bearer <api-key>`,
  no CSRF on the key path); scope is enforced server-side and out-of-scope URLs are
  counted, not stored
- `GET /api/ingest/status?eng=…`

State-changing calls need the session cookie plus the `x-reconx-csrf` header;
accounts are required on a public instance. The bundled extension in `extension/`
is the normal client for `/api/ingest` — read its captures before phase 7/14 so a
human's session feeds the tooling.

## This host

{_tool_state()}

## Troubleshooting

- **"tool missing" in the dashboard but present in a shell** — a service does not
  read `/etc/profile.d`; reconx prepends `~/go/bin` itself. If it persists, run
  `reconx doctor` as the service user.
- **A phase returns 0 results** — read its `notes`; the usual causes are a missing
  tool, no input from the previous phase ("run phase 5 first"), or scope filtering
  everything out.
- **`crt.sh` empty** — it 502s under load; phase 1 retries and says so.
- **gau/waybackurls empty** — third-party archives are often blocked from a VPS;
  phase 7 harvests the Wayback CDX API directly instead.

## Reporting

`reconx report --eng <slug>` writes `reports/recon-report-<slug>.md` with counts,
per-phase findings and the verification note for each class. Feed that file to
`reporting-security-findings` conventions: severity needs an impact statement and
a reproducible step, never a scanner line.
"""


def default_dir() -> Path:
    env = os.environ.get("RECONX_SKILLS_DIR")
    if env:
        return Path(env).expanduser()
    for candidate in DEFAULT_DIRS:
        if candidate.is_dir():
            return candidate
    return DEFAULT_DIRS[0]


def install(target: Path | None = None, *, force: bool = True) -> dict:
    """Write SKILL.md into a Hermes skills tree. Returns a summary dict."""
    root = Path(target).expanduser() if target else default_dir()
    skill_dir = root / SKILL_NAME
    path = skill_dir / "SKILL.md"
    text = render_skill()

    existed = path.exists()
    if existed and not force:
        return {"written": False, "path": str(path), "reason": "exists",
                "changed": path.read_text(encoding="utf-8") != text}
    before = path.read_text(encoding="utf-8") if existed else ""

    skill_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o644)
    return {"written": True, "path": str(path), "dir": str(skill_dir),
            "created": not existed, "changed": before != text,
            "bytes": len(text.encode()), "version": __version__}


def status(target: Path | None = None) -> dict:
    root = Path(target).expanduser() if target else default_dir()
    path = root / SKILL_NAME / "SKILL.md"
    text = render_skill()
    if not path.exists():
        return {"installed": False, "path": str(path), "skills_dir": str(root),
                "current": False, "version": __version__}
    on_disk = path.read_text(encoding="utf-8", errors="replace")
    return {"installed": True, "path": str(path), "skills_dir": str(root),
            "current": on_disk == text, "version": __version__,
            "bytes": len(on_disk.encode())}
