# Design constraints

## Design constraints

Four rules shape every decision in this codebase; a patch that breaks one is rejected
regardless of what it adds.

- **Standard library only.** No runtime dependency in the Python package. An optional
  external tool may be missing at any moment — that is normal, each phase declares what
  it does without it.
- **Scope is enforced in code, never by a model.** Every request (phases, single-tool
  runs, browser ingest, CLI, Windows) passes the same guard. Out-of-scope means dropped
  and counted, not retried.
- **Active work needs consent.** `--active`, `--yes` and the dashboard's confirmation
  exist because passive recon and intrusive probing are different acts.
- **It has to survive a small box.** 2 cores, 8 GB: governor profiles, per-tool RSS caps,
  cancellable runs, and no unbounded queue anywhere.

## Layout

```
~/.local/share/reconx/engagements/<slug>/
├── meta.json          phase status, counts, tools used, notes
├── scope.txt          apex + wildcard (+ anything you added)
├── artifacts/         one file per tool output + merged canonical lists
├── logs/              per-command stderr + commands.jsonl (every argv, rc, timing)
└── reports/           recon-report.md
```

Canonical artifacts: `subs_passive.txt`, `subs_active.txt`, `subs_all.txt`,
`alive.txt`, `urls_all.txt`, `js_files.txt`, `params.txt`, `dirs.txt`,
`secrets.txt`, `nuclei.txt`, `takeover_candidates.txt`.

## Environment

| Variable | Effect |
|---|---|
| `RECONX_HOME` | where engagements live (default `~/.local/share/reconx`) |
| `RECONX_TOOLS` | where source-only tools are cloned (default `~/tools`) |
| `RECONX_WORDLIST_DIR` | extra wordlist root, searched first |
| `RECONX_DISTRO` | force an installer family (`arch`, `debian`, `fedora`) — useful for generating a plan for another box |
| `RECONX_CHROME` | Chrome/Chromium binary for gowitness screenshots |
| `GITHUB_TOKEN` | unlocks github-subdomains, gitdorker, trufflehog org scan, github-endpoints |
| `PDCP_API_KEY` | unlocks ProjectDiscovery chaos |
| `RECONX_LLM_KEY` | API key for the explainer (any provider) |
| `RECONX_LLM_PROVIDER` / `RECONX_LLM_MODEL` / `RECONX_LLM_BASE` | override the explainer's provider, model, endpoint |

Unset variables never break a run — they disable individual tools and the note
says so.

## Tests

```bash
python3 -m unittest discover -s tests -v   # 44 tests, no network, no external tools
```

Covers scope enforcement, governor caps, runner/timeouts/RSS, registry install
planning per distro, state persistence, all 13 phases in dry-run, dashboard auth
and path-traversal guards, tip-card integrity and matcher accuracy, the explainer
(no-key path, prompt grounding, cache hit, stub provider), and report generation.

## Limitations worth knowing

- The word "recon" here stops before exploitation. No SQLi payloads unless you
  pass `--inject`, no brute-forcing of credentials, no bucket claiming.
- `amass`, `gungnir` and `shhgit` are long-running by design; they are opt-in
  (`--deep`) or reported as "run this separately".
- Results are reconnaissance, not findings: verify before reporting. The report
  template says so in its footer for a reason.
- Internet access is required for the passive and archive phases; everything
  degrades with a note when a source is unreachable.
