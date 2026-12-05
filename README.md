# reconx

Scope-guarded, resource-governed web recon for bug bounty: 14 phases, 100+ tools, a
dashboard, and a Discord front-end. A tool that fails does not end the phase; a phase that
runs out of time says what it skipped instead of returning nothing.

> **Authorized use only** — assets you own, programmes that list you in scope, or written
> permission. See [SECURITY.md](SECURITY.md).

```bash
reconx init -d example.com --name acme      # one project per target
reconx hunt example.com                     # init + passive recon + report, one command
reconx run --eng acme --phases all --active # every phase, in workflow order
reconx serve --port 8787                    # dashboard at http://127.0.0.1:8787/
reconx report --eng acme                    # markdown report in reports/
```

## Install

```bash
git clone <repo> ~/tools/reconx && cd ~/tools/reconx && ./install.sh
reconx doctor        # framework, tools, wordlists, governor — one screen
reconx selftest      # run every tool once: installed is not the same as working
```

`reconx update` updates the framework only; `reconx update --tools` updates the tools.
Two operations, two risk profiles — neither does the other by accident.

Python 3.11+, standard library only. Every external tool is optional and a missing one is
reported, never fatal. Distributions and tool sets: [docs/install.md](docs/install.md).

## The 14 rounds, in the order they run

| # | Phase | What it does | Active |
|---|---|---|---|
| 1 | Subdomain Scraping | certificates, datasets, search engines | |
| 2 | DNS Brute Force | resolver brute force, then permutations | yes |
| 5 | Consolidate & Live Hosts | merge, probe, fingerprint, screenshot | |
| 7 | URLs, Endpoints & Parameters | archives first, crawl, then arjun | |
| 8 | JavaScript & Secrets | find bundles, scan locally, then the web scanners | |
| 9 | Content & Directories | feroxbuster, dirsearch, backups, github paths | yes |
| 3 | Infrastructure | ASN, CIDR, PTR — the input ports need | |
| 11 | Ports & Services | naabu + nmap, plus the ports already seen live | yes |
| 12 | Vulnerability Scanning | nuclei quick set, then as much CVE corpus as fits | yes |
| 13 | Subdomain Takeover | CNAME map first, then the checkers | yes |
| 10 | Source Code & Secrets | the target's footprint in public code | |
| 6 | Virtual Hosts | what answers on an undocumented Host header | yes |
| 4 | Origin IP & CDN | favicon, analytics, CDN pivots behind the WAF | |
| 14 | Attack Surface Tools | the per-class tools, against the endpoint list | yes |

One round per phase, ordered so each has its inputs: 1 → 2 → 5 → 7 → 8 → 9 → 3 → 11 →
12 → 13 → 10 → 6 → 4 → 14. Each phase has one time budget (15/30/45 min by profile); a tool
that cannot finish is reported *not attempted* rather than started and killed.

## What a run gives you

- `artifacts/` — one file per tool, grouped by the phase that produced it
- `reports/` — a markdown report you can hand over
- **Dashboard**: Workflow (rounds and decision points), Overview (phases), Metadata
  (captures, parameters, secrets, other artifacts), Artifacts, Notes, Settings
- **Discord**: `/hunt <target>`, then one report per phase as it finishes

## Safety in one screen

- **Scope is enforced in code**, never by a model: every host that reaches a tool was
  checked. Wildcards and CIDRs work; `IP:PORT` targets keep their port.
- **Active phases** (brute force, fuzzing, port scan, DAST) need `--active` — or the
  *Active* button, or `allow_active` on the bot. Payload-sending tools need `--inject`.
- **One governor** (light / normal / aggressive) caps threads, rates and RSS per child and
  stops a runaway tool instead of swapping the host.
- **Secrets are redacted** in the UI: enough to recognise a key, never enough to use one.

## Commands

`doctor` · `selftest` · `install` · `init` · `run` · `phase` · `hunt` · `status` · `report`
· `wayback` · `scope` · `serve` · `bot` · `wordlists` · `tips` · `explain` · `ask` ·
`skill` · `config` · `passwd` · `update`

`reconx <command> --help` is the reference. `reconx readme` prints this page.

## More

- [docs/install.md](docs/install.md) — install, distributions, tool sets
- [docs/phases.md](docs/phases.md) — phases, caps, tool plan, timeouts
- [docs/dashboard.md](docs/dashboard.md) — accounts, projects, settings, notes, explainer
- [docs/workflow.md](docs/workflow.md) — rounds, decision points, single attack tools
- [docs/extension.md](docs/extension.md) — capture what you browse
- [docs/bot.md](docs/bot.md) — the Discord bot end to end
- [docs/troubleshooting.md](docs/troubleshooting.md) — when something does not run
- [docs/reference.md](docs/reference.md) — layout, environment, tests, limitations
- [INSTALL.md](INSTALL.md) · [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md)

## License

Apache-2.0.
