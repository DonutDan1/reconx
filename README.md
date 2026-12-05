# reconx

[![CI](https://github.com/donuthana/reconx/actions/workflows/ci.yml/badge.svg)](https://github.com/donuthana/reconx/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](pyproject.toml)
[![No dependencies](https://img.shields.io/badge/runtime%20deps-none-success.svg)](#design-constraints)

Scope-guarded, resource-governed web recon framework. Fourteen phases, every external
tool optional with a declared fallback, a per-run governor so a 2-core box never dies,
and a local dashboard for browsing results, launching phases and running single tools.

Built to run anywhere Linux runs — Arch desktop, Ubuntu server, Fedora, Kali — with no
hard-coded paths and no Python dependencies beyond the standard library.

> [!WARNING]
> **Authorized use only.** reconx is for assets you own, bug bounty programmes that list
> you in scope, or engagements with written permission. The scope guard, active-phase
> consent and governor make that boundary explicit — they do not make unauthorized
> testing acceptable. See [SECURITY.md](SECURITY.md).

```
reconx init -d example.com     # create an engagement (scope = example.com + *.example.com)
reconx doctor                  # what's installed, what each phase can do, governor profile
reconx selftest                # run every tool once and show what actually works
reconx run                     # recon profile: passive + in-scope probing
reconx serve --open            # dashboard on 127.0.0.1:8787
reconx report                  # markdown report from the artifacts
```

**Jump to:** [Install](#install) · [Step-by-step walkthrough](WALKTHROUGH.md) · [Full install guide](INSTALL.md) · [The 14 phases](#the-14-phases) ·
[Workflow view](#workflow-view-rounds-decision-points-attack-tools) ·
[Single-tool runs](#running-one-attack-tool-on-its-own) ·
[Browser extension](#browser-extension-capture-what-you-browse) ·
[Dashboard & accounts](#dashboard-accounts-scope-runs) · [Design constraints](#design-constraints)

## Install

reconx itself is pure Python (3.11+, standard library only). The tools it drives are
optional — a missing tool is reported, never fatal. One script covers both:

```bash
git clone https://github.com/donuthana/reconx ~/tools/reconx
cd ~/tools/reconx
./install.sh              # dependencies + reconx
```

Two scripts, one job each:

| Script | Does |
|---|---|
| `deps.sh` | system packages and language toolchains (python, git, curl, jq, go, rust, node, pipx, nmap, dig, whois, make, gcc, OpenSSL headers) — with `--tools`, `--attack`, `--all`, `--list`, `--check`, `--user`, `--dry-run` |
| `install.sh` | calls `deps.sh`, then installs `reconx` itself and verifies the result |

Use `deps.sh` on its own when you only want the dependencies (a CI image, a container
base, a machine where reconx is already installed).

`install.sh` detects the distribution, installs what that family actually calls the
packages, and puts `reconx` on your PATH via pipx (falling back to `pip --user`).

**[→ Step-by-step walkthrough (WALKTHROUGH.md)](WALKTHROUGH.md)** — first install, what
the output should look like at each step, and what to do when it differs.
**[→ Full reference (INSTALL.md)](INSTALL.md)** — per-distribution commands, no-sudo
installs, systemd unit, configuration variables, upgrading and troubleshooting.

### How much do you want installed?

| Command | What you get | Rough cost |
|---|---|---|
| `./install.sh` | Python, git, curl, jq, Go, pipx, nmap, dig, whois, make, gcc, OpenSSL headers + `reconx` | ~1 min, ~200 MB |
| `./install.sh --tools` | the above **+ every recon tool** in the registry (subfinder, httpx, nuclei, katana, feroxbuster, dnsx, puredns, gowitness, trufflehog, …) | 5–20 min, 1–2 GB |
| `./install.sh --attack` | the above-level framework **+ the 30 attack-catalogue tools** that have a verified install recipe (dalfox, ghauri, commix, sqlmap, ssrfmap, smugglex, jwt-tool, …) | 5–15 min, ~1 GB |
| `./install.sh --all` | everything: both tool sets and all optional build dependencies | 10–30 min, 2–3 GB |

Other switches: `--user` (no sudo), `--no-deps` (packages already present), `--dry-run`
(print every command, run nothing), `--check` (verify an existing install).

Keeping it current is one command — the framework and every tool it manages:

```bash
reconx update          # or: ./install.sh --update
reconx update --check  # what would change, without changing it
```
Preview any tool plan first with `reconx install --missing --dry-run` or
`reconx install --attack --dry-run`.

### Supported distributions

| Family | Package manager | Notes |
|---|---|---|
| Debian, Ubuntu, Kali, Mint, Pop!_OS | `apt` | also installs `libssl-dev pkg-config` so cargo-built tools compile |
| Fedora, RHEL, Rocky, Alma | `dnf` | `openssl-devel`, `bind-utils` |
| Arch, Manjaro, EndeavourOS | `pacman` | AUR helper used for `massdns` / `httpx-toolkit` when present |
| openSUSE, SLES | `zypper` | `libopenssl-devel`, `bind-utils` |
| Alpine | `apk` | musl: some prebuilt Go binaries from third parties are glibc-only — the registry builds those from source instead |
| Void | `xbps` | `openssl-devel` |
| Gentoo | `emerge` | needs `dev-libs/openssl dev-util/pkgconf` for cargo builds |
| Solus | `eopkg` | |
| anything else | — | the Python part still installs; only the package step is skipped (`--no-deps` to force that) |

No sudo? `./install.sh --user` installs into `~/.local` and prints the PATH line to add.
Prefer no script at all:

```bash
python3 -m pip install --user .            # or: pipx install .
reconx doctor                              # what is now available
reconx install --tool subfinder --tool nuclei --yes   # add tools one at a time
```

Verify afterwards with `./install.sh --check` (prints the resolved path of every core
binary) or `reconx doctor` (phases, governor profile, wordlists, per-tool state).

### Arch specifically

`pacman` packages are used where they exist; anything else goes through
`paru`/`yay` (AUR), then `go install`, `pipx`, `cargo`, or a source build. Two
Arch quirks are handled for you:

- ProjectDiscovery's `httpx` installs as the AUR package **`httpx-toolkit`**
  (plain `httpx` is the Python library).
- `massdns` is AUR-only, so `puredns` gets it via your AUR helper, or builds
  from source if you have no helper. If neither works, phase 2 falls back to
  `dnsx -w`, which needs no external resolver binary.

Wordlists are looked up in `$RECONX_WORDLIST_DIR`, `./wordlists`,
`~/.local/share/reconx/wordlists`, `/usr/share/seclists`, `/usr/share/wordlists/seclists`,
`~/tools/SecLists`, then the small lists bundled in the package — so the Arch
`seclists` package works out of the box.

## The 14 phases

| # | Phase | Traffic | Main tools (fallback) |
|---|---|---|---|
| 1 | Passive subdomains | none | subfinder, assetfinder, certificate transparency (crt.sh → certspotter → OTX → hackertarget), chaos, findomain, github-subdomains (amass with `--deep`) |
| 2 | Active enum & bruteforce | `--active` | puredns+massdns (dnsx), gotator, ffuf |
| 3 | Infrastructure mapping | none | asnmap, whois/radb, mapcidr/prips, dnsx -ptr, tldbrute |
| 4 | WAF bypass & origin IP | none | favirecon (httpx -favicon), analyticsrelationships, cdncheck |
| 5 | Merge, resolve, alive | in-scope HTTP | httpx, whatweb, gowitness (eyewitness) |
| 6 | Virtual hosts | `--active` | ffuf `Host: FUZZ`, hosthunter |
| 7 | URLs & endpoints | in-scope HTTP | waybackurls, gau, gauplus, katana, gospider, hakrawler, arjun |
| 8 | JavaScript & secrets | in-scope HTTP | subjs, jsluice, jsleak, mantra, js-recon, gitleaks, trufflehog, source maps, regex sweep |
| 9 | Directories & sensitive files | `--active` | feroxbuster (ffuf), bfac, roboxtractor, github-endpoints |
| 10 | GitHub & source intel | none | gitdorker, trufflehog github, metafinder (needs `GITHUB_TOKEN`) |
| 11 | Ports & services | `--active` | naabu, nmap -sV |
| 12 | Vulnerability scanning | `--active` | nuclei (+ sqlmap/dalfox only with `--inject`) |
| 13 | Subdomain takeover | in-scope DNS | subzy (subjack), dnsx -cname, provider fingerprinting |
| 14 | Per-class attack-tool sweep | `--active` | the installed tools from the 12-class attack catalogue (dalfox, sqlmap, commix, sstimap, graphql-cop, git-dumper, snallygaster, nuclei -dast) |

Phase selection: `--phases passive` (1,3,4,10 — zero packets), `recon`
(default: 1,3,4,5,7,8,10,13), `active` (adds 2,6,9,11,12,14), `all`, or explicit
`--phases 1,5,7` / `--phases 1-6`.

### Phase 14: the attack-tool catalogue

Phases 1-13 answer *what does the target look like*. Phase 14 answers *does any of
it break*, running the class-specific tools over the endpoint list phase 7 produced
(`params.txt`, falling back to `urls_all.txt`):

| class | tools |
|---|---|
| Cross-site scripting | dalfox, domdig, xssFuzz |
| SQL & NoSQL injection | sqlmap, Ghauri, SQLiDetector |
| Command injection & SSTI | commix, SSTImap, TInjA |
| Local file inclusion | LFImap, LFIHunt |
| SSRF & redirect | REcollapse, SSRFmap, nuclei -dast |
| Cache poisoning & deception | WCVS, CacheBoom |
| Request smuggling | smugglex, http2smugl |
| 403 & access-control bypass | nomore403, Forbidden |
| GraphQL | graphql-cop, Clairvoyance, graphw00f |
| Secrets & sensitive files | snallygaster, Mantra, TruffleHog |
| Exposed git | git-dumper, GitTools |
| Miscellaneous | Upload_Bypass, jwt_tool, pphack |

This catalogue mirrors the Ars0n framework's attack-tool sections (R-s0n/
ars0n-framework-v2), so an operator moving between the two finds the same classes in
the same order. It is bounded by the governor: `attack_endpoints` (20 by default,
80 with `--deep`) endpoints per phase, one invocation per tool, and a tool whose
flags have not been verified is listed as *run by hand* instead of being invoked
with guessed syntax.


## Resource governor

The point is that a run on a 2-core laptop must not make the laptop unusable.

- **Profiles** — `light` (1 job, ffuf `-t 16`, nuclei `-rl 15`, 1 GB/child),
  `normal` (2 jobs, `-t 40`, `-rl 50`, 1.5 GB), `aggressive` (4 jobs, `-t 80`,
  `-rl 150`, 2 GB). `auto` picks `light` on ≤2 cores or <4 GB RAM — never
  auto-selects `aggressive`.
- **nice + ionice** — every child runs under `nice -n 15` and `ionice -c 3`, so
  your browser and editor keep priority.
- **RSS watchdog** — a per-child cap measured from `/proc` (process + children),
  killed when exceeded. Deliberately *not* `RLIMIT_AS`: Go tools reserve huge
  virtual address space and die instantly under an AS limit (that bug cost this
  project a full subfinder run before it was found).
- **Caps per phase** — hosts crawled, JS files downloaded, endpoints param-fuzzed,
  IPs scanned and directories brute-forced are all bounded (`--deep` multiplies
  them by 4). Raise one specific cap when you need to, e.g.
  `--cap dir_hosts=20 --cap js_downloads=500`.
- **Timeouts** — per tool, with process-group kill so nothing is orphaned.
- **No GPU use** — nothing in the pipeline touches a GPU; it stays idle.

## Scope model

`init` writes `scope.txt` with the apex domain and `*.apex`. Every discovered
host passes through `Scope.filter_hosts` before it reaches another tool, and
out-of-scope drops are recorded in the phase notes. Extend scope explicitly:

```bash
reconx scope --eng demo --add api.partner.com --add 203.0.113.0/24
```

Phases that brute-force or scan (2, 6, 9, 11, 12) refuse to run without
`--active`. Injection testing (`sqlmap`, `dalfox`) additionally needs `--inject`.
Phase 13 finds dangling CNAMEs and **never claims a bucket or app** — registering
someone else's cloud resource is not recon.

## Reading a run: every tool says what happened

Every invocation is shown with one of these states, in the dashboard log and on
the CLI:

| state | meaning |
| --- | --- |
| ▶ running / `running` | running right now (the row updates in place when it ends) |
| ✔ done | exited 0 and produced output |
| · done, no output | exited 0 but wrote nothing — usually "nothing to find", not a bug |
| ✖ failed | non-zero exit; the log shows `exit N` and the stderr tail |
| ⏱ timed out | hit the per-tool deadline and was killed |
| ■ stopped | you pressed Stop (or the run was cancelled) |
| ⚠ killed (memory cap) | exceeded the per-child RSS limit |
| · no response | a fetch probe that got 404/empty (curl 22/63) — not a failure |
| – skipped | tool missing or guard refused (e.g. no input from the previous phase) |

The end of a run prints a tally: `tools: 9 ok · 2 empty · 1 failed · 1 stopped`,
and each phase badge shows done/pending/failed. A dry run writes **nothing** to
the artifacts, so previewing phases can never truncate what a real run collected.

## Troubleshooting

**"subfinder missing" in the dashboard but it works in my shell.** The service does
not read `/etc/profile.d`, so Go tools in `~/go/bin` were invisible. `reconx` now
rebuilds `PATH` at import (`~/go/bin`, `$RECONX_TOOLS/bin`, `~/.local/bin`,
`/usr/local/bin`, then the rest, de-duplicated) with `~/go/bin` first so the
ProjectDiscovery `httpx` wins over a pip-installed `httpx`. If a tool is still
reported missing, check `reconx doctor` as the service user.

**Every run ends with `TypeError: list indices must be integers or slices, not str`.**
Fixed: the run summary kept its phase *numbers* and its phase *results* under the
same `phases` key, so recording a result indexed a list with a string. Results
live under `phase_events` now.

**The log pane repeats itself / shows old runs interleaved.** Fixed: on-disk
history is replayed only for a fresh page, sorted by timestamp, and the client
de-duplicates every line, so repeated polls cannot duplicate the feed.

**`crt.sh` returns nothing.** It 502s under load. Phase 1 now retries
(`--retry 2 --retry-all-errors`) against both `?q=%25.dom` and `?identity=%25.dom`
and tells you when CT was skipped instead of silently returning zero hosts.

**`metafinder: error: the following arguments are required: -o/--output`** — fixed,
it is invoked with an output folder; a run that finds no documents says so.

**A box-drawing banner in the log.** `analyticsrelationships` takes one URL
(`-u https://host/`), not stdin; its banner and Python warnings used to land in
the artefact and the log. It is now called per live host with warnings silenced,
and every noisy artefact is rewritten to one host per line.

## Dashboard (accounts, scope, runs)

```bash
reconx serve                 # 127.0.0.1:8787
reconx serve --host 0.0.0.0  # LAN box: put it behind TLS
```

The dashboard is **account-gated**. With no accounts it opens the register page:
the first account created becomes the admin. After that:

- Registration is closed unless an admin ticks **Allow anyone to register**, or
  the server has `RECONX_INVITE_CODE` set (then the register form accepts it).
- Sessions are server-side, HttpOnly cookies, 7 days, revoked on logout and on
  password change. State-changing calls need the per-session CSRF token.
- Every account action lands in `auth/audit.jsonl` (login, run, scope change,
  password change) — useful when two people share an instance.
- Passwords: scrypt (n=2¹⁴, r=8, p=1) with a per-user salt, never logged,
  minimum 10 characters. `POST /api/password` (or the drawer in the UI) rotates one.
- An optional `--token` gives scripts an API credential that bypasses login for
  `/api/*`; leave it off for a human-only instance.

### Accounts are isolated

Two accounts on one instance do not share anything:

| thing | scope |
| --- | --- |
| projects (engagements) | owned by the account that created them; listing, opening, running, archiving and scope edits are all refused for anyone else — the API answers `404`, exactly as if the project did not exist |
| provider API keys + LLM choice | each account has its own `users/<name>/settings.json` (mode 600). Your key is never shown to another account and never injected into their runs or questions |
| personal API tokens | per account, listed and revocable only by their owner |
| rate limits, login throttle, run concurrency | host policy: admin-only, because they protect the machine rather than a tenant |

`--token` is an operator credential, not a person: it acts on `local` projects
(the ones a CLI created with `reconx init` / `reconx hunt`), and it uses the
host-level key store. Set `RECONX_OWNER=alice` (or `--owner alice`) when you want
CLI work to land in a specific account's project list.

The check is in code on every path — `_selected_eng(..., owner=…)` returns
`None` for a foreign slug, and every handler that touches an engagement goes
through it — not only in the UI.

### Settings: rate limits and API keys

**Settings** tab (admins) holds everything that used to need environment variables.

Rate limits — `0` means "use the governor profile default", so switching profile
still behaves as documented:

| Setting | Effect |
| --- | --- |
| Governor profile | `auto` (core/RAM derived), `light`, `normal`, `aggressive` |
| Concurrent tools | parallelism of the whole run |
| ffuf / katana threads, concurrency, depth | fuzzing and crawling pressure |
| naabu rate (packets/s), nuclei req/s | hard ceilings on active scanning |
| Per-tool RAM cap | a child exceeding it is killed and its result marked `killed_rss` |
| Tool timeout | per-command deadline |
| Dashboard API req/min | sliding window per client IP; `0` disables, over-limit returns `429` + `Retry-After` |
| Login attempts / 5 min | brute-force brake on `/api/login` |
| Concurrent runs | fixed at 1 — runs are serial by design, so one engagement cannot starve the host |

These are applied to every run, including the ones started from the UI: the
dashboard's run path resolves profile/jobs from settings and passes the knobs to
the governor, and every child process inherits the stored provider keys.

The **explainer reads these too**: `resolve_config()` resolves
`args → environment → Settings → ~/.config/reconx/config.json → defaults`, so a key
pasted into Settings turns the Explain tab on immediately (the status pill shows
`provider · model` and the source, e.g. `settings`). If you set a provider
explicitly but pasted its key under a different provider's name, the status stays
"no API key" and names the exact variable it wants — it will not silently bill a
different provider.

Provider API keys (`GITHUB_TOKEN`, `PDCP_API_KEY`, `SHODAN_API_KEY`,
`CENSYS_*`, `SECURITYTRAILS_API_KEY`, the LLM keys) are stored in
`~/.local/share/reconx/settings.json` (mode 600) and injected into each tool's
environment, so `chaos`, `github-subdomains`, `gitdorker`, `trufflehog` and the
explainer all work without exporting anything. Reads through the API return a
mask (`ghp_…4f2a`) plus presence and length — the full value never comes back out.

Personal API keys for automation:

```bash
TOKEN=$(curl -s -b cookies -H "x-reconx-csrf: $CSRF" -X POST \
  http://IP/reconx/api/keys -H 'content-type: application/json' -d '{"name":"cli"}' \
  | jq -r .token)          # shown once, stored hashed (sha256)

curl -H "Authorization: Bearer $TOKEN" http://IP/reconx/api/state
```

Revoking a key (or resetting a password) takes effect in the running service
immediately — the auth store re-reads its files when they change, so no restart
is needed. Locked out locally? `reconx passwd <user> --generate` resets it and
prints a random password; that also drops that account's live sessions.

### Projects

**Projects** is the first tab and the home for every engagement on the host:

- new projects land **at the top** (ordered by last activity, so the one you just
  created is first), each card showing domain, label, created date, last-touch
  age and live artifact counts (subdomains, live hosts, URLs, params, secrets,
  takeovers) plus scope size;
- **Open** switches the dashboard to that project (remembered in
  `localStorage`, so a reload keeps it; the server also accepts `?eng=<slug>`);
- **Recon** opens it and starts the default phase set in one click;
- **Archive** (admin) moves the folder to `engagements/.trash/<slug>-<epoch>` —
  off the list, still recoverable, refused while that project has a run going.

Creating one is a single form — domain, optional label, optional extra scope:

```bash
curl -b cookies -H "x-reconx-csrf: $CSRF" -X POST \
     http://IP/reconx/api/engagement -H 'content-type: application/json' \
     -d '{"domain":"example.com","name":"client-a",
          "scope":["api.example.com","203.0.113.0/24"]}'
# -> {"ok":true,"domain":"example.com","scope":["example.com","*.example.com",
#     "api.example.com","203.0.113.0/24"],"rejected":[],"project":{...}}
```

A leading `*.` is stripped (`*.example.com` becomes a wildcard project on
`example.com`), unparseable extra-scope entries come back in `rejected` instead
of being silently dropped, and an empty engagement is never created without at
least the apex in scope. `GET /api/projects` returns the same rows the tab shows,
which is what a script should poll.

Bookmark the create form with `/#projects` + `?new=1`.

### Install it as an agent skill

reconx can describe itself to a coding agent. One command writes a Hermes
`SKILL.md` generated from the running version — phase table, artifact meanings,
tip classes, governor limits, the scope and consent rules, and the dashboard API:

```bash
reconx skill install          # → ~/.hermes/skills/reconx/SKILL.md
reconx skill install --dir ~/some/other/skills --force
reconx skill status           # installed? current with this version?
reconx skill show             # print the markdown
```

The Settings tab does the same thing with a button (**Agent skill → Install /
update**, plus *View markdown*), and `GET /api/skill?markdown=1` serves the text so
a remote agent can fetch it.

Because it is generated rather than hand-maintained, it cannot describe phases or
flags this build does not have; re-install after an upgrade and `skill status`
tells you when the on-disk copy is stale.

### One-shot runs: `reconx hunt`

For automation there is a single command that creates the engagement, runs the
phases and writes the report:

```bash
reconx hunt example.com                       # init + recon + report
reconx hunt example.com --phases passive      # zero packets to the target
reconx hunt example.com --all --active --yes  # full 1-13, requires explicit consent
reconx hunt example.com --phases 1 --dry-run  # print the commands, run nothing
reconx hunt example.com --tips                # plus the matching tip classes
```

Active phases without `--active --yes` are refused rather than silently dropped.

### Asking follow-up questions (scope-aware)

The Explain tab has an **Ask about this engagement** panel: free-form questions,
multi-turn, answered in Markdown, grounded in the engagement's own artifacts and
tip cards.

```bash
curl -b cookies -H "x-reconx-csrf: $CSRF" -X POST \
     http://IP/reconx/api/ask -H 'content-type: application/json' \
     -d '{"eng":"acme","question":"which candidate should I confirm first?",
          "history":[{"role":"user","content":"…"},{"role":"assistant","content":"…"}]}'
```

Scope is enforced **in code before the model is called**: every host and IP in the
question is checked against the engagement scope, documentation domains
(`owasp.org`, `hackerone.com`, `portswigger.net`, …) are allowed so you can ask
"how do I report this?", and anything else comes back as

```
{"refused": true, "blocked": ["api.evil-other.com", "8.8.8.8"], "scope": "acme-corp.io, *.acme-corp.io"}
```

with nothing sent to the provider. The system prompt then repeats the scope list
and forbids discussing targets outside it, so this is a belt-and-braces check
rather than the only barrier. Answers are not cached (a conversation is not a
lookup), capped at 8 prior turns, and stored per engagement in the browser only.

`?q=<question>` on the Explain URL asks it on load — handy for sharing a
question with a teammate.

### Changing the governor profile

`auto` derives the budget from cores/RAM; `light`, `normal` and `aggressive` are
fixed. Switch it three ways — all of them write the same host setting:

- **Header dropdown** next to the governor pill (admins). The pill always shows
  the *effective* profile, so `auto` on a 2-core box reads `light · 1 job · 1024 MB`.
- **Settings → Rate limiting & resources → Governor profile**.
- **CLI:** `reconx config --profile normal` sets the host default; `reconx run
  --profile aggressive` overrides it for one run only.

Measured on this 2-core host:

| profile | jobs | ffuf | httpx | naabu pps | nuclei r/s | RSS/child |
| --- | --- | --- | --- | --- | --- | --- |
| light | 1 | 16 | 20 | 300 | 15 | 1024 MB |
| normal | 2 | 40 | 50 | 1000 | 50 | 1536 MB |
| aggressive | 4 | 80 | 100 | 3000 | 150 | ~1983 MB (clamped to RAM) |

### Running everything

Header buttons: **Passive** (1,3,4,10 — zero packets to the target), **Recon**
(1,3,4,5,7,8,10,13 — in-scope HTTP only), **Active** (adds bruteforce, vhost and
directory fuzzing, port scanning), and **Run all** — every phase 1-13 in order,
behind a confirmation that says exactly what it will do. All four are disabled
while a run is in flight; Stop is always available.

### Wayback: harvested, preserved, re-runnable

Wayback is the one source with no other copy — its URLs exist nowhere else once a
harvest is lost. So it is additive by contract:

```bash
reconx wayback acme-corp.io              # union into the engagement's artifacts
reconx wayback acme-corp.io --limit 60000   # more rows from the CDX index
reconx wayback acme-corp.io --out /data/wayback.txt   # or a plain file
```

Each harvest writes:

- `artifacts/harvest/wayback-<timestamp>.json` — the raw CDX response, kept per run;
- `artifacts/urls_cdx.txt` — **unioned** with what was already there, never
  overwritten with a smaller set;
- `artifacts/urls_all.txt` — unioned too, so phases 8/9 see the new URLs.

Phase 7 does the same inline and keeps a previous harvest in the merge when a
fetch returns nothing, instead of rebuilding `urls_all.txt` from an empty source
list. `ctx.merge()` is additive for that reason: it used to unlink the target, and
a quiet re-run shrank a 20,003-URL corpus to 8 lines.

### Stopping a run

While a run is in flight the header shows a red **Stop** button (and the three run
buttons disable). Stop asks the phase to unwind: the current child is killed by
process group, the phase is recorded as `cancelled`, remaining phases never
start, and the event feed reads `stop_requested → cancel → phase_cancelled`.
The same thing from a script, with CSRF:

```bash
curl -b cookies -H "x-reconx-csrf: $CSRF" -X POST \
     http://IP/reconx/api/stop -H 'content-type: application/json' -d '{}'
# {"ok": true, "message": "stopping"}      409 when nothing is running
```

A stop is cooperative at the phase boundary as well as inside a tool: a cancel
token is checked every 500 ms by the runner and again before each command, so a
`feroxbuster` that would run for 40 minutes dies within a second or two.

### Scope: wildcard domains, subdomains, CIDRs

Scope is editable from the **Overview → Scope** panel, or over the API:

```bash
# wildcard engagement: creates example.com + *.example.com
curl -X POST http://IP/reconx/api/engagement -H 'content-type: application/json' \
     -d '{"domain":"example.com"}' -b cookies

# add a specific subdomain, or an IP range, to an existing engagement
curl -X POST http://IP/reconx/api/scope -H 'content-type: application/json' \
     -d '{"eng":"example-com","value":"api.example.com"}' -b cookies
curl -X POST http://IP/reconx/api/scope -H 'content-type: application/json' \
     -d '{"eng":"example-com","value":"203.0.113.0/24"}' -b cookies
```

Rules worth knowing:

- A **wildcard** entry covers the apex and every subdomain; adding a host it
  already covers reports `covered_by: "*.example.com"` instead of duplicating it.
- A **subdomain** entry is exact — useful for a partner host or one label of a
  multi-tenant app.
- A **CIDR** entry lets phase 3/6/11 probe ranges you own or are authorised on.
- Removing scope is allowed but refuses to empty the list; every change is
  audited and written to `engagements/<slug>/scope.txt`.
- Every phase filters its output through scope before another tool sees it, so an
  expanded scope is an explicit act, never a side effect of recon.

```bash
reconx serve                 # 127.0.0.1:8787
reconx serve --host 0.0.0.0  # reachable from your desktop; forces a token
```

Four views behind one header — **Overview**, **Artifacts**, **Tips**, **Explain**:

- **Overview** — a stat strip (subdomains / live hosts / URLs / parameters / secrets /
  takeovers / scanner hits), the thirteen phase cards with status, result count and
  duration, and a human-readable run log that flags non-zero exits in red.
- **Metadata** — every gowitness capture with its metadata: thumbnail, URL, status,
  title, technology, probe time. Status **categories** (2xx/3xx/4xx/5xx/failed) are chips
  with live counts, so "show me everything that answered 403" is one click; each card has a
  delete button that removes the image and its gowitness row, or a *Delete all N in 4xx*
  button that clears an entire category (type the class name to confirm; it removes exactly
  the cards on screen, search and "only failed" included). Admin only.
  Thumbnails load lazily, so a project with thousands of hosts still opens fast.
- **Artifacts** — grouped by the phase that produced each file (with the workflow round
  chips on the group header), line counts, and the file's phase also shown next to its
  name in the preview; the most useful one opens
  automatically, and any file can be sent straight to the explainer.
- **Tips** — the 22 finding-class cards, grouped by category, filterable.
- **Explain** — pick an artifact, paste a finding, or triage the whole engagement.

Deep links work: `/#artifacts`, `/#tips`, `/#explain`. Runs are POST-only, one at a
time, and active phases need explicit confirmation — the UI asks before it scans.

## Browser extension: capture what you browse

reconx sees what a tool can reach. You see more: SPA routes, authenticated XHR
calls, parameters behind a session. `extension/` is a Manifest-V3 browser extension
for **Chrome, Edge, Brave and Firefox 140+** that captures the pages and XHR/fetch
requests **you** browse and posts them to your reconx server. One package covers both
engine families: the manifest declares `background.service_worker` (Chrome) *and*
`background.scripts` (Firefox's event page), and the scripts use a single
`browser ?? chrome` alias. Firefox's own validator (`web-ext lint`) reports 0 errors.

What it sends: URL (fragment stripped), page title, and for each XHR the method, URL,
status code and resource type. It never touches cookies, headers, bodies, form
fields or history.

```bash
# 1. create an API key: Settings -> API keys  (name it "browser")
# 2. Chrome:   chrome://extensions -> Developer mode -> Load unpacked -> extension/
#    Firefox:  about:debugging#/runtime/this-firefox -> Load Temporary Add-on -> manifest.json
# 3. set server = http://<vps>/reconx, paste the key, name the engagement
```

On the server the data lands in the engagement as `browser_urls.txt`,
`browser_params.txt` (the parameterised subset, which phase 14 consumes),
`browser_hosts.txt` and `browser_requests.jsonl`. Ingest is additive and idempotent:
replaying a batch adds nothing and never shrinks a corpus.

Scope is enforced server-side (`reconx/ingest.py`), so a modified extension cannot
make the server accept an out-of-scope host. The endpoint is
`POST /api/ingest` with `Authorization: Bearer <api-key>`; API keys need no CSRF
token because they are not cookies, while a cookie session still does.

Why not MCP: MCP is JSON-RPC to an agent process, and an MV3 service worker cannot
host that transport. The extension posts to a plain authenticated endpoint that an
MCP server or agent can call later — one contract, two clients.

### Running one attack tool on its own

Every tool in the catalogue is independent: its own invocation, its own artifact
(`attack_<section>_<tool>.txt`), no shared queue and no ordering requirement. The
Workflow tab renders a **Run** button on each installed tool card, and the same
action is available over the API:

```bash
curl -sX POST -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"tool":"ghauri"}' http://<host>/reconx/api/attack/run        # whole endpoint set
curl -sX POST -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"tool":"dalfox","target":"https://in-scope.example/app?q=1"}' \
  http://<host>/reconx/api/attack/run                                # one URL
```

A single-tool run and phase 14 share one code path (`phases._run_tool`), so a sweep
can never behave differently from clicking one tool. Refusals are explicit: an unknown
tool, a tool whose flags are unverified, an uninstalled binary, or a target outside
the engagement's scope all come back as `409`/`400` without starting anything.

Only one job runs at a time — a single tool and a phase share the same governor and
the same Stop button.

### Installing the attack tools

`reconx install --missing` covers the catalogue, but three toolchains need a little
help afterwards, and the installer cannot know that:

- **pipx tools** land in `~/.local/bin`, **Go** in `~/go/bin`, **cargo** in `~/.cargo/bin`.
  A systemd unit does not read your shell profile, so add those to its PATH once:
  `Environment=PATH=/opt/tools/bin:/usr/local/bin:/usr/bin:/bin`
- **Cloned Python tools** (commix, sstimap, ssrfmap, cacheboom, lfihunt, sqlidetector,
  xssFuzz, ghauri, graphql-cop, graphw00f, jwt_tool, upload_bypass) run from their own
  checkout with their own venv. Wrap each one so it is on PATH and runs in its own
  directory:

  ```sh
  #!/bin/sh
  cd /opt/tools/<tool> || exit 1
  exec /opt/tools/<tool>/.venv/bin/python /opt/tools/<tool>/<entry>.py "$@"
  ```

  then `chmod +x` it into `/usr/local/bin/<tool>`.
- **x8** and **smugglex** are Rust: `cargo install x8 --locked` and
  `cargo install --path /opt/tools/smugglex --locked`.

Eight tools stay manual **by design** and say so on their card: `lfihunt` is an
interactive TUI, `ssrfmap` needs a captured raw request, `recollapse` generates bypass
payloads rather than scanning, `jwt-tool` takes a token file, `gittools` ships shell
scripts, `mantra`/`trufflehog` are pointed at a directory, and `upload-bypass` is an
interactive workflow. Guessing flags for those would produce runs that look successful
and test nothing — the card shows *manual* instead.

## Workflow view: rounds, decision points, attack tools

The dashboard's default tab is **Workflow**, a guided path rather than a list of
phases. It follows the Ars0n framework's layout: the 13 recon phases are grouped
into rounds, each round shows the tools it uses and how many results it produced,
and every run button runs exactly the phase behind that round.

- **Rounds 1-6** are the subdomain loop: scrape, consolidate + probe, brute force,
  consolidate again, JavaScript discovery, consolidate a third time. Each
  consolidation reuses phase 5, so the numbers move when the surface grows.
- **Decision point** after round 6 is where you fix the URL scope target — the
  live-host count is shown so the decision has a number attached to it.
- **Rounds 7-11** are URLs, parameters, content, infrastructure and scanning.
- **Attack tools** follows as twelve class cards (XSS, SQLi, CMDi/SSTI, LFI, SSRF,
  cache, smuggling, 403 bypass, GraphQL, secrets, exposed git, misc), each listing
  its tools with an install dot, and the copy-paste command where reconx will not
  invent flags.
- **Help me learn!** on every round explains the *why* — the same text the Tips tab
  draws on.

Counters are read from the engagement's artifacts on each load, never cached in the
browser, so "0" always means "no artifact on disk".

## The tool plan: which tools run, in what order

Settings → **Tool plan** is the control room for the 58 tool invocations behind the
phases. Every phase lists its tools with a checkbox and an order number:

- **Unticked = never invoked.** The gate lives in `Ctx.on()`, which every phase now uses
  instead of `registry.available()`, so a disabled tool is skipped in phase runs, in
  single-tool runs from the Workflow cards, and in the attack sweep.
- **↑ / ↓ reorders** the tools of the phases whose tools are independent — 1 (passive
  subdomains), 9 (content discovery), 11 (ports), 12 (vulnerability scan), 13 (takeover).
  Phases that pipe one tool into the next keep their dependency order and label themselves
  "fixed dependency order".
- **Presets.** *Reset to default* restores the order the phase code uses; *Use most useful
  chain* keeps only what makes the next phase possible (subfinder → assetfinder → crt.sh,
  puredns → dnsx, katana → gau → arjun, feroxbuster → bfac, naabu → nmap, nuclei).
- **It is the same plan everywhere.** Overview shows each phase's planned tools (as
  `pending` chips before the first run), Workflow rounds list them in plan order, and the
  engine honours it because the plan is read at call time, not cached in the UI.

The plan is one host-wide settings section (`plan` in `settings.json`), so a CLI run obeys
the same choices the dashboard shows. Editing it requires admin.

### Timeouts: what bounds a run

A phase has one time budget (`light` 15 min, `normal` 30 min, `aggressive` 45 min). Tools
are clamped to what is left of it, and a tool that cannot finish is reported as *not
attempted* rather than started and killed. Within that:

- **batched** — nuclei and `puredns resolve` run over their inputs in batches and append,
  so a batch that hits its limit costs one batch, not the whole phase (`Ctx.run_chunked`)
- **self-limiting** — feroxbuster gets its own `--time-limit` and `--rate-limit`, katana
  `-rl` and a response-size cap, arjun a sample sized from the clock
- **output cap** — 256 MB per tool (`RECONX_MAX_OUTPUT_MB`); a runaway crawl is stopped and
  its partial artifact kept, with `RLIMIT_FSIZE` (4×) as the hard backstop
- **graceful** — SIGTERM first, up to 8 s to flush, then SIGKILL: feroxbuster and nuclei
  buffer their output, so a hard kill loses everything they found

The dashboard shows these as *time box reached* and *output cap*, not as failures.

## Discord bot: one target in, a report per phase

`reconx bot` turns a Discord channel into a recon console. No library, no extra
dependency — it speaks the gateway and REST protocols directly.

```bash
# 1. create the app at discord.com/developers/applications, add a Bot, copy the token
# 2. invite it with scopes bot + applications.commands
install -d -m 700 ~/.config/reconx
cat > ~/.config/reconx/bot.json <<'JSON'
{
  "token": "YOUR-BOT-TOKEN",
  "channel_id": "123456789012345678",
  "guild_id": "987654321098765432",
  "allow_users": ["111111111111111111"],
  "allow_roles": [],
  "allow_active": false
}
JSON
chmod 600 ~/.config/reconx/bot.json

reconx bot --check                           # token · channel · posting · commands
reconx bot --probe 30                        # attach to the gateway, report what arrives
reconx bot                                   # connect and register /hunt
reconx bot --install-unit                    # systemd unit, enabled and started (root)
reconx bot --dry-run example.com --phases 1  # print the embeds, post nothing
```

| Command | What it does |
|---|---|
| `/hunt target:[domain]` | Creates (or reuses) the project and runs every phase in order |
| `/status` | What is running now, plus the last run's per-phase numbers |
| `/stop` | Stops the run in flight — the current tool is terminated |
| `/phases` | The phase map with each phase's last status |
| `/artifacts name:alive.txt` | Head and size of one artifact |
| `/scope add:*.acme.io` | Extend the current project's scope |

Accepts `example.com`, `*.example.com`, `https://host/path` or `10.0.0.0/24`.

**After every phase** the bot posts an embed with the phase's result count, elapsed time,
artifacts and their line counts, the state of every tool (`✔ ok · ✖ failed · ⏱ timeout`),
the problems it hit and anything the phase did not attempt. The run ends with a summary.

**If a command answers "The application did not respond"**, the bot is not seeing the
interaction. Run `reconx bot --check`: it says which hop is broken — a 401 token, a channel
the bot cannot see, missing **Embed Links**, no registered commands, or an empty allow-list
(which refuses every command by design). `journalctl -u reconx-bot` then shows one line per
command (`/status from donut (guild …)`), so "did it even arrive?" is answerable. If the
bot is not running under systemd, `reconx bot --debug` prints every gateway dispatch and
`reconx bot --probe 30` listens for interactions without starting a run.

**Safety.** The bot is a client of reconx, not a way around it:

- Starting runs needs an allow-listed user or role (or `allow_all: true` on a private
  server); the token lives in a 0600 file and is never echoed.
- Scope is enforced by reconx, so a target the project does not cover is dropped exactly as
  it would be from the CLI.
- Active phases (brute force, port scan, DAST) need `allow_active: true` **and** the
  `active` option on `/hunt` — the bot never sends payloads unasked.
- The bot holds one run at a time; a second `/hunt` is refused rather than queued.

## Notes: the Markdown notebook

The dashboard is a research workspace, not just a launcher: every project has a
**Notes** tab for the thinking that never fits in an artifact file — hypotheses,
payload notes, triage decisions, report drafts.

- **Markdown, rendered live.** Editor on the left, preview on the right. Headings,
  lists, task lists, code fences, quotes, links, bold/italic/strike, images.
- **Templates** for the things you actually write: `recon`, `hypothesis`, `finding`,
  `report`, or `blank`.
- **Notes sit next to the project as plain `.md` files** with a small front matter
  block (`title`, `tags`, `phase`, `created`, `updated`) — greppable with ripgrep,
  readable in Obsidian, diffable in git, exportable from the toolbar (⭳).
- **Linked to the hunt.** Every Overview phase card has a **Note** button that opens
  a note already titled and tagged with that phase (`phase-5`), so the run and the
  reasoning stay together.
- **Autosave** after 0.9 s idle, `Ctrl/⌘+S` to save immediately, word/char count,
  filter box, delete.
- Notes are per engagement and per account: `_selected_eng` refuses a project the
  signed-in user does not own, and note ids are validated against `^[a-z0-9][a-z0-9_-]{0,63}$`
  so `../` can never leave the `notes/` directory.

The renderer is a strict, dependency-free subset: everything is HTML-escaped first
and then re-marked up, and only `http(s)`, `mailto` and relative links become
clickable — a `javascript:` URL is rendered as plain text with the `md-blocked`
style instead of a link.

## Tips & tricks, and the AI explainer

Two layers, both designed for the moment after a phase finishes and you have a
list of things that might be bugs:

**1. Static cards — no API key needed.** Each finding class reconx can surface has
a card: what it is, why it matters, how to confirm it safely, what escalates it,
the false-positive traps, and the WSTG id + typical bounty band. 22 cards, read
them in the dashboard (**Tips** tab) or the terminal:

```bash
reconx tips                 # all cards
reconx tips takeover        # one class, by id/category/keyword
reconx tips --json | jq '.[].id'
```

**2. AI explanation of your own data — add a key, nothing else.** The explainer
feeds the matching cards plus a truncated, verbatim slice of your artifact to an
LLM and asks for the same structure, grounded in what the data actually shows:

```bash
reconx config --set-key sk-...              # once (saved to ~/.config/reconx/config.json, chmod 600)
reconx explain --artifact secrets.txt       # why do these matter, which first
reconx explain --text "GET /.git/config 200 ref: refs/heads/main"
reconx explain                              # engagement-wide triage: what to chase today
reconx explain --artifact urls_all.txt --dry-run   # see the prompt, send nothing
reconx explain --status                     # which provider/model/key is in play
```

Providers are picked automatically from whichever key exists — `OPENAI_API_KEY`,
`DEEPSEEK_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, or a generic
`RECONX_LLM_KEY`. Point it at a local model with no key at all:

```bash
reconx config --provider ollama --model llama3.1      # ollama on 127.0.0.1:11434
reconx config --provider openai --base-url http://127.0.0.1:1234/v1 --model local-model  # LM Studio / vLLM
```

The prompt is deliberately constrained: cite the evidence or write "not shown in
the data", no invented hosts/CVEs/payouts, safe-verification only, and say so
first when something looks like a false positive. Responses are cached per
engagement under `explanations/` (keyed by model + prompt hash), so re-opening a
finding costs nothing. Nothing leaves the machine until you press Explain, and
without a key the feature degrades to the static cards instead of erroring.

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). You may use reconx
commercially, modify it and redistribute it, provided the license and NOTICE travel with
it and any patent you hold over your contributions is licensed under the same terms.
Contributions are accepted under the same license (Apache-2.0 §5).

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
