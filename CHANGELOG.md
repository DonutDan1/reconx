# Changelog

All notable changes to reconx. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/).

## [0.24.1]

### Fixed
- **Phase 9 scanners were hitting port 80.** `Scope.filter_hosts()` returned the *normalised*
  host, so `https://api.example.com:8443` became `api.example.com` before phase 9 built its
  commands. feroxbuster answered `ERROR: Could not connect to any target provided`, bfac
  scanned a URL that had neither scheme nor port and only printed its banner, and ffuf
  built `http://host:80/FUZZ`. The scope check still runs on the bare host; the original
  line, with scheme and port, is what gets passed on.
- `bfac` now runs against the URLs phase 9 actually discovered (`-L`, 40 max) with
  `--no-text -xsc 404,500`, so `backup_files.txt` contains findings instead of 6 KB of
  ASCII art and progress spinner. Zero findings now means zero.
- `dirsearch` recipe used `--format`, which does not exist (argparse exit 2) and wrote its
  report to a file the runner never read. It now uses `-O plain -o <file>`, and the
  per-tool runner extracts URLs from status-decorated report lines.
- `feroxbuster` recipe had no `-w` (it refuses to run without a wordlist) and let blank
  padding lines into the artifact; both fixed, and the phase falls back to `dirsearch` on
  the same host list when feroxbuster produces nothing.
- `archive_hosts` for waybackurls/hakrawler is reduced back to bare hostnames, which is
  what those tools build URLs from.

### Added
- **API keys now explain themselves in Settings.** Each key row carries a hint naming the
  tools it unlocks — `PDCP_API_KEY` explicitly mentions asnmap, chaos and subfinder's
  `-all` sources.
- Pasting `PDCP_API_KEY` also writes `~/.pdcp/credentials.yaml` (0600) — the file the
  ProjectDiscovery `pdcp` package reads, since asnmap 1.1.1 ignores the environment
  variable and prompts on a TTY it does not have.
- New tool state `needs-key`: a tool that stops at an API-key prompt is reported as
  such (with the fix in the phase note) instead of looking like a crash.

## [0.24.0]

### Added
- **Notes — a Markdown notebook per project.** New tab with a note list (filter, phase
  chip, preview, timestamp), a Markdown editor and a live preview side by side, autosave
  after 0.9 s idle, `Ctrl/⌘+S`, word/char count, delete and `.md` export.
- Templates: `recon`, `hypothesis`, `finding`, `report`, `blank` — the shapes you write
  while hunting.
- Every Overview phase card has a **Note** button that creates a note titled and tagged
  for that phase, so reasoning stays attached to the run it came from.
- Notes are plain `.md` files with a front matter block (`title`, `tags`, `phase`,
  `created`, `updated`) next to the project: greppable, diffable, Obsidian-compatible.
- A strict, dependency-free Markdown renderer: escape first, then markup; only
  `http(s)`/`mailto`/relative links become clickable, `javascript:` links render as text.
- API: `GET /api/notes`, `GET /api/notes/get`, `GET /api/notes/export`,
  `POST /api/notes/save`, `POST /api/notes/delete`, `POST /api/notes/preview` — all
  owner-scoped, the three POST routes CSRF-protected, note ids validated so a request
  cannot escape the `notes/` directory.

## [0.23.1]

### Fixed
- **The top navigation scrolled away.** `html,body{height:100%}` pinned the body to the
  viewport height, so the sticky header had nowhere to travel and left the screen with the
  content. The body now grows (`min-height:100%`) and the header stays at `top:0` for the
  whole scroll.
- The Workflow scope-target bar (target name, scope state, Install all missing) sticks
  directly under the header at `top:var(--hh)`, where `--hh` follows the real header height
  — the header wraps to two rows under ~1100px, so a hard-coded 60px would have overlapped.

## [0.23.0]

### Added
- **Automatic fallback when a tool fails.** `Ctx.run(..., fallback=[…])` retries the same
  job with an alternative command, merged additively into the same artifact, and records
  which one rescued the phase in its notes:
  - `subfinder` fails → `assetfinder --subs-only <domain>` (phase 1)
  - `katana` fails → `gospider -S <list> -d <depth> -q --no-redirect` (phase 7)
  - `gau` fails → `waybackurls` on the same host list (phase 7)

  Only real breakage triggers it: a missing binary stays a `skip`, and a tool that ran
  cleanly is never replaced.
- Per-tool state in both views: every Workflow card and every Overview phase shows
  `done` / `done (empty)` / `failed` / `timeout` / `killed` / `skipped` / `running` /
  `pending` / `not installed`, taken from the last run of that phase (stored per phase as
  `tool_states`). Overview also lists the tools inline, so a zero explains itself without
  opening the log.

## [0.22.2]

### Changed
- Overview lists phases **1..n in numeric order** again, while still labelling every card
  with the workflow round it backs (`01 ROUND 1`, `05 ROUND 2 · ROUND 4 · ROUND 6`). Round
  ordering and phase ordering no longer fight: each view is ascending in its own unit.

### Fixed
- The engine sorts phase numbers before running (`5,1,3` → `1,3,5`) instead of trusting the
  caller: phase 5 merges what phase 1 wrote, so a custom order silently produced empty
  artifacts. The dashboard, the API and the CLI all reach the same order now.

## [0.22.1]

### Fixed
- **"Run all" failed with `phases must be integers`.** The UI mapped `p.number`, a field
  the phase payload does not have (`id`), so every entry became `undefined` → `[null,…]`.
  The buttons now send `p.id`.
- The run endpoint accepts `"3"`, `3` and `"3,5"`, ignores nulls and junk, and answers
  `no valid phase numbers in …` instead of a generic type error when nothing usable is
  left.

## [0.22.0]

### Added
- `reconx selftest`: runs every tool in the catalogue once with a version/help probe and
  reports `ok` / `broken` / `failed` / `hung` / `missing`, with the reason — a Python
  traceback, `ModuleNotFoundError`, a missing shared library or a crash counts as broken
  even though `which` finds the binary. `doctor` answers "installed"; this answers "runs".
  Flags: `--tool KEY`, `--jobs N`, `--json`, `--all`.

### Fixed
- Cargo-installed tools (`x8`, `smugglex`) were invisible to reconx because `~/.cargo/bin`
  was missing from the PATH it rebuilds for the service and child processes.
- Tools whose binary lives inside their repo (`GitTools`: `Finder/gitfinder.py`) are now
  located relative to `RECONX_TOOLS/<key>/` instead of only via `PATH`.
- `eyewitness` and `dnscan` wrappers pinned to `/usr/bin/python3` after their modules were
  installed for the system interpreter (`netaddr`, `dnspython`).

## [0.21.0]

### Added
- **Wordlists section in Settings**: one row per kind (dns, web, params, perms) with every
  list found on the machine — bundled, system SecLists, clones — showing line counts, plus
  a free-form path field for anything outside the search roots. The choice is host policy
  (admin only) and is what every phase and tool uses.
- `GET /api/wordlists` / `POST /api/wordlists` behind the usual CSRF and account checks;
  `settings.Setting.set_wordlist()` persists the choice, `wordlists.clear_cache()` makes it
  take effect immediately.
- Bundled a wider SecLists subset: `raft-medium-directories.txt` (30k entries) joins the
  existing DNS/web/params/permutation lists, so a fresh install with no system wordlists
  still runs phases 2 and 9 with real coverage. `SOURCES.md` records the exact origin,
  line count and use of every bundled file; `NOTICE` carries the MIT attribution.

### Changed
- A wordlist chosen in Settings wins over every search root; if that file later
  disappears, discovery takes over instead of failing the phase.

## [0.20.0]

### Added
- Overview explains failures per tool: each phase card now lists which tools did not
  deliver and why — `not installed (no binary on PATH)`, `timed out after 300s`,
  `killed — exceeded the memory cap`, or `exit code N — <last stderr line>` — plus a
  "why" section with the phase's own notes (e.g. "subfinder missing — passive coverage
  relies on crt.sh only"). Reasons are captured during the run and stored per phase.

### Changed
- Removed duplicated controls: Overview no longer carries a second project-creation form
  ("New engagement… / Create" — the Projects tab owns that, it is now a "New project →"
  link), and the Workflow header no longer repeats the Projects/Overview tabs.

## [0.19.1]

### Changed
- Overview now speaks the Workflow's language: each phase card carries a `ROUND n` chip and
  the workflow round title (a phase used by several rounds shows them all, e.g.
  `ROUND 2 · ROUND 4 · ROUND 6`), with the phase name as the description line.
- Phases are listed in workflow order (1, 5, 2, 8, 7, 9, 11, 12 …) instead of numeric
  order, so the two views no longer contradict each other; phases no round uses
  (infrastructure, WAF, vhosts, GitHub, takeover, attack sweep) follow as `PHASE n`.
- Each card gains a `Round n` button that jumps to that round in the Workflow view.

### Fixed
- `#overview` (and `#home`) now open the Overview tab; the SPA wrote `#overview` but its
  boot code did not recognise it, so a deep link always landed on Workflow.

## [0.19.0]

### Added
- Install missing tools per workflow round: `reconx install --round 1 --round 3-5` and
  `--workflow` (rounds 1-11); the dashboard's Workflow view grows an "Install missing (n)"
  button on every round that lacks tools, one per attack section, and a header-level
  "Install all missing".
- `GET /api/install/plan` returns what is missing, grouped by round and by attack section,
  with the exact command per tool; `POST /api/install` starts the installs in the
  background, streaming progress into the same running indicator and event stream as a
  recon run (one job at a time).
- `registry.installable()` separates "has a recipe" from "has a registry entry", so
  `crt.sh` (a phase that shells out to curl) is never offered as an install.

## [0.18.2]

### Added
- `reconx serve --detach` runs the dashboard in the background, waits until the port
  actually accepts a connection, then prints the URL, the pid and the log path.
- `reconx serve --status` says whether anything is listening (and shows the pid file);
  `reconx serve --stop` ends a detached instance. State lives under `RECONX_HOME`.

## [0.18.1]

### Fixed
- `reconx serve --open` no longer fails silently when the desktop has no browser opener
  (minimal Arch installs without `xdg-utils`): it tries `xdg-open`, `gio open`,
  `sensible-browser` and `x-www-browser`, then prints the URL to open by hand.
- A busy port prints `port N is already in use` with `ss` and `--port` hints instead of a
  traceback; a privileged port explains that it needs root. Both exit with status 2.

## [0.18.0]

### Added
- `deps.sh`: a standalone dependency installer — system packages plus the Rust and Node
  toolchains that source-built tools need. Flags: `--tools`, `--attack`, `--all`,
  `--list` (show the plan for this distribution), `--check` (what is present/missing),
  `--user`, `--dry-run`.
- `install.sh` now delegates the package step to `deps.sh`, so package names live in one
  place and cannot drift between the two scripts.

### Changed
- README, INSTALL.md and WALKTHROUGH.md document the split: `deps.sh` for dependencies,
  `install.sh` for the framework.

## [0.17.2]

### Added
- `WALKTHROUGH.md`: an 11-step first-install guide with the expected output at each step,
  the exact Arch/openSUSE pipx package names, and a troubleshooting table keyed to the
  real error strings.

### Fixed
- The Arch package list asked for `pipx`; Arch names it **`python-pipx`**, which is why
  `pacman` answered `target not found: pipx` on a healthy system. openSUSE's versioned
  name (`python313-pipx`) is handled the same way.

## [0.17.1]

### Fixed
- `install.sh` no longer aborts when one package name is unavailable. Field case: Arch
  answered `target not found: pipx` and `set -e` killed the script before anything was
  installed. The batch call now captures its status, retries each package individually,
  reports what is missing and continues.
- `pipx` is bootstrapped with `pip` when the distribution has no package for it, and the
  install still completes via `pip --user` when that fails too.
- Arch: `pacman -S --needed` is tried before `-Sy`, so a normal install is not turned
  into a partial upgrade. `-Sy` remains only as the fallback for an unknown package.
- `tests/test_install.py` pins all of the above, plus `bash -n` and flag coverage.

## [0.17.0]

### Added
- `reconx update`: updates the framework (git pull + reinstall) and every installed tool
  with the command that manager actually needs — `go install @latest`, `pipx upgrade`,
  `cargo install --force`, `git pull` + build steps, or the AUR helper. Flags: `--tools`,
  `--attack`, `--tool KEY`, `--check`, `--dry-run`, `--yes`.
- Distribution-managed tools are skipped on purpose: `pacman`/`apt` own those, and
  forcing them produces half-upgrades.
- `./install.sh --update` runs the same update and re-verifies afterwards.
- INSTALL.md: upgrade section with the per-manager table; README points at `reconx update`.

## [0.16.0]

### Added
- `install.sh` now covers apt, dnf, pacman, zypper, apk (Alpine), xbps (Void), emerge
  (Gentoo) and eopkg (Solus), with per-family package names and optional build headers
  (`libssl-dev`, `openssl-devel`, `pkgconf`) so cargo-built tools compile.
- `./install.sh --tools | --attack | --all`, plus `--user`, `--no-deps`, `--dry-run`
  and `--check` (prints the resolved path of every core binary).
- `reconx install --attack`: installs the attack-tool catalogue through the same verified
  registry recipes, and names any tool it cannot install rather than guessing a command.
- README: distribution table, an install-level table with time/space estimates, and a
  script-free install path.

### Changed
- Relicensed from MIT to **Apache License 2.0**, with a `NOTICE` covering the third-party
  tools the catalogue describes (none are redistributed) and wordlist provenance.
- `requires-python` raised to `>=3.11` to match what CI and the docs already assumed.
- README rewritten for a public launch: badges, an authorized-use warning, working anchor
  links, a `Design constraints` section and a `License` section.

### Added
- Launch scaffolding: `.gitignore` (secrets and scan data), `SECURITY.md` with a
  scope-escape/credential/governor threat model, `CONTRIBUTING.md`, `CHANGELOG.md`,
  GitHub Actions CI (tests on 3.11–3.13, extension syntax and manifest checks, a
  credential grep), and issue templates that route vulnerabilities to private advisories.

## [0.15.9]

### Changed

### Changed
- The browser extension ships with **no default server**. A bundled default meant anyone
  installing the build would post captured browsing to whatever host the build named; the
  field is now empty and the popup says `no server set — open Options` until it is filled.
- README and test fixtures use neutral examples (`example.com`, `alice`,
  `203.0.113.10`) instead of real hosts and usernames.
- `reconx/wordlists.py` resolves the resolvers file from `$HOME` instead of a fixed path.

### Removed
- A stray `katana/` directory of generated template configs from the source tree and the
  release tarball.

## [0.15.8]

### Added
- Detection of `proxy.settings.levelOfControl === "controlled_by_other_extensions"`: when
  FoxyProxy or SwitchyOmega owns the proxy, Firefox ignores `proxy.onRequest`, so the
  extension now reports that instead of silently failing.

## [0.15.7]

### Added
- The Test button reports the browser's actual proxy (`[browser proxy: manual host:port]`)
  and whether the reconx bypass registered.

## [0.15.6]

### Fixed
- Cross-origin requests from extension origins were preflighted into a `501`: `OPTIONS`
  is now answered with CORS headers scoped to `moz-extension://`, `chrome-extension://`
  and `safari-web-extension://` origins only.
- Unauthenticated `GET /api/ping` so the extension can prove the server URL is reachable
  before blaming the API key.

### Added
- Start capture / Stop capture control in the extension header.
- Test button that distinguishes server, key and proxy failures.

## [0.15.5]

### Added
- `proxy.onRequest` bypass scoped to the reconx origin, so Caido/Burp no longer answers
  for reconx uploads while every other request keeps the proxy.

## [0.15.4]

### Fixed
- API keys containing non-ASCII characters (bullets from a masked display) crashed `fetch`
  with a WebIDL `ByteString` error; keys are now sanitised before use and stored cleaned.
- The dashboard token box warns to use the Copy button rather than selecting masked text.

## [0.15.3]

### Fixed
- `OPTIONS` preflight handling and CORS responses for extension origins.
- A send that was interrupted left `sending: true` behind and deadlocked every later
  flush; the flag is now stale after 45s and always released.
- Transient `429/5xx` responses are retried with backoff inside a single flush, batches
  are capped at 300 items.
- `tabs.query({currentWindow: true})` returned the extension's own popup, so "this tab"
  showed a UUID and "Capture this tab" captured nothing.

## [0.15.0]

### Added
- **Capture** tab in the dashboard: per-host volumes, method mix, recent captures,
  last-received age, backed by `GET /api/capture`.
- `auto-send` toggle and alarm-driven sending (a Manifest V3 worker dies after ~30s, so
  the old `setInterval` never fired — the queue simply grew).
- Threshold flush (15 items), flush on worker start, flush when the popup opens.

## [0.14.1]

### Added
- Extension popup shows the current target: host with an in/out-of-scope badge, engagement
  and scope count, server-side URL/param/host totals, last capture age, recent captures.

## [0.14.0]

### Added
- Single-tool runs: `POST /api/tool/run` with `kind: "recon" | "attack"`, a Run button on
  every workflow card, and a live "which tool is running" indicator.
- `reconx/toollib.py`: 31 per-tool recipes reusing the exact phase commands, merged
  additively into phase artifacts.

## [0.13.x]

### Added
- Browser extension (Manifest V3) with least-privilege capture: method, URL, status and
  resource type only, scope re-checked server-side.
- `/api/ingest` with additive, idempotent batches; `browser_urls.txt`,
  `browser_params.txt`, `browser_hosts.txt`, `browser_requests.jsonl`.
- Attack-tool catalogue with per-tool recipes verified against real `--help` output.

## [0.12.0]

### Added
- Workflow view: rounds, decision points and per-class attack cards in the dashboard.

## [0.11.0]

### Added
- Phase 14: per-class attack-tool sweep over the endpoint set.

## [0.10.0]

### Added
- Wayback harvest that unions results and archives the raw response, so a re-run can never
  shrink a corpus.

## [0.9.0]

### Added
- Skill export from a live engagement, and self-hosted release tarballs.

## [0.1.0]

### Added
- Initial release: scope-guarded phases, governor with per-tool RSS caps, dashboard with
  accounts, projects and per-account API keys.
