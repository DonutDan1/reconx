# The 14 phases

## The 14 phases

| # | Phase | Traffic | Main tools (fallback) |
|---|---|---|---|
| 1 | Passive subdomains | none | subfinder, assetfinder, certificate transparency (crt.sh → certspotter → OTX → hackertarget), chaos, findomain, github-subdomains (amass with `--deep`) |
| 2 | Active enum & bruteforce | `--active` | puredns+massdns (dnsx), gotator, ffuf |
| 3 | Merge, resolve, alive | in-scope HTTP | httpx, whatweb, gowitness (eyewitness) |
| 4 | URLs & endpoints | in-scope HTTP | waybackurls, gau, gauplus, katana, gospider, hakrawler, arjun |
| 5 | JavaScript & secrets | in-scope HTTP | subjs, jsluice, jsleak, mantra, js-recon, gitleaks, trufflehog, source maps, regex sweep |
| 6 | Directories & sensitive files | `--active` | feroxbuster (ffuf), bfac, roboxtractor, github-endpoints |
| 7 | Infrastructure mapping | none | asnmap, whois/radb, mapcidr/prips, dnsx -ptr, tldbrute |
| 8 | WAF bypass & origin IP | none | favirecon (httpx -favicon), analyticsrelationships, cdncheck |
| 9 | Ports & services | `--active` | naabu, nmap -sV |
| 10 | Vulnerability scanning | `--active` | nuclei (+ sqlmap/dalfox only with `--inject`) |
| 11 | Subdomain takeover | in-scope DNS | subzy (subjack), dnsx -cname, provider fingerprinting |
| 12 | GitHub & source intel | none | gitdorker, trufflehog github, metafinder (needs `GITHUB_TOKEN`) |
| 13 | Virtual hosts | `--active` | ffuf `Host: FUZZ`, hosthunter |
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
Phase 11 finds dangling CNAMEs and **never claims a bucket or app** — registering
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

## Shapes between tools

Every artifact is text, and each tool wants a different shape of it. A tool handed the
wrong shape does not fail loudly — it returns nothing, which looks like "no results".

- **names** (`dns_hosts`): bare hostnames, no scheme, no port, no path, wildcards reduced to
  their apex — for subfinder, puredns, massdns, dnsx
- **urls** (`urls`): absolute URLs — for crawlers (katana, gospider, hakrawler), subjs,
  whatweb, nuclei
- **http** (`http_targets`): `host[:port]` or a scheme+host URL without a path — for httpx
- **base** (`base_urls`): scheme + host + port, never a path — for directory brute force

`reconx/sanitize.py` implements those, and every tool input goes through one of them.
It also strips CR, trailing punctuation from scraped text, comment lines and duplicates,
because all of that used to travel from one artifact into the next tool's stdin. When a
list changes shape the phase says so: `subs_all.txt: normalised 1,204 line(s) to 312 usable
urls entries`.

The log that prompted it: `hakrawler — Error parsing URL: Input must be a valid absolute
URL`, because the crawl round handed bare hostnames to a tool that only reads URLs.

## Several wildcards

A project can cover several wildcards (`*.acme.com`, `*.upstream.io`). Tools that take a
single `-d` are run **once per wildcard, in order, before the next tool starts**:

```
subfinder: acme.com → 507 line(s)
subfinder: upstream.io → 910 line(s)
assetfinder: acme.com → 23 line(s)
assetfinder: upstream.io → 29 line(s)
```

Before this, such a project scanned only the first wildcard and the rest of the surface
never appeared in any result. For `Ctx.run_per_wildcard` the input list is filtered per
wildcard as well, so a crawler never receives a sibling domain's URLs.

## IP and CIDR targets

An address project (`-d 10.0.0.5`, `-d 10.0.0.0/24`, or a range added through the scope
form's *IP range* option) uses a different order, because there are no names to discover:

```
phase 3  nmap -sn <range>   → infra_ips.txt (the live addresses)
phase 5  httpx on those addresses (the project's ports included)
phase 11 naabu/nmap on the same list, with the ports already seen live
```

Phases 1 and 2 report "address target — nothing to scrape/brute force" instead of running
subdomain tools against an IP. The sweep runs first even in a domain project that has a CIDR
in scope, and `infra_ips.txt` is unioned rather than replaced, so a second phase cannot
erase the addresses the first one found.

## A tool that shows up in the round but never runs

Two causes, both now visible instead of silent:

- **off in the plan** — the tool is unchecked in Settings → Plan. The phase reports it as
  `off-in-plan` and the card says *off in plan*, rather than leaving it looking "pending"
  forever. A tool added to a phase by a newer release is *on* by default: a saved plan only
  knows the tools that existed when it was saved.
- **no input / no budget** — the phase note says which one, by name
  (`phase time budget spent — amass not attempted`).