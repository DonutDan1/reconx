# Dashboard (accounts, scope, runs)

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

## Authenticated scanning: sessions

A session is a cookie, extra headers and an optional user agent, kept per project in
`session.json` (mode 600). It is injected into every tool that can carry headers —
**httpx, katana, nuclei, feroxbuster, dirsearch, ffuf** — so phases 5, 7, 9 and 12 scan
signed in. Scope still applies: a session authenticates the requests that were already
legal, it never makes an out-of-scope host reachable.

Metadata → **Session** sets it. The value is write-only through the API: the page and
`reconx session --eng X` only ever show a mask (`sess…f456 (20 chars)`, `Authorization`),
so an authenticated project cannot be turned into a credential leak by opening the
dashboard in a shared window. The audit log records header *names*, never values.

```bash
reconx session --eng acme --cookie 'session=…; csrf=…'   --header 'Authorization: Bearer …' --user-agent 'Mozilla/5.0 …'
reconx session --eng acme          # masked view
reconx session --eng acme --clear
```

## Exclusions: words and subdomains to ignore

Wildcard patterns drop entries *before any tool sees them*:

```bash
reconx scope --eng acme --exclude '*.dev.example.com' --exclude 'test*'
```

Matched against the host, the full URL and the path, so `*/admin/*` works too. The scope
card in the UI has the same field, and every phase reports what it hid
(`alive.txt: 12 entries hidden by exclusion patterns`).

## Picking up where you left off

Switching tabs preserves the scroll position per view, and the Metadata tab reopens on the
section you left (Captures, Parameters, Secrets, Other, Session).

## Artifacts: the Relevant strip

The Artifacts view opens on a **★ Relevant** group above the phase groups — the files an
operator should read first, in the order the decisions are made:

`alive.txt` → `subs_all.txt` → `urls_all.txt` → `dirs.txt` → `ports_open.txt` →
`js_files.txt` → `secrets.txt` → `params.txt` → `nuclei.txt` → `takeover_candidates.txt` →
`vhosts.txt`

Each entry carries one line saying why it matters, and empty files are left out, so the
section never advertises something with nothing in it. The order and wording live in
`catalog.RELEVANT`, which also feeds the API (`/api/artifacts` → `relevant`) — the CLI, the
dashboard and the docs cannot drift.

## From metadata to the file

Every row in **Metadata → Other metadata** is a link into the artifact it names: clicking
`urls_all.txt` switches to Artifacts, opens that file in the preview pane, scrolls its row
into view and flashes it. Relevant artifacts are marked with the same ★ in the table.

The selection is kept in state rather than only in the DOM, because the one-second status
poll re-renders the list — a class applied directly to a row would be wiped out mid-click.

## One number per label

The overview strip and the Metadata chips used to disagree because they measured different
things under the same name: the strip counted **lines in an artifact**, the chips counted
**rows in a parsed table**. They now come from one place per label, and each stat says which
it is on hover:

| stat | source |
|---|---|
| Subdomains, Live hosts, URLs, Takeover candidates, Scanner hits | lines in that artifact |
| Parameters, Secrets | rows in `Metadata → Parameters` / `Secrets` |

Parsed counts are memoised on the artifacts' size and mtime, so the one-second `/api/state`
poll does not re-read an 18k-line file. `reconx/findings.summary_cached()` is the only
reader; `/api/state` and `/api/findings` return the same numbers.

## When the metadata will not load

A failed load now says so: the chips show `—`, the table is replaced by
`could not load metadata — <reason>` and a **Retry** button, and a late reply for a project
you already left is discarded instead of overwriting the current one.

Booting straight onto the Metadata view (a bookmark to `#shots`, or a reload) used to show
three zeros, because the tab asked for findings before the first state poll had named the
engagement. It now waits for that poll and then loads; a run that rewrites an artifact
reloads the tab on its own.

## Running a single tool

Every card on the Workflow view carries a **Run** button. Two paths behind it, one button:

- a tool with a single-tool recipe (`toollib`) runs that recipe directly;
- a tool without one runs **the phase that owns it, restricted to that tool** — same
  dependency order, same artifacts, same notes, and the phase reports the rest as
  `not attempted this run: spk, dnsx, tldbrute`. That restriction is `Ctx.only`.

Hover the button: it says which of the two it is. The CLI has the same thing:

```bash
reconx run --eng acme --only asnmap        # phase 7, asnmap only
reconx run --eng acme --only naabu --active
```

`--only` decides the phase from the tool (`reconx plan --list` shows the names), so it
overrides `--phases` and says which phases it dropped.

## What's new

The version next to the wordmark is a button. Clicking it (or focusing it and pressing
Enter) opens a panel with the newest release notes — the same text `reconx whatsnew` prints,
served pre-rendered from `/api/whatsnew` so the browser needs no markdown parser.

It closes on **✕**, a click outside the panel, or **Esc**, and returns focus to the version.
**Show older releases** adds three more each time. Nothing is persisted: it is a read-only
glance, not a changelog you have to dismiss.
