# Patch notes

What changed, newest first, in plain language. Every entry says what you will notice and
how to check it. `reconx whatsnew` prints this file; `reconx whatsnew --n 3` prints the last
three releases.

Updating:

```bash
reconx update            # framework only — never touches your tools
reconx update --tools    # the recon tools, separately (ProjectDiscovery etc.)
reconx --version         # what you are running now
```

---

## 0.40.0 — click the version for what's new

- The version next to the wordmark is a button now (`v0.40.0 · 14 phases`). Click it, or
  focus it and press Enter, and a panel opens with the latest release: what changed and how
  to check it. It reads the same `PATCHNOTES.md` that `reconx whatsnew` prints.
- **Show older releases** pulls three more each time, up to everything.
- Closes with the **✕**, a click outside the panel, or **Esc**; focus goes back to the
  version so the keyboard path works. Nothing is stored — it is a read-only glance.

## 0.39.0 — every tool card has a Run button

**You noticed:** some cards said `via phase 11` instead of offering a Run button.

- Every tool in a round now has **Run**. If the tool has a single-tool recipe it runs that;
  if it does not, it runs **the phase that owns it with only that tool enabled** — the phase
  keeps its order, writes its artifacts and reports the rest as "not attempted this run".
- Hovering the button says which of the two it is, and the confirmation names the phase.
- The CLI matches it: `reconx run --eng acme --only asnmap` (the tool picks the phase;
  `--only` wins over `--phases` and says what it dropped).
- Only installed tools get a button — the rest still read "no binary". Attack-tool cards
  without a verified invocation keep saying `manual`.

## 0.38.0 — origin IP before ports

**You said:** ports shouldn't come before origin IP & CDN. You are right — a CDN edge only
tells you about the edge, so a port scan there describes the CDN, not the target.

The order is now `7 infrastructure → 8 origin IP & CDN → 9 ports & services`, with everything
after it shifted by one (`10 vuln scan → 11 takeover → 12 source → 13 vhosts`).

- The ports phase now pulls `origin_candidates.txt` into its scan list, so the address the
  CDN pass decided is real is the one that gets scanned. The phase note says how many it added.
- Saved plans are migrated again (`plan_schema` 3). Both older shapes are handled: a
  0.33-era plan is translated twice, a 0.36-era plan once, and your enabled/disabled choices
  follow their phase.
- `--phases 8` runs the origin tools, `--phases 9` the port scan — the ids moved with the
  order, as before.

Check it: Workflow reads ROUND 7 Infrastructure → ROUND 8 Origin IP & CDN → ROUND 9 Ports &
Services.

## 0.37.0 — the rounds show their tools again

**You noticed:** round cards with no tool chips at all, or a single lonely `ffuf`. The plan
you had saved was keyed by the old phase numbering, so after the ids were reordered it was
being applied to the *wrong* phases: old 6 meant virtual hosts, new 6 means directories, so
the only tool they had in common was `ffuf` — everything else silently vanished.

- Saved plans are now versioned. A plan from before the reordering is translated to the new
  ids once, so your enabled/disabled choices survive.
- If a phase's stored tool list has nothing in common with the phase it lands on (a partly
  rewritten file), that phase falls back to its defaults instead of running nothing.
- A card that is genuinely empty now says so — "every tool in this phase is switched off —
  enable them in Settings → Plan" — and a short round adds "N more switched off".

Check it: open Workflow — every round lists its tools again. `reconx plan --list` prints the
same plan the cards use.

## 0.36.0 — metadata no longer shows phantom zeros

**You noticed:** the overview strip said `48 PARAMETERS` while Metadata said `Parameters 0`.

- The strip counted *lines in a file*; the tab counted *rows in a parsed table*. They now
  agree, and each stat says what it measures on hover ("rows in Metadata → Parameters",
  "lines in alive.txt"). `Takeovers` became `Takeover candidates`, which is what it counts.
- A failed load used to look like an empty project. It now shows
  `could not load metadata — <reason>` with a **Retry** button, the chips show `—` instead
  of `0`, and rows from a previous project are cleared.
- Opening the dashboard straight onto the Metadata tab (bookmark, reload) asked for findings
  before the engagement was known and never retried — that is fixed; the tab also reloads
  itself when a run rewrites an artifact.

## 0.35.0 — a Relevant section in Artifacts

- The Artifacts view opens on **★ Relevant**: the eleven files to read first, in decision
  order (`alive.txt` → `subs_all.txt` → `urls_all.txt` → `dirs.txt` → `ports_open.txt` → …),
  each with one line saying why. Empty files are left out.
- Every row in Metadata → Other metadata is now a link: it jumps to Artifacts, opens that
  file, scrolls to it and flashes the row. Relevant files carry a ★ there too.

## 0.34.0 — phases numbered in the order they run

- Phase ids are the execution position, so the Workflow tab reads 1…14 top to bottom:
  `1 passive → 2 bruteforce → 3 merge & live hosts → 4 URLs → 5 JavaScript → 6 directories →
  7 infrastructure → 8 ports → 9 vuln scan → 10 takeover → 11 source → 12 vhosts →
  13 origin IP → 14 attack sweep`. `--phases 3` is what the third card shows.
- The overview stat strip sticks under the nav bar and stays visible while scrolling.
- The mode pill matches the setting: `auto → light` names both sides, and a change in
  Settings (or another tab) is reflected without a reload. Runs use the saved profile.
- Targets: `127.0.0.1`, `127.0.0.1:PORT`, `localhost`, `http://localhost/`,
  `http://localhost:PORT` all work from the Overview form, and a name target is resolved
  before the port scan instead of quietly finding nothing.
- The version is visible: `reconx --version`, the wordmark (`v0.37.0 · 14 phases`), and
  `/api/ping`.

## 0.33.0 — authenticated scanning, exclusions, working IP scans

- **Sessions**: cookie + headers + user agent per project, injected into httpx, katana,
  nuclei, feroxbuster, dirsearch and ffuf. Stored in `session.json` (mode 600, git-ignored)
  and **write-only** through the API — reads return a mask like `sess…f456 (20 chars)`.
- **Exclusions**: wildcard patterns (`*.dev.example.com`, `test*`, `*/admin/*`) stored per
  project, applied before any tool sees a list, with a count of what was hidden.
- **IP scanning**: a bare IP/CIDR is a valid target; an address project runs
  sweep → probe → ports; `infra_ips.txt` is merged rather than overwritten (that overwrite
  was why "no IPs to scan" appeared).
- The UI remembers your scroll position and the Metadata section you left.

---

_Older releases: `CHANGELOG.md` has the full history._
