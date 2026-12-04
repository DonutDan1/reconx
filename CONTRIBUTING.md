# Contributing to reconx

Thanks for helping. Two rules matter more than style here: **never break the scope guard**
and **never break the governor**. Everything else is negotiable.

## Setup

```bash
git clone https://github.com/<you>/reconx && cd reconx
python3 -m venv .venv && . .venv/bin/activate     # optional: the package is stdlib-only
python3 -m unittest discover -s tests -q          # the whole suite, ~1 min
./install.sh                                      # optional: install reconx CLI on PATH
```

There is no build step and no runtime dependency beyond the Python standard library
(3.11+). Do not add one without discussing it first — that promise is why this runs on a
2-core box and on Arch, Ubuntu, Fedora and Kali without a resolver fight.

## Tests

- Every behaviour change needs a test. Field failures get a regression test that fails
  on the old code, named after the symptom (`test_second_endpoint_is_tried_...`).
- The dashboard's inline JavaScript is checked with `node --check`
  (`tests/test_dashboard_js.py`) — a syntax error there is a whole-UI outage that Python
  imports cannot catch.
- The browser extension's worker is exercised under a mocked `chrome.*`
  (`tests/harness_background.js`); add cases there for queueing, retry and proxy logic.
- `python3 -m unittest discover -s tests -q` must be green before a PR.

## Style

- Standard library only; `from __future__ import annotations` at the top.
- Type hints on public functions, docstrings that explain *why* rather than restating the
  signature.
- Any user-facing string that can fail should say what to do next, not just what broke.
- No secrets, tokens, hostnames or engagement data in code, tests or docs — use
  `example.com`, `alice`, `203.0.113.10`.

## Adding a tool to the catalogue

1. `reconx/registry.py`: entry with `kind`, `bins`, install recipe and `rss_scale`.
2. Verify the install recipe and **the real flags** against `--help`; a tool is
   `runnable` only when both were confirmed.
3. `reconx/toollib.py`: a single-tool recipe if it can run alone, with its input source
   (`domain|subs|alive|urls|params|js`) and artifact it merges into.
4. A test that the recipe names a registry tool and fills only placeholders the runner
   provides.

## Licensing of contributions

reconx is Apache-2.0. By opening a pull request you license your contribution under the
same terms (Apache License 2.0 §5, "Submission of Contributions"), and you confirm you
have the right to do so — no code copied from a project under an incompatible license.
If your change adds a wordlist, a payload set or a tool recipe derived from someone
else's work, credit it in the file header and in `NOTICE`.

## Pull requests

- One concern per PR; describe the symptom, the change, and what you verified.
- Say explicitly what you ran (`python3 -m unittest …`, `reconx run --phases 2,5`), and
  what you could not test.
- Squash commits are fine; keep the subject line imperative ("add x", "fix y").

## Reporting bugs

Use the issue templates. Include `reconx --version`, `reconx doctor` output, the phase or
tool involved, and the smallest reproducer. Security issues go to
[SECURITY.md](SECURITY.md) instead, privately.
