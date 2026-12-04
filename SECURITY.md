# Security policy

## Authorized use only

reconx is built for **authorized** security testing: your own assets, bug bounty
programmes that list you in scope, or engagements with written permission. The scope
guard, active-phase consent and per-run governor exist to make that boundary explicit —
they are not a licence to point it at anything else.

Running recon against systems you do not own or have permission to test is illegal in
most jurisdictions and is not a supported use of this tool.

## Reporting a vulnerability in reconx

Please do not open a public issue for a security problem in reconx itself. Use
**GitHub → Security → Advisories → Report a vulnerability** (private), or email the
maintainer listed on the GitHub profile.

Include:

- affected version (`reconx --version`) and platform,
- what an attacker gains (data exposure, auth bypass, RCE, scope escape),
- the smallest reproduction you have.

Expect an acknowledgement within a few days. Fixes ship in a patch release with credit
unless you ask otherwise.

## What counts as a security bug here

- Scope escapes: a request reaching a host outside the engagement's scope, on any path
  (phases, single-tool runs, browser ingest, Windows/CLI).
- Authentication or authorization breaks in the dashboard: cross-account project access,
  missing CSRF on a state-changing call, API keys that outlive revocation.
- Credential handling: secrets written to disk in clear, echoed in responses or logs,
  or returned by any endpoint after creation.
- Command injection through engagement names, tool arguments, wordlist paths or
  imported data.
- Governor bypass: a run that ignores the RSS/CPU caps or cannot be stopped.

## Not a vulnerability

- Missing third-party tool → the phase reports the tool as missing and uses its declared
  fallback. That is the design.
- Findings about the *target* being tested (those belong in your report, not here).
- Rate limits, TLS configuration or headers on a host you deployed yourself.
