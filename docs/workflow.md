# Workflow view: rounds, decision points, attack tools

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
