# Troubleshooting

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
