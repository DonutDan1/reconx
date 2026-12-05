# Browser extension: capture what you browse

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
