# reconx capture — browser extension

Captures the pages and XHR/fetch endpoints **you** browse and sends them to a reconx
engagement on your server. Chrome, Edge, Brave and **Firefox** (Manifest V3).

## Why

reconx's tools only see what a tool can reach. When you browse the target by hand —
logged in, clicking through a SPA — you see routes, API calls and parameters that no
crawler finds. This turns that session into artifacts phase 7, 8 and 14 can use.

## What it sends, and what it never sends

| sent | never sent |
| --- | --- |
| page URL (fragment stripped) | cookies |
| page title (as a note on the record) | request/response headers |
| XHR/fetch method, URL, status code, resource type | request or response bodies |
| the engagement slug you configured | form fields, keystrokes, history |

Scope is enforced **server-side** in `reconx/ingest.py`: an out-of-scope host is
counted and dropped, so a tampered extension cannot widen what your server accepts.

## Install

### Chrome / Edge / Brave

1. In reconx: **Settings → API keys** → create a key (name it `browser`), copy it once.
2. `chrome://extensions` → enable **Developer mode** → **Load unpacked** → pick this
   `extension/` directory.
3. Click the toolbar icon → set **server** (`http://<vps>/reconx`), **API key**, and the
   **engagement** slug, then **Save**.

### Firefox (140+)

Firefox does not implement `background.service_worker`; it runs the same file as an
event page from `background.scripts`. The manifest carries **both**, so one package
works in every browser — Firefox's own validator (`web-ext lint`) reports 0 errors.

1. `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → pick
   `manifest.json` inside this folder. (Temporary = gone after restart; for a
   permanent install you need the add-on signed by AMO: `npx web-ext sign`.)
2. Open the extension's **Options** (from `about:addons` → reconx capture → Preferences)
   and set server, API key, engagement.
3. `about:addons` → the extension → **Permissions and data** shows what is declared:
   browsing activity and website content, because that is what gets sent — to *your*
   server.

Firefox 140+ is required only because the data-collection declaration
(`browser_specific_settings.gecko.data_collection_permissions`) is mandatory for new
add-ons; the extension itself has no code that needs 140.

4. **Capture this tab** to test — the status line reads `ok · N new, …`.

## Proxies (Caido, Burp, ZAP)

**Using FoxyProxy or SwitchyOmega?** Those extensions take exclusive control of Firefox's
proxy settings (`levelOfControl: controlled_by_other_extensions`), and Firefox then ignores
`proxy.onRequest` from any other extension — so the built-in bypass cannot work and the
popup will say so. Add a rule inside FoxyProxy instead:

- edit the Caido proxy entry → **URL patterns → Blacklist (Bypass)**: `*<your-server>*`
  (matches the reconx server, so it goes direct), or
- create a proxy entry of type **Direct (no proxy)** with `*<your-server>*` in its
  whitelist, and keep FoxyProxy in "use proxies by patterns" mode rather than
  "use proxy for all URLs".


Firefox sends extension requests through the browser's proxy, so a Caido/Burp session
intercepting `http` will answer for reconx too — the upload arrives as **502** while the
proxy is running, and as a **network error** once you close it.

The extension handles this itself: with the `proxy` permission it registers
`proxy.onRequest` scoped to the reconx origin and returns `{type: "direct"}`, so only
reconx traffic skips the proxy. Everything else keeps using Caido.

If it still fails, either:
- Firefox → Settings → Network Settings → **No proxy for**: add the reconx host
  (your reconx host), or
- set `bypass` to false in the extension (it is on by default) and start the proxy first.

The popup names the host in the error line, so there is no guessing which one to add.

The **Test** button also reports whether the bypass actually registered:

- `[bypass on: http://host/*]` — reconx traffic is going direct.
- `[bypass OFF: proxy API unavailable in this browser]` — the build has no `proxy` API;
  use the Firefox "No proxy for" list instead.
- `[bypass OFF: bypass turned off]` — set by config.
- `[bypass: worker asleep]` — the service worker had not started yet; press Test again.

## Troubleshooting

**`HTTP 502` in the popup.** nginx is up but the reconx dashboard behind it is not
(or is restarting). Nothing is lost: the queue is kept and retried on the next alarm,
plus three attempts with backoff inside one flush.

**Queued goes up, accepted stays 0.** Check the line under the counters: `401` means
the API key is wrong or revoked, `403` the key belongs to another account,
`dropped` means the server refused the host as out of scope, and `network error`
means the server URL is wrong (it must end in `/reconx`).

**A send that never finishes.** A worker can be killed mid-request (tab closed, laptop
sleeps). The `sending` flag is then considered stale after 45 s and cleared instead of
blocking every later attempt.


**The API key disappears right after I paste it.** Fixed in 0.13.4: the popup used to
re-render on a 1 s timer and write storage back into the input fields, so a pasted key
was wiped within a second and never stored. Fields are now only written when you are
not editing them, and any change (paste included) is saved ~0.5 s later — the `saved`
hint next to the buttons confirms it, and `key set` appears beside the field.

**Nothing is sent.** Check, in order: `key set` beside the API key; the engagement slug
matching a project you own; the extension's own pause state (badge/`watching` pill);
and that the server URL ends in `/reconx` when you are behind a reverse proxy.

## What the popup shows about the current target

The top block is about *this tab and the engagement it records into*, read live from
`GET /api/ingest/status`:

- **this tab** — the hostname, with an `in scope` / `out of scope` badge decided
  against the engagement's own scope list (wildcards included). The check is
  client-side for speed; the server still enforces scope on every ingest, and a
  CIDR-only scope shows `scope?` rather than claiming the page is outside it.
- **recording to** — engagement slug, domain and how many scope entries it has
  (hover for the list).
- **on server** — unique URLs, parameterised URLs and hosts already stored.
- **last capture** — how long ago the server last received a batch.
- **recent** — the last few captures with method and URL, so you can see the pipe
  working without opening the dashboard.

## Use

- Browse the in-scope target normally. Every completed page load queues its URL;
  every XHR/fetch queues one metadata record.
- Batches send every 15 s, or immediately on **Send now**. The badge shows the queue
  depth.
- **paused/watching** toggles capture without losing the queue.
- **XHR capture: on/off** in the footer — turn it off if a page spawns a poll storm.

## Where the data lands

On the server, inside the engagement:

| file | content |
| --- | --- |
| `artifacts/browser_urls.txt` | every in-scope URL, deduplicated, appended |
| `artifacts/browser_params.txt` | the subset with a query string — phase 14's input |
| `artifacts/browser_hosts.txt` | hosts you visited, even when the URL was a duplicate |
| `artifacts/browser_requests.jsonl` | one JSON row per XHR: ts, source, method, url, status, type, note |

Ingest is **idempotent**: replaying a batch after a network blip adds nothing and
never shrinks a file.

## API (what the extension calls)

```
GET  /api/ingest/status?eng=<slug>
POST /api/ingest
     Authorization: Bearer <api-key>
     {"engagement":"acme","source":"browser","note":"",
      "urls":["https://…"],"requests":[{"method":"GET","url":"https://…","status":200,"type":"xmlhttprequest"}]}
```

`POST /api/ingest` returns
`{"ok":true,"accepted":N,"duplicates":N,"dropped_out_of_scope":N,"requests_stored":N,"urls_total":N}`.
Limits: 2 000 URLs and 5 000 request records per call, 2 MB body.

API keys authenticate without a CSRF token (they are not cookies). A cookie session
posting here still needs `x-reconx-csrf`, exactly like every other write.

## Why HTTP and not MCP

A browser extension cannot speak MCP: MCP is JSON-RPC over stdio or SSE to an agent
process, and an MV3 service worker has no way to host or attach to that transport.
The extension therefore posts to a plain authenticated endpoint, and any MCP server
(or the Hermes agent) can call the *same* endpoint later — one contract, two clients.

## Files

```
manifest.json     MV3 manifest (storage, tabs, webRequest)
background.js     capture listeners, batching, queue persistence, badge
popup.html/js     the panel: config, counters, manual send
options.html/js   same settings, bigger, with a "Test connection" call
icons/            generated PNGs (16/48/128)
```
