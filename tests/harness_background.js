
// Harness for reconx/extension/background.js: mocks the chrome.* surface, then proves the
// two failure modes the user hit — a stuck "sending" lock, and a 502 that should retry.
const storage = {
  base: "http://srv/reconx", key: "k", eng: "acme", on: true, reqs: true, auto: true,
  queue: { urls: ["https://a.test/x", "https://a.test/y"], requests: [] },
  totals: { sent: 0, accepted: 0, dropped: 0, duplicates: 0 },
  last: { sending: true, sending_at: Date.now() - 3600 * 1000 }   // stale lock from an hour ago
};

const listeners = {};
function noop() {}
global.api = {
  storage: { local: {
    get: async (d) => Object.assign({}, d || {}, JSON.parse(JSON.stringify(storage))),
    set: async (patch) => { Object.assign(storage, patch); }
  } },
  runtime: {
    onStartup: { addListener: noop }, onInstalled: { addListener: noop },
    onMessage: { addListener: (fn) => { listeners.msg = fn; } }
  },
  alarms: { create: async () => {}, onAlarm: { addListener: noop } },
  proxy: {
    settings: {
      get: async () => ({
        levelOfControl: (mode === "foxyproxy") ? "controlled_by_other_extensions" : "controllable_by_this_extension",
        value: { proxyType: "manual", http: "127.0.0.1:18080" }
      })
    },
    onRequest: {
      addListener: (fn, filter) => { global.proxyRegistration = { fn, filter }; },
      removeListener: (fn) => { global.proxyRemoved = true; }
    }
  },
  action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {}, setTitle: async () => {} },
  tabs: {
    onUpdated: { addListener: noop },
    query: async () => [
      { url: "chrome-extension://abc/popup.html", title: "popup" },
      { url: "https://a.test/page", title: "page" }
    ]
  },
  webRequest: {
    onCompleted: { addListener: noop }, onBeforeRequest: { addListener: noop },
    onErrorOccurred: { addListener: noop }
  }
};

const mode = process.argv[3] || "recover";
if (mode === "nobypass") { storage.bypass = false; }
if (mode === "dirty-key") {
  // a key copied out of a masked field: bullets (U+2022) plus a stray newline
  storage.key = "rx_live_\u2022\u2022\u2022abcd1234efgh5678\n";
}
let calls = 0;
global.lastAuth = null;
global.fetch = async (url, opts) => {
  calls += 1;
  if (opts && opts.headers && opts.headers.authorization) global.lastAuth = opts.headers.authorization;
  if (mode === "fail" || calls < 3) {
    return { ok: false, status: 502, json: async () => ({ message: "HTTP 502" }) };
  }
  return {
    ok: true,
    json: async () => ({ ok: true, accepted: 2, duplicates: 0, dropped_out_of_scope: 0,
                         urls_total: 2, engagement: "a.test" })
  };
};

global.chrome = global.api;   // the extension aliases `chrome` when `browser` is absent
require(process.argv[2]);

// background.js flushes on load; 1s + 2s retry backoff means the 3rd attempt is at ~3s.
setTimeout(async () => {
  // capture start/stop must flip the flag the capture hooks read
  const off = await new Promise((r) => listeners.msg({ type: "set-capture", on: false }, {}, r));
  const afterOff = storage.on;
  const on = await new Promise((r) => listeners.msg({ type: "set-capture", on: true }, {}, r));
  const cfgRes = await new Promise((r) => listeners.msg({ type: "apply-config" }, {}, r));
  const reg = global.proxyRegistration || null;
  const out = {
    proxy_pattern: reg && reg.filter && reg.filter.urls ? reg.filter.urls[0] : "",
    proxy_cfg: cfgRes,
    proxy_returns: reg ? reg.fn({ url: "http://srv/reconx/api/ingest" }) : null,
    capture_off: afterOff,
    capture_on: storage.on,
    capture_reply_off: off && off.on,
    capture_reply_on: on && on.on,
    auth_sent: global.lastAuth,
    key_after: storage.key,
    fetch_calls: calls,
    queued_after: storage.queue.urls.length,
    sent: storage.totals.sent,
    last_sending: !!(storage.last && storage.last.sending),
    last_ok: !!(storage.last && storage.last.ok),
    last_message: (storage.last && storage.last.message) || "",
    // tab-info must report the real page, not the extension's own URL
    tab: await new Promise((resolve) => listeners.msg({ type: "tab-info" }, {}, resolve))
  };
  console.log(JSON.stringify(out));
  process.exit(0);
}, 6000);
