// reconx capture - service worker
//
// What it does: watches the tabs you open yourself, keeps the URL of each page and
// the metadata of each XHR/fetch it makes, and posts batches to your reconx server.
//
// What it deliberately never touches: request bodies, cookies, Authorization
// headers, response bodies, form fields, keystrokes. Only method, URL, status and
// resource type leave this machine. reconx enforces scope server-side, so a bug
// here cannot make your server accept an out-of-scope host.


// Firefox exposes promise-based `browser`, Chrome `chrome` (promise-based since MV3).
// One alias keeps this file identical in both.
const api = (typeof browser !== "undefined") ? browser : chrome;
const DEFAULTS = {
  base: "",              // must be set by the user: no shipped default beacons anywhere
  key: "",
  eng: "",
  on: true,
  reqs: true,
  auto: true,          // send on a schedule without pressing anything
  bypass: true,        // send to reconx directly, not through Caido/Burp
  queue: { urls: [], requests: [] },
  last: null,
  totals: { sent: 0, accepted: 0, dropped: 0, duplicates: 0 }
};

const MAX_QUEUE_URLS = 800;
const AUTO_FLUSH_AT = 15;        // send early once this many items are queued
const FLUSH_ALARM = "reconx-flush";
const MAX_QUEUE_REQS = 400;
const FLUSH_MS = 15000;

async function cfg() {
  return await api.storage.local.get(DEFAULTS);
}

async function save(patch) {
  await api.storage.local.set(patch);
}

function normalize(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    u.hash = "";
    return u.toString();
  } catch (e) {
    return null;
  }
}

async function paintBadge() {
  const c = await cfg();
  const pending = c.queue.urls.length + c.queue.requests.length;
  const text = pending ? String(pending > 99 ? "99+" : pending) : "";
  await api.action.setBadgeText({ text });
  await api.action.setBadgeBackgroundColor({ color: pending ? "#34d399" : "#3f4b5b" });
  await api.action.setTitle({
    title: c.on ? "reconx capture - watching" : "reconx capture - paused"
  });
}

async function pushUrl(url, title) {
  const c = await cfg();
  if (!c.on) return;
  const clean = normalize(url);
  if (!clean) return;
  if (c.queue.urls.length >= MAX_QUEUE_URLS) return;
  if (c.queue.urls.includes(clean)) return;
  c.queue.urls.push(clean);
  if (title) {
    c.queue.requests.push({ method: "PAGE", url: clean, status: 200, type: "document" });
  }
  await save({ queue: c.queue });
  await paintBadge();
  if (c.auto && c.queue.urls.length + c.queue.requests.length >= AUTO_FLUSH_AT) {
    flush().catch(() => {});
  }
}

async function pushRequest(rec) {
  const c = await cfg();
  if (!c.on || !c.reqs) return;
  const clean = normalize(rec.url);
  if (!clean) return;
  if (c.queue.requests.length >= MAX_QUEUE_REQS) return;
  const key = rec.method + " " + clean + " " + rec.status;
  if (c.queue.requests.some(r => (r.method + " " + r.url + " " + r.status) === key)) return;
  c.queue.requests.push({ method: rec.method, url: clean, status: rec.status, type: rec.type });
  await save({ queue: c.queue });
  await paintBadge();
  if (c.auto && c.queue.urls.length + c.queue.requests.length >= AUTO_FLUSH_AT) {
    flush().catch(() => {});
  }
}

const LOCK_MS = 45000;          // a "sending" flag older than this is garbage, not a live request
const BATCH_MAX = 300;          // keep each POST small enough to finish before the worker dies
const RETRY_ON = [429, 500, 502, 503, 504];

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function flush(opts) {
  const automatic = !(opts && opts.manual);
  const c = await cfg();
  if (automatic && !c.auto) return;      // manual-only mode: leave the queue alone

  // A send that was interrupted (worker killed mid-fetch, tab closed, laptop lid) leaves
  // `sending: true` behind. Treating that as a live lock deadlocked every later attempt,
  // so an old flag is cleared instead of obeyed.
  if (c.last && c.last.sending && Date.now() - (c.last.sending_at || 0) < LOCK_MS) return;

  if (!c.key) {
    await save({ last: { ok: false, at: Date.now(), message: "no API key set - open options" } });
    return;
  }
  if (!c.queue.urls.length && !c.queue.requests.length) return;

  // WebIDL rejects any header value containing a character above U+00FF with
  // "Cannot convert value ... to ByteString". Keys pasted from a masked field carry
  // bullets (U+2022) or ellipses, so scrub to printable ASCII before they reach fetch.
  const key = String(c.key || "").replace(/\s+/g, "").replace(/[^\x21-\x7e]/g, "");
  const baseUrl = String(c.base || "").replace(/\s+/g, "").replace(/\/+$/, "");
  if (key !== c.key) {
    await save({ key });
    if (key.length < 12) {
      await save({ last: { ok: false, at: Date.now(),
                           message: "API key has characters that cannot be sent - copy it again from reconx" } });
      await paintBadge();
      return;
    }
  }
  if (!baseUrl) {
    await save({ last: { ok: false, at: Date.now(), message: "server URL is empty" } });
    return;
  }

  const batchUrls = c.queue.urls.slice(0, BATCH_MAX);
  const batchRequests = c.queue.requests.slice(0, BATCH_MAX);
  const body = JSON.stringify({
    engagement: c.eng || "",
    source: "browser",
    urls: batchUrls,
    requests: batchRequests.map(r => ({
      method: r.method, url: r.url, status: r.status, type: r.type
    }))
  });

  await save({ last: { sending: true, sending_at: Date.now(), at: Date.now() } });
  let res = null;
  let data = {};
  try {
    // Transient failures (proxy reloads, a restarting dashboard) are worth retrying here
    // rather than waiting for the next alarm and looking like "it never sends".
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        res = await fetch(baseUrl + "/api/ingest", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "authorization": "Bearer " + key
          },
          body
        });
        data = await res.json().catch(() => ({}));
      } catch (netErr) {
        res = null;
        data = { message: String(netErr && netErr.message || netErr) };
      }
      const retryable = !res || RETRY_ON.includes(res.status);
      if (!retryable || attempt === 3) break;
      await sleep(attempt * 1000);
    }

    if (!res || !res.ok || data.ok === false) {
      const status = res ? res.status : 0;
      await save({ last: { ok: false, at: Date.now(), status,
                           message: (data && data.message) || (res ? "HTTP " + status : "network error") } });
      await paintBadge();
      return;
    }

    // Only clear what was sent: a batch that arrived between build and response is kept.
    const sentUrls = new Set(batchUrls);
    const fresh = await cfg();
    const remaining = {
      urls: fresh.queue.urls.filter(u => !sentUrls.has(u)),
      requests: fresh.queue.requests.filter(r => !sentUrls.has(r.url))
    };
    const totals = {
      sent: c.totals.sent + batchUrls.length,
      accepted: c.totals.accepted + (data.accepted || 0),
      dropped: c.totals.dropped + (data.dropped_out_of_scope || 0),
      duplicates: c.totals.duplicates + (data.duplicates || 0)
    };
    await save({
      queue: remaining,
      totals,
      last: { ok: true, at: Date.now(), accepted: data.accepted || 0,
              dropped: data.dropped_out_of_scope || 0, duplicates: data.duplicates || 0,
              urls_total: data.urls_total || 0, engagement: data.engagement || "" }
    });
  } catch (err) {
    await save({ last: { ok: false, at: Date.now(), message: String(err && err.message || err) } });
  } finally {
    const after = await cfg();
    if (after.last && after.last.sending) {
      await save({ last: { ok: false, at: Date.now(), message: "send aborted" } });
    }
  }
  await paintBadge();
}

api.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status !== "complete" || !tab || !tab.url) return;
  pushUrl(tab.url, tab.title);
});

api.webRequest.onCompleted.addListener(
  (d) => {
    if (d.tabId < 0) return;                      // background traffic, not the user
    pushRequest({
      method: d.method,
      url: d.url,
      status: d.statusCode,
      type: d.type
    });
  },
  { urls: ["http://*/*", "https://*/*"], types: ["xmlhttprequest", "main_frame", "sub_frame"] }
);

api.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    if (msg && msg.type === "capture-tab") {
      // Same trap as tab-info: `currentWindow` is the popup, not the page the user is on.
      let tabs = [];
      try { tabs = await api.tabs.query({ active: true, windowType: "normal" }); } catch (e) { tabs = []; }
      const web = (tabs || []).filter((t) => /^https?:/i.test(t.url || ""));
      const tab = web[0] || null;
      if (tab && tab.url) { await pushUrl(tab.url, tab.title); reply({ ok: true, url: tab.url }); }
      else reply({ ok: false, message: "no web page open in this window" });
      return;
    }
    if (msg && msg.type === "send-now") { await flush({ manual: true }); reply({ ok: true }); return; }
    if (msg && msg.type === "flush-auto") { await flush(); reply({ ok: true }); return; }
    if (msg && msg.type === "apply-config") {
      const res = await applyProxyBypass();
      reply({ ok: true, ...res, hasProxyApi: !!(api.proxy && api.proxy.onRequest) });
      return;
    }
    if (msg && msg.type === "set-capture") {
      const c = await cfg();
      const on = (msg.on === undefined) ? !c.on : !!msg.on;
      await save({ on });
      await paintBadge();
      if (on) { await flush({ manual: true }); }   // catch up on whatever queued while paused
      reply({ ok: true, on });
      return;
    }
    if (msg && msg.type === "tab-info") {
      // `currentWindow` is the popup's own window, so it answered with the extension's
      // chrome-extension:// page and the host showed up as a UUID. Ask normal windows.
      let tabs = [];
      try { tabs = await api.tabs.query({ active: true, windowType: "normal" }); } catch (e) { tabs = []; }
      if (!tabs || !tabs.length) {
        try { tabs = await api.tabs.query({ active: true, lastFocusedWindow: true }); } catch (e) { tabs = []; }
      }
      const web = (tabs || []).filter((t) => /^https?:/i.test(t.url || ""));
      const tab = web[0] || (tabs || [])[0] || null;
      reply({ ok: true, url: (tab && tab.url) || "", title: (tab && tab.title) || "",
              web: !!web.length });
      return;
    }
    if (msg && msg.type === "clear-queue") {
      await save({ queue: { urls: [], requests: [] } });
      await paintBadge();
      reply({ ok: true });
      return;
    }
    reply({ ok: false, message: "unknown message" });
  })();
  return true;
});

/* A Manifest V3 service worker is torn down after ~30 s idle, so a setInterval here
   never survives long enough to send anything — which is exactly why captures piled
   up in the queue and nothing reached the server. Alarms wake the worker instead. */
/* Firefox sends extension fetches through whatever proxy the browser is configured
   with, so a Caido/Burp intercepting http traffic answers for reconx and the upload
   fails with 502 (or a network error when the proxy is closed). proxy.onRequest lets
   us scope the bypass to the reconx origin only — every other request keeps the
   user's proxy. */
let proxyHandler = null;

async function applyProxyBypass() {
  const c = await cfg();
  if (!api.proxy || !api.proxy.onRequest) return { on: false, reason: "proxy API unavailable in this browser" };

  if (proxyHandler) {
    try { api.proxy.onRequest.removeListener(proxyHandler); } catch (e) { /* gone */ }
    proxyHandler = null;
  }
  if (c.bypass === false) return { on: false, reason: "bypass turned off" };

  // FoxyProxy/SwitchyOmega take exclusive control of proxy settings; Firefox then ignores
  // proxy.onRequest from any other extension, so say so instead of pretending it worked.
  try {
    const st = await api.proxy.settings.get({});
    if (st && st.levelOfControl === "controlled_by_other_extensions") {
      return { on: false, reason: "another extension (FoxyProxy/SwitchyOmega) controls the proxy" };
    }
  } catch (e) { /* settings unreadable: try the listener anyway */ }

  let pattern = "";
  try {
    const base = String(c.base || "").replace(/\s+/g, "").replace(/\/+$/, "");
    pattern = new URL(base).origin + "/*";
  } catch (e) {
    return { on: false, reason: "server URL is not a valid origin" };
  }
  const handler = () => ({ type: "direct" });
  try {
    api.proxy.onRequest.addListener(handler, { urls: [pattern] });
    proxyHandler = handler;
    return { on: true, pattern };
  } catch (e) {
    return { on: false, reason: String((e && e.message) || e) };
  }
}

async function ensureAlarm() {
  try {
    await api.alarms.create(FLUSH_ALARM, { periodInMinutes: FLUSH_MS / 60000 });
  } catch (e) {
    /* alarms unavailable: the popup and the threshold flush still work */
  }
}

if (api.alarms && api.alarms.onAlarm) {
  api.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === FLUSH_ALARM) flush().catch(() => {});
  });
}

api.runtime.onStartup.addListener(() => { ensureAlarm(); applyProxyBypass().catch(() => {}); flush().catch(() => {}); paintBadge(); });
api.runtime.onInstalled.addListener(() => { ensureAlarm(); applyProxyBypass().catch(() => {}); flush().catch(() => {}); paintBadge(); });

ensureAlarm();
applyProxyBypass().catch(() => {});
flush().catch(() => {});     // the worker may have just been woken by a page load
paintBadge();
