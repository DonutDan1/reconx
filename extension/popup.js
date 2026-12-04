// Firefox exposes promise-based `browser`, Chrome `chrome` (promise-based since MV3).
// One alias keeps this file identical in both.
const api = (typeof browser !== "undefined") ? browser : chrome;
const $ = (id) => document.getElementById(id);

const DEFAULTS = {
  base: "", key: "", eng: "", on: true, reqs: true, auto: true,
  queue: { urls: [], requests: [] }, last: null,
  totals: { sent: 0, accepted: 0, dropped: 0, duplicates: 0 }
};

// The three fields the user edits. `render()` runs on a timer, and it used to write
// storage back into these on every tick — which deleted a pasted API key within a
// second of pasting it. Inputs are now only written when the user is not editing.
const FIELDS = ["base", "key", "eng"];
let firstPaint = true;   // fill the fields once
let dirty = false;       // saved state differs from what is stored
let saveTimer = null;

function values() {
  const raw = rawValues();
  const key = cleanKey(raw.key);
  if (key !== raw.key) hint("key had hidden/invalid characters - cleaned; re-copy it if it fails");
  return { ...raw, key, base: cleanBase(raw.base) };
}

function rawValues() {
  return { base: $("base").value.trim(), key: $("key").value.trim(), eng: $("eng").value.trim() };
}

function hint(text) {
  const el = $("saveHint");
  if (!el) return;
  el.textContent = text;
  clearTimeout(hint._t);
  hint._t = setTimeout(() => { el.textContent = ""; }, 1800);
}

// A masked API key copied by hand contains bullets/ellipses; those are not valid HTTP
// header bytes and fetch throws a WebIDL ByteString error instead of sending.
function cleanKey(v) {
  return String(v || "").replace(/\s+/g, "").replace(/[^\x21-\x7e]/g, "");
}
function cleanBase(v) {
  return String(v || "").trim().replace(/\s+/g, "").replace(/\/+$/, "");
}

// Named hosts make the advice actionable: "add <server> to Firefox's proxy
// exceptions" is something the user can do in ten seconds.
function proxyAdvice(base) {
  let host = "";
  try { host = new URL(cleanBase(base)).host; } catch (e) { host = cleanBase(base); }
  return "a proxy (Caido/Burp) is intercepting this browser — set " + (host || "your server") +
    " in Firefox Settings → Network Settings → \"No proxy for\", or keep \"proxy bypass\" off and start the proxy";
}

function fmtLast(last, base) {
  if (!last) return ["nothing sent yet", ""];
  if (last.sending) return ["sending…", ""];
  if (last.ok) {
    const n = (v) => (typeof v === "number" ? v : 0);
    return [
      `ok · ${n(last.accepted)} new, ${n(last.duplicates)} dup, ${n(last.dropped)} out of scope · ` +
      `${n(last.urls_total)} urls on server` + (last.engagement ? ` (${last.engagement})` : ""),
      "ok"
    ];
  }
  let msg = last.message || "failed";
  if (/^HTTP 50[234]$/.test(msg)) msg += " · " + proxyAdvice(base);
  if (/Failed to fetch|NetworkError|Network request failed/i.test(msg)) msg += " · " + proxyAdvice(base);
  // A 50x here is nginx (or a local proxy) answering instead of reconx — name it, so the
  // next step is "start the dashboard" rather than "reinstall the extension" again.
  const hint = /^HTTP 50[234]$/.test(msg)
    ? " — " + (last.status === 502 || last.status === 503 || last.status === 504
        ? "server or proxy is not forwarding to reconx" : "")
    : "";
  return [msg + hint, "bad"];
}

async function persist(showHint) {
  await api.storage.local.set(values());
  try { await api.runtime.sendMessage({ type: "apply-config" }); } catch (e) { /* worker asleep */ }
  dirty = false;
  if (showHint) hint("saved");
}

async function render() {
  const c = await api.storage.local.get(DEFAULTS);
  const focused = FIELDS.some((id) => document.activeElement === $(id));
  if (firstPaint || (!dirty && !focused)) {
    for (const id of FIELDS) $(id).value = c[id] ?? "";
  }
  firstPaint = false;

  $("qUrls").textContent = c.queue.urls.length;
  $("acc").textContent = c.totals.accepted;
  $("oos").textContent = c.totals.dropped;
  $("reqToggle").textContent = "XHR capture: " + (c.reqs ? "on" : "off");
  const autoEl = $("autoToggle");
  if (autoEl) {
    autoEl.textContent = "auto-send: " + (c.auto === false ? "off" : "on");
    autoEl.style.color = (c.auto === false) ? "var(--warn)" : "";
  }
  const t = $("toggle");
  t.textContent = c.on ? "watching" : "paused";
  t.className = "pill" + (c.on ? " on" : "");
  // The header pill is a status readout; the button next to it is the control.
  const capBtn = $("capBtn");
  if (capBtn) {
    capBtn.textContent = c.on ? "Stop capture" : "Start capture";
    capBtn.className = "primary" + (c.on ? " stop" : "");
    capBtn.title = c.on ? "stop recording pages and requests"
                        : "start recording pages and requests";
  }
  const keyState = $("keyState");
  if (keyState) keyState.textContent = c.key ? "key set" : "no key";
  const [msg, cls] = fmtLast(c.last, c.base);
  $("last").textContent = msg;
  $("last").className = "last " + cls;
}

// Paste/typing alone is enough: persist shortly after the field changes, so closing
// the popup can never lose a key that is visible on screen.
for (const id of FIELDS) {
  const el = $(id);
  if (!el) continue;
  el.addEventListener("input", () => {
    dirty = true;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => persist(true), 500);
  });
  el.addEventListener("wheel", (e) => e.preventDefault(), { passive: false });
}

$("save").onclick = () => persist(true);
$("send").onclick = async () => {
  await persist(false);
  await api.runtime.sendMessage({ type: "send-now" });
  setTimeout(render, 600);
};
$("capture").onclick = async () => {
  await persist(false);
  await api.runtime.sendMessage({ type: "capture-tab" });
  setTimeout(render, 300);
};
const testBtn = $("testBtn");
if (testBtn) {
  testBtn.onclick = async () => {
    const c = await api.storage.local.get({ base: "", key: "", eng: "" });
    const base = cleanBase(c.base);
    const key = cleanKey(c.key);
    let diag = "";
    try {
      const cfgRes = await api.runtime.sendMessage({ type: "apply-config" });
      diag = cfgRes && cfgRes.on
        ? " [bypass on: " + cfgRes.pattern + "]"
        : " [bypass OFF: " + ((cfgRes && cfgRes.reason) || "unknown") + "]";
    } catch (e) { diag = " [bypass: worker asleep]"; }

    // Show the proxy the browser is actually using: "manual 127.0.0.1:18080" next to a
    // failed ping is the whole diagnosis, and it needs no guessing about Caido's config.
    try {
      if (api.proxy && api.proxy.settings) {
        const st = await api.proxy.settings.get({});
        const v = (st && st.value) || {};
        const kind = v.proxyType || "none";
        const where = v.http || v.ftp || "";
        const who = st && st.levelOfControl;
        diag += " [browser proxy: " + kind + (where ? " " + where : "") +
          (who === "controlled_by_other_extensions" ? " — set by another extension" : "") + "]";
        if (who === "controlled_by_other_extensions") {
          diag += " [add " + (new URL(base).hostname || "the server") +
            " as a Direct pattern in FoxyProxy]";
        }
      }
    } catch (e) { /* proxy settings unreadable: not fatal */ }
    hint("testing " + base + " …");
    try {
      const ping = await fetch(base + "/api/ping", { cache: "no-store" });
      const body = await ping.json().catch(() => ({}));
      if (!ping.ok) { hint("ping failed: HTTP " + ping.status); return; }
      if (!key) { hint("server reachable (" + (body.version || "?") + ")" + diag + " — no API key yet"); return; }
      const res = await fetch(base + "/api/ingest/status" +
        (c.eng ? "?eng=" + encodeURIComponent(c.eng) : ""),
        { headers: { authorization: "Bearer " + key }, cache: "no-store" });
      const st = await res.json().catch(() => ({}));
      hint(res.ok && st.ok
        ? "ok · " + (st.urls_total || 0) + " urls stored · " + (body.version || "?") + diag
        : "key/engagement: " + (st.message || ("HTTP " + res.status)) + diag);
    } catch (e) {
      // A refused connection, a bad URL, or a proxy in front of the browser all land here.
      hint("cannot reach " + base + " — " + proxyAdvice(base) + diag);
    }
  };
}

const capBtnEl = $("capBtn");
if (capBtnEl) {
  capBtnEl.onclick = async () => {
    const c = await api.storage.local.get({ on: true });
    try {
      const res = await api.runtime.sendMessage({ type: "set-capture", on: !c.on });
      hint(res && res.on === false ? "capture stopped" : "capture started");
    } catch (e) {
      hint("could not toggle capture");
    }
    await render();
  };
}

$("toggle").onclick = async () => {
  const c = await api.storage.local.get({ on: true });
  await api.storage.local.set({ on: !c.on });
  await render();
};
$("reqToggle").onclick = async () => {
  const c = await api.storage.local.get({ reqs: true });
  await api.storage.local.set({ reqs: !c.reqs });
  await render();
};
$("autoToggle").onclick = async () => {
  const c = await api.storage.local.get({ auto: true });
  const next = c.auto === false;
  await api.storage.local.set({ auto: next });
  hint(next ? "auto-send on" : "auto-send off — use Send now");
  await render();
  if (next) { try { await api.runtime.sendMessage({ type: "flush-auto" }); } catch (e) {} }
};
$("opts").onclick = (e) => { e.preventDefault(); api.runtime.openOptionsPage(); };

render();
setInterval(render, 1000);
// Opening the popup is a reliable moment to drain the queue: the alarm may be
// throttled and the service worker may have been asleep since the last capture.
(async () => {
  try {
    const c = await api.storage.local.get({ auto: true });
    const pending = (c.queue ? c.queue.urls.length : 0);
    if (c.auto !== false && pending > 0) await api.runtime.sendMessage({ type: "flush-auto" });
  } catch (e) { /* nothing to flush */ }
})();

/* ---------------- current target ---------------- */
function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch (e) { return ""; }
}

// Client-side scope check, mirroring reconx's server rules for hostnames:
// an exact entry, or "*.suffix" which also covers the bare suffix.
// CIDR entries are server-side only, so they read as "unknown" here rather than
// claiming a page is out of scope when the server would accept it.
function inScope(host, scope) {
  const h = String(host || "").toLowerCase();
  if (!h) return null;
  let sawCidr = false;
  for (const raw of scope || []) {
    const e = String(raw || "").trim().toLowerCase();
    if (!e) continue;
    if (e.includes("/")) { sawCidr = true; continue; }
    if (e.startsWith("*.")) {
      const suffix = e.slice(2);
      if (h === suffix || h.endsWith("." + suffix)) return true;
    } else if (h === e) {
      return true;
    }
  }
  return sawCidr ? null : false;
}

function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return s + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
}

async function renderTarget() {
  const c = await api.storage.local.get({ base: "", key: "", eng: "" });
  let info = null;
  try { info = await api.runtime.sendMessage({ type: "tab-info" }); } catch (e) { info = null; }
  const host = hostOf((info && info.url) || "");
  const tabHost = $("tabHost");
  const pill = $("scopePill");
  const engName = $("engName");
  const srvStats = $("srvStats");
  const lastSeen = $("lastSeen");
  const recent = $("recent");
  if (!tabHost) return;

  const isWeb = /^https?:/i.test((info && info.url) || "");
  tabHost.textContent = isWeb ? host : "no web page open";
  tabHost.title = (info && info.url) || "";

  let data = null;
  let err = "";
  const hasBase = !!cleanBase(c.base);
  if (!hasBase) {
    engName.textContent = "no server set — open Options";
  } else if (c.key) {
    try {
      const url = c.base.replace(/\/+$/, "") + "/api/ingest/status" +
        (c.eng ? "?eng=" + encodeURIComponent(c.eng) : "");
      const res = await fetch(url, { headers: { authorization: "Bearer " + c.key } });
      const body = await res.json().catch(() => ({}));
      if (res.ok && body.ok) data = body;
      else err = body.message || ("HTTP " + res.status);
    } catch (e) {
      err = String((e && e.message) || e || "network error");
    }
  } else {
    engName.textContent = "no API key yet";
  }

  // "out of scope" is a claim. Without a server answer there is no scope to judge by,
  // and an engagement with no scope entries would make every page look out of scope.
  const scopeList = (data && data.scope) || [];
  const verdict = inScope(host, scopeList);
  if (!isWeb) { pill.textContent = "no page"; pill.className = "pill"; }
  else if (!data) { pill.textContent = "not checked"; pill.className = "pill"; }
  else if (!scopeList.length) { pill.textContent = "no scope set"; pill.className = "pill"; }
  else if (verdict === true) { pill.textContent = "in scope"; pill.className = "pill on"; }
  else if (verdict === false) { pill.textContent = "out of scope"; pill.className = "pill"; }
  else { pill.textContent = "scope?"; pill.className = "pill"; }

  if (data) {
    engName.textContent = `${data.slug || "?"} · ${data.engagement || "?"} · ${data.scope.length} scope entries`;
    engName.title = (data.scope || []).join("\n");
    srvStats.textContent = `${data.urls_total} urls · ${data.params_total} params · ${data.hosts_total} hosts`;
    lastSeen.textContent = data.last_received ? ago(data.last_received) : "nothing yet";
    const rows = (data.recent || []).slice(-3).reverse();
    recent.innerHTML = rows.length
      ? rows.map((r) => `<div><b>${wfSafe(r.method || "GET")}</b> ${wfSafe(shortUrl(r.url))}</div>`).join("")
      : '<div style="color:var(--faint)">no captures posted yet</div>';
  } else if (c.key && hasBase) {
    // Say what actually failed: "HTTP 502" means nginx is up but the dashboard is not,
    // "HTTP 401" means the key, "failed to fetch" means the URL/network.
    srvStats.textContent = "reconx: " + err;
    engName.textContent = c.eng ? ("trying " + c.eng) : "no engagement set";
    lastSeen.textContent = "—";
    recent.innerHTML = '<div style="color:var(--faint)">queue is kept until a send succeeds</div>';
  }
}

function shortUrl(u) {
  return String(u || "").replace(/^https?:\/\//, "").slice(0, 62);
}
function wfSafe(s) {
  return String(s == null ? "" : s).replace(/[&<>"]/g, (ch) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[ch]));
}

renderTarget();
setInterval(renderTarget, 5000);
