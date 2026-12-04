
// Firefox exposes promise-based `browser`, Chrome `chrome` (promise-based since MV3).
// One alias keeps this file identical in both.
const api = (typeof browser !== "undefined") ? browser : chrome;
const $ = (id) => document.getElementById(id);

async function load() {
  const c = await api.storage.local.get({ base: "", key: "", eng: "" });
  $("base").value = c.base; $("key").value = c.key; $("eng").value = c.eng;
}
async function save() {
  await api.storage.local.set({
    base: $("base").value.trim(), key: $("key").value.trim(), eng: $("eng").value.trim()
  });
  $("out").className = "out ok"; $("out").textContent = "saved";
}
$("save").onclick = save;
$("test").onclick = async () => {
  await save();
  const c = await api.storage.local.get({ base: "", key: "", eng: "" });
  const url = c.base.replace(/\/+$/, "") + "/api/ingest/status" +
    (c.eng ? "?eng=" + encodeURIComponent(c.eng) : "");
  $("out").className = "out"; $("out").textContent = "checking " + url + " …";
  try {
    const res = await fetch(url, { headers: { authorization: "Bearer " + c.key } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) {
      $("out").className = "out bad";
      $("out").textContent = "HTTP " + res.status + " · " + (data.message || "failed");
      return;
    }
    $("out").className = "out ok";
    $("out").textContent =
      "connected · engagement " + data.slug + " (" + data.engagement + ")\n" +
      "scope: " + data.scope.join(", ") + "\n" +
      "already captured: " + data.urls_total + " urls · " + data.params_total + " with params";
  } catch (e) {
    $("out").className = "out bad";
    $("out").textContent = String(e && e.message || e);
  }
};
load();
