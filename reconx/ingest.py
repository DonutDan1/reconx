"""Ingest endpoint logic: browser-extension traffic into an engagement.

Why this exists
---------------
reconx's own phases can only see what a tool can reach. A human browsing the target
manually — logged in, clicking through an authenticated app — sees far more: SPA
routes that never appear in HTML, XHR endpoints, parameters behind a session. This
module turns that browsing into artifacts, so phase 7/8/14 work on it.

Design rules
------------
* **Scope is enforced here, never in the extension.** A modified or buggy extension
  cannot widen what reconx will accept; out-of-scope URLs are counted and dropped.
* **Ingest is additive.** Replaying the same batch twice never shrinks a corpus —
  the same rule that made :meth:`Ctx.merge` additive after the 20k-URL regression.
* **Everything carries provenance.** Records say they came from the browser, so a
  later report can separate "a tool saw this" from "a human saw this".
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from .scope import normalise

#: Caps. A browser can produce thousands of XHR records on one page.
MAX_URLS_PER_CALL = 2_000
MAX_REQUESTS_PER_CALL = 5_000

URLS_ARTIFACT = "browser_urls.txt"
REQUESTS_ARTIFACT = "browser_requests.jsonl"
HOSTS_ARTIFACT = "browser_hosts.txt"
PARAMS_ARTIFACT = "browser_params.txt"


@dataclass
class IngestResult:
    accepted: int = 0
    duplicates: int = 0
    dropped: int = 0
    truncated: bool = False
    requests_stored: int = 0
    urls_total: int = 0
    params_total: int = 0
    hosts_total: int = 0
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "dropped_out_of_scope": self.dropped,
            "truncated": self.truncated,
            "requests_stored": self.requests_stored,
            "urls_total": self.urls_total,
            "params_total": self.params_total,
            "hosts_total": self.hosts_total,
            "notes": self.notes,
        }


def _read_set(path: Path) -> set[str]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return {line.strip() for line in handle if line.strip()}
    except OSError:
        return set()


def _append_lines(path: Path, lines: list[str]) -> None:
    if not lines:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(line + "\n")


def _append_jsonl(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def _clean_url(value: str) -> str | None:
    """Accept only absolute http(s) URLs; anything else is noise from the browser."""
    url = (value or "").strip()
    if not url:
        return None
    low = url.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return url if "://" not in url else None      # allow bare hosts, drop other schemes
    if len(url) > 4_096:
        return url[:4_096]
    return url


def ingest(eng, urls=(), requests=(), *, source: str = "browser",
           note: str = "") -> IngestResult:
    """Store what the extension sent, in-scope only, additively.

    ``eng`` is a :class:`reconx.state.Engagement`. Returns counts the popup can show
    ("142 new, 8 out of scope"), which is the only feedback an extension gets.
    """
    result = IngestResult()
    urls = list(urls or ())
    requests = list(requests or ())

    if len(urls) > MAX_URLS_PER_CALL:
        urls = urls[:MAX_URLS_PER_CALL]
        result.truncated = True
        result.notes.append(f"urls truncated to {MAX_URLS_PER_CALL}")
    if len(requests) > MAX_REQUESTS_PER_CALL:
        requests = requests[:MAX_REQUESTS_PER_CALL]
        result.truncated = True
        result.notes.append(f"requests truncated to {MAX_REQUESTS_PER_CALL}")

    known = _read_set(eng.artifact(URLS_ARTIFACT))
    fresh: list[str] = []
    hosts: set[str] = set()

    for raw in urls:
        url = _clean_url(str(raw))
        if not url:
            result.dropped += 1
            continue
        try:
            host = normalise(url)
        except ValueError:
            result.dropped += 1
            continue
        if not eng.scope.allows(host):
            result.dropped += 1
            continue
        hosts.add(host)
        if url in known:
            result.duplicates += 1
            continue
        known.add(url)
        fresh.append(url)

    _append_lines(eng.artifact(URLS_ARTIFACT), fresh)
    result.accepted = len(fresh)

    # Parameterised URLs are what phase 14 needs; keep them separately so a browser
    # session feeds the attack-tool sweep without re-parsing 40k URLs.
    params_known = _read_set(eng.artifact(PARAMS_ARTIFACT))
    new_params = [url for url in fresh if "?" in url and url not in params_known]
    _append_lines(eng.artifact(PARAMS_ARTIFACT), new_params)

    # Hosts the human visited: useful even when the URL itself is a duplicate.
    host_known = _read_set(eng.artifact(HOSTS_ARTIFACT))
    new_hosts = sorted(hosts - host_known)
    _append_lines(eng.artifact(HOSTS_ARTIFACT), new_hosts)

    stamp = time.time()
    rows = []
    for item in requests:
        if not isinstance(item, dict):
            continue
        url = _clean_url(str(item.get("url", "")))
        if not url:
            result.dropped += 1
            continue
        try:
            host = normalise(url)
        except ValueError:
            result.dropped += 1
            continue
        if not eng.scope.allows(host):
            result.dropped += 1
            continue
        rows.append({
            "ts": stamp,
            "source": source,
            "method": str(item.get("method", "GET"))[:12].upper(),
            "url": url,
            "status": int(item.get("status") or 0),
            "type": str(item.get("type", ""))[:32],
            "note": note[:200],
        })
    _append_jsonl(eng.artifact(REQUESTS_ARTIFACT), rows)
    result.requests_stored = len(rows)

    result.urls_total = len(known)
    result.params_total = len(params_known | set(new_params))
    result.hosts_total = len(host_known | set(new_hosts))
    return result


def status(eng) -> dict:
    """What the extension popup shows about the target it is recording into.

    The popup renders this next to the current tab, so it carries both the scope (to
    answer "is this page in scope?") and enough evidence to see the recording working:
    the hosts already seen, a few recent URLs and when it last received anything.
    """
    urls = _read_set(eng.artifact(URLS_ARTIFACT))
    params = _read_set(eng.artifact(PARAMS_ARTIFACT))
    hosts = _read_set(eng.artifact(HOSTS_ARTIFACT))
    try:
        last = eng.artifact(URLS_ARTIFACT).stat().st_mtime
    except OSError:
        last = 0

    recent: list[dict] = []
    try:
        with eng.artifact(REQUESTS_ARTIFACT).open("r", encoding="utf-8", errors="replace") as handle:
            tail = handle.readlines()[-12:]
        for line in tail:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            recent.append({"url": row.get("url", ""), "method": row.get("method", ""),
                           "ts": int(row.get("ts") or 0)})
    except OSError:
        pass

    return {
        "engagement": getattr(eng, "domain", ""),
        "slug": getattr(eng, "name", ""),
        "scope": eng.scope.as_list(),
        "urls_total": len(urls),
        "params_total": len(params),
        "hosts_total": len(hosts),
        "hosts": sorted(hosts)[:50],
        "recent": recent[-8:],
        "last_received": int(last),
    }

def overview(eng) -> dict:
    """Everything the dashboard's Capture tab shows about browser-sourced data.

    ``status()`` answers "is it working?"; this answers "what did it capture?" —
    per-host volumes and the method mix, so a human can see the difference between
    "the extension is quiet" and "the extension is sending pages nobody needs".
    """
    from collections import Counter

    base = status(eng)
    per_host: Counter = Counter()
    params_per_host: Counter = Counter()
    scanned = 0
    try:
        with eng.artifact(URLS_ARTIFACT).open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if scanned >= 50_000:
                    break
                url = line.strip()
                if not url:
                    continue
                scanned += 1
                try:
                    host = normalise(url)
                except ValueError:
                    continue
                per_host[host] += 1
                if "?" in url:
                    params_per_host[host] += 1
    except OSError:
        pass

    methods: Counter = Counter()
    requests_total = 0
    try:
        with eng.artifact(REQUESTS_ARTIFACT).open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if requests_total >= 100_000:
                    break
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                requests_total += 1
                methods[str(row.get("method") or "GET")[:12].upper()] += 1
    except OSError:
        pass

    top = [{"host": host, "urls": count, "params": params_per_host.get(host, 0)}
           for host, count in per_host.most_common(40)]

    return {
        **base,
        "top_hosts": top,
        "methods": dict(methods.most_common()),
        "requests_total": requests_total,
        "urls_scanned": scanned,
        "truncated": scanned >= 50_000,
    }
