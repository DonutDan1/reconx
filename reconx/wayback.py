"""Wayback CDX harvesting, standalone and preserved.

Phase 7 harvests the CDX API inline, but that data was fragile: a re-run whose
fetch came back empty rebuilt ``urls_all.txt`` from nothing, and the only copy of
a 20,000-URL harvest disappeared. This module makes the harvest a first-class
operation you can re-run at will, and everything it produces is additive:

* the raw CDX response is archived per run under ``artifacts/harvest/``,
* ``urls_cdx.txt`` is unioned, never overwritten with a smaller set,
* the merged ``urls_all.txt`` is unioned too, so downstream phases see it.

Pure stdlib, no tool required — the CDX API is a plain HTTP GET.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

CDX_ENDPOINTS = (
    "https://web.archive.org/cdx/search/cdx"
    "?url=*.{domain}&matchType=domain&fl=original&collapse=urlkey"
    "&filter=statuscode:200&limit={limit}&output=json",
    "https://web.archive.org/cdx/search/cdx"
    "?url=*.{domain}&fl=original&collapse=urlkey&limit={limit}&output=json",
)

USER_AGENT = "reconx-wayback/1.0 (+https://github.com/reconx)"


class HarvestError(RuntimeError):
    pass


def _fetch(url: str, timeout: float = 240, retries: int = 3) -> str:
    last = ""
    for attempt in range(retries):
        request = urllib.request.Request(url, headers={"user-agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read().decode("utf-8", "replace")
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            time.sleep(min(2 ** attempt, 8))
    raise HarvestError(f"CDX request failed after {retries} attempts: {last}")


def parse_cdx(payload: str) -> list[str]:
    """CDX JSON is a list of rows with a header line: [["original"], ["https://…"], …]."""
    try:
        rows = json.loads(payload)
    except json.JSONDecodeError:
        return []
    if not isinstance(rows, list):
        return []
    out: list[str] = []
    for row in rows[1:] if rows and isinstance(rows[0], list) else rows:
        if isinstance(row, list) and row:
            value = str(row[0]).strip()
            if value.startswith("http") and " " not in value:
                out.append(value)
        elif isinstance(row, str) and row.startswith("http"):
            out.append(row.strip())
    return sorted(set(out))


def harvest(domain: str, limit: int = 60000, timeout: float = 240) -> dict:
    """Fetch the CDX index for ``*.domain``. Returns urls + the raw payload."""
    domain = (domain or "").strip().lower().lstrip("*.").rstrip(".")
    if "." not in domain:
        raise HarvestError(f"{domain!r} does not look like a domain")
    errors = []
    for template in CDX_ENDPOINTS:
        url = template.format(domain=domain, limit=limit)
        try:
            payload = _fetch(url, timeout=timeout)
        except HarvestError as exc:
            errors.append(str(exc))
            continue
        urls = parse_cdx(payload)
        if urls:
            return {"domain": domain, "urls": urls, "endpoint": url, "raw": payload,
                    "fetched": time.time()}
        errors.append(f"empty response from {url.split('?')[0]}")
    raise HarvestError("; ".join(errors) or "no URLs returned")


def _union_write(path: Path, urls: list[str], cap: int = 60000) -> tuple[int, int]:
    """Union new URLs into an existing file without ever shrinking it."""
    existing: set[str] = set()
    if path.exists():
        existing = {line.strip() for line in
                    path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if line.strip()}
    before = len(existing)
    merged = sorted(existing | set(urls))[:cap]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(merged) + ("\n" if merged else ""), encoding="utf-8")
    return len(merged), len(merged) - before


def save(result: dict, *, artifacts: Path | None = None, out: Path | None = None) -> dict:
    """Persist a harvest: timestamped raw JSON + unioned URL list.

    Returns where everything landed and the before/after counts.
    """
    urls = result.get("urls") or []
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(result.get("fetched") or time.time()))

    if artifacts is not None:
        artifacts = Path(artifacts)
        harvest_dir = artifacts / "harvest"
        harvest_dir.mkdir(parents=True, exist_ok=True)
        raw_path = harvest_dir / f"wayback-{stamp}.json"
        raw_path.write_text(result.get("raw") or "", encoding="utf-8")
        url_path = artifacts / "urls_cdx.txt"
        total, added = _union_write(url_path, urls)
        all_path = artifacts / "urls_all.txt"
        all_total, _ = _union_write(all_path, urls) if all_path.exists() else (0, 0)
        return {"saved": str(url_path), "raw": str(raw_path), "total": total,
                "added": added, "urls_all": all_total, "new": len(urls)}

    out = Path(out) if out else Path.cwd() / f"wayback-{result['domain']}.txt"
    raw_path = out.with_suffix(".json")
    raw_path.write_text(result.get("raw") or "", encoding="utf-8")
    total, added = _union_write(out, urls)
    return {"saved": str(out), "raw": str(raw_path), "total": total, "added": added,
            "new": len(urls)}
