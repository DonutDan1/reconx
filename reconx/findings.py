"""Metadata that is not a screenshot: parameters, secrets, and the artifact inventory.

The Metadata tab used to show only gowitness captures, even though the most reportable
things a run produces are the parameterised endpoints and the secrets — and they were
sitting in text files nobody opens. This module reads them into one shape the dashboard can
render, with categories to filter by, and **redacts secret values**: a tab that prints a
live AWS key on screen has leaked it to whoever is screen-sharing.

Everything here is pure and read-only: it opens files, never writes.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import catalog

SECRET_ARTIFACTS = ("secrets.txt", "secrets_trufflehog.jsonl", "js_mantra.txt",
                    "js_jsluice_secrets.txt")
PARAM_ARTIFACTS = ("params.txt", "arjun_params.txt", "params_fuzz.txt")

# Rules worth naming in the UI, in the order they matter for triage.
SEVERITY = {
    "private_key": "critical", "aws_access_key": "critical", "aws_temp_key": "high",
    "stripe_live": "critical", "github_pat": "high", "github_fine_grained": "high",
    "google_api_key": "high", "slack_token": "medium", "jwt": "medium",
    "generic_cred": "medium", "trufflehog": "high", "jsluice": "medium",
    "jsleak": "medium", "mantra": "medium", "js-recon": "medium",
}


def redact(value: str, keep: int = 6) -> str:
    """Keep enough to recognise a key, never enough to use it."""
    value = (value or "").strip()
    if "BEGIN" in value:                     # a private-key header is not a secret
        return value[:40]
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}…{value[-4:]} ({len(value)} chars)"


def _iter(path: Path, limit: int = 5000):
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for index, line in enumerate(fh):
                if index >= limit:
                    break
                line = line.strip()
                if line:
                    yield line
    except OSError:
        return


# ----------------------------------------------------------------------------- secrets
def parse_secrets(eng) -> list[dict]:
    """One row per secret: where it was found, what rule matched, redacted value."""
    out: list[dict] = []
    seen: set[str] = set()

    # the JS sweep writes "file<TAB>rule<TAB>snippet"
    for line in _iter(Path(eng.artifacts) / "secrets.txt"):
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        source, rule, value = parts[0], parts[1], "\t".join(parts[2:])
        key = f"{rule}:{value[:40]}"
        if key in seen:
            continue
        seen.add(key)
        out.append({"kind": "secret", "source": source, "rule": rule,
                    "value": redact(value), "severity": SEVERITY.get(rule, "medium"),
                    "artifact": "secrets.txt"})

    # trufflehog writes verified findings as JSONL
    for line in _iter(Path(eng.artifacts) / "secrets_trufflehog.jsonl", limit=2000):
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        raw = str(row.get("Raw") or row.get("Secret") or "")
        detector = str(row.get("DetectorName") or row.get("DetectorType") or "trufflehog")
        key = f"{detector}:{raw[:40]}"
        if not raw or key in seen:
            continue
        seen.add(key)
        verified = bool(row.get("Verified"))
        out.append({"kind": "secret", "source": str(row.get("SourceMetadata", {}).get(
            "Data", {}).get("Filesystem", {}).get("file") or "filesystem"),
            "rule": detector + (" (verified)" if verified else ""),
            "value": redact(raw),
            "severity": "high" if verified else SEVERITY.get("trufflehog", "high"),
            "artifact": "secrets_trufflehog.jsonl"})
    return out


def secret_categories(rows: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        rule = str(row.get("rule") or "unknown").replace(" (verified)", "")
        counts[rule] = counts.get(rule, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


# -------------------------------------------------------------------------- parameters
def parse_params(eng) -> list[dict]:
    """Endpoints that carry parameters, grouped by host, with the parameter names."""
    rows: dict[str, dict] = {}

    def add(url: str, source: str, names: list[str] | None = None):
        url = url.strip()
        if not url:
            return
        host = re.sub(r"^[a-z]+://", "", url).split("/", 1)[0]
        entry = rows.setdefault(url, {"kind": "param", "url": url, "host": host,
                                      "names": [], "sources": []})
        if source not in entry["sources"]:
            entry["sources"].append(source)
        for name in names or re.findall(r"[?&]([A-Za-z0-9_\-\[\]]{1,40})=", url):
            if name not in entry["names"]:
                entry["names"].append(name)

    for name in PARAM_ARTIFACTS:
        for line in _iter(Path(eng.artifacts) / name, limit=8000):
            if "=" in line:
                add(line, name)

    # arjun's -oT output is JSON: {"url": [params...]}
    out = Path(eng.artifacts) / "arjun_params.txt"
    try:
        data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
        if isinstance(data, dict):
            for url, params in data.items():
                names = params if isinstance(params, list) else list(params or {})
                add(str(url), "arjun", [str(n) for n in names if isinstance(n, str)])
    except (OSError, json.JSONDecodeError):
        pass

    return sorted(rows.values(), key=lambda r: (-len(r["names"]), r["url"]))


def param_categories(rows: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["host"]] = counts.get(row["host"], 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1])[:40])


# ----------------------------------------------------------------------------- other
OTHER_ARTIFACTS = (
    ("dirs.txt", "Directories", "paths found by directory brute force"),
    ("vhosts.txt", "Virtual hosts", "hosts that answered on a Host header"),
    ("ports_open.txt", "Open ports", "host:port pairs from naabu"),
    ("nuclei.txt", "Template hits", "nuclei findings (leads, not findings)"),
    ("takeover_candidates.txt", "Dangling CNAMEs", "CNAMEs pointing at claimable providers"),
    ("urls_all.txt", "URLs", "everything the crawl and archives returned"),
    ("alive.txt", "Live hosts", "what answered HTTP"),
    ("whatweb.txt", "Fingerprints", "server, framework and CMS per host"),
)


def other_metadata(eng) -> list[dict]:
    """One row per artifact worth knowing about: phase, size, lines, age."""
    import time

    artifacts = Path(eng.artifacts)
    rows = []
    for name, label, note in OTHER_ARTIFACTS:
        path = artifacts / name
        if not path.is_file():
            continue
        try:
            stat = path.stat()
            with path.open("rb") as fh:
                lines = sum(1 for line in fh if line.strip())
            rows.append({"kind": "other", "artifact": name, "label": label, "note": note,
                         "lines": lines, "bytes": stat.st_size,
                         "phase": catalog.phase_for(name),
                         "relevant": bool(catalog.why(name)),
                         "why": catalog.why(name),
                         "age_s": int(time.time() - stat.st_mtime)})
        except OSError:
            continue
    return rows


def summary(eng) -> dict:
    secrets = parse_secrets(eng)
    params = parse_params(eng)
    other = other_metadata(eng)
    return {
        "secrets": secrets,
        "secret_categories": secret_categories(secrets),
        "params": params,
        "param_categories": param_categories(params),
        "other": other,
        "counts": {"secrets": len(secrets), "params": len(params), "other": len(other)},
    }


# ----------------------------------------------------------------------------- caching
# The overview strip and the Metadata chips must show the same numbers, and /api/state is
# polled every second: parse once per artifact change, not per request.
_CACHE: dict[str, tuple[tuple, dict]] = {}

CONSULTED = tuple(dict.fromkeys(
    [*SECRET_ARTIFACTS, *PARAM_ARTIFACTS, "arjun_params.txt"]
    + [name for name, _, _ in OTHER_ARTIFACTS]))


def _signature(eng) -> tuple:
    out = []
    for name in CONSULTED:
        path = Path(eng.artifacts) / name
        try:
            stat = path.stat()
            out.append((name, stat.st_size, int(stat.st_mtime)))
        except OSError:
            out.append((name, 0, 0))
    return tuple(out)


def summary_cached(eng) -> dict:
    """``summary(eng)`` memoised on the artifacts' size and mtime.

    A run rewrites these files constantly, so the key is the signature, not a timestamp:
    unchanged artifacts reuse the parsed rows, a new line anywhere re-parses.
    """
    key = str(getattr(eng, "root", eng))
    signature = _signature(eng)
    hit = _CACHE.get(key)
    if hit and hit[0] == signature:
        return hit[1]
    data = summary(eng)
    _CACHE[key] = (signature, data)
    return data


def counts_cached(eng) -> dict:
    """The counters the dashboard shows: one number per section, from the parsed rows."""
    data = summary_cached(eng)
    return {"params": len(data.get("params") or []),
            "secrets": len(data.get("secrets") or []),
            "other": len(data.get("other") or [])}
