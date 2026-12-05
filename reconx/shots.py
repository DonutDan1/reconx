"""gowitness screenshots and their metadata, read straight out of the run's SQLite DB.

Phase 5 screenshots every live host with gowitness and writes `gowitness.sqlite` next to
the engagement. The Metadata view reads that file (read-only, never while a scan writes)
and the files on disk, and shows whichever is more complete — a DB row without a JPEG is
listed as a failed capture, a JPEG without a row still gets a card.
"""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

IMAGE_SUFFIXES = (".jpeg", ".jpg", ".png", ".webp")


def _db_path(eng) -> Path:
    return Path(eng.root) / "gowitness.sqlite"


def _rows(eng) -> tuple[list[dict], dict[int, list[str]]]:
    """Rows from gowitness's `results` table plus their technologies."""
    path = _db_path(eng)
    if not path.is_file():
        return [], {}
    try:
        # immutable=1 keeps this read-only even if a scan is appending
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3)
    except sqlite3.Error:
        return [], {}
    rows: list[dict] = []
    tech: dict[int, list[str]] = {}
    try:
        db.row_factory = sqlite3.Row
        for row in db.execute(
                "select id, url, final_url, response_code, title, protocol, "
                "content_length, filename, failed, failed_reason, probed_at "
                "from results order by id desc"):
            rows.append(dict(row))
        try:
            for row in db.execute("select result_id, value from technologies"):
                tech.setdefault(int(row["result_id"]), []).append(str(row["value"]))
        except sqlite3.Error:
            pass
    except sqlite3.Error:
        return [], {}
    finally:
        db.close()
    return rows, tech


def _url_from_filename(name: str) -> str:
    """gowitness names files after the target: ``https---admin.example.com-8443.jpeg``.

    The encoding is ``<scheme>---<host>-<port>`` (the scheme's ``://`` and the port's
    ``:`` both become dashes), so decode those two positions and leave the rest alone.
    """
    stem = re.sub(r"\.(jpe?g|png|webp)$", "", name, flags=re.I)
    match = re.match(r"^(https?)---(.+)$", stem, re.I)
    if not match:
        return stem
    scheme, rest = match.group(1).lower(), match.group(2)
    host = re.sub(r"-(\d{1,5})$", r":\1", rest)
    return f"{scheme}://{host}"


def list_shots(eng) -> list[dict]:
    """Every capture, newest first, DB rows and loose files merged on filename."""
    root = Path(eng.screenshots)
    files = {}
    if root.is_dir():
        for path in root.rglob("*"):
            if path.is_file() and path.suffix.lower() in IMAGE_SUFFIXES:
                files[path.name] = path

    rows, tech = _rows(eng)
    shots: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        filename = str(row.get("filename") or "")
        path = files.get(filename)
        seen.add(filename)
        shots.append({
            "name": filename,
            "url": row.get("url") or "",
            "final_url": row.get("final_url") or "",
            "status": row.get("response_code"),
            "title": row.get("title") or "",
            "protocol": row.get("protocol") or "",
            "bytes": path.stat().st_size if path else (row.get("content_length") or 0),
            "tech": sorted(set(tech.get(int(row["id"]), [])))[:8],
            "probed_at": str(row.get("probed_at") or ""),
            "failed": bool(row.get("failed")),
            "failed_reason": row.get("failed_reason") or "",
            "image": bool(path),
        })
    for name, path in files.items():
        if name in seen:
            continue
        shots.append({
            "name": name, "url": _url_from_filename(name), "final_url": "",
            "status": None, "title": "", "protocol": "",
            "bytes": path.stat().st_size, "tech": [], "probed_at": "",
            "failed": False, "failed_reason": "", "image": True,
        })
    shots.sort(key=lambda s: (s["failed"], s["url"]))
    return shots


def shot_path(eng, name: str) -> Path | None:
    """Resolve one screenshot inside the engagement, refusing anything outside it."""
    base = Path(eng.screenshots).resolve()
    clean = (name or "").strip()
    if not clean or "/" in clean or "\\" in clean or clean.startswith("."):
        return None
    if not clean.lower().endswith(IMAGE_SUFFIXES):
        return None
    candidate = (base / clean).resolve()
    if base != candidate.parent and base not in candidate.parents:
        return None
    return candidate if candidate.is_file() else None


def content_type(path: Path) -> str:
    """Sniff the real image type: gowitness can write PNG bytes to a .jpeg name."""
    try:
        head = path.open("rb").read(12)
    except OSError:
        return "application/octet-stream"
    if head.startswith(b"\x89PNG"):
        return "image/png"
    if head.startswith(b"\xff\xd8"):
        return "image/jpeg"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"GIF8"):
        return "image/gif"
    return "application/octet-stream"


def summary(eng) -> dict:
    shots = list_shots(eng)
    return {
        "shots": shots,
        "total": len(shots),
        "captured": sum(1 for s in shots if s["image"]),
        "failed": sum(1 for s in shots if s["failed"]),
        "directory": str(eng.screenshots),
        "db": _db_path(eng).is_file(),
    }
