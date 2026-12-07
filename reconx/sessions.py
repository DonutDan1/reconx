"""Authenticated scanning: one session per project.

A session is a cookie, a set of headers and an optional user agent, kept in the engagement
(``session.json``, mode 0600) and injected into every tool that can carry them: httpx,
katana, nuclei, feroxbuster, dirsearch, ffuf. Scope still applies — a session never makes
an out-of-scope host reachable, it only authenticates the requests that were already legal.

The value is **write-only** through the API: reads return a mask (``6f2a…c1d9``) plus the
header names, so an authenticated scan cannot be turned into a credential leak by opening
the dashboard in a shared window.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

SESSION_FILE = "session.json"


class SessionError(RuntimeError):
    pass


def path_for(eng) -> Path:
    return Path(eng.root) / SESSION_FILE


def mask(value: str) -> str:
    value = str(value or "")
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{value[-4:]} ({len(value)} chars)"


def parse_headers(value) -> list[str]:
    """``"Authorization: Bearer x"`` lines, or a list of them."""
    if isinstance(value, (list, tuple)):
        items = [str(item) for item in value]
    else:
        items = str(value or "").replace("\r", "").splitlines()
    out: list[str] = []
    for item in items:
        item = item.strip().rstrip(",")
        if not item:
            continue
        if ":" not in item:
            raise SessionError(f"header {item!r} is missing its colon (Name: value)")
        name = item.split(":", 1)[0].strip()
        if not name or " " in name:
            raise SessionError(f"header name {name!r} is not valid")
        if item not in out:
            out.append(item)
    return out


def load(eng) -> dict:
    try:
        data = json.loads(path_for(eng).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"cookies": "", "headers": [], "user_agent": "", "updated": 0.0}
    data.setdefault("cookies", "")
    data.setdefault("headers", [])
    data.setdefault("user_agent", "")
    data.setdefault("updated", 0.0)
    return data


def save(eng, *, cookies: str = "", headers=None, user_agent: str = "") -> dict:
    data = {
        "cookies": str(cookies or "").strip(),
        "headers": parse_headers(headers),
        "user_agent": str(user_agent or "").strip(),
        "updated": time.time(),
    }
    if not (data["cookies"] or data["headers"] or data["user_agent"]):
        clear(eng)
        return data
    target = path_for(eng)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(target)
    return data


def clear(eng) -> None:
    path_for(eng).unlink(missing_ok=True)


def active(eng) -> bool:
    data = load(eng)
    return bool(data["cookies"] or data["headers"] or data["user_agent"])


def for_display(eng) -> dict:
    """Everything the UI may see: names and masks, never values."""
    data = load(eng)
    return {
        "active": bool(data["cookies"] or data["headers"] or data["user_agent"]),
        "cookies": mask(data["cookies"]) if data["cookies"] else "",
        "headers": [f"{item.split(':', 1)[0].strip()}: {mask(item.split(':', 1)[1].strip())}"
                    for item in data["headers"]],
        "header_names": [item.split(":", 1)[0].strip() for item in data["headers"]],
        "user_agent": data["user_agent"] or "",
        "updated": data["updated"],
        "summary": summary(eng),
    }


def summary(eng) -> str:
    data = load(eng)
    bits = []
    if data["cookies"]:
        bits.append("cookie")
    if data["headers"]:
        bits.append(", ".join(item.split(":", 1)[0].strip() for item in data["headers"]))
    if data["user_agent"]:
        bits.append("user-agent")
    return ("authenticated: " + " · ".join(bits)) if bits else "no session (anonymous)"


def flags(eng) -> list[str]:
    """Arguments for tools that accept repeated ``-H`` (httpx, katana, nuclei, ffuf)."""
    data = load(eng)
    out: list[str] = []
    if data["cookies"]:
        out += ["-H", f"Cookie: {data['cookies']}"]
    for item in data["headers"]:
        out += ["-H", item]
    if data["user_agent"]:
        out += ["-H", f"User-Agent: {data['user_agent']}"]
    return out


def ferox_flags(eng) -> list[str]:
    data = load(eng)
    out: list[str] = []
    if data["cookies"]:
        out += ["-b", data["cookies"]]
    for item in data["headers"]:
        out += ["-H", item]
    if data["user_agent"]:
        out += ["-a", data["user_agent"]]
    return out


def dirsearch_flags(eng) -> list[str]:
    data = load(eng)
    out: list[str] = []
    for item in data["headers"]:
        out += ["--header", item]
    if data["cookies"]:
        out += ["--header", f"Cookie: {data['cookies']}"]
    if data["user_agent"]:
        out += ["--user-agent", data["user_agent"]]
    return out
