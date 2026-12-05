"""What the Discord bot says: embeds built from a run, with no network in sight.

Everything here is a pure function of reconx's own data structures, so the wording can be
tested without a token, a gateway or a live target — and so the bot and the dashboard
(which shows the same fields) cannot drift apart in what they claim.
"""
from __future__ import annotations

import re
from pathlib import Path

# Discord limits: embed title 256, description 4096, field name 256, field value 1024.
MAX_TITLE = 256
MAX_VALUE = 1024
MAX_FIELDS = 25

COLOURS = {
    "done": 0x2ECC71,
    "failed": 0xE74C3C,
    "skipped": 0x95A5A6,
    "cancelled": 0xE67E22,
    "interrupted": 0xE67E22,
    "running": 0x3498DB,
}


def clip(text: str, limit: int = MAX_VALUE) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def parse_target(raw: str) -> tuple[str, list[str]]:
    """Turn what a human typed into ``(domain, extra_scope)``.

    ``*.acme.com``, ``acme.com``, ``https://www.acme.com/`` and ``10.0.0.0/24`` are all
    accepted; anything with a path or a scheme is reduced to its host.
    """
    text = (raw or "").strip().strip("`").strip()
    if not text:
        raise ValueError("no target given")
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text, flags=re.I)
    is_cidr = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", text))
    if not is_cidr:
        text = text.split("/", 1)[0]
    text = text.split("?", 1)[0].split("@")[-1]
    if ":" in text and not re.match(r"^\d+\.\d+\.\d+\.\d+$", text):
        text = text.rsplit(":", 1)[0]          # drop a port
    extra: list[str] = []
    if text.startswith("*."):
        extra.append(text)
        text = text[2:]
    if text.startswith("."):
        text = text[1:]
    if not re.match(r"^[A-Za-z0-9_.:/-]+$", text):
        raise ValueError(f"that does not look like a domain or subnet: {raw!r}")
    if not re.match(r"^(\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?|[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)$",
                    text):
        raise ValueError(f"that does not look like a domain or subnet: {raw!r}")
    return text.lower(), extra


def tool_line(states: dict) -> str:
    """``subfinder ✔ · chaos ✖ · amass ⏱`` — the state of every tool the phase ran."""
    if not states:
        return "—"
    marks = {"ok": "✔", "empty": "·", "failed": "✖", "timeout": "⏱", "killed": "⚠",
             "skipped": "–", "stopped": "■", "needs-key": "🔑", "nofetch": "·"}
    parts = [f"{name} {marks.get(str(state), '?')}" for name, state in states.items()]
    return clip(" · ".join(sorted(parts)))


def artifact_lines(names: list[str], eng, limit: int = 8) -> str:
    """``alive.txt (312) · dirs.txt (1,204)`` from the files a phase produced."""
    rows = []
    for name in names[:limit]:
        path = Path(eng.artifacts) / name
        try:
            if path.is_dir():
                count = sum(1 for p in path.rglob("*") if p.is_file())
                rows.append(f"{name}/ ({count})")
                continue
            with path.open("rb") as fh:
                count = sum(1 for _ in fh)
            rows.append(f"{name} ({count:,})")
        except OSError:
            rows.append(name)
    more = f" · +{len(names) - limit} more" if len(names) > limit else ""
    return clip(" · ".join(rows) + more) if rows else "—"


def phase_embed(result: dict, eng, *, requestor: str = "") -> dict:
    """The message posted when one phase finishes."""
    status = str(result.get("status") or "done")
    number = result.get("phase")
    name = str(result.get("name") or "")
    if not name:
        from . import phases as phases_mod
        name = (phases_mod.PHASES.get(int(number or 0)) or {}).get("name", f"Phase {number}")
    title = name if name.lower().startswith("phase") else f"Phase {number} — {name}"
    fields = [
        {"name": "Results", "value": clip(f"{int(result.get('count') or 0):,}"), "inline": True},
        {"name": "Time", "value": clip(f"{result.get('elapsed_s') or 0}s"), "inline": True},
        {"name": "Artifacts", "value": artifact_lines(result.get("artifacts") or [], eng),
         "inline": False},
        {"name": "Tools", "value": tool_line(result.get("tool_states") or {}), "inline": False},
    ]
    notes = [str(n) for n in (result.get("notes") or []) if str(n).strip()]
    if notes:
        fields.append({"name": "Notes", "value": clip("\n".join(f"• {n}" for n in notes[:6])),
                       "inline": False})
    failures = result.get("tool_failures") or []
    if failures:
        rows = [f"• {f.get('tool')}: {f.get('state')} — {f.get('reason', '')}".strip()
                for f in failures[:6]]
        fields.append({"name": "Problems", "value": clip("\n".join(rows)), "inline": False})
    missing = result.get("not_attempted") or []
    if missing:
        fields.append({"name": "Not attempted", "value": clip(", ".join(missing)),
                       "inline": False})
    embed = {
        "title": clip(title, MAX_TITLE),
        "color": COLOURS.get(status, 0x95A5A6),
        "fields": fields[:MAX_FIELDS],
        "footer": {"text": clip(f"{eng.name} · {eng.domain} · {status}"
                               + (f" · @{requestor}" if requestor else ""))},
    }
    return embed


def run_embed(report: dict, eng, *, requestor: str = "") -> dict:
    """The closing message: what the whole run produced."""
    results = report.get("results") or []
    counts = report.get("tools") or {}
    lines = []
    for row in results[:16]:
        mark = {"done": "✔", "failed": "✖", "skipped": "–", "cancelled": "■"}.get(
            str(row.get("status")), "·")
        lines.append(f"{mark} phase {row.get('phase')}: {int(row.get('count') or 0):,} "
                     f"({row.get('elapsed_s') or 0}s)")
    tool_bits = [f"{counts.get(k)} {k}" for k in
                 ("ok", "failed", "timeout", "skipped", "empty") if counts.get(k)]
    return {
        "title": clip(f"Run finished — {eng.domain}", MAX_TITLE),
        "color": 0x2ECC71 if all(str(r.get("status")) == "done" for r in results) else 0xE67E22,
        "description": clip("\n".join(lines) or "no phases ran"),
        "fields": [
            {"name": "Tools", "value": clip(" · ".join(tool_bits) or "—"), "inline": False},
            {"name": "Project", "value": clip(f"{eng.name} · {eng.root}"), "inline": False},
        ][:MAX_FIELDS],
        "footer": {"text": clip(f"{report.get('elapsed_s') or 0}s total"
                               + (f" · @{requestor}" if requestor else ""))},
    }


def help_embed() -> dict:
    return {
        "title": "reconx bot",
        "description": (
            "**/hunt <target>** — start a run (domain, `*.domain`, URL or CIDR)\n"
            "**/status** — is anything running, and what did the last run produce\n"
            "**/stop** — stop the run in flight\n"
            "**/phases** — the phase map, with the last status of each\n"
            "**/artifacts <name>** — head and line count of one artifact\n"
            "**/scope add <entry>** — extend the current project's scope"
        ),
        "color": 0x3498DB,
        "footer": {"text": "reconx · scope is enforced in code, not by the model"},
    }


def status_embed(engine_state: dict) -> dict:
    busy = bool(engine_state.get("busy"))
    current = engine_state.get("current") or {}
    lines = []
    if busy:
        what = current.get("tool") or f"phase {(current.get('phases') or ['?'])[0]}"
        lines.append(f"**running** {what} on {current.get('domain', '')}")
        lines.append(f"profile {current.get('profile')} · started "
                     f"{int((engine_state.get('started_ago') or 0))}s ago")
    else:
        lines.append("**idle** — nothing is running")
    last = engine_state.get("last") or {}
    for row in (last.get("results") or [])[:8]:
        lines.append(f"· phase {row.get('phase')}: {row.get('status')} "
                     f"({int(row.get('count') or 0):,})")
    return {"title": "reconx status", "description": clip("\n".join(lines) or "—"),
            "color": 0x3498DB if busy else 0x95A5A6}
