"""Exclusion patterns: the words and subdomains a run should ignore.

Wildcards on both sides: ``*.dev.example.com`` excludes a subtree, ``test*`` excludes every
host whose label starts with test, ``*-staging-*`` catches the middle. Patterns live in the
engagement (``filters.txt``) so every phase applies the same list, and the UI shows what a
pattern would hide before it is saved.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

FILTER_FILE = "filters.txt"
MAX_PATTERNS = 200


def normalise_pattern(pattern: str) -> str:
    """``*.dev.example.com`` / ``dev.*`` / ``test*`` / ``example.com/admin`` alike."""
    text = (pattern or "").strip().strip("\"'`").lower()
    text = text.replace(",", " ").strip()
    return text


def parse(text) -> list[str]:
    """Patterns from a text blob: one per line, or comma/space separated."""
    if isinstance(text, (list, tuple)):
        items = [str(item) for item in text]
    else:
        items = re.split(r"[\n,]+", str(text or ""))
    out: list[str] = []
    for item in items:
        for part in item.split():
            pattern = normalise_pattern(part)
            if pattern and not pattern.startswith("#") and pattern not in out:
                out.append(pattern)
    return out[:MAX_PATTERNS]


def load(path: Path) -> list[str]:
    try:
        return parse(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []


def save(path: Path, patterns: list[str]) -> list[str]:
    clean = parse(patterns)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(clean) + ("\n" if clean else ""), encoding="utf-8")
    return clean


def matches(value: str, patterns: list[str]) -> str:
    """Return the pattern that hides ``value``, or ``""``.

    Matching is done on the bare host, the full URL and the path, so a pattern can be
    about a host (``*.dev.example.com``) or a path (``*/admin/*``).
    """
    if not patterns or not value:
        return ""
    from . import sanitize

    text = str(value).strip().lower()
    host = sanitize.host_of(text)
    candidates = {text, host, text.split("://", 1)[0] if "://" in text else ""}
    if "://" in text:
        candidates.add(text.split("://", 1)[1])
    for pattern in patterns:
        needle = pattern[2:] if pattern.startswith("*.") else pattern
        for candidate in candidates:
            if not candidate:
                continue
            if fnmatch.fnmatch(candidate, pattern) or fnmatch.fnmatch(candidate, needle):
                return pattern
            if pattern.startswith("*.") and (candidate == needle
                                             or candidate.endswith("." + needle)):
                return pattern
    return ""


def filter_lines(lines, patterns: list[str]) -> tuple[list[str], list[str]]:
    """Split into (kept, dropped) — the dropped ones keep their pattern for the report."""
    kept: list[str] = []
    dropped: list[str] = []
    for line in lines:
        if matches(line, patterns):
            dropped.append(line)
        else:
            kept.append(line)
    return kept, dropped


def summary(patterns: list[str]) -> str:
    if not patterns:
        return "no exclusions"
    return f"{len(patterns)} exclusion pattern(s): " + ", ".join(patterns[:6]) + (
        "…" if len(patterns) > 6 else "")
