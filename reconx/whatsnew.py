"""Patch notes as data: the file, parsed into releases the CLI and the dashboard share.

`reconx whatsnew` prints what this returns, and the version badge in the dashboard opens
the same thing in a panel. One parser, so the two can never tell you different stories.
"""
from __future__ import annotations

import re
from pathlib import Path


def path(root: Path | None = None) -> Path:
    """Where PATCHNOTES.md lives: next to the package, or the repo root in a checkout."""
    base = Path(root) if root else Path(__file__).resolve().parent.parent
    return base / "PATCHNOTES.md"


def read(root: Path | None = None) -> str:
    try:
        return path(root).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def sections(text: str) -> list[dict]:
    """``[{"version": "0.39.0", "title": "...", "body": "..."}]``, newest first."""
    out: list[dict] = []
    for match in re.finditer(r"(?ms)^## (\d[^\n]*)\n(.*?)(?=^## \d|\Z)", text or ""):
        heading = match.group(1).strip()
        version, _, title = heading.partition(" — ")
        out.append({"version": version.strip(), "title": title.strip(),
                    "heading": heading, "body": match.group(2).strip()})
    return out


def latest(count: int = 1, root: Path | None = None) -> list[dict]:
    return sections(read(root))[: max(1, int(count))]


def intro(root: Path | None = None) -> str:
    """The part before the first release: what the file is and how to update."""
    text = read(root)
    head, sep, _ = text.partition("\n---\n")
    head = head.strip() if sep else ""
    # drop the file's own H1: the panel already says "What's new"
    return "\n".join(line for line in head.splitlines() if not line.startswith("# ")).strip()


def render_markdown(text: str) -> str:
    """A small markdown subset as HTML — headings, bullets, bold, code, links.

    Deliberately not a full parser: the notes are ours, and escaping first means a note
    that quotes a payload cannot inject anything into the panel.
    """
    from html import escape

    def inline(value: str) -> str:
        value = escape(value)
        value = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", value)
        value = re.sub(r"`([^`]+)`", r"<code>\1</code>", value)
        return value

    out: list[str] = []
    in_list = False
    in_code = False
    para: list[str] = []

    def flush_para():
        if para:
            out.append(f"<p>{inline(' '.join(para))}</p>")
            para.clear()

    def close_list():
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if line.startswith("```"):
            if in_code:
                out.append("</pre>")
            else:
                out.append("<pre>")
            in_code = not in_code
            continue
        if in_code:
            out.append(escape(line))
            continue
        if not line.strip():
            flush_para(); close_list()
            continue
        if line.startswith("# "):
            flush_para(); close_list()          # the file's own title is the panel's title
            continue
        if line.startswith("### "):
            flush_para(); close_list()
            out.append(f"<h4>{inline(line[4:])}</h4>")
            continue
        if line.startswith("## "):
            flush_para(); close_list()
            out.append(f"<h3>{inline(line[3:])}</h3>")
            continue
        if re.match(r"^\s*[-*] ", line):
            flush_para()
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{inline(re.sub(r'^[ \t]*[-*] ', '', line))}</li>")
            continue
        # a wrapped bullet line continues the item above it, it does not start a paragraph
        if in_list and line[:1] in (" ", "\t") and out and out[-1].endswith("</li>"):
            out[-1] = out[-1][:-5] + " " + inline(line.strip()) + "</li>"
            continue
        close_list()
        para.append(line.strip())           # wrapped source lines are one paragraph
    flush_para()
    close_list()
    if in_code:
        out.append("</pre>")
    return "\n".join(out)
