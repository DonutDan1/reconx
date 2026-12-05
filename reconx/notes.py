"""Markdown notes — the research notebook behind a bug-bounty project.

Notes live next to the engagement as plain ``.md`` files with a small YAML-style front
matter block, so they are readable in Obsidian, greppable with ripgrep and diffable in git.
Nothing here imports a third-party renderer: the Markdown → HTML step is a small, strict
subset that escapes first and only then adds tags, and every link passes a scheme check.
"""
from __future__ import annotations

import html
import re
import time
from pathlib import Path

NOTE_DIR = "notes"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MAX_BODY = 512 * 1024          # 512 KiB per note: plenty for a report, bounded for the host
MAX_NOTES = 500

TEMPLATES: dict[str, str] = {
    "blank": "",
    "recon": """# Recon log

## Scope
- target:
- in scope:
- out of scope:

## What I know
-

## Next step
- [ ]
""",
    "hypothesis": """# Hypothesis

**What I think:** 

**Why it might be true:**

## How to test
1.
2.

## Result

- [ ] confirmed
- [ ] not exploitable

## Evidence
```
```
""",
    "finding": """# Finding — <title>

- **Asset:**
- **Parameter / endpoint:**
- **Class:** 
- **Severity (CVSS):**

## Summary

## Steps to reproduce
1.

## Impact

## Evidence

```http
```

## Remediation

## References
""",
    "report": """# Report draft

## Title

## Summary

## Affected assets

## Proof of concept

## Impact

## Remediation

## Timeline
- discovered:
- reported:
- triaged:
- fixed:
""",
}


# ------------------------------------------------------------------ front matter
def _parse(text: str) -> tuple[dict, str]:
    meta: dict = {}
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            block = text[4:end]
            for line in block.splitlines():
                key, _, value = line.partition(":")
                key = key.strip().lower()
                value = value.strip()
                if not key:
                    continue
                if key == "tags":
                    meta[key] = [t.strip() for t in value.strip("[]").split(",") if t.strip()]
                else:
                    meta[key] = value
            return meta, text[end + 5:]
    return meta, text


def _dump(meta: dict, body: str) -> str:
    tags = ", ".join(meta.get("tags") or [])
    head = [
        "---",
        f"id: {meta['id']}",
        f"title: {meta.get('title', '')}",
        f"tags: [{tags}]",
        f"created: {meta.get('created', '')}",
        f"updated: {meta.get('updated', '')}",
        f"phase: {meta.get('phase', '')}",
        f"host: {meta.get('host', '')}",
        "---",
    ]
    return "\n".join(head) + "\n" + body


def _iso(stamp: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp))


def _dir(eng) -> Path:
    path = Path(eng.root) / NOTE_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def _path(eng, note_id: str) -> Path:
    if not ID_RE.match(note_id or ""):
        raise ValueError(f"invalid note id {note_id!r}")
    return _dir(eng) / f"{note_id}.md"


def slug(title: str, fallback: str = "note") -> str:
    text = re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")[:48]
    return text or fallback


def new_id(eng, title: str = "") -> str:
    base = slug(title)
    existing = {p.stem for p in _dir(eng).glob("*.md")}
    if base not in existing:
        return base
    n = 2
    while f"{base}-{n}" in existing:
        n += 1
    return f"{base}-{n}"


def list_notes(eng) -> list[dict]:
    """Summaries for the sidebar, newest first. Never raises on a half-written file."""
    rows = []
    for path in _dir(eng).glob("*.md"):
        try:
            meta, body = _parse(path.read_text(encoding="utf-8", errors="replace"))
            stat = path.stat()
        except OSError:
            continue
        preview = " ".join(line.strip() for line in body.splitlines() if line.strip())[:160]
        rows.append({
            "id": path.stem,
            "title": meta.get("title") or path.stem,
            "tags": meta.get("tags") or [],
            "phase": meta.get("phase") or "",
            "host": meta.get("host") or "",
            "updated": meta.get("updated") or _iso(stat.st_mtime),
            "mtime": stat.st_mtime,
            "bytes": stat.st_size,
            "preview": preview,
        })
    rows.sort(key=lambda r: r["mtime"], reverse=True)
    return rows


def read(eng, note_id: str) -> dict:
    path = _path(eng, note_id)
    if not path.exists():
        raise FileNotFoundError(note_id)
    meta, body = _parse(path.read_text(encoding="utf-8", errors="replace"))
    total = path.stat().st_size
    return {
        "id": note_id,
        "title": meta.get("title") or note_id,
        "tags": meta.get("tags") or [],
        "phase": meta.get("phase") or "",
        "host": meta.get("host") or "",
        "created": meta.get("created") or "",
        "updated": meta.get("updated") or _iso(path.stat().st_mtime),
        "body": body,
        "bytes": total,
        "limit": MAX_BODY,
    }


def save(eng, note_id: str | None, body: str, *, title: str | None = None,
         tags: list[str] | None = None, phase: str = "", host: str = "",
         template: str = "") -> dict:
    body = (body or "").replace("\r\n", "\n")
    if len(body.encode("utf-8")) > MAX_BODY:
        raise ValueError(f"note is larger than {MAX_BODY // 1024} KiB")
    if not note_id:
        if len(list(_dir(eng).glob("*.md"))) >= MAX_NOTES:
            raise ValueError(f"too many notes (limit {MAX_NOTES})")
        seed = title or (body.splitlines() or [""])[0].lstrip("# ").strip()
        note_id = new_id(eng, seed)
    path = _path(eng, note_id)

    prev_meta: dict = {}
    prev_body = ""
    if path.exists():
        prev_meta, prev_body = _parse(path.read_text(encoding="utf-8", errors="replace"))
    elif template:
        seed_body = TEMPLATES.get(template, "")
        prev_body = seed_body
        body = body if body else seed_body

    now = _iso(time.time())
    meta = {
        "id": note_id,
        "title": (title if title is not None else prev_meta.get("title") or "").strip(),
        "tags": tags if tags is not None else (prev_meta.get("tags") or []),
        "created": prev_meta.get("created") or now,
        "updated": now,
        "phase": phase or prev_meta.get("phase") or "",
        "host": host or prev_meta.get("host") or "",
    }
    if not meta["title"]:
        for line in body.splitlines():
            if line.startswith("#"):
                meta["title"] = line.lstrip("# ").strip()[:120]
                break
    if not meta["title"]:
        meta["title"] = note_id

    tmp = path.with_suffix(".md.tmp")
    tmp.write_text(_dump(meta, body if body or not prev_body else prev_body), encoding="utf-8")
    tmp.replace(path)
    return read(eng, note_id)


def delete(eng, note_id: str) -> bool:
    path = _path(eng, note_id)
    if not path.exists():
        return False
    path.unlink()
    return True


def ensure_example(eng) -> None:
    """Give a brand-new project one note so the view explains itself."""
    if any(_dir(eng).glob("*.md")):
        return
    save(eng, "welcome",
         "# Welcome\n\nThis is your Markdown notebook: recon notes, hypotheses, findings and "
         "report drafts, kept next to the project.\n\n"
         "- [ ] pick a template with **New note**\n"
         "- [ ] link a phase from the Workflow view\n\n"
         "Notes are plain `.md` files — export them any time.\n",
         title="Welcome", tags=["meta"])


# ------------------------------------------------------------------ markdown
_URL_SAFE = re.compile(r"^(https?://|mailto:|#|/|\.{0,2}/)", re.I)


def _safe_url(url: str) -> str:
    url = (url or "").strip()
    if not url or not _URL_SAFE.match(url):
        return ""
    if url.lower().startswith(("javascript:", "data:", "vbscript:")):
        return ""
    return url


def _inline(text: str) -> str:
    """Escape, then re-add the inline syntax. Code first, links before autolinks.

    Anything that is not plain http(s)/mailto/relative becomes non-clickable: a note is
    the one place in this tool where arbitrary text is rendered as HTML, so the renderer
    never trusts a URL scheme.
    """
    out = []
    for chunk in re.split(r"(`[^`]+`)", text):
        if chunk.startswith("`") and chunk.endswith("`") and len(chunk) > 2:
            out.append(f"<code>{html.escape(chunk[1:-1])}</code>")
            continue

        esc = html.escape(chunk, quote=False)

        def _anchor(label: str, url: str, image: bool = False) -> str:
            safe = _safe_url(url)
            if not safe:
                return f'<span class="md-blocked" title="unsafe link removed">{label}</span>'
            href = html.escape(safe, quote=True)
            if image:
                return f'<img alt="{label}" src="{href}">'
            return (f'<a href="{href}" rel="noreferrer noopener" target="_blank">{label}</a>')

        esc = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)",
                     lambda m: _anchor(m.group(1), m.group(2), image=True), esc)
        esc = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",
                     lambda m: _anchor(m.group(1), m.group(2)), esc)
        # bare URLs, but never the ones already sitting inside an href we just wrote
        esc = re.sub(r'(?<!["\'=/>])(https?://[^\s<"]+)',
                     lambda m: _anchor(m.group(1), m.group(1)), esc)
        esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
        esc = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", esc)
        esc = re.sub(r"~~([^~]+)~~", r"<del>\1</del>", esc)
        esc = re.sub(r"(?<![\w_])_([^_\n]+)_(?![\w_])", r"<em>\1</em>", esc)
        out.append(esc)
    return "".join(out)


def render(md: str) -> str:
    """Markdown → HTML. Strict subset, honouring the same rules as the editor preview."""
    lines = (md or "").replace("\r\n", "\n").split("\n")
    out: list[str] = []
    para: list[str] = []
    list_kind = ""
    in_code = False
    code: list[str] = []
    quote: list[str] = []

    def flush_para():
        nonlocal para
        if para:
            out.append("<p>" + "<br>".join(_inline(l) for l in para) + "</p>")
            para = []

    def flush_list():
        nonlocal list_kind
        if list_kind:
            out.append(f"</{list_kind}>")
            list_kind = ""

    def flush_quote():
        nonlocal quote
        if quote:
            out.append("<blockquote>" + "<br>".join(_inline(l) for l in quote) + "</blockquote>")
            quote = []

    for raw in lines:
        line = raw.rstrip()

        if line.startswith("```"):
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code)) + "</code></pre>")
                code, in_code = [], False
            else:
                flush_para(); flush_list(); flush_quote()
                in_code = True
                code = []
            continue
        if in_code:
            code.append(raw)
            continue

        if not line.strip():
            flush_para(); flush_list(); flush_quote()
            continue

        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            flush_para(); flush_list(); flush_quote()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            continue

        if re.match(r"^(---+|\*\*\*+|___+)$", line.strip()):
            flush_para(); flush_list(); flush_quote()
            out.append("<hr>")
            continue

        if line.lstrip().startswith(">"):
            flush_para(); flush_list()
            quote.append(line.lstrip()[1:].lstrip())
            continue
        flush_quote()

        task = re.match(r"^\s*[-*+]\s+\[([ xX])\]\s+(.*)$", line)
        if task:
            flush_para()
            if list_kind != "ul":
                flush_list()
                out.append('<ul class="md-tasks">')
                list_kind = "ul"
            done = " checked" if task.group(1).lower() == "x" else ""
            out.append(f'<li><input type="checkbox" disabled{done}> {_inline(task.group(2))}</li>')
            continue

        bullet = re.match(r"^\s*[-*+]\s+(.*)$", line)
        if bullet:
            flush_para()
            if list_kind != "ul":
                flush_list()
                out.append("<ul>")
                list_kind = "ul"
            out.append(f"<li>{_inline(bullet.group(1))}</li>")
            continue

        numbered = re.match(r"^\s*(\d+)[.)]\s+(.*)$", line)
        if numbered:
            flush_para()
            if list_kind != "ol":
                flush_list()
                out.append("<ol>")
                list_kind = "ol"
            out.append(f"<li>{_inline(numbered.group(2))}</li>")
            continue

        flush_list()
        para.append(line)

    if in_code:
        out.append("<pre><code>" + html.escape("\n".join(code)) + "</code></pre>")
    flush_para(); flush_list(); flush_quote()
    return "\n".join(out)
