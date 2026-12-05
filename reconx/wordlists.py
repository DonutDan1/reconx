"""Wordlist resolution.

Order: ``$RECONX_WORDLIST_DIR`` -> ``./wordlists`` -> ``$RECONX_HOME/wordlists``
-> the user's SecLists tree -> the wordlists bundled with the bug-bounty skill ->
the small lists shipped inside this package. A missing list degrades the phase
instead of aborting it, and every resolution is reported by ``reconx wordlists``.
"""

from __future__ import annotations

import os
from pathlib import Path

# What each phase asks for, and the names it will accept.
ALIASES: dict[str, list[str]] = {
    "dns": [
        "subdomains-top5k.txt", "subdomains-top20k.txt",
        "subdomains-top1million-5000.txt", "subdomains-top1million-110000.txt",
        "bitquark-subdomains-top100000.txt", "dns-Jhaddix.txt", "subdomains.txt",
    ],
    "web": [
        "common.txt", "raft-medium-directories.txt", "raft-large-directories.txt",
        "directory-list-2.3-medium.txt", "raft-small-directories.txt",
    ],
    "params": ["burp-parameter-names.txt", "parameters.txt"],
    "perms": ["permutations.txt"],
}

# SecLists-relative paths (used when the tree exists but find() is not wanted).
SECLISTS = {
    "subdomains-top5k.txt": "Discovery/DNS/subdomains-top1million-5000.txt",
    "subdomains-top20k.txt": "Discovery/DNS/subdomains-top1million-20000.txt",
    "subdomains-top1million-5000.txt": "Discovery/DNS/subdomains-top1million-5000.txt",
    "subdomains-top1million-110000.txt": "Discovery/DNS/subdomains-top1million-110000.txt",
    "bitquark-subdomains-top100000.txt": "Discovery/DNS/bitquark-subdomains-top100000.txt",
    "dns-Jhaddix.txt": "Discovery/DNS/dns-Jhaddix.txt",
    "common.txt": "Discovery/Web-Content/common.txt",
    "raft-medium-directories.txt": "Discovery/Web-Content/raft-medium-directories.txt",
    "raft-large-directories.txt": "Discovery/Web-Content/raft-large-directories.txt",
    "directory-list-2.3-medium.txt": "Discovery/Web-Content/directory-list-2.3-medium.txt",
    "burp-parameter-names.txt": "Discovery/Web-Content/burp-parameter-names.txt",
}

SKILL_WORDLISTS = Path.home() / ".hermes" / "skills" / "bug-bounty" / "assets" / "wordlists"
BUNDLED = Path(__file__).parent / "assets" / "wordlists"
_cache: dict[str, Path | None] = {}


def search_roots() -> list[Path]:
    roots: list[Path] = []
    for env in ("RECONX_WORDLIST_DIR",):
        value = os.environ.get(env)
        if value:
            roots.append(Path(value))
    roots += [Path.cwd() / "wordlists"]
    home = os.environ.get("RECONX_HOME")
    if home:
        roots.append(Path(home) / "wordlists")
    roots.append(Path.home() / ".local" / "share" / "reconx" / "wordlists")
    # Debian/Ubuntu, Arch (seclists package), Kali, and hand-rolled clones.
    for base in ("/usr/share/wordlists/seclists", "/usr/share/seclists",
                 "/opt/seclists", str(Path.home() / "seclists"),
                 str(Path.home() / "tools" / "SecLists"),
                 "/usr/share/wordlists"):
        if Path(base).is_dir():
            roots.append(Path(base) / "Discovery")
            roots.append(Path(base))
    if SKILL_WORDLISTS.is_dir():
        roots.append(SKILL_WORDLISTS)
        roots += [p for p in SKILL_WORDLISTS.iterdir() if p.is_dir()]
    if BUNDLED.is_dir():
        roots.append(BUNDLED)
        roots += [p for p in BUNDLED.iterdir() if p.is_dir()]
    seen, out = set(), []
    for root in roots:
        if root and root.is_dir() and str(root) not in seen:
            seen.add(str(root))
            out.append(root)
    return out


def resolve(kind: str, preferred: str | None = None) -> Path | None:
    """Find a usable wordlist for ``kind`` (dns|web|params|perms).

    An explicit choice from Settings wins over everything: the user picked that file,
    and silently substituting a different one would make their selection look broken.
    """
    if not preferred:
        from . import settings as settings_mod

        chosen = settings_mod.load().wordlist_overrides().get(kind)
        if chosen:
            path = Path(chosen).expanduser()
            if path.is_file() and path.stat().st_size > 0:
                return path
            # chosen file vanished: fall through to discovery rather than crash a phase

    key = f"{kind}:{preferred or ''}"
    if key in _cache:
        return _cache[key]

    names = ([preferred] if preferred else []) + ALIASES.get(kind, [])
    for name in names:
        if not name:
            continue
        for root in search_roots():
            direct = root / name
            if direct.is_file() and direct.stat().st_size > 0:
                _cache[key] = direct
                return direct
            rel = SECLISTS.get(name)
            if rel:
                candidate = root / rel
                if candidate.is_file():
                    _cache[key] = candidate
                    return candidate
            nested = root / "Discovery" / "DNS" / name
            if nested.is_file():
                _cache[key] = nested
                return nested
            nested = root / "Discovery" / "Web-Content" / name
            if nested.is_file():
                _cache[key] = nested
                return nested
    _cache[key] = None
    return None


def report() -> list[dict]:
    out = []
    for kind, names in ALIASES.items():
        path = resolve(kind)
        out.append({
            "kind": kind,
            "resolved": str(path) if path else None,
            "bytes": path.stat().st_size if path else 0,
            "lines": _line_count(path) if path else 0,
            "searched": [str(r) for r in search_roots()],
            "accepted_names": names,
        })
    return out


def _line_count(path: Path) -> int:
    try:
        with open(path, "rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def resolvers_file() -> Path | None:
    """Public resolver list for puredns/massdns."""
    for candidate in (
        Path(os.environ.get("RECONX_RESOLVERS", "")) if os.environ.get("RECONX_RESOLVERS") else None,
        Path.cwd() / "resolvers.txt",
        Path.home() / ".local" / "share" / "reconx" / "resolvers.txt",
        Path.home() / "tools/resolvers.txt",
    ):
        if candidate and candidate.is_file() and candidate.stat().st_size > 0:
            return candidate
    return None


def seed_resolvers(timeout: int = 20) -> Path | None:
    """Fetch a resolver list once, best-effort. Never fatal."""
    target = Path.home() / ".local" / "share" / "reconx" / "resolvers.txt"
    if target.is_file() and target.stat().st_size > 1024:
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    import subprocess

    url = "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt"
    try:
        proc = subprocess.run(["curl", "-fsSL", "--max-time", str(timeout), url],
                              capture_output=True, text=True, timeout=timeout + 5)
        if proc.returncode == 0 and len(proc.stdout) > 1024:
            target.write_text(proc.stdout, encoding="utf-8")
            return target
    except Exception:
        pass
    return None

def clear_cache() -> None:
    """Forget resolutions after the user changes a wordlist in Settings."""
    _cache.clear()


def candidates(kind: str) -> list[dict]:
    """Every list on this machine that could serve ``kind``, for the Settings picker."""
    from . import settings as settings_mod

    seen: dict[str, dict] = {}
    names = ALIASES.get(kind, [])
    for name in names:
        for root in search_roots():
            for candidate in (root / name, root / SECLISTS.get(name, "__none__"),
                              root / "Discovery" / "DNS" / name,
                              root / "Discovery" / "Web-Content" / name):
                try:
                    if candidate.is_file() and candidate.stat().st_size > 0:
                        seen.setdefault(str(candidate), {
                            "path": str(candidate),
                            "name": candidate.name,
                            "lines": _line_count(candidate),
                            "bundled": BUNDLED in candidate.parents,
                        })
                except OSError:
                    continue
    chosen = settings_mod.load().wordlist_overrides().get(kind)
    if chosen and chosen not in seen:
        path = Path(chosen).expanduser()
        if path.is_file():
            seen[str(path)] = {"path": str(path), "name": path.name,
                               "lines": _line_count(path), "bundled": False}
    return sorted(seen.values(), key=lambda row: (-row["lines"], row["path"]))


def options() -> list[dict]:
    """What Settings shows: the resolved list per kind and what else is available."""
    out = []
    for kind in ALIASES:
        resolved = resolve(kind)
        out.append({
            "kind": kind,
            "resolved": str(resolved) if resolved else None,
            "lines": _line_count(resolved) if resolved else 0,
            "candidates": candidates(kind),
        })
    return out
