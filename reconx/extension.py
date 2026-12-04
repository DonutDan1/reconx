"""The bundled browser extension, served by the dashboard itself.

Why serve it from here
----------------------
The extension and the server are one feature: the extension only works against the
reconx that issued its API key. Making the operator leave the dashboard, find a
release URL and trust it is friction with no upside — the dashboard already knows
which version it is running, so it can hand out the matching extension.

The zip is built in memory from ``extension/`` next to the package (or from
``$RECONX_EXTENSION_DIR``), versioned with reconx's own version, so a download can
never drift from the server that will receive its traffic.

If the directory is missing — a stripped install — ``available()`` says so and the
UI hides the button instead of offering a broken link.
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

from . import __version__

#: Files that never belong in a distributable archive.
_SKIP_SUFFIX = (".pyc", ".DS_Store", "~")
_SKIP_DIRS = {"__pycache__", ".git"}

#: Top-level subdirectories of the extension, for the availability check.
_REQUIRED = ("manifest.json", "background.js", "popup.html")


def extension_dir() -> Path | None:
    """Locate the extension sources, or None when this install does not ship them."""
    env = os.environ.get("RECONX_EXTENSION_DIR")
    candidates = [Path(env)] if env else []
    here = Path(__file__).resolve().parent
    candidates += [here.parent / "extension", here / "extension"]
    for path in candidates:
        if path.is_dir() and all((path / name).exists() for name in _REQUIRED):
            return path
    return None


def version() -> str:
    return __version__


def filename() -> str:
    return f"reconx-extension-{__version__}.zip"


def available() -> dict:
    """What the UI needs to decide whether to show the download card."""
    path = extension_dir()
    if path is None:
        return {"available": False, "version": __version__, "filename": filename(),
                "files": 0, "reason": "extension sources not found in this install"}
    files = [p for p in path.rglob("*") if p.is_file() and _included(p)]
    return {"available": bool(files), "version": __version__, "filename": filename(),
            "files": len(files), "path": str(path)}


def _included(path: Path) -> bool:
    if any(part in _SKIP_DIRS for part in path.parts):
        return False
    return not path.name.endswith(_SKIP_SUFFIX)


def build_zip() -> bytes:
    """The extension as a zip in memory. Raises FileNotFoundError when absent."""
    root = extension_dir()
    if root is None:
        raise FileNotFoundError("extension sources are not installed")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            if not path.is_file() or not _included(path):
                continue
            archive.write(path, arcname=str(path.relative_to(root)))
    return buffer.getvalue()
