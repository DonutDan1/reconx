"""reconx — scope-guarded, resource-governed web recon framework.

Thirteen phases (passive -> active), every external tool optional with a
declared fallback, every child process niced and memory-capped, and a local
dashboard for browsing results and launching phases.
"""

__version__ = "0.28.0"
__all__ = ["__version__"]


def _ensure_tool_path() -> None:
    """Put the usual recon binaries on PATH for processes we do not control.

    A systemd service never reads /etc/profile.d, so Go tools in ~/go/bin looked
    "missing" to the dashboard while the CLI could see them. Rebuilding PATH here
    fixes the service, cron and every child the runner spawns. Order matters:
    ~/go/bin must precede /usr/local/bin, otherwise a pip-installed `httpx`
    shadowsthe ProjectDiscovery one.
    """
    import os
    from pathlib import Path

    preferred = [
        Path.home() / "go" / "bin",
        Path(os.environ.get("RECONX_TOOLS", str(Path.home() / "tools"))) / "bin",
        Path.home() / ".local" / "bin",
        Path.home() / ".cargo" / "bin",
        Path("/usr/local/go/bin"),
        Path("/opt/homebrew/bin"),
    ]
    ordered: list[str] = []
    for path in preferred:
        if path.is_dir() and str(path) not in ordered:
            ordered.append(str(path))
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry and entry not in ordered:
            ordered.append(entry)
    os.environ["PATH"] = os.pathsep.join(ordered)


_ensure_tool_path()
