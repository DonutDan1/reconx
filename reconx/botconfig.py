"""Config and authorisation for the Discord bot.

The bot is a *client* of reconx, never a second source of truth: it may start runs and
read artifacts, and it refuses anything the operator did not allow-list. Tokens live in a
0600 JSON file, are never echoed, and are never written to the engagement's logs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULT_CONFIG = Path.home() / ".config" / "reconx" / "bot.json"


class BotConfigError(RuntimeError):
    pass


def default_path() -> Path:
    return Path(os.environ.get("RECONX_BOT_CONFIG") or DEFAULT_CONFIG)


def load(path: Path | None = None) -> dict:
    path = Path(path or default_path())
    if not path.is_file():
        raise BotConfigError(
            f"no bot config at {path} — create it with mode 600:\n"
            '  {"token": "<bot token>", "channel_id": "123456789012345678",\n'
            '   "allow_users": ["111111111111111111"], "allow_roles": [],\n'
            '   "max_concurrent": 1}')
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BotConfigError(f"{path} is not valid JSON: {exc}") from exc
    if not data.get("token"):
        raise BotConfigError(f"{path} has no token")
    if not str(data.get("channel_id") or "").strip():
        raise BotConfigError(f"{path} has no channel_id — the bot posts run reports there")
    data.setdefault("allow_users", [])
    data.setdefault("allow_roles", [])
    data.setdefault("allow_all", False)
    data.setdefault("max_concurrent", 1)
    data.setdefault("prefix", "!")
    return data


def save(path: Path, data: dict) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return path


def mask(token: str) -> str:
    token = str(token or "")
    if len(token) <= 8:
        return "*" * len(token)
    return f"{token[:4]}…{token[-4:]}"


def allowed(config: dict, user_id: str, role_ids: list[str] | None = None,
            guild_id: str | None = None) -> bool:
    """Is this member allowed to start a run?

    ``allow_all`` is the explicit opt-out; otherwise a member must be listed by user id,
    hold an allow-listed role, or — when ``allow_users`` and ``allow_roles`` are both
    empty — be in the configured guild (a private server with one operator is the normal
    case, and denying everything there would be friction without security).
    """
    if config.get("allow_all"):
        return True
    users = {str(u) for u in (config.get("allow_users") or [])}
    roles = {str(r) for r in (config.get("allow_roles") or [])}
    if str(user_id) in users:
        return True
    if roles and set(map(str, role_ids or [])) & roles:
        return True
    if not users and not roles:
        configured = str(config.get("guild_id") or "")
        return bool(configured) and str(guild_id or "") == configured
    return False


def describe(config: dict) -> str:
    """One line, safe to log: never the token."""
    return (f"channel {config.get('channel_id')} · "
            f"{len(config.get('allow_users') or [])} allowed user(s) · "
            f"{len(config.get('allow_roles') or [])} allowed role(s) · "
            f"token {mask(config.get('token'))}")
