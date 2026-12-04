"""Accounts, sessions and scope authority for the dashboard.

No external dependencies: scrypt from hashlib for passwords, opaque random
session tokens stored server-side, and a JSON store under RECONX_HOME.

Rules that matter in practice
-----------------------------
* The **first** account is the admin and is created from the register page. If no
  account exists yet, registration is open (there is nobody to protect).
* After that, registration needs either an invite code (``RECONX_INVITE_CODE``)
  or an admin flipping ``allow_open_registration`` in settings — otherwise the
  dashboard is closed to new accounts.
* Passwords are stored as scrypt(n=2**14, r=8, p=1) with a per-user salt; the
  plaintext never touches disk and is never logged.
* Sessions expire (default 7 days), are bound to a CSRF token, and are revoked on
  logout. The store is written atomically and chmod 0600.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")
MIN_PASSWORD = 10
SESSION_TTL = 7 * 24 * 3600
LOGIN_WINDOW = 300
LOGIN_MAX_TRIES = 8


def _home() -> Path:
    home = os.environ.get("RECONX_HOME") or str(Path.home() / ".local" / "share" / "reconx")
    path = Path(home) / "auth"
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _atomic_write(path: Path, payload: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


@dataclass
class User:
    username: str
    salt: str
    hash: str
    created: float
    role: str = "user"          # admin | user
    email: str = ""
    last_login: float | None = None

    def as_dict(self) -> dict:
        return {
            "username": self.username, "salt": self.salt, "hash": self.hash,
            "created": self.created, "role": self.role, "email": self.email,
            "last_login": self.last_login,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "User":
        return cls(username=data["username"], salt=data["salt"], hash=data["hash"],
                   created=data.get("created", time.time()), role=data.get("role", "user"),
                   email=data.get("email", ""), last_login=data.get("last_login"))

    @property
    def public(self) -> dict:
        return {"username": self.username, "role": self.role, "email": self.email,
                "created": self.created, "last_login": self.last_login}


class AuthError(Exception):
    pass


class Auth:
    """User + session store. One instance is shared by the HTTP handler."""

    def __init__(self, path: Path | None = None):
        self.dir = path or _home()
        self.users_path = self.dir / "users.json"
        self.sessions_path = self.dir / "sessions.json"
        self.keys_path = self.dir / "api_keys.json"
        self._keys: dict[str, dict] = {}
        self._tries: dict[str, list[float]] = {}
        self._users: dict[str, User] = {}
        self._sessions: dict[str, dict] = {}
        self._load()

    # ------------------------------------------------------------------ storage
    def _load(self) -> None:
        try:
            raw = json.loads(self.users_path.read_text(encoding="utf-8"))
            self._users = {name: User.from_dict(data) for name, data in raw.get("users", {}).items()}
        except (OSError, json.JSONDecodeError, KeyError):
            self._users = {}
        try:
            raw = json.loads(self.sessions_path.read_text(encoding="utf-8"))
            now = time.time()
            self._sessions = {tok: row for tok, row in raw.get("sessions", {}).items()
                              if row.get("expires", 0) > now}
        except (OSError, json.JSONDecodeError):
            self._sessions = {}
        try:
            raw = json.loads(self.keys_path.read_text(encoding="utf-8"))
            self._keys = dict(raw.get("keys", {}))
        except (OSError, json.JSONDecodeError):
            self._keys = {}
        self._users_sig = self._signature(self.users_path)
        self._keys_sig = self._signature(self.keys_path)

    @staticmethod
    def _signature(path: Path) -> str:
        """Content hash, not mtime: two writes can land inside one mtime tick."""
        try:
            return hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            return ""

    def _refresh(self) -> None:
        """Pick up edits made by another process (e.g. ``reconx passwd``).

        The dashboard is a long-lived service; an operator resetting a password
        or revoking a key from the CLI must take effect without a restart.
        """
        users_sig = self._signature(self.users_path)
        keys_sig = self._signature(self.keys_path)
        if (users_sig and users_sig != getattr(self, "_users_sig", "")) or (
                keys_sig != getattr(self, "_keys_sig", "")):
            self._load()

    def _save_users(self) -> None:
        _atomic_write(self.users_path, {
            "users": {name: user.as_dict() for name, user in self._users.items()},
            "settings": self.settings(),
        })
        self._users_sig = self._signature(self.users_path)

    def _save_sessions(self) -> None:
        _atomic_write(self.sessions_path, {"sessions": self._sessions})

    def _save_keys(self) -> None:
        _atomic_write(self.keys_path, {"keys": self._keys})
        self._keys_sig = self._signature(self.keys_path)

    # ---------------------------------------------------------------- API keys
    def create_key(self, username: str, name: str = "") -> tuple[str, dict]:
        """Mint a personal API token. Returned in full exactly once."""
        token = "rx_" + secrets.token_urlsafe(24)
        key_id = secrets.token_hex(6)
        record = {
            "id": key_id, "user": username, "name": (name or "automation")[:60],
            "hash": hashlib.sha256(token.encode()).hexdigest(),
            "prefix": token[:10], "created": time.time(), "last_used": None,
        }
        self._keys[key_id] = record
        self._save_keys()
        self._audit("api_key_create", username, "", key_id=key_id, name=record["name"])
        return token, {"id": key_id, "name": record["name"], "prefix": record["prefix"],
                       "created": record["created"]}

    def list_keys(self, username: str | None = None) -> list[dict]:
        rows = [r for r in self._keys.values() if username is None or r["user"] == username]
        return [{"id": r["id"], "user": r["user"], "name": r["name"], "prefix": r["prefix"],
                 "created": r["created"], "last_used": r.get("last_used")}
                for r in sorted(rows, key=lambda x: x["created"])]

    def revoke_key(self, key_id: str, username: str | None = None) -> bool:
        record = self._keys.get(key_id)
        if not record:
            return False
        if username is not None and record["user"] != username:
            return False
        self._keys.pop(key_id, None)
        self._save_keys()
        self._audit("api_key_revoke", record["user"], "", key_id=key_id)
        return True

    def user_for_api_key(self, token: str) -> tuple[User, str] | tuple[None, None]:
        self._refresh()
        token = (token or "").strip()
        if not token:
            return None, None
        digest = hashlib.sha256(token.encode()).hexdigest()
        for key_id, record in self._keys.items():
            if hmac.compare_digest(digest, record["hash"]):
                user = self._users.get(record["user"])
                if not user:
                    return None, None
                record["last_used"] = time.time()
                self._save_keys()
                return user, key_id
        return None, None

    # ----------------------------------------------------------------- settings
    def settings(self) -> dict:
        allow_open = os.environ.get("RECONX_ALLOW_OPEN_REGISTRATION", "") == "1"
        try:
            raw = json.loads(self.users_path.read_text(encoding="utf-8"))
            stored = raw.get("settings") or {}
            allow_open = bool(stored.get("allow_open_registration", allow_open))
        except (OSError, json.JSONDecodeError):
            pass
        return {
            "allow_open_registration": allow_open,
            "invite_required": bool(os.environ.get("RECONX_INVITE_CODE")) and not allow_open,
            "user_count": len(self._users),
            "bootstrap": not self._users,
        }

    def set_open_registration(self, allow: bool) -> None:
        try:
            raw = json.loads(self.users_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw = {"users": {}}
        raw.setdefault("settings", {})["allow_open_registration"] = bool(allow)
        _atomic_write(self.users_path, raw)

    # -------------------------------------------------------------------- users
    @property
    def user_count(self) -> int:
        return len(self._users)

    def get(self, username: str) -> User | None:
        return self._users.get((username or "").lower())

    def list_users(self) -> list[dict]:
        return [user.public for user in sorted(self._users.values(), key=lambda u: u.created)]

    def register(self, username: str, password: str, email: str = "",
                 invite: str = "", ip: str = "") -> User:
        username = (username or "").strip().lower()
        if not USERNAME_RE.match(username):
            raise AuthError("username must be 3-32 chars: a-z 0-9 _ . -")
        if len(password or "") < MIN_PASSWORD:
            raise AuthError(f"password must be at least {MIN_PASSWORD} characters")
        if username in self._users:
            raise AuthError("that username already exists")

        first_user = not self._users
        if not first_user:
            expected = os.environ.get("RECONX_INVITE_CODE", "")
            open_reg = self.settings()["allow_open_registration"]
            if expected and not open_reg:
                if not hmac.compare_digest(invite or "", expected):
                    raise AuthError("an invite code is required to register")
            elif not open_reg:
                raise AuthError("registration is closed — ask the admin for an invite code")

        salt = secrets.token_bytes(16)
        user = User(username=username, salt=salt.hex(), hash=_scrypt(password, salt).hex(),
                    created=time.time(), role="admin" if first_user else "user",
                    email=(email or "").strip()[:120])
        self._users[username] = user
        self._save_users()
        self._audit("register", username, ip, role=user.role)
        return user

    def verify(self, username: str, password: str, ip: str = "") -> User:
        self._refresh()
        username = (username or "").strip().lower()
        self._throttle(username, ip)
        user = self._users.get(username)
        # Always spend the KDF so a missing user is not faster than a wrong password.
        salt = bytes.fromhex(user.salt) if user else secrets.token_bytes(16)
        candidate = _scrypt(password or "", salt)
        ok = bool(user) and hmac.compare_digest(candidate.hex(), user.hash)
        if not ok:
            self._record_try(username, ip)
            self._audit("login_failed", username, ip)
            raise AuthError("invalid username or password")
        user.last_login = time.time()
        self._save_users()
        self._audit("login", username, ip)
        return user

    def reset_password(self, username: str, new: str) -> None:
        """Operator-side reset (filesystem access == authority). No old password.

        Used by ``reconx passwd`` when someone is locked out; sessions for that
        user are dropped so a stolen cookie cannot outlive the reset.
        """
        user = self._users.get((username or "").lower())
        if not user:
            raise AuthError("no such account")
        if len(new or "") < MIN_PASSWORD:
            raise AuthError(f"password must be at least {MIN_PASSWORD} characters")
        salt = os.urandom(16)
        user.salt = salt.hex()
        user.hash = _scrypt(new, salt).hex()
        user.changed = time.time()
        self._save_users()
        for tok in [t for t, row in self._sessions.items() if row.get("user") == user.username]:
            self._sessions.pop(tok, None)
        self._save_sessions()
        self._audit("password_reset", user.username, "")

    def change_password(self, username: str, current: str, new: str) -> None:
        user = self._users.get((username or "").lower())
        if not user:
            raise AuthError("no such account")
        if not hmac.compare_digest(_scrypt(current or "", bytes.fromhex(user.salt)).hex(), user.hash):
            raise AuthError("current password is wrong")
        if len(new or "") < MIN_PASSWORD:
            raise AuthError(f"new password must be at least {MIN_PASSWORD} characters")
        salt = secrets.token_bytes(16)
        user.salt, user.hash = salt.hex(), _scrypt(new, salt).hex()
        self._save_users()
        # invalidate other sessions for this account
        for token in [t for t, row in self._sessions.items() if row["user"] == user.username]:
            self._sessions.pop(token, None)
        self._save_sessions()

    # ----------------------------------------------------------------- sessions
    def start_session(self, user: User, ip: str = "") -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        self._sessions[token] = {
            "user": user.username, "csrf": csrf, "created": time.time(),
            "expires": time.time() + SESSION_TTL, "ip": ip,
        }
        self._prune()
        self._save_sessions()
        return token, csrf

    def session(self, token: str) -> dict | None:
        row = self._sessions.get(token or "")
        if not row:
            return None
        if row["expires"] < time.time():
            self._sessions.pop(token, None)
            self._save_sessions()
            return None
        return row

    def user_for_token(self, token: str) -> User | None:
        row = self.session(token)
        if not row:
            return None
        return self._users.get(row["user"])

    def end_session(self, token: str) -> None:
        row = self._sessions.pop(token or "", None)
        if row:
            self._save_sessions()
            self._audit("logout", row.get("user", ""), "")

    def _prune(self) -> None:
        now = time.time()
        for token in [t for t, row in self._sessions.items() if row["expires"] < now]:
            self._sessions.pop(token, None)

    # ------------------------------------------------------------------ throttle
    def _key(self, username: str, ip: str) -> str:
        return f"{username}|{ip}"

    def _record_try(self, username: str, ip: str) -> None:
        key = self._key(username, ip)
        self._tries.setdefault(key, []).append(time.time())

    def _throttle(self, username: str, ip: str) -> None:
        key = self._key(username, ip)
        now = time.time()
        limit = LOGIN_MAX_TRIES
        try:                              # settings may lower/raise the threshold
            from . import settings as settings_mod

            limit = settings_mod.load().login_limit()
        except Exception:
            pass
        self._tries[key] = [t for t in self._tries.get(key, []) if now - t < LOGIN_WINDOW]
        if len(self._tries[key]) >= limit:
            wait = int(LOGIN_WINDOW - (now - self._tries[key][0]))
            raise AuthError(f"too many failed attempts — try again in {max(wait, 1)}s")

    # --------------------------------------------------------------------- audit
    def _audit(self, event: str, username: str, ip: str, **extra) -> None:
        row = {"ts": time.time(), "event": event, "user": username, "ip": ip, **extra}
        try:
            with open(self.dir / "audit.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")
        except OSError:
            pass

    def audit(self, event: str, username: str, ip: str = "", **extra) -> None:
        self._audit(event, username, ip, **extra)


# --------------------------------------------------------------------- cookies
def parse_cookie(header: str | None, name: str) -> str | None:
    if not header:
        return None
    for part in header.split(";"):
        key, _, value = part.strip().partition("=")
        if key == name:
            return value
    return None
