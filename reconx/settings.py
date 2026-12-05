"""Persistent settings: rate limits, tool knobs, provider API keys.

Stored at ``$RECONX_HOME/settings.json`` (0600). Nothing here is required — every
value falls back to the governor profile or the environment — but it lets an
operator tune a run and paste API keys once instead of exporting them per shell.

Two rules that shape the design:

* **Secrets are write-only through the API.** Reads return a mask (``ghp_…4f2a``)
  and a length, so a key can be confirmed as present without being re-displayed.
* **Zero means "profile default".** Rate-limit fields left at 0 defer to the
  governor, so changing profile still does what the profile says.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

LIMIT_KEYS = {
    "profile": str, "jobs": int, "ffuf_threads": int, "httpx_threads": int,
    "naabu_rate": int, "nuclei_rate": int, "katana_concurrency": int,
    "katana_depth": int, "max_rss_mb": int, "tool_timeout_s": int,
    "api_requests_per_min": int, "login_attempts_per_5min": int,
    "max_concurrent_runs": int,
}

KEY_NAMES = (
    "GITHUB_TOKEN", "GITLAB_TOKEN", "PDCP_API_KEY", "SHODAN_API_KEY",
    "CENSYS_API_ID", "CENSYS_API_SECRET", "SECURITYTRAILS_API_KEY",
    "OPENAI_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY",
    "RECONX_LLM_KEY",
)

LLM_FIELDS = ("provider", "model", "base_url")

# Keys the explainer can pick up directly (mirrors explain.PROVIDERS key_env).
# What each key unlocks, shown under its field in Settings. A tool that silently needs
# an external key is the worst kind of "broken", so the UI says which one it is.
KEY_HINTS = {
    "PDCP_API_KEY": "ProjectDiscovery cloud key — unlocks asnmap (ASN → CIDR), "
                    "chaos and subfinder's -all sources. Free at cloud.projectdiscovery.io",
    "GITHUB_TOKEN": "github-subdomains, github-endpoints, trufflehog (higher rate limit)",
    "GITLAB_TOKEN": "GitLab source search in phase 10",
    "SHODAN_API_KEY": "Shodan lookups in the infrastructure phase",
    "CENSYS_API_ID": "Censys host search (used with the secret below)",
    "CENSYS_API_SECRET": "Censys secret, paired with CENSYS_API_ID",
    "SECURITYTRAILS_API_KEY": "Extra passive subdomain sources",
    "OPENAI_API_KEY": "AI explainer (provider openai)",
    "DEEPSEEK_API_KEY": "AI explainer (provider deepseek)",
    "ANTHROPIC_API_KEY": "AI explainer (provider anthropic)",
    "OPENROUTER_API_KEY": "AI explainer (provider openrouter)",
    "RECONX_LLM_KEY": "AI explainer with any provider",
}

PROVIDER_KEY_NAMES = ("OPENAI_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY",
                      "OPENROUTER_API_KEY", "RECONX_LLM_KEY")

DEFAULTS: dict = {
    # which tools run, in what order, per phase (see reconx/plan.py)
    "plan": {},
    "ratelimit": {
        "profile": "auto", "jobs": 0, "ffuf_threads": 0, "httpx_threads": 0,
        "naabu_rate": 0, "nuclei_rate": 0, "katana_concurrency": 0,
        "katana_depth": 0, "max_rss_mb": 0, "tool_timeout_s": 0,
        "api_requests_per_min": 120, "login_attempts_per_5min": 8,
        "max_concurrent_runs": 1,
    },
    "keys": {name: "" for name in KEY_NAMES},
    # kind -> absolute path of the list to use for that kind ("dns", "web", "params",
    # "perms"). Empty means "use whatever resolves first", i.e. bundled or discovered.
    "wordlists": {},
    "llm": {"provider": "", "model": "", "base_url": ""},
}

BOUNDS = {
    "jobs": (0, 8), "ffuf_threads": (0, 200), "httpx_threads": (0, 200),
    "naabu_rate": (0, 5000), "nuclei_rate": (0, 500), "katana_concurrency": (0, 50),
    "katana_depth": (0, 6), "max_rss_mb": (0, 8192), "tool_timeout_s": (0, 7200),
    "api_requests_per_min": (0, 6000), "login_attempts_per_5min": (1, 100),
    "max_concurrent_runs": (1, 1),   # serial by design: one run at a time
}



# ProjectDiscovery tools share one credential file (~/.pdcp/credentials.yaml, owned by the
# `pdcp` package). asnmap v1.1.1 ignores PDCP_API_KEY in the environment and prompts on a
# terminal it does not have, so a key pasted in Settings is also written there.
PDCP_SERVER = "api.projectdiscovery.io"


def pdcp_cred_path() -> Path:
    return Path.home() / ".pdcp" / "credentials.yaml"


def sync_pdcp_credentials(key: str) -> bool:
    """Write the shared PDCP credential file for the given key. Returns True on success."""
    key = (key or "").strip()
    if not key:
        return False
    path = pdcp_cred_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        body = (f"- api-key: {key}\n"
                f"  server: {PDCP_SERVER}\n")
        tmp = path.with_suffix(".yaml.tmp")
        tmp.write_text(body, encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        return True
    except OSError:
        return False

def _home() -> Path:
    base = os.environ.get("RECONX_HOME") or str(Path.home() / ".local" / "share" / "reconx")
    path = Path(base)
    path.mkdir(parents=True, exist_ok=True)
    return path


def mask(secret: str) -> str:
    """Never echo a full credential back to a client."""
    secret = secret or ""
    if not secret:
        return ""
    if len(secret) <= 8:
        return "•" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"


@dataclass
class Settings:
    path: Path = field(default_factory=lambda: _home() / "settings.json")
    data: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.load()

    # ------------------------------------------------------------------- storage
    @property
    def signature(self) -> str:
        try:
            return hashlib.sha256(self.path.read_bytes()).hexdigest()
        except OSError:
            return ""

    def refresh_if_changed(self) -> bool:
        """Re-read when another process (or `reconx config`) touched the file."""
        sig = self.signature
        if sig and sig != getattr(self, "_sig", ""):
            self.load()
            return True
        return False

    def load(self) -> None:
        raw: dict = {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw = {}
        merged = json.loads(json.dumps(DEFAULTS))         # deep copy of defaults
        for section, values in (raw or {}).items():
            if section in merged and isinstance(values, dict):
                if not merged[section]:
                    # schema-less section (the tool plan): keys are phase numbers
                    merged[section] = dict(values)
                else:
                    merged[section].update({k: v for k, v in values.items()
                                            if k in merged[section]})
        self.data = merged
        self._sig = self.signature

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)
        self._sig = self.signature

    # -------------------------------------------------------------------- access
    def ratelimit(self) -> dict:
        return dict(self.data.get("ratelimit", {}))

    def keys(self) -> dict:
        return dict(self.data.get("keys", {}))

    def llm(self) -> dict:
        return dict(self.data.get("llm", {}))

    def key(self, name: str) -> str:
        return (self.keys().get(name) or "").strip()

    def public(self) -> dict:
        """Everything the UI may see: masked secrets, effective limits."""
        keys = {name: {"set": bool(value), "masked": mask(value), "length": len(value)}
                for name, value in self.keys().items()}
        llm = self.llm()
        return {
            "ratelimit": self.ratelimit(),
            "keys": keys,
            "llm": {**llm, "api_key_set": bool(self.key("RECONX_LLM_KEY")
                                               or any(self.key(name) for name in PROVIDER_KEY_NAMES))},
            "key_names": list(KEY_NAMES),
            "key_hints": {name: KEY_HINTS.get(name, "") for name in KEY_NAMES},
            "llm_fields": list(LLM_FIELDS),
        }

    # ------------------------------------------------------------------- mutation
    def update_ratelimit(self, values: dict) -> dict:
        current = self.ratelimit()
        for name, raw in (values or {}).items():
            if name == "profile":
                if str(raw) in ("auto", "light", "normal", "aggressive"):
                    current["profile"] = str(raw)
                continue
            if name not in BOUNDS:
                continue
            try:
                value = int(raw)
            except (TypeError, ValueError):
                continue
            low, high = BOUNDS[name]
            current[name] = max(low, min(high, value))
        self.data["ratelimit"] = current
        self.save()
        return current

    def set_key(self, name: str, value: str) -> bool:
        if name not in KEY_NAMES:
            return False
        self.data.setdefault("keys", {})[name] = (value or "").strip()
        self.save()
        if name == "PDCP_API_KEY" and value:
            sync_pdcp_credentials(value)
        return True

    def update_llm(self, values: dict) -> dict:
        current = self.llm()
        for name in LLM_FIELDS:
            if name in (values or {}):
                current[name] = str(values[name] or "").strip()
        self.data["llm"] = current
        self.save()
        return current

    # --------------------------------------------------------------------- apply
    # ------------------------------------------------------------- wordlists
    def wordlist_overrides(self) -> dict:
        raw = self.data.get("wordlists") or {}
        return {str(k): str(v) for k, v in raw.items() if v}

    def set_wordlist(self, kind: str, path: str | None) -> dict:
        """Point one wordlist kind at a specific file, or clear it back to auto."""
        overrides = self.wordlist_overrides()
        if path:
            overrides[kind] = path
        else:
            overrides.pop(kind, None)
        self.data["wordlists"] = overrides
        self.save()
        return overrides

    def governor_overrides(self) -> dict:
        """Non-zero knobs to layer over the governor profile."""
        limits = self.ratelimit()
        return {name: limits[name] for name in
                ("ffuf_threads", "httpx_threads", "naabu_rate", "nuclei_rate",
                 "katana_concurrency", "katana_depth", "max_rss_mb", "tool_timeout_s")
                if limits.get(name)}

    def env(self) -> dict:
        """Environment variables to hand to every child tool."""
        out = {}
        for name in KEY_NAMES:
            value = self.key(name)
            if value:
                out[name] = value
        llm = self.llm()
        if llm.get("provider"):
            out["RECONX_LLM_PROVIDER"] = llm["provider"]
        if llm.get("model"):
            out["RECONX_LLM_MODEL"] = llm["model"]
        if llm.get("base_url"):
            out["RECONX_LLM_BASE"] = llm["base_url"]
        return out

    def preferred_profile(self) -> str:
        return self.ratelimit().get("profile", "auto") or "auto"

    def preferred_jobs(self) -> int | None:
        jobs = int(self.ratelimit().get("jobs") or 0)
        return jobs or None

    def run_concurrency(self) -> int:
        return max(1, int(self.ratelimit().get("max_concurrent_runs") or 1))

    def api_rate(self) -> int:
        return max(0, int(self.ratelimit().get("api_requests_per_min") or 0))

    def login_limit(self) -> int:
        return max(1, int(self.ratelimit().get("login_attempts_per_5min") or 8))


def users_dir() -> Path:
    path = _home() / "users"
    path.mkdir(parents=True, exist_ok=True)
    return path


LOCAL_OWNERS = ("local", "cli", "api", "")


def store_for(owner: str | None) -> Settings:
    """Settings store for an owner: the host store for CLI/token, else per-account."""
    who = (owner or "local").lower()
    if who in LOCAL_OWNERS:
        return load()
    return user_store(who)


def user_store(username: str | None) -> Settings:
    """Per-account settings file: provider keys and LLM choice are personal.

    Resource limits stay global (they protect the host); a user's API keys must
    never be visible to, or spent by, another account.
    """
    who = (username or "local").lower()
    safe = "".join(ch for ch in who if ch.isalnum() or ch in "-_.") or "local"
    folder = users_dir() / safe
    folder.mkdir(parents=True, exist_ok=True)
    return Settings(path=folder / "settings.json")


_SETTINGS: Settings | None = None


def load() -> Settings:
    """Process-wide settings singleton, refreshed when the file changes.

    The dashboard is long-lived: a key added from the CLI or another process
    must be visible on the next call, not after a restart.
    """
    global _SETTINGS
    if _SETTINGS is None:
        _SETTINGS = Settings()
    else:
        try:
            _SETTINGS.refresh_if_changed()
        except Exception:
            pass
    return _SETTINGS


def reload() -> Settings:
    global _SETTINGS
    _SETTINGS = Settings()
    return _SETTINGS
