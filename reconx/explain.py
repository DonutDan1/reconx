"""AI explainer: turns recon output into "what this is / why it matters".

Design constraints
------------------
* **Grounded.** The prompt carries the curated tip cards (``tips.py``) and the
  actual artifact sample. The model is told to cite the evidence it was given
  and to say "not in the data" instead of inventing hosts or impact.
* **Optional.** No key configured is a normal state: the caller gets an
  actionable message, never a traceback.
* **Cheap.** Artifact samples are truncated, responses are cached on disk by
  prompt hash, and the default model is a small one.
* **Provider-agnostic.** OpenAI-compatible (OpenAI, DeepSeek, Ollama, vLLM,
  OpenRouter, LM Studio) plus Anthropic's Messages API. Stdlib HTTP only, so it
  works on a fresh Arch box with nothing installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import registry, tips as tips_mod
from .state import Engagement

CONFIG_PATH = Path.home() / ".config" / "reconx" / "config.json"

PROVIDERS: dict[str, dict] = {
    "openai": {"base": "https://api.openai.com/v1", "model": "gpt-4o-mini",
               "style": "openai", "key_env": "OPENAI_API_KEY"},
    "deepseek": {"base": "https://api.deepseek.com/v1", "model": "deepseek-chat",
                 "style": "openai", "key_env": "DEEPSEEK_API_KEY"},
    "anthropic": {"base": "https://api.anthropic.com/v1", "model": "claude-3-5-haiku-latest",
                  "style": "anthropic", "key_env": "ANTHROPIC_API_KEY"},
    "ollama": {"base": "http://127.0.0.1:11434/v1", "model": "llama3.1",
               "style": "openai", "key_env": "RECONX_LLM_KEY"},
    "openrouter": {"base": "https://openrouter.ai/api/v1", "model": "openai/gpt-4o-mini",
                   "style": "openai", "key_env": "OPENROUTER_API_KEY"},
}

SYSTEM_PROMPT = """You are a senior bug bounty mentor explaining recon output to a researcher who is about to triage it.

Hard rules:
1. Ground every claim in the evidence block. If the evidence does not show it, write "not shown in the data" instead of guessing.
2. Never invent hostnames, endpoints, versions, CVE ids, or payout numbers. Cite lines from the evidence when you assert something.
3. Assume the reader has authorization only for the in-scope host(s). Do not propose anything that touches third parties, real users, or production data beyond a single read-only proof.
4. Prefer concrete next commands (curl/ffuf/nuclei one-liners) over generic advice.
5. Be honest about weakness: if the evidence is probably a false positive, say so first and explain why.

Answer in markdown with exactly these sections:
## What this is
## Why it matters
## How to verify (safe, minimal)
## Escalation path
## False-positive traps
## Likely severity + WSTG id
## Next recon step

Keep it under 450 words. No preamble, no restating the rules."""

MAX_SAMPLE = 6000
MAX_TOKENS = 1400


# --------------------------------------------------------------------- config
@dataclass
class LLMConfig:
    provider: str
    base_url: str
    model: str
    style: str
    api_key: str
    source: str        # where the values came from, for `reconx config`

    @property
    def ready(self) -> bool:
        return bool(self.api_key and self.base_url and self.model)

    def describe(self) -> dict:
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "style": self.style,
            "api_key": f"set ({len(self.api_key)} chars)" if self.api_key else "missing",
            "source": self.source,
            "config_file": str(CONFIG_PATH),
            "settings_file": str(_settings_path()),
            "key_env": PROVIDERS.get(self.provider, PROVIDERS["openai"])["key_env"],
            "ready": self.ready,
        }


def _read_file_config() -> dict:
    try:
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_config(**values) -> Path:
    """Persist provider/model/key. File is 0600 — it holds a credential."""
    current = _read_file_config()
    current.update({k: v for k, v in values.items() if v})
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(current, indent=2), encoding="utf-8")
    os.chmod(CONFIG_PATH, 0o600)
    return CONFIG_PATH


def _stored(username: str | None = None) -> dict:
    """LLM values for one account.

    Keys are private: a signed-in user's key comes from their own store, and
    the host-level store is only consulted for CLI/"local" work. Falling back
    to the global store would let one account spend another's credits.
    """
    try:
        from . import settings as settings_mod

        cfg = settings_mod.store_for(username)
        return {"llm": cfg.llm(), "keys": cfg.keys()}
    except Exception:  # noqa: BLE001 - never let settings break explaining
        return {"llm": {}, "keys": {}}


def resolve_config(provider: str | None = None, model: str | None = None,
                   base_url: str | None = None, api_key: str | None = None,
                   username: str | None = None) -> LLMConfig:
    """Explicit args > environment > Settings tab > config file > defaults.

    The Settings tab is the store the dashboard UI writes to; a key pasted there
    must work immediately, without exporting anything or restarting the service.
    """
    file_cfg = _read_file_config()
    stored = _stored(username)
    stored_llm = stored.get("llm") or {}
    stored_keys = {name: (value or "").strip()
                   for name, value in (stored.get("keys") or {}).items()}
    env_provider = os.environ.get("RECONX_LLM_PROVIDER")

    chosen = provider or env_provider or (stored_llm.get("provider") or "") or file_cfg.get("provider")
    if not chosen:
        # Auto-detect from a *provider-specific* key only. The generic
        # RECONX_LLM_KEY means "use the default provider with this key".
        candidates = list(PROVIDERS.items())
        for source in (lambda name: os.environ.get(name),
                       lambda name: stored_keys.get(name)):
            for name, spec in candidates:
                if name == "ollama":
                    continue
                if source(spec["key_env"]):
                    chosen = name
                    break
            if chosen:
                break
        else:
            chosen = "openai"

    spec = PROVIDERS.get(chosen) or PROVIDERS["openai"]

    def _pick(*values: str) -> tuple[str, str]:
        for label, value in values:
            if value:
                return value, label
        return "", ""

    explicit_provider = bool(provider or env_provider or stored_llm.get("provider")
                             or file_cfg.get("provider"))

    def _key_for(spec_name: str) -> tuple[str, str]:
        env_name = PROVIDERS[spec_name]["key_env"]
        return _pick(("args", api_key or ""),
                     ("env", os.environ.get("RECONX_LLM_KEY") or ""),
                     ("env", os.environ.get(env_name) or ""),
                     ("settings", stored_keys.get(env_name) or ""),
                     ("settings", stored_keys.get("RECONX_LLM_KEY") or ""),
                     ("config", file_cfg.get("api_key") or ""))

    key, key_src = _key_for(chosen)
    if not key and not explicit_provider:
        # The picked provider has no key, but another one does: use the one that
        # can actually talk, and say so in the status payload.
        for name in PROVIDERS:
            if name in (chosen, "ollama"):
                continue
            other_key, other_src = _key_for(name)
            if other_key:
                chosen, key, key_src = name, other_key, other_src
                spec = PROVIDERS[chosen]
                break

    resolved_base = (base_url or os.environ.get("RECONX_LLM_BASE")
                     or stored_llm.get("base_url") or file_cfg.get("base_url") or spec["base"])
    resolved_model = (model or os.environ.get("RECONX_LLM_MODEL")
                      or stored_llm.get("model") or file_cfg.get("model") or spec["model"])

    if provider or model or base_url or api_key:
        source = "args"
    elif key_src:
        source = key_src
    elif file_cfg:
        source = "config"
    else:
        source = "defaults"
    return LLMConfig(provider=chosen, base_url=resolved_base.rstrip("/"),
                     model=resolved_model, style=spec["style"], api_key=key, source=source)


def _settings_path() -> str:
    try:
        from . import settings as settings_mod

        return str(settings_mod.load().path)
    except Exception:  # noqa: BLE001
        return "~/.local/share/reconx/settings.json"


def missing_key_hint(cfg: LLMConfig) -> str:
    env_name = PROVIDERS.get(cfg.provider, PROVIDERS["openai"])["key_env"]
    return (
        "No LLM API key configured, so nothing was sent anywhere.\n"
        f"  add one in the UI:  Settings → Provider API keys  (saved to {_settings_path()}, mode 600)\n"
        f"  or from a shell:    reconx config --set-key <KEY>            (saved to {CONFIG_PATH}, mode 600)\n"
        f"  or export it:       export {env_name}=<KEY>\n"
        "  provider/model:     reconx config --provider deepseek --model deepseek-chat\n"
        "  local, no key:      reconx config --provider ollama   (needs ollama on :11434)\n"
        "The static tips page works without a key: reconx tips"
    )


# ---------------------------------------------------------------------- client
class LLMError(Exception):
    pass


def _post(url: str, payload: dict, headers: dict, timeout: float) -> dict:
    data = json.dumps(payload).encode()
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def complete(cfg: LLMConfig, system: str, user: str, *, max_tokens: int = MAX_TOKENS,
             temperature: float = 0.2, timeout: float = 120, retries: int = 3) -> dict:
    return complete_messages(cfg, [{"role": "user", "content": user}], system=system,
                             max_tokens=max_tokens, temperature=temperature,
                             timeout=timeout, retries=retries)


def complete_messages(cfg: LLMConfig, messages: list[dict], *, system: str = "",
                      max_tokens: int = MAX_TOKENS, temperature: float = 0.2,
                      timeout: float = 120, retries: int = 3) -> dict:
    """Multi-turn completion. ``messages`` is [{role, content}] without the system turn."""
    if not cfg.ready:
        raise LLMError("no API key configured")

    turns = [{"role": m.get("role", "user"),
              "content": str(m.get("content", ""))[:8000]} for m in messages if m.get("content")]

    if cfg.style == "anthropic":
        url = f"{cfg.base_url}/messages"
        headers = {"content-type": "application/json",
                   "x-api-key": cfg.api_key,
                   "anthropic-version": "2023-06-01"}
        payload = {"model": cfg.model, "max_tokens": max_tokens, "temperature": temperature,
                   "system": system, "messages": turns}
    else:
        url = f"{cfg.base_url}/chat/completions"
        headers = {"content-type": "application/json",
                   "authorization": f"Bearer {cfg.api_key}"}
        payload = {"model": cfg.model, "max_tokens": max_tokens,
                   "temperature": temperature, "stream": False,
                   "messages": ([{"role": "system", "content": system}] if system else []) + turns}

    last = ""
    for attempt in range(retries):
        try:
            body = _post(url, payload, headers, timeout)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            last = f"HTTP {exc.code}: {detail}"
            if exc.code in (408, 409, 425, 429, 500, 502, 503, 504, 529):
                time.sleep(min(2 ** attempt, 15))
                continue
            raise LLMError(last) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            time.sleep(min(2 ** attempt, 10))
            continue

        if cfg.style == "anthropic":
            blocks = body.get("content") or []
            text = "".join(block.get("text", "") for block in blocks
                           if isinstance(block, dict))
            usage = body.get("usage") or {}
        else:
            choice = (body.get("choices") or [{}])[0]
            text = (choice.get("message") or {}).get("content") or ""
            usage = body.get("usage") or {}
        if not text.strip():
            last = f"empty completion: {json.dumps(body)[:300]}"
            time.sleep(min(2 ** attempt, 10))
            continue
        return {"text": text.strip(), "usage": usage,
                "model": body.get("model", cfg.model)}
    raise LLMError(f"LLM call failed after {retries} attempts: {last}")


# --------------------------------------------------------------------- prompts
def _env_block(eng: Engagement) -> str:
    counts = eng.counts()
    gov = (eng.meta.get("profile") or "unknown")
    lines = [
        f"engagement: {eng.name}",
        f"domain: {eng.domain}",
        f"scope: {eng.scope.summary()}",
        f"profile: {gov}",
        f"phase status: {json.dumps({k: v.get('status') for k, v in eng.meta.get('phases', {}).items()})}",
        "artifact line counts: " + json.dumps(counts) if counts else "artifact line counts: none yet",
        f"critical tools present: {sum(1 for t in registry.inventory() if t['available'] and t['critical'])}",
    ]
    return "\n".join(lines)


def _tips_block(cards: list[tips_mod.Tip]) -> str:
    if not cards:
        return "(no curated card matched — reason from first principles and say that you are doing so)"
    out = []
    for card in cards:
        out.append(
            f"- {card.id} | {card.title}\n"
            f"  what: {card.what}\n"
            f"  why: {card.why}\n"
            f"  verify: {card.verify}\n"
            f"  escalate: {card.escalate}\n"
            f"  FP traps: {card.fp}\n"
            f"  wstg: {card.wstg or 'n/a'} | bounty: {card.bounty or 'n/a'}"
        )
    return "\n".join(out)


def build_prompt(eng: Engagement, focus: str, evidence: str,
                 cards: list[tips_mod.Tip] | None = None) -> tuple[str, str]:
    cards = cards if cards is not None else tips_mod.for_text(evidence + " " + focus)
    sample = evidence[:MAX_SAMPLE]
    truncated = len(evidence) > MAX_SAMPLE
    user = f"""FOCUS
{focus}

ENGAGEMENT
{_env_block(eng)}

CURATED CARDS (authoritative guidance for this class — follow them, do not contradict them)
{_tips_block(cards)}

EVIDENCE (verbatim recon output, newest run)
```
{sample}
```
{"[sample truncated to 6000 chars]" if truncated else ""}

Explain this to someone who will now decide whether to spend an hour on it or move on."""
    return SYSTEM_PROMPT, user


# ----------------------------------------------------------------------- cache
def _cache_dir(eng: Engagement) -> Path:
    path = eng.root / "explanations"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _cache_key(cfg: LLMConfig, system: str, user: str) -> str:
    blob = f"{cfg.model}\x00{system}\x00{user}".encode()
    return hashlib.sha256(blob).hexdigest()[:32]


def explain(eng: Engagement, focus: str, evidence: str, *,
            provider: str | None = None, model: str | None = None,
            use_cache: bool = True, dry_run: bool = False,
            username: str | None = None) -> dict:
    """Return {text, cached, model, cards, usage, prompt_chars}."""
    cfg = resolve_config(provider=provider, model=model, username=username)
    cards = tips_mod.for_text(f"{focus} {evidence}")
    system, user = build_prompt(eng, focus, evidence, cards)
    key = _cache_key(cfg, system, user)
    cache_file = _cache_dir(eng) / f"{key}.md"
    meta_file = _cache_dir(eng) / f"{key}.json"

    if use_cache and cache_file.exists():
        return {"text": cache_file.read_text(encoding="utf-8"), "cached": True,
                "model": cfg.model, "cards": [c.id for c in cards],
                "usage": {}, "prompt_chars": len(system) + len(user)}

    if dry_run:
        return {"text": "(dry run — prompt built, nothing sent)", "cached": False,
                "model": cfg.model, "cards": [c.id for c in cards], "usage": {},
                "prompt_chars": len(system) + len(user), "prompt": user}

    if not cfg.ready:
        return {"text": "", "cached": False, "model": cfg.model,
                "cards": [c.id for c in cards], "usage": {}, "ready": False,
                "hint": missing_key_hint(cfg), "prompt_chars": len(system) + len(user)}

    result = complete(cfg, system, user)
    text = result["text"]
    cache_file.write_text(text, encoding="utf-8")
    meta_file.write_text(json.dumps({
        "focus": focus, "model": result["model"], "provider": cfg.provider,
        "cards": [c.id for c in cards], "usage": result["usage"],
        "created": time.time(), "prompt_chars": len(system) + len(user),
    }, indent=2), encoding="utf-8")
    return {"text": text, "cached": False, "model": result["model"],
            "cards": [c.id for c in cards], "usage": result["usage"],
            "ready": True, "prompt_chars": len(system) + len(user)}


# ------------------------------------------------------- scope-aware questions
DOC_SUFFIXES = (
    "owasp.org", "hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com",
    "portswigger.net", "github.com", "developer.mozilla.org", "wikipedia.org",
    "projectdiscovery.io", "mitre.org", "cve.org", "nvd.nist.gov", "rfc-editor.org",
    "example.com", "example.net", "example.org", "example.io", "localhost",
)

HOST_TOKEN = re.compile(r"\b((?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}))\b", re.I)
IPV4_TOKEN = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?:/\d{1,2})?\b")


def scope_guard(eng: Engagement, text: str) -> list[str]:
    """Hosts mentioned in a question that the engagement does not cover.

    Documentation and reference domains are ignored — asking "how do I report
    this on hackerone.com" must not be treated as an out-of-scope target. This is
    a hard, deterministic check: the model never gets the question at all.
    """
    blocked: set[str] = set()
    for match in HOST_TOKEN.finditer(text or ""):
        host = match.group(1).lower().rstrip(".")
        if any(host == doc or host.endswith("." + doc) for doc in DOC_SUFFIXES):
            continue
        try:
            if eng.scope.allows(host):
                continue
        except Exception:  # noqa: BLE001 - never let a guard crash a chat
            pass
        blocked.add(host)
    for match in IPV4_TOKEN.finditer(text or ""):
        candidate = match.group(1)
        try:
            if eng.scope.allows(candidate):
                continue
        except Exception:  # noqa: BLE001
            pass
        blocked.add(candidate)
    return sorted(blocked)


def _evidence_block(eng: Engagement, limit_hosts: int = 12) -> str:
    counts = eng.counts()
    lines = [f"engagement: {eng.name}", f"domain: {eng.domain}",
             f"scope: {eng.scope.summary()}", _env_block(eng)]
    alive = eng.artifacts / "alive.txt"
    if alive.exists():
        hosts = [h.strip() for h in alive.read_text(encoding="utf-8", errors="replace")
                 .splitlines() if h.strip()][:limit_hosts]
        lines.append("live hosts (sample): " + ", ".join(hosts))
    for name in ("takeover_candidates.txt", "secret_candidates.txt", "secrets.txt",
                 "origin_candidates.txt", "params.txt"):
        path = eng.artifacts / name
        if path.exists() and path.stat().st_size:
            sample = path.read_text(encoding="utf-8", errors="replace").splitlines()[:12]
            lines.append(f"{name} (first {len(sample)} of {counts.get(name, '?')}):\n"
                         + "\n".join(sample))
    return "\n".join(lines)


def _ask_system(eng: Engagement, cards: list[tips_mod.Tip] | None = None) -> str:
    scope_list = "\n".join(f"  - {entry}" for entry in eng.scope.as_list())
    return f"""You are the recon co-pilot for the bug-bounty engagement "{eng.name}" ({eng.domain}).

SCOPE — the only targets you may discuss, recommend testing, or name as actionable:
{scope_list}

Hard rules:
1. Anything outside that scope is off-limits. If asked to test, scan, fetch or reason about a
   host that is not listed, refuse in one sentence and name the host as out of scope. Do not
   suggest workarounds, proxies, or "just this once".
2. Ground every claim in the evidence below. If something is not in the data, say "not in the
   recon data" rather than inventing hosts, endpoints, versions or impact.
3. Distinguish evidence from inference, and always give the cheapest safe verification step
   before claiming impact. Mention likely false positives.
4. You do not run tools and you do not attack anything; you explain, prioritise and point at
   commands the operator can run themselves.
5. Answer in GitHub-flavoured Markdown: short headings, bullets, fenced code for commands,
   tables when comparing candidates. No preamble, no restating the question.

EVIDENCE (already filtered to scope):
{_evidence_block(eng)}

CURATED CARDS most relevant to the current question:
{_tips_block(cards or [])}
"""


def ask(eng: Engagement, question: str, history: list[dict] | None = None, *,
        provider: str | None = None, model: str | None = None,
        username: str | None = None, max_turns: int = 8) -> dict:
    """Answer a free-form question about this engagement, scope-first.

    The scope check happens here, in Python, before any network call: a question
    about an out-of-scope host is refused locally and never reaches the model.
    """
    question = (question or "").strip()
    if not question:
        raise ValueError("empty question")
    if len(question) > 4000:
        question = question[:4000]

    scope_text = eng.scope.summary()
    blocked = scope_guard(eng, question)
    if blocked:
        names = ", ".join(f"`{host}`" for host in blocked)
        verb = "are" if len(blocked) > 1 else "is"
        return {
            "refused": True, "blocked": blocked, "scope": scope_text,
            "model": "", "usage": {}, "ready": True, "text":
                f"**Out of scope.** {names} {verb} not part of this engagement "
                f"({scope_text}). Scope is enforced before the question is sent, so "
                f"nothing was disclosed or queried.\n\n"
                f"Add it under **Overview → Scope** if you are authorised to test it, "
                f"otherwise ask about an in-scope host.",
        }

    cfg = resolve_config(provider, model, username=username)
    if not cfg.ready:
        raise LLMError(missing_key_hint(cfg))

    cards = tips_mod.for_text(question, limit=3)
    system = _ask_system(eng, cards)
    turns = [{"role": m.get("role", "user"), "content": str(m.get("content", ""))}
             for m in (history or []) if m.get("content")][-max_turns:]
    turns.append({"role": "user", "content": question})

    result = complete_messages(cfg, turns, system=system, max_tokens=1600,
                               temperature=0.25)
    return {"refused": False, "blocked": [], "scope": scope_text,
            "text": result["text"], "model": result["model"], "usage": result["usage"],
            "ready": True, "cards": [c.id for c in cards]}


def explain_artifact(eng: Engagement, name: str, *, provider: str | None = None,
                     model: str | None = None, use_cache: bool = True,
                     dry_run: bool = False, username: str | None = None) -> dict:
    path = (eng.artifacts / name).resolve()
    if not str(path).startswith(str(eng.artifacts.resolve())):
        raise ValueError("artifact path escapes the engagement directory")
    if not path.is_file():
        raise FileNotFoundError(f"no artifact {name!r} in {eng.name}")
    text = path.read_text(encoding="utf-8", errors="replace")
    focus = (f"Artifact `{name}` from phase(s) already run against {eng.domain}. "
             f"Explain what these entries mean, which ones are worth chasing first, "
             f"and why. Treat each line as evidence, not as a confirmed finding.")
    return explain(eng, focus, text, provider=provider, model=model,
                   use_cache=use_cache, dry_run=dry_run, username=username)


def explain_finding(eng: Engagement, text: str, *, provider: str | None = None,
                    model: str | None = None, use_cache: bool = True) -> dict:
    focus = ("A single candidate finding discovered during this engagement. "
             "Decide whether it is worth pursuing and explain the reasoning.")
    return explain(eng, focus, text, provider=provider, model=model, use_cache=use_cache)


def explain_summary(eng: Engagement, *, provider: str | None = None,
                    model: str | None = None, use_cache: bool = True,
                    username: str | None = None) -> dict:
    """Whole-engagement triage: what to chase first, using the inventory as evidence."""
    counts = eng.counts()
    lines = []
    for name in ("subs_all.txt", "alive.txt", "urls_all.txt", "params.txt",
                 "secrets.txt", "nuclei.txt", "takeover_candidates.txt", "dirs.txt",
                 "ports_open.txt", "origin_candidates.txt"):
        path = eng.artifacts / name
        if path.exists():
            sample = path.read_text(encoding="utf-8", errors="replace").splitlines()[:40]
            lines.append(f"### {name} ({counts.get(name, '?')} lines)\n" + "\n".join(sample))
    focus = ("Engagement-level triage: rank the classes present by expected payout and "
             "say what to test first today, given the inventory below.")
    return explain(eng, focus, "\n\n".join(lines) or "(no artifacts yet)", provider=provider,
                   model=model, use_cache=use_cache, username=username)
