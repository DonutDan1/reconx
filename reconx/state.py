"""Engagement state: directory layout, manifest, phase status, resume."""

from __future__ import annotations

import json
import re
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import scope as scope_mod

MANIFEST = "meta.json"


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "engagement"


@dataclass
class Engagement:
    root: Path
    domain: str
    name: str
    created: float = field(default_factory=time.time)
    scope: scope_mod.Scope = field(default_factory=lambda: scope_mod.Scope())
    meta: dict = field(default_factory=dict)

    # ------------------------------------------------------------- constructors
    @classmethod
    def create(cls, domain: str, base: Path, name: str | None = None,
               extra_scope: list[str] | None = None,
               owner: str = "local") -> "Engagement":
        dom = scope_mod.normalise(domain)
        # keep the ports the target was given with: `reconx init -d 10.0.0.5:8443` used to
        # normalise to 10.0.0.5 and every later phase then probed 80/443, so a host:port
        # target "did not work" even though everything reported success
        ports = [int(m) for m in re.findall(r":(\d{2,5})(?:/|$)", domain or "")
                 if 0 < int(m) <= 65535]
        name = name or slugify(dom)
        root = Path(base) / slugify(name)
        root.mkdir(parents=True, exist_ok=True)
        for sub in ("artifacts", "logs", "screenshots", "reports"):
            (root / sub).mkdir(exist_ok=True)
        # An address target (10.0.0.5 or 10.0.0.0/24) is scope, not a domain: adding
        # *.10.0.0.5 would be nonsense and the subdomain phases have nothing to ask for.
        try:
            kind, host = scope_mod.classify(domain)
        except ValueError:
            kind, host = "wildcard", dom
        if kind in ("ip", "cidr"):
            dom = host
            sc = scope_mod.Scope([host])
        else:
            sc = scope_mod.Scope.from_domain(dom)
        # Extras arrive as a pasted list ("*.a.com, *.b.com", a CIDR, a subdomain). Each
        # wildcard must add both the apex and *.<apex>, else the second wildcard covered
        # only its own apex and every subdomain of it was dropped as out of scope.
        accepted, _rejected = scope_mod.parse_many(list(extra_scope or []))
        for extra_kind, extra_host in accepted:      # not `kind`: that names the target
            for entry in ([extra_host] if extra_kind == "cidr" else
                          [extra_host, f"*.{extra_host}"] if extra_kind == "wildcard"
                          else [extra_host]):
                sc.add(entry)
        eng = cls(root=root, domain=dom, name=slugify(name), scope=sc,
                  meta={"phases": {}, "profile": None, "active": False, "notes": [],
                        "owner": (owner or "local").lower(), "ports": ports,
                        "target_kind": kind})
        eng.save_scope()
        eng.save()
        return eng

    @classmethod
    def load(cls, root: Path) -> "Engagement":
        root = Path(root)
        data = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
        sc = scope_mod.Scope()
        scope_file = root / "scope.txt"
        if scope_file.exists():
            sc.add_file(str(scope_file))
        return cls(root=root, domain=data.get("domain", ""), name=data.get("name", root.name),
                   created=data.get("created", time.time()), scope=sc, meta=data)

    @classmethod
    def find(cls, base: Path, key: str) -> "Engagement":
        base = Path(base)
        direct = base / key
        if (direct / MANIFEST).exists():
            return cls.load(direct)
        for child in sorted(base.iterdir()) if base.exists() else []:
            if child.is_dir() and (child / MANIFEST).exists():
                data = json.loads((child / MANIFEST).read_text(encoding="utf-8"))
                if data.get("domain") == key or child.name == slugify(key):
                    return cls.load(child)
        raise FileNotFoundError(f"no engagement matching {key!r} under {base}")

    @staticmethod
    def list_all(base: Path) -> list[dict]:
        """Every engagement, newest activity first (so a new project lands on top)."""
        out = []
        base = Path(base)
        if not base.exists():
            return out
        for child in sorted(base.iterdir()):
            meta = child / MANIFEST
            if not meta.exists():
                continue
            try:
                data = json.loads(meta.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            phases = data.get("phases", {})
            # last activity: newest mtime of the dirs a run writes into, so the
            # list orders by "what did I touch last", not by slug.
            stamps = []
            for part in ("artifacts", "logs", "reports", child):
                target = child / part if part != child else child
                try:
                    stamps.append(target.stat().st_mtime)
                except OSError:
                    pass
            out.append({
                "slug": child.name,
                "domain": data.get("domain"),
                "name": data.get("name"),
                "created": data.get("created"),
                "owner": str(data.get("owner") or "local").lower(),
                "last_activity": max(stamps) if stamps else data.get("created"),
                "phases_done": [int(k) for k, v in phases.items() if v.get("status") == "done"],
                "active": bool(data.get("active")),
            })
        out.sort(key=lambda row: row.get("last_activity") or row.get("created") or 0, reverse=True)
        return out

    # ---------------------------------------------------------------- persistence
    def save(self) -> None:
        # Every meta key is persisted. This used to be a fixed whitelist, so `ports` and
        # `target_kind` were written on create and silently dropped on the next save: an
        # IP:PORT project forgot its port as soon as anything else was recorded.
        payload = dict(self.meta or {})
        payload.update({
            "domain": self.domain,
            "name": self.name,
            "created": self.created,
            "phases": self.meta.get("phases", {}),
            "profile": self.meta.get("profile"),
            "active": self.meta.get("active", False),
            "notes": self.meta.get("notes", []),
            "owner": self.owner,
            "updated": time.time(),
        })
        tmp = self.root / (MANIFEST + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.root / MANIFEST)

    def save_scope(self) -> None:
        (self.root / "scope.txt").write_text(
            "\n".join(self.scope.as_list()) + "\n", encoding="utf-8")

    # -------------------------------------------------------------------- paths
    @property
    def artifacts(self) -> Path:
        return self.root / "artifacts"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def screenshots(self) -> Path:
        return self.root / "screenshots"

    @property
    def reports(self) -> Path:
        return self.root / "reports"

    def artifact(self, name: str) -> Path:
        return self.artifacts / name

    # -------------------------------------------------------------- phase state
    def set_phase(self, phase: int, status: str, **extra) -> None:
        phases = self.meta.setdefault("phases", {})
        entry = phases.setdefault(str(phase), {})
        entry.update({"status": status, **extra})
        if status == "running":
            entry.setdefault("started", time.time())
        if status in ("done", "failed", "skipped"):
            entry["finished"] = time.time()
        self.save()

    def reconcile_running(self, keep: set[int] | None = None) -> list[int]:
        """Phases marked "running" with no run behind them are interrupted, not running.

        A dashboard restart, a killed tool or a crash leaves the marker in place; the UI
        then paints half the workflow as live and a fresh run looks like it re-ran
        everything. Only phases in ``keep`` (the phases of the run in progress) stay
        "running".
        """
        keep = keep or set()
        changed: list[int] = []
        for key, entry in (self.meta.get("phases") or {}).items():
            try:
                number = int(key)
            except (TypeError, ValueError):
                continue
            if entry.get("status") == "running" and number not in keep:
                entry["status"] = "interrupted"
                entry["finished"] = entry.get("finished") or time.time()
                changed.append(number)
        if changed:
            self.save()
        return changed

    def phase_status(self, phase: int) -> str:
        return self.meta.get("phases", {}).get(str(phase), {}).get("status", "pending")

    @property
    def owner(self) -> str:
        """Account that created this engagement; ``local`` for CLI-created ones."""
        return str(self.meta.get("owner") or "local").lower()

    @owner.setter
    def owner(self, value: str) -> None:
        self.meta["owner"] = (value or "local").lower()

    def owned_by(self, username: str | None) -> bool:
        """Projects are private to the account that created them."""
        return self.owner == (username or "local").lower()

    def counts(self) -> dict:
        """Line counts of the canonical artifacts — the run's shape at a glance."""
        wanted = [
            "subs_passive.txt", "subs_active.txt", "subs_all.txt", "alive.txt",
            "urls_all.txt", "js_files.txt", "params.txt", "dirs.txt",
            "ports_open.txt", "takeover_candidates.txt", "secrets.txt",
            "origin_candidates.txt", "urls_api.txt", "urls_auth.txt",
        ]
        out = {}
        for name in wanted:
            path = self.artifacts / name
            if path.exists():
                with open(path, "rb") as fh:
                    out[name] = sum(1 for _ in fh)
        return out

    def log_path(self, phase: int) -> Path:
        return self.logs / f"phase{phase}.jsonl"


def load_or_create(base: Path, domain: str) -> Engagement:
    dom = scope_mod.normalise(domain)
    try:
        return Engagement.find(base, dom)
    except FileNotFoundError:
        return Engagement.create(dom, base)


def env_base() -> Path:
    """Where engagements live: $RECONX_HOME/engagements or ./engagements."""
    home = os.environ.get("RECONX_HOME")
    base = Path(home) if home else Path.cwd()
    return base / "engagements"
