"""The thirteen phases.

Each phase is a function ``phaseN(ctx) -> dict``. Rules every phase follows:

* **No hard dependency** on a single binary; the registry's fallback is used and
  the substitution is recorded in the notes.
* **Scope is enforced on output**, not just input: hosts discovered by a passive
  source are filtered through ``ctx.scope`` before they touch another tool.
* **Bounded work**: host/IP/endpoint counts are capped per profile so a
  400-host target cannot turn phase 9 into an eight-hour crawl.
* **Streaming, not buffering**: tools write artifacts; Python only counts lines
  and runs cheap filters.
"""

from __future__ import annotations

import json
import os
import re
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import registry, wordlists
from . import plan as plan_mod
from . import sanitize as sanitize_mod
from . import attacktools as attack_set
from .governor import Governor
from .runner import RunCancelled
from .runner import Runner, count_lines, dedupe_append, read_lines, write_lines
from .scope import Scope, normalise, root_domain
from .state import Engagement

# Caps that keep a run honest on small hardware. Overridden by --deep/--max-*.
CAPS = {
    "httpx_hosts": 5000,
    "whatweb_hosts": 40,
    "vhost_ips": 8,
    "crawl_hosts": 25,
    "param_endpoints": 25,
    "js_downloads": 200,
    "dir_hosts": 6,
    "ports_ips": 120,
    "nmap_hosts": 8,
    "nuclei_hosts": 800,
    "takeover_hosts": 3000,
    "attack_endpoints": 20,
}
# Permutation resolution is the one place where the input list can explode into the
# millions; cap it and resolve in batches so a timeout costs a batch, not the phase.
PERMUTE_CAP = 60_000
PERMUTE_BATCH = 20_000

CAPS_DEEP = {k: v * 4 for k, v in CAPS.items()}
CAPS_DEEP["js_downloads"] = 1200
CAPS_DEEP["dir_hosts"] = 40

GREP_CATEGORIES = {
    "urls_api.txt": r"\.(json|xml|graphql|gql)(\?|$)",
    "urls_backend.txt": r"\.(php|asp|aspx|jsp|cfm|cgi)(\?|$)",
    "urls_auth.txt": r"(login|signin|auth|oauth|reset|password|token)",
    "urls_upload.txt": r"(upload|file|download|image|media)",
    "urls_admin.txt": r"(admin|dashboard|internal|manage|console)",
    "urls_sensitive.txt": r"\.(env|bak|backup|old|config|conf|sql|log|dump|db|swp|zip|tar|tgz|gz|rar|7z|pem|key|crt|htpasswd|DS_Store)(\?|$)",
    "urls_redirect.txt": r"(redirect|callback|goto|return|dest=|r=|u=|url=|next=|continue=)",
    "urls_cloud.txt": r"(aws|amazonaws|s3|bucket|gcp|azure|token|apikey|api[_-]?key|secret)",
    "idor_candidates.txt": r"[0-9]{2,}",
}

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "aws_access_key"),
    (r"ASIA[0-9A-Z]{16}", "aws_temp_key"),
    (r"AIza[0-9A-Za-z\-_]{35}", "google_api_key"),
    (r"ghp_[0-9A-Za-z]{36}", "github_pat"),
    (r"github_pat_[0-9A-Za-z_]{40,}", "github_fine_grained"),
    (r"xox[baprs]-[0-9A-Za-z\-]{10,}", "slack_token"),
    (r"sk_live_[0-9A-Za-z]{20,}", "stripe_live"),
    (r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "private_key"),
    (r"(?i)(api[_-]?key|apikey|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "generic_cred"),
    (r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "jwt"),
]

# Well-known CNAME targets that indicate takeover candidates when unclaimed.
TAKEOVER_FINGERPRINTS = {
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3",
    "storage.googleapis.com": "GCS",
    "cloudfront.net": "CloudFront",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.azure.com": "Azure",
    "blob.core.windows.net": "Azure Blob",
    "trafficmanager.net": "Azure TM",
    "github.io": "GitHub Pages",
    "gitlab.io": "GitLab Pages",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "vercel.app": "Vercel",
    "ghost.io": "Ghost",
    "zendesk.com": "Zendesk",
    "readme.io": "ReadMe",
    "statuspage.io": "Statuspage",
    "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket",
    "pantheonsite.io": "Pantheon",
    "fastly.net": "Fastly",
    "akamaiedge.net": "Akamai",
    "unbouncepages.com": "Unbounce",
    "cargocollective.com": "Cargo",
    "aftership.com": "AfterShip",
    "desk.com": "Desk",
    "helpjuice.com": "Helpjuice",
    "helpscoutdocs.com": "HelpScout",
    "intercom.help": "Intercom",
    "ngrok.io": "ngrok",
    "wpengine.com": "WPEngine",
}


def _chrome_path() -> str | None:
    """Locate a Chrome/Chromium binary for gowitness (portable across distros)."""
    import shutil

    env = os.environ.get("RECONX_CHROME")
    if env and Path(env).exists():
        return env
    for name in ("google-chrome", "google-chrome-stable", "chromium",
                 "chromium-browser", "brave-browser", "microsoft-edge"):
        found = shutil.which(name)
        if found:
            return found
    return None


@dataclass
class Ctx:
    eng: Engagement
    runner: Runner
    gov: Governor
    deep: bool = False
    active: bool = False
    inject: bool = False
    only: str | None = None          # run this phase with a single tool (Workflow "Run")
    opts: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    phase: int | None = None
    attempted: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    budget: float | None = None      # seconds this phase may spend in total

    # ------------------------------------------------------------------ helpers
    def run_chunked(self, make_argv, out: str, items: list[str], *, chunk: int,
                    timeout: int, label: str = "", rate: int | None = None):
        """Run one tool over many inputs in batches, appending to the same artifact.

        This is the difference between "40 minutes, then 0 lines" and "5 minutes, 4 of 6
        batches kept": tools that write at the end (puredns resolve) or that never finish
        on a catch-all target (feroxbuster, nuclei) lose *everything* when the phase clock
        runs out. Batched, a timeout costs one batch and the artifact keeps growing.
        """
        if not items:
            return None
        if self.budget is not None and (self.budget - (time.time() - self.started)) <= 20:
            self.note(f"{label or out}: phase time budget already spent — nothing run")
            return self.runner.skip([label or out], "phase budget spent")
        batches = [items[i:i + max(1, chunk)] for i in range(0, len(items), max(1, chunk))]
        name = label or os.path.basename(str(make_argv(60)[0]))
        result = None
        done = 0
        empty_failures = 0
        for number, batch in enumerate(batches, start=1):
            if self.runner.cancelled():
                raise RunCancelled()
            per = timeout
            if self.budget is not None:
                remaining = self.budget - (time.time() - self.started)
                if remaining <= 20:
                    self.note(f"{name}: stopped after {done} of {len(items)} inputs — "
                              "phase time budget spent (run this phase alone for the rest)")
                    break
                per = int(min(timeout, max(90, remaining)))
            write_lines(self.path(".chunk_in.txt"), batch)
            result = self.run(make_argv(per), out, timeout=per, append=(number > 1))
            state = getattr(result, "state", "ok")
            done += len(batch)
            if state in ("timeout", "capped", "killed", "failed"):
                self.note(f"{name}: batch {number} of {len(batches)} {state} — "
                          f"kept {getattr(result, 'lines', 0)} line(s) from it")
                # A tool that dies immediately will die on every batch; stop after two
                # empty failures rather than walking the whole list.
                if not getattr(result, "lines", 0):
                    empty_failures += 1
                    if empty_failures >= 2:
                        self.note(f"{name}: two batches failed with no output — stopping "
                                  f"after {done} of {len(items)} inputs")
                        break
                else:
                    empty_failures = 0
        self.path(".chunk_in.txt").unlink(missing_ok=True)
        if done < len(items):
            self.note(f"{name}: covered {done} of {len(items)} inputs")
        return result

    @property
    def domain(self) -> str:
        return self.eng.domain

    @property
    def scope(self) -> Scope:
        return self.eng.scope

    @property
    def artifacts(self) -> Path:
        """Artifacts directory. Phases that need real paths (downloads, caches) use this."""
        return self.eng.artifacts

    @property
    def logs(self) -> Path:
        return self.eng.logs

    @property
    def reports(self) -> Path:
        return self.eng.reports

    @property
    def caps(self) -> dict:
        base = dict(CAPS_DEEP if self.deep else CAPS)
        for key, value in (self.opts.get("caps") or {}).items():
            if key in base:
                try:
                    base[key] = int(value)
                except (TypeError, ValueError):
                    pass
        return base

    def path(self, name: str) -> Path:
        return self.eng.artifact(name)

    def write(self, name: str, lines) -> int:
        """Write a canonical artifact — a no-op in dry-run.

        Dry-run executes no tools, so derived lists are empty; writing them
        would erase what a real run already collected (a dry-run phase 5 used to
        truncate alive.txt to zero lines).
        """
        if self.dry_run:
            return 0
        return write_lines(self.path(name), lines)

    def note(self, msg: str) -> None:
        self.notes.append(msg)
        self.runner._emit("note", message=msg)

    def wl(self, kind: str) -> Path | None:
        preferred = None
        if kind == "dns":
            preferred = self.gov.profile.dns_wordlist
        elif kind == "web":
            preferred = self.gov.profile.web_wordlist
        path = wordlists.resolve(kind, preferred)
        if path is None:
            self.note(f"no {kind} wordlist found — phase degraded (see `reconx wordlists`)")
        return path

    def is_address_target(self) -> bool:
        """True when there is no subdomain surface: an IP/CIDR, or a single-label name."""
        kind = str(self.eng.meta.get("target_kind") or "")
        if kind in ("ip", "cidr"):
            return True
        if self.domain and "." not in self.domain and ":" not in self.domain:
            return True                      # localhost, an internal shortname
        return bool(re.fullmatch(r"[0-9a-fA-F:.]+/\d{1,3}|[0-9a-fA-F:.]{2,}", self.domain or ""))

    def target_cidr(self) -> str:
        """The range to sweep, when the project is an address range."""
        for net in self.scope.nets:                 # CIDRs live here, not in entries
            return str(net)
        for entry in self.scope.entries:
            if "/" in entry:
                return entry
        return ""

    def wildcards(self) -> list[str]:
        """The project's wildcard domains, in the order they were added.

        A project may cover several (`*.acme.com`, `*.upstream.io`). Tools that take a
        single ``-d`` are run once per wildcard, in this order, rather than being pointed
        at one of them and silently ignoring the rest.
        """
        out: list[str] = []
        for entry in self.scope.entries:
            text = entry.strip().lower()
            if text.startswith("*.") and text[2:] not in out:
                out.append(text[2:])
        if not out and self.domain and not self.is_address_target():
            out.append(self.domain)
        return out

    def tool_input(self, source: str, kind: str, name: str = ".tool_in.txt") -> Path:
        """Sanitise an artifact into a shape the next tool can actually read.

        ``kind``: ``dns`` (hostnames), ``urls`` (absolute URLs), ``http`` (URLs or
        host:port), ``base`` (scheme+host+port only). An empty result is written as an
        empty file, so the caller can skip the tool instead of feeding it garbage.
        """
        lines = read_lines(self.path(source))
        patterns = self.exclusions()
        if patterns:
            from . import filters as filters_mod

            lines, hidden = filters_mod.filter_lines(lines, patterns)
            if hidden:
                self.note(f"{source}: {len(hidden)} entr{'y' if len(hidden) == 1 else 'ies'} "
                          f"excluded before {kind} tools")
        if kind == "dns":
            clean = sanitize_mod.dns_hosts(lines)
        elif kind == "urls":
            clean = sanitize_mod.urls(lines)
        elif kind == "base":
            clean = sanitize_mod.base_urls(lines)
        else:
            clean = sanitize_mod.http_targets(lines)
        if len(clean) != len(lines):
            self.note(f"{source}: normalised {len(lines)} line(s) to {len(clean)} "
                      f"usable {kind} entr{'y' if len(clean) == 1 else 'ies'}")
        write_lines(self.path(name), clean)
        return self.path(name)

    def run_per_wildcard(self, make_argv, out: str, *, timeout: int,
                         label: str = "", stdin_from: str | None = None,
                         kind: str = "dns") -> list:
        """Run one tool once per wildcard, appending, before moving to the next tool.

        ``subfinder -d acme.com`` runs to completion, then ``subfinder -d upstream.io``;
        nothing else starts in between. Pointed at a project with two wildcards, the old
        code used the first one and quietly ignored the rest.
        """

        results = []
        domains = self.wildcards()
        for number, domain in enumerate(domains):
            argv = make_argv(domain)
            if not argv:
                break
            stdin_path = None
            if stdin_from:
                lines = read_lines(self.path(stdin_from))
                if kind == "urls":
                    candidates = sanitize_mod.urls(lines)
                    wanted = [u for u in candidates
                              if sanitize_mod.host_of(u).endswith(domain)]
                else:
                    candidates = sanitize_mod.dns_hosts(lines)
                    wanted = [h for h in candidates if h == domain or h.endswith("." + domain)]
                if not wanted:
                    self.note(f"{label or os.path.basename(str(argv[0]))}: no input for "
                              f"{domain}")
                    continue
                write_lines(self.path(".wc_in.txt"), wanted)
                stdin_path = self.path(".wc_in.txt")
            result = self.run(argv, out, timeout=timeout, append=number > 0,
                              stdin_path=stdin_path)
            results.append(result)
            if getattr(result, "state", "") == "skipped":
                break                      # no budget left: do not ask the next wildcard
            if len(domains) > 1:
                self.note(f"{label or os.path.basename(str(argv[0]))}: {domain} → "
                          f"{getattr(result, 'lines', 0)} line(s)")
        self.path(".wc_in.txt").unlink(missing_ok=True)
        return results

    def probe_targets(self, hosts: list[str]) -> list[str]:
        """Hosts as an HTTP prober should receive them, with the target's ports kept.

        ``reconx init -d 10.0.0.5:8443`` normalises the domain to ``10.0.0.5``; probing
        the bare host then only ever touches 80/443 and the host:port target looked dead.
        """
        ports = [int(p) for p in (self.eng.meta.get("ports") or []) if str(p).isdigit()]
        if not ports or not hosts:
            return hosts
        out: list[str] = []
        for host in hosts:
            bare = "://" not in host and not re.search(r":\d{1,5}(?:/|$)", host)
            if not bare:
                out.append(host)
                continue
            out.extend(f"{host}:{port}" for port in ports[:4])
        return out

    def session_flags(self) -> list[str]:
        """Headers for tools that take repeated ``-H`` — empty when no session is set."""
        from . import sessions as sessions_mod

        return sessions_mod.flags(self.eng)

    def ferox_flags(self) -> list[str]:
        from . import sessions as sessions_mod

        return sessions_mod.ferox_flags(self.eng)

    def dirsearch_flags(self) -> list[str]:
        from . import sessions as sessions_mod

        return sessions_mod.dirsearch_flags(self.eng)

    def note_session(self) -> None:
        from . import sessions as sessions_mod

        if sessions_mod.active(self.eng):
            self.note(f"scanning signed in ({sessions_mod.summary(self.eng)})")

    def exclusions(self) -> list[str]:
        from . import filters as filters_mod

        return filters_mod.load(self.path(filters_mod.FILTER_FILE))

    def hosts(self, name: str, cap: int | None = None) -> list[str]:
        path = self.path(name)
        hosts = read_lines(path, limit=cap)
        keep, dropped = self.scope.filter_hosts(hosts)
        if dropped:
            self.note(f"{name}: dropped {dropped} out-of-scope entries")
        patterns = self.exclusions()
        if patterns:
            from . import filters as filters_mod

            keep, hidden = filters_mod.filter_lines(keep, patterns)
            if hidden:
                self.note(f"{name}: {len(hidden)} entr{'y' if len(hidden) == 1 else 'ies'} "
                          f"hidden by exclusion patterns")
        return keep

    def merge(self, sources: list[str], target: str, replace: bool = False) -> int:
        """Union sources into ``target`` (additive by default).

        This used to unlink the destination first, so a phase re-run whose tools
        returned nothing silently erased the corpus — a 20,003-URL ``urls_all.txt``
        became 8 lines. Merging is now additive: pass ``replace=True`` only when
        the caller is intentionally rebuilding from scratch.
        """
        dst = self.path(target)
        if self.dry_run:
            return 0
        if replace and dst.exists():
            dst.unlink()
        added = 0
        for src in sources:
            src_path = self.path(src)
            if src_path.exists() and src_path != dst:
                added += dedupe_append(src_path, dst)
        if not dst.exists():
            write_lines(dst, [])
        return added

    def on(self, key: str) -> bool:
        """Is this tool installed *and* switched on for the phase being run?

        ``only`` narrows a phase run to one tool ("Run" on a Workflow card): the phase keeps
        its dependency order, its artifacts and its notes, it just skips everything else.
        """
        if getattr(self, "only", None):
            return key == self.only and registry.available(key)
        return registry.available(key) and plan_mod.allows(key, self.phase)

    def order(self, keys) -> list[str]:
        """Enabled keys, in the order the plan puts them (falls back to the given order)."""
        return plan_mod.order_keys(self.phase, keys)

    def run(self, argv: list[str], out: str | None, *, fallback: list[dict] | None = None, **kw):
        """Run a tool; on failure try the declared alternatives into the same artifact.

        A tool that dies (bad flag for this build, upstream 502, timeout, memory cap) must
        not cost the phase its coverage: each fallback is run with ``append=True`` so the
        output merges additively, and the phase notes say which one rescued it. Fallbacks
        are explicit per call site — never guessed.
        """
        if self.runner.cancelled():
            raise RunCancelled()
        if self.budget is not None:
            remaining = self.budget - (time.time() - self.started)
            if remaining <= 45:
                # Better an honest "not attempted" than a tool that starts and is killed
                # half way, taking the rest of the phase with it.
                self.note(f"phase time budget spent — {os.path.basename(argv[0]) if argv else 'tool'} "
                          "not attempted (raise --deep or run this phase alone)")
                return self.runner.skip(argv or ["?"], "phase budget spent")
            asked = kw.get("timeout")
            if asked is None:
                kw["timeout"] = int(max(60, remaining))
            else:
                kw["timeout"] = int(min(asked, remaining))
        if argv:
            self.attempted.append(" ".join(str(part) for part in argv))
        result = self.runner.run(argv, out, **kw)
        state = getattr(result, "state", "ok")
        # A fallback is only relevant when the primary produced nothing: if it scanned
        # half the hosts before timing out, that half is coverage, and re-scanning it with
        # another tool doubles the traffic for the same answer.
        if not fallback or state in ("ok", "empty", "stopped", "skipped", "window"):
            return result
        if getattr(result, "lines", 0):
            self.note(f"{os.path.basename(argv[0])} {state} after {result.lines} line(s) — "
                      "keeping them instead of re-running with a fallback")
            return result
        self.note(f"{os.path.basename(argv[0])} {state} (rc {getattr(result, 'returncode', '?')}) — trying fallback")
        for alt in fallback:
            if self.runner.cancelled():
                raise RunCancelled()
            alt_argv = list(alt["argv"])
            alt_timeout = alt.get("timeout", kw.get("timeout"))
            alt_res = self.runner.run(alt_argv, out, append=True, timeout=alt_timeout,
                                      stdin_path=alt.get("stdin_path"))
            alt_state = getattr(alt_res, "state", "ok")
            if alt_state in ("ok", "empty"):
                self.note(f"fallback {os.path.basename(alt_argv[0])} {alt_state} "
                          f"({getattr(alt_res, 'lines', 0)} lines)")
                return alt_res
            self.note(f"fallback {os.path.basename(alt_argv[0])} {alt_state} — moving on")
        return result

    @property
    def dry_run(self) -> bool:
        return bool(getattr(self.runner, "dry_run", False))

    def elapsed(self) -> float:
        return time.time() - self.started


# --------------------------------------------------------------------------- meta
PHASES: dict[int, dict] = {
    1: {"name": "Passive subdomain enumeration", "active": False, "touches": False,
        "desc": "subfinder, assetfinder, crt.sh, chaos, findomain, github-subdomains"},
    2: {"name": "Active enumeration & bruteforce", "active": True, "touches": True,
        "desc": "puredns/dnsx bruteforce, gotator permutations, ffuf vhost fuzz"},
    3: {"name": "Merge, resolve & alive detection", "active": False, "touches": True,
        "desc": "httpx probe, screenshots, tech fingerprint (in-scope HTTP only)"},
    4: {"name": "URL & endpoint discovery", "active": False, "touches": True,
        "desc": "wayback, gau, katana, gospider, parameter mining"},
    5: {"name": "JavaScript & secret extraction", "active": False, "touches": True,
        "desc": "subjs, jsluice, source maps, trufflehog, regex sweep"},
    6: {"name": "Directory & sensitive file discovery", "active": True, "touches": True,
        "desc": "feroxbuster/ffuf, bfac, robots history, wayback files"},
    7: {"name": "Infrastructure mapping", "active": False, "touches": False,
        "desc": "asnmap -> ASN -> CIDR -> PTR, TLD expansion"},
    8: {"name": "WAF bypass & origin IP", "active": False, "touches": False,
        "desc": "favicon hashes, analytics pivots, CDN classification"},
    9: {"name": "Port scanning & services", "active": True, "touches": True,
         "desc": "naabu, nmap version scan, network templates"},
    10: {"name": "Automated vulnerability scanning", "active": True, "touches": True,
         "desc": "nuclei (and sqlmap/dalfox only with --inject)"},
    11: {"name": "Subdomain takeover detection", "active": False, "touches": True,
         "desc": "subzy, CNAME fingerprinting, dangling-target confirmation"},
    12: {"name": "GitHub & source intelligence", "active": False, "touches": False,
         "desc": "gitdorker, trufflehog github, metadata extraction"},
    13: {"name": "Virtual host enumeration", "active": True, "touches": True,
        "desc": "Host: FUZZ against discovered IPs, TLS-cert hostnames"},
    14: {"name": "Per-class attack-tool sweep", "active": True, "touches": True,
         "desc": "XSS, SQLi, CMDi/SSTI, LFI, SSRF, cache, smuggling, 403 bypass, GraphQL, "
                 "secrets, exposed git — whichever catalogue tools are installed"},
}


def meta(n: int) -> dict:
    return {"id": n, **PHASES[n]}


# ------------------------------------------------------------------ phase 1
HOST_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)


def extract_hosts(path: Path, keep_extra: bool = False) -> int:
    """Rewrite a noisy artefact into one host per line.

    Several of these tools print ASCII banners, colour codes and prose on the
    same stream as their results (analyticsrelationships, cdncheck, metafinder).
    Extracting hosts keeps the artefact usable by the next phase and keeps
    banners out of the log.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    found = {m.group(1).lower().strip(".") for m in HOST_RE.finditer(text)}
    found.discard("")
    if not found:
        return 0
    write_lines(path, sorted(found))
    return len(found)


JSLEAK_LINE = re.compile(r"\[\+\]\s*Found\s+(link|secret):\s*\[(.+?)\](?:\s+in\s+\[(.+?)\])?")


def parse_jsleak(path: Path) -> tuple[list[str], list[str]]:
    """jsleak prints ``[+] Found link: [url] in [source]`` — keep both kinds."""
    links: list[str] = []
    secrets: list[str] = []
    for line in read_lines(path):
        match = JSLEAK_LINE.search(line)
        if not match:
            continue
        kind, value, source = match.group(1), match.group(2).strip(), (match.group(3) or "").strip()
        if kind == "link":
            if value.startswith("http"):
                links.append(value)
        else:
            secrets.append(f"{source or 'jsleak'}\tjsleak-{kind}\t{value[:160]}")
    return links, secrets


def parse_jsluice(path: Path) -> list[str]:
    """jsluice secrets emits JSON lines with kind/data/filename (values truncated)."""
    out: list[str] = []
    for line in read_lines(path):
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        data = row.get("data") or {}
        value = data.get("key") or data.get("secret") or data.get("value") or ""
        label = row.get("kind") or "jsluice"
        filename = row.get("filename") or "js"
        if value:
            out.append(f"{filename}\tjsluice-{label}\t{str(value)[:160]}")
    return out


def _ct_from_crtsh(text: str, dom: str) -> set[str]:
    """crt.sh JSON array -> hostnames under ``dom``."""
    out: set[str] = set()
    for row in json.loads(text):
        for name in str(row.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name.endswith(dom) and " " not in name:
                out.add(name)
    return out


def phase1_passive(ctx: Ctx) -> dict:
    if ctx.is_address_target():
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["address target — no subdomains to scrape; run phase 3 for the "
                          "live-host sweep, then phase 5 and 11"]}

    dom, prof = ctx.domain, ctx.gov.profile
    produced: list[str] = []
    used: list[str] = []

    # One tool at a time, and inside it one wildcard at a time: acme.com fully, then
    # upstream.io, then move on. A project with several wildcards used to scan only the
    # first, so half its surface never appeared in the results.
    if ctx.on("subfinder"):
        ctx.run_per_wildcard(
            lambda d: ["subfinder", "-d", d, "-all", "-recursive", "-silent"],
            "subs_subfinder.txt", timeout=420, label="subfinder")
        produced.append("subs_subfinder.txt"); used.append("subfinder")
    else:
        ctx.note("subfinder missing — passive coverage relies on crt.sh only")

    if ctx.on("assetfinder"):
        ctx.run_per_wildcard(lambda d: ["assetfinder", "--subs-only", d],
                             "subs_assetfinder.txt", timeout=180, label="assetfinder")
        produced.append("subs_assetfinder.txt"); used.append("assetfinder")

    # Certificate transparency: always possible with curl, no API key.
    # Certificate transparency without a key. crt.sh is the primary but it 502s for
    # minutes at a time (a 94 s wait for a 502), so every source is tried over HTTPS
    # with a short timeout and the phase moves on instead of stalling the round.
    # Certificate transparency, one wildcard at a time: crt.sh is the primary but it 502s
    # for minutes at a stretch (a 94 s wait for a 502), so every source is tried over HTTPS
    # with a short timeout and the phase moves on instead of stalling the round.
    hosts: set[str] = set()
    ct_source = ""
    ct_errors: list[str] = []
    if ctx.on("crt.sh"):
        for wc in ctx.wildcards():
            ct_sources = (
                ("crt.sh", f"https://crt.sh/?q=%25.{wc}&output=json",
                 lambda data, d=wc: _ct_from_crtsh(data, d)),
                ("crt.sh(identity)", f"https://crt.sh/?identity=%25.{wc}&output=json",
                 lambda data, d=wc: _ct_from_crtsh(data, d)),
                ("certspotter", f"https://api.certspotter.com/v1/issuances?domain={wc}"
                                "&include_subdomains=true&expand=dns_names",
                 lambda data, d=wc: {n.strip().lower().lstrip("*.")
                                     for row in json.loads(data)
                                     for n in (row.get("dns_names") or [])
                                     if n.strip().lower().lstrip("*.").endswith(d)}),
                ("otx", f"https://otx.alienvault.com/api/v1/indicators/domain/{wc}/passive_dns",
                 lambda data, d=wc: {row.get("hostname", "").strip().lower()
                                     for row in (json.loads(data).get("passive_dns") or [])
                                     if row.get("hostname", "").strip().lower().endswith(d)}),
                ("hackertarget", f"https://api.hackertarget.com/hostsearch/?q={wc}",
                 lambda data, d=wc: {line.split(",")[0].strip().lower()
                                     for line in data.splitlines()
                                     if "," in line
                                     and line.split(",")[0].strip().lower().endswith(d)}),
            )
            for name, url, parse in ct_sources:
                if not url.lower().startswith("https://"):
                    continue
                res = ctx.run(["curl", "-fsSL", "--max-time", "25", "--retry", "1",
                               "--retry-delay", "1", url], "subs_crtsh_raw.json", timeout=40)
                raw = ctx.path("subs_crtsh_raw.json")
                if not raw.exists() or not raw.stat().st_size:
                    ct_errors.append(f"{name} ({wc}): {getattr(res, 'state', 'failed')}")
                    continue
                try:
                    found = parse(raw.read_text(encoding="utf-8", errors="replace"))
                except (json.JSONDecodeError, AttributeError, TypeError):
                    ct_errors.append(f"{name} ({wc}): non-JSON reply (rate limited or blocked)")
                    continue
                if found:
                    hosts |= found
                    ct_source = name if ct_source in ("", name) else "mixed"
                    break
                ct_errors.append(f"{name} ({wc}): no matching hosts")
    if ct_source:
        ctx.note(f"certificate transparency: {len(hosts)} hosts from {ct_source}")
    elif ct_errors and not ctx.dry_run:
        ctx.note("certificate transparency unavailable — " + "; ".join(ct_errors[:3]))
    write_lines(ctx.path("subs_crtsh.txt"), sorted(hosts))
    produced.append("subs_crtsh.txt")
    used.append(f"CT ({ct_source or 'none'})")
    ctx.path("subs_crtsh_raw.json").unlink(missing_ok=True)

    if ctx.on("chaos"):
        # no key check up front: chaos fails on its own and the failure is reported,
        # which is the difference between "skipped" and "tried and needs a key"
        results = ctx.run_per_wildcard(lambda d: ["chaos", "-d", d, "-silent"],
                                       "subs_chaos.txt", timeout=180, label="chaos")
        res = results[0] if results else None
        produced.append("subs_chaos.txt"); used.append("chaos")
        if getattr(res, "state", "") in ("failed", "needs-key", "empty"):
            ctx.note("chaos produced nothing — it needs PDCP_API_KEY "
                     "(Settings → API keys); the other sources still cover this round")

    if ctx.on("findomain"):
        ctx.run_per_wildcard(lambda d: ["findomain", "-t", d, "-q"],
                             "subs_findomain.txt", timeout=300, label="findomain")
        produced.append("subs_findomain.txt"); used.append("findomain")

    if ctx.on("github-subdomains"):
        token = os.environ.get("GITHUB_TOKEN", "")
        argv = ["github-subdomains", "-d", dom, "-silent"]
        if token:
            argv += ["-t", token]
        res = ctx.run(argv, "subs_github.txt", timeout=300)
        produced.append("subs_github.txt"); used.append("github-subdomains")
        if getattr(res, "state", "") in ("failed", "needs-key", "empty") and not token:
            ctx.note("github-subdomains produced nothing — it needs GITHUB_TOKEN "
                     "(Settings → API keys) to search code")

    if ctx.on("amass"):
        # amass is slow but it is part of the round: bounded, and once per wildcard
        ctx.run_per_wildcard(lambda d: ["amass", "enum", "-d", d, "-silent",
                                        "-timeout", "10"],
                             "subs_amass.txt", timeout=600, label="amass")
        produced.append("subs_amass.txt"); used.append("amass")

    total = ctx.merge(produced, "subs_passive.txt")
    keep, dropped = ctx.scope.filter_hosts(read_lines(ctx.path("subs_passive.txt")))
    write_lines(ctx.path("subs_passive.txt"), keep)
    if dropped:
        ctx.note(f"passive: dropped {dropped} hosts outside {ctx.scope.summary()}")
    return {"count": len(keep), "artifacts": produced + ["subs_passive.txt"],
            "tools": used, "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 2
def phase2_active(ctx: Ctx) -> dict:
    if ctx.is_address_target():
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["address target — nothing to brute force by name; phase 11 scans "
                          "its ports"]}

    dom = ctx.domain
    prof = ctx.gov.profile
    wl = ctx.wl("dns")
    produced: list[str] = []
    used: list[str] = []

    if wl is None:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["no DNS wordlist; install SecLists or set RECONX_WORDLIST_DIR"]}

    resolvers = wordlists.resolvers_file() or wordlists.seed_resolvers()
    if ctx.on("puredns") and ctx.on("massdns") and resolvers:
        ctx.run_per_wildcard(
            lambda d: ["puredns", "bruteforce", str(wl), d, "-r", str(resolvers), "-q",
                       "--rate-limit", str(prof.httpx_threads * 30)],
            "subs_puredns.txt", timeout=1800, label="puredns")
        ctx.attempted.append("massdns")   # puredns shells out to massdns
        produced.append("subs_puredns.txt"); used.append("puredns")
    elif ctx.on("dnsx"):
        ctx.run(["dnsx", "-d", dom, "-w", str(wl), "-silent", "-t",
                 str(prof.httpx_threads)], "subs_dnsx.txt", timeout=1800)
        produced.append("subs_dnsx.txt"); used.append("dnsx (puredns fallback)")
        if not resolvers:
            ctx.note("no resolver list; dnsx used system resolvers")

    if ctx.on("dnscan"):
        # the wrapper pins the interpreter that has netaddr/dnspython baked in
        ctx.run([*registry.get("dnscan").launch(), "-d", dom, "-w", str(wl), "-t", "50"],
                "subs_dnscan.txt", timeout=1800)
        produced.append("subs_dnscan.txt"); used.append("dnscan")

    # Live certificate monitoring is long-running; report the option, don't block.
    if ctx.on("gungnir"):
        # gungnir streams certificate transparency forever; run it bounded so the tool is
        # actually exercised in the round instead of only being mentioned in a note
        write_lines(ctx.path(".gungnir_roots.txt"), [dom])
        ctx.run(["gungnir", "-r", str(ctx.path(".gungnir_roots.txt")), "-j"],
                "subs_gungnir.txt", timeout=120, window=True)
        ctx.path(".gungnir_roots.txt").unlink(missing_ok=True)
        if ctx.path("subs_gungnir.txt").exists():
            produced.append("subs_gungnir.txt"); used.append("gungnir (120s window)")

    ctx.merge(produced, "subs_active.txt")
    base = read_lines(ctx.path("subs_active.txt"))

    # Permutations from what we already know (cheap, high yield).
    if ctx.on("gotator") and base:
        write_lines(ctx.path(".subs_for_perm.txt"), base)
        ctx.run(["gotator", "-sub", str(ctx.path(".subs_for_perm.txt")),
                 "-perm", str(wl), "-depth", "1", "-numbers", "3", "-mindup"],
                "subs_permuted_raw.txt", timeout=600)
        raw = ctx.path("subs_permuted_raw.txt")
        if raw.exists() and count_lines(raw):
            permuted = read_lines(raw)
            # gotator on a big base list yields millions of candidates; puredns resolve
            # writes only when it finishes, so a 1200 s timeout returned nothing at all
            # (three engagements in a row). Batched, each timeout costs one batch.
            if len(permuted) > PERMUTE_CAP:
                ctx.note(f"{len(permuted):,} permutations — resolving the first "
                         f"{PERMUTE_CAP:,} (cap)")
                permuted = permuted[:PERMUTE_CAP]
            if ctx.on("puredns") and resolvers:
                ctx.run_chunked(
                    lambda secs: ["puredns", "resolve", str(ctx.path(".chunk_in.txt")),
                                  "-r", str(resolvers), "-q",
                                  "--rate-limit", str(max(600, prof.httpx_threads * 20))],
                    "subs_permuted.txt", permuted, chunk=PERMUTE_BATCH,
                    timeout=600, label="puredns resolve")
            elif ctx.on("dnsx"):
                ctx.run_chunked(
                    lambda secs: ["dnsx", "-silent", "-t", str(prof.httpx_threads)],
                    "subs_permuted.txt", permuted, chunk=PERMUTE_BATCH,
                    timeout=600, label="dnsx resolve")
        if ctx.path("subs_permuted.txt").exists():
            used.append("gotator")

    if ctx.on("ffuf"):
        ctx.run(["ffuf", "-u", f"https://FUZZ.{dom}/", "-w", str(wl),
                 "-mc", "200,301,302,403", "-ac", "-t", str(prof.ffuf_threads),
                 "-timeout", "8", "-s"],
                "subs_ffuf_raw.txt", timeout=1800)
        raw = ctx.path("subs_ffuf_raw.txt")
        if raw.exists():
            found = [line.strip() for line in read_lines(raw) if line.strip()]
            write_lines(ctx.path("subs_ffuf.txt"), found)
            used.append("ffuf")

    total = ctx.merge(["subs_active.txt", "subs_permuted.txt", "subs_ffuf.txt"],
                      "subs_active.txt")
    keep, dropped = ctx.scope.filter_hosts(read_lines(ctx.path("subs_active.txt")))
    write_lines(ctx.path("subs_active.txt"), keep)
    ctx.path(".subs_for_perm.txt").unlink(missing_ok=True)
    return {"count": len(keep), "artifacts": produced + ["subs_active.txt"],
            "tools": used, "notes": list(ctx.notes)}


def _resolved_ips(ctx: "Ctx", limit: int = 10) -> list[str]:
    """IPv4 addresses we already know about (phase 3/5 artifacts), newest source first."""
    out: list[str] = []
    for name in ("infra_ips.txt", "alive.txt"):
        path = ctx.path(name)
        if not path.exists():
            continue
        for line in read_lines(path, limit=500):
            candidate = line.split("//", 1)[-1].split("/")[0].split(":")[0].strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", candidate) and candidate not in out:
                out.append(candidate)
            if len(out) >= limit:
                return out
    return out


# ------------------------------------------------------------------ phase 3
def phase3_infra(ctx: Ctx) -> dict:
    dom = ctx.domain
    produced: list[str] = []
    used: list[str] = []
    asns: set[str] = set()

    # An address project starts here: there are no names to scrape or brute force, so the
    # first useful step is finding which addresses in the range answer at all. Without it
    # phases 5 and 11 had nothing to probe and reported "no hosts".
    cidr = ctx.target_cidr()
    if cidr and not ctx.is_address_target():
        # A domain project may have been given an IP range through the scope form
        # ("IP range — 203.0.113.0/24"). Sweep it here so phases 5 and 11 have addresses;
        # otherwise the range sat in scope and nothing ever scanned it.
        ctx.run(["nmap", "-sn", "-n", "--max-retries", "1", "-T4", cidr],
                "nmap_sweep.txt", timeout=600)
        live = sorted({
            match.group(1)
            for line in read_lines(ctx.path("nmap_sweep.txt"))
            if (match := re.search(r"Nmap scan report for (?:\S+ \()?([\d.]+)\)?", line))
        })
        if live:
            existing = read_lines(ctx.path("infra_ips.txt"))
            write_lines(ctx.path("infra_ips.txt"), sorted(set(existing) | set(live)))
            produced.append("nmap_sweep.txt"); produced.append("infra_ips.txt")
            used.append(f"nmap -sn ({len(live)} in {cidr})")
            ctx.note(f"scope range {cidr}: {len(live)} live host(s) added to the scan list")

    if ctx.is_address_target():
        if cidr:
            ctx.run(["nmap", "-sn", "-n", "--max-retries", "1", "-T4", cidr],
                    "nmap_sweep.txt", timeout=600)
            live = sorted({
                match.group(1)
                for line in read_lines(ctx.path("nmap_sweep.txt"))
                if (match := re.search(r"Nmap scan report for (?:\S+ \()?([\d.]+)\)?", line))
            })
            write_lines(ctx.path("infra_ips.txt"), live)
            produced.append("nmap_sweep.txt"); produced.append("infra_ips.txt")
            used.append(f"nmap -sn ({len(live)} live)")
            ctx.note(f"address target: {len(live)} live host(s) in {cidr}")
        else:
            write_lines(ctx.path("infra_ips.txt"), [dom])
            produced.append("infra_ips.txt")
            ctx.note(f"address target: scanning {dom} directly")
        return {"count": count_lines(ctx.path("infra_ips.txt")), "artifacts": produced,
                "tools": used, "notes": list(ctx.notes)}

    if ctx.on("asnmap"):
        # ASN by *domain* is a DNS lookup under the hood: on a CDN-fronted host it returns
        # the CDN's ASN, and for a bare apex with no A record it returns nothing at all.
        # Try the registrable domain first, then the IPs phase 5 discovered.
        res = ctx.run(["asnmap", "-d", root_domain(dom), "-silent"], "asnmap_raw.txt",
                      timeout=180)

        def _collect(path) -> int:
            found = 0
            for line in read_lines(path):
                m = re.search(r"AS(\d{2,})", line, re.I)
                if m:
                    asns.add(f"AS{m.group(1)}"); found += 1
            return found

        got = _collect(ctx.path("asnmap_raw.txt"))
        if not got and getattr(res, "state", "") not in ("needs-key", "skipped", "stopped"):
            ips = _resolved_ips(ctx)[:10]
            if ips:
                alt = ctx.run(["asnmap", "-i", ",".join(ips), "-silent"],
                              "asnmap_ips.txt", timeout=180)
                got = _collect(ctx.path("asnmap_ips.txt"))
                if got:
                    produced.append("asnmap_ips.txt")
                    ctx.note(f"asnmap: no ASN for {root_domain(dom)} — mapped the "
                             f"{len(ips)} resolved IPs instead ({got} rows)")
                elif getattr(alt, "state", "") == "needs-key":
                    res = alt
        produced.append("asnmap_raw.txt"); used.append("asnmap")
        if getattr(res, "state", "") == "needs-key":
            ctx.note("asnmap stopped at its API-key prompt — paste a ProjectDiscovery "
                     "key in Settings → API keys (PDCP_API_KEY); reconx also writes it to "
                     "~/.pdcp/credentials.yaml, then rerun phase 3")
        elif not asns and not ctx.dry_run:
            ctx.note(f"asnmap returned no ASN for {root_domain(dom)} or its resolved IPs "
                     "(private/CDN address space or no record)")
    else:
        ctx.note("asnmap missing — infrastructure mapping limited to PTR/TLD pivots")
    if ctx.on("spk"):
        ctx.run(["spk", "-json", "-s", root_domain(dom).split(".")[0]], "spk.json", timeout=180)
        try:
            for row in json.loads(ctx.path("spk.json").read_text(encoding="utf-8")):
                if row.get("asn"):
                    asns.add(f"AS{row['asn']}" if not str(row['asn']).upper().startswith("AS")
                             else str(row["asn"]).upper())
        except Exception:
            pass
        produced.append("spk.json"); used.append("spk")

    write_lines(ctx.path("asns.txt"), sorted(asns))

    cidrs: set[str] = set()
    for asn in sorted(asns)[:5]:
        ctx.run(["whois", "-h", "whois.radb.net", "--", f"-i origin {asn}"],
                f"whois_{asn}.txt", timeout=120)
        path = ctx.path(f"whois_{asn}.txt")
        if path.exists():
            for line in read_lines(path):
                for m in re.finditer(r"(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})", line):
                    cidrs.add(m.group(1))
    write_lines(ctx.path("cidrs.txt"), sorted(cidrs))
    if cidrs:
        used.append("whois(radb)")

    ips: set[str] = set()
    cap_ip = 1024 if not ctx.deep else 8192
    for cidr in sorted(cidrs)[:24]:
        try:
            import ipaddress

            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if net.num_addresses > 4096 and not ctx.deep:
            continue
        for ip in list(net.hosts())[: max(1, cap_ip // max(1, len(cidrs)))]:
            ips.add(str(ip))
        if len(ips) >= cap_ip:
            break
    # Union, never replace: the sweep already put live addresses here, and overwriting
    # them with the ASN/PTR set is how phase 5 ended up with nothing to probe.
    merged = sorted(set(ips) | set(read_lines(ctx.path("infra_ips.txt"))))
    write_lines(ctx.path("infra_ips.txt"), merged)
    produced.append("infra_ips.txt")
    if ips:
        ctx.note(f"infra: {len(cidrs)} CIDRs -> {len(ips)} IPs (capped for resource safety)")

    if ips and ctx.on("dnsx"):
        write_lines(ctx.path(".ptr_input.txt"), sorted(ips)[:2048])
        ctx.run(["dnsx", "-ptr", "-resp-only", "-silent", "-t", str(ctx.gov.profile.httpx_threads)],
                "ptr_domains.txt", stdin_path=ctx.path(".ptr_input.txt"), timeout=900)
        produced.append("ptr_domains.txt"); used.append("dnsx -ptr")
        ctx.path(".ptr_input.txt").unlink(missing_ok=True)

    if ctx.on("tldbrute"):
        ctx.run(["tldbrute", "-d", root_domain(dom)], "tld_variants.txt", timeout=600)
        produced.append("tld_variants.txt"); used.append("tldbrute")

    swept = count_lines(ctx.path("infra_ips.txt"))
    return {"count": max(len(ips), swept), "artifacts": produced + ["asns.txt", "cidrs.txt"],
            "tools": used, "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 4
def phase4_origin(ctx: Ctx) -> dict:
    dom = ctx.domain
    produced: list[str] = []
    used: list[str] = []
    candidates: set[str] = set()

    if ctx.on("favirecon"):
        ctx.run(["favirecon", "-u", f"https://{dom}/", "-v"], "favicon_hash.txt", timeout=180)
        produced.append("favicon_hash.txt"); used.append("favirecon")
        for line in read_lines(ctx.path("favicon_hash.txt")):
            m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
            if m:
                candidates.add(m.group(1))
    elif ctx.on("httpx"):
        ctx.note("favirecon missing — falling back to httpx favicon hashing")
        ctx.run(["httpx", "-u", f"https://{dom}/", "-favicon", "-silent"],
                "favicon_hash.txt", timeout=120)
        produced.append("favicon_hash.txt"); used.append("httpx -favicon")

    if ctx.on("analyticsrelationships"):
        # The tool takes one URL (it follows that page's GA/GTM id to sibling
        # domains); it does not read stdin, so ask it per live host.
        targets = (ctx.hosts("alive.txt", cap=3) or [dom])
        out = ctx.path("analytics_related.txt")
        wrote = False
        for index, host in enumerate(targets):
            url = host if "://" in host else f"https://{host.lstrip('*')}/"
            res = ctx.run(["analyticsrelationships", "-u", url], "analytics_related.txt",
                          timeout=180, append=index > 0,
                          env={"PYTHONWARNINGS": "ignore"})
            if out.exists() and out.stat().st_size:
                wrote = True
        if wrote:
            found = extract_hosts(out)
            produced.append("analytics_related.txt")
            used.append(f"analyticsrelationships ({found} related)")
        else:
            ctx.note("analyticsrelationships found no GA/GTM id on the probed pages")

    if ctx.on("cdncheck") and ctx.path("alive.txt").exists():
        # cdncheck's input flag is -i/-input; "-l" exits 2 with a usage dump.
        ctx.run(["cdncheck", "-i", str(ctx.path("alive.txt")), "-silent", "-resp"],
                "cdn_classification.txt", timeout=300)
        produced.append("cdn_classification.txt"); used.append("cdncheck")

    if ctx.on("favfreak"):
        ctx.note("favfreak needs its own venv + Shodan key; run it manually for cross-IP matching")

    write_lines(ctx.path("origin_candidates.txt"), sorted(candidates))
    if not candidates:
        ctx.note("origin: no candidate IPs from passive methods — try Shodan `http.favicon.hash:` or securitytrails")
    return {"count": len(candidates), "artifacts": produced + ["origin_candidates.txt"],
            "tools": used, "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 5
def phase5_alive(ctx: Ctx) -> dict:
    prof = ctx.gov.profile
    produced: list[str] = []
    used: list[str] = []

    ctx.merge(["subs_passive.txt", "subs_active.txt", "ptr_domains.txt",
               "origin_candidates.txt", "alive.txt"], "subs_all.txt")
    all_hosts = ctx.hosts("subs_all.txt")
    # addresses discovered by the sweep belong in the probe list even when the project is
    # domain-based: a CIDR added through the scope form is part of the surface
    swept = [ip for ip in read_lines(ctx.path("infra_ips.txt"))
             if re.fullmatch(r"[0-9a-fA-F:.]+", ip)]
    if swept:
        all_hosts = list(dict.fromkeys(all_hosts + swept))
    if not all_hosts:
        # An IP (or CIDR) target has no subdomains to scrape: phase 1 finds nothing and
        # every later phase then reported "no hosts to probe", so `-d 10.0.0.5:8443`
        # never scanned anything. Seed the probe list with the address itself.
        seeds = [entry for entry in ctx.scope.entries
                 if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?", entry)]
        if not seeds and (re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ctx.domain)
                          or ctx.is_address_target()):
            seeds = [ctx.domain]
        swept = read_lines(ctx.path("infra_ips.txt"))
        if swept:
            seeds = swept
        if seeds:
            all_hosts = seeds[:1] if seeds[0].count("/") == 1 else [
                entry.split("/")[0] if "/" in entry else entry for entry in seeds]
            write_lines(ctx.path("subs_all.txt"), all_hosts)
            ctx.note(f"no subdomains for an address target — probing "
                     f"{len(all_hosts)} live address(es)")
    write_lines(ctx.path("subs_all.txt"), all_hosts)
    produced.append("subs_all.txt")
    if not all_hosts:
        return {"count": 0, "artifacts": produced, "tools": [],
                "notes": ["no hosts to probe — run phase 1 first"] + list(ctx.notes)}

    # httpx probes both schemes itself: hand it host[:port], never a wildcard or a path
    # httpx probes both schemes itself: give it host[:port], never a wildcard or a path.
    # The project's own ports are carried in (see probe_targets), so an IP:PORT target is
    # probed on its port instead of 80/443.
    targets = ctx.probe_targets(all_hosts[: ctx.caps["httpx_hosts"]])
    write_lines(ctx.path(".httpx_in.txt"),
                sanitize_mod.http_targets(targets)[: ctx.caps["httpx_hosts"]])
    if ctx.on("httpx"):
        ctx.note_session()
        ctx.run(["httpx", "-silent", "-status-code", "-content-length", "-web-server",
                 "-title", "-tech-detect", "-follow-redirects",
                 *ctx.session_flags(),
                 "-threads", str(prof.httpx_threads), "-timeout", "10",
                 "-rate-limit", str(max(20, prof.httpx_threads * 2))],
                "alive_raw.txt", stdin_path=ctx.path(".httpx_in.txt"), timeout=1800)
        produced.append("alive_raw.txt"); used.append("httpx")
        urls = []
        for line in read_lines(ctx.path("alive_raw.txt")):
            m = re.match(r"(https?://\S+)", line)
            if m:
                urls.append(m.group(1))
        ctx.write("alive.txt", urls)
        ctx.write("alive_enriched.txt", read_lines(ctx.path("alive_raw.txt")))
        produced += ["alive.txt", "alive_enriched.txt"]
    else:
        ctx.note("httpx missing — alive detection skipped (install: reconx install --tool httpx)")
    ctx.path(".httpx_in.txt").unlink(missing_ok=True)

    alive = read_lines(ctx.path("alive.txt"))
    if alive and ctx.on("whatweb"):
        sample = sanitize_mod.urls(alive)[: ctx.caps["whatweb_hosts"]]
        write_lines(ctx.path(".whatweb_in.txt"), sample)
        ctx.run(["whatweb", "-i", str(ctx.path(".whatweb_in.txt")), "-a", "3",
                 "-t", str(prof.ffuf_threads), "--log-brief", str(ctx.path("whatweb.txt"))],
                None, timeout=900)
        ctx.path(".whatweb_in.txt").unlink(missing_ok=True)
        if ctx.path("whatweb.txt").exists():
            produced.append("whatweb.txt"); used.append("whatweb")

    if alive and ctx.on("gowitness"):
        write_lines(ctx.path(".gowitness_in.txt"), alive[: ctx.caps["httpx_hosts"]])
        argv = ["gowitness", "scan", "file",
                "-f", str(ctx.path(".gowitness_in.txt")),
                "-s", str(ctx.eng.screenshots),
                "-t", str(max(2, prof.katana_concurrency + 2)),
                "--timeout", "30",
                "--screenshot-format", "jpeg",
                "--write-db",
                "--write-db-uri", f"sqlite://{ctx.eng.root / 'gowitness.sqlite'}",
                "-q"]
        chrome = _chrome_path()
        if chrome:
            argv += ["--chrome-path", chrome]
        ctx.run(argv, None, timeout=1800)
        ctx.path(".gowitness_in.txt").unlink(missing_ok=True)
        shots = list(ctx.eng.screenshots.rglob("*.png")) + list(ctx.eng.screenshots.rglob("*.jpeg"))
        if shots:
            produced.append("screenshots/"); used.append("gowitness")
            ctx.note(f"screenshots: {len(shots)} captured -> {ctx.eng.screenshots}")
    elif alive:
        ctx.note("gowitness missing — no screenshots (reconx install --tool gowitness)")

    return {"count": len(alive), "artifacts": produced, "tools": used,
            "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 6
def phase6_vhost(ctx: Ctx) -> dict:
    prof = ctx.gov.profile
    wl = ctx.wl("dns")
    ips = read_lines(ctx.path("infra_ips.txt"), limit=ctx.caps["vhost_ips"])
    produced: list[str] = []
    used: list[str] = []
    if not ips:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["no IPs from phase 3 — vhost fuzzing needs a known IP"]}
    if wl is None or not ctx.on("ffuf"):
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["need ffuf + a DNS wordlist for vhost fuzzing"]}

    found: list[str] = []
    for ip in ips:
        res = ctx.run(["ffuf", "-u", f"http://{ip}/", "-w", str(wl),
                       "-H", f"Host: FUZZ.{ctx.domain}", "-fs", "0",
                       "-mc", "200,301,302,401,403", "-ac", "-s", "-t",
                       str(prof.ffuf_threads), "-timeout", "8"],
                      f"vhost_{ip.replace('.', '_')}.txt", timeout=900)
        if res.lines:
            used.append("ffuf")
            produced.append(f"vhost_{ip.replace('.', '_')}.txt")
            found += [f"{ip} {line}" for line in read_lines(ctx.path(res.out_path.name), limit=200)]

    if ctx.on("hosthunter"):
        write_lines(ctx.path(".hh_in.txt"), ips)
        ctx.run([*registry.get("hosthunter").launch(), str(ctx.path(".hh_in.txt"))],
                "vhost_hosthunter.txt", timeout=600)
        ctx.path(".hh_in.txt").unlink(missing_ok=True)
        if ctx.path("vhost_hosthunter.txt").exists():
            produced.append("vhost_hosthunter.txt"); used.append("hosthunter")
            found += read_lines(ctx.path("vhost_hosthunter.txt"), limit=500)

    write_lines(ctx.path("vhosts.txt"), sorted(set(found)))
    return {"count": len(set(found)), "artifacts": produced + ["vhosts.txt"],
            "tools": used, "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 7
def phase7_urls(ctx: Ctx) -> dict:
    prof = ctx.gov.profile
    produced: list[str] = []
    used: list[str] = []
    alive = ctx.hosts("alive.txt")
    if not alive:
        alive = ctx.hosts("subs_all.txt", cap=ctx.caps["crawl_hosts"])
    if not alive:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["no live hosts — run phase 5"]}

    # Built-in Wayback CDX harvest first: it covers the whole domain in one
    # request and does not depend on a tool. gau/waybackurls hit third-party
    # index hosts that are frequently blocked from a VPS (Common Crawl was
    # unreachable here while web.archive.org answered fine).
    harvest_dir = ctx.artifacts / "harvest"
    if not ctx.dry_run:
        harvest_dir.mkdir(exist_ok=True)
    cdx_rows = 0
    previous_cdx = read_lines(ctx.path("urls_cdx.txt")) if ctx.path("urls_cdx.txt").exists() else []
    for url in (f"https://web.archive.org/cdx/search/cdx?url=*.{ctx.domain}"
                "&matchType=domain&fl=original&collapse=urlkey&filter=statuscode:200"
                "&limit=20000&output=json",
                f"https://web.archive.org/cdx/search/cdx?url=*.{ctx.domain}"
                "&fl=original&collapse=urlkey&limit=20000&output=json"):
        ctx.run(["curl", "-fsSL", "--retry", "2", "--retry-all-errors",
                 "--max-time", "180", url], "urls_cdx.json", timeout=240)
        raw = ctx.path("urls_cdx.json")
        if raw.exists() and raw.stat().st_size:
            try:
                rows = json.loads(raw.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                rows = []
            found = [str(row[0]).strip() for row in rows[1:]
                     if isinstance(row, list) and row and str(row[0]).startswith("http")]
            found = sorted({u for u in found if " " not in u})
            if found and not ctx.dry_run:
                # keep the raw response, timestamped, so a later run cannot
                # destroy the only copy of this harvest
                stamp = time.strftime("%Y%m%d-%H%M%S")
                (harvest_dir / f"wayback-{stamp}.json").write_text(
                    raw.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
                # union with anything harvested before (never shrink)
                merged_urls = sorted(set(previous_cdx) | set(found))[:60000]
                write_lines(ctx.path("urls_cdx.txt"), merged_urls)
                cdx_rows = len(found)
                produced.append("urls_cdx.txt")
                used.append(f"wayback CDX ({len(found)} new, {len(merged_urls)} total)")
                break
    if not cdx_rows:
        if previous_cdx:
            # keep the earlier harvest in the merge instead of dropping it
            produced.append("urls_cdx.txt")
            ctx.note(f"wayback CDX returned nothing this run — kept {len(previous_cdx)} "
                     "URLs from the previous harvest")
        elif not ctx.dry_run:
            ctx.note("wayback CDX returned nothing — falling back to the archive tools")

    # waybackurls/hakrawler walk one host at a time with no concurrency, so they
    # only run when the CDX pass came back empty (or on a bounded slice).
    # waybackurls/hakrawler build their own URL from the host, so feed them bare
    # hostnames even though alive.txt now keeps the scheme and port.
    archive_hosts = [normalise(u.split("//", 1)[-1].split("/")[0]) for u in alive[:20]]
    archive_hosts = [h for h in archive_hosts if h]
    write_lines(ctx.path(".hosts_in.txt"), archive_hosts)
    hosts_in = ctx.path(".hosts_in.txt")

    if not cdx_rows and ctx.on("waybackurls"):
        ctx.run(["waybackurls"], "urls_wayback.txt", stdin_path=hosts_in, timeout=420)
        produced.append("urls_wayback.txt"); used.append(f"waybackurls ({len(archive_hosts)} hosts)")

    if ctx.on("gau") and not cdx_rows:
        ctx.run(["gau", "--threads", str(max(5, prof.httpx_threads)), "--subs", ctx.domain],
                "urls_gau.txt", timeout=420,
                fallback=[{"argv": ["waybackurls"], "stdin_path": str(hosts_in),
                           "timeout": 420}])
        produced.append("urls_gau.txt"); used.append("gau")
    if ctx.on("gauplus"):
        ctx.run(["gauplus", "-t", str(prof.httpx_threads)],
                "urls_gauplus.txt", stdin_path=hosts_in, timeout=600)
        produced.append("urls_gauplus.txt"); used.append("gauplus")
    # Crawlers want absolute URLs: handed bare hostnames, hakrawler answered
    # "Error parsing URL: Input must be a valid absolute URL" and returned nothing.
    crawl_targets = sanitize_mod.urls(alive)[: ctx.caps["crawl_hosts"]]
    if ctx.on("katana") and crawl_targets:
        write_lines(ctx.path(".katana_in.txt"), crawl_targets)
        # 13.7M lines came out of one katana call: no rate limit, no response-size cap,
        # depth 3 over a link farm. Bounded, it is the same coverage without the 1.4 GB.
        ctx.run(["katana", "-list", str(ctx.path(".katana_in.txt")),
                 "-d", str(min(prof.katana_depth, 3)), "-c", str(prof.katana_concurrency),
                 "-jc", "-silent", "-fs", "rdn", "-timeout", "5", "-retry", "1",
                 "-rl", "120", "-mrs", "1048576", *ctx.session_flags()],
                "urls_katana.txt", timeout=1200,
                fallback=[{"argv": ["gospider", "-S", str(ctx.path(".katana_in.txt")),
                                    "-d", str(prof.katana_depth), "-q", "--no-redirect"],
                           "timeout": 1800}])
        ctx.path(".katana_in.txt").unlink(missing_ok=True)
        produced.append("urls_katana.txt"); used.append("katana")
    if ctx.on("gospider"):
        write_lines(ctx.path(".gs_in.txt"), crawl_targets)
        ctx.run(["gospider", "-S", str(ctx.path(".gs_in.txt")), "-t", "10",
                 "-d", str(prof.katana_depth), "--js", "--sitemap", "--robots",
                 "-q", "-o", str(ctx.artifacts / ".gospider")], None, timeout=1800)
        ctx.path(".gs_in.txt").unlink(missing_ok=True)
        out = []
        for f in (ctx.artifacts / ".gospider").rglob("*"):
            if f.is_file():
                for line in read_lines(f):
                    m = re.search(r"https?://\S+", line)
                    if m:
                        out.append(m.group(0))
        write_lines(ctx.path("urls_gospider.txt"), sorted(set(out)))
        if out:
            produced.append("urls_gospider.txt"); used.append("gospider")
    if ctx.on("hakrawler"):
        # hakrawler reads URLs on stdin ("Input must be a valid absolute URL"); it used to
        # get bare hostnames and return nothing at all.
        write_lines(ctx.path(".hk_in.txt"),
                    sanitize_mod.urls(alive)[: ctx.caps["crawl_hosts"]])
        ctx.run(["hakrawler", "-subs", "-u", "-insecure"], "urls_hakrawler.txt",
                stdin_path=ctx.path(".hk_in.txt"), timeout=600)
        ctx.path(".hk_in.txt").unlink(missing_ok=True)
        produced.append("urls_hakrawler.txt"); used.append("hakrawler")
    hosts_in.unlink(missing_ok=True)

    total = ctx.merge(produced, "urls_all.txt")
    urls = read_lines(ctx.path("urls_all.txt"))
    if ctx.dry_run:
        return {"count": 0, "artifacts": produced, "tools": used,
                "notes": list(ctx.notes) + ["dry run — no artifacts written"]}
    keep, dropped = ctx.scope.filter_hosts([u.split("/")[2] for u in urls if "://" in u])
    in_scope = set(keep)
    urls = [u for u in urls if "://" in u and u.split("/")[2] in in_scope]
    write_lines(ctx.path("urls_all.txt"), urls)
    if dropped:
        ctx.note(f"urls: dropped {dropped} out-of-scope hosts")

    # Categorise with streaming greps (no big lists in memory).
    written = []
    for name, pattern in GREP_CATEGORIES.items():
        regex = re.compile(pattern, re.I)
        hits = [u for u in urls if regex.search(u)]
        ctx.write(name, hits)
        if hits:
            written.append(name)
    produced += written

    js = [u for u in urls if re.search(r"\.js(\?|$)", u, re.I) and ".json" not in u.lower()]
    ctx.write("js_urls.txt", sorted(set(js)))
    produced.append("js_urls.txt")

    params = [u for u in urls if "=" in u]
    ctx.write("params.txt", params)
    produced.append("params.txt")

    if params and ctx.on("arjun"):
        # arjun sends ~10k guesses per endpoint: measured at ~2 minutes each, so 20
        # endpoints is 40 minutes of phase time and 3 runs died at the 900 s ceiling
        # with nothing. Size the sample to what the clock can finish.
        per_endpoint = 130.0
        remaining = None if ctx.budget is None else ctx.budget - (time.time() - ctx.started)
        allow = (4 if prof.name == "light" else 20) if remaining is None \
            else max(1, int(remaining // per_endpoint))
        budget = max(1, min(ctx.caps["param_endpoints"],
                            allow if ctx.deep else min(allow, 6)))
        sample = params[:budget]
        write_lines(ctx.path(".arjun_in.txt"), sample)
        # one -t, not two (the second silently overrode the first); --stable works around
        # arjun's own "AttributeError: 'dict' object has no attribute 'status_code'" on
        # responses that do not behave like the probe
        res = ctx.run(["arjun", "-i", str(ctx.path(".arjun_in.txt")),
                       "-t", str(max(5, min(20, prof.ffuf_threads))), "--stable",
                       "-oT", str(ctx.path("arjun_params.txt")), "-q"],
                      None, timeout=min(900, int(budget * per_endpoint * 1.5)))
        if res.timed_out:
            ctx.note(f"arjun timed out after {budget} endpoint(s) — rerun phase 7 "
                     "with --deep for the full parameter sweep")
        ctx.note(f"arjun: {budget} endpoint(s) of {len(params)} with parameters")
        ctx.path(".arjun_in.txt").unlink(missing_ok=True)
        if ctx.path("arjun_params.txt").exists():
            produced.append("arjun_params.txt"); used.append("arjun")

    return {"count": len(urls), "artifacts": produced, "tools": used,
            "notes": [f"categories: {', '.join(written) or 'none'}"] + list(ctx.notes)}


# ------------------------------------------------------------------ phase 8
def parse_gitleaks(path: Path) -> list[str]:
    """gitleaks JSON findings -> the same ``file<TAB>rule<TAB>snippet`` shape as the sweep."""
    out: list[str] = []
    try:
        rows = json.loads(path.read_text(encoding="utf-8", errors="replace") or "[]")
    except (OSError, json.JSONDecodeError):
        return out
    if not isinstance(rows, list):
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        rule = str(row.get("RuleID") or "gitleaks")
        name = str(row.get("File") or "").rsplit("/", 1)[-1]
        line = row.get("StartLine") or "?"
        secret = str(row.get("Match") or row.get("Secret") or "").strip()
        out.append(f"{name}:{line}\t{rule}\t{secret}")
    return out


def parse_js_recon(urls_path: Path, log_path: Path) -> tuple[list[str], list[str], list[str]]:
    """js-recon's extracted URLs/paths plus the secret leads it printed.

    ``strings.json`` holds *masked* values, so secrets come from the console report
    ("[✓] Found <kind> in <file>") and are recorded as leads with the file they came from.
    """
    urls: list[str] = []
    paths: list[str] = []
    leads: list[str] = []
    try:
        data = json.loads(urls_path.read_text(encoding="utf-8", errors="replace") or "{}")
    except (OSError, json.JSONDecodeError):
        data = {}
    if isinstance(data, dict):
        urls = [str(u).strip() for u in (data.get("urls") or []) if str(u).strip()]
        paths = [str(p).strip() for p in (data.get("paths") or []) if str(p).strip()]
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        match = re.search(r"Found (.+?) in (.+)$", line.strip())
        if not match or "secrets" in match.group(1).lower():
            continue
        kind, where = match.group(1).strip(), match.group(2).strip()
        leads.append(f"{where.rsplit('/', 1)[-1]}\t{kind}\tjs-recon"
                     f"{'' if 'masked' in line else ''}")
    return urls, paths, leads


def phase8_js(ctx: Ctx) -> dict:
    prof = ctx.gov.profile
    produced: list[str] = []
    used: list[str] = []
    js_urls = read_lines(ctx.path("js_urls.txt"))
    if not js_urls:
        js_urls = [u for u in read_lines(ctx.path("urls_all.txt"))
                   if re.search(r"\.js(\?|$)", u, re.I)]
    if not js_urls:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["no JS URLs — run phase 7 first"]}

    # Cloudflare challenge scripts and query-string variants flood this list
    # (a 295-host run produced 28 near-identical /cdn-cgi/ URLs), and each
    # variant would be downloaded and scanned separately.
    def _js_key(url: str) -> str:
        return re.sub(r"[?#].*$", "", url.strip())

    seen_keys: set[str] = set()
    clean_js: list[str] = []
    skipped_cdn = 0
    for raw in js_urls:
        url = raw.split("#", 1)[0].strip()
        if not re.match(r"^https?://", url, re.I):
            continue
        if "/cdn-cgi/" in url or "ray=" in url:
            skipped_cdn += 1
            continue
        key = _js_key(url)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        clean_js.append(url)
    if skipped_cdn:
        ctx.note(f"skipped {skipped_cdn} Cloudflare challenge/CDN URLs")
    # Round 8 recorded every JS URL; scan all of them. The download cap is what bounds
    # the run (bytes on disk), and it says so when it truncates.
    js_urls = clean_js[: ctx.caps["httpx_hosts"]]
    if len(clean_js) > len(js_urls):
        ctx.note(f"{len(clean_js) - len(js_urls)} JS URLs beyond the host cap were skipped")

    ctx.write("js_files.txt", js_urls)
    js_in = ctx.path("js_files.txt")

    if ctx.on("subjs"):
        # subjs wants pages to scan for script tags — the live hosts, as URLs
        pages = sanitize_mod.urls(ctx.hosts("alive.txt") or ctx.hosts("subs_all.txt"))
        write_lines(ctx.path(".subjs_in.txt"), pages)
        ctx.run(["subjs"], "js_subjs.txt", stdin_path=ctx.path(".subjs_in.txt"), timeout=900)
        ctx.path(".subjs_in.txt").unlink(missing_ok=True)
        extra = read_lines(ctx.path("js_subjs.txt"))
        if extra:
            merged = sorted(set(js_urls) | set(extra))
            ctx.write("js_files.txt", merged)
            js_urls = merged
            produced.append("js_subjs.txt"); used.append("subjs")

    # Download a bounded sample and scan locally (jsluice/jsleak need content).
    dl_dir = ctx.artifacts / "js_downloads"
    dl_dir.mkdir(exist_ok=True)
    limit = ctx.caps["js_downloads"]
    downloaded = 0
    for url in js_urls[:limit]:
        # strip the query before deriving a filename so ?v=1 / ?v=2 collapse
        stem = re.sub(r"[?#].*$", "", url.split("//", 1)[-1])
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", stem)[:150]
        target = dl_dir / (name if name.endswith(".js") else name + ".js")
        if target.exists():
            downloaded += 1
            continue
        # Historical URL lists are full of http:// hosts that now only answer on 443:
        # 204 curls in one engagement died with "Failed to connect ... port 80". Try the
        # https form first, fall back to the URL as discovered.
        candidates = [url]
        if url.startswith("http://"):
            candidates.insert(0, "https://" + url[len("http://"):])
        for attempt in candidates:
            res = ctx.run(["curl", "-fsSL", "--connect-timeout", "5", "--max-time", "15",
                           "--max-filesize", "3000000", attempt],
                          str(target.relative_to(ctx.artifacts)), timeout=25)
            if res.ok and target.exists() and target.stat().st_size:
                downloaded += 1
                break
    if downloaded:
        produced.append("js_downloads/")
        ctx.note(f"downloaded {downloaded} JS files (cap {limit})")

    if downloaded and ctx.on("jsluice"):
        # jsluice takes files (or stdin) — handing it a directory errors out
        # with "read <dir>: is a directory" and silently produced nothing.
        js_files_local = sorted(p for p in dl_dir.glob("*.js") if p.is_file())[:limit]
        for mode, artifact in (("secrets", "js_jsluice_secrets.txt"),
                               ("urls", "js_jsluice_urls.txt")):
            if not js_files_local:
                break
            ctx.run(["jsluice", mode, *map(str, js_files_local)], artifact, timeout=600)
            if not ctx.dry_run and ctx.path(artifact).exists():
                produced.append(artifact)
        used.append(f"jsluice ({len(js_files_local)} files)")

    # Regex sweep over everything downloaded, plus the skill-exported secrets file.
    secrets: list[str] = []
    files = [dl_dir / f.name for f in dl_dir.glob("*.js")][:limit] if dl_dir.exists() else []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for pattern, label in SECRET_PATTERNS:
            for m in re.finditer(pattern, text):
                snippet = m.group(0)[:200].replace("\n", " ")
                secrets.append(f"{path.name}\t{label}\t{snippet}")
    # Fold in what the JS tools found: jsluice's JSONL and jsleak's
    # "[+] Found link/secret: [...]" lines used to sit in artifacts nobody read,
    # so secrets.txt stayed empty and the links were thrown away.
    jsleak_links: list[str] = []
    if not ctx.dry_run:
        if ctx.path("js_jsluice_secrets.txt").exists():
            secrets += parse_jsluice(ctx.path("js_jsluice_secrets.txt"))
        if ctx.path("js_jsleak.txt").exists():
            jsleak_links, leaked = parse_jsleak(ctx.path("js_jsleak.txt"))
            secrets += leaked
            if jsleak_links:
                keep_links, _ = ctx.scope.filter_hosts(
                    [u.split("/")[2] for u in jsleak_links if "://" in u])
                allowed = set(keep_links)
                cleaned = sorted({u for u in jsleak_links
                                  if "://" in u and u.split("/")[2] in allowed})
                ctx.write("js_links.txt", cleaned)
                if cleaned:
                    produced.append("js_links.txt")
                    ctx.note(f"{len(cleaned)} URLs extracted from JS files")

    if files and ctx.on("gitleaks"):
        # offline scan of the local bundle: no requests, no API quota
        ctx.run(["gitleaks", "dir", str(dl_dir), "--no-banner", "--no-color",
                 "--exit-code", "0", "-f", "json",
                 "-r", str(ctx.path("secrets_gitleaks.json"))],
                None, timeout=900)
        gitleaks_hits = parse_gitleaks(ctx.path("secrets_gitleaks.json"))
        secrets += gitleaks_hits
        if gitleaks_hits:
            produced.append("secrets_gitleaks.json")
        used.append(f"gitleaks ({len(gitleaks_hits)})")

    if files and ctx.on("trufflehog"):
        ctx.run(["trufflehog", "filesystem", str(dl_dir), "--no-update", "--json",
                 "--concurrency", str(max(1, prof.katana_concurrency // 2))],
                "secrets_trufflehog.jsonl", timeout=1800)
        if ctx.path("secrets_trufflehog.jsonl").exists():
            produced.append("secrets_trufflehog.jsonl"); used.append("trufflehog")
            secrets += parse_trufflehog(ctx.path("secrets_trufflehog.jsonl"))

    # One file, every scanner: the sweep, jsluice, jsleak, gitleaks, js-recon, trufflehog
    all_secrets = sorted(set(secrets))
    ctx.write("secrets.txt", all_secrets)
    produced.append("secrets.txt")
    if all_secrets:
        ctx.note(f"{len(all_secrets)} secret candidates across the JS bundle — "
                 "confirm each in the file at the reported line before reporting")
    if files and ctx.on("js-recon"):
        # all-in-one: strings, endpoints and secret leads from the same directory.
        # js-recon masks secret values in its output, so these are leads to confirm,
        # never evidence.
        base = ctx.path("js_recon_extracted")
        ctx.run(["js-recon", "strings", "-d", str(dl_dir),
                 "-o", str(ctx.path("js_recon_strings.json")),
                 "-e", "-s", "--extracted-url-path", str(base)],
                "js_recon.txt", timeout=1800)
        endpoints, paths, leads = parse_js_recon(ctx.path("js_recon_extracted.json"),
                                                 ctx.path("js_recon.txt"))
        if endpoints or paths:
            ctx.write("js_endpoints.txt", endpoints + paths)
            produced.append("js_endpoints.txt")
        if leads:
            secrets += leads
        used.append(f"js-recon ({len(endpoints)} URLs, {len(paths)} paths, {len(leads)} leads)")

    # Remote scanners last: they re-fetch every URL and take minutes each, so when
    # the phase budget runs out it should be these that are dropped, not the local
    # sweeps that already have the files on disk.
    if ctx.on("jsleak"):
        # jsleak re-fetches every URL it is given; 80 URLs at 5 workers took six
        # minutes, and jsluice already had the local copies.
        write_lines(ctx.path(".jsleak_in.txt"), js_urls[: min(limit, 20)])
        ctx.run(["jsleak", "-s", "-l", "-k", "-c", str(max(5, prof.katana_concurrency))],
                "js_jsleak.txt", stdin_path=ctx.path(".jsleak_in.txt"), timeout=300)
        ctx.path(".jsleak_in.txt").unlink(missing_ok=True)
        if not ctx.dry_run and ctx.path("js_jsleak.txt").exists():
            produced.append("js_jsleak.txt"); used.append("jsleak")

    if ctx.on("mantra"):
        ctx.run(["mantra"], "js_mantra.txt", stdin_path=js_in, timeout=900)
        produced.append("js_mantra.txt"); used.append("mantra")

    # Source maps: cheap, high value when present.
    maps = [u for u in js_urls[:limit] if u.endswith(".js")]
    if maps and ctx.on("curl"):
        map_hits = []
        for url in maps[:40]:
            candidate = url + ".map"
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", candidate)[-120:]
            res = ctx.run(["curl", "-fsSL", "--max-time", "10", "--max-filesize", "5000000",
                           "-o", str(dl_dir / safe), candidate], None, timeout=20)
            if res.ok:
                map_hits.append(candidate)
        write_lines(ctx.path("js_sourcemaps.txt"), map_hits)
        if map_hits:
            produced.append("js_sourcemaps.txt")
            ctx.note(f"{len(map_hits)} source maps reachable — recover source with `sourcesContent`")

    return {"count": len(all_secrets), "artifacts": produced, "tools": used,
            "notes": list(ctx.notes)}


def parse_trufflehog(path: Path) -> list[str]:
    """TruffleHog JSONL -> ``file<TAB>detector<TAB>match`` rows for secrets.txt."""
    out: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        detector = str(row.get("DetectorName") or "trufflehog")
        where = str(row.get("SourceMetadata", {}).get("Data", {})
                     .get("Filesystem", {}).get("file") or "")
        raw = str(row.get("Raw") or row.get("RawV2") or "")[:120]
        out.append(f"{where.rsplit('/', 1)[-1]}\t{detector}\t{raw}")
    return out


def _clean_dir_urls(lines: list[str]) -> list[str]:
    """Keep only absolute URLs, trimmed and deduped (feroxbuster pads with blank lines)."""
    out = []
    for line in lines:
        url = (line or "").strip().strip("\r")
        if url.startswith("http://") or url.startswith("https://"):
            out.append(url)
    return sorted(set(out))


# ------------------------------------------------------------------ phase 9
def phase9_dirs(ctx: Ctx) -> dict:
    prof = ctx.gov.profile
    wl = ctx.wl("web")
    produced: list[str] = []
    used: list[str] = []
    alive = ctx.hosts("alive.txt")
    if not alive or wl is None:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["need alive hosts + a web wordlist"]}

    targets = alive[: ctx.caps["dir_hosts"]]
    more_hosts = max(0, len(alive) - len(targets))
    if more_hosts:
        # The fallback the UI offers as a button: re-run phase 9 deep, or raise the cap.
        ctx.note(f"dir scan covered {len(targets)} of {len(alive)} live hosts — "
                 f"{more_hosts} left. Re-run phase 9 with --deep (cap "
                 f"{CAPS_DEEP['dir_hosts']}) or --max-dir-hosts {len(alive)}")

    if ctx.on("feroxbuster"):
        write_lines(ctx.path(".fe_in.txt"), sanitize_mod.base_urls(targets))
        # --silent keeps stdout to discovered URLs only. Using --output instead
        # wrote feroxbuster's config banner + status-decorated lines into the
        # artifact, and phase 9 then counted 4,629 "directories" that were a
        # YAML dump.
        # --time-limit makes feroxbuster stop itself and flush; being SIGKILLed at the
        # phase clock returned 0 lines after 2402 s. --rate-limit keeps a catch-all
        # ("every path is 200") from turning 4 700 words into 562 350 findings.
        ctx.run(["feroxbuster", "--stdin", "-w", str(wl), "-t", str(prof.ffuf_threads),
                 "-d", "2", "-k", "--silent", "--no-state",
                 "--rate-limit", "150", "--time-limit", "12m", "-L", "2",
                 *ctx.ferox_flags(),
                 "-x", "php,html,json,js,txt,bak,old,zip,tar,gz"],
                "dirs_ferox.txt", stdin_path=ctx.path(".fe_in.txt"), timeout=900,
                window=True)
        if not ctx.dry_run:
            urls = _clean_dir_urls(read_lines(ctx.path("dirs_ferox.txt")))
            write_lines(ctx.path("dirs_ferox.txt"), urls)
            if urls:
                produced.append("dirs_ferox.txt")
                used.append(f"feroxbuster ({len(urls)} paths)")
            elif ctx.on("dirsearch"):
                # feroxbuster can die on one bad target and still exit 0; dirsearch
                # reads the same host list and writes a plain report we can parse.
                ctx.note("feroxbuster found nothing — trying dirsearch on the same hosts")
                ctx.run(["dirsearch", "-l", str(ctx.path(".fe_in.txt")),
                         "--full-url", "-q", "-O", "plain", *ctx.dirsearch_flags(),
                         "-o", str(ctx.path(".ds_raw.txt"))],
                        None, timeout=1800)
                urls = sorted({m.group(0).rstrip(".,)")
                               for m in (re.search(r"https?://[^\s'\"<>]+", line or "")
                                         for line in read_lines(ctx.path(".ds_raw.txt")))
                               if m})
                write_lines(ctx.path("dirs_ferox.txt"), urls)
                if urls:
                    produced.append("dirs_ferox.txt")
                    used.append(f"dirsearch ({len(urls)} paths)")
        ctx.path(".fe_in.txt").unlink(missing_ok=True)
        ctx.path(".ds_raw.txt").unlink(missing_ok=True)
    elif ctx.on("ffuf"):
        for host in targets:
            host_key = re.sub(r"[^A-Za-z0-9._-]+", "_", host)[-80:]
            ctx.run(["ffuf", "-u", f"{host.rstrip('/')}/FUZZ", "-w", str(wl),
                     "-mc", "200,204,301,302,307,401,403", "-ac", "-fc", "404",
                     "-t", str(prof.ffuf_threads), "-timeout", "8", "-s"],
                    f"dirs_{host_key}.txt", timeout=1200)
            if not ctx.dry_run and ctx.path(f"dirs_{host_key}.txt").exists():
                produced.append(f"dirs_{host_key}.txt")
        used.append("ffuf")

    backups_before = {p.name for p in ctx.artifacts.glob("backup_*.txt")}
    if ctx.on("bfac"):
        # bfac looks for backup variants *of a file*: pointed at a bare host it only
        # ever printed its banner (progress line + ASCII art into the artifact).
        # --no-text trims it to findings, and the input is the URLs phase 9 just found.
        seed = _clean_dir_urls(read_lines(ctx.path("dirs_ferox.txt")))[:40] or targets[:3]
        write_lines(ctx.path(".bfac_in.txt"), seed)
        ctx.run(["bfac", "-L", str(ctx.path(".bfac_in.txt")), "-level", "3",
                 "--no-text", "-xsc", "404,500"],
                "backup_files.txt", timeout=900)
        ctx.path(".bfac_in.txt").unlink(missing_ok=True)
        if not ctx.dry_run:
            hits = [line.strip() for line in read_lines(ctx.path("backup_files.txt"))
                    if line.strip().startswith("http")]
            write_lines(ctx.path("backup_files.txt"), sorted(set(hits)))
            if hits:
                ctx.note(f"bfac: {len(hits)} backup file(s) — verify each by hand")
        used.append("bfac")
        # only the files this run created — a glob would re-add stale results
        if not ctx.dry_run:
            produced += [p.name for p in ctx.artifacts.glob("backup_*.txt")
                         if p.name not in backups_before]

    if ctx.on("roboxtractor"):
        write_lines(ctx.path(".rb_in.txt"), targets[:5])
        ctx.run(["roboxtractor", "-m", "1", "-wb"], "robots_history.txt",
                stdin_path=ctx.path(".rb_in.txt"), timeout=600)
        ctx.path(".rb_in.txt").unlink(missing_ok=True)
        if not ctx.dry_run and ctx.path("robots_history.txt").exists():
            produced.append("robots_history.txt"); used.append("roboxtractor")

    if ctx.on("github-endpoints"):
        token = os.environ.get("GITHUB_TOKEN", "")
        argv = ["github-endpoints", "-q", "-k", "-d", ctx.domain]
        if token:
            argv += ["-t", token]
        res = ctx.run(argv, "github_endpoints.txt", timeout=900)
        if not ctx.dry_run and ctx.path("github_endpoints.txt").exists():
            produced.append("github_endpoints.txt"); used.append("github-endpoints")
        if not token and getattr(res, "state", "") in ("failed", "needs-key", "empty"):
            # indexing the token dict here used to raise KeyError and take phase 9 down
            ctx.note("github-endpoints produced nothing — it needs GITHUB_TOKEN "
                     "(Settings → API keys)")

    # Consolidate into dirs.txt
    hits: set[str] = set()
    for name in produced:
        if not name.endswith(".txt") or name.startswith("backup_"):
            continue
        # read fully: a feroxbuster run on one host is >100k lines, and the old
        # 5,000-line cap silently truncated dirs.txt
        for line in read_lines(ctx.path(name)):
            if line.startswith("http"):
                hits.add(line.strip())
    if len(hits) > 50000:
        ctx.note(f"dirs.txt truncated to 50,000 of {len(hits)} paths")
        hits = set(sorted(hits)[:50000])
    # urls_sensitive.txt is a phase-7 classification, not a directory finding:
    # merging it here inflated dirs.txt (4,629 "dirs" that were archive URLs).
    ctx.write("dirs.txt", sorted(hits))
    result = {"count": len(hits), "artifacts": produced + ["dirs.txt"], "tools": used,
              "notes": list(ctx.notes)}
    if more_hosts:
        # the dashboard turns this into a "scan the rest (deep)" button
        result["more_hosts"] = more_hosts
        result["deep_cap"] = CAPS_DEEP["dir_hosts"]
    return result


# ------------------------------------------------------------------ phase 10
def phase10_source(ctx: Ctx) -> dict:
    produced: list[str] = []
    used: list[str] = []
    token = os.environ.get("GITHUB_TOKEN")
    org = root_domain(ctx.domain).split(".")[0]

    if not token:
        ctx.note("no GITHUB_TOKEN — GitHub dorking and trufflehog-org skipped; "
                 "add it under Settings → Provider API keys")
    else:
        if ctx.on("gitdorker"):
            ctx.run([*registry.get("gitdorker").launch(), "-tf", token, "-q", ctx.domain,
                     "-d", "dorks/medium_dorks.txt"], "gitdorker.txt", timeout=1200)
            if ctx.path("gitdorker.txt").exists():
                produced.append("gitdorker.txt"); used.append("gitdorker")
        if ctx.on("trufflehog"):
            ctx.run(["trufflehog", "github", f"--org={org}", f"--token={token}",
                     "--only-verified", "--json", "--concurrency", "2"],
                    "github_secrets.jsonl", timeout=2400)
            if ctx.path("github_secrets.jsonl").exists():
                produced.append("github_secrets.jsonl"); used.append("trufflehog")

    if ctx.on("metafinder"):
        docs_dir = ctx.path("metafinder_docs")
        docs_dir.mkdir(parents=True, exist_ok=True)
        ctx.run(["metafinder", "-d", ctx.domain, "-l", "5",
                 "-o", str(docs_dir), "-go", "-bi", "-ba"],
                None, timeout=1200)
        found_docs = [p for p in docs_dir.rglob("*") if p.is_file()]
        if found_docs:
            write_lines(ctx.path("metadata.txt"), [str(p.relative_to(docs_dir))
                                                   for p in found_docs])
            produced.append("metadata.txt")
            used.append(f"metafinder ({len(found_docs)} documents)")
        else:
            ctx.note("metafinder returned no documents (search engines rate-limit it)")

    if ctx.on("shhgit"):
        ctx.note("shhgit is a continuous monitor; run `shhgit --search-query '...'` in its own shell")

    return {"count": len(produced), "artifacts": produced, "tools": used,
            "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 11
def phase11_ports(ctx: Ctx) -> dict:
    prof = ctx.gov.profile
    produced: list[str] = []
    used: list[str] = []
    ips = read_lines(ctx.path("infra_ips.txt"))
    if not ips:
        hosts = read_lines(ctx.path("alive.txt"))
        candidates = sorted({normalise(u.split("//", 1)[-1]) for u in hosts})
        ips = [i for i in candidates if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", i)]
        # A name target (localhost, an internal shortname) has no address in the artifact:
        # resolve it, or "port scan" quietly finds nothing to scan.
        names = [i for i in candidates if i not in ips][:50]
        for name in names:
            try:
                resolved = socket.gethostbyname(name)
            except OSError:
                continue
            if resolved not in ips:
                ips.append(resolved)
                ctx.note(f"ports: resolved {name} → {resolved}")
    # The origin phase runs immediately before this one: whatever it decided is the real
    # address behind a CDN is exactly what wants a port scan, not the edge we already have.
    origin = [i for i in read_lines(ctx.path("origin_candidates.txt"))
              if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", i)]
    added = [i for i in origin if i not in ips]
    if added:
        ips.extend(added)
        ctx.note(f"ports: added {len(added)} origin candidate(s) from the CDN pass")
    if not ips:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["no IPs to scan — run phase 3 (infra) or phase 5 (alive)"]}

    targets = ips[: ctx.caps["ports_ips"]]
    write_lines(ctx.path(".naabu_in.txt"), targets)

    # Host:port targets: the port that made the host interesting is usually not in the
    # top 1000, so `-top-ports 1000 -exclude-ports 80,443` quietly scanned everything
    # except the service we knew about. Carry the known ports into the scan explicitly.
    known_ports: set[int] = set()
    for line in read_lines(ctx.path("alive.txt"), limit=5000):
        for match in re.finditer(r":(\d{2,5})(?:/|$)", line):
            port = int(match.group(1))
            if 0 < port <= 65535:
                known_ports.add(port)
    for line in read_lines(ctx.path("ports_open.txt"), limit=2000):
        for match in re.finditer(r":(\d{2,5})", line):
            known_ports.add(int(match.group(1)))
    extra_ports = sorted(p for p in known_ports if p not in (80, 443))
    if extra_ports:
        ctx.note(f"ports: scanning {len(extra_ports)} known port(s) from live hosts "
                 f"({', '.join(map(str, extra_ports[:8]))}"
                 f"{'…' if len(extra_ports) > 8 else ''}) alongside the top 1000")
    port_args = (["-p", ",".join(map(str, extra_ports))] if extra_ports else [])

    if ctx.on("naabu"):
        ctx.run(["naabu", "-list", str(ctx.path(".naabu_in.txt")), "-top-ports", "1000",
                 *port_args, "-exclude-ports", "80,443", "-rate", str(prof.naabu_rate),
                 "-silent", "-no-color"],
                "ports_open.txt", timeout=2400)
        produced.append("ports_open.txt"); used.append("naabu")
    else:
        ctx.note("naabu missing — falling back to nmap top-100")
        nmap_ports = ["-p", ",".join(map(str, extra_ports))] if extra_ports else []
        ctx.run(["nmap", "-Pn", "-T3", "--top-ports", "100", *nmap_ports, "-iL",
                 str(ctx.path(".naabu_in.txt")), "-oG", str(ctx.path("ports_open.txt"))],
                None, timeout=2400)
        produced.append("ports_open.txt"); used.append("nmap")
    ctx.path(".naabu_in.txt").unlink(missing_ok=True)

    # Version scan only on hosts that actually showed something.
    if ctx.on("nmap"):
        open_lines = read_lines(ctx.path("ports_open.txt"), limit=2000)
        per_host: dict[str, list[str]] = {}
        for line in open_lines:
            m = re.match(r"(.+?):(\d+)", line)
            if m:
                per_host.setdefault(m.group(1), []).append(m.group(2))
        hosts = sorted(per_host)[: ctx.caps["nmap_hosts"]]
        if hosts:
            write_lines(ctx.path(".nmap_in.txt"), hosts)
            ctx.run(["nmap", "-sV", "-Pn", "-T3", "--version-light", "-iL",
                     str(ctx.path(".nmap_in.txt")), "-oN", str(ctx.path("nmap_versions.txt"))],
                    None, timeout=2400)
            ctx.path(".nmap_in.txt").unlink(missing_ok=True)
            produced.append("nmap_versions.txt"); used.append("nmap")

    return {"count": count_lines(ctx.path("ports_open.txt")), "artifacts": produced,
            "tools": used, "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 12
def phase12_vuln(ctx: Ctx) -> dict:
    prof = ctx.gov.profile
    produced: list[str] = []
    used: list[str] = []
    hosts = ctx.hosts("alive.txt") or ctx.hosts("subs_all.txt")
    if not hosts:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["no live hosts to scan"]}

    targets = sanitize_mod.urls(hosts)[: ctx.caps["nuclei_hosts"]]
    write_lines(ctx.path(".nuclei_in.txt"), targets)
    if ctx.on("nuclei"):
        # The arithmetic nobody did: 14,213 templates, 4,798 of them CVEs, at -rl 50 and
        # 500 hosts is tens of hours of requests. Every nuclei run therefore hit its
        # 3600 s ceiling with 0 findings, blocked the phase, and took the downstream
        # phases with it. So: a fast high-signal pass over every host, then as much of the
        # CVE corpus as the remaining budget can actually finish — and a note saying what
        # was covered. Batched, so a timeout costs one batch instead of everything.
        rate = max(prof.nuclei_rate, 3 * prof.nuclei_rate if ctx.deep else prof.nuclei_rate)
        ctx.note_session()
        base = ["nuclei", "-list", str(ctx.path(".chunk_in.txt")),
                *ctx.session_flags(),
                "-rl", str(rate), "-c", str(prof.nuclei_bulk),
                "-bs", str(prof.nuclei_bulk * 2), "-timeout", "5", "-retries", "1",
                "-ni", "-duc", "-etags", "dos,fuzz,intrusive",
                "-silent", "-no-color", "-H", "X-Forwarded-For: 127.0.0.1"]

        # Pass A — fast, high-signal templates, every host.
        ctx.run_chunked(
            lambda secs: [*base, "-t", "http/misconfiguration/", "-t", "http/exposures/",
                          "-t", "http/takeovers/", "-t", "http/default-logins/",
                          "-t", "http/miscellaneous/", "-severity", "critical,high,medium"],
            "nuclei.txt", targets, chunk=25, timeout=420, label="nuclei quick")
        produced.append("nuclei.txt"); used.append("nuclei")

        # Pass B — the CVE corpus, sized to what the clock can finish.
        cve_templates = 4798          # `nuclei -tl | grep -c http/cves/`, 0.29.x
        remaining = None if ctx.budget is None else ctx.budget - (time.time() - ctx.started)
        if remaining is not None and remaining > 120:
            fit = max(1, int((remaining - 60) * rate / cve_templates))
            cve_hosts = targets[: max(1, min(fit, len(targets)))]
        else:
            cve_hosts = targets[:1]
        if cve_hosts:
            ctx.run_chunked(
                lambda secs: [*base, "-t", "http/cves/",
                              "-severity", "critical,high" if not ctx.deep
                              else "critical,high,medium"],
                "nuclei_cves.txt", cve_hosts, chunk=max(1, min(10, len(cve_hosts))),
                timeout=600, label="nuclei cves")
            produced.append("nuclei_cves.txt")
            ctx.note(f"nuclei: {len(targets)} host(s) through the quick set at {rate} req/s; "
                     f"CVE corpus covered {len(cve_hosts)} of {len(targets)} "
                     f"(~{cve_templates:,} templates, need ~{cve_templates // max(1, rate)}s "
                     "per host)")
        else:
            ctx.note("nuclei: no budget left for the CVE corpus — quick set only")
    else:
        ctx.note("nuclei missing — no template scanning")
    ctx.path(".nuclei_in.txt").unlink(missing_ok=True)

    if ctx.inject:
        params = read_lines(ctx.path("param_fuzz.txt")) or read_lines(ctx.path("params.txt"))
        write_lines(ctx.path("param_fuzz.txt"),
                    [p if "FUZZ" in p else re.sub(r"=([^&]+)", "=FUZZ", p) for p in params])
        sample = read_lines(ctx.path("param_fuzz.txt"), limit=5)
        if sample and ctx.on("sqlmap"):
            for i, url in enumerate(sample):
                ctx.run(["sqlmap", "-u", url.replace("FUZZ", "1"), "--batch",
                         "--random-agent", "--level", "1", "--risk", "1",
                         "--threads", "1", "--output-dir", str(ctx.eng.logs / "sqlmap"),
                         "--flush-session", "--smart"],
                        f"sqlmap_{i}.txt", timeout=1200)
            used.append("sqlmap"); produced += [f"sqlmap_{i}.txt" for i in range(len(sample))
                                                if ctx.path(f"sqlmap_{i}.txt").exists()]
        if sample and ctx.on("dalfox"):
            write_lines(ctx.path(".dalfox_in.txt"), sample)
            ctx.run(["dalfox", "file", str(ctx.path(".dalfox_in.txt")), "--silence",
                     "--worker", str(max(1, prof.katana_concurrency // 2)),
                     "-o", str(ctx.path("dalfox.txt"))], None, timeout=1200)
            ctx.path(".dalfox_in.txt").unlink(missing_ok=True)
            if ctx.path("dalfox.txt").exists():
                produced.append("dalfox.txt"); used.append("dalfox")
    else:
        ctx.note("injection testing skipped: needs explicit --inject (writes payloads to the target)")

    findings = count_lines(ctx.path("nuclei.txt")) if ctx.path("nuclei.txt").exists() else 0
    return {"count": findings, "artifacts": produced, "tools": used, "notes": list(ctx.notes)}


# ------------------------------------------------------------------ phase 13
def phase13_takeover(ctx: Ctx) -> dict:
    produced: list[str] = []
    used: list[str] = []
    subs = ctx.hosts("subs_all.txt", cap=ctx.caps["takeover_hosts"])
    if not subs:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": ["no subdomains — run phases 1-2 first"]}

    write_lines(ctx.path(".subs_all_in.txt"), subs)
    # CNAME first: it is one DNS pass, it names the provider we are looking for, and it
    # narrows what the checkers below have to probe. It used to run after a 30-minute
    # subzy sweep, so a phase that ran out of budget never produced it at all.
    if ctx.on("dnsx"):
        ctx.run(["dnsx", "-cname", "-silent", "-resp", "-t", str(ctx.gov.profile.httpx_threads)],
                "dns_cnames.txt", stdin_path=ctx.path(".subs_all_in.txt"), timeout=600)
        produced.append("dns_cnames.txt"); used.append("dnsx -cname")

    if ctx.on("subzy"):
        ctx.run(["subzy", "run", "--targets", str(ctx.path(".subs_all_in.txt")),
                 "--hide_fails", "--vuln", "--concurrency", "10"],
                "takeover_subzy.txt", timeout=900)
        produced.append("takeover_subzy.txt"); used.append("subzy")
    ctx.path(".subs_all_in.txt").unlink(missing_ok=True)

    # Fingerprint known dangling providers from the CNAME dump.
    candidates = []
    for line in read_lines(ctx.path("dns_cnames.txt"), limit=8000):
        low = line.lower()
        for suffix, provider in TAKEOVER_FINGERPRINTS.items():
            if suffix in low:
                candidates.append(f"{line}\t{provider}")
                break
    write_lines(ctx.path("takeover_candidates.txt"), sorted(set(candidates)))
    produced.append("takeover_candidates.txt")

    if candidates:
        ctx.note(f"{len(set(candidates))} CNAMEs point at claimable providers — "
                 "confirm each with `dig <host> CNAME` and check for a live service")
        ctx.note("NOT claimed automatically: registering a third-party bucket/app is out of "
                 "bounds for recon; report the dangling CNAME instead")

    return {"count": len(set(candidates)), "artifacts": produced, "tools": used,
            "notes": list(ctx.notes)}


def _scoped_urls(ctx: Ctx, name: str, cap: int = 200_000) -> tuple[list[str], int]:
    """Keep full URLs whose host is in scope, deduped, plus a dropped count.

    The scope check runs on the normalised host; the *returned* value is the original
    line, so tools still receive scheme, path and query.
    """
    kept: list[str] = []
    seen: set[str] = set()
    dropped = 0
    for line in read_lines(ctx.path(name), limit=cap):
        try:
            host = normalise(line)
        except ValueError:
            dropped += 1
            continue
        if not ctx.scope.allows(host):
            dropped += 1
            continue
        if line in seen:
            continue
        seen.add(line)
        kept.append(line)
    return kept, dropped


def _count_findings(path: Path, markers: tuple[str, ...]) -> int:
    """Findings in one tool's artifact.

    Banner-heavy tools (sqlmap) print an ASCII banner and a progress log even when
    nothing is found; counting non-blank lines once reported 88 "hits" on a clean
    target. A tool may therefore declare the lines that mean a finding.
    """
    if not path.exists():
        return 0
    noisy = ("error", "warning:", "traceback", "usage:")
    if not markers:
        return sum(1 for line in read_lines(path, limit=20_000)
                   if line.strip() and not line.strip().lower().startswith(noisy))
    return sum(1 for line in read_lines(path, limit=20_000)
               if any(marker.lower() in line.lower() for marker in markers))


def _run_tool(ctx: Ctx, tool, endpoints: list[str], in_file: Path) -> str | None:
    """Invoke one catalogue tool against the endpoint set. Returns its artifact name.

    Independent of every other tool: no shared state, no ordering requirement, its own
    artifact file. That is what lets the dashboard run any single tool on its own.
    """
    binary = tool.bins[0] if tool.bins else ""
    if not binary or not registry.available(binary):
        return None
    out = f"attack_{tool.section}_{tool.key}.txt"
    template = list(tool.recipe or ())

    if tool.mode == "urls":
        argv = [part.replace("{urls}", str(in_file)) for part in template]
        ctx.run(argv, out, timeout=1200)
    elif tool.mode == "dir":
        target = ctx.artifacts / f"{tool.key}_dump"
        argv = [part.replace("{url}", endpoints[0]).replace("{dir}", str(target))
                for part in template]
        ctx.run(argv, out, timeout=900)
    else:                                     # one URL per invocation, appended
        for url in endpoints[:8]:
            try:
                host = normalise(url)          # snallygaster-style tools want a hostname
            except ValueError:
                host = url
            argv = [part.replace("{url}", url).replace("{host}", host)
                    for part in template]
            ctx.run(argv, out, timeout=300, append=True)
    return out


def run_attack_tool(ctx: Ctx, key: str, target: str | None = None) -> dict:
    """Run ONE attack tool, on its own, against the engagement or a single target.

    Raises ``KeyError`` for an unknown tool, ``ValueError`` for a tool whose flags are
    unverified, ``RuntimeError`` when its binary is not installed, and
    ``OutOfScope`` when an explicit target is outside the engagement's scope.
    """
    tool = attack_set.TOOLS.get(key)
    if tool is None:
        raise KeyError(f"unknown attack tool {key!r}")
    if not tool.runnable:
        raise ValueError(f"{tool.name} has no verified invocation — run it by hand")
    binary = tool.bins[0] if tool.bins else ""
    if not binary or not registry.available(binary):
        raise RuntimeError(f"{tool.name} is not installed ({binary or 'no binary'})")

    if target:
        target = target.strip()
        try:
            host = normalise(target)
        except ValueError as exc:
            raise ValueError(f"not a usable target: {target!r}") from exc
        ctx.scope.require(host)                # raises OutOfScope
        endpoints = [target]
    else:
        source = "params.txt" if ctx.path("params.txt").exists() else "urls_all.txt"
        endpoints, dropped = _scoped_urls(ctx, source)
        endpoints = endpoints[: int(ctx.caps["attack_endpoints"])]
        if dropped:
            ctx.note(f"{source}: dropped {dropped} out-of-scope entries")
        if not endpoints:
            return {"count": 0, "artifacts": [], "tools": [],
                    "notes": [f"no endpoints — run phase 7 first (looked in {source})"]}

    in_file = ctx.path(".attack_in.txt")
    write_lines(in_file, endpoints)
    try:
        out = _run_tool(ctx, tool, endpoints, in_file)
    finally:
        in_file.unlink(missing_ok=True)

    if out is None:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": [f"{tool.name} is not installed"]}
    return {"count": _count_findings(ctx.path(out), tool.markers),
            "artifacts": [out], "tools": [tool.key], "notes": list(ctx.notes)}


def phase14_attack(ctx: Ctx) -> dict:
    """Point the per-class attack tools at the endpoint list.

    Recon stops at "here is the surface"; this phase is the Ars0n-framework step that
    runs the class-specific tools against it. It is active-gated upstream (every tool
    here sends payloads) and capped here: ``attack_endpoints`` endpoints, one bounded
    invocation per tool, so a 40k-URL corpus cannot turn one click into an all-night
    scan.

    Each tool runs through :func:`_run_tool`, the same path a single-tool run uses, so
    "run just this one" and "sweep every class" can never diverge. A tool with no
    verified recipe is skipped by name rather than invoked with guessed flags.
    """
    produced: list[tuple[str, tuple[str, ...]]] = []
    used: list[str] = []
    skipped: list[str] = []

    source = "params.txt" if ctx.path("params.txt").exists() else "urls_all.txt"
    # URL-level filtering: ctx.hosts() reduces a URL corpus to bare hostnames, which
    # is right for DNS work and wrong here — every tool in this phase needs the full
    # URL with its path and query string.
    endpoints, dropped = _scoped_urls(ctx, source)
    endpoints = endpoints[: int(ctx.caps["attack_endpoints"])]
    if dropped:
        ctx.note(f"{source}: dropped {dropped} out-of-scope entries")
    if not endpoints:
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": [f"no endpoints — run phase 7 first (looked in {source})"]}

    in_file = ctx.path(".attack_in.txt")
    write_lines(in_file, endpoints)

    for section_key, _title in attack_set.SECTIONS:
        for tool in attack_set.tools_for(section_key):
            if not tool.runnable:
                continue
            out = _run_tool(ctx, tool, endpoints, in_file)
            if out is None:
                skipped.append(tool.key)
                continue
            produced.append((out, tool.markers))
            used.append(tool.key)

    in_file.unlink(missing_ok=True)

    if skipped:
        ctx.note(f"{len(skipped)} attack tool(s) not installed: {', '.join(sorted(set(skipped)))}")
    count = sum(_count_findings(ctx.path(name), markers) for name, markers in produced)
    if not used:
        ctx.note("no runnable attack tool is installed — `reconx install --missing` lists them")

    return {"count": count, "artifacts": [name for name, _ in produced], "tools": used,
            "notes": list(ctx.notes)}


# Phase ids are the execution position, and the function names kept their original
# numbers: id 3 runs phase5_alive because "merge, resolve & alive" is the third thing that
# runs. The names are historical; the ids are what the UI, the CLI and the plan use.
DISPATCH = {
    1: phase1_passive,            # passive subdomain enumeration
    2: phase2_active,            # active enumeration & bruteforce
    3: phase5_alive,            # merge, resolve & alive detection
    4: phase7_urls,            # URL & endpoint discovery
    5: phase8_js,            # JavaScript & secret extraction
    6: phase9_dirs,            # directory & sensitive file discovery
    7: phase3_infra,            # infrastructure mapping
    8: phase4_origin,            # WAF bypass & origin IP
    9: phase11_ports,            # port scanning & services
    10: phase12_vuln,            # automated vulnerability scanning
    11: phase13_takeover,            # subdomain takeover detection
    12: phase10_source,            # GitHub & source intelligence
    13: phase6_vhost,            # virtual host enumeration
    14: phase14_attack,            # per-class attack-tool sweep
}

# Tools that share a job: if one of them ran, the others were not "skipped".
LANES = {
    # one job, several candidate tools: the lane is covered when any of them ran
    "dnsx": ("dnsx", "puredns", "massdns"),
    "massdns": ("massdns", "puredns"),
    "puredns": ("puredns", "massdns"),
    "dirsearch": ("dirsearch", "feroxbuster", "ffuf"),
    "ffuf": ("ffuf", "feroxbuster", "dirsearch"),
    "feroxbuster": ("feroxbuster", "dirsearch", "ffuf"),
    "subjack": ("subjack", "subzy"),
    "subzy": ("subzy", "subjack"),
}
# Opt-in by flag, so their absence is not a skip (payloads are never sent unasked).
INJECT_ONLY = ("sqlmap", "dalfox")
ACTIVE_PHASES = tuple(n for n, m in PHASES.items() if m["active"])
PASSIVE_PHASES = tuple(n for n, m in PHASES.items() if not m["active"])


def run_phase(ctx: Ctx, number: int) -> dict:
    """Execute one phase with bookkeeping. Never raises for tool failure."""
    if number not in DISPATCH:
        raise ValueError(f"unknown phase {number}; expected 1-13")
    if PHASES[number]["active"] and not (ctx.active or ctx.runner.dry_run):
        ctx.eng.set_phase(number, "skipped", reason="needs --active")
        return {"status": "skipped", "reason": "phase brute-forces/scan the target; pass --active",
                "count": 0, "artifacts": [], "tools": [], "notes": [], "elapsed_s": 0.0,
                "phase": number, "name": PHASES[number]["name"]}

    # notes belong to the phase that produced them; they used to accumulate across the
    # whole run, so phase 3's asnmap remark appeared on phase 4's card
    ctx.notes.clear()
    ctx.attempted.clear()
    # ...and so does the time budget. It was set once per run, so a long phase 1 starved
    # every phase after it with "phase time budget spent" before a single tool started.
    ctx.started = time.time()
    ctx.eng.set_phase(number, "running")
    t0 = time.time()
    try:
        result = DISPATCH[number](ctx)
        status = "done"
    except Exception as exc:  # noqa: BLE001 - phase isolation is the point
        result = {"count": 0, "artifacts": [], "tools": [],
                  "notes": [f"phase failed: {type(exc).__name__}: {exc}"]}
        status = "failed"
    elapsed = round(time.time() - t0, 1)
    result.update({"status": status, "elapsed_s": elapsed, "phase": number,
                   "name": PHASES[number]["name"]})
    # every planned tool either ran or is named here — silence is what made "skipped
    # tools" impossible to explain from the dashboard
    try:
        attempted = set(ctx.attempted)
        planned = [k for k in plan_mod.order_keys(number, list(plan_mod.STEPS.get(number, ())))
                   if registry.get(k) is not None]
        missing = []
        for key in planned:
            entry = registry.get(key)
            if not entry or not entry.available:
                continue
            if key in INJECT_ONLY and not ctx.inject:
                continue
            lane = LANES.get(key, (key,))
            covered = False
            for candidate in lane:
                other = registry.get(candidate)
                for bin_name in ((other.bins if other else ()) or (candidate,)):
                    if any(bin_name in line for line in attempted):
                        covered = True
                        break
                if covered:
                    break
            if not covered:
                missing.append(key)
        if missing:
            result.setdefault("not_attempted", missing)
            result.setdefault("notes", []).append(
                "not attempted this run: " + ", ".join(missing))
    except Exception:
        pass
    extra = {k: result[k] for k in ("more_hosts", "deep_cap") if result.get(k)}
    ctx.eng.set_phase(number, status, elapsed_s=elapsed,
                      counts={"count": result.get("count", 0)},
                      tools=result.get("tools", []),
                      notes=result.get("notes", [])[:20], **extra)
    return result
