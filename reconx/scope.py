"""Scope model and enforcement.

Adapted from bbhunter's scope guard: scope is checked here, never by a model,
and every host that reaches a tool was first proven in scope.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")


class OutOfScope(Exception):
    """Raised when a target is not covered by the engagement scope."""


def normalise(target: str) -> str:
    """Return a bare host (no scheme/port/path/trailing dot) or an IP/CIDR."""
    target = (target or "").strip()
    if not target:
        raise ValueError("empty target")
    if _is_cidr(target):
        return target.lower()                     # a range keeps its mask
    if "://" in target:
        host = urlsplit(target).hostname or ""
    elif "/" in target and not target.startswith("/"):
        host = target.split("/", 1)[0]
    else:
        host = target
    host = host.strip().lower().rstrip(".")
    while host.startswith("*."):          # "*.example.com" == "example.com"
        host = host[2:]
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    elif host.count(":") == 1 and not _is_cidr(host):
        host = host.split(":", 1)[0]
    return host


def _is_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False


_RESOLVES_CACHE: dict[str, bool] = {}


def _resolves(name: str) -> bool:
    """Does this single-label name exist? Cached — scope lists are processed in bulk."""
    if name in _RESOLVES_CACHE:
        return _RESOLVES_CACHE[name]
    try:
        socket.getaddrinfo(name, None)
        ok = True
    except (OSError, UnicodeError):
        ok = False
    _RESOLVES_CACHE[name] = ok
    return ok


def _strip_port(value: str) -> str:
    text = (value or "").strip()
    if "://" in text:
        try:
            host = urlsplit(text).hostname or ""
        except ValueError:
            host = ""
        return host or text
    if text.count(":") == 1 and "/" not in text:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host
    return text


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def _as_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def classify(value: str) -> tuple[str, str]:
    """Classify a user-entered scope entry.

    Returns (kind, normalised_value) where kind is one of:
      wildcard  - an apex domain; the caller adds both apex and *.apex
      subdomain - a specific host
      cidr      - an IP range
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("enter a domain, a subdomain, an IP or a CIDR range")
    if "/" in raw and "://" not in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError(f"{raw!r} is not a valid CIDR range") from exc
        return "cidr", str(net)
    # An address with a port (``127.0.0.1:8790``) or a URL to one is still an address:
    # strip the port/path and classify what is left, the port is kept by the project.
    address = _strip_port(raw)
    if _is_ip(address):
        return "ip", str(ipaddress.ip_address(address))
    host = normalise(raw)
    # A single-label name is a legitimate target when it is localhost or when it actually
    # resolves (an internal shortname like `devbox`); a bare typo (`junk`) still fails.
    if host and "." not in host and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", host):
        if host == "localhost" or _resolves(host):
            return "subdomain", host
    if not host or " " in host:
        raise ValueError("that does not look like a domain")

    if "." not in host or not host.split(".")[-1].isalpha():
        raise ValueError("need a dotted domain, e.g. example.com or api.example.com")
    if any(len(label) > 63 for label in host.split(".")):
        raise ValueError("domain label too long")
    # An explicit `*.` is the user telling us it is a wildcard, whatever the label count:
    # guessing from labels downgraded `*.third.example.org` to a single host, so its
    # subdomains were then dropped as out of scope.
    if raw.startswith("*.") or raw == "*.*":
        return "wildcard", host
    # otherwise: an apex has two labels; anything deeper is treated as a specific host
    labels = [l for l in host.split(".") if l]
    is_apex = len(labels) == 2 or (labels[-2] in {"co", "com", "org", "net", "ac", "gov"}
                                   and len(labels) == 3)
    return ("wildcard" if is_apex else "subdomain"), host


def parse_many(text) -> tuple[list[tuple[str, str]], list[str]]:
    """Parse a pasted list of scope entries.

    ``*.a.com, *.b.com  203.0.113.0/24`` is what people actually paste; treating the whole
    string as one entry rejected it as a malformed domain, which is the usual way adding a
    second wildcard "did not work".
    """
    items = list(text) if isinstance(text, (list, tuple, set)) else [text]
    # a list item may still carry a comma-separated list ("-d '*.a.com, *.b.com'")
    parts = [piece for item in items for piece in re.split(r"[,;\s]+", str(item or ""))]
    accepted: list[tuple[str, str]] = []
    rejected: list[str] = []
    seen: set[str] = set()
    for part in parts:
        part = part.strip().strip("`'\"")
        if not part:
            continue
        try:
            kind, host = classify(part)
        except ValueError:
            rejected.append(part)
            continue
        key = f"{kind}:{host}"
        if key in seen:
            continue
        seen.add(key)
        accepted.append((kind, host))
    return accepted, rejected


class Scope:
    """Exact hosts, ``*.`` wildcards and CIDRs."""

    def __init__(self, entries: list[str] | None = None):
        self.entries: list[str] = []
        self.nets: list[ipaddress._BaseNetwork] = []
        for entry in entries or []:
            self.add(entry)

    @classmethod
    def from_domain(cls, domain: str) -> "Scope":
        dom = normalise(domain)
        return cls([dom, f"*.{dom}"])

    def add(self, entry: str) -> None:
        entry = (entry or "").strip().lower().rstrip(".")
        if not entry or entry.startswith("#"):
            return
        if _is_cidr(entry):
            self.nets.append(ipaddress.ip_network(entry, strict=False))
            return
        if entry not in self.entries:
            self.entries.append(entry)

    def has_entry(self, entry: str) -> bool:
        """Is this exact entry listed?

        ``allows()`` answers "would a host be in scope", which is not the same question:
        ``allows("*.a.com")`` is true whenever ``a.com`` is listed, so using it to decide
        whether to add the wildcard entry meant the ``*.`` was never stored and every
        subdomain fell outside scope.
        """
        needle = (entry or "").strip().lower().rstrip(".")
        if any(str(net).lower() == needle for net in self.nets):
            return True
        return any(existing.strip().lower().rstrip(".") == needle for existing in self.entries)

    def add_entry(self, kind: str, host: str) -> list[str]:
        """Add one classified entry, expanding wildcards to apex + ``*.``.

        Three different questions, three different answers:

        * a **host** already covered by a wildcard needs nothing added (`allows()` is the
          right test here — the caller reports "covered by *.example.com");
        * a **wildcard** must be stored as its own entry even when the apex is listed,
          because `allows("*.a.com")` is true either way and the wildcard would otherwise
          never be written;
        * anything already listed exactly is a no-op.

        Returns the entries actually written.
        """
        if kind == "ip":
            if self.has_entry(host):
                return []
            self.add(host)
            return [host]
        if kind != "wildcard":
            if self.has_entry(host) or self.allows(host):
                return []
            self.add(host)
            return [host]
        added = [entry for entry in (host, f"*.{host}") if not self.has_entry(entry)]
        for entry in added:
            self.add(entry)
        return added

    def add_file(self, path: str) -> None:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                self.add(line.split("#", 1)[0])

    # ------------------------------------------------------------------ checks
    def allows(self, host_or_ip: str) -> bool:
        try:
            value = normalise(host_or_ip)
        except ValueError:
            return False
        ip = _as_ip(value)
        if ip is not None:
            if any(ip in net for net in self.nets):
                return True
            # A bare-IP entry ("127.0.0.1", or an IPv6 literal) used to fall through
            # here and never match, because the string branch below is skipped for
            # anything that parses as an IP. Treat it as a host entry.
            for entry in self.entries:
                if entry == value:
                    return True
                entry_ip = _as_ip(entry)
                if entry_ip is not None and entry_ip == ip:
                    return True
            return False
        for entry in self.entries:
            if entry.startswith("*."):
                suffix = entry[2:]
                if value == suffix or value.endswith("." + suffix):
                    return True
            elif value == entry:
                return True
        return False

    def require(self, host_or_ip: str) -> str:
        value = normalise(host_or_ip)
        if not self.allows(value):
            raise OutOfScope(
                f"{value} is outside scope ({self.summary()}). "
                "Add it with `reconx scope add`, or run against an in-scope host."
            )
        return value

    def filter_hosts(self, hosts: list[str]) -> tuple[list[str], int]:
        """Return (in-scope, dropped_count) preserving order, deduped.

        The scope check runs on the bare host, but the *original* line is kept when it
        carries a scheme or a port. Collapsing ``https://api.example.com:8443`` to
        ``api.example.com`` sent phase 9's scanners to port 80 and made every one of them
        look broken ("Could not connect to any target provided").
        """
        seen: set[str] = set()
        kept: list[str] = []
        dropped = 0
        for raw in hosts:
            host = (raw or "").strip()
            if not host:
                dropped += 1
                continue
            try:
                value = normalise(host)
            except ValueError:
                dropped += 1
                continue
            if value in seen:
                continue
            seen.add(value)
            if self.allows(value):
                kept.append(host)
            else:
                dropped += 1
        return kept, dropped

    def summary(self) -> str:
        parts = list(self.entries) + [str(n) for n in self.nets]
        return ", ".join(parts) if parts else "empty"

    def as_list(self) -> list[str]:
        return list(self.entries) + [str(n) for n in self.nets]


def root_domain(host: str) -> str:
    """Best-effort registrable domain without a public-suffix list dependency."""
    parts = normalise(host).split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    two = ".".join(parts[-2:])
    three = ".".join(parts[-3:])
    # common multi-label public suffixes seen in the wild
    if parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go"}:
        return three
    if two in {"co.uk", "com.au", "co.jp", "com.br", "co.in", "com.tr"}:
        return three
    return two
