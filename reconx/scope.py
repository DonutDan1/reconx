"""Scope model and enforcement.

Adapted from bbhunter's scope guard: scope is checked here, never by a model,
and every host that reaches a tool was first proven in scope.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")


class OutOfScope(Exception):
    """Raised when a target is not covered by the engagement scope."""


def normalise(target: str) -> str:
    """Return a bare host (no scheme/port/path/trailing dot) or an IP/CIDR."""
    target = (target or "").strip()
    if not target:
        raise ValueError("empty target")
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


def _as_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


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
