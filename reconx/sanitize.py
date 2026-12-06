"""Clean what one tool produced before the next tool reads it.

Every empty result in the logs that was not a network problem was a shape problem:

* ``hakrawler`` — "Error parsing URL: Input must be a valid absolute URL" — was handed
  bare hostnames, because phase 7 passes the same list to a crawler that needs URLs;
* DNS tools were handed ``https://host:8443/path`` and silently resolved nothing;
* ``*.example.com`` reaching a prober became a request for a host literally named
  ``*.example.com``;
* CRLF endings, trailing punctuation from scraped text, duplicates and blank lines all
  travelled from one artifact into the next tool's stdin.

These are pure functions over lists of lines, so each consumer gets the shape it can read.
"""
from __future__ import annotations

import re

SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
HOST_PORT = re.compile(r"^([^/:]+):(\d{1,5})$")
BAD_HOST = re.compile(r"[^A-Za-z0-9._:-]")


def clean_lines(lines) -> list[str]:
    """Strip CR, whitespace and the punctuation scrapers leave behind."""
    out: list[str] = []
    for line in lines or ():
        text = str(line).replace("\r", "").strip()
        text = text.strip("\"'`,;")
        if text and not text.startswith("#"):
            out.append(text)
    return out


def dedupe(lines) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        key = line.lower()
        if key not in seen:
            seen.add(key)
            out.append(line)
    return out


def host_of(value: str) -> str:
    """Bare hostname from anything: URL, host:port, wildcard, trailing dot."""
    text = clean_lines([value])[0] if value else ""
    if not text:
        return ""
    if SCHEME.match(text):
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    text = text.lower().rstrip(".")
    if text.startswith("*."):
        text = text[2:]
    if text.startswith("[") and "]" in text:          # [v6]:port
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            text = host
    return text


def port_of(value: str) -> int | None:
    text = (value or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit() and 0 < int(port) <= 65535:
            return int(port)
    return None


def dns_hosts(lines) -> list[str]:
    """What a resolver or a name-generator wants: hostnames, no scheme, no port, no path."""
    out = []
    for line in clean_lines(lines):
        host = host_of(line)
        if not host or not re.fullmatch(r"[a-z0-9._-]+", host):
            continue                                   # IPs are handled by their own phase
        if "." not in host:
            continue
        out.append(host)
    return dedupe(out)


def urls(lines, default_scheme: str = "https") -> list[str]:
    """What an HTTP tool wants: an absolute URL for every entry.

    A bare ``host:8443`` becomes ``https://host:8443``; a wildcard entry is dropped (it
    is not requestable); a path-less URL keeps its scheme.
    """
    out: list[str] = []
    for line in clean_lines(lines):
        if line.startswith("*.") or line == "*":
            continue
        if SCHEME.match(line):
            out.append(line)
            continue
        host = host_of(line)
        if not host or not re.fullmatch(r"[a-z0-9._-]+", host):
            continue
        port = port_of(line)
        base = f"{default_scheme}://{host}"
        if port:
            base += f":{port}"
        out.append(base.rstrip("/"))
    return dedupe(out)


def http_targets(lines) -> list[str]:
    """What a prober accepts: URLs when we have them, ``host[:port]`` when we do not.

    httpx and friends probe both schemes themselves, so a scheme is optional here — but a
    path or a wildcard is not acceptable.
    """
    out: list[str] = []
    for line in clean_lines(lines):
        if line.startswith("*.") or line == "*":
            continue
        if SCHEME.match(line):
            rest = line.split("://", 1)[1]
            hostport = rest.split("/", 1)[0]
            out.append((line.split("://", 1)[0] + "://" + hostport))
            continue
        host = host_of(line)
        if not host or not re.fullmatch(r"[a-z0-9._-]+", host):
            continue
        port = port_of(line)
        out.append(f"{host}:{port}" if port else host)
    return dedupe(out)


def base_urls(lines, default_scheme: str = "https") -> list[str]:
    """What a directory brute-forcer wants: scheme + host + port, never a path."""
    out = []
    for url in urls(lines, default_scheme):
        without_path = url.split("://", 1)[0] + "://" + url.split("://", 1)[1].split("/", 1)[0]
        out.append(without_path)
    return dedupe(out)


def domains(lines) -> list[str]:
    """Registrable-ish names, for tools that take ``-d``."""
    return dedupe([h for h in dns_hosts(lines) if h.count(".") >= 1])
