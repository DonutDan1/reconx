"""Run ONE recon tool on its own, outside its phase.

Why this exists
---------------
The 13 phases are monoliths: phase 1 runs four scrapers, phase 7 runs six harvesters.
That is right for "do the round", wrong for "that one tool found nothing useful — run
it again with a different list". Each entry here is the same command the phase issues,
extracted so the dashboard can run a single tool, over the same inputs, writing to the
same canonical artifact.

Design rules
------------
* A recipe only exists where the flags are the ones the phase already ships, so a
  single-tool run and a phase run produce the same shape of data.
* Output goes to ``tool_<key>.txt`` first and is then merged **additively** into the
  phase's artifact. A tool that returns nothing can never shrink a corpus.
* Inputs are read from the engagement, never from a browser field: ``domain``,
  ``subs`` (subs_all.txt), ``alive`` (alive.txt), ``urls`` (urls_all.txt),
  ``params`` (params.txt), ``js`` (js_files.txt), ``none``.
"""

from __future__ import annotations

import re

from dataclasses import dataclass
from pathlib import Path

from . import registry
from .runner import read_lines, write_lines
from .scope import normalise


@dataclass(frozen=True)
class ReconTool:
    key: str
    phase: int
    source: str                 # domain | subs | alive | urls | params | js | none
    argv: tuple[str, ...]       # {domain} {input} {out} {cap} placeholders
    target: str                 # artifact this tool's results belong to
    timeout: int = 900
    cap: int = 2000
    note: str = ""
    clean: str = ""             # "urls" = keep only the URLs found in the output

    @property
    def binary(self) -> str:
        bins = registry.get(self.key)
        return bins.bins[0] if bins and bins.bins else self.key

    @property
    def installed(self) -> bool:
        tool = registry.get(self.key)
        return bool(tool and tool.available)


def _wl(ctx, kind: str) -> str:
    """Wordlist path for single-tool runs (falls back to the phase's own choice)."""
    try:
        path = ctx.wl(kind)
    except Exception:
        path = None
    return str(path or "")


def _t(key: str, phase: int, source: str, argv, target: str, *, timeout: int = 900,
       cap: int = 2000, note: str = "", clean: str = "") -> ReconTool:
    return ReconTool(key=key, phase=phase, source=source, argv=tuple(argv),
                     target=target, timeout=timeout, cap=cap, note=note, clean=clean)


TOOLS: dict[str, ReconTool] = {
    # ---- round 1: passive scraping
    "subfinder": _t("subfinder", 1, "domain",
                    ["subfinder", "-d", "{domain}", "-silent"], "subs_passive.txt"),
    "assetfinder": _t("assetfinder", 1, "domain",
                      ["assetfinder", "--subs-only", "{domain}"], "subs_passive.txt"),
    "findomain": _t("findomain", 1, "domain",
                    ["findomain", "-t", "{domain}", "-q"], "subs_passive.txt"),
    "chaos": _t("chaos", 1, "domain", ["chaos", "-d", "{domain}", "-silent"],
                "subs_passive.txt", note="needs CHAOS_KEY"),
    "github-subdomains": _t("github-subdomains", 1, "domain",
                            ["github-subdomains", "-d", "{domain}", "-silent"],
                            "subs_passive.txt", note="needs GITHUB_TOKEN"),

    # ---- resolve / probe
    "dnsx": _t("dnsx", 5, "subs", ["dnsx", "-silent", "-a", "-resp"], "subs_all.txt",
               cap=5000),
    "httpx": _t("httpx", 5, "subs",
                ["httpx", "-silent", "-sc", "-title", "-td", "-follow-redirects"],
                "alive.txt", timeout=1200, cap=5000),
    "whatweb": _t("whatweb", 5, "alive", ["whatweb", "--input-file", "{input}",
                                          "--log-brief", "{out}"], "whatweb.txt",
                  cap=40),

    # ---- round 3: brute force (needs the wordlist the phase picks)
    "puredns": _t("puredns", 2, "domain",
                  ["puredns", "bruteforce", "{wordlist}", "{domain}",
                   "-r", "{resolvers}", "-q"], "subs_active.txt",
                  timeout=1800, note="wordlist + resolvers from the phase"),
    "shuffledns": _t("shuffledns", 2, "domain",
                     ["shuffledns", "-d", "{domain}", "-w", "{wordlist}",
                      "-r", "{resolvers}", "-silent"], "subs_active.txt",
                     timeout=1800, note="wordlist + resolvers from the phase"),
    "gotator": _t("gotator", 2, "subs", ["gotator", "-sub", "{input}", "-perm"],
                  "subs_permuted.txt", note="generates permutations to resolve"),

    # ---- round 5: javascript
    "subjs": _t("subjs", 8, "alive", ["subjs", "-i", "{input}"], "js_files.txt"),
    "jsluice": _t("jsluice", 8, "js", ["jsluice", "urls", "{input}"], "js_jsluice_urls.txt",
                  note="reads downloaded JS files"),
    "jsleak": _t("jsleak", 8, "urls", ["jsleak", "-s", "-l", "-k"], "secrets.txt",
                 timeout=600, cap=20),
    "mantra": _t("mantra", 8, "js", ["mantra", "-l", "{input}"], "secrets.txt",
                 note="secrets in JS"),

    # ---- round 7: url harvest
    "katana": _t("katana", 7, "alive",
                 ["katana", "-list", "{input}", "-d", "2", "-jc", "-silent", "-fs", "rdn"],
                 "urls_all.txt", timeout=1800, cap=50),
    "gospider": _t("gospider", 7, "alive",
                   ["gospider", "-S", "{input}", "-d", "2", "-q"], "urls_all.txt",
                   timeout=1200, cap=30),
    "hakrawler": _t("hakrawler", 7, "alive", ["hakrawler", "-subs", "-u", "-insecure"],
                    "urls_all.txt", timeout=900, cap=40),
    "waybackurls": _t("waybackurls", 7, "subs", ["waybackurls"], "urls_all.txt",
                      timeout=900, cap=40, note="reads hosts on stdin"),
    "gau": _t("gau", 7, "domain", ["gau", "--subs", "{domain}"], "urls_all.txt",
              timeout=1200),

    # ---- round 8: parameters
    "arjun": _t("arjun", 7, "urls", ["arjun", "-i", "{input}", "-oT", "{out}", "-q",
                                     "-t", "16"], "params.txt", timeout=900, cap=20),
    "x8": _t("x8", 7, "urls", ["x8", "-u", "{input}", "-o", "{out}"], "params.txt",
             timeout=900, cap=20),
    "qsreplace": _t("qsreplace", 7, "params", ["qsreplace", "{payload}"], "params_fuzz.txt",
                    note="rewrites query values, not a scanner"),

    # ---- round 9: content
    "feroxbuster": _t("feroxbuster", 9, "alive",
                      ["feroxbuster", "--stdin", "-w", "{webwl}", "-t", "20", "-d", "2",
                       "-k", "--silent", "--no-state",
                       "-x", "php,html,json,js,txt,bak,old,zip,tar,gz"],
                      "dirs.txt", timeout=1800, cap=4, clean="urls"),
    "dirsearch": _t("dirsearch", 9, "alive",
                    ["dirsearch", "-l", "{input}", "--full-url", "-q", "-O", "plain",
                     "-o", "{out}"],
                    "dirs.txt", timeout=1800, cap=4, clean="urls"),
    "bfac": _t("bfac", 9, "alive",
               ["bfac", "-L", "{input}", "-level", "3", "--no-text", "-xsc", "404,500"],
               "backups.txt", timeout=1800, cap=40, clean="urls",
               note="level 3 = common backup extensions, --no-text trims the banner"),

    "trufflehog": _t("trufflehog", 8, "jsdir",
                     ["trufflehog", "filesystem", "{input}", "--no-update", "--json"],
                     "secrets_trufflehog.jsonl", timeout=1800,
                     note="verifies each secret against the provider API"),
    "gitleaks": _t("gitleaks", 8, "jsdir",
                   ["gitleaks", "dir", "{input}", "--no-banner", "--no-color",
                    "-f", "json", "-r", "{out}"], "secrets.txt",
                   timeout=900, clean="urls",
                   note="offline scan of the project's js_downloads/ directory"),
    "js-recon": _t("js-recon", 8, "jsdir",
                   ["js-recon", "strings", "-d", "{input}", "-e", "-s",
                    "-o", "{out}"], "js_endpoints.txt", timeout=1800,
                   note="strings + endpoints + secret leads from a JS directory"),

    # ---- round 10: infrastructure
    "naabu": _t("naabu", 11, "alive", ["naabu", "-list", "{input}", "-silent", "-top-ports",
                                       "1000"], "ports_open.txt", timeout=1800, cap=100),
    "nmap": _t("nmap", 11, "alive", ["nmap", "-sV", "-Pn", "-T4", "-iL", "{input}",
                                     "-oG", "{out}"], "nmap.txt", timeout=1800, cap=8),
    "subzy": _t("subzy", 13, "subs", ["subzy", "run", "--targets", "{input}",
                                      "--hide_fails", "--vuln", "--concurrency", "10"],
                "takeover_candidates.txt", timeout=1800),
    "subjack": _t("subjack", 13, "subs", ["subjack", "-w", "{input}", "-t", "10",
                                          "-timeout", "30", "-ssl"], "takeover_candidates.txt",
                  timeout=1800),
    "cdncheck": _t("cdncheck", 4, "subs", ["cdncheck", "-l", "{input}", "-silent"],
                   "cdn_map.txt"),

    # ---- round 11: templates
    "nuclei": _t("nuclei", 12, "urls",
                 ["nuclei", "-l", "{input}", "-silent", "-severity",
                  "low,medium,high,critical"], "nuclei.txt", timeout=2400, cap=800),
}

#: Order the UI presents them in, grouped by the round they belong to.
ORDER: tuple[str, ...] = tuple(TOOLS)


def _inputs(ctx, tool: ReconTool, target: str | None) -> list[str]:
    """Resolve what this tool consumes, in scope, bounded."""
    if target:
        try:
            host = normalise(target)
        except ValueError as exc:
            raise ValueError(f"not a usable target: {target!r}") from exc
        ctx.scope.require(host)
        return [target]

    if tool.source == "domain":
        return [ctx.domain]

    if tool.source == "jsdir":
        # gitleaks / js-recon read the files phase 8 already downloaded
        return ["__jsdir__"]

    source_file = {
        "subs": "subs_all.txt", "alive": "alive.txt", "urls": "urls_all.txt",
        "params": "params.txt", "js": "js_files.txt",
    }.get(tool.source, "")
    if not source_file:
        return []

    values: list[str] = []
    seen: set[str] = set()
    for line in read_lines(ctx.path(source_file), limit=200_000):
        try:
            host = normalise(line)
        except ValueError:
            continue
        if not ctx.scope.allows(host):
            continue
        if line in seen:
            continue
        seen.add(line)
        values.append(line)
    return values[: tool.cap]


def run(ctx, key: str, target: str | None = None) -> dict:
    """Run one recon tool. Returns the same shape as a phase result."""
    tool = TOOLS.get(key)
    if tool is None:
        raise KeyError(f"unknown recon tool {key!r}")
    reg = registry.get(key)
    if reg is None or not reg.available:
        raise RuntimeError(f"{key} is not installed")

    inputs = _inputs(ctx, tool, target)
    if not inputs:
        phase_hint = {1: "phase 1", 5: "phase 5", 7: "phase 7", 8: "phase 8",
                      9: "phase 9", 11: "phase 11", 12: "phase 7", 13: "phases 1-2"}
        return {"count": 0, "artifacts": [], "tools": [],
                "notes": [f"no in-scope input for {key} — run "
                          f"{phase_hint.get(tool.phase, 'the earlier phases')} first"]}

    in_file: Path = ctx.path(f".tool_{key}_in.txt")
    if inputs == ["__jsdir__"]:
        # the tools take a directory; there is nothing to list
        in_file = ctx.artifacts / "js_downloads"
        if not in_file.exists():
            return {"count": 0, "artifacts": [], "tools": [],
                    "notes": [f"no downloaded JS yet — run phase 8 first ({in_file})"]}
    else:
        write_lines(in_file, inputs)
    out_name = f"tool_{key}.txt"

    # Two shapes of tool: most print results on stdout, a few insist on writing a file
    # themselves (-o/-oT/-oG). For the second kind the runner's stdout sink and the
    # tool's own file must not be the same path, or the two truncate each other.
    writes_own = any("{out}" in part for part in tool.argv)
    raw_out = ctx.path(f".tool_{key}_raw.txt") if writes_own else None

    argv: list[str] = []
    for part in tool.argv:
        argv.append(
            part.replace("{domain}", ctx.domain)
                .replace("{input}", str(in_file))
                .replace("{out}", str(raw_out or ctx.path(out_name)))
                .replace("{payload}", "FUZZ")
                .replace("{wordlist}", str(getattr(ctx, "_wordlist", "") or ""))
                .replace("{webwl}", str(_wl(ctx, "web") or ""))
                .replace("{dnswl}", str(_wl(ctx, "dns") or ""))
                .replace("{resolvers}", str(getattr(ctx, "_resolvers", "") or ""))
        )

    # A recipe without {input} means the tool reads its target list on stdin.
    reads_stdin = not any("{input}" in part for part in tool.argv) and tool.source != "domain"
    stdin_path = in_file if reads_stdin else None
    try:
        ctx.run(argv, out_name, timeout=tool.timeout, stdin_path=stdin_path)
        if raw_out and raw_out.exists() and raw_out.stat().st_size:
            existing = read_lines(ctx.path(out_name), limit=200_000)
            write_lines(ctx.path(out_name), existing + read_lines(raw_out, limit=200_000))
    finally:
        if in_file.is_file():
            in_file.unlink(missing_ok=True)
        if raw_out:
            raw_out.unlink(missing_ok=True)

    if tool.clean == "urls" and ctx.path(out_name).exists():
        hits = []
        for line in read_lines(ctx.path(out_name), limit=200_000):
            match = re.search(r"https?://[^\s'\"<>]+", line or "")
            if match:
                hits.append(match.group(0).rstrip(".,)"))
        write_lines(ctx.path(out_name), sorted(set(hits)))

    merged = 0
    produced = [out_name]
    if ctx.path(out_name).exists() and tool.target != out_name:
        merged = ctx.merge([out_name], tool.target)
        if merged:
            produced.append(tool.target)

    count = sum(1 for _ in read_lines(ctx.path(out_name), limit=200_000))
    return {"count": count, "artifacts": produced, "tools": [key],
            "notes": list(ctx.notes), "merged_into": tool.target if merged else ""}
