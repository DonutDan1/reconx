"""Attack-tool catalogue: the twelve classes of active testing tool, as data.

Mirrors the section/tool taxonomy of the Ars0n framework (R-s0n/ars0n-framework-v2,
GPL-3.0) so an operator moving between the two sees the same classes in the same order.
Only what the UI shows and what the runner needs lives here; install commands belong in
``registry.py``, per reconx's rule that unverified syntax is marked manual rather than
guessed at.

A tool declares ``recipe`` only where the invocation is known-good for the current
release. ``recipe=None`` means "registered, but run it by hand": the dashboard shows a
copy-paste hint instead of inventing flags.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AttackTool:
    key: str
    name: str
    url: str
    description: str
    section: str
    bins: tuple[str, ...] = ()
    recipe: tuple[str, ...] | None = None
    mode: str = "url"          # url | urls | dir
    markers: tuple[str, ...] = ()   # lines that count as a finding; empty = every non-blank line

    @property
    def runnable(self) -> bool:
        return self.recipe is not None


#: Cross-Site Scripting (XSS)
XSS_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="dalfox",
        name="Dalfox",
        url="https://github.com/hahwul/dalfox",
        description="Parameter-analysis-driven XSS scanner built for mass automation, with headless DOM verification.",
        section="xss",
        bins=("dalfox",),
        recipe=("dalfox", "file", "{urls}", "--silence"),
        mode="urls",
    ),
    AttackTool(
        key="domdig",
        name="domdig",
        url="https://github.com/fcavallarin/domdig",
        description="Headless-browser DOM XSS scanner that crawls single-page apps and fires events to reach sinks.",
        section="xss",
        bins=("domdig",),
        recipe=("domdig", "{url}", "-m", "fuzz"),
        mode="url",
    ),
    AttackTool(
        key="xssfuzz",
        name="xssFuzz",
        url="https://github.com/Asperis-Security/xssFuzz",
        description="Context-aware XSS fuzzer that ranks reflection contexts before firing payloads.",
        section="xss",
        bins=("xssfuzz",),
        recipe=("xssfuzz", "-u", "{url}"),
        mode="url",
    ),
)

#: SQL & NoSQL Injection
SQLI_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="sqlmap",
        name="sqlmap",
        url="https://github.com/sqlmapproject/sqlmap",
        description="The reference automated SQL injection detection and database takeover tool, covering boolean, error, time-based, UNION, stacked and out-of-band techniques.",
        section="sqli",
        bins=("sqlmap",),
        recipe=("sqlmap", "-m", "{urls}", "--batch", "--level", "1", "--risk", "1",
                "--timeout", "10", "--threads", "2", "--flush-session", "--disable-coloring"),
        mode="urls",
        markers=("Parameter:", "Type: ", "Payload:", "Title: ", "[CRITICAL]"),
    ),
    AttackTool(
        key="ghauri",
        name="Ghauri",
        url="https://github.com/r0oth3x49/ghauri",
        description="Faster sqlmap alternative focused on reliable detection with fewer requests and better WAF handling.",
        section="sqli",
        bins=("ghauri",),
        recipe=("ghauri", "-u", "{url}", "--batch", "--level", "1"),
        mode="url",
    ),
    AttackTool(
        key="sqlidetector",
        name="SQLiDetector",
        url="https://github.com/eslam3kl/SQLiDetector",
        description="Sends 14 payloads and matches 152 database-error regexes to flag error-based injection at scale. A triage pass: confirm what it flags with sqlmap or Ghauri.",
        section="sqli",
        bins=("sqlidetector",),
        recipe=("sqlidetector", "-f", "{urls}"),
        mode="urls",
    ),
)

#: Command Injection & Server-Side Template Injection
CMDI_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="commix",
        name="Commix",
        url="https://github.com/commixproject/commix",
        description="All-in-one OS command injection detection and exploitation, covering results-based, blind, time-based and file-based techniques.",
        section="cmdi",
        bins=("commix",),
        recipe=("commix", "--url", "{url}", "--batch", "--level", "1"),
        mode="url",
    ),
    AttackTool(
        key="sstimap",
        name="SSTImap",
        url="https://github.com/vladko312/SSTImap",
        description="Interactive template injection detection and exploitation across 30+ engines, with shell, file read and write, and code evaluation. The active successor to tplmap.",
        section="cmdi",
        bins=("sstimap",),
        recipe=("sstimap", "-u", "{url}"),
        mode="url",
    ),
    AttackTool(
        key="tinja",
        name="TInjA",
        url="https://github.com/Hackmanit/TInjA",
        description="Fingerprints 44 server-side and client-side template engines using polyglots, so it covers client-side template injection as well as server-side.",
        section="cmdi",
        bins=("tinja",),
        recipe=("TInjA", "url", "-u", "{url}"),
        mode="url",
    ),
)

#: Local File Inclusion (LFI)
LFI_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="lfimap",
        name="LFImap",
        url="https://github.com/hansmach1ne/LFImap",
        description="File inclusion discovery and exploitation covering PHP filter chains, wrappers, log poisoning, remote file inclusion and escalation to code execution.",
        section="lfi",
        bins=("lfimap",),
        recipe=("lfimap", "-U", "{url}"),
        mode="url",
    ),
    AttackTool(
        key="lfihunt",
        name="LFIHunt",
        url="https://github.com/Chocapikk/LFIHunt",
        description="Runs five file-inclusion checks over a URL list: PHP filter chains, php://input, data://, /proc/self/environ and traversal. Its menu is interactive, but it ships a batch scanner and that is what runs here.",
        section="lfi",
        bins=("lfihunt",),
        recipe=None,
        mode="url",
    ),
)

#: Server-Side Request Forgery
REDIRECT_SSRF_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="recollapse",
        name="REcollapse",
        url="https://github.com/0xacb/recollapse",
        description="The framework’s own SSRF scan. Mutates your webhook URL into a payload list, then sends every payload at every probeable parameter with a canary that says which one called back. Set the webhook on its Config.",
        section="redirect-ssrf",
        bins=("recollapse",),
        recipe=None,
        mode="url",
    ),
    AttackTool(
        key="nuclei-dast",
        name="Nuclei DAST",
        url="https://github.com/projectdiscovery/fuzzing-templates",
        description="ProjectDiscovery’s own fuzzing templates at their default settings: SSRF, open redirect, remote file inclusion, XXE and XInclude. Needs no webhook and knows nothing about yours.",
        section="redirect-ssrf",
        bins=("nuclei",),
        recipe=("nuclei", "-l", "{urls}", "-dast", "-severity", "low,medium,high,critical", "-silent"),
        mode="urls",
    ),
    AttackTool(
        key="ssrfmap",
        name="SSRFmap",
        url="https://github.com/swisskyrepo/SSRFmap",
        description="Pivots a confirmed SSRF into internal port scanning, file read or worse, through 20+ modules. Becomes available on a vector once either scan above has found something there.",
        section="redirect-ssrf",
        bins=("ssrfmap",),
        recipe=None,
        mode="url",
    ),
)

#: Web Cache Poisoning & Deception
CACHE_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="wcvs",
        name="Web Cache Vulnerability Scanner",
        url="https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner",
        description="Covers unkeyed header and parameter poisoning, fat GET, HTTP method override and web cache deception.",
        section="cache",
        bins=("wcvs",),
        recipe=("Web-Cache-Vulnerability-Scanner", "-u", "file:{urls}"),
        mode="urls",
    ),
    AttackTool(
        key="cacheboom",
        name="CacheBoom",
        url="https://github.com/omranisecurity/CacheBoom",
        description="Identifies both web cache deception and web cache poisoning. An early project with low adoption, so trust its findings but not its silence.",
        section="cache",
        bins=("cacheboom",),
        recipe=("cacheboom", "-u", "{url}", "-m", "cp"),
        mode="url",
    ),
)

#: Request Smuggling & Desync
SMUGGLING_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="smugglex",
        name="smugglex",
        url="https://github.com/hahwul/smugglex",
        description="Rust HTTP request smuggling scanner covering CL.TE, TE.CL and CL.0 desync.",
        section="smuggling",
        bins=("smugglex",),
        recipe=("smugglex", "{url}"),
        mode="url",
    ),
    AttackTool(
        key="http2smugl",
        name="http2smugl",
        url="https://github.com/neex/http2smugl",
        description="Wallarm's HTTP/2 smuggling detector, probing HTTP/2 to HTTP/1.1 downgrade parsing differences.",
        section="smuggling",
        bins=("http2smugl",),
        recipe=("http2smugl", "detect", "{url}"),
        mode="url",
    ),
)

#: 403 & Access Control Bypass
ACCESS_BYPASS_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="nomore403",
        name="nomore403",
        url="https://github.com/devploit/nomore403",
        description="Bypasses 401 and 403 through header injection, verb tampering, absolute URI, path mutation and raw desync. The successor to dontgo403.",
        section="access-bypass",
        bins=("nomore403",),
        recipe=("nomore403", "-u", "{urls}"),
        mode="urls",
    ),
    AttackTool(
        key="forbidden",
        name="Forbidden",
        url="https://github.com/ivan-sincek/forbidden",
        description="Bypasses 4xx through protocols, methods, overrides, headers, path mutations, encodings and authentication tests. Built on PycURL, so it can send genuinely malformed requests.",
        section="access-bypass",
        bins=("forbidden",),
        recipe=("forbidden", "-u", "{url}"),
        mode="url",
    ),
)

#: GraphQL
GRAPHQL_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="graphql-cop",
        name="graphql-cop",
        url="https://github.com/dolevf/graphql-cop",
        description="Runs a battery of GraphQL misconfiguration checks: introspection, field suggestions, batching, denial of service and CSRF over GET.",
        section="graphql",
        bins=("graphql-cop",),
        recipe=("graphql-cop", "-t", "{url}"),
        mode="url",
    ),
    AttackTool(
        key="clairvoyance",
        name="clairvoyance",
        url="https://github.com/nikitastupin/clairvoyance",
        description="Reconstructs a GraphQL schema even when introspection is disabled, by abusing the field suggestions in error messages.",
        section="graphql",
        bins=("clairvoyance",),
        recipe=("clairvoyance", "{url}"),
        mode="url",
    ),
    AttackTool(
        key="graphw00f",
        name="graphw00f",
        url="https://github.com/dolevf/graphw00f",
        description="Fingerprints the GraphQL engine behind an endpoint and links it to its GraphQL Threat Matrix entry, which is where that implementation’s known weaknesses are documented.",
        section="graphql",
        bins=("graphw00f",),
        recipe=("graphw00f", "-t", "{url}", "-f"),
        mode="url",
    ),
)

#: Sensitive Data Leaks & Exposed Secrets
SENSITIVE_LEAK_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="snallygaster",
        name="snallygaster",
        url="https://github.com/hannob/snallygaster",
        description="Checks an endpoint for the files people leave behind: .git, .svn, .env, .DS_Store, core dumps, backups, private keys, phpinfo and server-status. It scans the site root by default, which is the usual mistake, so point it at the directories the application actually lives in.",
        section="sensitive-leak",
        bins=("snallygaster",),
        recipe=("snallygaster", "{host}"),
        mode="url",
    ),
    AttackTool(
        key="mantra",
        name="Mantra",
        url="https://github.com/brosck/mantra",
        description="Reads the JavaScript and HTML an endpoint serves and hunts hardcoded API keys and credentials in it. Pattern matching, so treat a hit as a lead and let TruffleHog decide whether the key is live.",
        section="sensitive-leak",
        bins=("mantra",),
        recipe=None,
        mode="urls",
    ),
    AttackTool(
        key="trufflehog",
        name="TruffleHog",
        url="https://github.com/trufflesecurity/trufflehog",
        description="Finds and LIVE-VERIFIES leaked credentials across hundreds of detectors. Its detectors parse what they match before reporting, so a verified result is a key that still works rather than a string that looks like one.",
        section="sensitive-leak",
        bins=("trufflehog",),
        recipe=None,
        mode="dir",
    ),
)

#: Exposed Git Directories
EXPOSED_GIT_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="git-dumper",
        name="git-dumper",
        url="https://github.com/arthaud/git-dumper",
        description="Reconstructs a git repository from an exposed .git, even when directory listing is disabled. It downloads the whole object store, so a secret committed and later deleted is still recoverable.",
        section="exposed-git",
        bins=("git-dumper",),
        recipe=("git-dumper", "{url}", "{dir}"),
        mode="url",
    ),
    AttackTool(
        key="gittools",
        name="GitTools",
        url="https://github.com/internetwache/GitTools",
        description="Downloads an exposed .git and rebuilds every commit into its own directory, which is the convenient shape when the job is grepping every historical state at once.",
        section="exposed-git",
        bins=(),
        recipe=None,
        mode="url",
    ),
)

#: Miscellaneous
MISC_TOOLS: tuple[AttackTool, ...] = (
    AttackTool(
        key="upload-bypass",
        name="Upload_Bypass",
        url="https://github.com/sAjibuu/upload_bypass",
        description="Automates around 40 upload restriction bypass techniques from a saved raw HTTP request.",
        section="misc",
        bins=(),
        recipe=None,
        mode="url",
    ),
    AttackTool(
        key="jwt-tool",
        name="jwt_tool",
        url="https://github.com/ticarpi/jwt_tool",
        description="JWT attack toolkit: alg none, key confusion, jku, x5u and kid injection, HMAC secret cracking and claim tampering.",
        section="misc",
        bins=(),
        recipe=None,
        mode="url",
    ),
    AttackTool(
        key="pphack",
        name="pphack",
        url="https://github.com/edoardottt/pphack",
        description="Headless Chrome driven scanner for client-side prototype pollution.",
        section="misc",
        bins=("pphack",),
        recipe=("pphack", "-u", "{url}"),
        mode="url",
    ),
)

#: Section order as the UI presents it.
SECTIONS: tuple[tuple[str, str], ...] = (
    ("xss", "Cross-Site Scripting (XSS)"),
    ("sqli", "SQL & NoSQL Injection"),
    ("cmdi", "Command Injection & Server-Side Template Injection"),
    ("lfi", "Local File Inclusion (LFI)"),
    ("redirect-ssrf", "Server-Side Request Forgery"),
    ("cache", "Web Cache Poisoning & Deception"),
    ("smuggling", "Request Smuggling & Desync"),
    ("access-bypass", "403 & Access Control Bypass"),
    ("graphql", "GraphQL"),
    ("sensitive-leak", "Sensitive Data Leaks & Exposed Secrets"),
    ("exposed-git", "Exposed Git Directories"),
    ("misc", "Miscellaneous"),
)

SECTION_TOOLS: dict[str, tuple[AttackTool, ...]] = {
    "xss": XSS_TOOLS,
    "sqli": SQLI_TOOLS,
    "cmdi": CMDI_TOOLS,
    "lfi": LFI_TOOLS,
    "redirect-ssrf": REDIRECT_SSRF_TOOLS,
    "cache": CACHE_TOOLS,
    "smuggling": SMUGGLING_TOOLS,
    "access-bypass": ACCESS_BYPASS_TOOLS,
    "graphql": GRAPHQL_TOOLS,
    "sensitive-leak": SENSITIVE_LEAK_TOOLS,
    "exposed-git": EXPOSED_GIT_TOOLS,
    "misc": MISC_TOOLS,
}

#: key -> tool, flattened.
TOOLS: dict[str, AttackTool] = {t.key: t for group in SECTION_TOOLS.values() for t in group}


def tools_for(section: str) -> tuple[AttackTool, ...]:
    """Tools in one section, in UI order."""
    return SECTION_TOOLS.get(section, ())


def runnable_tools() -> list[AttackTool]:
    """Tools whose recipe is known-good, so the runner may invoke them."""
    return [t for t in TOOLS.values() if t.runnable]
