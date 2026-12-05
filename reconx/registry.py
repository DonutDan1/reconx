"""Tool registry: what exists, what it's for, how to install it.

Design rules
------------
* A phase never hard-depends on one binary. Each tool declares a **fallback**
  so a missing install degrades a phase instead of aborting it.
* Install commands are real argv lists, never shell strings. Anything that is
  not confidently known is marked ``manual`` with its upstream URL and is
  printed as a hint rather than guessed at.
* ``--install-missing`` maps each entry onto the host's package manager.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

# Where source-only tools are cloned. Portable: never a hard-coded /root path.
TOOLS_DIR = Path(os.environ.get("RECONX_TOOLS", str(Path.home() / "tools")))


def _tools(name: str) -> str:
    return str(TOOLS_DIR / name)


# installer keys: arch, aur, debian, fedora, go, pipx, cargo, git, build, manual
Install = dict[str, list[str]]


@dataclass(frozen=True)
class Tool:
    key: str
    bins: tuple[str, ...]
    phase: int
    purpose: str
    install: Install = field(default_factory=dict)
    fallback: str = ""
    needs: tuple[str, ...] = ()      # env vars that unlock it
    manual: str = ""                 # URL when install == {"manual": ...}
    weight: str = "normal"           # cheap | normal | heavy
    rss_scale: float = 1.0           # browser-driven tools need headroom
    build_steps: tuple[tuple[str, ...], ...] = ()   # for "build" installers
    build_cwd: str = ""

    def rss_multiplier(self) -> float:
        return max(1.0, float(self.rss_scale or 1.0))

    def path(self) -> str | None:
        for name in self.bins:
            found = shutil.which(name)
            if found:
                return found
        return None

    def launch(self) -> list[str]:
        """The argv prefix that actually starts this tool.

        A wrapper script is a program: run it. A bare ``.py`` needs an interpreter, and
        running ``python3`` on a shell wrapper is a SyntaxError — which is exactly how
        dnscan died ("exec /usr/bin/python3 ... ^^^^ invalid syntax").
        """
        found = self.path()
        if not found:
            return []
        if found.endswith(".py"):
            return ["python3", found]
        return [found]

    @property
    def available(self) -> bool:
        return self.path() is not None

    def unlockable(self) -> list[str]:
        """Missing env vars that make an installed tool useless."""
        return [k for k in self.needs if not os.environ.get(k)]


def _go(path: str) -> Install:
    return {"go": ["go", "install", path]}


def _pipx(pkg: str) -> Install:
    return {"pipx": ["pipx", "install", pkg]}


TOOLS: list[Tool] = [
    # ---------------------------------------------------------- phase 1: passive
    Tool("subfinder", ("subfinder",), 1, "API-backed passive subdomain enumeration",
         _go("github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"), weight="cheap"),
    Tool("assetfinder", ("assetfinder",), 1, "Related-domain and subdomain discovery",
         _go("github.com/tomnomnom/assetfinder@latest"), weight="cheap"),
    Tool("amass", ("amass",), 1, "Deep OSINT engine (slow; only with --deep)",
         {"debian": ["apt-get", "install", "-y", "amass"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "amass"],
          "go": ["go", "install", "github.com/owasp-amass/amass/v4/...@latest"]},
         fallback="subfinder", weight="heavy"),
    Tool("findomain", ("findomain",), 1, "Multi-source passive recon",
         {"cargo": ["cargo", "install", "findomain"],
          "debian": ["apt-get", "install", "-y", "findomain"]},
         fallback="subfinder", weight="cheap"),
    Tool("chaos", ("chaos",), 1, "ProjectDiscovery curated subdomain dataset",
         _go("github.com/projectdiscovery/chaos-client/cmd/chaos@latest"),
         needs=("PDCP_API_KEY",), fallback="subfinder", weight="cheap"),
    Tool("github-subdomains", ("github-subdomains",), 1, "Subdomains mined from GitHub code",
         _go("github.com/gwen001/github-subdomains@latest"),
         needs=("GITHUB_TOKEN",), weight="cheap"),
    Tool("subenum", ("subenum.sh", "subenum"), 1, "Wrapper that fans out to many passive sources",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/yt2w/subenum.sh", _tools("subenum.sh")]},
         fallback="subfinder", weight="normal"),
    Tool("crt.sh", ("curl",), 1, "Certificate-transparency query (uses curl, always present)",
         weight="cheap"),

    # ----------------------------------------------------------- phase 2: active
    Tool("puredns", ("puredns",), 2, "Mass DNS bruteforce + permutation resolution",
         _go("github.com/d3mondev/puredns/v2@latest"),
         fallback="dnsx", weight="normal"),
    Tool("shuffledns", ("shuffledns",), 2, "Mass DNS resolver with wildcard filtering (ProjectDiscovery)",
         _go("github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"),
         fallback="dnsx", weight="normal"),
    Tool("massdns", ("massdns",), 2, "Resolver puredns drives internally (no distro package)",
         {"build": ["git", "clone", "--depth", "1",
                    "https://github.com/blechschmidt/massdns", _tools("massdns")]},
         fallback="dnsx", weight="normal",
         build_steps=(("make", "-j", "2"),
                      ("install", "-m", "755", "bin/massdns", "/usr/local/bin/massdns")),
         build_cwd=_tools("massdns")),
    Tool("dnsx", ("dnsx",), 2, "Fast DNS resolution, wildcard filtering, PTR/CNAME lookups",
         _go("github.com/projectdiscovery/dnsx/cmd/dnsx@latest"), weight="cheap"),
    Tool("dnscan", ("dnscan", "dnscan.py"), 2, "Slower, stealthier DNS bruteforce",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/rbsec/dnscan", _tools("dnscan")]},
         fallback="dnsx", weight="normal"),
    Tool("gotator", ("gotator",), 2, "Subdomain permutation generator",
         _go("github.com/Josue87/gotator@latest"), weight="cheap"),
    Tool("gungnir", ("gungnir",), 2, "Continuous CT certificate monitoring (background only)",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/g0ldencybersec/gungnir", _tools("gungnir")]},
         weight="normal"),

    # ------------------------------------------------------ phase 3: infra mapping
    Tool("asnmap", ("asnmap",), 3, "Domain/org to ASN and CIDR",
         _go("github.com/projectdiscovery/asnmap/cmd/asnmap@latest"), weight="cheap"),
    Tool("mapcidr", ("mapcidr",), 3, "CIDR expansion and slicing",
         _go("github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest"), weight="cheap"),
    Tool("prips", ("prips",), 3, "IP range expansion",
         {"debian": ["apt-get", "install", "-y", "prips"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "prips"]},
         fallback="mapcidr", weight="cheap"),
    Tool("spk", ("spk",), 3, "All ASNs for a company name",
         _go("github.com/dhn/spk@latest"), fallback="asnmap", weight="cheap"),
    Tool("tldbrute", ("tldbrute",), 3, "Registers-any-TLD expansion for a brand",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/initstring/tldbrute", _tools("tldbrute")]},
         weight="cheap"),
    Tool("hakrevdns", ("hakrevdns",), 3, "Reverse DNS at scale",
         _go("github.com/hakluke/hakrevdns@latest"), fallback="dnsx", weight="normal"),

    # --------------------------------------------------- phase 4: WAF / origin IP
    Tool("favirecon", ("favirecon",), 4, "Favicon hash matching for origin discovery",
         _go("github.com/edoardottt/favirecon@latest"), weight="cheap"),
    Tool("favfreak", ("favfreak", "favFreak.py"), 4, "Favicon hash harvesting across a host list",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/devanshbatham/FavFreak", _tools("favfreak")]},
         fallback="favirecon", weight="cheap"),
    Tool("originiphunter", ("originiphunter",), 4, "Historical-IP pivot to find the origin",
         {"manual": ["true"]}, fallback="favirecon", weight="cheap",
         manual="https://github.com/bugraeser/originiphunter — verify the repo before installing"),
    Tool("analyticsrelationships", ("analyticsrelationships",), 4,
         "Google Analytics ID pivot to sibling domains",
         _go("github.com/Josue87/AnalyticsRelationships@latest"), weight="cheap"),
    Tool("cdncheck", ("cdncheck",), 4, "Classify an IP as CDN/WAF or origin",
         _go("github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest"),
         fallback="httpx", weight="cheap"),

    # ------------------------------------------------------ phase 5: merge / alive
    Tool("httpx", ("httpx",), 5, "Probe live HTTP services, titles, tech, CDN",
         _go("github.com/projectdiscovery/httpx/cmd/httpx@latest"), weight="normal"),
    Tool("anew", ("anew",), 5, "Append-new dedupe helper used throughout",
         _go("github.com/tomnomnom/anew@latest"), fallback="builtin-dedupe", weight="cheap"),
    Tool("gowitness", ("gowitness",), 5, "Screenshot every live host",
         _go("github.com/sensepost/gowitness@latest"), weight="heavy", rss_scale=4.0),
    Tool("eyewitness", ("eyewitness", "EyeWitness.py"), 5, "Screenshotting with HTML reporting",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/RedSiege/EyeWitness", _tools("eyewitness")]},
         fallback="gowitness", weight="normal"),
    Tool("whatweb", ("whatweb",), 5, "CMS and technology fingerprinting",
         {"debian": ["apt-get", "install", "-y", "whatweb"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "whatweb"]},
         fallback="httpx", weight="cheap"),

    # --------------------------------------------------------- phase 6: vhost
    Tool("ffuf", ("ffuf",), 6, "Vhost / directory / parameter fuzzing",
         _go("github.com/ffuf/ffuf/v2@latest"), weight="normal"),
    Tool("hosthunter", ("hosthunter", "hosthunter.py"), 6,
         "Hostnames extracted from TLS certificates on a list of IPs",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/cybercdh/hosthunter", _tools("hosthunter")]},
         weight="cheap"),

    # ------------------------------------------------------- phase 7: URLs
    Tool("waybackurls", ("waybackurls",), 7, "Wayback Machine URLs",
         _go("github.com/tomnomnom/waybackurls@latest"), weight="cheap"),
    Tool("gau", ("gau",), 7, "Aggregated known URLs (Wayback/CommonCrawl/OTX)",
         _go("github.com/lc/gau/v2/cmd/gau@latest"), weight="cheap"),
    Tool("gauplus", ("gauplus",), 7, "gau with filtering",
         _go("github.com/bp0lr/gauplus@latest"), fallback="gau", weight="cheap"),
    Tool("waymore", ("waymore",), 7, "Wayback with date filters and limits",
         _pipx("waymore"), fallback="waybackurls", weight="cheap"),
    Tool("katana", ("katana",), 7, "JS-aware crawler",
         _go("github.com/projectdiscovery/katana/cmd/katana@latest"), weight="normal"),
    Tool("gospider", ("gospider",), 7, "Concurrent crawler with sitemap/robots support",
         _go("github.com/jaeles-project/gospider@latest"), fallback="katana", weight="normal"),
    Tool("hakrawler", ("hakrawler",), 7, "Fast simple crawler",
         _go("github.com/hakluke/hakrawler@latest"), fallback="katana", weight="cheap"),
    Tool("paramspider", ("paramspider",), 7, "Parameter mining from archives",
         {"pipx": ["pipx", "install", "git+https://github.com/devanshbatham/ParamSpider"]},
         fallback="arjun", weight="cheap"),
    Tool("arjun", ("arjun",), 7, "Hidden parameter discovery",
         _pipx("arjun"), weight="normal"),
    Tool("x8", ("x8",), 7, "Parameter discovery by response diffing (Rust: the build needs libssl-dev + pkg-config)",
         {"cargo": ["cargo", "install", "x8"]}, fallback="arjun", weight="normal"),
    Tool("qsreplace", ("qsreplace",), 7, "Rewrite query values (for fuzz lists)",
         _go("github.com/tomnomnom/qsreplace@latest"), fallback="builtin-qsreplace", weight="cheap"),

    # --------------------------------------------------------- phase 8: JS / secrets
    Tool("subjs", ("subjs",), 8, "Extract JS file URLs",
         _go("github.com/lc/subjs@latest"), fallback="builtin-grep-js", weight="cheap"),
    Tool("jsluice", ("jsluice",), 8, "Structured JS endpoint/secret extraction",
         _go("github.com/BishopFox/jsluice/cmd/jsluice@latest"), weight="cheap"),
    Tool("mantra", ("mantra",), 8, "Regex secret scanner for JS",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/brokenscripts/mantra", _tools("mantra")]},
         weight="cheap"),
    Tool("jsecret", ("jsecret",), 8, "Sensitive-pattern scanning of JS",
         {"manual": ["true"]}, weight="cheap",
         manual="https://github.com/hisxo/jsecret — verify the repo before installing"),
    Tool("jsleak", ("jsleak",), 8, "Concurrent JS leak scanner",
         _go("github.com/channyein1337/jsleak@latest"), fallback="jsluice", weight="cheap"),
    Tool("lazyegg", ("lazyegg", "lazyegg.py"), 8, "Links/APIs/IPs out of JS files",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/iamunixtz/LazyEgg", _tools("lazyegg")]},
         fallback="jsluice", weight="cheap"),
    Tool("trufflehog", ("trufflehog",), 8, "Verified secret detection (git + filesystem)",
         _go("github.com/trufflesecurity/trufflehog/v3@latest"), weight="heavy"),
    Tool("js-recon", ("js-recon",), 8,
         "All-in-one JS analysis: strings, endpoints, secrets, framework mapping",
         {"npm": ["npm", "install", "-g", "@shriyanss/js-recon"]},
         fallback="jsluice", weight="normal"),
    Tool("gitleaks", ("gitleaks",), 8, "Secret scanning for repos and directories",
         _go("github.com/gitleaks/gitleaks/v8@latest"), fallback="trufflehog", weight="normal"),

    # ------------------------------------------------- phase 9: dirs / sensitive files
    Tool("feroxbuster", ("feroxbuster",), 9, "Recursive content discovery",
         {"cargo": ["cargo", "install", "feroxbuster"],
          "debian": ["apt-get", "install", "-y", "feroxbuster"]},
         fallback="ffuf", weight="normal"),
    Tool("dirsearch", ("dirsearch",), 9, "Directory and file brute forcing",
         {"pipx": ["pipx", "install", "dirsearch"]}, fallback="feroxbuster", weight="normal"),
    Tool("bfac", ("bfac",), 9, "Backup file discovery",
         {"pipx": ["pipx", "install", "bfac"]}, fallback="feroxbuster", weight="cheap"),
    Tool("github-endpoints", ("github-endpoints",), 9, "Internal API paths leaked in GitHub",
         _go("github.com/gwen001/github-endpoints@latest"),
         needs=("GITHUB_TOKEN",), weight="cheap"),
    Tool("roboxtractor", ("roboxtractor",), 9, "Historical robots.txt mining",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/Josue87/roboxtractor", _tools("roboxtractor")]},
         weight="cheap"),

    # ------------------------------------------------------ phase 10: source intel
    Tool("gitdorker", ("gitdorker", "GitDorker.py"), 10, "Dork-driven GitHub search",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/obheda12/GitDorker", _tools("GitDorker")]},
         needs=("GITHUB_TOKEN",), fallback="trufflehog", weight="normal"),
    Tool("git-wild-hunt", ("git-wild-hunt", "git-wild-hunt.py"), 10,
         "GitHub code search by file extension",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/tillson/git-hound", _tools("git-hound")]},
         needs=("GITHUB_TOKEN",), weight="normal"),
    Tool("shhgit", ("shhgit",), 10, "Near-real-time GitHub secret monitor",
         _go("github.com/eth0izzle/shhgit@latest"),
         needs=("GITHUB_TOKEN",), fallback="trufflehog", weight="normal"),
    Tool("metafinder", ("metafinder",), 10, "Document metadata (usernames, paths)",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/m8sec/metafinder", _tools("metafinder")]},
         fallback="exiftool", weight="cheap"),

    # ------------------------------------------------------- phase 11: ports/services
    Tool("naabu", ("naabu",), 11, "Fast port scanner",
         _go("github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"), weight="normal"),
    Tool("nmap", ("nmap",), 11, "Service/version fingerprinting",
         {"debian": ["apt-get", "install", "-y", "nmap"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "nmap"]},
         weight="normal"),

    # ----------------------------------------------------- phase 12: vuln scanning
    Tool("nuclei", ("nuclei",), 12, "Template-driven CVE and misconfiguration checks",
         _go("github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"), weight="heavy"),
    Tool("sqlmap", ("sqlmap",), 12, "SQL injection confirmation (opt-in only)",
         _pipx("sqlmap"), weight="normal"),
    Tool("dalfox", ("dalfox",), 12, "XSS scanning and verification (opt-in only)",
         _go("github.com/hahwul/dalfox/v2@latest"), weight="normal", rss_scale=3.0),

    # -------------------------------------------------------- phase 13: takeover
    Tool("subzy", ("subzy",), 13, "Subdomain takeover detection",
         _go("github.com/LukaSikic/subzy@latest"), weight="cheap"),
    Tool("subjack", ("subjack",), 13, "Alternate takeover detector",
         _go("github.com/haccer/subjack@latest"), fallback="subzy", weight="cheap"),
    Tool("dig", ("dig",), 13, "CNAME/NXDOMAIN confirmation",
         {"debian": ["apt-get", "install", "-y", "dnsutils"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "bind"]},
         fallback="dnsx", weight="cheap"),

    # ------------------------------------------------------------------ helpers
    Tool("curl", ("curl",), 0, "HTTP fetch used by several phases",
         {"debian": ["apt-get", "install", "-y", "curl"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "curl"]}, weight="cheap"),
    Tool("jq", ("jq",), 0, "JSON slicing",
         {"debian": ["apt-get", "install", "-y", "jq"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "jq"]}, weight="cheap"),
    Tool("go", ("go",), 0, "Needed for `go install` tooling",
         {"debian": ["apt-get", "install", "-y", "golang-go"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "go"]}, weight="normal"),
    Tool("pipx", ("pipx",), 0, "Isolated Python tool installs",
         {"debian": ["apt-get", "install", "-y", "pipx"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "python-pipx"]}, weight="cheap"),
    Tool("cargo", ("cargo",), 0, "Rust tool installs (feroxbuster, x8, findomain)",
         {"debian": ["apt-get", "install", "-y", "cargo"],
          "arch": ["pacman", "-S", "--needed", "--noconfirm", "rustup"]}, weight="heavy"),

    # ------------------------------------------- phase 14: per-class attack tools
    # Catalogue order matches reconx/attacktools.py. Install methods below were taken from
    # each project's own README; a clone that needs its own requirements file is cloned,
    # not force-installed into the system interpreter.
    Tool("domdig", ("domdig",), 14, "Headless-Chrome DOM XSS scanner for single-page apps",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/fcavallarin/domdig", _tools("domdig")]},
         weight="heavy", rss_scale=4.0),
    Tool("xssfuzz", ("xssfuzz", "xssFuzz.py"), 14, "Context-aware reflected-XSS fuzzer (headless Chrome)",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/Asperis-Security/xssFuzz.git", _tools("xssfuzz")]},
         weight="heavy"),
    Tool("ghauri", ("ghauri",), 14, "SQL injection detection and exploitation",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/r0oth3x49/ghauri.git", _tools("ghauri")]},
         weight="normal"),
    Tool("sqlidetector", ("sqlidetector", "sqlidetector.py"), 14, "Error-signature SQL injection detector",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/eslam3kl/SQLiDetector.git", _tools("sqlidetector")]},
         weight="normal"),
    Tool("commix", ("commix", "commix.py"), 14, "OS command injection discovery and exploitation",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/commixproject/commix.git", _tools("commix")]},
         weight="normal"),
    Tool("sstimap", ("sstimap", "sstimap.py"), 14, "Server-side template injection detection and exploitation",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/vladko312/SSTImap.git", _tools("sstimap")]},
         weight="normal"),
    Tool("tinja", ("tinja", "TInjA"), 14, "Template injection analyser (server- and client-side engines)",
         _go("github.com/Hackmanit/TInjA@latest"),
         weight="normal"),
    Tool("lfimap", ("lfimap",), 14, "Local file inclusion discovery and exploitation",
         _pipx("lfimap"),
         weight="normal"),
    Tool("lfihunt", ("lfihunt", "LFIHunt.py"), 14, "Local file inclusion hunting helper",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/Chocapikk/LFIHunt.git", _tools("lfihunt")]},
         weight="normal"),
    Tool("recollapse", ("recollapse",), 14, "Input-normalisation fuzzer for redirect/SSRF bypass primitives",
         _pipx("recollapse"),
         weight="cheap"),
    Tool("ssrfmap", ("ssrfmap", "ssrfmap.py"), 14, "Automated SSRF exploitation across known sinks",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/swisskyrepo/SSRFmap", _tools("ssrfmap")]},
         weight="normal"),
    Tool("wcvs", ("wcvs", "Web-Cache-Vulnerability-Scanner"), 14, "Web cache poisoning and deception scanner",
         _go("github.com/Hackmanit/Web-Cache-Vulnerability-Scanner@latest"),
         weight="normal"),
    Tool("cacheboom", ("cacheboom", "cacheboom.py"), 14, "Web cache poisoning discovery and verification",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/omranisecurity/cacheboom.git", _tools("cacheboom")]},
         weight="normal"),
    Tool("smugglex", ("smugglex",), 14,
         "HTTP request smuggling detection (Rust — its install needs cargo, not git alone)",
         {"build": ["git", "clone", "--depth", "1",
                    "https://github.com/hahwul/smugglex", _tools("smugglex")]},
         weight="normal",
         build_steps=(("cargo", "install", "--path", ".", "--locked"),),
         build_cwd=_tools("smugglex")),
    Tool("http2smugl", ("http2smugl",), 14, "HTTP/2 request smuggling detection",
         _go("github.com/neex/http2smugl@latest"),
         weight="normal"),
    Tool("nomore403", ("nomore403",), 14,
         "401/403 bypass via header, path and method tricks "
         "(go install does not ship payloads/ — clone the repo if you need the full corpus)",
         _go("github.com/devploit/nomore403@latest"),
         weight="normal"),
    Tool("forbidden", ("forbidden", "stresser"), 14, "Access-control bypass tester for forbidden endpoints",
         _pipx("forbidden"),
         weight="normal"),
    Tool("graphql-cop", ("graphql-cop", "graphql-cop.py"), 14, "GraphQL endpoint misconfiguration audit",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/dolevf/graphql-cop.git", _tools("graphql-cop")]},
         weight="cheap"),
    Tool("clairvoyance", ("clairvoyance",), 14, "GraphQL schema recovery without introspection",
         _pipx("clairvoyance"),
         weight="normal"),
    Tool("graphw00f", ("graphw00f", "main.py"), 14, "GraphQL engine fingerprinting",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/dolevf/graphw00f.git", _tools("graphw00f")]},
         weight="cheap"),
    Tool("snallygaster", ("snallygaster",), 14, "Sensitive file exposure scanner",
         _pipx("snallygaster"),
         weight="normal"),
    Tool("git-dumper", ("git-dumper",), 14, "Reconstruct a source tree from an exposed .git directory",
         _pipx("git-dumper"),
         weight="cheap"),
    Tool("gittools", ("Finder/gitfinder.py", "Dumper/gitdumper.sh", "Extractor/extractor.sh"), 14, "Find, dump and extract exposed .git repositories",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/internetwache/GitTools.git", _tools("gittools")]},
         weight="normal"),
    Tool("upload-bypass", ("upload-bypass", "upload_bypass.py"), 14, "File-upload restriction bypass testing",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/sAjibuu/Upload_Bypass.git", _tools("upload-bypass")]},
         weight="normal"),
    Tool("jwt-tool", ("jwt_tool",), 14, "JWT analysis, tampering and attack toolkit",
         {"git": ["git", "clone", "--depth", "1",
                  "https://github.com/ticarpi/jwt_tool", _tools("jwt-tool")]},
         weight="cheap"),
    Tool("pphack", ("pphack",), 14, "Client-side prototype pollution scanner",
         _go("github.com/edoardottt/pphack/cmd/pphack@latest"),
         weight="heavy"),
]

# ---------------------------------------------------------------- platform tweaks
# Package names differ per distro (Arch ships PD's httpx as `httpx-toolkit`
# because `httpx` is the Python library). Anything without a native package
# still installs identically on Arch via go/pipx/cargo/build.
_PLATFORM: dict[str, dict[str, list[str]]] = {
    # Arch: official repos
    "nmap": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "nmap"]},
    "go": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "go"]},
    "jq": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "jq"]},
    "curl": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "curl"]},
    "pipx": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "python-pipx"]},
    "cargo": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "rustup"]},
    "massdns": {"aur": ["massdns"]},
    "dirsearch": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "dirsearch"]},
    # Arch: AUR (installed through paru/yay if present, else falls back to go/pipx)
    "amass": {"aur": ["amass"]},
    "findomain": {"aur": ["findomain"]},
    "prips": {"aur": ["prips"]},
    "whatweb": {"aur": ["whatweb"]},
    "feroxbuster": {"aur": ["feroxbuster"]},
    "subfinder": {"aur": ["subfinder"]},
    "dnsx": {"aur": ["dnsx"]},
    "httpx": {"aur": ["httpx-toolkit"]},
    "nuclei": {"aur": ["nuclei"]},
    "katana": {"aur": ["katana"]},
    "naabu": {"aur": ["naabu"]},
    "asnmap": {"aur": ["asnmap"]},
    "mapcidr": {"aur": ["mapcidr"]},
    "cdncheck": {"aur": ["cdncheck"]},
    "gowitness": {"aur": ["gowitness"]},
    "dalfox": {"aur": ["dalfox"]},
    "arjun": {"aur": ["arjun"]},
    "subzy": {"aur": ["subzy"]},
    "waybackurls": {"aur": ["waybackurls"]},
    "gau": {"aur": ["gau"]},
    "anew": {"aur": ["anew"]},
    "qsreplace": {"aur": ["qsreplace"]},
    "assetfinder": {"aur": ["assetfinder"]},
    "subjack": {"aur": ["subjack"]},
    "trufflehog": {"aur": ["trufflehog"]},
    "gitleaks": {"aur": ["gitleaks"]},
    "sqlmap": {"arch": ["pacman", "-S", "--needed", "--noconfirm", "sqlmap"]},
}


def _apply_platform(tool: Tool) -> Tool:
    extra = _PLATFORM.get(tool.key)
    if not extra:
        return tool
    merged = {**extra, **tool.install}   # tool's own entries win
    return Tool(**{**tool.__dict__, "install": merged})


TOOLS = [_apply_platform(t) for t in TOOLS]
BY_KEY = {t.key: t for t in TOOLS}

# Tools whose absence silently weakens a phase: listed first by `doctor`.
CRITICAL = ("subfinder", "dnsx", "httpx", "ffuf", "nuclei", "naabu", "katana", "anew")


def get(key: str) -> Tool | None:
    return BY_KEY.get(key)


def available(key: str) -> bool:
    tool = BY_KEY.get(key)
    return bool(tool and tool.available)


def for_binary(binary: str) -> Tool | None:
    """Resolve a command name to its registry entry (used for per-tool limits)."""
    import os

    name = os.path.basename(str(binary or "")).strip()
    if not name:
        return None
    for tool in TOOLS:
        if name in tool.bins:
            return tool
    return None


def phase_tools(phase: int) -> list[Tool]:
    return [t for t in TOOLS if t.phase == phase]


def detect_distro() -> str:
    """Return the installer family for this host (RECONX_DISTRO overrides)."""
    forced = os.environ.get("RECONX_DISTRO")
    if forced:
        return forced
    if shutil.which("pacman"):
        return "arch"
    if shutil.which("apt-get"):
        return "debian"
    if shutil.which("dnf"):
        return "fedora"
    if shutil.which("zypper"):
        return "suse"
    if shutil.which("apk"):
        return "alpine"
    return "unknown"


def aur_helper() -> str | None:
    """Arch desktops usually have one of these for AUR packages."""
    for helper in ("paru", "yay", "pikaur", "trizen"):
        if shutil.which(helper):
            return helper
    return None


def inventory() -> list[dict]:
    out = []
    for tool in TOOLS:
        path = tool.path()
        out.append({
            "key": tool.key,
            "phase": tool.phase,
            "purpose": tool.purpose,
            "available": path is not None,
            "path": path,
            "bins": list(tool.bins),
            "fallback": tool.fallback,
            "needs": list(tool.needs),
            "missing_env": tool.unlockable(),
            "weight": tool.weight,
            "installers": sorted(tool.install.keys()),
            "manual": tool.manual,
            "critical": tool.key in CRITICAL,
        })
    return out


def missing(include_helpers: bool = True) -> list[Tool]:
    out = []
    for tool in TOOLS:
        if not include_helpers and tool.phase == 0:
            continue
        if not tool.available:
            out.append(tool)
    return out


def plan_install(keys: list[str] | None = None, distro: str | None = None) -> list[dict]:
    """Return one ordered plan entry per tool that can actually be installed.

    Managers that are themselves missing (pipx, cargo, go) are installed first,
    so a fresh Arch/Ubuntu container reaches a working toolchain in one pass.
    """
    distro = distro or detect_distro()
    targets = [t for t in TOOLS if (keys is None or t.key in keys) and not t.available]
    plan: list[dict] = []
    seen: set[tuple[str, ...]] = set()
    prerequisites: list[dict] = []

    def _need_manager(manager: str) -> None:
        if shutil.which(manager) or manager in ("go",):
            if shutil.which(manager):
                return
        helper = BY_KEY.get("go" if manager == "go" else "pipx" if manager == "pipx" else "cargo")
        if not helper or not helper.install:
            return
        for candidate in (distro, "debian", "arch", "fedora"):
            if candidate in helper.install:
                argv = helper.install[candidate]
                sig = tuple(argv)
                if sig not in seen and shutil.which(argv[0]):
                    seen.add(sig)
                    prerequisites.append({
                        "tool": f"{manager} (prerequisite)", "manager": candidate,
                        "argv": argv, "manual": "", "purpose": f"needed to install {manager} tools",
                        "steps": [], "cwd": "",
                    })
                return

    for tool in targets:
        argv: list[str] | None = None
        manager = ""
        for candidate in (distro, "aur", "go", "pipx", "cargo", "git", "build"):
            if candidate not in tool.install:
                continue
            spec = tool.install[candidate]
            if candidate == "aur":
                helper = aur_helper()
                if not helper:
                    continue          # no AUR helper: fall through to go/pipx/cargo
                argv = [helper, "-S", "--noconfirm", *spec]
                manager = "aur"
                break
            argv = spec
            manager = candidate
            if shutil.which(argv[0]) is None and candidate in ("pipx", "cargo"):
                _need_manager(candidate)
            if shutil.which(argv[0]) is None and candidate not in ("build",):
                argv = None
                continue
            break
        if argv is None and "manual" in tool.install:
            plan.append({"tool": tool.key, "manager": "manual", "argv": [],
                         "manual": tool.manual, "purpose": tool.purpose,
                         "steps": [], "cwd": ""})
            continue
        if argv is None:
            plan.append({"tool": tool.key, "manager": "unavailable", "argv": [],
                         "manual": tool.manual or "", "purpose": tool.purpose,
                         "steps": [], "cwd": ""})
            continue
        sig = tuple(argv)
        if sig in seen:
            continue
        seen.add(sig)
        plan.append({"tool": tool.key, "manager": manager, "argv": argv,
                     "manual": "", "purpose": tool.purpose,
                     "steps": [list(s) for s in tool.build_steps],
                     "cwd": tool.build_cwd})
    return prerequisites + plan


def capability_report() -> dict:
    """Which phases are fully, partly or barely covered by what is installed."""
    out = {}
    for phase in range(1, 14):
        tools = phase_tools(phase)
        if not tools:
            continue
        have = [t.key for t in tools if t.available]
        gone = [t.key for t in tools if not t.available]
        out[phase] = {
            "tools": [t.key for t in tools],
            "available": have,
            "missing": gone,
            "coverage": round(len(have) / len(tools), 2),
        }
    return out

def plan_update(keys: list[str] | None = None, attack_only: bool = False) -> list[dict]:
    """Return how each *installed* tool is upgraded, per manager.

    Installing and updating are different commands: a Go tool upgrades by re-running
    ``go install @latest``, pipx needs ``upgrade``, cargo needs ``--force`` and a git
    checkout needs a pull followed by its build steps. Tools managed by the distribution
    package manager are left alone — ``pacman``/``apt`` own those, and fighting them
    creates broken half-upgrades.
    """
    targets = [t for t in TOOLS if (keys is None or t.key in keys)]
    if attack_only:
        from . import attacktools as attack_mod

        wanted = set(attack_mod.TOOLS)
        targets = [t for t in targets if t.key in wanted]

    plan: list[dict] = []
    for tool in targets:
        if not tool.available:
            continue                     # nothing installed to update
        manager, argv, steps, cwd = "", None, [], ""
        if "go" in tool.install:
            manager, argv = "go", list(tool.install["go"])
        elif "pipx" in tool.install:
            pkg = tool.install["pipx"][-1]
            manager, argv = "pipx", ["pipx", "upgrade", pkg]
        elif "cargo" in tool.install:
            crate = tool.install["cargo"][-1]
            manager, argv = "cargo", ["cargo", "install", crate, "--force"]
        elif "git" in tool.install:
            spec = list(tool.install["git"])
            target_dir = spec[-1] if spec else ""
            if not target_dir or not Path(target_dir).is_dir():
                continue
            manager, argv = "git", ["git", "-C", target_dir, "pull", "--ff-only"]
            steps, cwd = list(tool.build_steps), tool.build_cwd
        elif "aur" in tool.install:
            helper = aur_helper()
            if not helper:
                continue
            manager, argv = "aur", [helper, "-S", "--noconfirm", *tool.install["aur"]]
        else:
            continue                     # distro-managed or manual: leave it alone
        plan.append({
            "tool": tool.key, "manager": manager, "argv": argv,
            "steps": steps, "cwd": cwd, "manual": "", "purpose": tool.purpose,
        })
    return plan


def framework_root() -> Path | None:
    """The git checkout reconx is running from, if it is one."""
    root = Path(__file__).resolve().parents[1]
    return root if (root / ".git").exists() else None


def latest_release(repo: str = "donuthana/reconx", timeout: int = 8) -> str | None:
    """Newest published tag, or None when offline / not published yet."""
    import json
    import urllib.request

    url = f"https://api.github.com/repos/{repo}/releases/latest"
    try:
        request = urllib.request.Request(url, headers={"user-agent": "reconx-updater"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode()).get("tag_name")
    except Exception:  # offline, rate-limited, no releases yet
        return None

def installable(key: str) -> bool:
    """True when there is something to install — a recipe, not just a bin to look for.

    ``crt.sh`` is a phase that shells out to curl; it has a registry entry (so the UI can
    show it) but nothing to install, so it must never appear in an install plan.
    """
    tool = get(key)
    return bool(tool and (tool.install or tool.build_steps))


def keys_for_rounds(rounds: list[int]) -> list[str]:
    """Registry tool keys that a set of workflow rounds needs and can install."""
    from . import workflow

    wanted: list[str] = []
    for spec in workflow.ROUNDS:
        if spec["round"] not in rounds:
            continue
        for key in spec["tools"]:
            if installable(key) and key not in wanted:
                wanted.append(key)
    return wanted


def plan_install_rounds(rounds: list[int], distro: str | None = None) -> list[dict]:
    """What is missing to run specific workflow rounds."""
    return plan_install(keys_for_rounds(rounds), distro)


def plan_install_attack(distro: str | None = None) -> list[dict]:
    """What is missing from the attack-tool catalogue (verified recipes only)."""
    from . import attacktools as attack_mod

    keys = [k for k in attack_mod.TOOLS if get(k)]
    return plan_install(keys, distro)
