"""Resource governor.

Every external tool is launched through this module so a recon run cannot eat
the machine. Three levers:

* **Concurrency** — a global cap on simultaneously running tools, derived from
  core count, not from how many phases are queued.
* **Per-tool knobs** — thread/rate/depth values handed to ffuf, nuclei, naabu,
  katana, httpx, so a single tool cannot saturate the link or the CPU.
* **Kernel limits** — ``nice`` + ``ionice`` (interactive work keeps priority)
  and an ``RLIMIT_AS`` per child so one runaway process is killed instead of
  triggering the OOM killer at the wrong moment.

Profiles are small on purpose: on a 2-core / 8 GB box the difference between
"normal" and "aggressive" should be minutes, not a dead desktop.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field, asdict

MEMINFO = "/proc/meminfo"


def _mem_total_mb() -> int:
    try:
        with open(MEMINFO, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return 4096


@dataclass(frozen=True)
class Profile:
    """Tuning knob set. Values are per-tool ceilings, not targets."""

    name: str
    jobs: int                 # concurrently running tools
    ffuf_threads: int
    httpx_threads: int
    naabu_rate: int
    nuclei_rate: int
    nuclei_bulk: int
    katana_concurrency: int
    katana_depth: int
    dns_wordlist: str         # which bundled wordlist to prefer
    web_wordlist: str
    max_rss_mb: int           # RLIMIT_AS per child
    default_timeout: int      # seconds per tool call
    phase_budget: int = 1800  # seconds a whole phase may spend, across its tools

    def as_dict(self) -> dict:
        return asdict(self)


PROFILES = {
    "light": Profile(
        name="light", jobs=1, ffuf_threads=16, httpx_threads=20, naabu_rate=300,
        nuclei_rate=15, nuclei_bulk=5, katana_concurrency=3, katana_depth=2,
        dns_wordlist="subdomains-top5k.txt", web_wordlist="common.txt",
        max_rss_mb=1024, default_timeout=600,
        phase_budget=900,
    ),
    "normal": Profile(
        name="normal", jobs=2, ffuf_threads=40, httpx_threads=50, naabu_rate=1000,
        nuclei_rate=50, nuclei_bulk=15, katana_concurrency=8, katana_depth=3,
        dns_wordlist="subdomains-top20k.txt", web_wordlist="raft-medium-directories.txt",
        max_rss_mb=1536, default_timeout=900,
        phase_budget=1800,
    ),
    "aggressive": Profile(
        name="aggressive", jobs=4, ffuf_threads=80, httpx_threads=100, naabu_rate=3000,
        nuclei_rate=150, nuclei_bulk=25, katana_concurrency=15, katana_depth=4,
        dns_wordlist="bitquark-subdomains-top100000.txt", web_wordlist="raft-large-directories.txt",
        max_rss_mb=2048, default_timeout=1200,
        phase_budget=2700,
    ),
}


@dataclass
class Governor:
    profile: Profile
    cores: int = field(default_factory=lambda: os.cpu_count() or 2)
    mem_mb: int = field(default_factory=_mem_total_mb)
    jobs_override: int | None = None
    nice: int = 15
    ionice_class: int = 3          # idle, only when nothing better to do
    # 4x the output cap, so a legitimately large intermediate file still fits
    file_size_limit: int = field(
        default_factory=lambda: 4 * int(os.environ.get("RECONX_MAX_OUTPUT_MB", "256"))
        * 1024 * 1024)
    _has_nice: bool = field(default=False, init=False)
    _has_ionice: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        self._has_nice = shutil.which("nice") is not None
        self._has_ionice = shutil.which("ionice") is not None
        self._jobs = max(1, int(self.profile.jobs))

    # ---------------------------------------------------------------- selection
    @classmethod
    def auto(cls, requested: str = "auto", jobs: int | None = None,
             overrides: dict | None = None) -> "Governor":
        """Build a governor.

        ``overrides`` comes from stored settings: any non-zero knob replaces the
        profile value (clamped to sane bounds), so an operator can raise ffuf
        threads without inventing a new profile.
        """
        cores = os.cpu_count() or 2
        mem = _mem_total_mb()
        if requested in (None, "", "auto"):
            if cores <= 2 or mem < 4096:
                requested = "light"
            elif cores <= 8 and mem < 24576:
                requested = "normal"
            else:
                requested = "normal"      # never auto-pick aggressive
        if requested not in PROFILES:
            raise ValueError(f"unknown profile {requested!r}; choose from {', '.join(PROFILES)}")
        profile = PROFILES[requested]
        if overrides:
            clean = {k: int(v) for k, v in overrides.items()
                     if k in profile.as_dict() and str(v).isdigit() and int(v) > 0}
            if clean:
                profile = Profile(**{**profile.as_dict(), **clean})
        gov = cls(profile=profile, cores=cores, mem_mb=mem, jobs_override=jobs)
        gov._sanity_check()
        return gov

    def _sanity_check(self) -> None:
        """Keep concurrency inside what this machine can actually feed."""
        cap = max(1, self.cores * 2)
        if self.jobs > cap:
            self.jobs = cap
        if self.jobs_override is not None:
            self.jobs = max(1, min(self.jobs_override, cap))
        # Never allow RLIMIT_AS above what's actually free-ish.
        self.profile = Profile(**{**self.profile.as_dict(), "max_rss_mb": min(
            self.profile.max_rss_mb, max(512, self.mem_mb // 4))})

    @property
    def jobs(self) -> int:
        return self._jobs

    @jobs.setter
    def jobs(self, value: int) -> None:
        self._jobs = max(1, int(value))

    # ------------------------------------------------------------------ wrapping
    def wrap(self, argv: list[str]) -> list[str]:
        """Prefix argv with nice/ionice so recon never outranks the operator."""
        out = list(argv)
        if self._has_ionice:
            out = ["ionice", "-c", str(self.ionice_class)] + out
        if self._has_nice:
            out = ["nice", "-n", str(self.nice)] + out
        return out

    def limits(self):
        """preexec_fn for the child: no core dumps.

        Deliberately **not** RLIMIT_AS: Go toolchains reserve huge virtual
        address space, so an AS ceiling makes subfinder/httpx panic instead of
        protecting anything. Memory is enforced by the RSS watchdog in
        ``runner.Runner``, which measures what is actually resident.
        """

        def _apply() -> None:  # pragma: no cover - runs in the child
            try:
                import resource

                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                # Hard backstop for a tool that writes without end (katana on a link farm
                # produced 1.4 GB of stdout). The soft cap in Runner stops it gracefully
                # and keeps the partial artifact; this one bounds the damage to the disk.
                if self.file_size_limit:
                    resource.setrlimit(resource.RLIMIT_FSIZE,
                                       (self.file_size_limit, self.file_size_limit))
            except Exception:
                pass

        return _apply

    @property
    def max_rss_bytes(self) -> int:
        return self.profile.max_rss_mb * 1024 * 1024

    # -------------------------------------------------------------------- report
    def describe(self) -> dict:
        return {
            "profile": self.profile.name,
            "cores": self.cores,
            "mem_mb": self.mem_mb,
            "jobs": self.jobs,
            "max_rss_mb": self.profile.max_rss_mb,
            "nice": self.nice,
            "ionice_class": self.ionice_class,
            "nice_available": self._has_nice,
            "ionice_available": self._has_ionice,
            "knobs": {
                "ffuf_threads": self.profile.ffuf_threads,
                "httpx_threads": self.profile.httpx_threads,
                "naabu_rate": self.profile.naabu_rate,
                "nuclei_rate": self.profile.nuclei_rate,
                "katana_concurrency": self.profile.katana_concurrency,
                "katana_depth": self.profile.katana_depth,
                "default_timeout_s": self.profile.default_timeout,
            },
            "note": "No GPU is used by any phase; GPU stays idle by design.",
        }


def current_load() -> dict:
    """Cheap load snapshot used by the dashboard header."""
    out = {"loadavg": None, "mem_available_mb": None}
    try:
        out["loadavg"] = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        pass
    try:
        with open(MEMINFO, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    out["mem_available_mb"] = int(line.split()[1]) // 1024
    except OSError:
        pass
    return out


def uptime_note() -> str:
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as fh:
            return f"{float(fh.read().split()[0]):.0f}s"
    except OSError:
        return "?"
