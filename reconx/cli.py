"""Command line interface: doctor, install, init, run, phase, status, serve, report."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__, engine, phases as phases_mod, plan as plan_mod, registry
from . import report as report_mod, wordlists
from .governor import PROFILES, Governor, current_load
from .runner import count_lines
from .state import Engagement, env_base, slugify

DEFAULT_HOME = Path.home() / ".local" / "share" / "reconx"


# --------------------------------------------------------------------- helpers
def _out(text: str = "") -> None:
    print(text, flush=True)


def _parse_round_arg(raw: list[str]) -> list[int]:
    """Turn ["1", "3-5"] into [1, 3, 4, 5]."""
    rounds: list[int] = []
    for item in raw:
        for chunk in str(item).replace(" ", "").split(","):
            if not chunk:
                continue
            if "-" in chunk:
                try:
                    start, end = chunk.split("-", 1)
                    rounds.extend(range(int(start), int(end) + 1))
                except ValueError:
                    continue
            else:
                try:
                    rounds.append(int(chunk))
                except ValueError:
                    continue
    return sorted({r for r in rounds if 1 <= r <= 11})


def _home() -> Path:
    os.environ.setdefault("RECONX_HOME", str(DEFAULT_HOME))
    home = Path(os.environ["RECONX_HOME"])
    home.mkdir(parents=True, exist_ok=True)
    return home


def _engagements_dir() -> Path:
    path = _home() / "engagements"
    path.mkdir(parents=True, exist_ok=True)
    return path


TOOL_MARK = {
    "ok": ("✔", "done"), "empty": ("·", "done, no output"),
    "failed": ("✖", "failed"), "nofetch": ("·", "no response"),
    "timeout": ("⏱", "timed out"), "stopped": ("■", "stopped"),
    "killed": ("⚠", "killed (memory cap)"), "skipped": ("–", "skipped"),
}


def _event_printer(verbose: bool = False):
    live: dict[str, bool] = {}

    def on_event(event: dict) -> None:
        kind = event.get("kind")
        if kind == "start":
            live[event.get("label", "?")] = True
            if verbose:
                _out(f"    ▶ {event.get('label')}  {' '.join(event.get('argv', []))[:180]}")
            else:
                _out(f"    ▶ {event.get('label')} …")
        elif kind == "done":
            label = event.get("label", "?")
            live.pop(label, None)
            state = event.get("state") or ("ok" if event.get("rc") == 0 else "failed")
            mark, word = TOOL_MARK.get(state, ("·", state))
            extra = ""
            if state == "failed":
                extra = f" (exit {event.get('rc')})"
            _out(f"    {mark} {label} — {word} · {event.get('lines', 0)} lines"
                 + (f" · {event.get('seconds')}s" if event.get("seconds") else "") + extra)
        elif kind == "cancel":
            live.pop(event.get("label", "?"), None)
            _out(f"    ■ {event.get('label')} — stopped")
        elif kind == "phase_start":
            _out(f"\n▶ phase {event['phase']}: {event['name']}")
        elif kind == "phase_done":
            mark = {"done": "✔", "skipped": "⤼", "failed": "✖"}.get(event.get("status"), "·")
            _out(f"  {mark} phase {event['phase']} {event.get('status')} "
                 f"({event.get('count', 0)} results, {event.get('elapsed_s')}s)")
        elif kind == "note":
            _out(f"  · {event.get('message')}")
        elif kind == "warn":
            _out(f"  ! {event.get('label')}: rc={event.get('rc')} {str(event.get('stderr'))[:160]}")
        elif kind == "skip":
            _out(f"  – skip {event.get('label')}: {event.get('reason')}")
        elif kind == "run_done":
            done = sum(1 for r in event.get("results", []) if r.get("status") == "done")
            total = len(event.get("results", []))
            tools = event.get("tools") or {}
            tally = " · ".join(f"{tools[k]} {k}" for k in
                               ("ok", "failed", "timeout", "stopped", "skipped", "empty")
                               if tools.get(k))
            _out(f"\nΣ finished in {event.get('elapsed_s')}s — {done}/{total} phase(s) done"
                 + (f" · tools: {tally}" if tally else ""))
        elif kind == "plan" and verbose:
            _out(f"    → {' '.join(event.get('argv', []))[:220]}")
    return on_event


def _parse_caps(pairs: list[str] | None, max_dir_hosts: int | None = None) -> dict:
    """--cap dir_hosts=20 --cap js_downloads=500 (or --max-dir-hosts 20)"""
    out: dict[str, int] = {}
    if max_dir_hosts:
        out["dir_hosts"] = int(max_dir_hosts)
    for pair in pairs or []:
        if "=" not in pair:
            continue
        key, value = pair.split("=", 1)
        try:
            out[key.strip()] = int(value)
        except ValueError:
            continue
    return out


def _load_eng(key: str | None) -> Engagement:
    base = _engagements_dir()
    if key:
        return Engagement.find(base, key)
    engs = Engagement.list_all(base)
    if len(engs) == 1:
        return Engagement.find(base, engs[0]["slug"])
    if not engs:
        raise SystemExit("no engagements yet — create one with: reconx init -d example.com")
    raise SystemExit("several engagements exist, pick one with --eng: "
                     + ", ".join(e["slug"] for e in engs))


# ---------------------------------------------------------------------- doctor
def cmd_doctor(args) -> int:
    inv = registry.inventory()
    report = {
        "reconx": __version__,
        "host": {
            "os": f"{platform.system()} {platform.release()}",
            "distro": platform.platform(),
            "package_manager": registry.detect_distro(),
            "cores": os.cpu_count(),
            "gpu": "nvidia-smi present" if shutil.which("nvidia-smi") else "no GPU in use",
        },
        "governor": engine.governor_preview(args.profile, args.jobs),
        "load": current_load(),
        "tools": inv,
        "missing_critical": [t["key"] for t in inv if t["critical"] and not t["available"]],
        "capability": registry.capability_report(),
        "wordlists": wordlists.report(),
        "env": {k: bool(os.environ.get(k)) for k in
                ("GITHUB_TOKEN", "PDCP_API_KEY", "GITLAB_TOKEN", "SHODAN_API_KEY")},
    }
    if args.json:
        _out(json.dumps(report, indent=2))
        return 0

    h, g = report["host"], report["governor"]
    _out(f"reconx {report['reconx']} — environment")
    _out(f"  host      : {h['distro']}  ({h['cores']} cores, pkg mgr: {h['package_manager']})")
    _out(f"  governor  : profile={g['profile']} jobs={g['jobs']} "
         f"rss/child={g['max_rss_mb']}MB nice={g['nice']} ionice={g['ionice_class']}")
    _out(f"  knobs     : ffuf=-t {g['knobs']['ffuf_threads']} "
         f"httpx=-threads {g['knobs']['httpx_threads']} "
         f"naabu=-rate {g['knobs']['naabu_rate']} "
         f"nuclei=-rl {g['knobs']['nuclei_rate']}")
    _out(f"  load      : {report['load'].get('loadavg')}  "
         f"mem free {report['load'].get('mem_available_mb')}MB")
    _out(f"  gpu       : {h['gpu']} (recon never uses it)")
    _out("")

    have = [t for t in inv if t["available"]]
    miss = [t for t in inv if not t["available"]]
    _out(f"tools: {len(have)}/{len(inv)} available")
    if report["missing_critical"]:
        _out(f"  ✖ critical missing: {', '.join(report['missing_critical'])}")
    else:
        _out("  ✔ every critical tool present")
    _out("")

    _out("phase coverage")
    for number in sorted(report["capability"]):
        cap = report["capability"][number]
        bar = "█" * int(cap["coverage"] * 10) + "░" * (10 - int(cap["coverage"] * 10))
        tools = ", ".join(cap["available"]) or "—"
        _out(f"  {number:>2}. {phases_mod.PHASES[number]['name'][:38]:<38} {bar} "
             f"{len(cap['available'])}/{len(cap['tools'])}  {tools[:60]}")
    _out("")

    if miss:
        _out("missing tools (install with: reconx install --missing)")
        for t in miss:
            note = ""
            if t["needs"]:
                note = f"  [needs {', '.join(t['needs'])}]"
            if t["manual"]:
                note += f"  manual: {t['manual']}"
            fb = f"  fallback: {t['fallback']}" if t["fallback"] else ""
            _out(f"  - {t['key']:<22} p{t['phase']:<2} {t['purpose'][:52]}{note}{fb}")
        _out("")
    env = report["env"]
    if not env["GITHUB_TOKEN"] or not env["PDCP_API_KEY"]:
        _out("env: "
             + ", ".join(f"{k}={'set' if v else 'unset'}" for k, v in env.items()))
        _out("     (unset vars only disable their tools — nothing fails)")
        _out("")
    _out("wordlists")
    for entry in report["wordlists"]:
        state = entry["resolved"] or "NOT FOUND"
        _out(f"  {entry['kind']:<7} {state}  ({entry['lines']} lines)")
    return 0


# --------------------------------------------------------------------- install
def cmd_update(args) -> int:
    """Update the framework, or the tools — never both by accident.

    These are two different operations with two different risk profiles: the framework is
    one git pull and an editable install, while tool updates hit the network, may need a
    token, and can change the behaviour of a scan mid-engagement. Updating one must not
    silently update the other, so the flag decides the target and the run says which one
    it did.
    """
    from . import __version__ as current_version

    tools_only = (getattr(args, "tools", False) or getattr(args, "attack", False)
                  or bool(getattr(args, "tool", None)))

    if not tools_only:
        latest = registry.latest_release()
        _out(f"framework: {current_version}" +
             (f"   latest release: {latest}" if latest
              else "   (no release feed yet — compare `git log` or the repo tags)"))
        root = registry.framework_root()
        if getattr(args, "check", False):
            if latest and latest.lstrip("v") != current_version:
                _out(f"a newer release is available: {latest} — run `reconx update`")
            elif latest:
                _out("framework is current.")
            return 0
        if root is None:
            _out("this install is not a git checkout — reinstall from "
                 "https://github.com/donuthana/reconx/releases to upgrade the framework")
        else:
            _out(f"git checkout: {root}")
            if args.dry_run:
                _out("   [dry] git pull --ff-only")
                _out("   [dry] pipx install --force <checkout>  (or pip install -e)")
            else:
                for argv in (["git", "-C", str(root), "pull", "--ff-only"],):
                    proc = subprocess.run(argv)
                    if proc.returncode != 0:
                        _out("   git pull failed (local changes?) — resolve and re-run")
                        return 1
                if shutil.which("pipx"):
                    subprocess.run(["pipx", "install", "--force", str(root)])
                else:
                    subprocess.run([sys.executable, "-m", "pip", "install", "--user", "-e", str(root)])
                _out("framework updated — restart `reconx serve` if it is running.")
        _out("")
        _out("tools were not touched: `reconx update --tools` updates them, "
             "`reconx selftest` proves the result.")

    if getattr(args, "check", False):
        return 0
    if not tools_only:
        # framework only: the tools are a separate command with its own flags and consent
        return 0

    attack_only = getattr(args, "attack", False) and not getattr(args, "tools", False)
    keys = list(args.tool) if getattr(args, "tool", None) else None
    plan = registry.plan_update(keys=keys, attack_only=attack_only)
    _out("")
    _out("tool update (the framework is untouched — `reconx update` updates it):")
    if not plan:
        _out("  no installed tools to update — `reconx install --missing` lists them.")
        return 0

    for entry in plan:
        _out(f"  [{entry['manager']:<7}] {entry['tool']}: {' '.join(entry['argv'])}")
    _out("")

    if args.dry_run:
        _out("dry run: nothing executed.")
        return 0
    if not args.yes:
        try:
            answer = input(f"update {len(plan)} tool(s)? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            _out("aborted.")
            return 1

    failures = []
    for entry in plan:
        _out(f"\n→ {entry['tool']}: {' '.join(entry['argv'])}")
        try:
            proc = subprocess.run(entry["argv"], timeout=1800)
            if proc.returncode != 0:
                failures.append((entry["tool"], f"rc={proc.returncode}"))
                continue
            for step in entry.get("steps") or []:
                _out(f"  → {' '.join(step)}")
                sub = subprocess.run(step, timeout=1800, cwd=entry.get("cwd") or None)
                if sub.returncode != 0:
                    failures.append((entry["tool"], f"build step rc={sub.returncode}"))
                    break
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            failures.append((entry["tool"], str(exc)))

    _out("")
    if failures:
        _out(f"{len(failures)} update(s) failed:")
        for name, why in failures:
            _out(f"   {name}: {why}")
        return 1
    _out(f"updated {len(plan)} tool(s).")
    return 0


def cmd_install(args) -> int:
    distro = registry.detect_distro()
    keys = list(args.tool) if args.tool else None

    # --attack limits the plan to the attack-tool catalogue (30 of 31 have a verified
    # recipe in the registry); --all is the "install everything" switch.
    rounds = _parse_round_arg(getattr(args, "round", None) or [])
    if getattr(args, "workflow", False) and not rounds:
        rounds = list(range(1, 12))
    if rounds and not keys:
        keys = registry.keys_for_rounds(rounds)
        if not keys:
            _out("no workflow round matched — rounds run 1 to 11")
            return 1

    if getattr(args, "attack", False) and not keys:
        from . import attacktools as attack_mod

        keys = [k for k in attack_mod.TOOLS if registry.installable(k)]
        missing = [k for k in attack_mod.TOOLS if not registry.installable(k)]
        if missing:
            _out(f"no verified install recipe for: {', '.join(sorted(missing))} — see their URLs")

    plan = registry.plan_install(keys, distro)
    if (args.missing or getattr(args, "all", False)) and not keys:
        plan = registry.plan_install(None, distro)
    if not plan:
        _out("nothing to install — every requested tool is already present.")
        return 0

    installable = [p for p in plan if p["argv"]]
    manual = [p for p in plan if p["manager"] in ("manual", "unavailable")]
    _out(f"host package manager: {distro}   plan: {len(installable)} install(s), "
         f"{len(manual)} manual")
    _out("")
    for entry in installable:
        _out(f"  [{entry['manager']:<7}] {' '.join(entry['argv'])}")
    for entry in manual:
        _out(f"  [manual ] {entry['tool']}: {entry['manual'] or 'no known package — see upstream README'}")
    _out("")

    if args.dry_run:
        _out("dry run: nothing executed.")
        return 0
    if not installable:
        _out("nothing installable automatically.")
        return 0
    if not args.yes:
        try:
            answer = input(f"run {len(installable)} install command(s)? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            _out("aborted.")
            return 1

    sudo = [] if os.geteuid() == 0 else (["sudo"] if shutil.which("sudo") else [])
    failures = []
    for entry in installable:
        is_system = entry["manager"] in ("debian", "arch", "fedora")
        argv = sudo + entry["argv"] if is_system else entry["argv"]
        _out(f"\n→ {entry['tool']}: {' '.join(argv)}")
        try:
            proc = subprocess.run(argv, timeout=1800)
            if proc.returncode != 0:
                failures.append((entry["tool"], proc.returncode))
                continue
            # build installers: run the post-clone steps inside the source tree
            for step in entry.get("steps") or []:
                step_argv = sudo + step if step[0] == "install" else step
                _out(f"  → {' '.join(step_argv)}")
                cwd = entry.get("cwd") or None
                if cwd and not Path(cwd).is_dir():
                    failures.append((entry["tool"], f"missing build dir {cwd}"))
                    break
                sub = subprocess.run(step_argv, timeout=1800, cwd=cwd)
                if sub.returncode != 0:
                    failures.append((entry["tool"], f"build step rc={sub.returncode}"))
                    break
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            failures.append((entry["tool"], str(exc)))

    _out("")
    # PATH hint: go/pipx installs land outside a fresh shell's PATH.
    gobin = Path(os.environ.get("GOPATH", str(Path.home() / "go"))) / "bin"
    if gobin.exists():
        on_path = str(gobin) in os.environ.get("PATH", "").split(":")
        _out(f"go tools land in {gobin}" + ("" if on_path else " — add it to PATH"))
    local_bin = Path.home() / ".local" / "bin"
    if local_bin.exists():
        _out(f"pipx tools land in {local_bin}")

    after = {t["key"]: t["available"] for t in registry.inventory()}
    now_missing = [k for k, ok in after.items() if not ok]
    _out(f"available now: {sum(after.values())}/{len(after)}")
    if failures:
        _out("failed: " + ", ".join(f"{k} ({rc})" for k, rc in failures))
    if now_missing:
        _out("still missing: " + ", ".join(now_missing))
    return 0 if not failures else 2


# ------------------------------------------------------------------------ init
def cmd_init(args) -> int:
    """Create a project from one target or a list of them.

    ``-d '*.a.com, *.b.com'`` (or repeated ``-d``) makes the first domain the project and
    the rest scope, so several wildcards are one project rather than an error.
    """
    from . import scope as scope_mod

    base = _engagements_dir()
    raw = args.domain if isinstance(args.domain, list) else [args.domain]
    primary_text = str(raw[0]).strip() if raw else ""
    entries = list(raw) + list(args.scope or [])
    accepted, rejected = scope_mod.parse_many(entries)
    if not accepted:
        _out("error: nothing usable as a target" +
             (f" (ignored: {', '.join(rejected)})" if rejected else ""))
        return 2
    kind, host = accepted[0]
    # keep the wildcard marker: a bare host is classified as a single host downstream, so
    # `*.third.example.org` would lose its `*.` on the way to the scope
    extras = [(f"*.{h}" if k == "wildcard" else h)
              for k, h in accepted[1:] if (k, h) != (kind, host)]
    if rejected:
        _out(f"ignored: {', '.join(rejected)}")
    try:
        eng = Engagement.create(primary_text or host, base, args.name, extras,
                                owner=getattr(args, "owner", "local"))
    except ValueError as exc:
        _out(f"error: {exc}")
        return 2
    _out(f"engagement created: {eng.root}")
    _out(f"  domain : {eng.domain}")
    _out(f"  scope  : {eng.scope.summary()}")
    _out(f"  next   : reconx run --eng {eng.name} --passive")
    return 0


def cmd_scope(args) -> int:
    from . import filters as filters_mod
    from . import scope as scope_mod

    eng = _load_eng(args.eng)
    if getattr(args, "exclude", None):
        path = Path(eng.artifacts) / filters_mod.FILTER_FILE
        patterns = filters_mod.save(path, list(args.exclude))
        _out(f"exclusions: {filters_mod.summary(patterns)}")
        return 0
    if args.add:
        accepted, rejected = scope_mod.parse_many(args.add)
        if rejected:
            _out(f"ignored: {', '.join(rejected)}")
        if not accepted:
            _out("nothing usable to add")
            return 2
        added = 0
        for kind, host in accepted:
            added += len(eng.scope.add_entry(kind, host))
        eng.save_scope()
        _out(f"added {added} entr{'y' if added == 1 else 'ies'} — scope now: "
             f"{eng.scope.summary()}")
        return 0
    _out(f"scope: {eng.scope.summary()}")
    for entry in eng.scope.as_list():
        _out(f"  {entry}")
    return 0


# ------------------------------------------------------------------------- run
def cmd_session(args) -> int:
    """Set, show or clear the session used for authenticated scanning."""
    from . import sessions as sessions_mod

    eng = _load_eng(args.eng)
    if args.clear:
        sessions_mod.clear(eng)
        _out("session cleared — scans are anonymous again")
        return 0
    if args.cookie is not None or args.header or args.user_agent is not None:
        try:
            sessions_mod.save(eng, cookies=args.cookie or "",
                              headers=args.header or [],
                              user_agent=args.user_agent or "")
        except sessions_mod.SessionError as exc:
            _out(f"error: {exc}")
            return 2
        _out(f"saved — {sessions_mod.summary(eng)}")
        _out("  used by httpx, katana, nuclei, feroxbuster, dirsearch and ffuf")
        return 0
    view = sessions_mod.for_display(eng)
    _out(f"{eng.name}: {view['summary']}")
    if view["cookies"]:
        _out(f"  cookie     : {view['cookies']}")
    for name in view["headers"]:
        _out(f"  header     : {name}")
    if view["user_agent"]:
        _out(f"  user-agent : {view['user_agent']}")
    if not view["active"]:
        _out("  set one with: reconx session --eng %s --cookie 'session=…'" % eng.name)
    return 0


def _repo_root() -> Path:
    """Where README.md and docs/ live, for a checkout and for an installed package."""
    here = Path(__file__).resolve().parent
    for candidate in (here.parent, here.parent.parent, Path.cwd()):
        if (candidate / "README.md").is_file():
            return candidate
    return here


def cmd_whatsnew(args) -> int:
    """Print the patch notes — what changed, newest first, no pager."""
    from . import whatsnew as whatsnew_mod

    if not whatsnew_mod.path().is_file():
        print("no PATCHNOTES.md next to the package — `reconx whatsnew` needs the repo or "
              "the release tarball, not just the installed package")
        return 1
    entries = whatsnew_mod.sections(whatsnew_mod.read())
    if not entries:
        print(whatsnew_mod.read().strip())
        return 0
    count = max(1, int(getattr(args, "n", 1) or 1))
    for entry in entries[:count]:
        print(f"## {entry['heading']}\n{entry['body']}\n")
    if len(entries) > count:
        print(f"({len(entries) - count} older release(s) — reconx whatsnew --n "
              f"{len(entries)}, or see CHANGELOG.md)")
    return 0


def cmd_readme(args) -> int:
    """The documentation, printed — no pager, no markdown rendering, no network."""
    root = _repo_root()
    docs = root / "docs"
    topic = getattr(args, "topic", None)
    if getattr(args, "list", False) or topic in ("docs", "list"):
        print(f"docs in {docs}:")
        for path in sorted(docs.glob("*.md")):
            first = ""
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("# "):
                    first = line[2:].strip()
                    break
            print(f"  {path.stem:16} {first}")
        print("\nreconx readme <topic>   e.g. reconx readme phases")
        return 0

    if topic:
        path = docs / f"{topic}.md"
        if not path.is_file():
            print(f"no such document: {topic} — `reconx readme --list` shows them all")
            return 2
    else:
        path = root / "README.md"
        if not path.is_file():
            print("no README.md next to this installation — `reconx readme --list` shows "
                  "the documents that are installed")
            return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    width = shutil.get_terminal_size((100, 24)).columns
    print(f"┌─ {path.name} ".ljust(width, "─"))
    print(text.rstrip())
    print("─" * width)
    return 0


def cmd_bot(args) -> int:
    """Start the Discord bot, or exercise its formatting locally."""
    from . import bot as bot_mod
    from . import botconfig as botcfg

    try:
        config = botcfg.load(getattr(args, "config", None))
    except botcfg.BotConfigError as exc:
        print(str(exc))
        return 2
    if getattr(args, "channel", None):
        config["channel_id"] = str(args.channel)
    if getattr(args, "guild", None):
        config["guild_id"] = str(args.guild)

    if getattr(args, "print_unit", False):
        print(bot_mod.service_unit())
        return 0

    if getattr(args, "install_unit", False):
        return bot_mod.install_unit()

    if getattr(args, "probe", None) is not None:
        return bot_mod.probe(config, seconds=max(5, int(args.probe)))

    if getattr(args, "check", False):
        return bot_mod.check(config)

    if getattr(args, "dry_run", None):
        numbers = sorted({int(n) for n in str(args.phases).replace(" ", "").split(",") if n})
        return bot_mod.dry_run(config, args.dry_run, phases=numbers)

    bot = bot_mod.Bot(config, debug=bool(getattr(args, "debug", False)))
    print(f"reconx bot {__version__} — {botcfg.describe(config)}")
    print("commands: /hunt /status /stop /phases /artifacts /scope")
    try:
        bot.serve()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def cmd_run(args) -> int:
    eng = _load_eng(args.eng)
    try:
        numbers = engine.resolve_phases(args.phases, args.active, args.deep)
    except ValueError as exc:
        _out(f"error: {exc}")
        return 2

    gov = Governor.auto(args.profile, args.jobs)
    _out(f"engagement : {eng.name} ({eng.domain})")
    _out(f"scope      : {eng.scope.summary()}")
    _out(f"governor   : {gov.describe()['profile']} profile — {gov.jobs} job(s), "
         f"rss/child {gov.profile.max_rss_mb}MB, nice {gov.nice}")
    _out(f"phases     : {', '.join(str(n) for n in numbers)}")
    skipped = [n for n in numbers if phases_mod.PHASES[n]["active"] and not args.active]
    touches = [n for n in numbers if phases_mod.PHASES[n].get("touches")
               and not phases_mod.PHASES[n]["active"]]
    if touches:
        _out(f"notice     : phases {touches} send HTTP requests to in-scope hosts only")
    if skipped:
        _out(f"note       : phases {skipped} brute-force/scan and will be skipped without --active")
    if args.dry_run:
        _out("mode       : DRY RUN (commands printed, nothing executed)")
    _out("")

    only = getattr(args, "only", None)
    if only:
        owning = plan_mod.phase_of(only)
        if owning is None:
            _out(f"error: unknown tool {only!r} — `reconx plan --list` shows the names")
            return 2
        # one tool means one phase: the tool decides, not whatever --phases said
        dropped = [n for n in numbers if n != owning]
        numbers = [owning]
        if dropped:
            _out(f"note       : --only overrides --phases; phase(s) {dropped} are not run")
        _out(f"only       : {only} — phase {owning} runs, with every other tool skipped")

    report = engine.run(
        eng, numbers, profile=args.profile, jobs=args.jobs, deep=args.deep,
        active=args.active, inject=args.inject, dry_run=args.dry_run, only=only,
        caps=_parse_caps(getattr(args, "cap", None),
                         getattr(args, "max_dir_hosts", None)),
        on_event=_event_printer(args.verbose),
    )

    if not args.dry_run:
        path = report_mod.write(eng)
        _out(f"report: {path}")
    counts = eng.counts()
    if counts:
        _out("artifacts: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    return 0 if report.as_dict()["ok"] else 1


def cmd_phase(args) -> int:
    args.phases = str(args.number)
    return cmd_run(args)


# ---------------------------------------------------------------------- status
def cmd_status(args) -> int:
    base = _engagements_dir()
    engs = Engagement.list_all(base)
    if not engs:
        _out("no engagements yet")
        return 0
    for entry in engs:
        eng = Engagement.find(base, entry["slug"])
        _out(f"{eng.name}  ({eng.domain})  created {int(entry['created'] or 0)}")
        for number in sorted(phases_mod.PHASES):
            status = eng.phase_status(number)
            info = eng.meta.get("phases", {}).get(str(number), {})
            count = info.get("counts", {}).get("count", "")
            elapsed = info.get("elapsed_s", "")
            mark = {"done": "✔", "running": "…", "failed": "✖", "skipped": "⤼",
                    "pending": "·"}.get(status, "·")
            _out(f"  {mark} {number:>2}. {phases_mod.PHASES[number]['name'][:44]:<44} "
                 f"{status:<8} {str(count):>6}  {elapsed}s")
        counts = eng.counts()
        if counts:
            _out("  artifacts: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
        _out("")
    return 0


def cmd_report(args) -> int:
    eng = _load_eng(args.eng)
    if args.json:
        _out(json.dumps(report_mod.machine(eng), indent=2))
        return 0
    path = report_mod.write(eng)
    _out(path.read_text(encoding="utf-8"))
    _out(f"\n[written to {path}]")
    return 0


def cmd_wayback(args) -> int:
    """Re-harvest the Wayback CDX index and preserve it (additive, never shrinking)."""
    from . import wayback as wayback_mod
    from .state import Engagement

    try:
        result = wayback_mod.harvest(args.domain, limit=args.limit)
    except wayback_mod.HarvestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    target_eng = None
    if args.eng:
        try:
            target_eng = _load_eng(args.eng)
        except SystemExit:
            return 2
    elif not args.out:
        base = _engagements_dir()
        dom = scope_mod_normalise(args.domain)
        for row in Engagement.list_all(base):
            if row.get("domain") == dom:
                target_eng = Engagement.find(base, row["slug"])
                break

    saved = wayback_mod.save(result, artifacts=target_eng.artifacts if target_eng else None,
                             out=Path(args.out) if args.out else None)
    print(f"domain   : {result['domain']}")
    print(f"fetched  : {saved['new']} URLs from the CDX index")
    print(f"url list : {saved['saved']}  (+{saved['added']}, total {saved['total']})")
    print(f"raw json : {saved['raw']}")
    if target_eng and saved.get("urls_all"):
        print(f"urls_all : {saved['urls_all']} URLs (unioned into the engagement)")
    if args.eng and not target_eng:
        return 2
    return 0


def scope_mod_normalise(value: str) -> str:
    from .scope import normalise

    try:
        return normalise(value)
    except ValueError:
        return (value or "").lower()


def cmd_skill(args) -> int:
    from . import skills as skills_mod

    if args.action == "show":
        print(skills_mod.render_skill())
        return 0
    if args.action == "status":
        state = skills_mod.status(args.dir)
        print(f"skill     : {skills_mod.SKILL_NAME}")
        print(f"path      : {state['path']}")
        print(f"installed : {'yes' if state['installed'] else 'no'}"
              f"{' (up to date)' if state.get('current') else (' (out of date)' if state['installed'] else '')}")
        return 0
    result = skills_mod.install(args.dir, force=args.force)
    if not result.get("written"):
        print(f"skill already present at {result['path']} "
              f"({'content differs — use --force)' if result.get('changed') else 'up to date'})")
        return 0
    verb = "installed" if result["created"] else ("updated" if result["changed"] else "unchanged")
    print(f"{verb}: {result['path']}  ({result['bytes']} bytes, reconx {result['version']})")
    print("Hermes picks it up on the next session; no restart needed on this host.")
    return 0


def cmd_ask(args) -> int:
    from . import explain as explain_mod

    eng = _load_eng(args.eng)
    try:
        result = explain_mod.ask(eng, args.question, provider=args.provider, model=args.model)
    except explain_mod.LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if result.get("refused"):
        print(result["text"])
        return 1
    print(result["text"])
    if args.verbose:
        print(f"\n--- model {result['model']} · scope {result['scope']} ---", file=sys.stderr)
    return 0


def cmd_hunt(args) -> int:
    """One command: create/reuse an engagement, run phases, write the report."""
    from . import engine, report as report_mod, scope as scope_mod
    from .state import Engagement, load_or_create

    base = _engagements_dir()
    domain = scope_mod.normalise(args.domain)
    eng = load_or_create(base, domain)
    created = getattr(eng, "_just_created", False)
    if created and getattr(args, "owner", None):
        eng.owner = args.owner
        eng.save()

    if args.scope:
        for entry in args.scope:
            eng.scope.add(entry)
        eng.save_scope()

    if args.phases == "all" or args.all:
        numbers = list(range(1, 14))
    else:
        numbers = engine.resolve_phases(args.phases, args.active, args.deep)

    active_phases = [n for n in numbers if phases_meta(n)]
    if active_phases and not args.active:
        numbers = [n for n in numbers if not phases_meta(n)]
    if active_phases and args.active and not args.yes:
        print(f"refusing: phases {active_phases} send traffic to the target. "
              f"Re-run with --active --yes once you are authorised.", file=sys.stderr)
        return 2

    print(f"engagement : {eng.name} ({eng.domain}){' [new]' if created else ''}")
    print(f"scope      : {eng.scope.summary()}")
    print(f"phases     : {','.join(str(n) for n in numbers)}")

    def _print(event: dict) -> None:
        kind = event.get("kind")
        if kind == "phase_start":
            print(f"\n▶ phase {event['phase']}: {event['name']}")
        elif kind == "start":
            print(f"    ▶ {event.get('label')} …")
        elif kind == "done":
            state = event.get("state") or "ok"
            mark, word = TOOL_MARK.get(state, ("·", state))
            print(f"    {mark} {event.get('label')} — {word} · {event.get('lines', 0)} lines")
        elif kind == "cancel":
            print(f"    ■ {event.get('label')} — stopped")
        elif kind == "note":
            print(f"  · {event.get('message') or event.get('note')}")
        elif kind == "phase_done":
            print(f"  ✔ {event.get('status')} · {event.get('count', 0)} results")
        elif kind == "plan":
            print("    → " + " ".join(str(x) for x in event.get("argv", [])))
        elif kind == "run_done":
            tools = event.get("tools") or {}
            tally = " · ".join(f"{tools[k]} {k}" for k in
                               ("ok", "failed", "timeout", "stopped", "skipped")
                               if tools.get(k))
            print(f"\nΣ {event.get('elapsed_s')}s" + (f" · tools: {tally}" if tally else ""))
        elif kind == "phase_cancelled":
            print(f"  ■ cancelled at phase {event.get('phase')}")

    report = engine.run(eng, numbers, profile=args.profile, jobs=args.jobs,
                        deep=args.deep, active=args.active, inject=False,
                        dry_run=args.dry_run, on_event=_print)
    report_mod.write(eng)
    counts = eng.counts()
    print("\nΣ artifacts: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
          + ("" if counts else "none"))
    print(f"report   : {eng.reports / ('recon-report-' + eng.name + '.md')}")
    if args.tips:
        print("\ntriage:")
        for card in tips_mod_cards(counts):
            print(f"  - {card}")
    return 0


def phases_meta(number: int) -> bool:
    from . import phases as phases_mod

    return bool(phases_mod.PHASES.get(number, {}).get("active"))


def tips_mod_cards(counts: dict) -> list[str]:
    from . import tips as tips_mod

    blob = " ".join(f"{k} {v}" for k, v in counts.items())
    return [f"{c.id}: {c.title}" for c in tips_mod.for_text(blob, limit=4)]


def cmd_passwd(args) -> int:
    import getpass
    import secrets
    import string

    from .auth import Auth, AuthError

    auth = Auth()
    if args.generate:
        new = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    else:
        new = getpass.getpass("new password: ")
        if new != getpass.getpass("confirm: "):
            print("passwords do not match", file=sys.stderr)
            return 2
    try:
        auth.reset_password(args.username, new)
    except AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"password reset for {args.username.lower()}")
    if args.generate:
        print(f"password: {new}")
    return 0


def _serve_pidfile(_namespace) -> Path:
    return _home() / "serve.pid"


def _serve_logfile(_namespace) -> Path:
    return _home() / "serve.log"


def _port_accepting(host: str, port: int, timeout: float = 6.0) -> bool:
    import socket
    import time as _time

    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    deadline = _time.time() + timeout
    while _time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            try:
                sock.connect((probe_host, port))
                return True
            except OSError:
                _time.sleep(0.2)
    return False


def cmd_serve(args) -> int:
    from .dashboard import serve

    namespace = os.environ.get("RECONX_NAMESPACE", "default")
    pidfile = _serve_pidfile(namespace)
    logfile = _serve_logfile(namespace)
    host = args.host or "127.0.0.1"
    port = args.port or 8787

    if getattr(args, "stop", False):
        if not pidfile.exists():
            _out("no detached dashboard recorded — nothing to stop")
            return 0
        try:
            pid = int(pidfile.read_text().strip())
        except ValueError:
            pidfile.unlink(missing_ok=True)
            _out("pid file was corrupt — removed")
            return 0
        try:
            os.kill(pid, 15)
            _out(f"stopped dashboard (pid {pid})")
        except ProcessLookupError:
            _out(f"pid {pid} was not running — cleaned up")
        pidfile.unlink(missing_ok=True)
        return 0

    if getattr(args, "status", False):
        _out(("listening on " if _port_accepting(host, port, timeout=1.0) else "nothing listening on ")
             + f"http://{host}:{port}/")
        if pidfile.exists():
            _out(f"pid file: {pidfile} → {pidfile.read_text().strip()}")
        return 0

    if getattr(args, "detach", False):
        logfile.parent.mkdir(parents=True, exist_ok=True)
        handle = logfile.open("ab")
        argv = [sys.executable, "-m", "reconx.cli", "serve", "--host", host, "--port", str(port)]
        if args.token or os.environ.get("RECONX_DASHBOARD_TOKEN") or os.environ.get("RECONX_TOKEN"):
            # the child reads the same environment; pass an explicit token only when given
            if args.token:
                argv += ["--token", args.token]
        child = subprocess.Popen(argv, stdout=handle, stderr=handle,
                                 start_new_session=True, close_fds=True)
        pidfile.write_text(str(child.pid))
        if _port_accepting(host, port):
            _out(f"dashboard running in the background → http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/")
            _out(f"  pid    : {child.pid}   (reconx serve --stop to end it)")
            _out(f"  log    : {logfile}")
            return 0
        _out(f"dashboard did not come up — see {logfile}")
        return 1
    # An operator token comes from --token, else the environment. Both names are
    # accepted because units ship RECONX_DASHBOARD_TOKEN while docs show RECONX_TOKEN;
    # an unset token used to auto-generate one per start, which silently made the
    # value in the unit's EnvironmentFile useless.
    token = (args.token or os.environ.get("RECONX_DASHBOARD_TOKEN")
             or os.environ.get("RECONX_TOKEN") or None)
    return serve(host=args.host, port=args.port, base=_engagements_dir(),
                 open_browser=args.open, profile=args.profile, jobs=args.jobs,
                 token=token)


def cmd_selftest(args) -> int:
    from . import selftest as selftest_mod

    keys = list(args.tool) if getattr(args, "tool", None) else None
    rows = selftest_mod.run(keys, jobs=getattr(args, "jobs", 8) or 8)

    if getattr(args, "json", False):
        _out(json.dumps(rows, indent=2))
        return 0 if all(r["state"] in ("ok", "missing", "inconclusive") for r in rows) else 1

    order = {"broken": 0, "failed": 1, "hung": 2, "inconclusive": 3,
             "ok": 4, "missing": 5, "unknown": 6}
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["state"]] = counts.get(row["state"], 0) + 1

    for row in sorted(rows, key=lambda r: (order.get(r["state"], 9), r["tool"])):
        if row["state"] == "missing" and not getattr(args, "all", False):
            continue
        mark = {"ok": "ok   ", "broken": "BROKEN", "failed": "FAILED", "hung": "HUNG ",
                "inconclusive": "skip ", "missing": "absent", "unknown": "?????"}[row["state"]]
        _out(f"  {mark} {row['tool']:<22} {row.get('reason', '')[:90]}")
        if row["state"] == "broken" and row.get("path"):
            _out(f"         {row['path']}")

    _out("")
    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
    _out(f"tools: {len(rows)} — {summary}")
    if counts.get("broken") or counts.get("failed"):
        _out("fix the broken ones with: reconx install --tool <key> --yes")
        return 1
    return 0


def cmd_wordlists(args) -> int:
    for entry in wordlists.report():
        state = entry["resolved"] or "NOT FOUND"
        _out(f"{entry['kind']:<7} {state}  ({entry['lines']} lines)")
        if not entry["resolved"]:
            _out("        searched: " + ", ".join(entry["searched"][:6]))
            _out("        accepts : " + ", ".join(entry["accepted_names"][:4]))
    if args.seed:
        path = wordlists.seed_resolvers()
        _out(f"resolvers: {path or 'could not fetch (offline?) — dnsx will use system resolvers'}")
    return 0


# ----------------------------------------------------------------------- tips
def cmd_tips(args) -> int:
    from . import tips as tips_mod

    cards = tips_mod.find(args.search) if args.search else tips_mod.all_tips()
    if not cards:
        _out(f"no tip matched {args.search!r} — try: reconx tips")
        return 1
    if args.json:
        _out(json.dumps([c.as_dict() for c in cards], indent=2))
        return 0
    for card in cards:
        _out(f"── {card.title}  [{card.id}]  ({card.category})")
        _out(f"   seen in : {card.signal}")
        _out(f"   what    : {card.what}")
        _out(f"   why     : {card.why}")
        _out(f"   verify  : {card.verify}")
        _out(f"   escalate: {card.escalate}")
        _out(f"   FP trap : {card.fp}")
        if card.wstg or card.bounty:
            _out(f"   wstg    : {card.wstg or 'n/a'}   |   {card.bounty or ''}")
        _out("")
    _out(f"{len(cards)} card(s). AI version with your own data: reconx explain --artifact <name>")
    return 0


# -------------------------------------------------------------------- explain
def cmd_explain(args) -> int:
    from . import explain as explain_mod

    eng = _load_eng(args.eng)
    cfg = explain_mod.resolve_config(provider=args.provider, model=args.model)
    if args.status:
        _out(json.dumps(cfg.describe(), indent=2))
        return 0

    try:
        if args.artifact:
            result = explain_mod.explain_artifact(
                eng, args.artifact, provider=args.provider, model=args.model,
                use_cache=not args.no_cache, dry_run=args.dry_run)
            subject = f"artifact {args.artifact}"
        elif args.text:
            result = explain_mod.explain_finding(
                eng, args.text, provider=args.provider, model=args.model,
                use_cache=not args.no_cache)
            subject = "finding text"
        else:
            result = explain_mod.explain_summary(
                eng, provider=args.provider, model=args.model, use_cache=not args.no_cache)
            subject = "engagement triage"
    except FileNotFoundError as exc:
        _out(f"error: {exc}")
        _out("available artifacts:")
        for path in sorted(eng.artifacts.glob("*.txt"))[:40]:
            _out(f"  {path.name}")
        return 2

    if result.get("ready") is False:
        _out(result["hint"])
        return 3
    _out(result["text"])
    footer = (f"\n— {result['model']}"
              f"{' (cached)' if result.get('cached') else ''}"
              f" | cards: {', '.join(result.get('cards') or []) or 'none'}"
              f" | subject: {subject}")
    if result.get("usage"):
        footer += f" | tokens: {result['usage'].get('total_tokens', '?')}"
    _out(footer)
    if result.get("cached"):
        _out(f"  cached in {eng.root / 'explanations'}")
    return 0


# --------------------------------------------------------------------- config
def cmd_config(args) -> int:
    from . import explain as explain_mod

    changed = {}
    if args.set_key:
        changed["api_key"] = args.set_key
    if args.provider:
        changed["provider"] = args.provider
    if args.model:
        changed["model"] = args.model
    if args.base_url:
        changed["base_url"] = args.base_url
    if args.profile:
        from . import settings as settings_mod

        settings_mod.load().update_ratelimit({"profile": args.profile})
        _out(f"governor profile -> {args.profile} (saved to the dashboard settings)")
    if changed:
        path = explain_mod.save_config(**changed)
        _out(f"saved {', '.join(changed)} -> {path} (mode 600)")
    cfg = explain_mod.resolve_config()
    from . import settings as settings_mod

    host = settings_mod.load()
    _out(f"  governor     {host.ratelimit().get('profile')} "
         f"(jobs {host.ratelimit().get('jobs') or 'auto'} · "
         f"ffuf {host.ratelimit().get('ffuf_threads') or 'profile default'})")
    info = cfg.describe()
    for key, value in info.items():
        _out(f"  {key:<12} {value}")
    if not info["ready"]:
        _out("")
        _out("no key yet — `reconx config --set-key <KEY>` or export the provider's env var")
        _out("providers: " + ", ".join(sorted(explain_mod.PROVIDERS)))
    return 0


# ------------------------------------------------------------------------ parse
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reconx",
        description="Scope-guarded, resource-governed web recon framework (13 phases + dashboard).",
    )
    p.add_argument("--version", action="version", version=f"reconx {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("doctor", help="environment, tools, wordlists, governor — one screen")
    d.add_argument("--json", action="store_true")
    d.add_argument("--profile", default="auto", choices=["auto", *PROFILES])
    d.add_argument("--jobs", type=int, default=None)
    d.set_defaults(func=cmd_doctor)

    u = sub.add_parser("update", help="update the framework (tools are a separate command)")
    u.add_argument("--tools", action="store_true",
                   help="update the recon tools instead of the framework")
    u.add_argument("--attack", action="store_true",
                   help="update the attack-catalogue tools instead of the framework")
    u.add_argument("--tool", action="append", metavar="KEY",
                   help="update one tool by key (implies --tools)")
    u.add_argument("--check", action="store_true", help="report versions, change nothing")
    u.add_argument("--dry-run", action="store_true", help="print the plan only")
    u.add_argument("--yes", "-y", action="store_true")
    u.set_defaults(func=cmd_update)

    sv = sub.add_parser("selftest", help="run every tool once to prove it works")
    sv.add_argument("--tool", action="append", metavar="KEY", help="test one tool (repeatable)")
    sv.add_argument("--jobs", type=int, default=8, help="probes in parallel (default 8)")
    sv.add_argument("--json", action="store_true", help="machine-readable output")
    sv.add_argument("--all", action="store_true", help="include tools that are not installed")
    sv.set_defaults(func=cmd_selftest)

    i = sub.add_parser("install", help="install missing recon tools")
    i.add_argument("--missing", action="store_true", help="install everything that is missing")
    i.add_argument("--tool", action="append", metavar="KEY", help="install one tool (repeatable)")
    i.add_argument("--dry-run", action="store_true", help="print the plan only")
    i.add_argument("--attack", action="store_true",
                   help="only the attack-tool catalogue (verified recipes in the registry)")
    i.add_argument("--round", action="append", metavar="N",
                   help="tools for a workflow round (1-11; repeatable, accepts 1-6)")
    i.add_argument("--workflow", action="store_true",
                   help="tools for every workflow round (1-11)")
    i.add_argument("--all", action="store_true",
                   help="every tool in the registry, recon and attack alike")
    i.add_argument("--yes", "-y", action="store_true")
    i.set_defaults(func=cmd_install)

    n = sub.add_parser("init", help="create an engagement")
    n.add_argument("-d", "--domain", required=True, action="append",
                   help="target domain/wildcard; repeat or use a comma-separated list")
    n.add_argument("--owner", default=os.environ.get("RECONX_OWNER", "local"),
                   help="account that owns it (default: $RECONX_OWNER or 'local')")
    n.add_argument("--name", default=None)
    n.add_argument("--scope", action="append", metavar="HOST|CIDR")
    n.set_defaults(func=cmd_init)

    s = sub.add_parser("scope", help="show or extend engagement scope")
    s.add_argument("--eng", default=None)
    s.add_argument("--add", action="append", metavar="HOST|CIDR")
    s.add_argument("--exclude", action="append", metavar="PATTERN",
                   help="wildcard pattern to exclude, e.g. '*.dev.example.com'")
    s.set_defaults(func=cmd_scope)

    se = sub.add_parser("session", help="set or show the authenticated session for a project")
    se.add_argument("--eng", default=None)
    se.add_argument("--cookie", default=None, help="Cookie header value")
    se.add_argument("--header", action="append", metavar="'Name: value'")
    se.add_argument("--user-agent", default=None)
    se.add_argument("--clear", action="store_true")
    se.add_argument("--show", action="store_true", help="masked view (the default)")
    se.set_defaults(func=cmd_session)

    rd = sub.add_parser("readme", help="print the README (and the docs it points at)")
    rd.add_argument("topic", nargs="?", default=None,
                    help="a docs file to print instead: install, phases, dashboard, "
                         "workflow, extension, bot, troubleshooting, reference")
    rd.add_argument("--list", action="store_true", help="list the documents")
    rd.set_defaults(func=cmd_readme)

    wn = sub.add_parser("whatsnew", help="print the patch notes (what changed, newest first)")
    wn.add_argument("--n", type=int, default=1, help="how many releases to print (default 1)")
    wn.set_defaults(func=cmd_whatsnew)

    bt = sub.add_parser("bot", help="run the Discord bot (one target in, reports per phase)")
    bt.add_argument("--config", default=None, help="path to bot.json (default ~/.config/reconx/bot.json)")
    bt.add_argument("--channel", default=None, help="override the channel id to post into")
    bt.add_argument("--guild", default=None, help="guild id (registers commands there, not globally)")
    bt.add_argument("--print-unit", action="store_true",
                    help="print the systemd unit for this installation")
    bt.add_argument("--install-unit", action="store_true",
                    help="write /etc/systemd/system/reconx-bot.service, enable and start it (root)")
    bt.add_argument("--debug", action="store_true",
                    help="log every gateway dispatch (proves whether interactions arrive)")
    bt.add_argument("--probe", nargs="?", const=20, type=int, metavar="SECONDS",
                    default=None, help="attach to the gateway and report what arrives")
    bt.add_argument("--check", action="store_true",
                    help="test the token, channel, posting permission and commands, then exit")
    bt.add_argument("--dry-run", metavar="TARGET", default=None,
                    help="run one phase locally and print the embeds instead of posting")
    bt.add_argument("--phases", default="1,3,5,7", help="phases for --dry-run (default 1,3,5,7)")
    bt.set_defaults(func=cmd_bot)

    r = sub.add_parser("run", help="run phases against an engagement")
    r.add_argument("--eng", default=None)
    r.add_argument("--phases", default="recon",
                   help="passive | recon | active | all | 1,3,5 | 1-6 (default: recon)")
    r.add_argument("--profile", default="auto", choices=["auto", "light", "normal", "aggressive"])
    r.add_argument("--jobs", type=int, default=None, help="override concurrent tools")
    r.add_argument("--deep", action="store_true", help="wider caps, slower tools, more hosts")
    r.add_argument("--active", action="store_true", help="allow phases that touch the target")
    r.add_argument("--inject", action="store_true", help="enable sqlmap/dalfox payloads (off by default)")
    r.add_argument("--only", default=None, metavar="TOOL",
                   help="run one tool inside its phase (everything else is skipped)")
    r.add_argument("--dry-run", action="store_true", help="print commands without executing")
    r.add_argument("--cap", action="append", metavar="KEY=N",
                   help="override a phase cap, e.g. --cap dir_hosts=20")
    r.add_argument("--max-dir-hosts", type=int, default=None, metavar="N",
                   help="hosts phase 9 may scan (shortcut for --cap dir_hosts=N)")
    r.add_argument("--verbose", "-v", action="store_true")
    r.set_defaults(func=cmd_run)

    ph = sub.add_parser("phase", help="run one phase")
    ph.add_argument("number", type=int, choices=range(1, 14), metavar="1-13")
    ph.add_argument("--eng", default=None)
    ph.add_argument("--profile", default="auto", choices=["auto", "light", "normal", "aggressive"])
    ph.add_argument("--jobs", type=int, default=None)
    ph.add_argument("--deep", action="store_true")
    ph.add_argument("--active", action="store_true")
    ph.add_argument("--inject", action="store_true")
    ph.add_argument("--dry-run", action="store_true")
    ph.add_argument("--cap", action="append", metavar="KEY=N")
    ph.add_argument("--max-dir-hosts", type=int, default=None, metavar="N")
    ph.add_argument("--verbose", "-v", action="store_true")
    ph.set_defaults(func=cmd_phase, phases="")

    st = sub.add_parser("status", help="phase status for every engagement")
    st.set_defaults(func=cmd_status)

    rp = sub.add_parser("report", help="build the markdown report")
    rp.add_argument("--eng", default=None)
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_report)

    wb = sub.add_parser("wayback", help="re-harvest Wayback CDX URLs and preserve them")
    wb.add_argument("domain")
    wb.add_argument("--eng", help="write into this engagement's artifacts")
    wb.add_argument("--out", help="write here instead (default: ./wayback-<domain>.txt)")
    wb.add_argument("--limit", type=int, default=60000)
    wb.set_defaults(func=cmd_wayback)

    sk = sub.add_parser("skill", help="install/show this tool as a Hermes agent skill")
    sk.add_argument("action", nargs="?", default="install",
                    choices=["install", "show", "status"])
    sk.add_argument("--dir", help="skills directory (default: ~/.hermes/skills)")
    sk.add_argument("--force", action="store_true", help="overwrite an existing skill")
    sk.set_defaults(func=cmd_skill)

    hq = sub.add_parser("hunt", help="init + run + report for a domain in one command")
    hq.add_argument("domain")
    hq.add_argument("--phases", default="recon", help="passive|recon|active|all or 1,5,7")
    hq.add_argument("--all", action="store_true", help="every phase (needs --active --yes)")
    hq.add_argument("--active", action="store_true", help="allow phases that send traffic")
    hq.add_argument("--yes", action="store_true", help="confirm active phases non-interactively")
    hq.add_argument("--deep", action="store_true")
    hq.add_argument("--scope", action="append", help="extra scope entry (repeatable)")
    hq.add_argument("--profile", default="auto")
    hq.add_argument("--jobs", type=int)
    hq.add_argument("--tips", action="store_true", help="print the matching tip classes")
    hq.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    hq.add_argument("--owner", default=os.environ.get("RECONX_OWNER", "local"),
                    help="account that owns the project (default: $RECONX_OWNER or 'local')")
    hq.set_defaults(func=cmd_hunt)

    aq = sub.add_parser("ask", help="scope-aware question about an engagement (needs an API key)")
    aq.add_argument("question")
    aq.add_argument("--eng", required=True)
    aq.add_argument("--provider", help="override the configured provider")
    aq.add_argument("--model", help="override the configured model")
    aq.add_argument("--verbose", action="store_true")
    aq.set_defaults(func=cmd_ask)

    pw = sub.add_parser("passwd", help="reset a dashboard password (local root only)")
    pw.add_argument("username")
    pw.add_argument("--generate", action="store_true", help="print a random password")
    pw.set_defaults(func=cmd_passwd)

    sv = sub.add_parser("serve", help="start the local dashboard")
    sv.add_argument("--host", default="127.0.0.1",
                    help="bind address; non-loopback forces a token")
    sv.add_argument("--port", type=int, default=8787)
    sv.add_argument("--open", action="store_true", help="open a browser tab")
    sv.add_argument("--detach", action="store_true",
                    help="run in the background and print the URL")
    sv.add_argument("--stop", action="store_true", help="stop a detached dashboard")
    sv.add_argument("--status", action="store_true", help="is anything listening on that port?")
    sv.add_argument("--token", default=None, help="explicit access token (else auto-generated)")
    sv.add_argument("--profile", default="auto")
    sv.add_argument("--jobs", type=int, default=None)
    sv.set_defaults(func=cmd_serve)

    w = sub.add_parser("wordlists", help="show which wordlists resolved")
    w.add_argument("--seed", action="store_true", help="fetch a resolver list if missing")
    w.set_defaults(func=cmd_wordlists)

    tp = sub.add_parser("tips", help="finding classes: what it is, why it matters, how to verify")
    tp.add_argument("search", nargs="?", default=None,
                    help="id, category or keyword (e.g. takeover, idor, exposed-git)")
    tp.add_argument("--json", action="store_true")
    tp.set_defaults(func=cmd_tips)

    ex = sub.add_parser("explain", help="AI explanation of an artifact or finding (needs an API key)")
    ex.add_argument("--eng", default=None)
    ex.add_argument("--artifact", default=None, help="artifact file name to explain")
    ex.add_argument("--text", default=None, help="explain a pasted finding instead")
    ex.add_argument("--provider", default=None, help="openai|deepseek|anthropic|ollama|openrouter")
    ex.add_argument("--model", default=None)
    ex.add_argument("--no-cache", action="store_true")
    ex.add_argument("--dry-run", action="store_true", help="build the prompt, send nothing")
    ex.add_argument("--status", action="store_true", help="show resolved provider/model/key state")
    ex.set_defaults(func=cmd_explain)

    cf = sub.add_parser("config", help="show or set the LLM provider, model and API key")
    cf.add_argument("--set-key", dest="set_key", default=None)
    cf.add_argument("--provider", default=None)
    cf.add_argument("--model", default=None)
    cf.add_argument("--base-url", dest="base_url", default=None)
    cf.add_argument("--profile", choices=["auto", "light", "normal", "aggressive"],
                    help="default governor profile for runs on this host")
    cf.set_defaults(func=cmd_config)

    return p


def _cmd_passwd(args) -> int:
    import getpass
    import secrets
    import string

    from .auth import Auth, AuthError

    auth = Auth()
    if args.generate:
        new = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    else:
        new = getpass.getpass("new password: ")
        if new != getpass.getpass("confirm: "):
            print("passwords do not match", file=sys.stderr)
            return 2
    try:
        auth.reset_password(args.username, new)
    except AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"password reset for {args.username.lower()}")
    if args.generate:
        print(f"password: {new}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        _out("\ninterrupted")
        return 130
    except FileNotFoundError as exc:
        _out(f"error: {exc}")
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
