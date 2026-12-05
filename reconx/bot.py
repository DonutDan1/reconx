"""The Discord bot: one target in, a running reconx out, a report per phase.

Flow
----
1. ``/hunt <target>`` — the target is parsed (domain, ``*.domain``, URL or CIDR), an
   engagement is created (or reused) and the run starts in a thread.
2. The bot answers *deferred* immediately and edits that message when the run ends, so a
   long scan never hits Discord's three-second interaction timeout.
3. Every ``phase_done`` event is posted to the configured channel as an embed with the
   phase's numbers, artifacts, tool states, failures and notes.
4. The run ends with a summary embed.

Safety
------
* Starting a run requires an allow-listed member (see :mod:`reconx.botconfig`).
* Scope is enforced by reconx itself; the bot never bypasses it, and active phases still
  need the `--active` style consent: the bot passes ``active=True`` only when the operator
  configured ``allow_active`` and the member confirms through the command option.
"""
from __future__ import annotations

import threading
import time
import traceback

from . import botfmt, botconfig, engine as engine_mod, phases as phases_mod, registry
from . import state as state_mod
from .discordws import DiscordError, Gateway, Rest

COMMANDS = [
    {"name": "hunt", "description": "Start a recon run against a domain, wildcard or CIDR",
     "options": [
         {"name": "target", "description": "example.com · *.example.com · https://host · 10.0.0.0/24",
          "type": 3, "required": True},
         {"name": "active", "description": "allow phases that send traffic to the target",
          "type": 5, "required": False},
         {"name": "deep", "description": "wider caps (slower)", "type": 5, "required": False},
     ]},
    {"name": "status", "description": "Is a run in progress, and what did the last one produce"},
    {"name": "stop", "description": "Stop the run in flight"},
    {"name": "phases", "description": "The phase map with the last status of each"},
    {"name": "artifacts", "description": "Head of one artifact",
     "options": [{"name": "name", "description": "e.g. alive.txt", "type": 3,
                  "required": True},
                 {"name": "lines", "description": "how many lines to show (default 15)",
                  "type": 4, "required": False}]},
    {"name": "scope", "description": "Show or extend the current project's scope",
     "options": [{"name": "add", "description": "entry to add, e.g. *.acme.io", "type": 3,
                  "required": False}]},
]


class Bot:
    def __init__(self, config: dict, base=None, log=print):
        self.config = config
        self.log = log
        self.base = base or state_mod.env_base()
        self.rest = Rest(config["token"])
        self.application_id = ""
        self.running: dict | None = None
        self.last_run: dict | None = None
        self.lock = threading.Lock()
        self.channel_id = str(config["channel_id"])

    # ------------------------------------------------------------------ helpers
    def _post(self, payload: dict) -> dict:
        return self.rest.send_message(self.channel_id, payload)

    def _embed(self, embed: dict) -> dict:
        return self._post({"embeds": [embed]})

    def _current_eng(self):
        row = self.running or (self.last_run or {})
        slug = row.get("eng")
        if not slug:
            return None
        try:
            return state_mod.Engagement.find(self.base, slug)
        except FileNotFoundError:
            return None

    # ------------------------------------------------------------------ commands
    def command_hunt(self, member: dict, options: dict) -> dict:
        if not botconfig.allowed(self.config, member.get("user_id", ""),
                                 member.get("role_ids") or [], member.get("guild_id")):
            return {"content": "You are not allowed to start runs on this bot."}
        target = (options.get("target") or "").strip()
        try:
            domain, extra = botfmt.parse_target(target)
        except ValueError as exc:
            return {"content": f"❌ {exc}"}
        with self.lock:
            if self.running:
                return {"content": "A run is already in progress — `/stop` it first."}
            try:
                eng = engine_engagement(self.base, domain, extra)
            except Exception as exc:                      # noqa: BLE001
                return {"content": f"❌ could not create the project: {exc}"}
            active = bool(options.get("active")) and bool(self.config.get("allow_active"))
            deep = bool(options.get("deep"))
            run = {"eng": eng.name, "domain": eng.domain, "started": time.time(),
                   "user": member.get("username") or member.get("user_id", ""),
                   "active": active, "deep": deep}
            self.running = run
        threading.Thread(target=self._run, args=(eng, run, active, deep), daemon=True).start()
        return {"content": (f"▶ **{eng.domain}** — starting "
                            f"({'active' if active else 'passive'}"
                            f"{', deep' if deep else ''}). "
                            "I'll post a report after each phase.")}

    def command_status(self) -> dict:
        busy = bool(self.running)
        payload = {"busy": busy, "current": self.running or {},
                   "last": self.last_run or {},
                   "started_ago": (time.time() - (self.running or {}).get("started", time.time()))
                   if busy else 0}
        return {"embeds": [botfmt.status_embed(payload)]}

    def command_stop(self) -> dict:
        run = self.running
        if not run:
            return {"content": "Nothing is running."}
        run["stop"] = True
        if run.get("cancel"):
            run["cancel"].set()
        return {"content": "Stopping — the current tool is terminated."}

    def command_phases(self) -> dict:
        eng = self._current_eng()
        lines = []
        for number in sorted(phases_mod.PHASES):
            meta = phases_mod.PHASES[number]
            status = eng.phase_status(number) if eng else "pending"
            gate = " (active)" if meta["active"] else ""
            lines.append(f"`{number:>2}` {status:<11} {meta['name']}{gate}")
        return {"embeds": [{"title": "Phases", "description": "\n".join(lines)[:4000],
                            "color": 0x3498DB}]}

    def command_artifacts(self, name: str, lines: int = 15) -> dict:
        eng = self._current_eng()
        if not eng:
            return {"content": "No project yet — use `/hunt` first."}
        path = (eng.artifacts / name).resolve()
        if not str(path).startswith(str(eng.artifacts.resolve())) or not path.is_file():
            return {"content": f"❌ no artifact named `{name}`"}
        body = []
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh):
                    if i >= max(1, min(int(lines), 40)):
                        break
                    body.append(line.rstrip()[:120])
        except OSError as exc:
            return {"content": f"❌ could not read it: {exc}"}
        return {"embeds": [{"title": f"{name}", "color": 0x3498DB,
                            "description": "```\n" + "\n".join(body) + "\n```"[:4000],
                            "footer": {"text": f"{eng.name} · {path.stat().st_size} bytes"}}]}

    def command_scope(self, entry: str | None = None) -> dict:
        eng = self._current_eng()
        if not eng:
            return {"content": "No project yet — use `/hunt` first."}
        if entry:
            try:
                eng.scope.add(entry)
                eng.save_scope()
            except Exception as exc:                     # noqa: BLE001
                return {"content": f"❌ {exc}"}
            return {"content": f"✓ scope now: {eng.scope.summary()}"}
        return {"content": f"scope: `{eng.scope.summary()}`"}

    # ------------------------------------------------------------------ the run
    def _run(self, eng, run: dict, active: bool, deep: bool) -> None:
        cancel = threading.Event()
        run["cancel"] = cancel
        requestor = run.get("user", "")
        try:
            self._embed({"title": f"Run started — {eng.domain}", "color": 0x3498DB,
                         "fields": [
                             {"name": "Phase range", "value": "all 14, in order", "inline": True},
                             {"name": "Mode", "value": "active" if active else "passive",
                              "inline": True},
                             {"name": "Requested by", "value": requestor or "—",
                              "inline": True}],
                         "footer": {"text": f"{eng.name} · scope: {eng.scope.summary()}"}})

            def on_event(event: dict) -> None:
                if event.get("kind") != "phase_done":
                    return
                try:
                    self._embed(botfmt.phase_embed(event, eng, requestor=requestor))
                except Exception as exc:                 # noqa: BLE001
                    self.log(f"phase report failed: {type(exc).__name__}: {exc}")

            report = engine_mod.run(eng, sorted(phases_mod.PHASES), profile=None, jobs=None,
                                    deep=deep, active=active, inject=False,
                                    on_event=on_event, cancel=cancel)
            summary = report.as_dict()
            self.last_run = {**run, "report": summary}
            self._embed(botfmt.run_embed(summary, eng, requestor=requestor))
        except Exception as exc:                          # noqa: BLE001
            self.log(traceback.format_exc())
            self._embed({"title": "Run failed", "color": 0xE74C3C,
                         "description": f"{type(exc).__name__}: {exc}"[:3900]})
        finally:
            self.running = None

    # ------------------------------------------------------------------ gateway
    def handle_interaction(self, payload: dict) -> None:
        kind = payload.get("type")
        if kind != 2:                     # 2 = APPLICATION_COMMAND
            return
        data = payload.get("data") or {}
        name = data.get("name")
        options = {opt.get("name"): opt.get("value")
                   for opt in (data.get("options") or [])}
        member = payload.get("member") or {}
        user = (member.get("user") or payload.get("user") or {})
        who = {"user_id": str(user.get("id") or ""),
               "username": str(user.get("username") or ""),
               "role_ids": [str(r) for r in (member.get("roles") or [])],
               "guild_id": str(payload.get("guild_id") or "")}
        iid, itoken = payload.get("id"), payload.get("token")

        # Acknowledge inside three seconds, then do the work and edit the reply.
        try:
            self.rest.interaction_reply(iid, itoken, {"type": 5})
        except DiscordError as exc:
            self.log(f"could not acknowledge the interaction: {exc}")
            return

        def work() -> None:
            try:
                if name == "hunt":
                    result = self.command_hunt(who, options)
                elif name == "status":
                    result = self.command_status()
                elif name == "stop":
                    result = self.command_stop()
                elif name == "phases":
                    result = self.command_phases()
                elif name == "artifacts":
                    result = self.command_artifacts(str(options.get("name") or ""),
                                                    int(options.get("lines") or 15))
                elif name == "scope":
                    result = self.command_scope(options.get("add"))
                else:
                    result = {"content": f"unknown command `{name}`"}
            except Exception as exc:                      # noqa: BLE001
                self.log(traceback.format_exc())
                result = {"content": f"❌ {type(exc).__name__}: {exc}"}
            try:
                self.rest.edit_original(self.application_id, itoken, result)
            except DiscordError as exc:
                self.log(f"could not deliver the reply: {exc}")

        threading.Thread(target=work, daemon=True).start()

    def on_ready(self, ready: dict) -> None:
        self.application_id = str((ready.get("application") or {}).get("id") or "")
        self.log(f"connected as {(ready.get('user') or {}).get('username')} "
                 f"({botconfig.describe(self.config)})")
        try:
            self.rest.register_commands(self.application_id, COMMANDS,
                                        self.config.get("guild_id"))
            self.log(f"registered {len(COMMANDS)} slash commands")
        except DiscordError as exc:
            self.log(f"could not register commands: {exc}")

    def serve(self) -> None:
        gateway = Gateway(self.config["token"], self.handle_interaction,
                          on_ready=self.on_ready, log=self.log)
        self.log("connecting to the Discord gateway…")
        gateway.run()


# ---------------------------------------------------------------------- helpers
def engine_engagement(base, domain: str, extra_scope: list[str]):
    """Find the project for this domain or create it."""
    try:
        return state_mod.Engagement.find(base, domain)
    except FileNotFoundError:
        pass
    return state_mod.Engagement.create(domain, base, None, list(extra_scope), owner="local")


def dry_run(config: dict, target: str, phases: list[int] | None = None, log=print) -> int:
    """Everything a real run does, minus Discord: prints the embeds that would be posted."""
    import tempfile
    from pathlib import Path

    domain, extra = botfmt.parse_target(target)
    home = Path(tempfile.mkdtemp(prefix="reconx-bot-demo-"))
    base = home / "engagements"
    base.mkdir(parents=True)
    eng = engine_engagement(base, domain, extra)
    numbers = phases or [1]
    log(f"[dry-run] project {eng.name} · scope {eng.scope.summary()} · phases {numbers}")
    log(f"[dry-run] would post to channel {config.get('channel_id')}")

    posted: list[dict] = []

    def on_event(event: dict) -> None:
        if event.get("kind") == "phase_done":
            posted.append(botfmt.phase_embed(event, eng, requestor="dry-run"))

    report = engine_mod.run(eng, numbers, profile="light", jobs=1, deep=False,
                            active=False, inject=False, on_event=on_event,
                            dry_run=True)
    posted.append(botfmt.run_embed(report.as_dict(), eng, requestor="dry-run"))
    for embed in posted:
        log("")
        log(f"--- {embed.get('title')}")
        for field in embed.get("fields") or []:
            log(f"  {field['name']}: {field['value']}")
        if embed.get("description"):
            log(f"  {embed['description'][:400]}")
    return 0
