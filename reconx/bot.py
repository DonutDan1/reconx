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

import os
import threading
import time
import traceback
from pathlib import Path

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
     "options": [{"name": "add",
                  "description": "entries to add, e.g. *.acme.io, *.other.tld 10.0.0.0/24",
                  "type": 3, "required": False}]},
]


class Bot:
    def __init__(self, config: dict, base=None, log=print, debug: bool = False):
        self.config = config
        self.log = log
        self.debug = debug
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
            from . import scope as scope_mod

            accepted, rejected = scope_mod.parse_many(entry)
            if not accepted:
                return {"content": "❌ nothing usable in that list"
                        + (f" (ignored: {', '.join(rejected[:4])})" if rejected else "")}
            added: list[str] = []
            for kind, host in accepted:
                added += eng.scope.add_entry(kind, host)
            eng.save_scope()
            ignored = f" · ignored {', '.join(rejected)}" if rejected else ""
            return {"content": f"✓ added {len(added)} entr{'y' if len(added) == 1 else 'ies'}"
                               f"{ignored} — scope: {eng.scope.summary()}"}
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
    def handle_interaction(self, event_type: str = "INTERACTION_CREATE",
                           payload: dict | None = None) -> None:
        """Answer one slash command.

        ``payload`` is the interaction object itself (``{"type": 2, "id": …, "data": …}``),
        as delivered inside the gateway's dispatch body.
        """
        payload = payload or {}
        if event_type != "INTERACTION_CREATE":
            return
        if payload.get("type") != 2:      # 2 = APPLICATION_COMMAND
            self.log(f"· interaction type {payload.get('type')} ignored")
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
        app_id = str(payload.get("application_id") or self.application_id or "")
        self.log(f"/{name} from {who['username'] or who['user_id']} "
                 f"(guild {who['guild_id'] or 'dm'})")

        # Acknowledge inside three seconds, then do the work and edit the reply.
        try:
            self.rest.interaction_reply(iid, itoken, {"type": 5})
        except Exception as exc:                          # noqa: BLE001
            # this is the only failure the user actually sees ("The application did not
            # respond"), so it must never be swallowed silently
            self.log(f"could not acknowledge the interaction: {type(exc).__name__}: {exc}")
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
                self.rest.edit_original(app_id, itoken, result)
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
                          on_ready=self.on_ready, log=self.log, debug=self.debug)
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


def check(config: dict, log=print) -> int:
    """Prove every hop the bot needs: token, channel, permission to post, commands.

    This is the diagnosis that "the application did not respond" hides: a bot can be
    invited, connected and listed while still being unable to post an embed in that
    channel.
    """
    from .discordws import DiscordError, Rest

    problems = 0
    try:
        rest = Rest(config["token"])
    except DiscordError as exc:
        log(f"✖ token: {exc}")
        return 1

    try:
        me = rest.me()
        log(f"✔ token: connected as {me.get('username')}#{me.get('discriminator', '0')} "
            f"(id {me.get('id')})")
    except DiscordError as exc:
        log(f"✖ token: {exc}")
        return 1
    app_id = str(me.get("id") or "")

    guild_id = str(config.get("guild_id") or "")
    if guild_id:
        try:
            guild = rest.get(f"/guilds/{guild_id}")
            log(f"✔ guild: {guild.get('name')}")
        except DiscordError as exc:
            problems += 1
            log(f"✖ guild {guild_id}: {exc} — is the bot in that server?")

    channel_id = str(config["channel_id"])
    try:
        channel = rest.get(f"/channels/{channel_id}")
        log(f"✔ channel: #{channel.get('name')} (type {channel.get('type')})")
        if guild_id and str(channel.get("guild_id") or "") not in ("", guild_id):
            problems += 1
            log(f"✖ channel {channel_id} belongs to guild {channel.get('guild_id')}, "
                f"not {guild_id}")
    except DiscordError as exc:
        problems += 1
        log(f"✖ channel {channel_id}: {exc} — wrong id, or the bot cannot see it")

    # posting is the only way to know that SEND_MESSAGES + EMBED_LINKS are really granted
    probe = None
    try:
        probe = rest.send_message(channel_id, {
            "embeds": [{"title": "reconx check", "description": "permission probe",
                        "color": 0x3498DB}]})
        log("✔ permission: posted an embed (SEND_MESSAGES + EMBED_LINKS)")
    except DiscordError as exc:
        problems += 1
        log(f"✖ permission: cannot post an embed — {exc}\n"
            "   re-invite with Send Messages + Embed Links, or check channel overrides")
    finally:
        if probe and probe.get("id"):
            try:
                rest.delete(f"/channels/{channel_id}/messages/{probe['id']}")
                log("✔ cleanup: probe message deleted")
            except DiscordError as exc:
                log(f"· cleanup: could not delete the probe message ({exc})")

    try:
        path = (f"/applications/{app_id}/guilds/{guild_id}/commands" if guild_id
                else f"/applications/{app_id}/commands")
        commands = rest.get(path) or []
        names = sorted(c.get("name", "") for c in commands)
        if names:
            log(f"✔ commands: {len(names)} registered — /{' /'.join(names)}")
        else:
            problems += 1
            log("✖ commands: none registered — start `reconx bot` once to register them")
    except DiscordError as exc:
        problems += 1
        log(f"✖ commands: {exc}")

    # the ids are snowflakes: someone pasting a username or a role name would silently
    # lock themselves out, and the refusal looks like nothing is wrong
    bad_ids = [str(v) for key in ("allow_users", "allow_roles")
               for v in (config.get(key) or [])
               if not str(v).strip().isdigit() or not 15 <= len(str(v).strip()) <= 21]
    if bad_ids:
        problems += 1
        log(f"✖ allow-list: {', '.join(bad_ids[:4])} look like names, not ids — copy the "
            "numeric Discord id (Developer Mode → right-click → Copy User ID)")
    for key, value in (("channel_id", channel_id), ("guild_id", guild_id)):
        if value and not (value.isdigit() and 15 <= len(value) <= 21):
            problems += 1
            log(f"✖ {key}: {value!r} is not a Discord id")

    if config.get("allow_users") or config.get("allow_roles"):
        log(f"✔ allow-list: {len(config.get('allow_users') or [])} user(s), "
            f"{len(config.get('allow_roles') or [])} role(s) — "
            "anyone else is refused with a visible message")
    elif config.get("allow_all"):
        log("· allow-list: allow_all is true — every member of the server may start runs")
    elif not config.get("allow_all"):
        problems += 1
        log("✖ allow-list: empty and allow_all is false — every command will be refused")

    log("")
    log("all checks passed — `/hunt target:example.com` should work" if not problems
        else f"{problems} problem(s) above; fix those before starting the bot")
    return 0 if not problems else 1


def service_unit(exec_path: str | None = None, config: dict | None = None) -> str:
    """The systemd unit for this installation, with the paths it actually uses."""
    import shutil
    import sys

    exe = exec_path or shutil.which("reconx") or sys.argv[0]
    home = os.environ.get("RECONX_HOME", "")
    config_path = str(botconfig.default_path())
    lines = [
        "[Unit]",
        "Description=reconx Discord bot",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"ExecStart={exe} bot --config {config_path}",
        "Restart=on-failure",
        "RestartSec=5",
        "Environment=PYTHONUNBUFFERED=1",
    ]
    if home:
        lines.append(f"Environment=RECONX_HOME={home}")
    lines += ["", "[Install]", "WantedBy=multi-user.target", ""]
    return "\n".join(lines)


def install_unit(log=print) -> int:
    """Write the unit and enable it — the step people skip, which then fails with
    "Unit reconx-bot.service does not exist"."""
    import shutil
    import subprocess

    if not shutil.which("systemctl"):
        log("✖ no systemctl here — write the unit by hand (reconx bot --print-unit)")
        return 1
    unit = Path("/etc/systemd/system/reconx-bot.service")
    body = service_unit()
    log(body)
    try:
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(body, encoding="utf-8")
        log(f"✔ wrote {unit}")
        for step in (["systemctl", "daemon-reload"],
                     ["systemctl", "enable", "--now", "reconx-bot"]):
            done = subprocess.run(step, capture_output=True, text=True)
            if done.returncode != 0:
                log(f"✖ {' '.join(step)}: {(done.stderr or done.stdout).strip()}")
                return 1
        log("✔ enabled and started — `journalctl -u reconx-bot -f` for its log")
        return 0
    except OSError as exc:
        log(f"✖ {exc} — run this as root")
        return 1


def probe(config: dict, seconds: float = 20.0, log=print) -> int:
    """Attach to the gateway the way the bot does and report what arrives.

    This is the check that separates "the bot is not running" from "the bot is running but
    Discord never delivers the interaction". It identifies, waits for READY, then listens;
    click a command while it runs and it prints the event and whether the ack worked.
    """
    from . import __version__
    from .discordws import Gateway

    state: dict = {"t0": time.time(), "ready": 0.0, "interactions": 0, "acks": 0}
    log(f"· connecting to the gateway as a client (reconx {__version__})…")

    def on_ready(ready: dict) -> None:
        state["ready"] = time.time() - state["t0"]
        user = (ready.get("user") or {})
        log(f"✔ gateway: READY in {state['ready']:.1f}s as {user.get('username')} "
            f"(shard {str(ready.get('shard'))})")
        log(f"· listening {seconds:.0f}s — run any slash command in Discord now")

    from .discordws import Rest

    rest = Rest(config["token"])

    def on_event(event_type: str, data: dict) -> None:
        if event_type != "INTERACTION_CREATE":
            return
        state["interactions"] += 1
        command = (data.get("data") or {}).get("name", "?")
        log(f"← INTERACTION_CREATE /{command} (id {data.get('id')})")
        # acknowledge it for real: this is the exact call the bot makes, and Discord only
        # shows "did not respond" when it fails
        try:
            rest.interaction_reply(str(data.get("id")), str(data.get("token")), {
                "type": 4,
                "data": {"content": f"✅ probe: /{command} received and acknowledged "
                                    "(reconx " + __version__ + ")"},
            })
            state["acks"] += 1
            log("✔ ack: the interaction was accepted — Discord should show that reply")
        except Exception as exc:                      # noqa: BLE001
            log(f"✖ ack failed: {exc}")
            log("  this is the same call the bot makes; the code above is Discord's reason")

    gateway = Gateway(config["token"], on_event, on_ready=on_ready, log=log, debug=False)
    thread = threading.Thread(target=gateway.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + seconds
        while time.time() < deadline and not state["ready"] and thread.is_alive():
            time.sleep(0.1)
        time.sleep(max(0.0, min(1.5, deadline - time.time())))
        while time.time() < deadline and thread.is_alive():
            time.sleep(0.2)
    finally:
        gateway.stop()
        time.sleep(0.5)

    log("")
    if not state["ready"]:
        log("✖ the gateway never sent READY — the token was rejected or the connection "
            "was blocked. `reconx bot --check` shows the REST side of the same token.")
        return 1
    if state["interactions"]:
        log(f"✔ {state['interactions']} interaction(s) arrived in {seconds:.0f}s — the "
            "gateway path works; if Discord still shows \"did not respond\", the ack "
            "request is being rejected (see journalctl for \"could not acknowledge\")")
        return 0
    log("· no interaction arrived. Either nothing was clicked, or the command is "
        "registered for a different application.\n"
        "  Check that the command you click is listed by `reconx bot --check`.")
    return 0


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
