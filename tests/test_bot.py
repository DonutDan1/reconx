"""The Discord bot: config, authorisation, formatting, and the dry-run path."""
import inspect
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reconx import botconfig, botfmt
from reconx.state import Engagement


def make_eng():
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    return Engagement.create("example.com", base, "ex", owner="local")


class TestParseTarget(unittest.TestCase):
    def test_forms_a_human_types(self):
        cases = {
            "example.com": ("example.com", []),
            "  Example.COM  ": ("example.com", []),
            "*.example.com": ("example.com", ["*.example.com"]),
            "https://www.example.com/login?x=1": ("www.example.com", []),
            "app.example.com:8443": ("app.example.com", []),
            "*.acme.io": ("acme.io", ["*.acme.io"]),
            "10.0.0.0/24": ("10.0.0.0/24", []),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(botfmt.parse_target(raw), expected)

    def test_refuses_nonsense(self):
        for raw in ("", "   ", "not a domain", "javascript:alert(1)", "a b.com"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                botfmt.parse_target(raw)


class TestConfig(unittest.TestCase):
    def _write(self, data):
        path = Path(tempfile.mkdtemp()) / "bot.json"
        path.write_text(json.dumps(data))
        return path

    def test_load_requires_token_and_channel(self):
        path = self._write({"token": "t"})
        with self.assertRaises(botconfig.BotConfigError):
            botconfig.load(path)

    def test_load_defaults(self):
        path = self._write({"token": "t", "channel_id": "1"})
        cfg = botconfig.load(path)
        self.assertEqual(cfg["allow_users"], [])
        self.assertEqual(cfg["max_concurrent"], 1)

    def test_missing_file_explains_itself(self):
        with self.assertRaises(botconfig.BotConfigError) as ctx:
            botconfig.load(Path("/nonexistent/bot.json"))
        self.assertIn("no bot config", str(ctx.exception))

    def test_save_is_0600(self):
        import stat

        path = Path(tempfile.mkdtemp()) / "bot.json"
        botconfig.save(path, {"token": "secret", "channel_id": "1"})
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_describe_never_leaks_the_token(self):
        line = botconfig.describe({"token": "MTA5abcdefghijklmnopqrstuvwxyz", "channel_id": "1"})
        self.assertNotIn("abcdefghijkl", line)
        self.assertIn("…", line)


class TestAuthorisation(unittest.TestCase):
    def test_allow_all_wins(self):
        self.assertTrue(botconfig.allowed({"allow_all": True}, "999"))

    def test_listed_user(self):
        cfg = {"allow_users": ["42"], "allow_roles": []}
        self.assertTrue(botconfig.allowed(cfg, "42"))
        self.assertFalse(botconfig.allowed(cfg, "43", guild_id="1"))

    def test_role(self):
        cfg = {"allow_users": [], "allow_roles": ["7"]}
        self.assertTrue(botconfig.allowed(cfg, "1", role_ids=["7"]))
        self.assertFalse(botconfig.allowed(cfg, "1", role_ids=["8"]))

    def test_default_is_the_configured_guild(self):
        cfg = {"allow_users": [], "allow_roles": [], "guild_id": "555"}
        self.assertTrue(botconfig.allowed(cfg, "1", guild_id="555"))
        self.assertFalse(botconfig.allowed(cfg, "1", guild_id="666"))
        self.assertFalse(botconfig.allowed({"allow_users": [], "allow_roles": []}, "1"))


class TestPhaseEmbed(unittest.TestCase):
    def test_carries_the_numbers_that_explain_a_phase(self):
        eng = make_eng()
        (eng.artifacts / "alive.txt").write_text("a\nb\nc\n")
        result = {"phase": 5, "name": "Merge, resolve & alive detection", "status": "done",
                  "count": 3, "elapsed_s": 12.5, "artifacts": ["alive.txt"],
                  "tool_states": {"httpx": "ok", "whatweb": "failed"},
                  "tool_failures": [{"tool": "whatweb", "state": "failed",
                                     "reason": "exit code 1"}],
                  "notes": ["3 hosts alive"], "not_attempted": ["gowitness"]}
        embed = botfmt.phase_embed(result, eng, requestor="donut")
        fields = {f["name"]: f["value"] for f in embed["fields"]}
        self.assertEqual(embed["title"], "Phase 5 — Merge, resolve & alive detection")
        self.assertEqual(fields["Results"], "3")
        self.assertEqual(fields["Time"], "12.5s")
        self.assertIn("alive.txt (3)", fields["Artifacts"])
        self.assertIn("httpx ✔", fields["Tools"])
        self.assertIn("whatweb ✖", fields["Tools"])
        self.assertIn("exit code 1", fields["Problems"])
        self.assertIn("gowitness", fields["Not attempted"])
        self.assertIn("donut", embed["footer"]["text"])

    def test_discord_limits_are_respected(self):
        eng = make_eng()
        result = {"phase": 1, "name": "x" * 400, "status": "done",
                  "notes": ["n" * 500] * 20, "tool_states": {f"t{i}": "ok" for i in range(40)}}
        embed = botfmt.phase_embed(result, eng)
        self.assertLessEqual(len(embed["title"]), 256)
        for field in embed["fields"]:
            self.assertLessEqual(len(field["value"]), 1024, field["name"])
            self.assertLessEqual(len(field["name"]), 256)

    def test_a_skipped_phase_says_why(self):
        eng = make_eng()
        embed = botfmt.phase_embed({"phase": 2, "status": "skipped", "count": 0,
                                    "notes": ["phase brute-forces the target; pass --active"]},
                                   eng)
        self.assertEqual(embed["color"], botfmt.COLOURS["skipped"])


class TestRunEmbed(unittest.TestCase):
    def test_summarises_every_phase(self):
        eng = make_eng()
        report = {"results": [{"phase": 1, "status": "done", "count": 42, "elapsed_s": 9},
                              {"phase": 9, "status": "failed", "count": 0, "elapsed_s": 3}],
                  "tools": {"ok": 5, "failed": 1}, "elapsed_s": 12}
        embed = botfmt.run_embed(report, eng)
        self.assertIn("phase 1", embed["description"])
        self.assertIn("phase 9", embed["description"])
        self.assertIn("5 ok", str(embed["fields"]))


class _StubSock:
    """A socket that answers from a script: bytes, or the exception to raise."""

    def __init__(self, script):
        self.script = list(script)
        self.timeouts = []

    def recv(self, n):
        if not self.script:
            raise TimeoutError("timed out")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def close(self):
        pass


def _ws(script):
    from reconx.discordws import _WebSocket

    ws = object.__new__(_WebSocket)
    ws._buf = b""
    ws.sock = _StubSock(script)
    return ws


class TestGatewayReads(unittest.TestCase):
    def test_silence_is_not_a_disconnect(self):
        """A healthy gateway says nothing between heartbeats — that must not reconnect."""
        ws = _ws([TimeoutError("timed out")])
        self.assertIsNone(ws.recv())

    def test_a_frame_still_arrives(self):
        import json

        payload = json.dumps({"op": 0, "t": "READY", "d": {}}).encode()
        frame = bytes([0x81, 0x80 | len(payload)]) + payload
        self.assertEqual(_ws([frame]).recv()["t"], "READY")

    def test_a_stall_mid_frame_is_an_error(self):
        from reconx.discordws import DiscordError

        ws = _ws([b"\x81", TimeoutError("timed out")])   # one header byte, then silence
        with self.assertRaises(DiscordError):
            ws.recv()

    def test_read_timeout_follows_the_heartbeat_interval(self):
        ws = _ws([])
        ws.set_timeout(103.125)
        self.assertEqual(ws.sock.timeouts, [103.125])

    def test_default_timeout_outlives_the_interval(self):
        from reconx import discordws

        source = inspect.getsource(discordws.Gateway.run)
        self.assertIn("_hb_interval * 2.5", source,
                      "a read timeout below the heartbeat interval loops forever")


class TestFrameAssembly(unittest.TestCase):
    def test_a_dispatch_split_across_frames_is_one_message(self):
        import json
        import socket as _socket

        from reconx.discordws import _WebSocket

        left, right = _socket.socketpair()
        ws = object.__new__(_WebSocket)
        ws._buf = b""
        ws._frag = None
        ws.sock = left
        left.settimeout(0.5)
        payload = json.dumps({"op": 0, "t": "READY", "d": {"n": 1}}).encode()
        half = len(payload) // 2
        try:
            right.sendall(bytes([0x01, half]) + payload[:half])          # text, FIN=0
            right.sendall(bytes([0x80, len(payload) - half]) + payload[half:])  # cont, FIN=1
            self.assertEqual(ws.recv()["t"], "READY")
        finally:
            left.close()
            right.close()

    def test_ping_is_answered_with_a_pong(self):
        from reconx.discordws import _WebSocket

        class Sock:
            def __init__(self):
                self.sent = []
                self.queue = [b"\x89\x00"]      # ping, no payload

            def recv(self, n):
                return self.queue.pop(0) if self.queue else (_ for _ in ()).throw(
                    TimeoutError())

            def sendall(self, data):
                self.sent.append(data)

        ws = object.__new__(_WebSocket)
        ws._buf, ws._frag, ws.sock = b"", None, Sock()
        self.assertIsNone(ws.recv())
        self.assertEqual(ws.sock.sent[0][0], 0x8A, "opcode 0xA (pong), FIN set")


class TestRestInteractionCalls(unittest.TestCase):
    """The ack call must actually be constructible: `post(..., auth=False)` was not a
    parameter of `post`, so every acknowledgement raised TypeError before it left the
    process."""

    def test_interaction_reply_sends_without_the_bot_token(self):
        from reconx.discordws import Rest

        seen = []
        rest = Rest("bot-token")
        rest._call = lambda method, path, payload=None, auth=True: seen.append(
            (method, path, payload, auth)) or {}
        rest.interaction_reply("i1", "tok", {"type": 5})
        self.assertEqual(seen[0][0], "POST")
        self.assertTrue(seen[0][1].startswith("/interactions/i1/tok/callback"))
        self.assertFalse(seen[0][3], "the callback must not carry the bot token")

    def test_followup_and_edit_use_the_webhook_path(self):
        from reconx.discordws import Rest

        seen = []
        rest = Rest("bot-token")
        rest._call = lambda method, path, payload=None, auth=True: seen.append(
            (method, path, auth)) or {}
        rest.interaction_followup("app1", "tok", {"content": "hi"})
        rest.edit_original("app1", "tok", {"content": "edited"})
        self.assertEqual(seen[0], ("POST", "/webhooks/app1/tok", False))
        self.assertEqual(seen[1], ("PATCH",
                                   "/webhooks/app1/tok/messages/@original", True))


class TestDispatchContract(unittest.TestCase):
    """The bug that made every command answer "did not respond": the handler was given
    the gateway envelope ({"op": 0, "t": …, "d": {…}}) instead of the interaction body, so
    `payload.get("type")` was always None and the command was dropped unacknowledged."""

    def test_the_body_not_the_envelope_reaches_the_handler(self):
        from reconx.discordws import Gateway

        seen = []
        gateway = Gateway("t", lambda kind, body: seen.append((kind, body)))
        interaction = {"type": 2, "id": "i1", "token": "tok",
                       "data": {"name": "status", "options": []},
                       "member": {"user": {"id": "42", "username": "d"}, "roles": []}}
        gateway._dispatch({"op": 0, "s": 7, "t": "INTERACTION_CREATE", "d": interaction})
        self.assertEqual(seen, [("INTERACTION_CREATE", interaction)])
        self.assertEqual(seen[0][1].get("type"), 2, "the handler must see a command")

    def test_a_real_frame_gets_acknowledged_end_to_end(self):
        from reconx import bot
        from reconx.discordws import Gateway

        base = Path(tempfile.mkdtemp()) / "engagements"
        base.mkdir(parents=True)
        made = bot.Bot({"token": "t", "channel_id": "1", "allow_users": ["42"]},
                       base=base, log=lambda *a, **k: None)
        calls = []

        class Rest:
            def interaction_reply(self, iid, token, payload):
                calls.append(("ack", payload["type"]))
            def edit_original(self, app, token, payload):
                calls.append(("edit", payload.get("content", "embeds" in payload)))
            def send_message(self, *a): return {}

        made.rest = Rest()
        gateway = Gateway("t", made.handle_interaction)
        gateway._dispatch({"op": 0, "t": "INTERACTION_CREATE", "d": {
            "type": 2, "id": "i1", "token": "tok", "application_id": "app-1",
            "guild_id": "8",
            "member": {"user": {"id": "42", "username": "donut"}, "roles": []},
            "data": {"name": "status", "options": []}}})

        import time as _t
        for _ in range(100):
            if any(c[0] == "edit" for c in calls):
                break
            _t.sleep(0.02)
        self.assertEqual(calls[0], ("ack", 5), "deferred ack must be sent first")
        self.assertTrue(any(c[0] == "edit" for c in calls), "the reply must follow")


class TestProbe(unittest.TestCase):
    def _probe(self, fake_gateway, seconds=0.3, ack_raises=None):
        from reconx import bot

        class FakeRest:
            def __init__(self, token): self.acks = []
            def interaction_reply(self, iid, token, payload):
                if ack_raises:
                    raise ack_raises
                self.acks.append((iid, payload))
                return {}

        lines = []
        with mock.patch("reconx.discordws.Gateway", fake_gateway), \
                mock.patch("reconx.discordws.Rest", FakeRest):
            code = bot.probe({"token": "t"}, seconds=seconds, log=lines.append)
        return code, "\n".join(lines)

    def test_reports_a_rejected_ack_with_discords_reason(self):
        from reconx.discordws import DiscordError

        class GW:
            def __init__(self, token, on_event, on_ready=None, log=print, debug=False):
                self.on_event, self.on_ready = on_event, on_ready
            def run(self):
                self.on_ready({"user": {"username": "reconx"}, "shard": None})
                self.on_event("INTERACTION_CREATE",
                              {"id": "1", "token": "tok", "data": {"name": "status"}})
            def stop(self): pass

        code, text = self._probe(GW, ack_raises=DiscordError("POST callback -> 404"))
        self.assertEqual(code, 0)
        self.assertIn("ack failed", text)
        self.assertIn("404", text)

    def test_reports_when_ready_never_arrives(self):
        class GW:
            def __init__(self, *a, **k): self.running = False
            def run(self): pass
            def stop(self): pass

        code, text = self._probe(GW)
        self.assertEqual(code, 1)
        self.assertIn("never sent READY", text)

    def test_counts_a_delivered_interaction(self):
        class GW:
            def __init__(self, token, on_event, on_ready=None, log=print, debug=False):
                self.on_event, self.on_ready = on_event, on_ready
            def run(self):
                self.on_ready({"user": {"username": "reconx"}, "shard": [0, 1]})
                self.on_event("INTERACTION_CREATE",
                              {"id": "1", "token": "tok", "data": {"name": "status"}})
            def stop(self): pass

        code, text = self._probe(GW)
        self.assertEqual(code, 0)
        self.assertIn("/status", text)
        self.assertIn("gateway path works", text)
        self.assertIn("ack:", text)


class TestRealSocketIdle(unittest.TestCase):
    def test_real_socket_silence_then_a_frame(self):
        """The bug that produced "The application did not respond": a healthy gateway is
        silent until the next heartbeat, so the socket read must time out *softly*."""
        import json
        import socket as _socket

        from reconx.discordws import _WebSocket

        left, right = _socket.socketpair()
        ws = object.__new__(_WebSocket)
        ws._buf = b""
        ws.sock = left
        left.settimeout(0.2)
        try:
            self.assertIsNone(ws.recv(), "silence must not look like a disconnect")
            payload = json.dumps({"op": 0, "t": "INTERACTION_CREATE", "d": {}}).encode()
            right.sendall(bytes([0x81, 0x80 | len(payload)]) + payload)
            event = ws.recv()
            self.assertEqual(event["t"], "INTERACTION_CREATE")
        finally:
            left.close()
            right.close()


class TestServiceUnit(unittest.TestCase):
    def test_names_the_binary_and_config_it_will_use(self):
        from reconx import bot

        unit = bot.service_unit(exec_path="/usr/local/bin/reconx")
        self.assertIn("ExecStart=/usr/local/bin/reconx bot --config", unit)
        self.assertIn("Restart=on-failure", unit)
        self.assertIn("WantedBy=multi-user.target", unit)
        self.assertTrue(unit.endswith("\n"))

    def test_carries_reconx_home_when_it_is_set(self):
        from reconx import bot

        with mock.patch.dict(os.environ, {"RECONX_HOME": "/srv/reconx"}):
            self.assertIn("Environment=RECONX_HOME=/srv/reconx", bot.service_unit("reconx"))

    def test_install_unit_writes_and_enables(self):
        from reconx import bot

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("shutil.which", lambda name: "/bin/" + name), \
                mock.patch("subprocess.run",
                           return_value=mock.Mock(returncode=0, stdout="", stderr="")) as run, \
                mock.patch.object(bot, "Path", lambda t: Path(tmp) / "unit"):
            self.assertEqual(bot.install_unit(log=lambda *a: None), 0)
            self.assertIn("ExecStart", (Path(tmp) / "unit").read_text())
            self.assertEqual(run.call_count, 2)


class TestCheck(unittest.TestCase):
    def _run(self, fake):
        from reconx import bot

        lines = []
        with mock.patch("reconx.discordws.Rest", lambda token: fake):
            code = bot.check({"token": "t", "channel_id": "1578787477983072356",
                              "guild_id": "874340696734187571",
                              "allow_users": ["874340696734187571"]}, log=lines.append)
        return code, "\n".join(lines)

    def test_passes_when_every_hop_answers(self):
        class Fake:
            def me(self): return {"id": "1093000000000000001", "username": "reconx",
                                  "discriminator": "0"}
            def get(self, path): return {"name": "chan", "type": 0,
                                         "guild_id": "874340696734187571",
                                         "commands": []} if "commands" not in path \
                else [{"name": "hunt"}, {"name": "status"}]
            def send_message(self, c, p): return {"id": "m1"}
            def delete(self, path): return {}

        code, text = self._run(Fake())
        self.assertEqual(code, 0, text)
        self.assertIn("connected as reconx", text)
        self.assertIn("/hunt", text)

    def test_catches_a_missing_embed_permission(self):
        from reconx.discordws import DiscordError

        class Fake:
            def me(self): return {"id": "1", "username": "reconx"}
            def get(self, path): return {"name": "chan", "guild_id": "8", "commands": []} \
                if "commands" not in path else [{"name": "hunt"}]
            def send_message(self, c, p):
                raise DiscordError("POST messages -> 403 Missing Permissions")
            def delete(self, path): return {}

        code, text = self._run(Fake())
        self.assertEqual(code, 1)
        self.assertIn("cannot post an embed", text)
        self.assertIn("Embed Links", text)

    def test_catches_a_bad_token(self):
        from reconx.discordws import DiscordError

        class Fake:
            def me(self): raise DiscordError("GET users/@me -> 401 401: Unauthorized")

        code, text = self._run(Fake())
        self.assertEqual(code, 1)
        self.assertIn("401", text)

    def test_catches_a_username_where_an_id_belongs(self):
        from reconx import bot

        class Fake:
            def me(self): return {"id": "1", "username": "reconx"}
            def get(self, path): return {"name": "c", "guild_id": "8", "commands": []} \
                if "commands" not in path else [{"name": "hunt"}]
            def send_message(self, c, p): return {"id": "m1"}
            def delete(self, path): return {}

        lines = []
        with mock.patch("reconx.discordws.Rest", lambda token: Fake()):
            code = bot.check({"token": "t", "channel_id": "9", "guild_id": "8",
                              "allow_users": ["donut"]}, log=lines.append)
        self.assertEqual(code, 1)
        self.assertIn("look like names, not ids", "\n".join(lines))

    def test_accepts_real_snowflakes(self):
        from reconx import bot

        class Fake:
            def me(self): return {"id": "1", "username": "reconx"}
            def get(self, path): return {"name": "c", "guild_id": "874340696734187571",
                                         "commands": []} if "commands" not in path \
                else [{"name": "hunt"}]
            def send_message(self, c, p): return {"id": "m1"}
            def delete(self, path): return {}

        lines = []
        with mock.patch("reconx.discordws.Rest", lambda token: Fake()):
            code = bot.check({"token": "t", "channel_id": "1578787477983072356",
                              "guild_id": "874340696734187571",
                              "allow_users": ["874340696734187571"]}, log=lines.append)
        self.assertEqual(code, 0, "\n".join(lines))

    def test_catches_an_empty_allow_list(self):
        from reconx import bot

        class Fake:
            def me(self): return {"id": "1", "username": "reconx"}
            def get(self, path): return {"name": "c", "guild_id": "8", "commands": []} \
                if "commands" not in path else [{"name": "hunt"}]
            def send_message(self, c, p): return {"id": "m1"}
            def delete(self, path): return {}

        lines = []
        with mock.patch("reconx.discordws.Rest", lambda token: Fake()):
            code = bot.check({"token": "t", "channel_id": "9", "guild_id": "8",
                              "allow_users": [], "allow_all": False}, log=lines.append)
        self.assertEqual(code, 1)
        self.assertIn("every command will be refused", "\n".join(lines))


class TestInteractionReply(unittest.TestCase):
    def test_uses_the_application_id_from_the_interaction(self):
        """READY can lag; the payload always carries it, so the reply cannot go missing."""
        from reconx import bot

        base = Path(tempfile.mkdtemp()) / "engagements"
        base.mkdir(parents=True)
        made = bot.Bot({"token": "t", "channel_id": "1", "allow_users": ["42"]},
                       base=base, log=lambda *a, **k: None)
        calls = []

        class Rest:
            def interaction_reply(self, *a): calls.append(("ack", a))
            def edit_original(self, app, token, payload): calls.append(("edit", app, token))
            def send_message(self, *a): return {}

        made.rest = Rest()
        made.handle_interaction("INTERACTION_CREATE", {
            "type": 2, "id": "i1", "token": "tok", "application_id": "app-123",
            "member": {"user": {"id": "42", "username": "donut"}, "roles": []},
            "guild_id": "8", "data": {"name": "status", "options": []},
        })
        import time as _t
        for _ in range(100):
            if any(c[0] == "edit" for c in calls):
                break
            _t.sleep(0.02)
        self.assertEqual(calls[0][0], "ack")
        self.assertEqual(calls[0][1][2]["type"], 5, "must be acknowledged as deferred")
        self.assertIn(("edit", "app-123", "tok"), calls)


class TestBotCommands(unittest.TestCase):
    def _bot(self, **cfg):
        from reconx import bot

        base = Path(tempfile.mkdtemp()) / "engagements"
        base.mkdir(parents=True)
        config = {"token": "t", "channel_id": "1", "allow_users": ["42"],
                  "allow_roles": [], "allow_active": False}
        config.update(cfg)
        made = bot.Bot(config, base=base)
        made._embed = lambda payload: payload          # never touch the network
        return made

    def test_hunt_refuses_strangers(self):
        made = self._bot()
        reply = made.command_hunt({"user_id": "7", "username": "x"}, {"target": "a.com"})
        self.assertIn("not allowed", reply["content"])

    def test_hunt_rejects_junk_targets(self):
        made = self._bot()
        reply = made.command_hunt({"user_id": "42", "username": "donut"},
                                  {"target": "not a domain"})
        self.assertIn("❌", reply["content"])

    def test_hunt_starts_a_run_and_creates_the_project(self):
        made = self._bot()
        with mock.patch.object(made, "_run", lambda *a, **k: None):
            reply = made.command_hunt({"user_id": "42", "username": "donut"},
                                      {"target": "*.acme.test"})
            self.assertIn("acme.test", reply["content"])
            self.assertIsNotNone(made.running)
            eng = made._current_eng()
            self.assertIn("*.acme.test", eng.scope.summary())

    def test_second_hunt_is_refused_while_one_runs(self):
        made = self._bot()
        made.running = {"eng": "x", "domain": "x", "started": 0}
        reply = made.command_hunt({"user_id": "42", "username": "donut"}, {"target": "b.test"})
        self.assertIn("already in progress", reply["content"])

    def test_active_requires_operator_consent(self):
        made = self._bot()                      # allow_active False
        with mock.patch.object(made, "_run", lambda *a, **k: None):
            made.command_hunt({"user_id": "42", "username": "d"},
                              {"target": "acme.test", "active": True})
            self.assertFalse(made.running["active"], "passive by default")

    def test_stop_and_status(self):
        made = self._bot()
        self.assertIn("Nothing", made.command_stop()["content"])
        made.running = {"eng": "x", "domain": "x", "started": 0}
        self.assertIn("Stopping", made.command_stop()["content"])
        self.assertIn("embeds", made.command_status())

    def test_artifacts_refuses_a_path_outside_the_project(self):
        made = self._bot()
        with mock.patch.object(made, "_run", lambda *a, **k: None):
            made.command_hunt({"user_id": "42", "username": "d"}, {"target": "acme.test"})
        reply = made.command_artifacts("../../etc/passwd")
        self.assertIn("no artifact", reply["content"])

    def test_artifacts_shows_a_head(self):
        made = self._bot()
        with mock.patch.object(made, "_run", lambda *a, **k: None):
            made.command_hunt({"user_id": "42", "username": "d"}, {"target": "acme.test"})
        eng = made._current_eng()
        (eng.artifacts / "alive.txt").write_text("https://a\nhttps://b\n")
        reply = made.command_artifacts("alive.txt", 5)
        self.assertIn("https://a", reply["embeds"][0]["description"])

    def test_slash_commands_are_declared(self):
        from reconx import bot

        names = {c["name"] for c in bot.COMMANDS}
        self.assertTrue({"hunt", "status", "stop", "phases", "artifacts", "scope"} <= names)
        hunt = next(c for c in bot.COMMANDS if c["name"] == "hunt")
        self.assertTrue(any(o["name"] == "target" and o["required"] for o in hunt["options"]))
