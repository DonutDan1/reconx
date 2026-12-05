"""The Discord bot: config, authorisation, formatting, and the dry-run path."""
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
