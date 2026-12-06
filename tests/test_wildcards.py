"""Multiple wildcards: the scope model, the API, the CLI and the bot.

Adding a second wildcard used to fail because a pasted list was classified as one entry,
and — once that was fixed — because `allows("*.a.com")` is true whenever `a.com` is in
scope, so the wildcard entry itself was never stored and every subdomain stayed out.
"""
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from reconx import scope as scope_mod
from reconx.state import Engagement


def make_home():
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    return base


class TestParseMany(unittest.TestCase):
    def test_commas_spaces_semicolons_and_newlines(self):
        for text in ("*.a.com, *.b.com", "*.a.com *.b.com", "*.a.com;*.b.com",
                     "*.a.com\n*.b.com", ["*.a.com", "*.b.com"],
                     ["*.a.com, *.b.com"]):
            with self.subTest(text=text):
                accepted, rejected = scope_mod.parse_many(text)
                self.assertEqual([h for _, h in accepted], ["a.com", "b.com"])
                self.assertEqual(rejected, [])

    def test_duplicates_collapse(self):
        accepted, _ = scope_mod.parse_many("*.a.com, a.com, *.a.com")
        self.assertEqual(accepted, [("wildcard", "a.com")])

    def test_junk_is_reported_not_swallowed(self):
        accepted, rejected = scope_mod.parse_many("*.a.com, not a domain, 10.0.0.0/24")
        self.assertEqual([h for _, h in accepted], ["a.com", "10.0.0.0/24"])
        self.assertIn("not", rejected)

    def test_an_explicit_wildcard_is_never_downgraded(self):
        # three labels used to be classified as a single host, dropping the wildcard
        self.assertEqual(scope_mod.classify("*.third.example.org"),
                         ("wildcard", "third.example.org"))
        self.assertEqual(scope_mod.classify("third.example.org"),
                         ("subdomain", "third.example.org"))


class TestScopeEntries(unittest.TestCase):
    def test_a_wildcard_entry_is_stored_even_when_the_apex_is_in_scope(self):
        sc = scope_mod.Scope.from_domain("a.com")
        # the point of has_entry(): allows() answers "is this host in scope", which is a
        # different question from "is this exact entry listed"
        self.assertTrue(sc.allows("api.a.com"))
        added = sc.add_entry("wildcard", "a.com")
        self.assertEqual(added, [], "already covered by the apex + its wildcard")

        sc2 = scope_mod.Scope.from_domain("a.com")
        added = sc2.add_entry("wildcard", "b.com")
        self.assertEqual(sorted(added), ["*.b.com", "b.com"])
        self.assertTrue(sc2.allows("x.b.com"))

    def test_has_entry_distinguishes_the_wildcard_from_the_apex(self):
        sc = scope_mod.Scope(["a.com"])
        self.assertTrue(sc.has_entry("a.com"))
        self.assertFalse(sc.has_entry("*.a.com"))

    def test_three_wildcards_in_one_project(self):
        base = make_home()
        eng = Engagement.create("*.acme.test", base, "multi",
                                ["*.upstream.io", "*.third.example.org"], owner="local")
        entries = eng.scope.as_list()
        for host in ("acme.test", "upstream.io", "third.example.org"):
            with self.subTest(host=host):
                self.assertIn(host, entries)
                self.assertIn(f"*.{host}", entries)
                self.assertTrue(eng.scope.allows(f"api.{host}"))

    def test_scope_survives_a_reload(self):
        base = make_home()
        eng = Engagement.create("*.a.com", base, "multi", ["*.b.com", "10.0.0.0/24"],
                                owner="local")
        again = Engagement.find(base, eng.name)
        self.assertIn("*.b.com", again.scope.as_list())
        self.assertTrue(again.scope.allows("x.b.com"))
        self.assertTrue(again.scope.allows("10.0.0.9"))


class TestCli(unittest.TestCase):
    def _init(self, *argv):
        from reconx import cli

        args = type("Args", (), {
            "domain": [a for i, a in enumerate(argv) if argv[i - 1] == "-d"],
            "scope": [a for i, a in enumerate(argv) if argv[i - 1] == "--scope"] or None,
            "name": "multi", "owner": "local",
        })()
        buffer = io.StringIO()
        with redirect_stdout(buffer), mock.patch.dict(
                "os.environ", {"RECONX_HOME": tempfile.mkdtemp()}):
            code = cli.cmd_init(args)
        return code, buffer.getvalue()

    def test_one_dash_d_list_of_wildcards(self):
        code, out = self._init("-d", "*.a.test, *.b.test, *.c.test")
        self.assertEqual(code, 0, out)
        self.assertIn("*.b.test", out)
        self.assertIn("*.c.test", out)

    def test_repeated_d_flags(self):
        code, out = self._init("-d", "*.a.test", "-d", "*.b.test")
        self.assertEqual(code, 0, out)
        self.assertIn("*.b.test", out)

    def test_scope_add_accepts_a_list(self):
        from reconx import cli

        base = make_home()
        eng = Engagement.create("a.test", base, "multi", owner="local")
        args = type("Args", (), {"eng": str(eng.root), "add": ["*.b.test, *.c.test, junk"]})()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.cmd_scope(args)
        out = buffer.getvalue()
        self.assertEqual(code, 0, out)
        self.assertIn("*.b.test", out)
        self.assertIn("*.c.test", out)
        self.assertIn("ignored: junk", out)


class TestApiAndUi(unittest.TestCase):
    def test_the_scope_route_uses_one_classifier(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard.Handler._handle_scope)
        self.assertIn("classify_many", source)
        self.assertIn("add_entry", source)

    def test_the_engagement_route_accepts_a_list_in_the_domain_field(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard.Handler._handle_new_engagement)
        self.assertIn("classify_many(raw)", source)
        self.assertIn('f"*.{h}" if k == "wildcard"', source,
                      "the wildcard marker must survive into the scope")

    def test_the_ui_says_lists_are_welcome(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("Target domain(s)", page)
        self.assertIn("several\n          wildcards", page)

    def test_the_bot_scope_command_takes_a_list(self):
        import inspect

        from reconx import bot

        source = inspect.getsource(bot.Bot.command_scope)
        self.assertIn("parse_many", source)
        self.assertIn("add_entry", source)
