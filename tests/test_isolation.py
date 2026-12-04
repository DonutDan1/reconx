"""Account isolation: projects, keys and settings belong to one account.

The threat this covers is mundane: two people (or two engagements' contractors)
on the same reconx instance. Nothing may cross over — not project listings, not
artifact previews, not scope edits, not runs, not API keys.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx import settings as settings_mod
from reconx.state import Engagement


class TestOwnershipModel(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(self.home)
        settings_mod.reload()
        self.base = self.home / "engagements"
        self.base.mkdir(parents=True)

    def test_owner_is_recorded_and_persisted(self):
        eng = Engagement.create("a.example", self.base, owner="alice")
        self.assertEqual(eng.owner, "alice")
        reloaded = Engagement.find(self.base, eng.name)
        self.assertTrue(reloaded.owned_by("alice"))
        self.assertFalse(reloaded.owned_by("bob"))

    def test_default_owner_is_local(self):
        eng = Engagement.create("b.example", self.base)
        self.assertEqual(eng.owner, "local")
        self.assertFalse(eng.owned_by("alice"))

    def test_listing_exposes_owner(self):
        Engagement.create("a.example", self.base, owner="alice")
        Engagement.create("b.example", self.base, owner="bob")
        owners = {row["slug"]: row["owner"] for row in Engagement.list_all(self.base)}
        self.assertEqual(sorted(owners.values()), ["alice", "bob"])

    def test_selected_eng_refuses_foreign_projects(self):
        from reconx.dashboard import _selected_eng

        eng = Engagement.create("a.example", self.base, owner="alice")
        self.assertIsNotNone(_selected_eng(self.base, eng.name, owner="alice"))
        self.assertIsNone(_selected_eng(self.base, eng.name, owner="bob"))
        self.assertIsNone(_selected_eng(self.base, None, owner="bob"))     # nothing of bob's
        self.assertIsNotNone(_selected_eng(self.base, None, owner="alice"))

    def test_project_rows_are_filtered(self):
        from reconx.dashboard import project_rows

        Engagement.create("a.example", self.base, owner="alice")
        Engagement.create("b.example", self.base, owner="bob")
        self.assertEqual([r["owner"] for r in project_rows(self.base, owner="alice")], ["alice"])
        self.assertEqual(len(project_rows(self.base)), 2)                  # CLI sees all


class TestUserKeyStores(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(self.home)
        settings_mod.reload()
        for name in ("OPENAI_API_KEY", "DEEPSEEK_API_KEY", "RECONX_LLM_KEY",
                     "RECONX_LLM_PROVIDER", "RECONX_LLM_MODEL", "RECONX_LLM_BASE"):
            os.environ.pop(name, None)

    def test_stores_do_not_see_each_other(self):
        settings_mod.user_store("alice").set_key("OPENAI_API_KEY", "sk-alice-key-1111")
        self.assertEqual(settings_mod.user_store("alice").key("OPENAI_API_KEY"),
                         "sk-alice-key-1111")
        self.assertEqual(settings_mod.user_store("bob").key("OPENAI_API_KEY"), "")

    def test_explainer_resolves_per_account(self):
        from reconx import explain

        settings_mod.user_store("alice").set_key("OPENAI_API_KEY", "sk-alice-key-1111")
        settings_mod.user_store("bob").set_key("DEEPSEEK_API_KEY", "sk-bob-key-2222")

        alice = explain.resolve_config(username="alice")
        bob = explain.resolve_config(username="bob")
        self.assertEqual(alice.api_key, "sk-alice-key-1111")
        self.assertEqual(alice.provider, "openai")
        self.assertEqual(bob.api_key, "sk-bob-key-2222")
        self.assertEqual(bob.provider, "deepseek")

    def test_local_uses_the_host_store(self):
        from reconx import explain

        settings_mod.load().set_key("OPENAI_API_KEY", "sk-host-3333")
        self.assertEqual(explain.resolve_config().api_key, "sk-host-3333")

    def test_user_env_never_includes_host_keys(self):
        settings_mod.load().set_key("GITHUB_TOKEN", "ghp_host_token")
        settings_mod.user_store("alice").set_key("GITHUB_TOKEN", "ghp_alice_token")
        self.assertEqual(settings_mod.user_store("alice").env()["GITHUB_TOKEN"],
                         "ghp_alice_token")
        self.assertEqual(settings_mod.user_store("bob").env().get("GITHUB_TOKEN"), None)


class TestIsolationHTTP(unittest.TestCase):
    """Two accounts on one instance: nothing crosses over."""

    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer

        from reconx import dashboard
        from reconx.auth import Auth

        cls.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(cls.home)
        settings_mod.reload()
        cls.base = cls.home / "engagements"
        cls.base.mkdir(parents=True)
        dashboard.Handler.base = cls.base
        dashboard.Handler.token = None
        dashboard.Handler.auth = Auth()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.accounts: dict[str, dict] = {}

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _call(self, who, path, method="GET", body=None, csrf=True):
        state = self.accounts.get(who, {})
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        if state.get("cookie"):
            req.add_header("cookie", state["cookie"])
        if csrf and state.get("csrf"):
            req.add_header("x-reconx-csrf", state["csrf"])
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                for header, value in resp.getheaders():
                    if header.lower() == "set-cookie" and "reconx_session=" in value:
                        state["cookie"] = value.split(";")[0]
                payload = json.loads(resp.read() or b"{}")
                if payload.get("csrf"):
                    state["csrf"] = payload["csrf"]
                self.accounts[who] = state
                return resp.status, payload
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read() or b"{}")
            except json.JSONDecodeError:
                return exc.code, {}

    def _login(self, who, password="correct horse battery"):
        status, body = self._call(who, "/api/login", "POST",
                                  {"username": who, "password": password}, csrf=False)
        self.assertEqual(status, 200, body)
        self.accounts[who]["csrf"] = body["csrf"]

    # ------------------------------------------------------------------- tests
    def test_01_two_accounts_exist(self):
        status, body = self._call("alice", "/api/register", "POST",
                                  {"username": "alice", "password": "correct horse battery"},
                                  csrf=False)
        self.assertEqual(status, 200, body)
        # second account: open registration for the test, then close it again
        handler_auth = __import__("reconx.dashboard", fromlist=["Handler"]).Handler.auth
        handler_auth.set_open_registration(True)
        status, body = self._call("bob", "/api/register", "POST",
                                  {"username": "bob", "password": "correct horse battery"},
                                  csrf=False)
        self.assertEqual(status, 200, body)
        handler_auth.set_open_registration(False)
        self._login("alice")
        self._login("bob")

    def test_02_projects_are_private(self):
        status, body = self._call("alice", "/api/engagement", "POST",
                                  {"domain": "tenant-a.io"})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["eng"], "tenant-a-io")

        status, mine = self._call("alice", "/api/projects")
        self.assertEqual([p["slug"] for p in mine["projects"]], ["tenant-a-io"])

        status, theirs = self._call("bob", "/api/projects")
        self.assertEqual(theirs["projects"], [])
        self.assertEqual(theirs["total"], 0)

    def test_03_state_never_selects_another_account_project(self):
        status, body = self._call("bob", "/api/state")
        self.assertEqual(status, 200, body)
        self.assertIsNone(body["selected"])
        self.assertEqual(body["engagements"], [])

        status, body = self._call("bob", "/api/state?eng=tenant-a-io")
        self.assertEqual(status, 200)
        self.assertIsNone(body["selected"])          # asked for it by name, still refused

    def test_04_foreign_project_endpoints_404(self):
        cases = [
            ("/api/artifacts?eng=tenant-a-io", "GET", None),
            ("/api/artifact?eng=tenant-a-io&name=alive.txt", "GET", None),
            ("/api/scope?eng=tenant-a-io", "GET", None),
            ("/api/scope", "POST", {"eng": "tenant-a-io", "value": "api.tenant-a.io"}),
            ("/api/scope/remove", "POST", {"eng": "tenant-a-io", "entry": "*.tenant-a.io"}),
            ("/api/run", "POST", {"eng": "tenant-a-io", "phases": [1]}),
            ("/api/explain", "POST", {"eng": "tenant-a-io", "artifact": "alive.txt"}),
            ("/api/ask", "POST", {"eng": "tenant-a-io", "question": "what first?"}),
            ("/api/projects/archive", "POST", {"eng": "tenant-a-io"}),
        ]
        for path, method, payload in cases:
            status, body = self._call("bob", path, method, payload)
            self.assertIn(status, (403, 404), f"{path} leaked: {status} {body}")

    def test_05_keys_are_per_account(self):
        status, body = self._call("alice", "/api/settings", "POST",
                                  {"keys": {"OPENAI_API_KEY": "sk-alice-private"}})
        self.assertEqual(status, 200, body)

        status, alice = self._call("alice", "/api/settings")
        self.assertTrue(alice["settings"]["keys"]["OPENAI_API_KEY"]["set"])
        self.assertNotIn("sk-alice-private", json.dumps(alice))

        status, bob = self._call("bob", "/api/settings")
        self.assertFalse(bob["settings"]["keys"]["OPENAI_API_KEY"]["set"])

        # bob's explainer sees no key; alice's does
        status, bob_status = self._call("bob", "/api/explain/status")
        self.assertFalse(bob_status["ready"])
        status, alice_status = self._call("alice", "/api/explain/status")
        self.assertTrue(alice_status["ready"])
        self.assertEqual(alice_status["source"], "settings")

    def test_06_host_limits_are_admin_only(self):
        status, body = self._call("bob", "/api/settings", "POST",
                                  {"ratelimit": {"ffuf_threads": 120}})
        self.assertEqual(status, 403, body)
        status, body = self._call("alice", "/api/settings", "POST",
                                  {"ratelimit": {"ffuf_threads": 24}})
        self.assertEqual(status, 200, body)

    def test_07_skill_install_is_admin_only(self):
        target = self.home / "bob-skills"
        status, body = self._call("bob", "/api/skill/install", "POST",
                                  {"dir": str(target)})
        self.assertEqual(status, 403, body)
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
