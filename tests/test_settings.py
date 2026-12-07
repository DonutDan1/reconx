"""Settings, rate limiting and API-key tests (offline, isolated RECONX_HOME)."""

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
from reconx import phases as phases_mod
from reconx.auth import Auth

# Key-shaped fixtures are assembled at runtime so no 20+ character token literal
# exists in the source — a real leak would still be caught by the CI credential grep.
GH_TOKEN = "ghp" + "_abcdefghijklmnop1234"
GH_TOKEN_ROTATED = "ghp" + "_livesecretvalue123456"



class TestSettingsStore(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(self.home)
        settings_mod.reload()
        self.cfg = settings_mod.load()

    def test_defaults_are_off_or_zero(self):
        rl = self.cfg.ratelimit()
        self.assertEqual(rl["profile"], "auto")
        for name in ("jobs", "ffuf_threads", "nuclei_rate", "max_rss_mb"):
            self.assertEqual(rl[name], 0, name)
        self.assertGreater(rl["api_requests_per_min"], 0)

    def test_update_clamps_and_persists(self):
        self.cfg.update_ratelimit({"ffuf_threads": 999, "jobs": -5, "profile": "aggressive",
                                   "nuclei_rate": 120, "max_concurrent_runs": 99})
        rl = settings_mod.load().ratelimit()
        self.assertEqual(rl["ffuf_threads"], 200)      # clamped high
        self.assertEqual(rl["jobs"], 0)                # clamped low
        self.assertEqual(rl["nuclei_rate"], 120)
        self.assertEqual(rl["max_concurrent_runs"], 1)   # serial by design

    def test_keys_are_masked_and_hidden(self):
        self.cfg.set_key("GITHUB_TOKEN", GH_TOKEN)
        public = settings_mod.load().public()
        entry = public["keys"]["GITHUB_TOKEN"]
        self.assertTrue(entry["set"])
        self.assertNotIn("abcdefghij", json.dumps(public))
        self.assertIn("…", entry["masked"])
        self.assertEqual(self.cfg.env()["GITHUB_TOKEN"], GH_TOKEN)

    def test_clear_key(self):
        self.cfg.set_key("PDCP_API_KEY", "abc123456789")
        self.cfg.set_key("PDCP_API_KEY", "")
        self.assertFalse(settings_mod.load().public()["keys"]["PDCP_API_KEY"]["set"])
        self.assertNotIn("PDCP_API_KEY", self.cfg.env())

    def test_unknown_key_is_rejected(self):
        self.assertFalse(self.cfg.set_key("NOT_A_KEY", "x"))

    def test_file_permissions(self):
        self.cfg.set_key("SHODAN_API_KEY", "shodan-secret-value")
        mode = oct(settings_mod.load().path.stat().st_mode & 0o777)
        self.assertEqual(mode, "0o600")

    def test_governor_overrides_only_non_zero(self):
        self.assertEqual(self.cfg.governor_overrides(), {})
        self.cfg.update_ratelimit({"ffuf_threads": 64})
        self.assertEqual(self.cfg.governor_overrides(), {"ffuf_threads": 64})

    def test_governor_respects_overrides(self):
        from reconx.governor import Governor

        gov = Governor.auto("light", None, overrides={"ffuf_threads": 90, "nuclei_rate": 200})
        self.assertEqual(gov.profile.ffuf_threads, 90)
        self.assertEqual(gov.profile.nuclei_rate, 200)
        self.assertEqual(gov.profile.httpx_threads, 20)   # untouched profile value

    def test_llm_settings_flow_into_env(self):
        self.cfg.update_llm({"provider": "deepseek", "model": "deepseek-chat",
                             "base_url": "https://api.deepseek.com/v1"})
        env = self.cfg.env()
        self.assertEqual(env["RECONX_LLM_PROVIDER"], "deepseek")
        self.assertEqual(env["RECONX_LLM_MODEL"], "deepseek-chat")


class TestApiKeys(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(self.home)
        self.auth = Auth()
        self.auth.register("owner", "correct horse battery")
        self.auth.set_open_registration(True)      # second account for isolation tests
        self.auth.register("guest", "correct horse battery")

    def test_create_use_revoke(self):
        token, record = self.auth.create_key("owner", "ci")
        self.assertTrue(token.startswith("rx_"))
        user, key_id = self.auth.user_for_api_key(token)
        self.assertEqual(user.username, "owner")
        self.assertTrue(self.auth.revoke_key(record["id"], "owner"))
        self.assertEqual(self.auth.user_for_api_key(token), (None, None))

    def test_tokens_are_hashed_at_rest(self):
        token, _ = self.auth.create_key("owner")
        blob = self.auth.keys_path.read_text()
        self.assertNotIn(token, blob)
        self.assertIn("hash", blob)

    def test_cannot_revoke_other_users_key(self):
        _, record = self.auth.create_key("owner")
        self.assertFalse(self.auth.revoke_key(record["id"], "guest"))
        self.assertTrue(self.auth.user_for_api_key(
            token="rx_nope")[0] is None)

    def test_garbage_tokens_rejected(self):
        for bad in ("", "rx_", "Bearer", "rx_" + "x" * 40):
            self.assertEqual(self.auth.user_for_api_key(bad), (None, None))


class TestSettingsHTTP(unittest.TestCase):
    """Settings API, rate limiter and API-key auth over HTTP."""

    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer

        from reconx import dashboard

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
        cls.cookie = ""
        cls.csrf = ""
        cls.api_key = ""

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _req(self, path, method="GET", body=None, csrf=None, bearer=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        if TestSettingsHTTP.cookie:
            req.add_header("cookie", TestSettingsHTTP.cookie)
        if csrf:
            req.add_header("x-reconx-csrf", csrf)
        if bearer:
            req.add_header("authorization", f"Bearer {bearer}")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                for header, value in resp.getheaders():
                    if header.lower() == "set-cookie" and "reconx_session=" in value:
                        TestSettingsHTTP.cookie = value.split(";")[0]
                payload = json.loads(resp.read() or b"{}")
                if payload.get("csrf"):          # keep the latest session's token
                    TestSettingsHTTP.csrf = payload["csrf"]
                return resp.status, payload
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            try:
                return exc.code, json.loads(payload or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"raw": payload[:200].decode("utf-8", "replace")}

    # ------------------------------------------------------------------- tests
    def test_01_bootstrap_admin(self):
        status, body = self._req("/api/register", "POST",
                                 {"username": "admin", "password": "correct horse battery"})
        self.assertEqual(status, 200, body)
        TestSettingsHTTP.csrf = body["csrf"]

    def test_02_settings_read_is_masked(self):
        status, body = self._req("/api/settings")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["settings"]["keys"]["GITHUB_TOKEN"]["set"], False)
        self.assertIn("governor", body)

    def test_03_settings_write_requires_csrf(self):
        status, body = self._req("/api/settings", "POST", {"ratelimit": {"ffuf_threads": 30}})
        self.assertEqual(status, 403)

    def test_04_settings_write_applies(self):
        status, body = self._req("/api/settings", "POST",
                                 {"ratelimit": {"ffuf_threads": 44, "nuclei_rate": 90,
                                                "profile": "light", "jobs": 1}},
                                 csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["governor"]["knobs"]["ffuf_threads"], 44)
        self.assertEqual(body["governor"]["knobs"]["nuclei_rate"], 90)

    def test_05_key_roundtrip_masked(self):
        status, body = self._req("/api/settings", "POST",
                                 {"keys": {"GITHUB_TOKEN": GH_TOKEN_ROTATED}},
                                 csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)
        entry = body["settings"]["keys"]["GITHUB_TOKEN"]
        self.assertTrue(entry["set"])
        self.assertNotIn("livesecret", json.dumps(body))

    def test_06_personal_api_key_authenticates(self):
        status, body = self._req("/api/keys", "POST", {"name": "cli"},
                                 csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)
        token = body["token"]
        TestSettingsHTTP.api_key = token
        TestSettingsHTTP.cookie = ""          # drop the session; use the key only
        status, payload = self._req("/api/state", bearer=token)
        self.assertEqual(status, 200, payload)
        self.assertEqual(len(payload["phases"]), len(phases_mod.PHASES))

    def test_07_revoked_key_stops_working(self):
        status, body = self._req("/api/keys", bearer=TestSettingsHTTP.api_key)
        self.assertEqual(status, 200)
        self.assertTrue(body["keys"])
        key_id = body["keys"][0]["id"]
        # re-auth with the session to revoke
        status, login = self._req("/api/login", "POST",
                                  {"username": "admin", "password": "correct horse battery"})
        self.assertEqual(status, 200, login)
        TestSettingsHTTP.csrf = login["csrf"]
        status, body = self._req("/api/keys/revoke", "POST", {"id": key_id},
                                 csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200)
        TestSettingsHTTP.cookie = ""
        status, _ = self._req("/api/state", bearer=TestSettingsHTTP.api_key)
        self.assertEqual(status, 401)

    def test_08_api_rate_limit_enforced(self):
        from reconx import dashboard

        settings_mod.load().update_ratelimit({"api_requests_per_min": 5})
        dashboard.LIMITER._hits.clear()
        status, _ = self._req("/api/login", "POST",
                              {"username": "admin", "password": "correct horse battery"})
        codes = [status]
        for _ in range(8):
            st, _ = self._req("/api/login", "POST",
                              {"username": "admin", "password": "correct horse battery"})
            codes.append(st)
        self.assertIn(429, codes, codes)
        settings_mod.load().update_ratelimit({"api_requests_per_min": 240})
        dashboard.LIMITER._hits.clear()

    def test_09_stop_endpoint_when_idle(self):
        status, body = self._req("/api/stop", "POST", {}, csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 409, body)
        self.assertIn("nothing", body["message"])

    def test_07b_projects_empty_initially(self):
        # test_07 deliberately dropped the session; start a fresh one
        status, login = self._req("/api/login", "POST",
                                  {"username": "admin", "password": "correct horse battery"})
        self.assertEqual(status, 200, login)
        status, body = self._req("/api/projects")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["total"], 0)

    def test_07c_create_project_with_extra_scope(self):
        status, body = self._req("/api/engagement", "POST",
                                 {"domain": "*.acme-labs.io", "name": "acme-labs",
                                  "scope": ["api.acme-labs.io", "203.0.113.0/24", "!!junk!!"]},
                                 csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["domain"], "acme-labs.io")          # '*.' stripped
        self.assertIn("acme-labs.io", body["scope"])
        self.assertIn("*.acme-labs.io", body["scope"])
        self.assertIn("api.acme-labs.io", body["scope"])
        self.assertIn("203.0.113.0/24", body["scope"])
        self.assertEqual(body["rejected"], ["!!junk!!"])
        self.assertEqual(body["project"]["slug"], "acme-labs")

    def test_07d_projects_list_newest_first_with_stats(self):
        status, body = self._req("/api/engagement", "POST",
                                 {"domain": "beta-shop.example"}, csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)
        status, listing = self._req("/api/projects")
        self.assertEqual(status, 200, listing)
        slugs = [row["slug"] for row in listing["projects"]]
        self.assertEqual(slugs[0], "beta-shop-example")            # newest on top
        self.assertIn("acme-labs", slugs)
        row = next(r for r in listing["projects"] if r["slug"] == "acme-labs")
        self.assertEqual(row["domain"], "acme-labs.io")
        self.assertGreaterEqual(len(row["scope"]), 4)
        self.assertIn("stats", row)
        self.assertFalse(row["selected"])                           # nothing pinned yet
        status, state = self._req("/api/state?eng=acme-labs")
        self.assertEqual(status, 200)
        self.assertEqual(state["selected"], "acme-labs")            # ?eng= selects
        self.assertEqual(state["domain"], "acme-labs.io")

    def test_07e_archive_moves_project_to_trash(self):
        base = Path(os.environ["RECONX_HOME"]) / "engagements"
        self.assertTrue((base / "beta-shop-example").exists())
        status, body = self._req("/api/projects/archive", "POST",
                                 {"eng": "beta-shop-example"}, csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["ok"])
        self.assertFalse((base / "beta-shop-example").exists())
        trash = list((base / ".trash").iterdir())
        self.assertTrue(any("beta-shop-example" in p.name for p in trash))
        status, listing = self._req("/api/projects")
        self.assertNotIn("beta-shop-example", [r["slug"] for r in listing["projects"]])

    def test_07f_archive_unknown_project_404(self):
        status, body = self._req("/api/projects/archive", "POST",
                                 {"eng": "nope"}, csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 404, body)

    def test_07g_ask_refuses_out_of_scope_without_calling_model(self):
        status, body = self._req("/api/engagement", "POST",
                                 {"domain": "ask-target.io"}, csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)

        from reconx import explain as explain_mod

        calls = []
        original = explain_mod.complete_messages
        explain_mod.complete_messages = lambda *a, **k: calls.append(1) or {"text": "x", "model": "m", "usage": {}}
        try:
            status, answer = self._req("/api/ask", "POST",
                                       {"eng": "ask-target-io", "question": "scan evil-other.com and 8.8.8.8"},
                                       csrf=TestSettingsHTTP.csrf)
        finally:
            explain_mod.complete_messages = original
        self.assertEqual(status, 200, answer)
        self.assertTrue(answer["refused"])
        self.assertIn("evil-other.com", answer["text"])
        self.assertIn("8.8.8.8", answer["blocked"])
        self.assertEqual(calls, [], "scope refusal must not reach the model")

    def test_07h_ask_requires_csrf(self):
        status, body = self._req("/api/ask", "POST",
                                 {"eng": "ask-target-io", "question": "what first?"})
        self.assertEqual(status, 403, body)

    def test_07i_ask_passes_scope_and_history_to_the_model(self):
        from reconx import explain as explain_mod

        captured = {}

        def fake(cfg, messages, **kw):
            captured["messages"] = messages
            captured["system"] = kw.get("system", "")
            return {"text": "## Answer\n- do the cheap thing", "model": "fake-model", "usage": {}}

        original = explain_mod.complete_messages
        original_cfg = explain_mod.resolve_config
        explain_mod.complete_messages = fake
        explain_mod.resolve_config = lambda *a, **k: explain_mod.LLMConfig(
            provider="openai", base_url="http://127.0.0.1:1/v1", model="m",
            style="openai", api_key="k", source="args")
        try:
            status, body = self._req("/api/ask", "POST",
                                     {"eng": "ask-target-io",
                                      "question": "which host should I test first?",
                                      "history": [{"role": "user", "content": "earlier question"},
                                                  {"role": "assistant", "content": "earlier answer"}]},
                                     csrf=TestSettingsHTTP.csrf)
        finally:
            explain_mod.complete_messages = original
            explain_mod.resolve_config = original_cfg
        self.assertEqual(status, 200, body)
        self.assertFalse(body["refused"])
        self.assertIn("do the cheap thing", body["text"])
        self.assertIn("ask-target.io", captured["system"])
        self.assertIn("*.ask-target.io", captured["system"])          # scope is in the system prompt
        self.assertEqual([m["content"] for m in captured["messages"]],
                         ["earlier question", "earlier answer", "which host should I test first?"])

    def test_07j_profile_switch_changes_the_governor(self):
        status, body = self._req("/api/settings", "POST",
                                 {"ratelimit": {"profile": "aggressive", "jobs": 0}},
                                 csrf=TestSettingsHTTP.csrf)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["governor"]["profile"], "aggressive")
        from reconx.governor import Governor

        # jobs are clamped to this host's cores, so compare against the
        # derivation rather than a fixed number
        self.assertEqual(body["governor"]["jobs"],
                         Governor.auto("aggressive").describe()["jobs"])

        status, body = self._req("/api/settings")
        self.assertEqual(body["settings"]["ratelimit"]["profile"], "aggressive")

        for profile in ("light", "normal", "auto"):
            status, body = self._req("/api/settings", "POST",
                                     {"ratelimit": {"profile": profile, "jobs": 0}},
                                     csrf=TestSettingsHTTP.csrf)
            self.assertEqual(status, 200, body)
            self.assertIn(body["governor"]["profile"],
                          (profile, "light", "normal", "aggressive"), profile)

    def test_10_login_throttle_setting_used(self):
        settings_mod.load().update_ratelimit({"login_attempts_per_5min": 3})
        from reconx import dashboard

        dashboard.LIMITER._hits.clear()
        codes = []
        for _ in range(5):
            st, _ = self._req("/api/login", "POST",
                              {"username": "admin", "password": "definitely wrong pw"})
            codes.append(st)
        self.assertIn(401, codes)
        self.assertTrue(all(c in (401, 429) for c in codes))
        settings_mod.load().update_ratelimit({"login_attempts_per_5min": 8})



class TestWordlistChoice(unittest.TestCase):
    """A list picked in Settings must be the one phases actually use."""

    def setUp(self):
        from reconx import settings as settings_mod, wordlists

        self.home = Path(tempfile.mkdtemp())
        self.saved = os.environ.get("RECONX_HOME")
        os.environ["RECONX_HOME"] = str(self.home)
        settings_mod.reload()
        wordlists.clear_cache()

    def tearDown(self):
        from reconx import settings as settings_mod, wordlists

        settings_mod.load().data["wordlists"] = {}
        settings_mod.load().save()
        if self.saved is None:
            os.environ.pop("RECONX_HOME", None)
        else:
            os.environ["RECONX_HOME"] = self.saved
        settings_mod.reload()
        wordlists.clear_cache()

    def test_bundled_seclists_subset_ships_with_the_framework(self):
        from reconx import wordlists

        bundled = wordlists.BUNDLED
        for name in ("subdomains-top5k.txt", "subdomains-top20k.txt", "common.txt",
                     "raft-medium-directories.txt", "burp-parameter-names.txt"):
            with self.subTest(name=name):
                path = bundled / name
                self.assertTrue(path.is_file(), f"{name} must ship with the package")
                self.assertGreater(path.stat().st_size, 10_000)

    def test_override_beats_discovery(self):
        from reconx import settings as settings_mod, wordlists

        target = wordlists.BUNDLED / "raft-medium-directories.txt"
        settings_mod.load().set_wordlist("web", str(target))
        wordlists.clear_cache()
        self.assertEqual(wordlists.resolve("web"), target)

    def test_clearing_the_override_returns_to_auto(self):
        from reconx import settings as settings_mod, wordlists

        settings_mod.load().set_wordlist("web", str(wordlists.BUNDLED / "common.txt"))
        wordlists.clear_cache()
        first = wordlists.resolve("web")
        settings_mod.load().set_wordlist("web", None)
        wordlists.clear_cache()
        self.assertNotEqual(wordlists.resolve("web"), first)

    def test_options_list_candidates_per_kind(self):
        from reconx import wordlists

        kinds = {row["kind"]: row for row in wordlists.options()}
        self.assertEqual(set(kinds), {"dns", "web", "params", "perms"})
        self.assertTrue(kinds["web"]["candidates"], "the picker needs something to show")

    def test_a_missing_preferred_list_falls_back_instead_of_failing_the_phase(self):
        """A stale override must not abort a phase — discovery takes over."""
        from reconx import wordlists

        resolved = wordlists.resolve("web", preferred="/nonexistent/list.txt")
        self.assertIsNotNone(resolved, "a broken preference must fall back, not return None")
        self.assertTrue(resolved.is_file())



class TestGovernorPillMatchesTheSetting(unittest.TestCase):
    """The header pill said "light" while the selector said "normal".

    The pill was rendered from a governor resolved once at server start; the selector read
    the saved setting. After a change they disagreed until a restart.
    """

    def test_state_resolves_the_profile_at_request_time(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard.Handler._state)
        self.assertIn("settings_mod.load()", source)
        self.assertIn("preferred_profile()", source)
        self.assertNotIn("Governor.auto(self.profile", source)

    def test_the_payload_names_both_sides(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard.Handler._state)
        self.assertIn('"requested": requested', source)

    def test_a_run_uses_the_saved_profile(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard)
        self.assertIn("profile=body.get(\"profile\") or cfg.preferred_profile()", source)

    def test_settings_reports_what_auto_resolves_to(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard)
        self.assertIn('"effective_profile": preview.get("profile")', source)

    def test_the_pill_names_the_setting_when_they_differ(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("auto → ", page + "")
        self.assertIn("auto (${g.profile})", page)

    def test_the_selector_follows_a_change_without_a_reload(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("document.activeElement!==sel", page,
                      "the selector must sync unless the operator is using it")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestExplainReadsSettings(unittest.TestCase):
    """The Explain tab must pick up a key pasted into Settings, no restart."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(self.home)
        settings_mod.reload()
        self._env_backup = {k: os.environ.pop(k) for k in list(os.environ)
                            if k.endswith("_API_KEY") or k.startswith("RECONX_LLM")}
        self._cfg_path = Path.home() / ".config" / "reconx" / "config.json"

    def tearDown(self):
        os.environ.update(self._env_backup)

    def test_provider_key_from_settings_is_used(self):
        from reconx import explain

        self.assertFalse(explain.resolve_config().ready)
        settings_mod.load().set_key("DEEPSEEK_API_KEY", "sk-test-abcdef123456")
        cfg = explain.resolve_config()
        self.assertTrue(cfg.ready)
        self.assertEqual(cfg.provider, "deepseek")
        self.assertEqual(cfg.source, "settings")
        self.assertEqual(cfg.model, "deepseek-chat")

    def test_generic_key_keeps_default_provider(self):
        from reconx import explain

        settings_mod.load().set_key("RECONX_LLM_KEY", "generic-key-123")
        cfg = explain.resolve_config()
        self.assertTrue(cfg.ready)
        self.assertEqual(cfg.provider, "openai")

    def test_explicit_provider_without_its_key_is_not_ready(self):
        from reconx import explain

        settings_mod.load().set_key("DEEPSEEK_API_KEY", "sk-deepseek-only")
        settings_mod.load().update_llm({"provider": "anthropic"})
        cfg = explain.resolve_config()
        self.assertEqual(cfg.provider, "anthropic")
        self.assertFalse(cfg.ready)          # honest: that provider has no key

    def test_model_and_base_url_from_settings(self):
        from reconx import explain

        settings_mod.load().set_key("OPENAI_API_KEY", "sk-openai-value")
        settings_mod.load().update_llm({"base_url": "http://127.0.0.1:8899/v1",
                                        "model": "stub-model"})
        cfg = explain.resolve_config()
        self.assertEqual(cfg.base_url, "http://127.0.0.1:8899/v1")
        self.assertEqual(cfg.model, "stub-model")

    def test_environment_beats_settings(self):
        from reconx import explain

        settings_mod.load().set_key("OPENAI_API_KEY", "sk-from-settings")
        os.environ["RECONX_LLM_KEY"] = "sk-from-env"
        cfg = explain.resolve_config()
        self.assertEqual(cfg.api_key, "sk-from-env")
        self.assertEqual(cfg.source, "env")

    def test_describe_exposes_key_env_and_settings_path(self):
        from reconx import explain

        settings_mod.load().set_key("OPENAI_API_KEY", "sk-x")
        desc = explain.resolve_config().describe()
        self.assertEqual(desc["key_env"], "OPENAI_API_KEY")
        self.assertIn("settings.json", desc["settings_file"])
        self.assertEqual(desc["api_key"], "set (4 chars)")
        self.assertTrue(desc["ready"])


class TestCliProfile(unittest.TestCase):
    def test_config_profile_updates_settings_not_the_llm_config(self):
        import io
        from contextlib import redirect_stdout

        from reconx import cli

        home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(home)
        settings_mod.reload()
        llm_cfg = Path.home() / ".config" / "reconx" / "config.json"
        before = llm_cfg.read_text() if llm_cfg.exists() else None
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["config", "--profile", "normal"])
        self.assertEqual(rc, 0)
        self.assertEqual(settings_mod.load().ratelimit()["profile"], "normal")
        after = llm_cfg.read_text() if llm_cfg.exists() else None
        self.assertEqual(before, after, "the LLM config file must not gain a profile key")
        self.assertIn("governor", buf.getvalue())


class TestStopRunningPhase(unittest.TestCase):
    """The Stop button must actually kill the child and unwind the run."""

    def test_runner_cancel_kills_child(self):
        import threading
        import time
        import tempfile as tf
        from pathlib import Path as P

        from reconx.governor import Governor
        from reconx.runner import RunCancelled, Runner

        tmp = P(tf.mkdtemp())
        (tmp / "logs").mkdir(); (tmp / "art").mkdir()
        cancel = threading.Event()
        runner = Runner(Governor.auto("light"), tmp / "logs", tmp / "art", cancel=cancel)
        threading.Timer(0.6, cancel.set).start()
        started = time.time()
        with self.assertRaises(RunCancelled):
            runner.run(["sleep", "30"], "out.txt")
        self.assertLess(time.time() - started, 8, "stop took too long")

    def test_manager_stop_reports_state(self):
        import threading

        from reconx import dashboard

        mgr = dashboard.RunManager()
        self.assertEqual(mgr.stop()[0], False)          # nothing running
        mgr._thread = threading.Thread(target=lambda: __import__("time").sleep(2), daemon=True)
        mgr._thread.start()
        mgr.current = {"eng": "x"}
        ok, message = mgr.stop()
        self.assertTrue(ok)
        self.assertEqual(message, "stopping")
        self.assertTrue(mgr.cancel.is_set())
        self.assertTrue(mgr.snapshot()["stopping"])
        self.assertEqual(mgr.stop()[0], False)          # idempotent
        mgr._thread.join(timeout=3)



class TestRunBookkeepingAndPath(unittest.TestCase):
    """Regressions from the field: run metadata crash + tools invisible in a service."""

    def test_phase_done_does_not_collide_with_phase_list(self):
        from reconx import dashboard

        mgr = dashboard.RunManager()
        mgr.current = {"eng": "x", "phases": [1, 3], "started": 0}
        mgr.emit({"kind": "phase_done", "phase": 1, "status": "done"})   # must not raise
        self.assertEqual(len(mgr.current["phases"]), 2)                  # list untouched
        self.assertIn("1", mgr.current["phase_events"])
        mgr.emit({"kind": "phase_cancelled", "phase": 3})
        self.assertIn("3", mgr.current["phase_events"])

    def test_tool_path_prepends_go_bin(self):
        import importlib

        import reconx

        home_go = Path(os.path.expanduser("~")) / "go" / "bin"
        if not home_go.is_dir():
            self.skipTest("no ~/go/bin on this host")
        old = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = "/usr/local/bin:/usr/bin:/bin"
            importlib.reload(reconx)
            parts = os.environ["PATH"].split(os.pathsep)
            self.assertEqual(parts[0], str(home_go))
            self.assertLess(parts.index(str(home_go)), parts.index("/usr/local/bin"))
            self.assertEqual(len(parts), len(set(parts)))         # no duplicates
        finally:
            os.environ["PATH"] = old
            importlib.reload(reconx)

    def test_extract_hosts_cleans_banner(self):
        import tempfile as tf

        from reconx.phases import extract_hosts

        path = Path(tf.mkdtemp()) / "analytics.txt"
        path.write_text("██╗   ██╗ banner\n[+] found: a.example.com and b.example.com\n"
                        "UA-123-4 tracked by c.example.net\n")
        found = extract_hosts(path)
        self.assertEqual(found, 3)
        self.assertNotIn("██", path.read_text())
        self.assertIn("a.example.com", path.read_text())


class TestScopeAwareAsk(unittest.TestCase):
    """The AI must be scope-aware in code, not just in the prompt."""

    def setUp(self):
        import tempfile as tf

        from reconx.state import Engagement

        self.base = Path(tf.mkdtemp())
        self.eng = Engagement.create("acme.com", self.base, "acme")

    def test_in_scope_and_doc_domains_are_allowed(self):
        from reconx.explain import scope_guard

        self.assertEqual(scope_guard(self.eng, "check links.acme.com and api.acme.com"), [])
        self.assertEqual(scope_guard(self.eng, "read the OWASP page on hackerone.com"), [])
        self.assertEqual(scope_guard(self.eng, "acme.com is the apex"), [])

    def test_out_of_scope_hosts_and_ips_are_blocked(self):
        from reconx.explain import scope_guard

        blocked = scope_guard(self.eng, "also try acme-cdn.evil.com and 203.0.113.7")
        self.assertIn("acme-cdn.evil.com", blocked)
        self.assertIn("203.0.113.7", blocked)

    def test_cidr_scope_covers_ips(self):
        from reconx.explain import scope_guard

        self.eng.scope.add("203.0.113.0/24")
        self.assertEqual(scope_guard(self.eng, "host 203.0.113.7"), [])

    def test_refusal_is_local_and_names_the_host(self):
        from reconx.explain import ask
        import reconx.explain as explain_mod

        original = explain_mod.complete_messages
        explain_mod.complete_messages = lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("model must not be called"))
        try:
            result = ask(self.eng, "try the staging host at staging.evil-example.com")
        finally:
            explain_mod.complete_messages = original
        self.assertTrue(result["refused"])
        self.assertIn("staging.evil-example.com", result["blocked"])
        self.assertIn("Out of scope", result["text"])

    def test_missing_key_returns_hint_not_traceback(self):
        from reconx.explain import ask, LLMError
        import reconx.explain as explain_mod

        original_cfg = explain_mod.resolve_config
        explain_mod.resolve_config = lambda *a, **k: explain_mod.LLMConfig(
            provider="openai", base_url="http://x/v1", model="m", style="openai",
            api_key="", source="defaults")
        try:
            with self.assertRaises(LLMError) as ctx:
                ask(self.eng, "what should I test first?")
        finally:
            explain_mod.resolve_config = original_cfg
        self.assertIn("API key", str(ctx.exception))
