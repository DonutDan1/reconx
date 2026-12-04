"""The agent-skill export: generated content, install, and the HTTP surface."""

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

from reconx import skills as skills_mod


class TestRenderSkill(unittest.TestCase):
    def setUp(self):
        self.text = skills_mod.render_skill()

    def test_frontmatter_is_valid_yaml_with_required_keys(self):
        self.assertTrue(self.text.startswith("---\n"))
        head = self.text.split("---\n", 2)[1]
        self.assertIn("name: reconx", head)
        self.assertIn("description:", head)
        self.assertIn("version:", head)
        # Hermes caps descriptions at 100 chars
        desc = [line for line in head.splitlines() if line.startswith("description:")][0]
        self.assertLess(len(desc.split(":", 1)[1].strip()), 100, desc)

    def test_documents_every_phase_and_artifact(self):
        from reconx import phases

        for number, meta in phases.PHASES.items():
            self.assertIn(meta["name"], self.text, f"phase {number} missing")
        for artifact, _ in skills_mod.ARTIFACTS:
            self.assertIn(artifact, self.text)

    def test_states_the_scope_and_consent_rules(self):
        for phrase in ("Scope comes first", "Active phases need consent",
                       "Evidence is not a finding", "No secrets in output"):
            self.assertIn(phrase, self.text)

    def test_includes_the_current_version(self):
        from reconx import __version__

        self.assertIn(f"version: {__version__}", self.text)

    def test_tip_ids_are_listed(self):
        from reconx import tips as tips_mod

        for card in tips_mod.TIPS[:5]:
            self.assertIn(card.id, self.text)


class TestInstall(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.skills = self.root / "skills"

    def test_status_before_install(self):
        state = skills_mod.status(self.skills)
        self.assertFalse(state["installed"])
        self.assertTrue(state["path"].endswith("reconx/SKILL.md"))

    def test_install_writes_readable_file(self):
        result = skills_mod.install(self.skills)
        self.assertTrue(result["written"])
        self.assertTrue(result["created"])
        path = Path(result["path"])
        self.assertTrue(path.is_file())
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o644")
        self.assertEqual(path.read_text(encoding="utf-8"), skills_mod.render_skill())

    def test_second_install_is_idempotent(self):
        skills_mod.install(self.skills)
        second = skills_mod.install(self.skills)
        self.assertTrue(second["written"])
        self.assertFalse(second["created"])
        self.assertFalse(second["changed"])
        self.assertTrue(skills_mod.status(self.skills)["current"])

    def test_force_false_leaves_existing_file(self):
        skills_mod.install(self.skills)
        path = self.skills / "reconx" / "SKILL.md"
        path.write_text("stale content", encoding="utf-8")
        result = skills_mod.install(self.skills, force=False)
        self.assertFalse(result["written"])
        self.assertTrue(result["changed"])
        self.assertEqual(path.read_text(encoding="utf-8"), "stale content")
        self.assertFalse(skills_mod.status(self.skills)["current"])

    def test_env_dir_override(self):
        old = os.environ.get("RECONX_SKILLS_DIR")
        try:
            os.environ["RECONX_SKILLS_DIR"] = str(self.skills)
            self.assertEqual(skills_mod.default_dir(), self.skills)
        finally:
            if old is None:
                os.environ.pop("RECONX_SKILLS_DIR", None)
            else:
                os.environ["RECONX_SKILLS_DIR"] = old


class TestSkillHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer

        from reconx import dashboard
        from reconx.auth import Auth

        cls.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(cls.home)
        cls.base = cls.home / "engagements"
        cls.base.mkdir(parents=True)
        cls.skills = cls.home / "skills"
        dashboard.Handler.base = cls.base
        dashboard.Handler.token = None
        dashboard.Handler.auth = Auth()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.cookie = ""
        cls.csrf = ""

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _req(self, path, method="GET", body=None, csrf=False):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        if TestSkillHTTP.cookie:
            req.add_header("cookie", TestSkillHTTP.cookie)
        if csrf and TestSkillHTTP.csrf:
            req.add_header("x-reconx-csrf", TestSkillHTTP.csrf)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                for header, value in resp.getheaders():
                    if header.lower() == "set-cookie" and "reconx_session=" in value:
                        TestSkillHTTP.cookie = value.split(";")[0]
                payload = json.loads(resp.read() or b"{}")
                if payload.get("csrf"):
                    TestSkillHTTP.csrf = payload["csrf"]
                return resp.status, payload
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read() or b"{}")
            except json.JSONDecodeError:
                return exc.code, {}

    def test_01_bootstrap(self):
        status, body = self._req("/api/register", "POST",
                                 {"username": "admin", "password": "correct horse battery"})
        self.assertEqual(status, 200, body)

    def test_02_status_is_public_to_accounts(self):
        status, body = self._req("/api/skill")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["name"], "reconx")
        self.assertIn("installed", body["status"])
        self.assertEqual(body["markdown"], "")      # not shipped unless asked

    def test_03_markdown_on_request(self):
        status, body = self._req("/api/skill?markdown=1")
        self.assertEqual(status, 200)
        self.assertIn("name: reconx", body["markdown"])

    def test_04_install_requires_csrf(self):
        status, body = self._req("/api/skill/install", "POST", {"dir": str(self.skills)})
        self.assertEqual(status, 403, body)

    def test_05_install_writes_to_the_requested_dir(self):
        status, body = self._req("/api/skill/install", "POST",
                                 {"dir": str(self.skills), "force": True}, csrf=True)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["written"])
        self.assertTrue((self.skills / "reconx" / "SKILL.md").is_file())
        self.assertTrue(body["status"]["installed"])
        self.assertTrue(body["status"]["current"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
