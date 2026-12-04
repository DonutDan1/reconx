"""Attack tools run independently of each other.

Every catalogue tool gets its own invocation path: one tool, one artifact, no shared
queue and no ordering requirement. ``phases.run_attack_tool`` is the single entry
point, and phase 14 calls the same helper — so "run just this one" and "sweep every
class" can never drift apart.

These tests cover the refusal paths (unknown tool, unverified flags, not installed,
out-of-scope target) and one happy path against a stub binary, because those
refusals are what keep a click from becoming an unintended scan.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx import attacktools, phases as phases_mod, settings as settings_mod
from reconx.governor import Governor
from reconx.runner import Runner, write_lines
from reconx.scope import OutOfScope
from reconx.state import Engagement


def make_engagement(tmp: Path) -> Engagement:
    base = tmp / "engagements"
    base.mkdir(parents=True, exist_ok=True)
    return Engagement.create("example.com", base, "eng", owner="local")


def make_ctx(eng, *, dry_run=True, path_prepend: Path | None = None):
    gov = Governor.auto("light", 1)
    old_path = os.environ.get("PATH", "")
    if path_prepend:
        os.environ["PATH"] = f"{path_prepend}:{old_path}"
    runner = Runner(gov, eng.logs, eng.artifacts, dry_run=dry_run)
    ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=False, active=True,
                         inject=False, opts={})
    return ctx, old_path


class TestRunOneTool(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = make_engagement(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_unknown_tool_is_a_keyerror(self):
        ctx, old = make_ctx(self.eng)
        os.environ["PATH"] = old
        with self.assertRaises(KeyError):
            phases_mod.run_attack_tool(ctx, "not-a-tool")

    def test_tool_without_a_verified_recipe_is_refused(self):
        manual = [k for k, t in attacktools.TOOLS.items() if not t.runnable]
        self.assertTrue(manual, "catalogue has no manual tool to test the refusal path")
        ctx, old = make_ctx(self.eng)
        os.environ["PATH"] = old
        with self.assertRaises(ValueError) as caught:
            phases_mod.run_attack_tool(ctx, manual[0])
        self.assertIn("by hand", str(caught.exception))

    def test_uninstalled_binary_is_refused(self):
        original = phases_mod.registry.available
        phases_mod.registry.available = lambda name: False
        try:
            ctx, old = make_ctx(self.eng)
            os.environ["PATH"] = old
            with self.assertRaises(RuntimeError):
                phases_mod.run_attack_tool(ctx, "dalfox")
        finally:
            phases_mod.registry.available = original

    def test_out_of_scope_target_is_refused_before_running(self):
        ctx, old = make_ctx(self.eng)
        os.environ["PATH"] = old
        try:
            with self.assertRaises(OutOfScope):
                phases_mod.run_attack_tool(ctx, "dalfox", target="https://evil.test/?q=1")
        finally:
            os.environ["PATH"] = old

    def test_no_endpoints_reports_instead_of_erroring(self):
        ctx, old = make_ctx(self.eng)
        try:
            result = phases_mod.run_attack_tool(ctx, "dalfox")
        finally:
            os.environ["PATH"] = old
        self.assertEqual(result["count"], 0)
        self.assertTrue(any("phase 7" in note for note in result["notes"]))

    def test_single_target_runs_and_writes_its_own_artifact(self):
        write_lines(self.eng.artifact("urls_all.txt"), ["https://example.com/a?x=1"])
        fakebin = self.tmp / "bin"
        fakebin.mkdir()
        stub = fakebin / "dalfox"
        stub.write_text("#!/bin/sh\necho 'POC https://example.com/a?x=1'\n")
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

        # a real run (dry-run would not execute the stub), against a harmless stub shell script
        ctx, old = make_ctx(self.eng, dry_run=False, path_prepend=fakebin)
        try:
            result = phases_mod.run_attack_tool(ctx, "dalfox", target="https://example.com/a?x=1")
        finally:
            os.environ["PATH"] = old
        self.assertEqual(result["tools"], ["dalfox"])
        self.assertEqual(result["artifacts"], ["attack_xss_dalfox.txt"])
        self.assertTrue(self.eng.artifact("attack_xss_dalfox.txt").exists())

    def test_phase14_uses_the_same_helper(self):
        """A sweep is a loop over the single-tool path, not a second implementation."""
        source = Path(phases_mod.__file__).read_text()
        phase14 = source[source.index("def phase14_attack("):]
        self.assertIn("_run_tool(", phase14)
        single = source[source.index("def run_attack_tool("):source.index("def phase14_attack(")]
        self.assertIn("_run_tool(", single)


class TestAttackAPI(unittest.TestCase):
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
        dashboard.Handler.token = "tok"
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

    def _req(self, path, method="GET", body=None, csrf=None, bearer=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        if TestAttackAPI.cookie and not bearer:
            req.add_header("cookie", TestAttackAPI.cookie)
        if csrf:
            req.add_header("x-reconx-csrf", csrf)
        if bearer:
            req.add_header("authorization", f"Bearer {bearer}")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                for header, value in resp.getheaders():
                    if header.lower() == "set-cookie" and "reconx_session=" in value:
                        TestAttackAPI.cookie = value.split(";")[0]
                payload = json.loads(resp.read() or b"{}")
                if payload.get("csrf"):
                    TestAttackAPI.csrf = payload["csrf"]
                return resp.status, payload
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"raw": raw[:200].decode("utf-8", "replace")}

    def test_01_setup(self):
        status, body = self._req("/api/register", "POST",
                                 {"username": "admin", "password": "correct horse battery"})
        self.assertEqual(status, 200, body)
        TestAttackAPI.csrf = body["csrf"]
        status, body = self._req("/api/engagement", "POST", {"domain": "example.com"}, csrf=self.csrf)
        self.assertEqual(status, 200, body)

    def test_02_unknown_tool_is_refused(self):
        status, body = self._req("/api/attack/run", "POST",
                                 {"tool": "not-a-tool"}, csrf=self.csrf)
        self.assertEqual(status, 409, body)
        self.assertFalse(body["ok"])

    def test_03_unverified_flags_are_refused(self):
        manual = [k for k, t in attacktools.TOOLS.items() if not t.runnable]
        self.assertTrue(manual)
        status, body = self._req("/api/attack/run", "POST",
                                 {"tool": manual[0]}, csrf=self.csrf)
        self.assertEqual(status, 409, body)
        self.assertIn("by hand", body["message"])

    def test_04_out_of_scope_target_never_starts(self):
        status, body = self._req("/api/attack/run", "POST",
                                 {"tool": "dalfox", "target": "https://evil.test/?q=1"},
                                 csrf=self.csrf)
        self.assertEqual(status, 400, body)
        self.assertFalse(body["ok"])

    def test_05_csrf_is_required_for_a_session(self):
        status, body = self._req("/api/attack/run", "POST", {"tool": "dalfox"})
        self.assertEqual(status, 403, body)

    def test_06_unknown_engagement_is_404(self):
        status, body = self._req("/api/attack/run", "POST",
                                 {"tool": "dalfox", "eng": "someone-else"}, csrf=self.csrf)
        self.assertEqual(status, 404, body)



class TestTemplateAndCounting(unittest.TestCase):
    """Two field bugs found by running the tools for real, not in theory."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = make_engagement(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_host_placeholder_is_substituted_for_host_only_tools(self):
        """snallygaster refuses a URL: "Please run snallygaster with a hostname"."""
        self.assertEqual(attacktools.TOOLS["snallygaster"].recipe,
                         ("snallygaster", "{host}"))
        fakebin = self.tmp / "bin"
        fakebin.mkdir()
        stub = fakebin / "snallygaster"
        stub.write_text("#!/bin/sh\necho \"arg=$1\"\n")
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
        ctx, old = make_ctx(self.eng, dry_run=False, path_prepend=fakebin)
        try:
            result = phases_mod.run_attack_tool(ctx, "snallygaster",
                                                target="https://example.com/a/b?q=1")
        finally:
            os.environ["PATH"] = old
        body = self.eng.artifact(result["artifacts"][0]).read_text()
        self.assertIn("arg=example.com", body)

    def test_tool_errors_are_not_counted_as_findings(self):
        path = self.eng.artifact("noise.txt")
        path.write_text('ERROR: Please run snallygaster with a hostname, not a URL.\n'
                        'Traceback (most recent call last):\n'
                        'usage: tool [-h]\n'
                        'https://example.com/.git/config 200\n')
        self.assertEqual(phases_mod._count_findings(path, ()), 1)

    def test_marker_tools_ignore_their_banner(self):
        path = self.eng.artifact("sqlmap.txt")
        path.write_text('       ___\n      __H__\n ___ ___[)]_____ ___ ___  {1.10.11#pip}\n'
                        'Parameter: q (GET)\n')
        markers = attacktools.TOOLS["sqlmap"].markers
        self.assertEqual(phases_mod._count_findings(path, markers), 1)

if __name__ == "__main__":
    unittest.main()
