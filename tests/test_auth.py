"""Auth + scope tests: accounts, sessions, CSRF, wildcard/subdomain scope.

Runs offline against an in-process HTTP server with an isolated RECONX_HOME.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx.auth import Auth, AuthError, parse_cookie
from reconx import phases as phases_mod
from reconx.scope import Scope


class TestAuthStore(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(self.home)
        os.environ.pop("RECONX_INVITE_CODE", None)
        self.auth = Auth()

    def tearDown(self):
        os.environ.pop("RECONX_INVITE_CODE", None)

    def test_first_user_is_admin_and_open(self):
        self.assertTrue(self.auth.settings()["bootstrap"])
        user = self.auth.register("Alice", "correct horse battery", "d@example.com")
        self.assertEqual(user.username, "alice")
        self.assertEqual(user.role, "admin")
        self.assertFalse(self.auth.settings()["bootstrap"])

    def test_validation(self):
        with self.assertRaises(AuthError):
            self.auth.register("ab", "correct horse battery")
        with self.assertRaises(AuthError):
            self.auth.register("bad name", "correct horse battery")
        with self.assertRaises(AuthError):
            self.auth.register("okname", "short")
        self.auth.register("okname", "longenoughpass")

    def test_second_user_needs_invite_or_open_flag(self):
        self.auth.register("admin", "correct horse battery")
        with self.assertRaises(AuthError):
            self.auth.register("second", "another good password")
        os.environ["RECONX_INVITE_CODE"] = "s3cret-invite"
        with self.assertRaises(AuthError):
            self.auth.register("second", "another good password", invite="wrong")
        user = self.auth.register("second", "another good password", invite="s3cret-invite")
        self.assertEqual(user.role, "user")
        self.auth.set_open_registration(True)
        user2 = self.auth.register("third", "another good password")
        self.assertEqual(user2.role, "user")

    def test_verify_and_throttle(self):
        self.auth.register("alice", "correct horse battery")
        with self.assertRaises(AuthError):
            self.auth.verify("alice", "wrong password!!")
        with self.assertRaises(AuthError):
            self.auth.verify("nobody", "whatever long")
        good = self.auth.verify("alice", "correct horse battery")
        self.assertEqual(good.username, "alice")
        for _ in range(10):
            try:
                self.auth.verify("alice", "nope nope nope")
            except AuthError:
                pass
        with self.assertRaises(AuthError) as ctx:
            self.auth.verify("alice", "correct horse battery")
        self.assertIn("too many", str(ctx.exception))

    def test_sessions_and_expiry(self):
        user = self.auth.register("bob", "correct horse battery")
        token, csrf = self.auth.start_session(user, "127.0.0.1")
        self.assertTrue(csrf)
        self.assertEqual(self.auth.user_for_token(token).username, "bob")
        self.auth._sessions[token]["expires"] = time.time() - 1
        self.assertIsNone(self.auth.session(token))
        self.assertIsNone(self.auth.user_for_token(token))

    def test_logout_revokes(self):
        user = self.auth.register("carol", "correct horse battery")
        token, _ = self.auth.start_session(user)
        self.auth.end_session(token)
        self.assertIsNone(self.auth.user_for_token(token))

    def test_password_change(self):
        user = self.auth.register("dave", "correct horse battery")
        with self.assertRaises(AuthError):
            self.auth.change_password("dave", "wrong", "new long password")
        self.auth.change_password("dave", "correct horse battery", "brand new password")
        self.assertEqual(self.auth.verify("dave", "brand new password").username, "dave")

    def test_password_never_stored_in_plaintext(self):
        self.auth.register("erin", "correct horse battery")
        blob = (self.auth.users_path).read_text()
        self.assertNotIn("correct horse battery", blob)
        self.assertIn("hash", blob)

    def test_audit_log_written(self):
        user = self.auth.register("frank", "correct horse battery")
        self.auth.start_session(user)
        self.auth.audit("run", "frank", "127.0.0.1", eng="demo")
        rows = [json.loads(l) for l in (self.auth.dir / "audit.jsonl").read_text().splitlines()]
        self.assertTrue(any(r["event"] == "run" for r in rows))

    def test_cookie_parse(self):
        self.assertEqual(parse_cookie("a=1; reconx_session=xyz; b=2", "reconx_session"), "xyz")
        self.assertIsNone(parse_cookie("a=1", "reconx_session"))
        self.assertIsNone(parse_cookie(None, "reconx_session"))


class TestClassifyScope(unittest.TestCase):
    def test_classification(self):
        from reconx.dashboard import classify_scope

        self.assertEqual(classify_scope("example.com"), ("wildcard", "example.com"))
        self.assertEqual(classify_scope("https://example.com/x"), ("wildcard", "example.com"))
        self.assertEqual(classify_scope("api.example.com"), ("subdomain", "api.example.com"))
        self.assertEqual(classify_scope("a.b.example.co.uk"), ("subdomain", "a.b.example.co.uk"))
        self.assertEqual(classify_scope("example.co.uk"), ("wildcard", "example.co.uk"))
        self.assertEqual(classify_scope("203.0.113.0/24"), ("cidr", "203.0.113.0/24"))

    def test_rejects_junk(self):
        from reconx.dashboard import classify_scope

        for bad in ("", "   ", "no-such-host-zz", "10.0.0", "not a domain",
                    "x" * 70 + ".com"):
            with self.assertRaises(ValueError, msg=bad):
                classify_scope(bad)
        # an address, an address with a port and localhost are legitimate scope entries
        self.assertEqual(classify_scope("10.0.0.5"), ("ip", "10.0.0.5"))
        self.assertEqual(classify_scope("2001:db8::1"), ("ip", "2001:db8::1"))
        self.assertEqual(classify_scope("127.0.0.1:8790"), ("ip", "127.0.0.1"))
        self.assertEqual(classify_scope("localhost"), ("subdomain", "localhost"))
        self.assertEqual(classify_scope("http://localhost:8790"), ("subdomain", "localhost"))

    def test_scope_wildcard_semantics(self):
        scope = Scope(["example.com", "*.example.com"])
        self.assertTrue(scope.allows("deep.api.example.com"))
        self.assertFalse(scope.allows("example.com.evil.net"))


class TestHTTPAuthFlow(unittest.TestCase):
    """End-to-end over HTTP: register → session → CSRF → scope edges."""

    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer

        from reconx import dashboard

        cls.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(cls.home)
        os.environ.pop("RECONX_INVITE_CODE", None)
        cls.base = cls.home / "engagements"
        cls.base.mkdir(parents=True)
        dashboard.Handler.base = cls.base
        dashboard.Handler.token = None          # exercise real sessions only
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

    # ------------------------------------------------------------------ helpers
    def _req(self, path, method="GET", body=None, csrf=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        if TestHTTPAuthFlow.cookie:
            req.add_header("cookie", TestHTTPAuthFlow.cookie)
        if csrf:
            req.add_header("x-reconx-csrf", csrf)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                for header, value in resp.getheaders():
                    if header.lower() == "set-cookie" and "reconx_session=" in value:
                        TestHTTPAuthFlow.cookie = value.split(";")[0]
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            try:
                return exc.code, json.loads(payload or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"raw": payload[:200].decode("utf-8", "replace")}

    # -------------------------------------------------------------------- tests
    def test_01_unauthenticated_is_refused(self):
        status, body = self._req("/api/state")
        self.assertEqual(status, 401)
        self.assertIn("authentication", body["error"])

    def test_02_register_first_admin(self):
        status, body = self._req("/api/register", "POST",
                                 {"username": "operator", "password": "correct horse battery"})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["user"]["role"], "admin")
        self.assertTrue(body["csrf"])
        TestHTTPAuthFlow.csrf = body["csrf"]
        self.assertIn("reconx_session=", self.cookie)

    def test_03_session_works_without_token(self):
        status, body = self._req("/api/state")
        self.assertEqual(status, 200, body)
        self.assertEqual(len(body["phases"]), len(phases_mod.PHASES))

    def test_04_write_requires_csrf(self):
        status, body = self._req("/api/engagement", "POST", {"domain": "example.com"})
        self.assertEqual(status, 403)
        self.assertIn("CSRF", body["message"])

    def test_05_create_wildcard_engagement(self):
        status, body = self._req("/api/engagement", "POST", {"domain": "example.com"},
                                 csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["domain"], "example.com")
        self.assertIn("*.example.com", body["scope"])
        self.assertIn("example.com", body["scope"])

    def test_06_add_subdomain_and_cidr_scope(self):
        # a host already covered by the wildcard is reported, not duplicated
        status, body = self._req("/api/scope", "POST",
                                 {"eng": "example-com", "value": "api.example.com"},
                                 csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["added"], [])
        self.assertEqual(body["covered_by"], "*.example.com")

        # a sibling domain outside the wildcard is a real scope expansion
        status, body = self._req("/api/scope", "POST",
                                 {"eng": "example-com", "value": "api.partner-example.net"},
                                 csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 200, body)
        self.assertIn("api.partner-example.net", body["entries"])

        status, body = self._req("/api/scope", "POST",
                                 {"eng": "example-com", "value": "198.51.100.0/24"},
                                 csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 200, body)
        self.assertIn("198.51.100.0/24", body["entries"])

    def test_07_scope_rejects_junk(self):
        status, body = self._req("/api/scope", "POST",
                                 {"eng": "example-com", "value": "no-such-host-zz"},
                                 csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 400)

    def test_07b_scope_accepts_localhost_and_a_url(self):
        for value in ("localhost", "http://localhost:8790/"):
            status, body = self._req("/api/scope", "POST",
                                     {"eng": "example-com", "value": value},
                                     csrf=TestHTTPAuthFlow.csrf)
            self.assertEqual(status, 200, body)
            self.assertIn("localhost", body["entries"])

    def test_08_duplicate_scope_is_noop(self):
        status, body = self._req("/api/scope", "POST",
                                 {"eng": "example-com", "value": "api.partner-example.net"},
                                 csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 200)
        self.assertEqual(body["added"], [])

    def test_09_scope_remove_guard(self):
        status, body = self._req("/api/scope/remove", "POST",
                                 {"eng": "example-com", "entry": "not-in-scope.example"},
                                 csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 404)

    def test_10_me_and_settings(self):
        status, body = self._req("/api/me")
        self.assertEqual(status, 200)
        self.assertEqual(body["user"]["username"], "operator")
        self.assertTrue(body["csrf"])

    def test_11_logout_revokes_session(self):
        status, body = self._req("/api/logout", "POST", {}, csrf=TestHTTPAuthFlow.csrf)
        self.assertEqual(status, 200)
        old = TestHTTPAuthFlow.cookie
        TestHTTPAuthFlow.cookie = old          # cookie still sent, session gone server-side
        status, body = self._req("/api/state")
        self.assertEqual(status, 401)

    def test_12_login_again(self):
        TestHTTPAuthFlow.cookie = ""
        status, body = self._req("/api/login", "POST",
                                 {"username": "operator", "password": "correct horse battery"})
        self.assertEqual(status, 200, body)
        TestHTTPAuthFlow.csrf = body["csrf"]
        status, body = self._req("/api/state")
        self.assertEqual(status, 200)

    def test_13_bad_login(self):
        status, body = self._req("/api/login", "POST",
                                 {"username": "operator", "password": "wrong password here"})
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
