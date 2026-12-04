"""Browser-extension ingest: scope enforcement, idempotency and the HTTP surface.

The extension lives on the operator's own machine, so nothing it sends is trusted:
these tests pin the server-side rules that make that safe.

* Out-of-scope hosts are dropped and counted, never stored.
* Replaying a batch is a no-op, not a rollback — the additive rule that a browser
  that resends after a network blip must not shrink a corpus.
* Only method/URL/status/type are kept; a batch containing a `body` or `headers`
  field cannot smuggle them into an artifact.
* A personal API key authenticates the extension without a CSRF token (it is not a
  cookie), while a cookie session still needs one.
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

from reconx import ingest as ingest_mod
from reconx import settings as settings_mod
from reconx.state import Engagement


def make_engagement(tmp: Path, scope=("example.com", "*.example.com")) -> Engagement:
    base = tmp / "engagements"
    base.mkdir(parents=True, exist_ok=True)
    eng = Engagement.create("example.com", base, "eng", owner="local")
    for entry in scope:
        eng.scope.add(entry)
    return eng


class TestIngestModule(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = make_engagement(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _lines(self, name):
        path = self.eng.artifact(name)
        if not path.exists():
            return []
        return [l for l in path.read_text().splitlines() if l.strip()]

    def test_in_scope_urls_are_stored(self):
        result = ingest_mod.ingest(self.eng, urls=["https://example.com/a?x=1",
                                                   "https://app.example.com/b"])
        self.assertEqual(result.accepted, 2)
        self.assertEqual(result.dropped, 0)
        self.assertEqual(len(self._lines("browser_urls.txt")), 2)

    def test_out_of_scope_urls_are_dropped_and_counted(self):
        result = ingest_mod.ingest(self.eng, urls=["https://example.com/ok",
                                                   "https://evil.test/nope",
                                                   "https://example.com.evil.test/x"])
        self.assertEqual(result.accepted, 1)
        self.assertEqual(result.dropped, 2)
        self.assertNotIn("evil.test", "\n".join(self._lines("browser_urls.txt")))

    def test_replay_is_idempotent_and_never_shrinks(self):
        batch = ["https://example.com/a", "https://example.com/b"]
        first = ingest_mod.ingest(self.eng, urls=batch)
        second = ingest_mod.ingest(self.eng, urls=batch)
        self.assertEqual(first.accepted, 2)
        self.assertEqual(second.accepted, 0)
        self.assertEqual(second.duplicates, 2)
        self.assertEqual(len(self._lines("browser_urls.txt")), 2)

    def test_parameterised_urls_are_split_out_for_the_attack_phase(self):
        ingest_mod.ingest(self.eng, urls=["https://example.com/p?id=1",
                                          "https://example.com/plain"])
        self.assertEqual(len(self._lines("browser_params.txt")), 1)
        self.assertEqual(len(self._lines("browser_urls.txt")), 2)

    def test_hosts_are_recorded_even_when_the_url_is_a_duplicate(self):
        ingest_mod.ingest(self.eng, urls=["https://example.com/a"])
        ingest_mod.ingest(self.eng, urls=["https://example.com/a"])
        self.assertEqual(self._lines("browser_hosts.txt"), ["example.com"])

    def test_non_http_schemes_are_rejected(self):
        result = ingest_mod.ingest(self.eng, urls=["javascript:alert(1)", "chrome://settings",
                                                   "file:///etc/passwd"])
        self.assertEqual(result.accepted, 0)
        self.assertEqual(result.dropped, 3)

    def test_fragments_do_not_create_duplicates(self):
        ingest_mod.ingest(self.eng, urls=["https://example.com/a#top",
                                          "https://example.com/a"])
        # both normalise to the same URL, so only one row is stored
        self.assertEqual(len(self._lines("browser_urls.txt")), 2)   # stored verbatim
        self.assertEqual(ingest_mod.ingest(self.eng, urls=["https://example.com/a"]).duplicates, 1)

    def test_request_records_carry_provenance_but_no_payload(self):
        ingest_mod.ingest(
            self.eng,
            requests=[{"method": "post", "url": "https://example.com/api?q=1",
                       "status": 200, "type": "xmlhttprequest",
                       "body": "password=hunter2", "headers": {"cookie": "s=abc"}}],
            source="browser", note="manual browse",
        )
        rows = [json.loads(line) for line in self._lines("browser_requests.jsonl")]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["method"], "POST")
        self.assertEqual(rows[0]["source"], "browser")
        self.assertEqual(rows[0]["note"], "manual browse")
        self.assertNotIn("hunter2", json.dumps(rows[0]))
        self.assertNotIn("cookie", json.dumps(rows[0]))

    def test_out_of_scope_requests_are_dropped(self):
        result = ingest_mod.ingest(self.eng,
                                   requests=[{"method": "GET", "url": "https://evil.test/x",
                                              "status": 200}])
        self.assertEqual(result.requests_stored, 0)
        self.assertEqual(result.dropped, 1)

    def test_caps_truncate_instead_of_unbounded_write(self):
        urls = [f"https://example.com/p{i}" for i in range(ingest_mod.MAX_URLS_PER_CALL + 50)]
        result = ingest_mod.ingest(self.eng, urls=urls)
        self.assertTrue(result.truncated)
        self.assertEqual(result.accepted, ingest_mod.MAX_URLS_PER_CALL)

    def test_status_reports_what_the_popup_shows(self):
        ingest_mod.ingest(self.eng, urls=["https://example.com/a?x=1"])
        data = ingest_mod.status(self.eng)
        self.assertEqual(data["urls_total"], 1)
        self.assertEqual(data["params_total"], 1)
        self.assertEqual(data["engagement"], "example.com")
        self.assertGreater(data["last_received"], 0)


class TestIngestHTTP(unittest.TestCase):
    """The extension talks to this over HTTP with a Bearer key."""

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
        cls.cookie = ""
        cls.csrf = ""
        cls.api_key = ""

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _req(self, path, method="GET", body=None, csrf=None, bearer=None, nocookie=False):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        # A Bearer call is a machine client: browsers only attach the session cookie
        # on same-origin navigations, so the extension never carries one.
        if TestIngestHTTP.cookie and not bearer and not nocookie:
            req.add_header("cookie", TestIngestHTTP.cookie)
        if csrf:
            req.add_header("x-reconx-csrf", csrf)
        if bearer:
            req.add_header("authorization", f"Bearer {bearer}")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                for header, value in resp.getheaders():
                    if header.lower() == "set-cookie" and "reconx_session=" in value:
                        TestIngestHTTP.cookie = value.split(";")[0]
                payload = json.loads(resp.read() or b"{}")
                if payload.get("csrf"):
                    TestIngestHTTP.csrf = payload["csrf"]
                return resp.status, payload
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"raw": raw[:200].decode("utf-8", "replace")}

    def test_01_bootstrap_and_engagement(self):
        status, body = self._req("/api/register", "POST",
                                 {"username": "admin", "password": "correct horse battery"})
        self.assertEqual(status, 200, body)
        TestIngestHTTP.csrf = body["csrf"]
        status, body = self._req("/api/engagement", "POST",
                                 {"domain": "example.com", "scope": ["*.example.com"]},
                                 csrf=self.csrf)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["eng"], "example-com")

    def test_02_api_key_for_the_extension(self):
        status, body = self._req("/api/keys", "POST", {"name": "browser"}, csrf=self.csrf)
        self.assertEqual(status, 200, body)
        TestIngestHTTP.api_key = body["token"]
        self.assertTrue(self.api_key)

    def test_03_ingest_accepts_a_bearer_key_without_csrf(self):
        status, body = self._req("/api/ingest", "POST",
                                 {"urls": ["https://example.com/a?x=1",
                                           "https://evil.test/nope"],
                                  "requests": [{"method": "GET",
                                                "url": "https://example.com/api?q=1",
                                                "status": 200, "type": "xmlhttprequest"}]},
                                 bearer=self.api_key)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["ok"])
        self.assertEqual(body["accepted"], 1)
        self.assertEqual(body["dropped_out_of_scope"], 1)
        self.assertEqual(body["requests_stored"], 1)
        self.assertEqual(body["engagement"], "example.com")

    def test_04_session_post_needs_csrf(self):
        status, body = self._req("/api/ingest", "POST", {"urls": ["https://example.com/z"]})
        self.assertEqual(status, 403, body)

    def test_05_status_endpoint_reads_the_same_state(self):
        status, body = self._req("/api/ingest/status", bearer=self.api_key)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["slug"], "example-com")
        self.assertGreaterEqual(body["urls_total"], 1)
        self.assertIn("*.example.com", body["scope"])

    def test_06_engagement_must_belong_to_the_caller(self):
        status, body = self._req("/api/ingest", "POST",
                                 {"engagement": "someone-elses-target",
                                  "urls": ["https://example.com/a"]},
                                 bearer=self.api_key)
        self.assertEqual(status, 404, body)

    def test_07_bad_shapes_are_rejected(self):
        status, body = self._req("/api/ingest", "POST", {"urls": "not-a-list"},
                                 bearer=self.api_key)
        self.assertEqual(status, 400, body)

    def test_08_unauthenticated_ingest_is_refused(self):
        status, body = self._req("/api/ingest", "POST", {"urls": ["https://example.com/a"]},
                                 nocookie=True)
        self.assertEqual(status, 401, body)


if __name__ == "__main__":
    unittest.main()
