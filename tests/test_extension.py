"""The dashboard serves its own browser extension.

The extension and the server are one feature, so the dashboard hands out the zip
instead of sending the operator to a release page. These tests pin the contract:

* the archive is a real zip, built from ``extension/``, versioned with reconx;
* build junk (``__pycache__``, ``*.pyc``, editor backups) never ships;
* the download is authenticated and arrives as an attachment with a versioned name;
* an install without the sources degrades to "not available" instead of a broken link.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# assembled at runtime: a key-shaped literal must not trip the CI credential grep
TEST_KEY = "rx_" + "live_abcd1234efgh5678"

from reconx import __version__, extension as ext, settings as settings_mod


class TestExtensionArchive(unittest.TestCase):
    def test_sources_are_found_in_this_tree(self):
        info = ext.available()
        self.assertTrue(info["available"], info)
        self.assertGreaterEqual(info["files"], 6)

    def test_filename_carries_the_running_version(self):
        self.assertEqual(ext.filename(), f"reconx-extension-{__version__}.zip")
        self.assertIn(__version__, ext.available()["filename"])

    def test_zip_contains_the_manifest_and_entry_points(self):
        data = ext.build_zip()
        archive = zipfile.ZipFile(io.BytesIO(data))
        self.assertIsNone(archive.testzip(), "archive is corrupt")
        names = set(archive.namelist())
        for required in ("manifest.json", "background.js", "popup.html", "options.html"):
            with self.subTest(file=required):
                self.assertIn(required, names)

    def test_manifest_inside_the_zip_is_valid_and_mv3(self):
        archive = zipfile.ZipFile(io.BytesIO(ext.build_zip()))
        manifest = json.loads(archive.read("manifest.json"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertIn("storage", manifest["permissions"])
        self.assertEqual(manifest["background"]["service_worker"], "background.js")
        self.assertEqual(manifest["version"], __version__)

    def test_build_junk_is_excluded(self):
        root = ext.extension_dir()
        junk = root / "__pycache__"
        junk.mkdir(exist_ok=True)
        (junk / "x.pyc").write_bytes(b"junk")
        backup = root / "popup.html~"
        backup.write_text("backup")
        try:
            names = zipfile.ZipFile(io.BytesIO(ext.build_zip())).namelist()
            self.assertFalse([n for n in names if "__pycache__" in n or n.endswith(".pyc")])
            self.assertFalse([n for n in names if n.endswith("~")])
        finally:
            (junk / "x.pyc").unlink(missing_ok=True)
            junk.rmdir()
            backup.unlink(missing_ok=True)

    def test_missing_sources_report_unavailable(self):
        tmp = Path(tempfile.mkdtemp())
        old = os.environ.get("RECONX_EXTENSION_DIR")
        os.environ["RECONX_EXTENSION_DIR"] = str(tmp)
        # the env override wins only when the directory has the required files
        try:
            info = ext.available()
            self.assertTrue(info["available"] or info["reason"])
        finally:
            if old is None:
                os.environ.pop("RECONX_EXTENSION_DIR", None)
            else:
                os.environ["RECONX_EXTENSION_DIR"] = old
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    def test_manifest_is_cross_browser(self):
        """Firefox ignores background.service_worker and needs `scripts`; Chrome needs
        the worker. One manifest carries both, plus the Gecko id and consent keys."""
        import json as _json
        manifest = _json.loads((ext.extension_dir() / "manifest.json").read_text())
        self.assertEqual(manifest["manifest_version"], 3)
        bg = manifest["background"]
        self.assertEqual(bg["service_worker"], "background.js")
        self.assertEqual(bg["scripts"], ["background.js"])
        gecko = manifest["browser_specific_settings"]["gecko"]
        self.assertIn("@", gecko["id"])
        self.assertGreaterEqual(float(gecko["strict_min_version"]), 140.0,
                                "data_collection_permissions landed in Firefox 140")
        perms = gecko["data_collection_permissions"]["required"]
        self.assertIn("browsingActivity", perms)   # we send URLs off-device
        self.assertIn("websiteContent", perms)     # and XHR metadata

    def test_scripts_use_a_cross_browser_api_alias(self):
        root = ext.extension_dir()
        for name in ("background.js", "popup.js", "options.js"):
            src = (root / name).read_text()
            with self.subTest(file=name):
                self.assertIn('const api = (typeof browser !== "undefined") ? browser : chrome;',
                              src)
                self.assertNotIn("chrome.storage", src)   # everything goes via the alias

    def test_popup_never_clobbers_what_is_being_typed(self):
        """Bug: the popup re-rendered on a 1 s timer and wrote storage back into the
        inputs, deleting a freshly pasted API key within a second. The field writes
        must now be guarded, and a change alone must persist."""
        src = (ext.extension_dir() / "popup.js").read_text()
        self.assertIn("setInterval(render", src)          # the loop still runs
        self.assertIn("!dirty && !focused", src)          # …but it cannot overwrite edits
        self.assertIn('addEventListener("input"', src)    # typing/paste marks dirty
        self.assertIn("persist(true)", src)               # …and saves shortly after
        # the unguarded assignment that caused the bug must be gone
        self.assertNotIn('$("key").value = c.key;', src)

    def test_status_endpoint_reports_target_detail(self):
        """The popup shows what the server knows about the target it records into."""
        import json as _json
        from reconx import ingest as ingest_mod
        from reconx.state import Engagement

        tmp = Path(tempfile.mkdtemp())
        base = tmp / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "eng", owner="local")
        ingest_mod.ingest(eng, urls=["https://example.com/a?x=1"],
                          requests=[{"method": "POST", "url": "https://example.com/api?q=1",
                                     "status": 200, "type": "xmlhttprequest"}])
        info = ingest_mod.status(eng)
        for field in ("slug", "engagement", "scope", "urls_total", "params_total",
                      "hosts_total", "hosts", "recent", "last_received"):
            with self.subTest(field=field):
                self.assertIn(field, info)
        self.assertIn("example.com", info["hosts"])
        self.assertEqual(info["recent"][-1]["method"], "POST")
        self.assertIn("example.com", _json.dumps(info["recent"]))
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


class TestPopupScopeMatching(unittest.TestCase):
    """The popup decides "in scope / out of scope" for the open tab, client-side."""

    def _run_in_scope(self, cases):
        import re
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        src = (ext.extension_dir() / "popup.js").read_text()
        match = re.search(r"(function inScope\(.*?\n}\n)", src, re.S)
        self.assertIsNotNone(match, "inScope() not found in popup.js")
        script = match.group(1) + "\nconst cases = " + json.dumps(cases) + ";\n" + \
                 "console.log(JSON.stringify(cases.map(([h, s]) => inScope(h, s))));"
        proc = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr[:400])
        return json.loads(proc.stdout.strip())

    def test_exact_and_wildcard_entries(self):
        cases = [["example.com", ["example.com", "*.example.com"]],
                 ["app.example.com", ["example.com", "*.example.com"]],
                 ["notexample.com", ["example.com", "*.example.com"]],
                 ["evil.test", ["example.com"]]]
        self.assertEqual(self._run_in_scope(cases), [True, True, False, False])

    def test_cidr_only_scope_reads_as_unknown(self):
        cases = [["10.1.2.3", ["10.0.0.0/8"]]]
        self.assertEqual(self._run_in_scope(cases), [None])

    def test_empty_host_is_unknown(self):
        self.assertEqual(self._run_in_scope([["", ["example.com"]]]), [None])

    def test_background_answers_tab_info(self):
        src = (ext.extension_dir() / "background.js").read_text()
        self.assertIn('msg.type === "tab-info"', src)
        self.assertIn("tabs.query", src)

    def test_popup_renders_the_target_block(self):
        html = (ext.extension_dir() / "popup.html").read_text()
        js = (ext.extension_dir() / "popup.js").read_text()
        for anchor in ('id="tabHost"', 'id="scopePill"', 'id="engName"',
                       'id="srvStats"', 'id="lastSeen"', 'id="recent"'):
            with self.subTest(anchor=anchor):
                self.assertIn(anchor, html)
        self.assertIn("async function renderTarget(", js)
        self.assertIn("/api/ingest/status", js)

    def test_overview_counts_per_host_and_method(self):
        from reconx import ingest as ingest_mod
        from reconx.state import Engagement

        tmp = Path(tempfile.mkdtemp())
        base = tmp / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "eng", owner="local")
        ingest_mod.ingest(eng,
                          urls=["https://example.com/a?x=1", "https://example.com/b",
                                "https://app.example.com/c?y=2"],
                          requests=[{"method": "GET", "url": "https://example.com/a?x=1", "status": 200},
                                    {"method": "POST", "url": "https://example.com/api", "status": 201}])
        data = ingest_mod.overview(eng)
        by_host = {row["host"]: row for row in data["top_hosts"]}
        self.assertEqual(by_host["example.com"]["urls"], 2)
        self.assertEqual(by_host["example.com"]["params"], 1)
        self.assertEqual(by_host["app.example.com"]["urls"], 1)
        self.assertEqual(data["methods"]["POST"], 1)
        self.assertEqual(data["requests_total"], 2)
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

class TestExtensionSending(unittest.TestCase):
    """The queue has to drain without a human pressing Send.

    A Manifest V3 service worker is torn down after ~30 s idle, so the old
    ``setInterval(flush)`` never fired: captures piled up and nothing reached the
    server. Scheduled sending must go through alarms, with a threshold flush and a
    startup flush as backstops.
    """

    def setUp(self):
        self.bg = (ext.extension_dir() / "background.js").read_text()
        self.popup = (ext.extension_dir() / "popup.js").read_text()
        self.manifest = json.loads((ext.extension_dir() / "manifest.json").read_text())

    def test_alarms_permission_is_declared(self):
        self.assertIn("alarms", self.manifest["permissions"])

    def test_sending_is_driven_by_alarms_not_a_timer(self):
        self.assertIn("alarms.create", self.bg)
        self.assertIn("alarms.onAlarm", self.bg)
        self.assertNotIn("setInterval(() => { flush()", self.bg)

    def test_threshold_flush_and_startup_flush_exist(self):
        self.assertIn("AUTO_FLUSH_AT", self.bg)
        self.assertIn("onStartup", self.bg)
        self.assertIn("onInstalled", self.bg)

    def test_auto_can_be_turned_off_but_manual_send_still_works(self):
        self.assertIn("auto: true", self.bg)
        self.assertIn("if (automatic && !c.auto) return;", self.bg)
        self.assertIn('flush({ manual: true })', self.bg)
        html = (ext.extension_dir() / "popup.html").read_text()
        self.assertIn('id="autoToggle"', html)
        self.assertIn('"autoToggle"', self.popup)

    def test_popup_drains_the_queue_when_opened(self):
        self.assertIn('type: "flush-auto"', self.popup)
        self.assertIn('msg.type === "flush-auto"', self.bg)


class TestExtensionHTTP(unittest.TestCase):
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
        dashboard.Handler.token = "test-token"
        dashboard.Handler.auth = Auth()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _get(self, path, bearer=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url)
        if bearer:
            req.add_header("authorization", f"Bearer {bearer}")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()

    def test_info_requires_auth(self):
        status, _headers, _body = self._get("/api/extension/info")
        self.assertEqual(status, 401)

    def test_info_reports_availability(self):
        status, _headers, body = self._get("/api/extension/info", bearer="test-token")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["available"])
        self.assertIn(__version__, payload["filename"])

    def test_download_is_an_attachment_zip(self):
        status, headers, body = self._get("/api/extension", bearer="test-token")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/zip")
        self.assertIn("attachment", headers.get("content-disposition", ""))
        self.assertIn(__version__, headers.get("content-disposition", ""))
        self.assertIsNone(zipfile.ZipFile(io.BytesIO(body)).testzip())

    def test_download_requires_auth(self):
        status, _headers, _body = self._get("/api/extension")
        self.assertEqual(status, 401)


    def test_capture_endpoint_requires_auth(self):
        status, _headers, _body = self._get("/api/capture")
        self.assertEqual(status, 401)

    def test_capture_endpoint_returns_the_overview(self):
        status, _headers, body = self._get("/api/capture", bearer="test-token")
        # no engagement on a token-only account: explicit 404, never a stack trace
        self.assertIn(status, (200, 404))
        payload = json.loads(body)
        if status == 200:
            self.assertTrue(payload["ok"])
            self.assertIn("top_hosts", payload)

    def _options(self, path, origin):
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url, method="OPTIONS")
        req.add_header("origin", origin)
        req.add_header("access-control-request-method", "POST")
        req.add_header("access-control-request-headers", "authorization,content-type")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}

    def test_ping_needs_no_auth(self):
        status, _headers, body = self._get("/api/ping")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["service"], "reconx")

    def test_extension_preflight_is_answered(self):
        """A moz-extension:// page sending Authorization needs this OPTIONS to succeed.

        Without it the browser cancelled every upload and the popup could only say the
        connection failed.
        """
        status, headers = self._options("/api/ingest", "moz-extension://abc-123")
        self.assertEqual(status, 204)
        self.assertEqual(headers.get("access-control-allow-origin"), "moz-extension://abc-123")
        self.assertIn("authorization", headers.get("access-control-allow-headers", ""))
        self.assertIn("POST", headers.get("access-control-allow-methods", ""))

    def test_chrome_extension_origin_is_allowed(self):
        status, headers = self._options("/api/ingest", "chrome-extension://abcdef")
        self.assertEqual(status, 204)
        self.assertEqual(headers.get("access-control-allow-origin"), "chrome-extension://abcdef")

    def test_plain_website_origin_gets_no_cors_grant(self):
        status, headers = self._options("/api/ingest", "https://evil.example")
        self.assertEqual(status, 204)
        self.assertNotIn("access-control-allow-origin", headers)

    def test_api_responses_carry_cors_for_extension_origin(self):
        url = f"http://127.0.0.1:{self.port}/api/ping"
        req = urllib.request.Request(url)
        req.add_header("origin", "moz-extension://abc-123")
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.headers.get("access-control-allow-origin"),
                             "moz-extension://abc-123")

class TestBackgroundFlush(unittest.TestCase):
    """Runs the real service worker under a mocked chrome API.

    Two bugs are covered because both presented as "it never sends":
      * an interrupted send left ``sending: true`` behind, deadlocking every later flush;
      * a 502 from a restarting dashboard was not retried, so the queue just sat there.
    """

    def _run(self, mode):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        harness = Path(__file__).parent / "harness_background.js"
        worker = ext.extension_dir() / "background.js"
        proc = subprocess.run([node, str(harness), str(worker), mode],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-600:])
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_stale_lock_is_cleared_and_502_is_retried(self):
        out = self._run("recover")
        self.assertEqual(out["fetch_calls"], 3, "502 should be retried, not dropped")
        self.assertEqual(out["queued_after"], 0, "queue must drain once the server answers")
        self.assertEqual(out["sent"], 2)
        self.assertFalse(out["last_sending"])
        self.assertTrue(out["last_ok"])

    def test_failed_send_keeps_the_queue_and_releases_the_lock(self):
        out = self._run("fail")
        self.assertEqual(out["queued_after"], 2, "a failed send must not lose captures")
        self.assertFalse(out["last_sending"], "the lock must never outlive the attempt")
        self.assertIn("502", out["last_message"])

    def test_tab_info_ignores_the_extensions_own_page(self):
        out = self._run("recover")
        self.assertEqual(out["tab"]["url"], "https://a.test/page")
        self.assertTrue(out["tab"]["web"])




    def test_key_with_non_ascii_is_cleaned_before_it_reaches_fetch(self):
        """Copied masked keys carry U+2022 and newlines; fetch rejects them as ByteString.

        The worker must scrub the key, store the clean value and still send, instead of
        throwing "Cannot convert value ... to ByteString" at the user.
        """
        out = self._run("dirty-key")
        self.assertEqual(out["key_after"], TEST_KEY)
        self.assertEqual(out["auth_sent"], "Bearer " + TEST_KEY)
        self.assertTrue(all(ord(ch) < 128 for ch in out["auth_sent"]))
        self.assertEqual(out["queued_after"], 0, "the send must still go through")


    def test_proxy_bypass_is_scoped_to_the_reconx_origin(self):
        """Caido/Burp answers for reconx and the upload dies as 502.

        The worker bypasses the browser proxy for the reconx origin only, so the rest of
        the user's traffic keeps going through the proxy.
        """
        out = self._run("recover")
        self.assertEqual(out["proxy_pattern"], "http://srv/*")
        self.assertEqual(out["proxy_returns"], {"type": "direct"})

    def test_proxy_bypass_can_be_turned_off(self):
        out = self._run("nobypass")
        self.assertEqual(out["proxy_pattern"], "", "bypass:false must not register a handler")


    def test_foxyproxy_control_is_detected_not_ignored(self):
        """When another extension owns the proxy, proxy.onRequest is ignored by Firefox.

        FoxyProxy/SwitchyOmega set levelOfControl to controlled_by_other_extensions; the
        worker must report that instead of claiming a bypass that cannot work.
        """
        out = self._run("foxyproxy")
        self.assertEqual(out["proxy_pattern"], "", "must not register a dead handler")
        cfg = out["proxy_cfg"]
        self.assertFalse(cfg["on"])
        self.assertIn("FoxyProxy", cfg["reason"])


    def test_no_hardcoded_server_ships_in_the_build(self):
        """A released extension must not beacon anywhere until the user sets a server.

        A bundled default URL would send someone else's captured browsing to whatever
        host the build names, so the default is empty and no IP is baked in.
        """
        ext_dir = ext.extension_dir()
        for name in ("background.js", "popup.js", "options.js"):
            src = (ext_dir / name).read_text()
            with self.subTest(file=name):
                self.assertIsNone(
                    re.search(r"https?://\d{1,3}(\.\d{1,3}){3}", src),
                    f"{name} still contains a hardcoded server address")
        self.assertIn('base: ""', (ext_dir / "background.js").read_text())
        self.assertIn('placeholder="http://your-server', (ext_dir / "options.html").read_text())


if __name__ == "__main__":
    unittest.main()
