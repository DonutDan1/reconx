"""Offline tests: no network, no real tools required.

Run with:  python3 -m unittest discover -s tests -v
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

from reconx import engine, phases as phases_mod, registry, report as report_mod, wordlists
from reconx.governor import PROFILES, Governor
from reconx.runner import Runner, count_lines, dedupe_append, read_lines, tree_rss_bytes, write_lines
from reconx.scope import OutOfScope, Scope, normalise, root_domain
from reconx.state import Engagement

AWS_KEY = "AKIAI" + "OSFODNN7EXAMPLE"  # doc-example AWS key



class TestScope(unittest.TestCase):
    def test_normalise(self):
        self.assertEqual(normalise("https://Example.COM:8443/x?y=1"), "example.com")
        self.assertEqual(normalise("example.com."), "example.com")
        self.assertEqual(normalise("[::1]:8080"), "::1")

    def test_domain_scope_allows_subdomains_only(self):
        scope = Scope.from_domain("example.com")
        self.assertTrue(scope.allows("example.com"))
        self.assertTrue(scope.allows("api.example.com"))
        self.assertTrue(scope.allows("deep.api.example.com"))
        self.assertFalse(scope.allows("notexample.com"))
        self.assertFalse(scope.allows("example.com.evil.net"))

    def test_require_raises(self):
        scope = Scope.from_domain("example.com")
        with self.assertRaises(OutOfScope):
            scope.require("evil.com")

    def test_cidr(self):
        scope = Scope(["10.0.0.0/24"])
        self.assertTrue(scope.allows("10.0.0.7"))
        self.assertFalse(scope.allows("10.0.1.7"))

    def test_filter_dedupes(self):
        scope = Scope.from_domain("example.com")
        keep, dropped = scope.filter_hosts(["a.example.com", "a.example.com", "x.org", ""])
        self.assertEqual(keep, ["a.example.com"])
        self.assertEqual(dropped, 2)

    def test_root_domain(self):
        self.assertEqual(root_domain("api.example.com"), "example.com")
        self.assertEqual(root_domain("a.b.example.co.uk"), "example.co.uk")


class TestGovernor(unittest.TestCase):
    def test_auto_picks_light_on_small_box(self):
        gov = Governor.auto("auto")
        self.assertIn(gov.profile.name, PROFILES)
        self.assertGreaterEqual(gov.jobs, 1)
        self.assertLessEqual(gov.jobs, max(1, gov.cores * 2))

    def test_jobs_capped(self):
        gov = Governor.auto("aggressive", jobs=999)
        self.assertLessEqual(gov.jobs, max(1, gov.cores * 2))

    def test_rss_capped_below_quarter_mem(self):
        gov = Governor.auto("aggressive")
        self.assertLessEqual(gov.profile.max_rss_mb, max(512, gov.mem_mb // 4))

    def test_wrap_adds_nice_when_available(self):
        gov = Governor.auto("light")
        wrapped = gov.wrap(["true"])
        self.assertTrue(wrapped[-1] == "true")
        self.assertGreaterEqual(len(wrapped), 1)

    def test_describe_is_json_safe(self):
        json.dumps(Governor.auto("normal").describe())


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.gov = Governor.auto("light")

    def test_dedupe_append(self):
        src = self.tmp / "src.txt"
        dst = self.tmp / "dst.txt"
        write_lines(src, ["a", "b", "a"])
        add1 = dedupe_append(src, dst)
        add2 = dedupe_append(src, dst)
        self.assertEqual(add1, 2)
        self.assertEqual(add2, 0)
        self.assertEqual(read_lines(dst), ["a", "b"])

    def test_run_captures_stdout_and_counts(self):
        runner = Runner(self.gov, self.tmp / "logs", self.tmp / "art")
        res = runner.run(["printf", "one\ntwo\n"], "out.txt")
        self.assertTrue(res.ok)
        self.assertEqual(res.lines, 2)
        self.assertEqual(count_lines(self.tmp / "art" / "out.txt"), 2)

    def test_missing_binary_is_skipped_not_raised(self):
        runner = Runner(self.gov, self.tmp / "logs", self.tmp / "art")
        res = runner.run(["definitely-not-a-real-binary-xyz"], "x.txt")
        self.assertFalse(res.ok)
        self.assertIn("not installed", res.skipped)

    def test_dry_run_writes_nothing(self):
        runner = Runner(self.gov, self.tmp / "logs", self.tmp / "art", dry_run=True)
        res = runner.run(["printf", "data\n"], "dry.txt")
        self.assertEqual(res.skipped, "dry-run")
        self.assertFalse((self.tmp / "art" / "dry.txt").exists())

    def test_timeout_kills_child(self):
        runner = Runner(self.gov, self.tmp / "logs", self.tmp / "art")
        res = runner.run(["sleep", "30"], None, timeout=1)
        self.assertTrue(res.timed_out)
        self.assertLess(res.seconds, 20)

    def test_tree_rss_of_self_is_positive(self):
        self.assertGreater(tree_rss_bytes(os.getpid()), 0)

    def test_write_lines_strips_blanks(self):
        path = self.tmp / "w.txt"
        self.assertEqual(write_lines(path, ["a", "", "  b  "]), 2)


class TestRegistry(unittest.TestCase):
    def test_inventory_has_no_duplicate_keys(self):
        inv = registry.inventory()
        keys = [t["key"] for t in inv]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertGreater(len(keys), 50)

    def test_plan_install_debian_and_arch_differ(self):
        missing = [t.key for t in registry.missing()]
        deb = registry.plan_install(missing, "debian")
        arch = registry.plan_install(missing, "arch")
        self.assertTrue(any(p["manager"] == "debian" for p in deb) or deb)
        for entry in arch:
            if entry["manager"] == "arch":
                self.assertEqual(entry["argv"][0], "pacman")
            if entry["manager"] == "aur":
                self.assertTrue(entry["argv"][1] == "-S")

    def test_go_install_entries_are_argv_lists(self):
        for tool in registry.TOOLS:
            for manager, argv in tool.install.items():
                if manager in ("aur", "manual"):
                    continue
                self.assertIsInstance(argv, list)
                self.assertTrue(argv, f"{tool.key}:{manager} empty argv")

    def test_capability_covers_every_phase(self):
        cap = registry.capability_report()
        self.assertEqual(set(cap), set(range(1, 14)))


class TestState(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def test_create_load_find_list(self):
        eng = Engagement.create("example.com", self.base, "demo")
        self.assertTrue((eng.root / "meta.json").exists())
        loaded = Engagement.find(self.base, "demo")
        self.assertEqual(loaded.domain, "example.com")
        self.assertIn("*.example.com", loaded.scope.as_list())
        self.assertEqual([e["slug"] for e in Engagement.list_all(self.base)], ["demo"])

    def test_phase_status_roundtrip(self):
        eng = Engagement.create("example.com", self.base)
        eng.set_phase(1, "done", counts={"count": 5})
        again = Engagement.find(self.base, eng.name)
        self.assertEqual(again.phase_status(1), "done")
        self.assertEqual(again.meta["phases"]["1"]["counts"]["count"], 5)

    def test_counts_reads_artifacts(self):
        eng = Engagement.create("example.com", self.base)
        write_lines(eng.artifact("subs_all.txt"), ["a.example.com", "b.example.com"])
        self.assertEqual(eng.counts()["subs_all.txt"], 2)


class TestPhasesDry(unittest.TestCase):
    """Phase wiring: dry-run must reach every phase without touching the network."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.eng = Engagement.create("example.com", self.base)
        self.gov = Governor.auto("light")
        self.runner = Runner(self.gov, self.eng.logs, self.eng.artifacts, dry_run=True)
        self.ctx = phases_mod.Ctx(eng=self.eng, runner=self.runner, gov=self.gov,
                                  active=True)

    def test_every_phase_runs_dry(self):
        for number in sorted(phases_mod.PHASES):
            result = phases_mod.run_phase(self.ctx, number)
            self.assertEqual(result["status"], "done", f"phase {number}: {result}")

    def test_active_phase_skipped_without_flag(self):
        from reconx.runner import Runner as R

        real_runner = R(self.gov, self.eng.logs, self.eng.artifacts, dry_run=False)
        ctx = phases_mod.Ctx(eng=self.eng, runner=real_runner, gov=self.gov, active=False)
        result = phases_mod.run_phase(ctx, 9)
        self.assertEqual(result["status"], "skipped")

    def test_active_phase_planned_in_dry_run(self):
        # dry-run must show the plan for gated phases instead of skipping them
        self.assertEqual(phases_mod.run_phase(self.ctx, 9)["status"], "done")

    def test_resolve_phase_specs(self):
        self.assertEqual(engine.resolve_phases("passive", False, False), [1, 3, 4, 10])
        self.assertIn(5, engine.resolve_phases("recon", False, False))
        self.assertEqual(engine.resolve_phases("1-3", False, False), [1, 2, 3])
        with self.assertRaises(ValueError):
            engine.resolve_phases("99", False, False)


class TestWordlists(unittest.TestCase):
    def test_bundled_lists_resolve(self):
        for kind in ("dns", "web", "params", "perms"):
            path = wordlists.resolve(kind)
            self.assertIsNotNone(path, f"{kind} did not resolve")
            self.assertGreater(path.stat().st_size, 100)

    def test_report_shape(self):
        report = wordlists.report()
        self.assertEqual({r["kind"] for r in report}, {"dns", "web", "params", "perms"})


class TestDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer
        from reconx import dashboard

        cls.base = Path(tempfile.mkdtemp())
        cls.eng = Engagement.create("example.com", cls.base, "dash")
        write_lines(cls.eng.artifact("alive.txt"), ["https://example.com"])
        dashboard.Handler.base = cls.base
        dashboard.Handler.token = "testtoken"
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _get(self, path, token="testtoken"):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}")
        if token:
            req.add_header("x-reconx-token", token)
        return urllib.request.urlopen(req, timeout=5)

    def test_state_requires_token(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/api/state", token=None)
        self.assertEqual(ctx.exception.code, 401)

    def test_state_payload(self):
        payload = json.loads(self._get("/api/state").read())
        self.assertEqual(len(payload["phases"]), len(phases_mod.PHASES))
        self.assertEqual(payload["selected"], "dash")
        self.assertIn("gov", payload)

    def test_artifact_preview_and_traversal_guard(self):
        ok = json.loads(self._get("/api/artifact?eng=dash&name=alive.txt").read())
        self.assertIn("example.com", ok["preview"])
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/api/artifact?eng=dash&name=../../meta.json")
        self.assertIn(ctx.exception.code, (403, 404))

    def test_run_requires_allow_active(self):
        body = json.dumps({"eng": "dash", "phases": [9]}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/run", data=body,
                                     headers={"content-type": "application/json",
                                              "x-reconx-token": "testtoken"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 403)


class TestTips(unittest.TestCase):
    def test_cards_are_complete(self):
        from reconx import tips

        ids = [card.id for card in tips.TIPS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 20)
        for card in tips.TIPS:
            self.assertTrue(card.title and len(card.title) > 8, f"{card.id}.title")
            self.assertTrue(card.category, f"{card.id}.category")
            self.assertTrue(card.signal and len(card.signal) > 6, f"{card.id}.signal")
            for field in ("what", "why", "verify", "escalate", "fp"):
                value = getattr(card, field)
                self.assertTrue(value and len(value) > 20, f"{card.id}.{field} too thin")
        missing = [card.id for card in tips.TIPS if card.id not in tips.MATCHERS]
        self.assertEqual(missing, [], "every card needs matcher keywords")

    def test_find_by_id_and_keyword(self):
        from reconx import tips

        self.assertEqual([t.id for t in tips.find("takeover")][0], "takeover")
        self.assertIn("idor-candidate", [t.id for t in tips.find("access control")])

    def test_for_text_accuracy(self):
        from reconx import tips

        cases = {
            "CNAME help.example.com -> x.zendesk.com No such app": "takeover",
            "GET /.git/config 200 ref: refs/heads/main": "exposed-git",
            "/api/invoices/1042": "idor-candidate",
            "" + AWS_KEY + " in app.js": "js-secret",
            ":9200 elastic open": "open-ports",
            "bucket.s3.amazonaws.com/?list-type=2": "cloud-bucket",
            "graphql __schema types": "graphql",
        }
        for blob, expected in cases.items():
            got = [t.id for t in tips.for_text(blob)]
            self.assertTrue(got, f"no card for {blob!r}")
            self.assertEqual(got[0], expected, f"{blob!r} -> {got}")


class TestExplain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Stub(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                length = int(self.headers.get("content-length", "0") or 0)
                self.rfile.read(length)
                body = json.dumps({
                    "model": "stub",
                    "choices": [{"message": {"role": "assistant",
                                             "content": "## What this is\nstub explanation"}}],
                    "usage": {"total_tokens": 42},
                }).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        from reconx import explain

        self.explain = explain
        self.base = Path(tempfile.mkdtemp())
        self.eng = Engagement.create("example.com", self.base, "ex")
        write_lines(self.eng.artifact("takeover_candidates.txt"),
                    ["help.example.com -> zendesk.com unclaimed"])

    def test_config_without_key_is_not_ready(self):
        cfg = self.explain.resolve_config(provider="openai")
        cfg.api_key = ""
        self.assertFalse(cfg.ready)
        self.assertIn("reconx config --set-key", self.explain.missing_key_hint(cfg))

    def test_prompt_is_grounded_and_truncated(self):
        system, user = self.explain.build_prompt(
            self.eng, "Artifact takeover_candidates.txt", "x" * 20000)
        self.assertIn("Ground every claim", system)
        self.assertIn("not shown in the data", system)
        self.assertIn("takeover", user)
        self.assertIn("[sample truncated", user)
        self.assertLessEqual(len(user), self.explain.MAX_SAMPLE + 2000)

    def test_explain_without_key_returns_hint(self):
        result = self.explain.explain_artifact(self.eng, "takeover_candidates.txt")
        self.assertFalse(result.get("ready", True))
        self.assertIn("No LLM API key", result["hint"])
        self.assertEqual(result["cards"][0], "takeover")

    def test_explain_against_stub_and_cache(self):
        cfg = self.explain.resolve_config(provider="openai", model="stub",
                                          base_url=f"http://127.0.0.1:{self.port}/v1",
                                          api_key="test")
        saved = self.explain.resolve_config
        self.explain.resolve_config = lambda **kw: cfg
        try:
            first = self.explain.explain_finding(self.eng, "CNAME -> zendesk unclaimed")
            self.assertIn("stub explanation", first["text"])
            self.assertFalse(first["cached"])
            second = self.explain.explain_finding(self.eng, "CNAME -> zendesk unclaimed")
            self.assertTrue(second["cached"])
        finally:
            self.explain.resolve_config = saved
        cache_files = list((self.eng.root / "explanations").glob("*.md"))
        self.assertEqual(len(cache_files), 1)

    def test_artifact_path_traversal_blocked(self):
        with self.assertRaises(ValueError):
            self.explain.explain_artifact(self.eng, "../../meta.json")


class TestReport(unittest.TestCase):
    def test_report_contains_sections(self):
        base = Path(tempfile.mkdtemp())
        eng = Engagement.create("example.com", base, "rep")
        write_lines(eng.artifact("alive.txt"), ["https://example.com"])
        write_lines(eng.artifact("subs_all.txt"), ["api.example.com"])
        eng.set_phase(5, "done", counts={"count": 1})
        text = report_mod.build(eng)
        self.assertIn("# Recon report — example.com", text)
        self.assertIn("Phase coverage", text)
        self.assertIn("api.example.com", text)
        path = report_mod.write(eng)
        self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
