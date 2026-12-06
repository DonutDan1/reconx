"""Inter-tool sanitisation, per-wildcard execution, and the tools that looked skipped."""
import inspect
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reconx import plan, sanitize as clean
from reconx.state import Engagement


def make_ctx(scope: list[str] | None = None):
    from reconx import phases as phases_mod, runner as runner_mod
    from reconx.governor import PROFILES, Governor

    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    eng = Engagement.create("example.com", base, "ex", scope or [], owner="local")
    gov = Governor(PROFILES["light"])
    run = runner_mod.Runner(gov, eng.logs, eng.artifacts,
                            extra_env={"HOME": str(Path.home())})
    ctx = phases_mod.Ctx(eng=eng, runner=run, gov=gov, opts={"caps": {}})
    return ctx, eng


class TestSanitiseShapes(unittest.TestCase):
    MESSY = ["https://api.acme.test:8443/v1/x?q=1\r", "api.acme.test", "*.wild.acme.test",
             "10.0.0.5:8080", "http://acme.test/a/b", "  acme.test.,,", "", "# note",
             "not a host!"]

    def test_dns_tools_get_bare_hostnames(self):
        hosts = clean.dns_hosts(self.MESSY)
        self.assertIn("api.acme.test", hosts)
        self.assertIn("wild.acme.test", hosts, "a wildcard entry is its apex, not a name")
        self.assertNotIn("https://api.acme.test:8443/v1/x?q=1\r", hosts)
        self.assertTrue(all("://" not in h and ":" not in h for h in hosts))

    def test_http_tools_get_absolute_urls(self):
        urls = clean.urls(self.MESSY)
        self.assertIn("https://api.acme.test:8443/v1/x?q=1", urls)
        self.assertIn("https://10.0.0.5:8080", urls)
        self.assertIn("http://acme.test/a/b", urls, "an explicit scheme is kept")
        self.assertFalse(any(u.startswith("*.") for u in urls),
                         "a wildcard is not requestable")

    def test_probers_get_no_paths(self):
        targets = clean.http_targets(self.MESSY)
        self.assertIn("https://api.acme.test:8443", targets)
        self.assertFalse(any("/v1" in t for t in targets))

    def test_bruteforcers_get_scheme_host_port_only(self):
        bases = clean.base_urls(self.MESSY)
        self.assertIn("https://api.acme.test:8443", bases)
        self.assertFalse(any("/a/b" in b for b in bases))

    def test_duplicates_and_case_collapse(self):
        rows = clean.urls(["https://A.acme.test", "https://a.acme.test", "https://b.acme.test"])
        self.assertEqual(rows, ["https://A.acme.test", "https://b.acme.test"])

    def test_host_and_port_parsing(self):
        self.assertEqual(clean.host_of("*.a.b.co:99/x"), "a.b.co")
        self.assertEqual(clean.port_of("https://a.b:99/x"), 99)
        self.assertIsNone(clean.port_of("a.b/x"))


class TestPhasesUseTheRightShape(unittest.TestCase):
    def source(self, name: str) -> str:
        from reconx import phases

        return inspect.getsource(getattr(phases, name))

    def test_crawlers_get_urls_not_hostnames(self):
        block = self.source("phase7_urls")
        self.assertIn("sanitize_mod.urls", block)
        self.assertNotIn('write_lines(ctx.path(".gs_in.txt"), alive[', block)
        self.assertIn('ctx.path(".hk_in.txt")', block, "hakrawler wants absolute URLs")

    def test_whatweb_and_nuclei_get_urls(self):
        self.assertIn("sanitize_mod.urls(alive)", self.source("phase5_alive"))
        self.assertIn("sanitize_mod.urls(hosts)", self.source("phase12_vuln"))

    def test_directory_tools_get_base_urls(self):
        self.assertIn("sanitize_mod.base_urls", self.source("phase9_dirs"))

    def test_httpx_gets_hostport_without_paths(self):
        self.assertIn("sanitize_mod.http_targets", self.source("phase5_alive"))


class TestPerWildcard(unittest.TestCase):
    def test_wildcards_are_ordered_and_deduplicated(self):
        ctx, eng = make_ctx(["*.upstream.io", "*.acme.test", "*.upstream.io"])
        self.assertEqual(ctx.wildcards(), ["example.com", "upstream.io", "acme.test"])

    def test_a_tool_runs_once_per_wildcard_before_the_next_tool(self):
        ctx, eng = make_ctx(["*.upstream.io"])
        calls = []

        def fake_run(argv, out, **kw):
            calls.append(argv)
            with (eng.artifacts / out).open("a") as fh:
                fh.write(argv[2] + "\n")
            return type("R", (), {"state": "ok", "lines": 1})()

        ctx.runner.run = fake_run
        ctx.run_per_wildcard(lambda d: ["subfinder", "-d", d, "-silent"],
                             "out.txt", timeout=60, label="subfinder")
        self.assertEqual([c[2] for c in calls], ["example.com", "upstream.io"])
        self.assertEqual((eng.artifacts / "out.txt").read_text().split(),
                         ["example.com", "upstream.io"])

    def test_phase_1_and_2_use_it(self):
        from reconx import phases

        for name in ("phase1_passive", "phase2_active"):
            with self.subTest(phase=name):
                self.assertIn("run_per_wildcard", inspect.getsource(getattr(phases, name)))


class TestToolsThatLookedSkipped(unittest.TestCase):
    def test_a_tool_added_after_the_plan_was_saved_is_allowed(self):
        saved = {"8": {"order": ["subjs", "jsluice"], "enabled": ["subjs", "jsluice"]}}
        with mock.patch.object(plan, "load", lambda: saved):
            self.assertTrue(plan.allows("subjs", 8))
            self.assertTrue(plan.allows("gitleaks", 8),
                            "a tool the saved plan never saw must not be silently off")

    def test_an_explicit_disabled_list_wins(self):
        saved = {"8": {"order": ["subjs", "gitleaks"], "enabled": [],
                       "disabled": ["gitleaks"]}}
        with mock.patch.object(plan, "load", lambda: saved):
            self.assertFalse(plan.allows("gitleaks", 8))
            self.assertTrue(plan.allows("trufflehog", 8))

    def test_an_explicitly_removed_tool_stays_removed(self):
        saved = {"9": {"order": ["feroxbuster", "dirsearch"], "enabled": ["feroxbuster"]}}
        with mock.patch.object(plan, "load", lambda: saved):
            self.assertFalse(plan.allows("dirsearch", 9))
            self.assertTrue(plan.allows("bfac", 9), "not in the plan back then = new")

    def test_the_engine_names_off_in_plan_tools(self):
        from reconx import engine

        self.assertIn('"off-in-plan"', inspect.getsource(engine))

    def test_the_ui_has_a_label_for_it(self):
        from reconx import dashboard

        self.assertIn("'off-in-plan':'off in plan'", dashboard.PAGE)
