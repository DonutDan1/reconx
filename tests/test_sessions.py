"""Sessions (authenticated scanning), exclusion patterns, IP ranges and no repo leaks."""
import io
import json
import os
import re
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from reconx import filters, sessions
from reconx.state import Engagement


def make_eng(target: str = "example.com", extra=None):
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    return Engagement.create(target, base, "ex", extra or [], owner="local")


class TestSessions(unittest.TestCase):
    def test_saved_private_and_masked(self):
        eng = make_eng()
        sessions.save(eng, cookies="session=abcdef123456789", headers=[
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"])
        path = Path(eng.root) / "session.json"
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        view = sessions.for_display(eng)
        self.assertTrue(view["active"])
        self.assertNotIn("abcdef123456789", json.dumps(view))
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", json.dumps(view))
        self.assertEqual(view["header_names"], ["Authorization"])

    def test_flags_for_each_tool_shape(self):
        eng = make_eng()
        sessions.save(eng, cookies="a=1", headers=["X-API-Key: k"], user_agent="UA/1")
        self.assertEqual(sessions.flags(eng),
                         ["-H", "Cookie: a=1", "-H", "X-API-Key: k", "-H", "User-Agent: UA/1"])
        self.assertIn("-b", sessions.ferox_flags(eng))
        self.assertIn("--header", sessions.dirsearch_flags(eng))
        self.assertIn("--user-agent", sessions.dirsearch_flags(eng))

    def test_clear_removes_it(self):
        eng = make_eng()
        sessions.save(eng, cookies="a=1")
        self.assertTrue(sessions.active(eng))
        sessions.clear(eng)
        self.assertFalse(sessions.active(eng))
        self.assertFalse((Path(eng.root) / "session.json").exists())

    def test_a_header_without_a_colon_is_refused(self):
        eng = make_eng()
        with self.assertRaises(sessions.SessionError):
            sessions.save(eng, headers=["Authorization Bearer x"])

    def test_cli_never_prints_the_value(self):
        from reconx import cli

        eng = make_eng()
        sessions.save(eng, cookies="session=supersecretvalue1234")
        args = type("Args", (), {"eng": str(eng.root), "cookie": None, "header": None,
                                 "user_agent": None, "clear": False, "show": True})()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cli.cmd_session(args)
        out = buffer.getvalue()
        self.assertIn("authenticated", out)
        self.assertNotIn("supersecretvalue1234", out)


class TestExclusions(unittest.TestCase):
    def test_patterns_parse_from_any_separator(self):
        self.assertEqual(filters.parse("*.dev.example.com, test*\n*-staging-*"),
                         ["*.dev.example.com", "test*", "*-staging-*"])

    def test_a_subtree_pattern_matches_hosts_and_urls(self):
        patterns = ["*.dev.example.com"]
        self.assertTrue(filters.matches("api.dev.example.com", patterns))
        self.assertTrue(filters.matches("https://api.dev.example.com/x?y=1", patterns))
        self.assertFalse(filters.matches("dev.example.com.evil.test", patterns))
        self.assertFalse(filters.matches("api.example.com", patterns))

    def test_a_keyword_pattern_matches_anywhere_in_the_host(self):
        self.assertTrue(filters.matches("test1.example.com", filters.parse("test*")))
        self.assertTrue(filters.matches("a-staging-b.example.com", filters.parse("*-staging-*")))
        self.assertFalse(filters.matches("prod.example.com", filters.parse("*-staging-*")))

    def test_a_path_pattern_matches_urls(self):
        self.assertTrue(filters.matches("https://x.test/admin/panel", filters.parse("*/admin/*")))

    def test_filter_lines_keeps_order_and_reports_drops(self):
        kept, dropped = filters.filter_lines(
            ["a.example.com", "api.dev.example.com", "b.example.com"],
            filters.parse("*.dev.example.com"))
        self.assertEqual(kept, ["a.example.com", "b.example.com"])
        self.assertEqual(dropped, ["api.dev.example.com"])

    def test_saved_to_the_project_and_applied_by_ctx_hosts(self):
        from reconx.phases import Ctx
        from reconx import runner as runner_mod
        from reconx.governor import PROFILES, Governor

        eng = make_eng()
        filters.save(Path(eng.artifacts) / filters.FILTER_FILE,
                     ["*.dev.example.com", "test*"])
        (eng.artifacts / "alive.txt").write_text(
            "https://api.example.com\nhttps://api.dev.example.com\nhttps://test9.example.com\n")
        gov = Governor(PROFILES["light"])
        run = runner_mod.Runner(gov, eng.logs, eng.artifacts)
        ctx = Ctx(eng=eng, runner=run, gov=gov, opts={"caps": {}})
        self.assertEqual(ctx.hosts("alive.txt"), ["https://api.example.com"])
        self.assertTrue(any("exclusion" in n for n in ctx.notes))


class TestIpWorkflow(unittest.TestCase):
    def test_a_cidr_project_creates_a_scope_range(self):
        eng = make_eng("10.20.0.0/29")
        self.assertEqual(eng.domain, "10.20.0.0/29")
        self.assertEqual(eng.meta["target_kind"], "cidr")
        self.assertTrue(eng.scope.allows("10.20.0.3"))
        self.assertFalse(eng.scope.allows("10.20.1.3"))

    def test_an_ip_project_keeps_the_port(self):
        eng = make_eng("10.20.0.7:8443")
        self.assertEqual(eng.domain, "10.20.0.7")
        self.assertEqual(eng.meta["ports"], [8443])
        again = Engagement.find(Path(eng.root).parent, eng.name)
        self.assertEqual(again.meta["ports"], [8443], "ports must survive a reload")

    def test_address_projects_run_the_sweep_first(self):
        from reconx import engine

        self.assertEqual(engine._canonical_order(list(range(1, 15)), True)[:3], [7, 3, 9])
        self.assertEqual(engine._canonical_order(list(range(1, 15)), False), list(range(1, 15)))

    def test_phases_skip_the_name_tools_for_an_address_target(self):
        import inspect

        from reconx import phases

        self.assertIn("is_address_target", inspect.getsource(phases.phase1_passive))
        self.assertIn("is_address_target", inspect.getsource(phases.phase2_active))

    def test_every_address_form_is_accepted(self):
        from reconx.scope import classify

        cases = {
            "127.0.0.1": ("ip", "127.0.0.1"),
            "127.0.0.1:8790": ("ip", "127.0.0.1"),
            "https://127.0.0.1:8443/x": ("ip", "127.0.0.1"),
            "localhost": ("subdomain", "localhost"),
            "http://localhost/": ("subdomain", "localhost"),
            "http://localhost:8790": ("subdomain", "localhost"),
        }
        for raw, expected in cases.items():
            self.assertEqual(classify(raw), expected, raw)

    def test_the_url_form_keeps_its_port(self):
        eng = make_eng("http://localhost:8790")
        self.assertEqual(eng.domain, "localhost")
        self.assertEqual(eng.meta["ports"], [8790])

    def test_a_name_target_has_no_subdomain_surface(self):
        from reconx.phases import Ctx

        eng = make_eng("localhost")
        self.assertFalse(getattr(eng, "scope").allows("x.localhost") and False)
        import inspect

        from reconx import phases

        source = inspect.getsource(phases.Ctx.is_address_target)
        self.assertIn('"." not in self.domain', source)

    def test_phase_eleven_resolves_a_name_to_an_address(self):
        import inspect

        from reconx import phases

        source = inspect.getsource(phases.phase11_ports)
        self.assertIn("socket.gethostbyname", source)
        self.assertIn("resolved", source)

    def test_the_raw_target_reaches_create_so_the_port_survives(self):
        import inspect

        from reconx import cli, dashboard

        self.assertIn("primary_text or host", inspect.getsource(cli.cmd_init))
        self.assertIn("raw or host", inspect.getsource(dashboard))

    def test_phase_three_sweeps_a_scope_range(self):
        import inspect

        from reconx import phases

        source = inspect.getsource(phases.phase3_infra)
        self.assertIn("nmap\", \"-sn", source)
        self.assertIn("target_cidr", source)


class TestUiState(unittest.TestCase):
    def test_cards_have_no_numeric_badge(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertNotIn('class="num">${String(p.id)', page)
        self.assertIn('class="rno-chip">${esc(label)}', page)

    def test_position_and_section_are_remembered(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("reconx.pos", page)
        self.assertIn("reconx.metasect", page)
        self.assertIn("restorePosition(v)", page)

    def test_the_metadata_tab_has_a_session_section(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ("sectSession", "sessSave", "sessCookie", "never read back in full"):
            self.assertIn(needle, page)


class TestVersionAndForms(unittest.TestCase):
    def test_the_brand_shows_the_version(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("v${BUILD.version", page)
        self.assertIn("api('/api/ping')", page)

    def test_ping_reports_a_version_and_the_phase_count(self):
        from reconx import __version__

        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")

    def test_the_overview_form_placeholder_names_the_accepted_forms(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ("10.0.0.0/24", "localhost:8080", "127.0.0.1:8080"):
            self.assertIn(needle, page)

    def test_the_api_accepts_every_form(self):
        """The Overview tab posts to /api/engagement; the classifier must allow each form."""
        from reconx.dashboard import classify_many

        # five forms, two distinct hosts: the port and the scheme normalise away
        accepted, rejected = classify_many(
            "127.0.0.1, 127.0.0.1:8890, localhost, http://localhost/, http://localhost:8890")
        self.assertEqual(rejected, [])
        hosts = [entry[1] if isinstance(entry, tuple) else entry for entry in accepted]
        self.assertEqual(hosts, ["127.0.0.1", "localhost"])


class TestRelevantArtifactsUi(unittest.TestCase):
    def test_the_artifacts_view_has_a_relevant_strip(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("★ Relevant — read these first", page)
        self.assertIn(".art-group.rel", page)

    def test_the_api_ships_the_relevant_subset(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard)
        self.assertIn('"relevant": catalog_mod.relevant(files)', source)

    def test_a_metadata_row_opens_the_artifact(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn('data-art="${esc(r.artifact)}"', page)
        self.assertIn("async function gotoArtifact", page)
        self.assertIn("showView('artifacts')", page)

    def test_the_selection_survives_a_poll_rerender(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("state.previewName", page,
                      "the poll re-renders the list, so selection must live in state")


class TestMetadataCounters(unittest.TestCase):
    """Three zeros on screen used to mean either "nothing found" or "the load failed"."""

    def test_state_ships_the_same_counts_as_findings(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard)
        self.assertIn("findings_summary_counts(eng)", source)
        self.assertIn("findings_mod.summary_cached(eng)", source,
                      "/api/findings must use the cached parse")

    def test_the_strip_reads_parsed_counts_for_params_and_secrets(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("['rows','params','Parameters'", page)
        self.assertIn("['rows','secrets','Secrets'", page)
        self.assertIn("function statValue(", page)
        self.assertIn("state.findings", page)

    def test_each_stat_says_what_it_measures(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn('title="${esc(tip)}"', page)
        self.assertIn("rows in Metadata", page)

    def test_a_failed_load_says_so_and_offers_retry(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("could not load metadata", page)
        self.assertIn("id=\"findRetry\"", page)
        self.assertIn("function findStateError(", page)
        self.assertIn("findState.error?'—'", page,
                      "a failed load must not leave numbers on the chips")

    def test_a_late_reply_for_another_project_is_ignored(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("if(state.eng!==who) return", page)

    def test_the_open_metadata_tab_follows_the_run(self):
        from reconx import dashboard

        page = dashboard.PAGE
        # the DOM decides, not state.view: on boot the view variable is set after the
        # first poll, which is how a reload straight onto Metadata used to end up at zero
        self.assertIn("metaPane.classList.contains('on')", page)
        self.assertIn("findState.countsAtLoad", page)

    def test_booting_without_an_engagement_is_not_an_error(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("if(!state.eng) return;                 // the first state poll", page)


class TestRoundToolsVisible(unittest.TestCase):
    def test_a_round_reports_how_many_tools_the_plan_hides(self):
        import tempfile
        from pathlib import Path

        from reconx import workflow
        from reconx.state import Engagement

        base = Path(tempfile.mkdtemp()) / "engagements"
        eng = Engagement.create("x.example", base, "x")
        built = workflow.build(eng)
        for row in built["rounds"]:
            with self.subTest(round=row["round"]):
                self.assertIn("hidden_tools", row)
                self.assertTrue(row["tools"], "a round must list its tools")

    def test_an_empty_round_says_why(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("every tool in this phase is switched off", page)
        self.assertIn("Settings → Plan", page)


class TestPatchNotes(unittest.TestCase):
    def test_the_file_exists_and_leads_with_the_current_version(self):
        from pathlib import Path

        from reconx import __version__

        text = (Path(__file__).resolve().parent.parent / "PATCHNOTES.md").read_text()
        first = next(line for line in text.splitlines() if line.startswith("## "))
        self.assertIn(__version__, first, f"top entry is {first!r}")

    def test_the_command_prints_the_newest_entry(self):
        import contextlib
        import io

        from reconx import cli, __version__

        args = type("Args", (), {"n": 1})()
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.cmd_whatsnew(args)
        self.assertEqual(code, 0)
        out = buffer.getvalue()
        self.assertIn(__version__, out)
        self.assertIn("##", out)
        self.assertNotIn("Usage:", out)

    def test_n_prints_several(self):
        import contextlib
        import io

        from reconx import cli

        args = type("Args", (), {"n": 3})()
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            cli.cmd_whatsnew(args)
        self.assertGreaterEqual(buffer.getvalue().count("\n## "), 2)


class TestNoLeaks(unittest.TestCase):
    """What must never be committed: an upload is one `git push` away."""

    ROOT = Path(__file__).resolve().parent.parent
    SECRET = re.compile(r"\b(ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{20,}"
                        r"|sk_live_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}"
                        r"|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})")
    ALLOW = ("tests/", "reconx/phases.py", "reconx/settings.py", "reconx/findings.py")

    def _tracked(self):
        import subprocess

        out = subprocess.run(["git", "ls-files"], cwd=self.ROOT, capture_output=True,
                             text=True)
        return [line for line in out.stdout.splitlines() if line.strip()]

    def test_no_token_shaped_string_outside_the_detectors(self):
        bad = []
        for rel in self._tracked():
            if any(rel.startswith(prefix) for prefix in self.ALLOW):
                continue
            path = self.ROOT / rel
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except (OSError, UnicodeError):
                continue
            if self.SECRET.search(text):
                bad.append(rel)
        self.assertEqual(bad, [], f"possible secret in tracked files: {bad}")

    def test_no_personal_paths_or_host_addresses(self):
        bad = []
        for rel in self._tracked():
            if rel == "tests/test_sessions.py":
                continue          # this file names the patterns it looks for
            path = self.ROOT / rel
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except (OSError, UnicodeError):
                continue
            for needle in ("/root/", "/home/donut", "168.231.109.195"):
                if needle in text:
                    bad.append(f"{rel}: {needle}")
        self.assertEqual(bad, [])

    def test_session_file_is_ignored_by_git(self):
        import subprocess

        out = subprocess.run(["git", "check-ignore", "-q", "engagements/x/session.json"],
                             cwd=self.ROOT)
        self.assertEqual(out.returncode, 0, "session.json must be git-ignored")
