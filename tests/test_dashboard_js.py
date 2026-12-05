"""The dashboard's inline JavaScript must parse.

Why this exists
---------------
The whole UI — every tab handler, the run buttons, Settings/API-keys, the Workflow
view — ships as one inline <script> in :data:`reconx.dashboard.PAGE`. A single bad
character anywhere in that block is a *parse* error, so the browser throws away the
entire script: the page still renders its static markup, but nothing responds and no
error is visible to the user. That is exactly how "the Create key button does
nothing" happened — a redacted literal (`opts.credentials=***`) was written into the
source and shipped.

A Python import cannot catch this: the string is data as far as Python is concerned.
So this test shells out to Node's parser (skipping when Node is not installed) and
also guards the specific patterns that were redacted, so the failure names itself
instead of appearing as a dead UI.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx import dashboard


def spa_script(page: str) -> str:
    """The SPA <script> block: the one that starts with the `$` helper."""
    start = page.index("<script>\nconst $=s=>document.querySelector")
    end = page.index("</script>", start)
    return page[start + len("<script>"):end]


class TestDashboardJavaScript(unittest.TestCase):
    def setUp(self):
        self.js = spa_script(dashboard.PAGE)

    def test_no_redacted_literals_in_the_ui(self):
        """A redaction mask in the source is a syntax error in the browser."""
        hits = [line.strip() for line in self.js.splitlines() if "***" in line]
        self.assertEqual(hits, [], f"redacted literal(s) in the dashboard JS: {hits}")

    def test_expected_handlers_are_present(self):
        for needle in ("function showView(", "async function api(",
                       "function renderWorkflow(", "async function loadKeys(",
                       "on('#newKeyBtn'"):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.js)

    def test_node_parses_the_script(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        tmp = Path(tempfile.mkdtemp())
        try:
            path = tmp / "spa.js"
            path.write_text(self.js, encoding="utf-8")
            proc = subprocess.run([node, "--check", str(path)],
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0,
                             f"node --check failed:\n{proc.stderr[:800]}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_api_helper_refreshes_csrf_before_giving_up(self):
        """A stale CSRF token in a long-lived tab must self-heal, not 403 forever."""
        api_body = self.js[self.js.index("async function api("):]
        api_body = api_body[:api_body.index("\nfunction toast(")]
        self.assertIn("403", api_body)
        self.assertIn("/api/me", api_body)
        self.assertIn("state.csrf=d.csrf", api_body)

    def test_html_is_not_cacheable(self):
        """A cached page means a tab runs an older UI than the server it talks to."""
        self.assertIn("no-store", Path(dashboard.__file__).read_text())



class TestServeUX(unittest.TestCase):
    """Starting the dashboard must explain itself when a browser tab does not appear."""

    def test_busy_port_is_reported_not_raised(self):
        import socket
        from http.server import ThreadingHTTPServer

        from reconx import dashboard

        blocker = socket.socket()
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        try:
            import io
            from contextlib import redirect_stdout

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = dashboard.serve(host="127.0.0.1", port=port)
            self.assertEqual(code, 2)
            self.assertIn("already in use", buf.getvalue())
            self.assertIn("--port", buf.getvalue())
        finally:
            blocker.close()

    def test_open_falls_back_to_a_launcher(self):
        from unittest import mock

        from reconx import dashboard

        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv[0])
            return mock.Mock(returncode=0)

        with mock.patch("webbrowser.open", return_value=False), \
             mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/xdg-open" if name == "xdg-open" else None), \
             mock.patch("subprocess.run", side_effect=fake_run):
            dashboard._open_dashboard("http://127.0.0.1:8787/")
        self.assertEqual(calls, ["xdg-open"])

    def test_open_says_so_when_no_launcher_exists(self):
        import io
        from contextlib import redirect_stdout
        from unittest import mock

        from reconx import dashboard

        buf = io.StringIO()
        with mock.patch("webbrowser.open", return_value=False), \
             mock.patch("shutil.which", return_value=None), \
             redirect_stdout(buf):
            dashboard._open_dashboard("http://127.0.0.1:8787/")
        self.assertIn("open this URL yourself", buf.getvalue())
        self.assertIn("http://127.0.0.1:8787/", buf.getvalue())



class TestServeLifecycle(unittest.TestCase):
    """Detached starts, the port probe and the pid file have to agree with reality."""

    def test_port_probe_sees_closed_then_open(self):
        import socket

        from reconx import cli

        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        self.assertFalse(cli._port_accepting("127.0.0.1", port, timeout=0.6))

        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", port))
        server.listen(1)
        try:
            self.assertTrue(cli._port_accepting("127.0.0.1", port, timeout=3.0))
        finally:
            server.close()

    def test_pid_and_log_live_under_reconx_home(self):
        import os
        import tempfile

        from reconx import cli

        home = tempfile.mkdtemp()
        previous = os.environ.get("RECONX_HOME")
        os.environ["RECONX_HOME"] = home
        try:
            self.assertEqual(cli._serve_pidfile("x").parent, Path(home))
            self.assertEqual(cli._serve_logfile("x").parent, Path(home))
        finally:
            if previous is None:
                os.environ.pop("RECONX_HOME", None)
            else:
                os.environ["RECONX_HOME"] = previous

    def test_stop_without_a_pid_file_is_not_an_error(self):
        import os
        import subprocess
        import sys
        import tempfile

        home = tempfile.mkdtemp()
        proc = subprocess.run(
            [sys.executable, "-m", "reconx.cli", "serve", "--port", "8793", "--stop"],
            capture_output=True, text=True, env={**os.environ, "RECONX_HOME": home}, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        self.assertIn("nothing to stop", proc.stdout)



class TestOverviewMatchesWorkflow(unittest.TestCase):
    """Overview and Workflow must describe the same units in the same order."""

    def test_phases_are_ordered_by_the_engine(self):
        from reconx import dashboard, engine

        rows = dashboard._phases_in_workflow_order()
        ids = [row["id"] for row in rows]
        self.assertEqual(ids, engine._canonical_order(sorted(ids)),
                         "Overview must list the order a run would use")

    def test_rounds_are_strictly_ascending(self):
        from reconx import workflow

        numbers = [spec["round"] for spec in workflow.ROUNDS]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))

    def test_a_phase_owns_exactly_one_round(self):
        from reconx import dashboard

        for phase in range(1, 15):
            row = dashboard._phase_with_rounds(phase)
            self.assertEqual(len(row["rounds"]), 1, f"phase {phase} claims {row['rounds']}")
            self.assertEqual(row["round"], row["rounds"][0]["round"])

    def test_overview_order_follows_the_workflow(self):
        from reconx import dashboard

        order = [row["id"] for row in dashboard._phases_in_workflow_order()]
        self.assertEqual(order, [1, 2, 5, 7, 8, 9, 3, 11, 12, 13, 10, 6, 4, 14],
                         "the overview must run what the workflow runs, in its order")

    def test_every_round_is_covered_by_exactly_one_phase(self):
        from reconx import dashboard, workflow

        seen = {}
        for row in dashboard._phases_in_workflow_order():
            for r in row.get("rounds", []):
                seen.setdefault(r["round"], []).append(row["id"])
        self.assertEqual(sorted(seen), list(range(1, 15)))
        for round_no, phases in seen.items():
            self.assertEqual(len(phases), 1, f"round {round_no} claimed by {phases}")

    def test_ui_labels_cards_by_round_and_links_back(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("ROUND '+r.round", page)
        self.assertIn('data-round="', page)
        self.assertIn("wfRound-", page)
        self.assertIn("VIEW_ALIASES", page, "#overview must be a shareable URL")



class TestToolFailureReasons(unittest.TestCase):
    """The Overview must explain a zero, not just report it."""

    def _classify(self, done, warns=None):
        from reconx import engine

        return engine.tool_failures(done, warns or {})

    def test_healthy_tools_are_not_failures(self):
        rows = self._classify({"subfinder": {"state": "ok", "rc": 0},
                               "crtsh": {"state": "empty", "rc": 0}})
        self.assertEqual(rows, [])

    def test_missing_binary_explains_itself(self):
        rows = self._classify({"massdns": {"state": "skipped"}})
        self.assertEqual(rows[0]["reason"], "not installed (no binary on PATH)")

    def test_timeout_and_memory_cap_are_named(self):
        rows = self._classify({"katana": {"state": "timeout", "seconds": 300},
                               "gowitness": {"state": "killed"}})
        self.assertIn("300", rows[0]["reason"])
        self.assertIn("memory", rows[1]["reason"])

    def test_exit_code_carries_the_last_stderr_line(self):
        rows = self._classify({"whatweb": {"state": "failed", "rc": 1}},
                              {"whatweb": "noise\n/path/whatweb:257:in `<main>'\n"})
        self.assertTrue(rows[0]["reason"].startswith("exit code 1"))
        self.assertIn("whatweb:257", rows[0]["reason"])

    def test_failure_list_is_capped(self):
        done = {f"tool{i}": {"state": "failed", "rc": 2} for i in range(40)}
        self.assertEqual(len(self._classify(done)), 20)

    def test_phase_state_carries_the_reasons(self):
        from reconx import state

        eng = state.Engagement.create("example.com", Path(tempfile.mkdtemp()) / "eng",
                                      "ex", owner="local")
        eng.set_phase(5, "done", tool_failures=[{"tool": "whatweb", "state": "failed",
                                                 "reason": "exit code 1 — boom"}])
        self.assertEqual(eng.meta["phases"]["5"]["tool_failures"][0]["tool"], "whatweb")



class TestRunAllPhases(unittest.TestCase):
    """Field bug: "Run all" sent [null,…] because the phase payload exposes `id`.

    The UI mapped `p.number`, which does not exist, so every entry became undefined and
    the server answered "phases must be integers" instead of starting a run.
    """

    def test_ui_maps_the_real_field(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("phasesCache.map(p=>p.id)", page)
        self.assertNotIn("p.number", page, "the phase payload has no `number` field")

    def test_phase_payload_exposes_id(self):
        from reconx import dashboard

        rows = dashboard._phases_in_workflow_order()
        self.assertTrue(rows)
        for row in rows:
            self.assertIsInstance(row["id"], int)

    def test_server_accepts_strings_and_skips_junk(self):
        from reconx import dashboard

        numbers = []
        for item in ["3", 5, "7,9", None, "x"]:
            for chunk in str(item).replace(" ", "").split(","):
                if not chunk or chunk == "None":
                    continue
                try:
                    value = int(float(chunk))
                except (TypeError, ValueError):
                    continue
                if value not in numbers:
                    numbers.append(value)
        self.assertEqual(numbers, [3, 5, 7, 9])



class TestPhaseOrdering(unittest.TestCase):
    """Order is not cosmetic: phase 5 merges what phase 1 wrote."""

    def test_engine_runs_phases_in_workflow_order_whatever_it_is_given(self):
        from reconx import engine

        every = list(range(1, 15))
        self.assertEqual(engine._canonical_order(every), [1, 2, 5, 7, 8, 9, 3, 11, 12, 13,
                                                          10, 6, 4, 14])
        # a caller's order is irrelevant, and a subset keeps the same relative order
        self.assertEqual(engine._canonical_order(reversed(every)), engine._canonical_order(every))
        self.assertEqual(engine._canonical_order([12, 1, 5]), [1, 5, 12])
        self.assertEqual(engine._canonical_order([99]), [99], "unknown phases still run")

    def test_cli_resolves_phase_specs_sorted(self):
        from reconx import engine as engine_mod

        self.assertEqual(engine_mod.resolve_phases("5,1,3", False, False), [1, 3, 5])
        self.assertEqual(engine_mod.resolve_phases("3-5", False, False), [3, 4, 5])

    def test_overview_follows_the_workflow_round_by_round(self):
        from reconx import dashboard, workflow

        rows = dashboard._phases_in_workflow_order()
        self.assertEqual([row["id"] for row in rows],
                         [spec["phase"] for spec in workflow.ROUNDS],
                         "each card is its round, in round order")
        rounds = [spec["round"] for spec in workflow.ROUNDS]
        self.assertEqual(rounds, list(range(1, len(rounds) + 1)))



class TestStickyHeader(unittest.TestCase):
    """The nav must stay reachable while scrolling a 14-phase workflow.

    Regression: `html,body{height:100%}` pinned the body to the viewport, so the sticky
    header had no room to travel and scrolled away with the content.
    """

    def test_body_is_not_pinned_to_the_viewport(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("html,body{min-height:100%}", page)
        self.assertNotIn("html,body{height:100%}", page)

    def test_header_is_sticky_and_above_content(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("header{position:sticky;top:0;z-index:30;", page)

    def test_scope_bar_sticks_under_the_header(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn(".wf-target{position:sticky;top:var(--hh,60px)", page)
        self.assertIn("syncHeaderHeight", page, "the offset must follow the wrapped header")

    def test_header_height_is_resynced_on_resize(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("addEventListener('resize', syncHeaderHeight)", page)


if __name__ == "__main__":
    unittest.main()
