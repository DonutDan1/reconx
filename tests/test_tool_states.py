"""Every tool call must say what happened: running / done / failed / stopped.

The dashboard used to ignore the live ``start``/``done`` events, so a run showed
notes but never which tool was working, which finished and which died — and
history rows printed a bare "exit -15" for a cancel.
"""

from __future__ import annotations

import io
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx.governor import Governor
from reconx.runner import Result, Runner, RunCancelled


def make_runner(tmp: Path, **kw):
    gov = Governor.auto("light", 1)
    (tmp / "logs").mkdir(parents=True, exist_ok=True)
    (tmp / "art").mkdir(parents=True, exist_ok=True)
    return Runner(gov, tmp / "logs", tmp / "art", **kw)


class TestResultState(unittest.TestCase):
    def base(self, **kw):
        return Result(["tool"], kw.pop("rc", 0), None, kw.pop("lines", 3), 1.0, **kw)

    def test_ok_and_empty(self):
        self.assertEqual(self.base(rc=0, lines=5).state, "ok")
        self.assertEqual(self.base(rc=0, lines=0).state, "empty")

    def test_failure_and_fetch_miss(self):
        self.assertEqual(self.base(rc=2).state, "failed")
        self.assertEqual(self.base(rc=22, lines=0).state, "nofetch")   # 404 from curl
        self.assertEqual(self.base(rc=63, lines=0).state, "nofetch")   # bad chunked reply

    def test_stop_beats_everything(self):
        self.assertEqual(Result(["x"], -15, None, 0, 1.0, cancelled=True).state, "stopped")

    def test_timeout_and_memory(self):
        self.assertEqual(Result(["x"], -9, None, 0, 1.0, timed_out=True).state, "timeout")
        self.assertEqual(Result(["x"], -9, None, 0, 1.0, killed_rss=True).state, "killed")

    def test_skipped(self):
        self.assertEqual(Result(["x"], 127, None, 0, 0.0, skipped="not installed").state,
                         "skipped")

    def test_state_is_in_the_serialised_command_log(self):
        self.assertEqual(self.base(rc=1).as_dict()["state"], "failed")


class TestRunnerEvents(unittest.TestCase):
    def test_start_and_done_carry_the_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []
            runner = make_runner(Path(tmp), on_event=events.append)
            runner.run(["sh", "-c", "echo hello"], "out.txt")
            kinds = [e["kind"] for e in events]
            self.assertIn("start", kinds)
            self.assertIn("done", kinds)
            done = [e for e in events if e["kind"] == "done"][0]
            self.assertEqual(done["state"], "ok")
            self.assertEqual(done["lines"], 1)
            self.assertIn("label", done)

    def test_failed_tool_is_reported_as_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []
            runner = make_runner(Path(tmp), on_event=events.append)
            runner.run(["sh", "-c", "echo oops >&2; exit 3"], "out.txt")
            done = [e for e in events if e["kind"] == "done"][0]
            self.assertEqual(done["state"], "failed")
            self.assertEqual(done["rc"], 3)

    def test_cancel_emits_cancel_event(self):
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            events = []
            cancel = threading.Event()
            runner = make_runner(Path(tmp), on_event=events.append, cancel=cancel)
            threading.Timer(0.6, cancel.set).start()
            with self.assertRaises(RunCancelled):
                runner.run(["sleep", "20"], "out.txt")
            self.assertIn("cancel", [e["kind"] for e in events])


class TestCliDisplay(unittest.TestCase):
    def _run(self, events):
        from reconx.cli import _event_printer

        printer = _event_printer(verbose=False)
        buf = io.StringIO()
        with redirect_stdout(buf):
            for event in events:
                printer(event)
        return buf.getvalue()

    def test_cli_shows_running_done_and_stopped(self):
        out = self._run([
            {"kind": "start", "label": "subfinder", "argv": ["subfinder"]},
            {"kind": "done", "label": "subfinder", "rc": 0, "lines": 120, "seconds": 3.2,
             "state": "ok"},
            {"kind": "start", "label": "feroxbuster", "argv": ["feroxbuster"]},
            {"kind": "done", "label": "feroxbuster", "rc": -15, "lines": 0, "seconds": 1025.0,
             "state": "stopped"},
            {"kind": "start", "label": "bfac", "argv": ["bfac"]},
            {"kind": "done", "label": "bfac", "rc": 2, "lines": 0, "seconds": 0.5,
             "state": "failed"},
        ])
        self.assertIn("▶ subfinder", out)
        self.assertIn("✔ subfinder — done · 120 lines · 3.2s", out)
        self.assertIn("■ feroxbuster — stopped", out)
        self.assertIn("✖ bfac — failed · 0 lines · 0.5s (exit 2)", out)

    def test_cli_run_summary_counts_tools(self):
        out = self._run([{
            "kind": "run_done", "elapsed_s": 42.0,
            "results": [{"status": "done"}, {"status": "done"}],
            "tools": {"ok": 7, "failed": 2, "stopped": 1},
        }])
        self.assertIn("2/2 phase(s) done", out)
        self.assertIn("7 ok", out)
        self.assertIn("2 failed", out)
        self.assertIn("1 stopped", out)


class TestEnvironmentAndLimits(unittest.TestCase):
    """Field failures: katana with no $HOME, gowitness killed by the RSS watchdog."""

    def test_home_is_injected_when_missing(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            tmpd = Path(tmp)
            (tmpd / "logs").mkdir()
            (tmpd / "art").mkdir()
            runner = make_runner(tmpd)
            saved = os.environ.pop("HOME", None)
            try:
                runner.run(["sh", "-c", "echo HOME=$HOME"], "out.txt")
            finally:
                if saved is not None:
                    os.environ["HOME"] = saved
            self.assertEqual((tmpd / "art" / "out.txt").read_text().strip(),
                             "HOME=" + (saved or os.path.expanduser("~")))

    def test_registry_multiplier_by_binary(self):
        from reconx import registry

        self.assertEqual(registry.for_binary("/usr/local/bin/gowitness").rss_multiplier(), 4.0)
        self.assertEqual(registry.for_binary("subfinder").rss_multiplier(), 1.0)
        self.assertIsNone(registry.for_binary("definitely-not-a-tool"))

    def test_browser_tool_survives_a_cap_that_kills_a_plain_tool(self):
        """Same RSS reading: killed for a normal tool, allowed for gowitness."""
        import os
        import shutil

        from reconx import runner as runner_mod

        with tempfile.TemporaryDirectory() as tmp:
            tmpd = Path(tmp)
            (tmpd / "logs").mkdir()
            (tmpd / "art").mkdir()
            fake_bin = tmpd / "bin"
            fake_bin.mkdir()
            shutil.copy("/bin/sleep", fake_bin / "gowitness")      # argv[0] drives the lookup
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{fake_bin}:{old_path}"
            original = runner_mod.tree_rss_bytes
            runner_mod.tree_rss_bytes = lambda pid: 1_500 * 1024 * 1024   # 1.5 GB
            try:
                gov = Governor.auto("light")                      # cap = 1024 MB
                plain = runner_mod.Runner(gov, tmpd / "logs", tmpd / "art")
                killed = plain.run(["sleep", "2"], None, timeout=20)
                self.assertEqual(killed.state, "killed")

                browser = runner_mod.Runner(gov, tmpd / "logs", tmpd / "art")
                survived = browser.run(["gowitness", "2"], None, timeout=20)
                self.assertNotEqual(survived.state, "killed",
                                    "gowitness must get the 4x browser budget")
            finally:
                runner_mod.tree_rss_bytes = original
                os.environ["PATH"] = old_path


class TestToolInvocations(unittest.TestCase):
    """The invocations that used to exit 2 before doing any work."""

    def _plans(self, phase: int, seed) -> list[str]:
        from reconx import phases as phases_mod
        from reconx.state import Engagement

        tmp = Path(tempfile.mkdtemp())
        base = tmp / "engagements"
        base.mkdir()
        eng = Engagement.create("example.com", base, "eng", owner="local")
        seed(eng)
        events: list[dict] = []
        runner = make_runner(tmp, dry_run=True, on_event=events.append)
        gov = Governor.auto("light", 1)
        ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=False,
                             active=True, inject=False, opts={"caps": {}})
        phases_mod.run_phase(ctx, phase)
        return [" ".join(str(a) for a in e["argv"]) for e in events if e["kind"] == "plan"]

    def test_cdncheck_uses_input_flag(self):
        from reconx.runner import write_lines

        plans = self._plans(8, lambda eng: write_lines(eng.artifact("alive.txt"),
                                                        ["https://example.com"]))
        cdn = [p for p in plans if p.startswith("cdncheck")]
        self.assertTrue(cdn, plans)
        self.assertIn(" -i ", cdn[0])
        self.assertNotIn(" -l ", cdn[0])

    def test_bfac_uses_single_dash_level_and_no_no_colors(self):
        from reconx.runner import write_lines

        def seed(eng):
            write_lines(eng.artifact("alive.txt"), ["https://example.com"])
            write_lines(eng.artifact("subs_all.txt"), ["example.com"])

        plans = self._plans(6, seed)
        bfac = [p for p in plans if p.startswith("bfac")]
        self.assertTrue(bfac, plans)
        self.assertIn(" -level 3", bfac[0])
        self.assertNotIn("--level", bfac[0])
        self.assertNotIn("--no-colors", bfac[0])

    def test_gowitness_uses_write_db_uri(self):
        from reconx.runner import write_lines

        def seed(eng):
            # the alive phase probes subs_all; a dry run no longer writes it for you
            write_lines(eng.artifact("subs_all.txt"), ["https://example.com"])
            write_lines(eng.artifact("alive.txt"), ["https://example.com"])

        plans = self._plans(3, seed)
        gw = [p for p in plans if p.startswith("gowitness")]
        self.assertTrue(gw, plans)
        self.assertIn("--write-db-uri sqlite://", gw[0])
        self.assertNotIn("--db-path", gw[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
