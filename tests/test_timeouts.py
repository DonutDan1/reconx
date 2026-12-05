"""Timeouts: why tools ran to their ceiling and produced nothing, and what stops it now.

Every case here is taken from real runs, with the numbers from the command log:
nuclei 3602 s / 0 lines, feroxbuster 2402 s / 0 lines, feroxbuster killed at 562 350 lines,
katana 13 749 555 lines, puredns resolve 1202 s / 0 lines.
"""
import inspect
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from reconx import phases as phases_mod, runner as runner_mod
from reconx.governor import PROFILES, Governor
from reconx.state import Engagement


def make_ctx(budget=None, profile="light"):
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    eng = Engagement.create("example.com", base, "ex", owner="local")
    gov = Governor(PROFILES[profile])
    run = runner_mod.Runner(gov, eng.logs, eng.artifacts,
                            extra_env={"HOME": os.path.expanduser("~")})
    ctx = phases_mod.Ctx(eng=eng, runner=run, gov=gov, opts={"caps": {}})
    ctx.budget = budget
    return ctx, eng


class TestResultStates(unittest.TestCase):
    def test_a_deliberate_window_is_not_a_timeout(self):
        res = runner_mod.Result(["gungnir"], 0, None, 12, 120.0, windowed=True)
        self.assertEqual(res.state, "window")
        self.assertNotEqual(res.state, "timeout")

    def test_an_output_cap_is_its_own_state(self):
        res = runner_mod.Result(["katana"], -9, None, 900000, 30.0, capped=True)
        self.assertEqual(res.state, "capped")

    def test_states_serialise(self):
        res = runner_mod.Result(["x"], 0, None, 0, 1.0, windowed=True, capped=True)
        payload = res.as_dict()
        self.assertTrue(payload["windowed"])
        self.assertTrue(payload["capped"])
        self.assertEqual(payload["state"], "window")

    def test_skip_says_why(self):
        ctx, _ = make_ctx()
        res = ctx.runner.skip(["nuclei"], "phase budget spent")
        self.assertEqual(res.state, "skipped")
        self.assertIn("budget", res.skipped)


class TestBudget(unittest.TestCase):
    def test_a_spent_budget_skips_instead_of_starting(self):
        ctx, eng = make_ctx(budget=30)
        ctx.started = time.time() - 120          # the phase already used its time
        res = ctx.run(["sh", "-c", "echo should-not-run"], "x.txt", timeout=300)
        self.assertEqual(res.state, "skipped")
        self.assertFalse((eng.artifacts / "x.txt").exists())
        self.assertTrue(any("budget" in n for n in ctx.notes))

    def test_the_timeout_is_clamped_to_what_is_left(self):
        ctx, _ = make_ctx(budget=120)
        seen = {}

        def fake_run(argv, out, **kw):
            seen.update(kw)
            return runner_mod.Result(argv, 0, None, 1, 0.0)

        ctx.runner.run = fake_run
        ctx.run(["tool"], "x.txt", timeout=3600)
        self.assertLessEqual(seen["timeout"], 120)
        self.assertGreater(seen["timeout"], 60)

    def test_every_phase_has_a_budget(self):
        from reconx import engine

        source = inspect.getsource(engine.run)
        self.assertIn("ctx.budget", source)
        for name, profile in PROFILES.items():
            self.assertGreater(profile.phase_budget, 300, name)


class TestRunChunked(unittest.TestCase):
    def test_batches_append_until_every_input_is_covered(self):
        ctx, eng = make_ctx(budget=600)
        items = [f"h{i}.example.com" for i in range(5)]
        calls = []

        def fake_run(argv, out, **kw):
            calls.append(kw.get("append"))
            target = eng.artifacts / out
            lines = (eng.artifacts / ".chunk_in.txt").read_text().split()
            with target.open("a") as fh:
                fh.write("\n".join(lines) + "\n")
            return runner_mod.Result(argv, 0, target, len(lines), 1.0)

        ctx.runner.run = fake_run
        ctx.run_chunked(lambda secs: ["nuclei", "-list", "x"], "out.txt", items,
                        chunk=2, timeout=300, label="nuclei")
        self.assertEqual(len((eng.artifacts / "out.txt").read_text().split()), 5)
        self.assertEqual(calls, [False, True, True], "first batch replaces, the rest append")

    def test_a_batch_that_times_out_keeps_the_rest(self):
        ctx, eng = make_ctx(budget=600)
        items = [f"h{i}" for i in range(6)]
        state = {"n": 0}

        def fake_run(argv, out, **kw):
            state["n"] += 1
            target = eng.artifacts / out
            if state["n"] == 2:
                return runner_mod.Result(argv, -9, target, 0, 300.0, timed_out=True)
            with target.open("a") as fh:
                fh.write((eng.artifacts / ".chunk_in.txt").read_text())
            return runner_mod.Result(argv, 0, target, 2, 1.0)

        ctx.runner.run = fake_run
        ctx.run_chunked(lambda s: ["tool"], "out.txt", items, chunk=2, timeout=300)
        text = (eng.artifacts / "out.txt").read_text()
        self.assertIn("h0", text)
        self.assertIn("h4", text, "the batch after the timeout still runs")
        self.assertTrue(any("batch 2 of 3 timeout" in n for n in ctx.notes))

    def test_it_stops_when_the_budget_runs_out(self):
        ctx, eng = make_ctx(budget=90)
        items = [f"h{i}" for i in range(20)]

        def slow(argv, out, **kw):
            ctx.started -= 40                    # each batch ages the phase by 40 s
            with (eng.artifacts / out).open("a") as fh:
                fh.write("line\n")
            return runner_mod.Result(argv, 0, None, 1, 40.0)

        ctx.runner.run = slow
        ctx.run_chunked(lambda s: ["tool"], "out.txt", items, chunk=2, timeout=60)
        self.assertTrue(any("phase time budget spent" in n for n in ctx.notes))
        with (eng.artifacts / "out.txt").open() as fh:
            self.assertLess(sum(1 for _ in fh), len(items))


class TestOutputCap(unittest.TestCase):
    def test_a_sustained_writer_is_stopped_near_the_cap(self):
        """A tool writing ~1 MB/s (the shape of a real crawl) stops just past the cap."""
        ctx, eng = make_ctx()
        ctx.runner.max_output_bytes = 512 * 1024
        script = ('i=0; while [ $i -lt 200 ]; do '
                  'head -c 100000 /dev/zero | tr "\\0" "a"; i=$((i+1)); sleep 0.1; done')
        res = ctx.run(["sh", "-c", script], "crawl.txt", timeout=60, label="crawl")
        self.assertEqual(res.state, "capped")
        size = (eng.artifacts / "crawl.txt").stat().st_size
        self.assertLess(size, 8 * 1024 * 1024, f"kept {size} bytes with a 512K cap")
        self.assertGreater(size, 0, "partial output is kept")

    def test_an_instant_flood_is_still_bounded(self):
        """`yes` outruns any poll loop; the hard file-size limit is what saves the disk."""
        ctx, eng = make_ctx()
        ctx.runner.max_output_bytes = 512 * 1024
        res = ctx.run(["sh", "-c", "yes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                      "flood.txt", timeout=30, label="flood")
        self.assertEqual(res.state, "capped")
        self.assertLess((eng.artifacts / "flood.txt").stat().st_size, 1024 * 1024 * 1024)

    def test_the_hard_limit_is_a_multiple_of_the_soft_one(self):
        gov = Governor(PROFILES["light"])
        self.assertGreater(gov.file_size_limit, 0)
        self.assertEqual(gov.file_size_limit, 4 * int(os.environ.get(
            "RECONX_MAX_OUTPUT_MB", "256")) * 1024 * 1024)


class TestPhaseArgs(unittest.TestCase):
    """The tools must bound themselves; the phase must not rely on our kill."""

    def phase_source(self, marker: str) -> str:
        source = inspect.getsource(phases_mod)
        start = source.index(marker)
        return source[start:start + 1600]

    def test_feroxbuster_time_boxes_itself(self):
        block = self.phase_source("if ctx.on(\"feroxbuster\")")
        self.assertIn("--time-limit", block)
        self.assertIn("--rate-limit", block)
        self.assertIn("window=True", block)

    def test_katana_is_rate_limited_and_size_capped(self):
        self.assertIn('"-rl", "120"', inspect.getsource(phases_mod))
        self.assertIn('"-mrs", "1048576"', inspect.getsource(phases_mod))

    def test_nuclei_avoids_the_cve_corpus_on_every_host(self):
        source = inspect.getsource(phases_mod)
        phase12 = source[source.index("def phase12_vuln"):]
        self.assertIn("http/cves/", phase12)
        self.assertIn('"-duc"', phase12, "no update check: it costs seconds and needs network")
        self.assertIn("http/misconfiguration/", phase12)
        self.assertIn("cve_templates", phase12, "the corpus must be sized to the clock")
        self.assertIn("nuclei_cves.txt", phase12)
        self.assertIn('"-etags"', phase12)
        self.assertIn('"-ni"', phase12, "no OAST round-trips: they wait on a third party")

    def test_puredns_resolution_is_batched_and_capped(self):
        source = inspect.getsource(phases_mod)
        self.assertIn("PERMUTE_CAP", source)
        self.assertIn("puredns resolve", source)
        block = source[source.index("PERMUTE_CAP"):][:200]
        self.assertIn("60_000", block)

    def test_arjun_has_one_thread_flag_and_stable_mode(self):
        source = inspect.getsource(phases_mod)
        block = source[source.index('if params and ctx.on("arjun")'):][:1200]
        self.assertEqual(block.count('"-t"'), 1, "a duplicate -t silently overrides the first")
        self.assertIn("--stable", block, "works around arjun's own status_code crash")
        self.assertIn("per_endpoint", block, "the sample must fit the clock")

    def test_discovered_urls_try_https_first(self):
        source = inspect.getsource(phases_mod)
        self.assertIn('candidates.insert(0, "https://"', source)
        self.assertIn('"--connect-timeout"', source)

    def test_connection_refused_is_not_a_tool_failure(self):
        res = runner_mod.Result(["curl"], 7, None, 0, 3.0,
                                stderr_tail="curl: (7) Failed to connect to x port 80")
        self.assertEqual(res.state, "nofetch")
        for code in (28, 52, 63, 22):
            self.assertEqual(runner_mod.Result(["curl"], code, None, 0, 1.0).state, "nofetch")

    def test_gungnir_reports_a_window_not_a_failure(self):
        source = inspect.getsource(phases_mod)
        block = source[source.index("gungnir\"):"):][:400]
        self.assertIn("window=True", block)
