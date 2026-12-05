"""A run touches the phases it was asked for, and nothing else.

The dashboard showed phases as "running" that had been dead for hours (a restart or a
killed tool leaves the marker), which made a single-phase run look like it re-ran the whole
workflow. These tests pin both halves: the engine runs only what it is given, and stale
markers are cleaned up.
"""
import tempfile
import time
import unittest
from pathlib import Path

from reconx import engine, phases
from reconx.state import Engagement


def make_eng():
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    return Engagement.create("example.com", base, "ex", owner="local")


class TestRunScope(unittest.TestCase):
    def setUp(self):
        self._dispatch = dict(phases.DISPATCH)
        self.calls: list[int] = []

        def fake(ctx, number):
            self.calls.append(number)
            return {"count": 0, "artifacts": [], "tools": [], "notes": []}

        for number in list(phases.DISPATCH):
            phases.DISPATCH[number] = (lambda n: (lambda ctx: fake(ctx, n)))(number)

    def tearDown(self):
        phases.DISPATCH.clear()
        phases.DISPATCH.update(self._dispatch)

    def _run(self, numbers):
        eng = make_eng()
        starts = []
        engine.run(eng, numbers, profile="light", jobs=1, deep=False, active=True,
                   inject=False, on_event=lambda e: starts.append(e) if e.get("kind") == "phase_start" else None)
        return eng, [e["phase"] for e in starts]

    def test_single_phase_runs_only_that_phase(self):
        eng, started = self._run([9])
        self.assertEqual(started, [9])
        self.assertEqual(self.calls, [9])

    def test_run_all_runs_every_phase_in_workflow_order(self):
        from reconx import engine

        numbers = sorted(phases.PHASES)
        eng, started = self._run(numbers)
        expected = engine._canonical_order(numbers)
        self.assertEqual(started, expected)
        self.assertEqual(self.calls, expected)
        self.assertEqual(sorted(self.calls), numbers, "no phase may be dropped")

    def test_other_phases_are_not_marked_running(self):
        eng, _ = self._run([9])
        statuses = {int(k): v.get("status") for k, v in eng.meta["phases"].items()}
        self.assertEqual(statuses.get(9), "done")
        self.assertNotIn(5, statuses, "an untouched phase must not get a status at all")


class TestStaleRunning(unittest.TestCase):
    def test_a_dead_run_is_marked_interrupted(self):
        eng = make_eng()
        eng.set_phase(5, "running")
        eng.set_phase(9, "running")
        changed = eng.reconcile_running(set())
        self.assertEqual(sorted(changed), [5, 9])
        self.assertEqual(eng.phase_status(5), "interrupted")
        self.assertIn("finished", eng.meta["phases"]["5"])

    def test_the_phase_of_a_live_run_is_kept(self):
        eng = make_eng()
        eng.set_phase(5, "running")
        eng.set_phase(9, "running")
        eng.reconcile_running({9})
        self.assertEqual(eng.phase_status(5), "interrupted")
        self.assertEqual(eng.phase_status(9), "running")

    def test_done_phases_are_untouched(self):
        eng = make_eng()
        eng.set_phase(1, "done")
        self.assertEqual(eng.reconcile_running(set()), [])
        self.assertEqual(eng.phase_status(1), "done")

    def test_reconcile_survives_a_reload(self):
        eng = make_eng()
        eng.set_phase(11, "running")
        eng.reconcile_running(set())
        again = Engagement.find(eng.root.parent, eng.name)
        self.assertEqual(again.phase_status(11), "interrupted")


class TestEventStream(unittest.TestCase):
    def test_a_new_run_clears_the_previous_event_log(self):
        from unittest import mock

        from reconx import dashboard

        manager = dashboard.RunManager()
        manager.emit({"kind": "done", "label": "subfinder"})
        self.assertEqual(len(manager.events), 1)

        eng = make_eng()

        class Report:
            def as_dict(self):
                return {"eng": eng.name}

        # the run itself does nothing here: only the bookkeeping around it is under test
        with mock.patch.object(dashboard.engine, "run", return_value=Report()), \
             mock.patch.object(dashboard.report_mod, "write", return_value=None):
            manager.start(eng, [1], profile="light", jobs=1, deep=False, active=False,
                          inject=False)
            for _ in range(50):
                if not manager.busy():
                    break
                time.sleep(0.02)
        labels = [e.get("label") for e in manager.events if e.get("kind") == "done"]
        self.assertNotIn("subfinder", labels, "the previous run's event must be gone")


class TestPhaseNotes(unittest.TestCase):
    def test_notes_do_not_leak_between_phases(self):
        from reconx.governor import Governor
        from reconx.phases import Ctx
        from reconx.runner import Runner

        eng = make_eng()
        gov = Governor.auto("light", 2)
        runner = Runner(gov, eng.logs, eng.artifacts, dry_run=True)
        ctx = Ctx(eng=eng, runner=runner, gov=gov, deep=False, active=True,
                  inject=False, opts={})
        ctx.notes.append("from phase 3")
        original = phases.DISPATCH[1]
        phases.DISPATCH[1] = lambda ctx: {"count": 0, "artifacts": [], "tools": [], "notes": []}
        try:
            phases.run_phase(ctx, 1)
        finally:
            phases.DISPATCH[1] = original
        notes = eng.meta["phases"]["1"].get("notes") or []
        self.assertNotIn("from phase 3", notes)


if __name__ == "__main__":
    unittest.main()
