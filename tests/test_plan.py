"""The tool plan: which tools run, and in what order."""
import os
import tempfile
import inspect
import unittest
from pathlib import Path

from reconx import plan, settings


class PlanCase(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self._old = os.environ.get("RECONX_HOME")
        os.environ["RECONX_HOME"] = str(self.home)
        # settings.load() is a process-wide singleton: point it at this test's home
        settings.reload()

    def tearDown(self):
        if self._old is None:
            os.environ.pop("RECONX_HOME", None)
        else:
            os.environ["RECONX_HOME"] = self._old
        settings.reload()


class TestPlanDefaults(PlanCase):
    def test_every_phase_has_an_order_and_is_fully_enabled(self):
        d = plan.defaults()
        self.assertEqual(sorted(d, key=int), [str(n) for n in range(1, 15)])
        for phase, entry in d.items():
            with self.subTest(phase=phase):
                self.assertEqual(entry["order"], entry["enabled"])

    def test_default_order_matches_the_phase_source(self):
        self.assertEqual(plan.STEPS[9][:3], ("feroxbuster", "dirsearch", "ffuf"))
        self.assertEqual(plan.STEPS[1][0], "subfinder")

    def test_useful_chain_is_a_subset_of_the_default(self):
        useful = plan.useful_chain()
        for phase, entry in useful.items():
            with self.subTest(phase=phase):
                self.assertLessEqual(set(entry["enabled"]), set(plan.STEPS[int(phase)]))


class TestPlanPersistence(PlanCase):
    def test_save_and_load_round_trip(self):
        plan.save({"1": {"order": ["crt.sh", "subfinder"], "enabled": ["crt.sh"]}})
        loaded = plan.load()
        self.assertEqual(loaded["1"]["enabled"], ["crt.sh"])
        # the order is completed with whatever the phase knows, so nothing is lost
        self.assertIn("subfinder", loaded["1"]["order"])

    def test_unknown_tools_are_dropped(self):
        plan.save({"9": {"order": ["nope", "bfac"], "enabled": ["nope", "bfac"]}})
        loaded = plan.load()
        self.assertEqual(loaded["9"]["enabled"], ["bfac"])
        self.assertNotIn("nope", loaded["9"]["order"])

    def test_reset_restores_the_default(self):
        plan.save({"1": {"order": [], "enabled": []}})
        plan.reset()
        self.assertEqual(plan.load()["1"]["enabled"], list(plan.STEPS[1]))

    def test_useful_preset(self):
        plan.reset(useful=True)
        self.assertEqual(plan.load()["1"]["enabled"], list(plan.USEFUL_CHAIN[1]))

    def test_plan_survives_a_settings_reload(self):
        plan.save({"1": {"order": list(plan.STEPS[1]), "enabled": ["subfinder"]}})
        store = settings.Settings(self.home / "settings.json")
        store.load()
        self.assertIn("plan", store.data)
        self.assertEqual(store.data["plan"]["1"]["enabled"], ["subfinder"])


class TestPlanQueries(PlanCase):
    def test_allows_is_true_by_default(self):
        self.assertTrue(plan.allows("subfinder", 1))
        self.assertTrue(plan.allows("anything", None))

    def test_allows_honours_a_disabled_tool(self):
        plan.save({"1": {"order": list(plan.STEPS[1]), "enabled": ["crt.sh"]}})
        self.assertTrue(plan.allows("crt.sh", 1))
        self.assertFalse(plan.allows("subfinder", 1))

    def test_order_keys_follows_the_plan(self):
        plan.save({"1": {"order": ["crt.sh", "subfinder", "assetfinder"], "enabled": ["crt.sh", "subfinder"]}})
        self.assertEqual(plan.order_keys(1, ["subfinder", "assetfinder", "crt.sh"]),
                         ["crt.sh", "subfinder"])

    def test_untracked_keys_keep_their_position(self):
        """anew/dnsx are named by a round but called through a phase helper."""
        self.assertEqual(plan.order_keys(5, ["anew", "dnsx", "httpx"]),
                         ["anew", "dnsx", "httpx"])

    def test_phase_without_a_plan_passes_everything_through(self):
        self.assertEqual(plan.order_keys(None, ["a", "b"]), ["a", "b"])


class TestPlanEnforcement(PlanCase):
    def test_ctx_on_skips_a_disabled_tool(self):
        from reconx.governor import Governor
        from reconx.phases import Ctx
        from reconx.runner import Runner
        from reconx.state import Engagement

        base = self.home / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "ex", owner="local")
        gov = Governor.auto("light", 2)
        ctx = Ctx(eng=eng, runner=Runner(gov, eng.logs, eng.artifacts), gov=gov,
                  deep=False, active=False, inject=False, opts={})
        ctx.phase = 1
        self.assertTrue(ctx.on("subfinder"))
        plan.save({"1": {"order": list(plan.STEPS[1]), "enabled": ["crt.sh"]}})
        self.assertFalse(ctx.on("subfinder"), "a disabled tool must not be invoked")
        self.assertTrue(ctx.on("crt.sh"))

    def test_ctx_on_still_requires_the_binary(self):
        from reconx.governor import Governor
        from reconx.phases import Ctx
        from reconx.runner import Runner
        from reconx.state import Engagement

        base = self.home / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "ex", owner="local")
        gov = Governor.auto("light", 2)
        ctx = Ctx(eng=eng, runner=Runner(gov, eng.logs, eng.artifacts), gov=gov,
                  deep=False, active=False, inject=False, opts={})
        ctx.phase = 1
        self.assertFalse(ctx.on("definitely-not-installed"))


class TestPlanInViews(PlanCase):
    def test_workflow_round_shows_only_enabled_tools_in_plan_order(self):
        from reconx import workflow
        from reconx.state import Engagement

        base = self.home / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "ex", owner="local")
        plan.save({"1": {"order": ["crt.sh", "subfinder"], "enabled": ["crt.sh", "subfinder"]}})
        built = workflow.build(eng)
        keys = [t["key"] for t in built["rounds"][0]["tools"]]
        self.assertEqual(keys, ["crt.sh", "subfinder"])

    def test_overview_phase_payload_carries_the_planned_tools(self):
        from reconx import dashboard

        rows = dashboard._phases_in_workflow_order()
        phase1 = next(r for r in rows if r["id"] == 1)
        self.assertEqual(phase1["tools"][0], "subfinder")

    def test_settings_has_an_accordion_and_a_plan_card(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("settingsAccordion", page)
        self.assertIn('id="planCard"', page)
        for needle in ("data-plan-chk", "data-plan-move", "planUseful", "planDefault"):
            self.assertIn(needle, page)



class TestWorkflowUnion(PlanCase):
    """A tool added to a phase must appear in the round, not only in the plan editor."""

    def test_round_shows_tools_the_tuple_predates(self):
        from reconx import workflow
        from reconx.state import Engagement

        base = self.home / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "ex", owner="local")
        built = workflow.build(eng)
        js_round = next(r for r in built["rounds"] if r.get("phase") == 8)
        keys = [t["key"] for t in js_round["tools"]]
        self.assertIn("js-recon", keys)
        self.assertIn("gitleaks", keys)
        self.assertIn("trufflehog", keys)

    def test_one_round_per_phase_in_dependency_order(self):
        """Rounds used to repeat phase 5 three times and split phase 7 in two; the same
        phase appearing twice means the same httpx pass paid for twice and a UI that
        asked the operator to decide something the graph already knew."""
        from reconx import workflow
        from reconx.state import Engagement

        base = self.home / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "ex", owner="local")
        built = workflow.build(eng)
        phases = [r["phase"] for r in built["rounds"]]
        self.assertEqual(len(phases), len(set(phases)), "a phase must own one round")
        self.assertEqual(sorted(phases), list(range(1, 15)), "every phase has a home")
        self.assertEqual([r["round"] for r in built["rounds"]], list(range(1, 15)))
        # parameters are part of phase 7's round, not a round of their own
        urls = next(r for r in built["rounds"] if r["phase"] == 7)
        self.assertIn("arjun", [t["key"] for t in urls["tools"]])

    def test_every_new_js_tool_has_a_single_tool_recipe(self):
        from reconx import plan, toollib

        for key in plan.STEPS[8]:
            with self.subTest(tool=key):
                self.assertIn(key, toollib.TOOLS, "the Workflow card could not run it")



class TestRoundNumbering(PlanCase):
    """Rounds are the flow: 1..n, no gaps, and no second numbering inside a title."""

    def test_rounds_are_numbered_1_to_n(self):
        from reconx import workflow

        numbers = [spec["round"] for spec in workflow.ROUNDS]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))

    def test_titles_do_not_restate_a_round_number(self):
        import re

        from reconx import workflow

        for spec in workflow.ROUNDS:
            with self.subTest(round=spec["round"]):
                self.assertIsNone(re.search(r"\bRound\s*\d+", spec["title"]),
                                  f"round {spec['round']} title renumbers itself")
                self.assertTrue(spec["title"].strip())

    def test_every_round_has_a_phase_and_a_why(self):
        from reconx import phases, workflow

        for spec in workflow.ROUNDS:
            with self.subTest(round=spec["round"]):
                self.assertIn(spec["phase"], phases.PHASES)
                self.assertTrue(spec.get("why"))



class TestPlanMatchesCode(unittest.TestCase):
    """The plan the UI renders must be the order the engine runs.

    Derived from the phase source, so a reordering in phases.py that forgets plan.STEPS
    fails here instead of showing an operator a chain that is not the one executed.
    """

    def _actual(self) -> dict[int, list[str]]:
        import re

        from reconx import phases

        source = inspect.getsource(phases)
        starts = [(m.start(), int(m.group(1)))
                  for m in re.finditer(r"def phase(\d+)_\w+\(ctx: Ctx\)", source)]
        actual: dict[int, list[str]] = {}
        for index, (position, number) in enumerate(starts):
            end = starts[index + 1][0] if index + 1 < len(starts) else len(source)
            body = source[position:end]
            keys: list[str] = []
            for match in re.finditer(r'ctx\.on\("([a-z0-9.-]+)"\)', body):
                if match.group(1) not in keys:
                    keys.append(match.group(1))
            actual[number] = keys
        return actual

    def test_every_phase_declares_its_tools_in_execution_order(self):
        from reconx import plan

        actual = self._actual()
        for number, keys in actual.items():
            declared = list(plan.STEPS.get(number, ()))
            with self.subTest(phase=number):
                # every tool the code gates on is planned, in the same relative order
                planned_order = [k for k in declared if k in keys]
                code_order = [k for k in keys if k in declared]
                self.assertEqual(planned_order, code_order,
                                 f"phase {number}: plan says {planned_order}, "
                                 f"code runs {code_order}")

    def test_dependency_order_is_respected(self):
        from reconx import plan

        # cheap/local before slow/network, discovery before its consumers
        self.assertLess(plan.STEPS[13].index("dnsx"), plan.STEPS[13].index("subzy"))
        self.assertLess(plan.STEPS[8].index("gitleaks"), plan.STEPS[8].index("js-recon"))
        self.assertLess(plan.STEPS[8].index("trufflehog"), plan.STEPS[8].index("jsleak"))
        self.assertLess(plan.STEPS[5].index("httpx"), plan.STEPS[5].index("gowitness"))
        self.assertLess(plan.STEPS[11].index("naabu"), plan.STEPS[11].index("nmap"))
        self.assertLess(plan.STEPS[7].index("katana"), plan.STEPS[7].index("arjun"))

    def test_chained_phases_cannot_be_reordered(self):
        from reconx import plan

        for number in (2, 5, 7, 8, 14):
            self.assertNotIn(number, plan.ORDERING_PHASES)


if __name__ == "__main__":
    unittest.main()
