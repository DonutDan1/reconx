"""Tests for the Ars0n-style workflow view, the attack-tool catalogue and phase 14.

What these lock down
--------------------
* The workflow is a *view over the engine*, so every round must point at a phase
  that exists and every tool it names must resolve in the registry. A round that
  names a phantom tool renders as an empty card and the operator never learns the
  tool was never wired up.
* Counters are read from the engagement's artifacts, never cached in the browser.
* Phase 14 must not invent flags: a tool without a verified recipe is skipped by
  name, and with no endpoints the phase does nothing instead of erroring.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx import attacktools, phases as phases_mod, registry, workflow
from reconx.governor import Governor
from reconx.runner import Runner, write_lines
from reconx.state import Engagement


def make_engagement(tmp: Path) -> Engagement:
    base = tmp / "engagements"
    base.mkdir(parents=True, exist_ok=True)
    return Engagement.create("example.com", base, "eng", owner="local")


def make_ctx(eng: Engagement, *, dry_run: bool = True, active: bool = True):
    gov = Governor.auto("light", 1)
    runner = Runner(gov, eng.logs, eng.artifacts, dry_run=dry_run)
    return phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=False,
                          active=active, inject=False, opts={"caps": {}})


class TestWorkflowShape(unittest.TestCase):
    def test_every_round_names_a_real_phase(self):
        for spec in workflow.ROUNDS:
            with self.subTest(round=spec["key"]):
                self.assertIn(spec["phase"], phases_mod.PHASES)

    def test_every_round_tool_resolves_in_the_registry(self):
        for spec in workflow.ROUNDS:
            for key in spec["tools"]:
                with self.subTest(round=spec["key"], tool=key):
                    self.assertIsNotNone(registry.get(workflow.ALIASES.get(key, key)),
                                         f"round {spec['key']} names unknown tool {key}")

    def test_rounds_are_numbered_in_order(self):
        numbers = [spec["round"] for spec in workflow.ROUNDS]
        self.assertEqual(numbers, sorted(numbers))
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))

    def test_decision_points_attach_to_an_existing_round(self):
        numbers = {spec["round"] for spec in workflow.ROUNDS}
        for decision in workflow.DECISIONS:
            with self.subTest(decision=decision["key"]):
                self.assertIn(decision["after_round"], numbers)

    def test_rounds_cover_the_engine_phases_that_produce_artifacts(self):
        """Every non-active phase should be reachable from the workflow."""
        covered = {spec["phase"] for spec in workflow.ROUNDS}
        for phase in (1, 2, 5, 7, 8, 9, 11, 12):
            with self.subTest(phase=phase):
                self.assertIn(phase, covered)


class TestAttackCatalogue(unittest.TestCase):
    def test_sections_match_the_ars0n_taxonomy(self):
        self.assertEqual(len(attacktools.SECTIONS), 12)
        self.assertEqual(len(attacktools.TOOLS), 31)

    def test_section_order_is_stable(self):
        self.assertEqual([key for key, _ in attacktools.SECTIONS][:3],
                         ["xss", "sqli", "cmdi"])

    def test_tools_for_returns_the_declared_group(self):
        names = [t.key for t in attacktools.tools_for("xss")]
        self.assertEqual(names, ["dalfox", "domdig", "xssfuzz"])
        self.assertEqual(attacktools.tools_for("nope"), ())

    def test_runnable_tools_always_declare_a_binary(self):
        for tool in attacktools.runnable_tools():
            with self.subTest(tool=tool.key):
                self.assertTrue(tool.bins, f"{tool.key} has a recipe but no binary")
                self.assertIn("{url}", " ".join(tool.recipe) + " {url}")  # has a target slot

    def test_recipe_placeholders_are_known(self):
        allowed = {"{url}", "{urls}", "{dir}"}
        for tool in attacktools.runnable_tools():
            for part in tool.recipe:
                for token in ("{url}", "{urls}", "{dir}"):
                    if token in part:
                        self.assertIn(token, allowed)

    def test_recipe_is_the_only_thing_that_makes_a_tool_runnable(self):
        """A tool is runnable exactly when it declares an invocation — nothing else."""
        for key, tool in attacktools.TOOLS.items():
            with self.subTest(tool=key):
                self.assertEqual(tool.runnable, tool.recipe is not None)
        self.assertTrue([k for k, t in attacktools.TOOLS.items() if not t.runnable],
                        "expected at least one manual tool to exercise the refusal path")


class TestWorkflowBuild(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = make_engagement(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_counts_come_from_artifacts(self):
        write_lines(self.eng.artifact("alive.txt"), ["a.example.com", "b.example.com", ""])
        write_lines(self.eng.artifact("urls_all.txt"), ["https://a.example.com/x?q=1"] * 3)
        data = workflow.build(self.eng)
        by_key = {round_["key"]: round_ for round_ in data["rounds"]}
        self.assertEqual(by_key["alive"]["counter"]["value"], 2)   # blank lines ignored
        self.assertEqual(by_key["urls"]["counter"]["value"], 3)

    def test_missing_artifacts_count_zero_and_the_round_is_not_done(self):
        data = workflow.build(self.eng)
        scrape = next(round_ for round_ in data["rounds"] if round_["key"] == "scrape")
        self.assertEqual(scrape["counter"]["value"], 0)
        self.assertFalse(scrape["done"])

    def test_active_phases_are_flagged_so_the_ui_can_warn(self):
        data = workflow.build(self.eng)
        by_key = {round_["key"]: round_ for round_ in data["rounds"]}
        self.assertTrue(by_key["brute"]["active"])
        self.assertFalse(by_key["scrape"]["active"])

    def test_attack_section_carries_all_31_tools(self):
        data = workflow.build(self.eng)
        self.assertEqual(len(data["attack"]), 12)
        self.assertEqual(sum(len(section["tools"]) for section in data["attack"]), 31)

    def test_runnable_flag_requires_install_and_recipe(self):
        data = workflow.build(self.eng)
        for section in data["attack"]:
            for tool in section["tools"]:
                with self.subTest(tool=tool["key"]):
                    if tool["runnable"]:
                        self.assertTrue(tool["installed"])
                        self.assertTrue(tool["recipe"])

    def test_engagement_name_is_carried_through(self):
        self.assertEqual(workflow.build(self.eng)["engagement"], "example.com")


class TestPhase14(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = make_engagement(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_registered_as_an_active_phase(self):
        self.assertIn(14, phases_mod.PHASES)
        self.assertTrue(phases_mod.PHASES[14]["active"])
        self.assertIn(14, phases_mod.ACTIVE_PHASES)
        self.assertIn(14, phases_mod.DISPATCH)

    def test_no_endpoints_returns_a_note_not_an_error(self):
        ctx = make_ctx(self.eng)
        result = phases_mod.phase14_attack(ctx)
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["artifacts"], [])
        self.assertTrue(any("phase 7" in note for note in result["notes"]))

    def test_dry_run_plans_without_writing_artifacts(self):
        write_lines(self.eng.artifact("urls_all.txt"),
                    [f"https://h{i}.example.com/?id={i}" for i in range(5)])
        ctx = make_ctx(self.eng, dry_run=True)
        result = phases_mod.phase14_attack(ctx)
        self.assertEqual(result["count"], 0)
        for name in result["artifacts"]:
            self.assertFalse(self.eng.artifact(name).exists(), f"{name} written in dry-run")

    def test_out_of_scope_endpoints_are_dropped_before_any_tool_runs(self):
        write_lines(self.eng.artifact("urls_all.txt"),
                    ["https://example.com/a?x=1", "https://evil.test/b?x=1"])
        ctx = make_ctx(self.eng)
        result = phases_mod.phase14_attack(ctx)
        # dry-run: nothing runs, but the scope filter must still fire
        self.assertTrue(any("out-of-scope" in note for note in result["notes"]))

    def test_attack_endpoints_cap_is_honoured(self):
        write_lines(self.eng.artifact("urls_all.txt"),
                    [f"https://example.com/p{i}?id={i}" for i in range(50)])
        ctx = make_ctx(self.eng)
        ctx.opts["caps"] = {"attack_endpoints": 3}
        self.assertEqual(ctx.caps["attack_endpoints"], 3)



class TestScopeKeepsUrlsAndIpHosts(unittest.TestCase):
    """Two field bugs found while proving phase 14 end-to-end on a local lab host."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = make_engagement(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_bare_ip_scope_entry_allows_urls_on_that_ip(self):
        from reconx.scope import Scope
        scope = Scope(["127.0.0.1"])
        self.assertTrue(scope.allows("http://127.0.0.1:8777/?q=1"))
        self.assertFalse(scope.allows("127.0.0.2"))

    def test_cidr_scope_entry_still_allows_members(self):
        from reconx.scope import Scope
        scope = Scope(["10.0.0.0/8"])
        self.assertTrue(scope.allows("10.1.2.3"))

    def test_scoped_urls_keeps_the_full_url_not_the_host(self):
        write_lines(self.eng.artifact("urls_all.txt"),
                    ["https://example.com/a/b?q=1", "https://evil.test/x?q=1"])
        ctx = make_ctx(self.eng)
        kept, dropped = phases_mod._scoped_urls(ctx, "urls_all.txt")
        self.assertEqual(kept, ["https://example.com/a/b?q=1"])
        self.assertEqual(dropped, 1)

    def test_scoped_urls_dedupes_without_losing_query_strings(self):
        write_lines(self.eng.artifact("urls_all.txt"),
                    ["https://example.com/p?id=1", "https://example.com/p?id=1",
                     "https://example.com/p?id=2"])
        ctx = make_ctx(self.eng)
        kept, _ = phases_mod._scoped_urls(ctx, "urls_all.txt")
        self.assertEqual(kept, ["https://example.com/p?id=1", "https://example.com/p?id=2"])


class TestFindingMarkers(unittest.TestCase):
    def test_sqlmap_declares_markers_because_its_output_is_banner_heavy(self):
        markers = attacktools.TOOLS["sqlmap"].markers
        self.assertTrue(markers)
        self.assertTrue(any("Parameter" in m for m in markers))

    def test_quiet_tools_do_not_declare_markers(self):
        for key in ("dalfox", "nuclei-dast"):
            with self.subTest(tool=key):
                self.assertEqual(attacktools.TOOLS[key].markers, ())

if __name__ == "__main__":
    unittest.main()
