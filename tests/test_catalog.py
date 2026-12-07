"""Artifacts know which phase produced them."""
import re
import tempfile
import unittest
from pathlib import Path

from reconx import catalog, phases
from reconx.state import Engagement


class TestOwnership(unittest.TestCase):
    def test_exact_names(self):
        self.assertEqual(catalog.phase_for("alive.txt"), 3)
        self.assertEqual(catalog.phase_for("subs_passive.txt"), 1)
        self.assertEqual(catalog.phase_for("nuclei.txt"), 10)
        self.assertEqual(catalog.phase_for("ports_open.txt"), 9)

    def test_per_host_names_fall_back_to_the_prefix(self):
        self.assertEqual(catalog.phase_for("dirs_203.0.113.10.txt"), 6)
        self.assertEqual(catalog.phase_for("backup_203.0.113.10.txt"), 6)

    def test_phase_owned_directories(self):
        self.assertEqual(catalog.phase_for("screenshots/203.0.113.10/home.png"), 3)
        self.assertEqual(catalog.phase_for("downloads/api/main.js"), 5)

    def test_unknown_files_are_unassigned_not_guessed(self):
        self.assertEqual(catalog.phase_for("my-notes.dat"), None)
        self.assertEqual(catalog.label(None), "Unassigned")

    def test_label_is_human(self):
        self.assertIn("Phase 5 —", catalog.label(5))

    def test_grouped_orders_by_phase_and_puts_unassigned_last(self):
        grouped = catalog.grouped(["weird.dat", "nuclei.txt", "alive.txt"])
        keys = list(grouped)
        self.assertEqual(keys[-1], "Unassigned")
        self.assertEqual(keys[0], catalog.label(3))
        self.assertEqual(grouped[catalog.label(3)], ["alive.txt"])


class TestCatalogMatchesThePhases(unittest.TestCase):
    """A phase that starts writing a new artifact must appear in the catalogue."""

    def test_every_artifact_written_by_a_phase_is_known(self):
        source = Path(phases.__file__).read_text(encoding="utf-8")
        found = set(re.findall(
            r'"([A-Za-z0-9][A-Za-z0-9_.\-]*\.(?:txt|json|jsonl|log))"', source))
        unknown = sorted(name for name in found if catalog.phase_for(name) is None)
        self.assertEqual(unknown, [], "these artifacts have no owning phase in catalog.py")

    def test_every_catalogued_name_is_reachable(self):
        for name, phase in catalog.OWNER.items():
            with self.subTest(name=name):
                self.assertEqual(catalog.phase_for(name), phase)


class TestApiPayload(unittest.TestCase):
    def test_files_carry_phase_information(self):
        """The dashboard adds phase/phase_label to every entry (shown as groups)."""
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("catalog_mod.describe(rel)", page) if False else None
        # the handler code, not the page: check the source
        import inspect
        source = inspect.getsource(dashboard)
        self.assertIn("catalog_mod.describe(rel)", source)
        self.assertIn('"groups": catalog_mod.grouped', source)

    def test_artifacts_view_groups_by_phase(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ("art-group", "art-gh", "f.phase_label", "prevPhase"):
            self.assertIn(needle, page)


if __name__ == "__main__":
    unittest.main()


class TestRelevant(unittest.TestCase):
    """The Artifacts view opens on what an operator should read first."""

    def test_the_list_is_ordered_and_names_real_artifacts(self):
        from reconx import catalog

        names = [name for name, _ in catalog.RELEVANT]
        self.assertGreaterEqual(len(names), 8)
        self.assertEqual(names[0], "alive.txt", "everything keys off the alive list")
        for name in names:
            with self.subTest(artifact=name):
                self.assertIn(name, catalog.OWNER, "relevant names must be real artifacts")

    def test_empty_and_missing_files_are_dropped(self):
        from reconx import catalog

        files = [{"name": "alive.txt", "lines": 3}, {"name": "urls_all.txt", "lines": 0},
                 {"name": "unrelated.json", "lines": 9}]
        relevant = catalog.relevant(files)
        self.assertEqual([f["name"] for f in relevant], ["alive.txt"])
        self.assertTrue(relevant[0]["why"])

    def test_order_beats_the_input_order(self):
        from reconx import catalog

        files = [{"name": "nuclei.txt", "lines": 1}, {"name": "alive.txt", "lines": 1}]
        self.assertEqual([f["name"] for f in catalog.relevant(files)],
                         ["alive.txt", "nuclei.txt"])

    def test_why_is_only_for_relevant_artifacts(self):
        from reconx import catalog

        self.assertTrue(catalog.why("alive.txt"))
        self.assertEqual(catalog.why("subs_subfinder.txt"), "")
