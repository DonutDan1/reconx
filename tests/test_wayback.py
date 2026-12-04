"""Wayback harvest: parsed, additive, and never the only copy.

Field failure this covers: a phase-7 re-run whose fetch came back empty rebuilt
`urls_all.txt` from nothing, so a 20,003-URL harvest became 8 lines and the only
copy was gone. Harvesting now unions, archives the raw response, and can be
re-run on its own with `reconx wayback`.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx import wayback as wb


SAMPLE = json.dumps([
    ["original"],
    ["https://acme.com/"],
    ["https://acme.com/checkout?x=1"],
    ["https://explore.acme.com/en/isr/legal"],
    ["ftp://ignored.example/x"],
    ["https://acme.com/"],
])


class TestParse(unittest.TestCase):
    def test_header_row_is_skipped_and_entries_deduped(self):
        urls = wb.parse_cdx(SAMPLE)
        self.assertEqual(urls, ["https://acme.com/",
                                "https://acme.com/checkout?x=1",
                                "https://explore.acme.com/en/isr/legal"])

    def test_flat_list_is_accepted(self):
        self.assertEqual(wb.parse_cdx('["https://a.example/", "https://b.example/"]'),
                         ["https://a.example/", "https://b.example/"])

    def test_garbage_is_empty_not_an_exception(self):
        self.assertEqual(wb.parse_cdx("<html>502</html>"), [])
        self.assertEqual(wb.parse_cdx(""), [])
        self.assertEqual(wb.parse_cdx("{}"), [])


class TestHarvest(unittest.TestCase):
    def test_domain_is_normalised_and_urls_returned(self):
        calls = []

        def fake_fetch(url, timeout=240, retries=3):
            calls.append(url)
            return SAMPLE

        original = wb._fetch
        wb._fetch = fake_fetch
        try:
            result = wb.harvest("*.Acme.com.")
        finally:
            wb._fetch = original
        self.assertEqual(result["domain"], "acme.com")
        self.assertEqual(len(result["urls"]), 3)
        self.assertIn("matchType=domain", calls[0])

    def test_second_endpoint_is_tried_when_the_first_is_empty(self):
        responses = iter([json.dumps([["original"]]), SAMPLE])
        calls = []

        def fake_fetch(url, timeout=240, retries=3):
            calls.append(url)
            return next(responses)

        original = wb._fetch
        wb._fetch = fake_fetch
        try:
            result = wb.harvest("acme.com")
        finally:
            wb._fetch = original
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(result["urls"]), 3)

    def test_failure_raises_harvest_error(self):
        original = wb._fetch

        def boom(url, timeout=240, retries=3):
            raise wb.HarvestError("connection refused")

        wb._fetch = boom
        try:
            with self.assertRaises(wb.HarvestError):
                wb.harvest("acme.com")
        finally:
            wb._fetch = original

    def test_bad_domain_is_rejected(self):
        with self.assertRaises(wb.HarvestError):
            wb.harvest("not-a-domain")


class TestPreservation(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.result = {"domain": "acme.com", "urls": ["https://acme.com/a", "https://acme.com/b"],
                       "raw": SAMPLE, "fetched": 1_796_000_000, "endpoint": "x"}

    def test_save_unions_and_archives_raw(self):
        first = wb.save(self.result, artifacts=self.tmp)
        self.assertEqual(first["total"], 2)
        # a later, smaller harvest must not shrink the list
        second = wb.save({"urls": ["https://acme.com/c"], "raw": SAMPLE, "domain": "acme.com",
                          "fetched": 1_796_000_100}, artifacts=self.tmp)
        self.assertEqual(second["total"], 3)
        self.assertEqual(second["added"], 1)
        self.assertTrue(Path(first["raw"]).exists())
        self.assertTrue(Path(second["raw"]).exists())
        self.assertNotEqual(first["raw"], second["raw"], "raw harvests must be timestamped")

    def test_urls_all_is_unioned_too(self):
        (self.tmp / "urls_all.txt").write_text("https://acme.com/seen\n", encoding="utf-8")
        saved = wb.save(self.result, artifacts=self.tmp)
        self.assertEqual(saved["urls_all"], 3)
        text = (self.tmp / "urls_all.txt").read_text()
        self.assertIn("https://acme.com/seen", text)
        self.assertIn("https://acme.com/a", text)

    def test_save_to_a_plain_file(self):
        out = self.tmp / "harvest.txt"
        saved = wb.save(self.result, out=out)
        self.assertEqual(saved["total"], 2)
        self.assertTrue(out.exists())
        self.assertTrue(out.with_suffix(".json").exists())


class TestMergeIsAdditive(unittest.TestCase):
    """ctx.merge used to unlink the target: a quiet re-run erased the corpus."""

    def test_merge_keeps_existing_lines(self):
        from reconx import phases as phases_mod
        from reconx.governor import Governor
        from reconx.runner import Runner, write_lines
        from reconx.state import Engagement

        tmp = Path(tempfile.mkdtemp())
        base = tmp / "engagements"
        base.mkdir()
        eng = Engagement.create("example.com", base, "eng", owner="local")
        write_lines(eng.artifact("urls_all.txt"), ["https://example.com/old"])
        write_lines(eng.artifact("urls_katana.txt"), ["https://example.com/new"])

        runner = Runner(Governor.auto("light"), eng.logs, eng.artifacts)
        ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=Governor.auto("light"),
                             opts={"caps": {}})
        added = ctx.merge(["urls_katana.txt"], "urls_all.txt")
        self.assertEqual(added, 1)
        lines = eng.artifact("urls_all.txt").read_text().splitlines()
        self.assertEqual(sorted(lines), ["https://example.com/new", "https://example.com/old"])

    def test_phase7_keeps_a_previous_harvest_when_the_fetch_returns_nothing(self):
        from reconx import phases as phases_mod
        from reconx.governor import Governor
        from reconx.runner import Runner, write_lines
        from reconx.state import Engagement

        tmp = Path(tempfile.mkdtemp())
        base = tmp / "engagements"
        base.mkdir()
        eng = Engagement.create("example.com", base, "eng", owner="local")
        write_lines(eng.artifact("alive.txt"), ["https://example.com"])
        write_lines(eng.artifact("urls_cdx.txt"), ["https://example.com/archived"])
        write_lines(eng.artifact("urls_all.txt"), ["https://example.com/archived"])

        gov = Governor.auto("light")
        runner = Runner(gov, eng.logs, eng.artifacts, dry_run=False)
        ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, opts={"caps": {}})

        # every tool "fails" silently: no new URLs at all
        ctx.runner.run = lambda argv, out=None, **kw: __import__(
            "reconx.runner", fromlist=["Result"]).Result(argv, 1, None, 0, 0.0)
        phases_mod.run_phase(ctx, 7)

        self.assertEqual(eng.artifact("urls_cdx.txt").read_text().strip(),
                         "https://example.com/archived")
        self.assertIn("https://example.com/archived",
                      eng.artifact("urls_all.txt").read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
