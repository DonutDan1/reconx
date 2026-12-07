"""Metadata tab: parameters, secrets (redacted) and the artifact inventory."""
import json
import tempfile
import unittest
from pathlib import Path

from reconx import findings
from reconx.state import Engagement


def make_eng():
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    return Engagement.create("example.com", base, "ex", owner="local")


class TestRedaction(unittest.TestCase):
    def test_a_key_is_recognisable_but_unusable(self):
        out = findings.redact("AKIAIOSFODNN7EXAMPLE")
        self.assertTrue(out.startswith("AKIAIO"))
        self.assertNotIn("FODNN7EXAMPLE", out)
        self.assertIn("chars", out)

    def test_short_values_are_hidden_entirely(self):
        self.assertEqual(findings.redact("abc123"), "******")

    def test_a_private_key_header_is_not_redacted(self):
        self.assertIn("BEGIN", findings.redact("-----BEGIN RSA PRIVATE KEY-----"))


class TestSecrets(unittest.TestCase):
    def test_reads_the_tab_separated_sweep(self):
        eng = make_eng()
        (eng.artifacts / "secrets.txt").write_text(
            "app.js\tgithub_pat\tghp_" + "a" * 36 + "\n"
            "bundle.js\taws_access_key\tAKIAIOSFODNN7EXAMPLE\n")
        rows = findings.parse_secrets(eng)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["rule"], "github_pat")
        self.assertEqual(rows[0]["severity"], "high")
        self.assertEqual(rows[1]["severity"], "critical")
        self.assertNotIn("IOSFODNN7EXAMPLE", json.dumps(rows))

    def test_reads_trufflehog_jsonl_and_marks_verified(self):
        eng = make_eng()
        (eng.artifacts / "secrets_trufflehog.jsonl").write_text(json.dumps({
            "DetectorName": "AWSPair", "Raw": "AKIAIOSFODNN7EXAMPLE", "Verified": True,
            "SourceMetadata": {"Data": {"Filesystem": {"file": "dist/app.js"}}}}) + "\n")
        rows = findings.parse_secrets(eng)
        self.assertEqual(len(rows), 1)
        self.assertIn("verified", rows[0]["rule"])
        self.assertEqual(rows[0]["severity"], "high")
        self.assertEqual(rows[0]["source"], "dist/app.js")

    def test_duplicates_collapse(self):
        eng = make_eng()
        line = "a.js\tgeneric_cred\tapi_key = \"supersecretvalue123\"\n"
        (eng.artifacts / "secrets.txt").write_text(line * 4)
        self.assertEqual(len(findings.parse_secrets(eng)), 1)

    def test_categories_count_by_rule(self):
        rows = [{"rule": "github_pat"}, {"rule": "github_pat"}, {"rule": "jwt"}]
        self.assertEqual(findings.secret_categories(rows), {"github_pat": 2, "jwt": 1})


class TestParameters(unittest.TestCase):
    def test_groups_by_endpoint_and_lists_names(self):
        eng = make_eng()
        (eng.artifacts / "params.txt").write_text(
            "https://a.example.com/search?q=1&page=2\n"
            "https://a.example.com/search?q=2\n"
            "https://b.example.com/item?id=9\n")
        rows = findings.parse_params(eng)
        self.assertEqual(len(rows), 3)
        first = rows[0]
        self.assertEqual(first["names"], ["q", "page"])
        self.assertEqual(first["host"], "a.example.com")
        self.assertEqual(findings.param_categories(rows),
                         {"a.example.com": 2, "b.example.com": 1})

    def test_reads_arjun_json(self):
        eng = make_eng()
        (eng.artifacts / "arjun_params.txt").write_text(json.dumps(
            {"https://a.example.com/api": ["id", "token"]}))
        rows = findings.parse_params(eng)
        self.assertEqual(rows[0]["names"], ["id", "token"])
        self.assertIn("arjun", rows[0]["sources"])

    def test_no_artifacts_is_empty_not_an_error(self):
        self.assertEqual(findings.parse_params(make_eng()), [])


class TestOther(unittest.TestCase):
    def test_inventory_carries_the_phase_that_made_it(self):
        eng = make_eng()
        (eng.artifacts / "dirs.txt").write_text("https://a/x\nhttps://a/y\n")
        rows = findings.other_metadata(eng)
        self.assertEqual(rows[0]["artifact"], "dirs.txt")
        self.assertEqual(rows[0]["lines"], 2)
        self.assertEqual(rows[0]["phase"], 6)      # directories are phase 6

    def test_summary_counts(self):
        eng = make_eng()
        (eng.artifacts / "secrets.txt").write_text("a.js\tjwt\teyJabc\n")
        (eng.artifacts / "params.txt").write_text("https://a/?x=1\n")
        data = findings.summary(eng)
        self.assertEqual(data["counts"]["secrets"], 1)
        self.assertEqual(data["counts"]["params"], 1)


class TestApiAndUi(unittest.TestCase):
    def test_api_route_exists(self):
        import inspect

        from reconx import dashboard

        self.assertIn('"/api/findings"', inspect.getsource(dashboard))

    def test_ui_has_the_four_sections(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ("sectParams", "sectSecrets", "sectOther", "metaSect",
                       "findingsRender", "redacted"):
            self.assertIn(needle, page)


class TestCaching(unittest.TestCase):
    """The overview strip polls /api/state every second; parsing must not run each time."""

    def test_an_unchanged_project_is_parsed_once(self):
        from reconx import findings

        eng = make_eng()
        (eng.artifacts / "params.txt").write_text("https://a/x?id=1\n")
        findings.summary_cached(eng)
        first = findings._CACHE[str(eng.root)]
        findings.summary_cached(eng)
        self.assertIs(findings._CACHE[str(eng.root)], first, "the cache entry was replaced")

    def test_a_rewritten_artifact_invalidates_it(self):
        import time

        from reconx import findings

        eng = make_eng()
        (eng.artifacts / "params.txt").write_text("https://a/x?id=1\n")
        self.assertEqual(findings.counts_cached(eng)["params"], 1)
        time.sleep(0.01)
        (eng.artifacts / "params.txt").write_text(
            "https://a/x?id=1\nhttps://a/y?q=2\nhttps://a/z?r=3\n")
        self.assertEqual(findings.counts_cached(eng)["params"], 3)

    def test_counts_are_the_lengths_of_the_tables(self):
        from reconx import findings

        eng = make_eng()
        (eng.artifacts / "params.txt").write_text("https://a/x?id=1\n")
        (eng.artifacts / "takeover_candidates.txt").write_text("a -> x.s3.amazonaws.com\n")
        counts = findings.counts_cached(eng)
        self.assertEqual(set(counts), {"params", "secrets", "other"})
        self.assertEqual(counts["other"], len(findings.other_metadata(eng)))
