"""Regression tests for phases 8 (JS/secrets) and 9 (directories).

Two field bugs motivated these:

* both phases touched ``ctx.artifacts``, which did not exist on ``Ctx`` — every
  run of the JavaScript phase or 9 died with ``AttributeError`` and recorded 0 results;
* the directory phase handed feroxbuster ``--output``, which wrote its config banner plus
  status-decorated lines into the artifact, so the phase "found" thousands of
  directories that were a YAML dump.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx import phases as phases_mod
from reconx.governor import Governor
from reconx.runner import Result, Runner, write_lines
from reconx.state import Engagement

AWS_KEY = "AKIAI" + "OSFODNN7EXAMPLE"  # doc-example AWS key



def make_ctx(tmp: Path, *, dry_run: bool = True, events: list | None = None):
    base = tmp / "engagements"
    base.mkdir(parents=True, exist_ok=True)
    eng = Engagement.create("example.com", base, "eng", owner="local")
    gov = Governor.auto("light", 1)
    events = events if events is not None else []
    runner = Runner(gov, eng.logs, eng.artifacts, dry_run=dry_run,
                    on_event=events.append)
    ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=False,
                        active=True, inject=False, opts={"caps": {}})
    return eng, ctx, events


class TestCtxDirectoryHandles(unittest.TestCase):
    def test_ctx_exposes_artifacts_and_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp))
            self.assertEqual(ctx.artifacts, eng.artifacts)
            self.assertEqual(ctx.logs, eng.logs)
            self.assertTrue(ctx.artifacts.is_dir())


class TestJsPhase(unittest.TestCase):
    def _seed(self, eng, js_urls):
        write_lines(eng.artifact("js_urls.txt"), js_urls)
        write_lines(eng.artifact("urls_all.txt"), js_urls)

    def test_runs_without_attribute_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp))
            self._seed(eng, ["https://example.com/app.js"])
            result = phases_mod.run_phase(ctx, 5)
            self.assertEqual(result["status"], "done", result)
            self.assertNotIn("AttributeError", " ".join(result.get("notes") or []))

    def test_filters_cloudflare_and_query_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, events = make_ctx(Path(tmp))
            self._seed(eng, [
                "https://example.com/app.js?v=1",
                "https://example.com/app.js?v=2",
                "https://example.com/cdn-cgi/challenge-platform/h/g/scripts/jsd/main.js?ray=abc",
                "https://example.com/static/other.js",
            ])
            result = phases_mod.run_phase(ctx, 5)
            self.assertEqual(result["status"], "done")
            planned = [" ".join(str(a) for a in e["argv"]) for e in events
                       if e.get("kind") == "plan"]
            curl_plans = [p for p in planned if p.startswith("curl") and ".js" in p]
            self.assertTrue(curl_plans, "no JS downloads planned")
            for plan in curl_plans:
                self.assertNotIn("cdn-cgi", plan)
            # ?v=1 and ?v=2 collapse to one download
            self.assertEqual(len([p for p in curl_plans if "app.js" in p]), 1, curl_plans)
            # dry run writes nothing, so check the plan instead of the artifact
            downloads = [p for p in curl_plans if "other.js" in p and ".map" not in p]
            self.assertEqual(len(downloads), 1, curl_plans)
            notes = " ".join(result.get("notes") or [])
            self.assertIn("Cloudflare", notes)

    def test_dry_run_does_not_truncate_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp))
            write_lines(eng.artifact("alive.txt"), ["https://example.com"])
            before = eng.artifact("alive.txt").read_text()
            phases_mod.run_phase(ctx, 3)
            self.assertEqual(eng.artifact("alive.txt").read_text(), before,
                             "a dry run must not erase collected hosts")

    def test_no_js_urls_is_a_note_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp))
            write_lines(eng.artifact("urls_all.txt"), ["https://example.com/page"])
            result = phases_mod.run_phase(ctx, 5)
            self.assertEqual(result["status"], "done")
            self.assertIn("no JS URLs", " ".join(result.get("notes") or []))


class TestJsToolParsing(unittest.TestCase):
    """jsluice and jsleak outputs used to be written and never read."""

    def test_jsleak_links_and_secrets(self):
        from reconx.phases import parse_jsleak

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "jsleak.txt"
            path.write_text(
                "[+] Found link: [https://example.com/x.js] in [https://example.com/a.js] \n"
                "[+] Found link: [font/woff2] in [https://example.com/a.js] \n"
                "[+] Found secret: [" + AWS_KEY + "] in [https://example.com/a.js] \n"
                "noise line\n", encoding="utf-8")
            links, secrets = parse_jsleak(path)
            self.assertEqual(links, ["https://example.com/x.js"])
            self.assertEqual(len(secrets), 1)
            self.assertIn("jsleak-secret", secrets[0])

    def test_jsluice_jsonl(self):
        from reconx.phases import parse_jsluice

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "jsluice.jsonl"
            path.write_text(
                '{"kind":"AWSAccessKey","data":{"key":"AKIA11...1111"},"filename":"a.js"}\n'
                "not json\n"
                '{"kind":"githubKey","data":{"key":"ghp_12...wxyz"},"filename":"b.js"}\n',
                encoding="utf-8")
            rows = parse_jsluice(path)
            self.assertEqual(len(rows), 2)
            self.assertIn("jsluice-AWSAccessKey", rows[0])

    def test_js_phase_folds_tool_output_into_secrets_and_links(self):
        from reconx.phases import run_phase
        from reconx.runner import write_lines as wl

        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp), dry_run=False)
            wl(eng.artifact("js_urls.txt"), ["https://example.com/a.js"])
            wl(eng.artifact("js_jsleak.txt"), [
                "[+] Found link: [https://example.com/api/v1] in [https://example.com/a.js]",
                "[+] Found link: [https://cdn.other-site.net/lib.js] in [https://example.com/a.js]",
                "[+] Found secret: [" + AWS_KEY + "] in [https://example.com/a.js]",
            ])
            wl(eng.artifact("js_jsluice_secrets.txt"), [
                '{"kind":"AWSAccessKey","data":{"key":"AKIA11...1111"},"filename":"a.js"}'])
            ctx.runner.run = lambda argv, out=None, **kw: Result(argv, 0, None, 0, 0.0)
            result = run_phase(ctx, 5)
            self.assertEqual(result["status"], "done", result)
            secrets = eng.artifact("secrets.txt").read_text()
            self.assertIn("jsleak-secret", secrets)
            self.assertIn("jsluice-AWSAccessKey", secrets)
            links = eng.artifact("js_links.txt").read_text().splitlines()
            self.assertEqual(links, ["https://example.com/api/v1"])   # CDN host dropped


class TestDirectoryPhase(unittest.TestCase):
    def _seed(self, eng):
        write_lines(eng.artifact("alive.txt"), ["https://example.com", "https://api.example.com"])
        write_lines(eng.artifact("urls_sensitive.txt"), ["https://example.com/.env"])

    def test_dry_run_completes_and_uses_silent_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, events = make_ctx(Path(tmp))
            self._seed(eng)
            result = phases_mod.run_phase(ctx, 6)
            self.assertEqual(result["status"], "done", result)
            plans = [" ".join(str(a) for a in e["argv"]) for e in events
                     if e.get("kind") == "plan"]
            ferox = [p for p in plans if p.startswith("feroxbuster")]
            self.assertTrue(ferox)
            self.assertIn("--silent", ferox[0])
            self.assertNotIn("--output", ferox[0])

    def test_messy_ferox_output_is_reduced_to_urls(self):
        """feroxbuster used to leave a config dump in the artifact."""
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp), dry_run=False)
            self._seed(eng)
            messy = eng.artifact("dirs_ferox.txt")
            messy.write_text(
                'Configuration {\n    kind: "configuration",\n'
                '    wordlist: "/usr/share/wordlists/x.txt",\n}\n'
                "https://example.com/admin\n\n"
                "https://example.com/backup.zip\n\n"
                "https://example.com/admin\n",
                encoding="utf-8")

            # stub the runner so no process is spawned; it just reports success
            def fake_run(argv, out=None, **kw):
                return Result(argv, 0, eng.artifact(out) if out else None, 0, 0.0)

            ctx.runner.run = fake_run          # type: ignore[assignment]
            result = phases_mod.run_phase(ctx, 6)

            self.assertEqual(result["status"], "done", result)
            lines = [l for l in eng.artifact("dirs_ferox.txt").read_text().splitlines() if l]
            self.assertEqual(lines, ["https://example.com/admin",
                                     "https://example.com/backup.zip"])
            dirs = eng.artifact("dirs.txt").read_text().splitlines()
            self.assertEqual(sorted(dirs), ["https://example.com/admin",
                                            "https://example.com/backup.zip"])
            self.assertNotIn("Configuration", eng.artifact("dirs.txt").read_text())

    def test_sensitive_urls_do_not_inflate_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp), dry_run=False)
            self._seed(eng)
            write_lines(eng.artifact("urls_sensitive.txt"),
                        [f"https://example.com/seed{i}.env" for i in range(50)])

            def fake_run(argv, out=None, **kw):
                return Result(argv, 0, eng.artifact(out) if out else None, 0, 0.0)

            ctx.runner.run = fake_run          # type: ignore[assignment]
            phases_mod.run_phase(ctx, 6)
            dirs = eng.artifact("dirs.txt").read_text().splitlines()
            self.assertEqual(dirs, [], "urls_sensitive.txt must not become directory hits")

    def test_no_alive_hosts_is_a_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, ctx, _ = make_ctx(Path(tmp))
            result = phases_mod.run_phase(ctx, 6)
            self.assertEqual(result["status"], "done")
            self.assertIn("alive hosts", " ".join(result.get("notes") or []))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestPortsPhaseUsesTheOriginPass(unittest.TestCase):
    """Origin IP/CDN (8) runs before ports (9) so the scan hits the real address."""

    def test_origin_candidates_join_the_scan_list(self):
        import tempfile
        from pathlib import Path

        from reconx import phases as phases_mod
        from reconx.runner import Runner, write_lines
        from reconx.governor import PROFILES, Governor
        from reconx.state import Engagement

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "engagements"
            base.mkdir(parents=True)
            eng = Engagement.create("ord.example", base, "ord", owner="local")
            write_lines(eng.artifact("alive.txt"), ["https://a.ord.example"])
            write_lines(eng.artifact("infra_ips.txt"), ["127.0.0.1"])
            write_lines(eng.artifact("origin_candidates.txt"), ["127.0.0.2"])
            gov = Governor(PROFILES["light"])
            runner = Runner(gov, eng.logs, eng.artifacts, dry_run=True)
            ctx = phases_mod.Ctx(eng=eng, runner=runner, gov=gov, opts={"caps": {}})
            result = phases_mod.run_phase(ctx, 9)
            self.assertEqual(result["status"], "done")
            notes = " ".join(result.get("notes") or [])
            self.assertIn("origin candidate", notes)
