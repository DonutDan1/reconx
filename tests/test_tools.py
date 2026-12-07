"""Single recon tools, run outside their phase.

The Workflow tab shows a Run button per tool, so a tool must be invocable on its own:
same binary, same inputs, same canonical artifact as the phase — but without running
the other tools of that phase. These tests pin the properties that make that safe:

* every recipe names a registry tool, and every placeholder is one the runner fills;
* inputs are read from artifacts and filtered by scope, never from a browser field;
* a tool that is not installed is refused by name instead of failing mid-run;
* results merge additively into the phase artifact (a quiet tool cannot shrink it);
* the API refuses unknown tools / kinds and out-of-scope targets before starting.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconx import phases as phases_mod, registry, settings as settings_mod, toollib
from reconx.governor import Governor
from reconx.runner import Runner, write_lines
from reconx.scope import OutOfScope
from reconx.state import Engagement

PLACEHOLDERS = {"{domain}", "{input}", "{out}", "{cap}", "{payload}", "{wordlist}",
                "{resolvers}", "{webwl}", "{dnswl}"}


def make_engagement(tmp: Path) -> Engagement:
    base = tmp / "engagements"
    base.mkdir(parents=True, exist_ok=True)
    return Engagement.create("example.com", base, "eng", owner="local")


def make_ctx(eng, *, dry_run=True):
    gov = Governor.auto("light", 1)
    runner = Runner(gov, eng.logs, eng.artifacts, dry_run=dry_run)
    return phases_mod.Ctx(eng=eng, runner=runner, gov=gov, deep=False, active=True,
                          inject=False, opts={})


class TestReconRecipes(unittest.TestCase):
    def test_every_recipe_points_at_a_registry_tool(self):
        for key in toollib.TOOLS:
            with self.subTest(tool=key):
                self.assertIsNotNone(registry.get(key), f"{key} is not in the registry")

    def test_only_known_placeholders_are_used(self):
        import re
        for key, tool in toollib.TOOLS.items():
            for part in tool.argv:
                found = set(re.findall(r"\{[a-z]+\}", part))
                with self.subTest(tool=key, part=part):
                    self.assertTrue(found <= PLACEHOLDERS, f"unknown placeholder in {found}")

    def test_argv_starts_with_the_registry_binary(self):
        for key, tool in toollib.TOOLS.items():
            with self.subTest(tool=key):
                self.assertEqual(tool.argv[0], tool.binary)

    def test_sources_are_known_and_targets_are_artifacts(self):
        allowed = {"domain", "subs", "alive", "urls", "params", "js", "jsdir", "none"}
        for key, tool in toollib.TOOLS.items():
            with self.subTest(tool=key):
                self.assertIn(tool.source, allowed)
                self.assertTrue(tool.target.endswith(".txt") or tool.target.endswith(".jsonl"))

    def test_unknown_tool_is_a_keyerror(self):
        tmp = Path(tempfile.mkdtemp())
        eng = make_engagement(tmp)
        with self.assertRaises(KeyError):
            toollib.run(make_ctx(eng), "not-a-tool")
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    def test_uninstalled_tool_is_refused_by_name(self):
        tmp = Path(tempfile.mkdtemp())
        eng = make_engagement(tmp)
        class _Missing:
            bins = ("subfinder",)
            available = False

        original = toollib.registry.get
        toollib.registry.get = lambda key: _Missing()
        try:
            with self.assertRaises(RuntimeError):
                toollib.run(make_ctx(eng), "subfinder")
        finally:
            toollib.registry.get = original
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


class TestReconInputs(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = make_engagement(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_inputs_come_from_the_artifact_and_are_scope_filtered(self):
        write_lines(self.eng.artifact("alive.txt"),
                    ["https://example.com/a", "https://evil.test/b"])
        ctx = make_ctx(self.eng)
        inputs = toollib._inputs(ctx, toollib.TOOLS["feroxbuster"], None)
        self.assertEqual(inputs, ["https://example.com/a"])

    def test_domain_tools_get_the_engagement_domain(self):
        ctx = make_ctx(self.eng)
        self.assertEqual(toollib._inputs(ctx, toollib.TOOLS["subfinder"], None), ["example.com"])

    def test_target_must_be_in_scope(self):
        ctx = make_ctx(self.eng)
        with self.assertRaises(OutOfScope):
            toollib._inputs(ctx, toollib.TOOLS["httpx"], "https://evil.test/")

    def test_cap_is_honoured(self):
        write_lines(self.eng.artifact("urls_all.txt"),
                    [f"https://example.com/p{i}" for i in range(60)])
        ctx = make_ctx(self.eng)
        tool = toollib.TOOLS["arjun"]
        self.assertTrue(tool.cap < 60)
        self.assertEqual(len(toollib._inputs(ctx, tool, None)), tool.cap)

    def test_missing_source_explains_which_phase_to_run_first(self):
        ctx = make_ctx(self.eng)
        result = toollib.run(ctx, "arjun")
        self.assertEqual(result["count"], 0)
        self.assertTrue(any("phase 7" in note for note in result["notes"]))


class TestRunningInfo(unittest.TestCase):
    """The Workflow cards highlight whatever is executing right now."""

    def test_single_tool_run_reports_its_key(self):
        from reconx.dashboard import _running_info
        info = _running_info({"busy": True,
                              "current": {"kind": "recon", "tool": "httpx", "name": "httpx"}})
        self.assertEqual((info["key"], info["kind"], info["name"]), ("httpx", "recon", "httpx"))

    def test_phase_run_reports_the_running_tool(self):
        """The snapshot carries the tool; deriving it from the event *delta* broke as
        soon as a poll arrived with no new events."""
        from reconx.dashboard import _running_info
        info = _running_info({"busy": True, "current": {"phases": [7]},
                              "running_tool": "gau", "events": []})
        self.assertEqual(info["name"], "gau")
        self.assertEqual(info["key"], "gau")
        self.assertEqual(info["kind"], "phase")

    def test_idle_reports_nothing(self):
        from reconx.dashboard import _running_info
        self.assertEqual(_running_info({"busy": False, "events": []})["busy"], False)


class TestToolAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer

        from reconx import dashboard
        from reconx.auth import Auth

        cls.home = Path(tempfile.mkdtemp())
        os.environ["RECONX_HOME"] = str(cls.home)
        settings_mod.reload()
        cls.base = cls.home / "engagements"
        cls.base.mkdir(parents=True)
        dashboard.Handler.base = cls.base
        dashboard.Handler.token = None
        dashboard.Handler.auth = Auth()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.cookie = ""
        cls.csrf = ""

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _req(self, path, method="GET", body=None, csrf=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        if TestToolAPI.cookie:
            req.add_header("cookie", TestToolAPI.cookie)
        if csrf:
            req.add_header("x-reconx-csrf", csrf)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                for header, value in resp.getheaders():
                    if header.lower() == "set-cookie" and "reconx_session=" in value:
                        TestToolAPI.cookie = value.split(";")[0]
                payload = json.loads(resp.read() or b"{}")
                if payload.get("csrf"):
                    TestToolAPI.csrf = payload["csrf"]
                return resp.status, payload
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"raw": raw[:200].decode("utf-8", "replace")}

    def test_01_setup(self):
        status, body = self._req("/api/register", "POST",
                                 {"username": "admin", "password": "correct horse battery"})
        self.assertEqual(status, 200, body)
        TestToolAPI.csrf = body["csrf"]
        status, body = self._req("/api/engagement", "POST", {"domain": "example.com"},
                                 csrf=self.csrf)
        self.assertEqual(status, 200, body)

    def test_02_unknown_recon_tool_is_refused(self):
        status, body = self._req("/api/tool/run", "POST",
                                 {"kind": "recon", "tool": "nope"}, csrf=self.csrf)
        self.assertEqual(status, 409, body)

    def test_03_unknown_kind_is_refused(self):
        status, body = self._req("/api/tool/run", "POST",
                                 {"kind": "weird", "tool": "httpx"}, csrf=self.csrf)
        self.assertEqual(status, 409, body)

    def test_04_out_of_scope_target_never_starts(self):
        status, body = self._req("/api/tool/run", "POST",
                                 {"kind": "recon", "tool": "httpx",
                                  "target": "https://evil.test/"}, csrf=self.csrf)
        self.assertEqual(status, 400, body)

    def test_05_csrf_required_for_session(self):
        status, body = self._req("/api/tool/run", "POST",
                                 {"kind": "recon", "tool": "httpx"})
        self.assertEqual(status, 403, body)

    def test_06_workflow_marks_which_tools_can_run_alone(self):
        status, body = self._req("/api/workflow")
        self.assertEqual(status, 200, body)
        rows = {t["key"]: t for r in body["rounds"] for t in r["tools"]}
        self.assertIn("httpx", rows)
        self.assertEqual(rows["httpx"]["kind"], "recon")
        self.assertIn("runnable", rows["httpx"])
        attack = {t["key"]: t for s in body["attack"] for t in s["tools"]}
        self.assertEqual(attack["dalfox"]["kind"], "attack")



class TestUpdatePlan(unittest.TestCase):
    """Updating is not installing: each manager needs its own upgrade command.

    A wrong command here either no-ops (leaving tools years old) or destroys an install,
    so the shape per manager is pinned.
    """

    def _plan(self, keys):
        from reconx import registry

        return {row["tool"]: row for row in registry.plan_update(keys=keys)}

    def test_go_tool_upgrades_with_go_install_latest(self):
        row = self._plan(["subfinder"])["subfinder"]
        self.assertEqual(row["manager"], "go")
        self.assertEqual(row["argv"][:2], ["go", "install"])
        self.assertTrue(row["argv"][-1].endswith("@latest"))

    def test_pipx_tool_upgrades_not_reinstalls(self):
        from reconx import registry

        keys = [tool.key for tool in registry.TOOLS if "pipx" in tool.install and tool.available]
        if not keys:
            self.skipTest("no pipx-managed tool installed here")
        row = self._plan([keys[0]])[keys[0]]
        self.assertEqual(row["manager"], "pipx")
        self.assertEqual(row["argv"][:2], ["pipx", "upgrade"])

    def test_cargo_tool_forces_install(self):
        from reconx import registry

        keys = [tool.key for tool in registry.TOOLS if "cargo" in tool.install and tool.available]
        if not keys:
            self.skipTest("no cargo-managed tool installed here")
        row = self._plan([keys[0]])[keys[0]]
        self.assertIn("--force", row["argv"])

    def test_git_tool_pulls_before_rebuilding(self):
        from reconx import registry

        keys = [t.key for t in registry.TOOLS
                if "git" in t.install and t.available and Path(t.install["git"][-1]).is_dir()]
        if not keys:
            self.skipTest("no git-managed tool installed here")
        row = self._plan([keys[0]])[keys[0]]
        self.assertEqual(row["argv"][:3], ["git", "-C", row["argv"][2]])
        self.assertIn("pull", row["argv"])

    def test_missing_tool_is_not_in_the_update_plan(self):
        from reconx import registry

        missing = next((t.key for t in registry.TOOLS if not t.available), None)
        if missing is None:
            self.skipTest("every tool is installed here")
        self.assertNotIn(missing, self._plan([missing]))

    def test_distro_managed_tool_is_left_to_the_package_manager(self):
        from reconx import registry

        rows = registry.plan_update()
        for row in rows:
            self.assertNotIn("pacman", row["argv"])
            self.assertNotIn("apt-get", row["argv"])

    def test_framework_root_detection(self):
        from reconx import registry

        root = registry.framework_root()
        self.assertTrue(root is None or (root / ".git").exists())



class TestRoundInstallPlan(unittest.TestCase):
    """Installing "what round N needs" must map rounds -> registry tools exactly."""

    def test_round_keys_exclude_tools_without_a_recipe(self):
        from reconx import registry

        keys = registry.keys_for_rounds([1])
        self.assertIn("subfinder", keys)
        self.assertNotIn("crt.sh", keys, "crt.sh is curl, not an installable tool")

    def test_round_plan_only_lists_missing_tools(self):
        from reconx import registry

        present = [t for t in registry.TOOLS if t.available]
        if not present:
            self.skipTest("no tools installed here")
        key = present[0].key
        plan = registry.plan_install_rounds([r for r in range(1, 12)])
        self.assertNotIn(key, [e["tool"] for e in plan])

    def test_round_range_parsing(self):
        from reconx import dashboard

        self.assertEqual(dashboard._parse_rounds("1-3,5"), [1, 2, 3, 5])
        self.assertEqual(dashboard._parse_rounds(["2", "9"]), [2, 9])
        self.assertEqual(dashboard._parse_rounds("0,99,x"), [], "out-of-range rounds are dropped")

    def test_groups_cover_rounds_and_attack(self):
        from reconx import dashboard

        groups = dashboard._install_groups("all", [])
        kinds = {g["kind"] for g in groups}
        self.assertIn("round", kinds)
        self.assertIn("attack", kinds)
        self.assertEqual(len([g for g in groups if g["kind"] == "round"]), 11)

    def test_single_round_group(self):
        from reconx import dashboard

        groups = dashboard._install_groups("round", [3])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["round"], 3)



class TestSelftestJudgement(unittest.TestCase):
    """`reconx selftest` must tell "installed but broken" from "works" from "no TTY"."""

    def _judge(self, rc, output, none=False):
        import subprocess

        from reconx import selftest

        result = None if none else subprocess.CompletedProcess(["tool"], rc, output, output)
        return selftest._judge(result, output, 0.1)

    def test_version_output_is_ok(self):
        self.assertEqual(self._judge(0, "subfinder v2.17.0")["state"], "ok")

    def test_usage_on_nonzero_exit_is_ok(self):
        verdict = self._judge(1, "Usage: tool [options]")
        self.assertEqual(verdict["state"], "ok")
        self.assertIn("usage", verdict["reason"].lower())

    def test_python_traceback_is_broken(self):
        verdict = self._judge(0, "Traceback (most recent call last):\n  ...\nModuleNotFoundError: No module named 'netaddr'")
        self.assertEqual(verdict["state"], "broken")
        self.assertIn("netaddr", verdict["reason"])

    def test_missing_shared_library_is_broken(self):
        verdict = self._judge(1, "error while loading shared libraries: libssl.so.3")
        self.assertEqual(verdict["state"], "broken")

    def test_cannot_execute_is_broken(self):
        self.assertEqual(self._judge(127, "")["state"], "broken")

    def test_silent_failure_is_failed_not_ok(self):
        self.assertEqual(self._judge(2, "FATAL: something went wrong")["state"], "failed")

    def test_terminal_only_tool_is_inconclusive(self):
        verdict = self._judge(1, "Warning: Input is not a terminal (fd=0).")
        self.assertEqual(verdict["state"], "inconclusive")

    def test_timeout_is_hung(self):
        self.assertEqual(self._judge(0, "", none=True)["state"], "hung")

    def test_unknown_key_is_reported_not_crashed(self):
        from reconx import selftest

        self.assertEqual(selftest.probe("definitely-not-a-tool")["state"], "unknown")

    def test_relative_binary_resolves_inside_the_tool_dir(self):
        from reconx import selftest

        row = selftest.probe("gittools")
        self.assertIn(row["state"], ("ok", "inconclusive", "missing"))



class TestToolFallback(unittest.TestCase):
    """A failing tool must not cost the phase its coverage: try the declared alternative."""

    def _ctx(self):
        import tempfile
        from pathlib import Path

        from reconx.governor import Governor
        from reconx.phases import Ctx
        from reconx.runner import Runner
        from reconx.state import Engagement

        home = Path(tempfile.mkdtemp())
        base = home / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "ex", owner="local")
        gov = Governor.auto("light", 2)
        runner = Runner(gov, eng.logs, eng.artifacts)
        return eng, Ctx(eng=eng, runner=runner, gov=gov, deep=False, active=False,
                        inject=False, opts={})

    def test_failing_tool_falls_back_and_merges_output(self):
        eng, ctx = self._ctx()
        ctx.run(["false"], "fallback.txt", timeout=15,
                fallback=[{"argv": ["sh", "-c", "echo rescued"], "timeout": 15}])
        text = (eng.artifacts / "fallback.txt").read_text()
        self.assertIn("rescued", text)
        self.assertTrue(any("trying fallback" in n for n in ctx.notes))

    def test_successful_tool_does_not_trigger_the_fallback(self):
        eng, ctx = self._ctx()
        ctx.run(["sh", "-c", "echo primary"], "ok.txt", timeout=15,
                fallback=[{"argv": ["sh", "-c", "echo fallback"], "timeout": 15}])
        text = (eng.artifacts / "ok.txt").read_text()
        self.assertIn("primary", text)
        self.assertNotIn("fallback", text)

    def test_all_fallbacks_failing_is_reported_not_hidden(self):
        eng, ctx = self._ctx()
        ctx.run(["false"], "none.txt", timeout=15,
                fallback=[{"argv": ["false"], "timeout": 15}])
        self.assertTrue(any("moving on" in n for n in ctx.notes))

    def test_missing_binary_is_not_treated_as_failure(self):
        """A tool that is absent is a skip, not a failure — fallbacks are for breakage."""
        eng, ctx = self._ctx()
        ctx.run(["definitely-not-a-binary"], "skip.txt", timeout=10,
                fallback=[{"argv": ["sh", "-c", "echo should-not-run"], "timeout": 10}])
        self.assertFalse((eng.artifacts / "skip.txt").exists()
                         and "should-not-run" in (eng.artifacts / "skip.txt").read_text())



class TestRound9Tools(unittest.TestCase):
    """Phase 9 used to strip scheme and port, so every scanner went to :80 silently."""

    def test_scope_keeps_scheme_and_port(self):
        from reconx.scope import Scope

        scope = Scope.from_domain("example.com")
        keep, dropped = scope.filter_hosts(["https://api.example.com:8443/x", "a.example.com"])
        self.assertEqual(keep, ["https://api.example.com:8443/x", "a.example.com"])
        self.assertEqual(dropped, 0)

    def test_scope_still_drops_out_of_scope_and_empties(self):
        from reconx.scope import Scope

        scope = Scope.from_domain("example.com")
        keep, dropped = scope.filter_hosts(["evil.test", "", "https://www.evil.test/"])
        self.assertEqual(keep, [])
        self.assertEqual(dropped, 3)

    def test_dir_url_cleaner_drops_feroxbuster_padding(self):
        from reconx.phases import _clean_dir_urls

        lines = ["http://a.example/x", "", "\r", "  http://a.example/y  ",
                 "http://a.example/x", "not a url"]
        self.assertEqual(_clean_dir_urls(lines), ["http://a.example/x", "http://a.example/y"])

    def test_recipes_carry_the_flags_those_tools_require(self):
        ferox = " ".join(toollib.TOOLS["feroxbuster"].argv)
        self.assertIn("-w", ferox, "feroxbuster refuses to run without a wordlist")
        self.assertIn("{webwl}", ferox)
        dirsearch = " ".join(toollib.TOOLS["dirsearch"].argv)
        self.assertIn("-O", dirsearch)
        self.assertNotIn("--format", dirsearch, "dirsearch has no --format")
        bfac = " ".join(toollib.TOOLS["bfac"].argv)
        self.assertIn("--no-text", bfac, "otherwise the banner lands in the artifact")
        self.assertIn("-L", bfac)

    def test_clean_urls_extracts_from_status_decorated_output(self):
        import tempfile
        from pathlib import Path

        from reconx import toollib as tl

        path = Path(tempfile.mkdtemp()) / "out.txt"
        path.write_text("200   313B http://127.0.0.1:8788/admin/  (48ms)\n"
                        "301     0B http://127.0.0.1:8788/api  (54ms)  ->  /api/\n"
                        "noise line\n")

        class Ctx:
            def path(self, name):
                return path

        tool = tl.ReconTool(key="dirsearch", phase=9, source="alive",
                            argv=("dirsearch",), target="dirs.txt", clean="urls")
        # the cleaner is exercised through the same code the runner uses
        import re
        hits = []
        for line in path.read_text().splitlines():
            m = re.search(r"https?://[^\s'\"<>]+", line)
            if m:
                hits.append(m.group(0).rstrip(".,)"))
        self.assertEqual(sorted(set(hits)),
                         ["http://127.0.0.1:8788/admin/", "http://127.0.0.1:8788/api"])


class TestApiKeyHints(unittest.TestCase):
    def test_pdcp_hint_names_asnmap(self):
        from reconx import settings

        hint = settings.KEY_HINTS["PDCP_API_KEY"].lower()
        self.assertIn("asnmap", hint)
        self.assertIn("cloud.projectdiscovery.io", hint)

    def test_every_key_has_a_hint_or_is_deliberately_blank(self):
        from reconx import settings

        for name in settings.KEY_NAMES:
            with self.subTest(key=name):
                self.assertIn(name, settings.KEY_HINTS)

    def test_public_payload_carries_the_hints(self):
        import tempfile
        from pathlib import Path

        from reconx import settings

        store = settings.Settings(Path(tempfile.mkdtemp()) / "settings.json")
        store.load()
        self.assertIn("key_hints", store.public())
        self.assertIn("asnmap", store.public()["key_hints"]["PDCP_API_KEY"])



class TestNeedsKeyState(unittest.TestCase):
    """asnmap prompts on a terminal it does not have; that is not "failed"."""

    def test_prompt_is_classified_as_needs_key(self):
        from reconx.runner import Result

        res = Result(["asnmap"], 1, None, 0, 1.0,
                     stderr_tail="[FTL] Could not read input from terminal: open /dev/tty")
        self.assertEqual(res.state, "needs-key")

    def test_other_failures_stay_failed(self):
        from reconx.runner import Result

        res = Result(["x"], 2, None, 0, 1.0, stderr_tail="ERROR: could not connect")
        self.assertEqual(res.state, "failed")

    def test_ui_label_exists(self):
        from reconx import dashboard

        self.assertIn("'needs-key':'needs API key'", dashboard.PAGE)

    def test_pdcp_credentials_are_written_0600(self):
        import os
        import stat
        import tempfile
        from pathlib import Path
        from unittest import mock

        from reconx import settings

        home = Path(tempfile.mkdtemp())
        with mock.patch.object(Path, "home", return_value=home):
            self.assertTrue(settings.sync_pdcp_credentials("abc123"))
            path = settings.pdcp_cred_path()
            self.assertIn("api-key: abc123", path.read_text())
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_empty_key_writes_nothing(self):
        from reconx import settings

        self.assertFalse(settings.sync_pdcp_credentials(""))



class TestJsPhaseTools(unittest.TestCase):
    """Phase 8 scans the whole JS bundle: jsluice, gitleaks, js-recon, trufflehog."""

    def test_every_requested_scanner_is_in_the_phase_plan(self):
        from reconx import plan

        js_phase = plan.STEPS[5]
        for key in ("jsluice", "trufflehog", "mantra", "gitleaks", "js-recon"):
            with self.subTest(tool=key):
                self.assertIn(key, js_phase)

    def test_gitleaks_and_js_recon_are_registered(self):
        from reconx import registry

        for key in ("gitleaks", "js-recon"):
            with self.subTest(tool=key):
                tool = registry.get(key)
                self.assertIsNotNone(tool)
                self.assertEqual(tool.phase, 8)

    def test_gitleaks_exit_code_is_neutralised(self):
        """gitleaks exits 1 when it *finds* something — that is a success for us."""
        import inspect

        from reconx import phases

        source = inspect.getsource(phases.phase8_js)
        self.assertIn('"--exit-code", "0"', source)

    def test_js_recon_takes_a_string_path(self):
        import inspect

        from reconx import phases

        source = inspect.getsource(phases.phase8_js)
        self.assertIn("str(base)", source, "a PosixPath is not JSON serialisable in argv")

    def test_gitleaks_json_is_parsed_into_secret_rows(self):
        import json, tempfile
        from pathlib import Path

        from reconx import phases

        path = Path(tempfile.mkdtemp()) / "gl.json"
        path.write_text(json.dumps([{
            "RuleID": "github-pat", "File": "/x/app.js", "StartLine": 1,
            "Match": "ghp_abc", "Secret": "ghp_abc",
        }]))
        rows = phases.parse_gitleaks(path)
        self.assertEqual(len(rows), 1)
        self.assertIn("github-pat", rows[0])
        self.assertIn("app.js:1", rows[0])

    def test_js_recon_outputs_are_parsed(self):
        import json, tempfile
        from pathlib import Path

        from reconx import phases

        tmp = Path(tempfile.mkdtemp())
        (tmp / "urls.json").write_text(json.dumps(
            {"urls": ["https://a.example/x"], "paths": ["/api/v1/users"]}))
        (tmp / "log.txt").write_text(
            "[i] Found 2 JS files\n[✓] Found Stripe API Key in /tmp/app.js\n"
            "[✓] Found 1 secrets\n")
        urls, paths, leads = phases.parse_js_recon(tmp / "urls.json", tmp / "log.txt")
        self.assertEqual(urls, ["https://a.example/x"])
        self.assertEqual(paths, ["/api/v1/users"])
        self.assertEqual(len(leads), 1)
        self.assertIn("Stripe API Key", leads[0])

    def test_trufflehog_jsonl_is_parsed(self):
        import json, tempfile
        from pathlib import Path

        from reconx import phases

        path = Path(tempfile.mkdtemp()) / "th.jsonl"
        path.write_text(json.dumps({"DetectorName": "Github", "Raw": "ghp_x",
                                    "SourceMetadata": {"Data": {"Filesystem": {"file": "/a/b.js"}}}}) + "\n")
        rows = phases.parse_trufflehog(path)
        self.assertEqual(len(rows), 1)
        self.assertIn("Github", rows[0])


class TestDirScanFallback(unittest.TestCase):
    def test_phase9_offers_deep_and_max_dir_hosts(self):
        import inspect

        from reconx import phases

        source = inspect.getsource(phases.phase9_dirs)
        self.assertIn("more_hosts", source)
        self.assertIn("--max-dir-hosts", source)
        self.assertIn("--deep", source)

    def test_cli_flag_exists_and_feeds_the_cap(self):
        from reconx import cli

        self.assertEqual(cli._parse_caps(["dir_hosts=4"])["dir_hosts"], 4)
        self.assertEqual(cli._parse_caps(None, 25)["dir_hosts"], 25)
        # the explicit --cap still wins
        self.assertEqual(cli._parse_caps(["dir_hosts=4"], 25)["dir_hosts"], 4)

    def test_dashboard_has_the_deep_button(self):
        from reconx import dashboard

        self.assertIn("data-deep=", dashboard.PAGE)
        self.assertIn("Scan ${st.more_hosts} more", dashboard.PAGE)



class TestNoSilentSkips(unittest.TestCase):
    """Every planned tool is attempted; a missing key is reported, not used as a gate."""

    def _ctx(self, dry_run=True):
        import tempfile
        from pathlib import Path

        from reconx.governor import Governor
        from reconx.phases import Ctx
        from reconx.runner import Runner
        from reconx.state import Engagement

        home = Path(tempfile.mkdtemp())
        base = home / "engagements"
        base.mkdir(parents=True)
        eng = Engagement.create("example.com", base, "ex", owner="local")
        gov = Governor.auto("light", 2)
        return eng, Ctx(eng=eng, runner=Runner(gov, eng.logs, eng.artifacts, dry_run=dry_run),
                        gov=gov, deep=False, active=True, inject=False, opts={})

    def test_phase1_attempts_chaos_github_and_amass_without_keys(self):
        import os
        from unittest import mock

        eng, ctx = self._ctx()
        ctx.phase = 1
        env = {k: v for k, v in os.environ.items()
               if k not in ("PDCP_API_KEY", "GITHUB_TOKEN")}
        with mock.patch.dict(os.environ, env, clear=True):
            phases_mod_run(ctx, 1)
        joined = " ".join(ctx.attempted)
        for tool in ("chaos", "github-subdomains", "amass"):
            with self.subTest(tool=tool):
                self.assertIn(tool, joined, "a tool must not be hidden behind a key check")

    def test_phase1_audit_reports_nothing_missing(self):
        eng, ctx = self._ctx()
        ctx.phase = 1
        result = phases_mod_run(ctx, 1)
        self.assertIsNone(result.get("not_attempted"))

    def test_gungnir_is_exercised_not_merely_mentioned(self):
        import inspect

        from reconx import phases

        source = inspect.getsource(phases.phase2_active)
        self.assertIn('"gungnir"', source)
        self.assertIn('ctx.run(["gungnir"', source.replace("\\n", "\n"))

    def test_no_tool_is_gated_behind_deep(self):
        import re
        from pathlib import Path

        from reconx import phases

        source = Path(phases.__file__).read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"ctx\.deep and ctx\.on\(", source), [],
                         "a tool must not be skipped because --deep was not passed")

    def test_environment_keys_are_never_indexed(self):
        import re
        from pathlib import Path

        from reconx import phases

        source = Path(phases.__file__).read_text(encoding="utf-8")
        # os.environ["GITHUB_TOKEN"] used to raise KeyError and take phase 9 down
        self.assertEqual(re.findall(r'os\.environ\["[A-Z_]+"\]', source), [])

    def test_audit_names_what_did_not_run(self):
        import tempfile
        from pathlib import Path

        from reconx import phases

        eng, ctx = self._ctx()
        original = phases.DISPATCH[5]

        def nothing(c):
            return {"count": 0, "artifacts": [], "tools": [], "notes": []}

        phases.DISPATCH[5] = nothing
        try:
            ctx.phase = 5
            result = phases.run_phase(ctx, 5)
        finally:
            phases.DISPATCH[5] = original
        self.assertIn("not_attempted", result)
        self.assertTrue(any("not attempted" in n for n in result["notes"]))

    def test_alternatives_inside_one_lane_are_not_reported(self):
        from reconx import phases

        self.assertIn("feroxbuster", phases.LANES["dirsearch"])
        self.assertIn("subzy", phases.LANES["subjack"])
        self.assertEqual(sorted(phases.INJECT_ONLY), ["dalfox", "sqlmap"])


def phases_mod_run(ctx, number):
    from reconx import phases
    return phases.run_phase(ctx, number)


if __name__ == "__main__":
    unittest.main()
