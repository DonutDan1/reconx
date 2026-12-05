"""Metadata view (gowitness captures) and the run-log guarantees."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from reconx import shots
from reconx.state import Engagement


def make_eng():
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    eng = Engagement.create("example.com", base, "ex", owner="local")
    eng.screenshots.mkdir(parents=True, exist_ok=True)
    return eng


def write_db(eng, rows):
    db = sqlite3.connect(eng.root / "gowitness.sqlite")
    db.execute("create table results (id integer primary key, url text, probed_at text,"
               " final_url text, response_code int, response_reason text, protocol text,"
               " content_length int, html text, title text, perception_hash text,"
               " perception_hash_group_id int, screenshot text, filename text, is_pdf int,"
               " failed int, failed_reason text)")
    db.execute("create table technologies (id integer primary key, result_id int, value text)")
    for i, row in enumerate(rows, start=1):
        db.execute("insert into results (id,url,final_url,response_code,title,protocol,"
                   "content_length,filename,failed,failed_reason,probed_at)"
                   " values (?,?,?,?,?,?,?,?,?,?,?)",
                   (i, row["url"], row.get("final_url", ""), row.get("status"),
                    row.get("title", ""), row.get("protocol", "h2"), row.get("bytes", 10),
                    row["filename"], row.get("failed", 0), row.get("reason", ""),
                    row.get("probed", "2026-12-05 10:00:00+00:00")))
        for tech in row.get("tech", []):
            db.execute("insert into technologies (result_id, value) values (?,?)", (i, tech))
    db.commit()
    db.close()


class TestShotListing(unittest.TestCase):
    def test_db_rows_and_files_are_merged(self):
        eng = make_eng()
        (eng.screenshots / "https---a.example.com-443.jpeg").write_bytes(b"x" * 40)
        write_db(eng, [
            {"url": "https://a.example.com", "status": 200, "title": "Home",
             "filename": "https---a.example.com-443.jpeg", "tech": ["nginx", "React"]},
            {"url": "https://b.example.com", "status": 404,
             "filename": "https---b.example.com-443.jpeg", "failed": 1, "reason": "timeout"},
        ])
        (eng.screenshots / "orphan.png").write_bytes(b"y")
        data = shots.summary(eng)
        self.assertEqual(data["total"], 3)
        self.assertEqual(data["captured"], 2)
        self.assertEqual(data["failed"], 1)
        by_url = {s["url"]: s for s in data["shots"]}
        self.assertEqual(by_url["https://a.example.com"]["tech"], ["React", "nginx"])
        self.assertTrue(by_url["https://a.example.com"]["image"])
        self.assertFalse(by_url["https://b.example.com"]["image"])
        orphan = next(s for s in data["shots"] if s["name"] == "orphan.png")
        # a file with no URL encoding in its name keeps the name as its label
        self.assertEqual(orphan["url"], "orphan")

    def test_filename_fallback_builds_a_url(self):
        eng = make_eng()
        (eng.screenshots / "https---admin.example.com-8443.jpeg").write_bytes(b"z")
        data = shots.summary(eng)
        self.assertEqual(data["shots"][0]["url"], "https://admin.example.com:8443")

    def test_no_db_and_no_files_is_empty_not_an_error(self):
        eng = make_eng()
        data = shots.summary(eng)
        self.assertEqual((data["total"], data["db"]), (0, False))


class TestShotPath(unittest.TestCase):
    def test_resolves_inside_the_engagement(self):
        eng = make_eng()
        (eng.screenshots / "a.jpeg").write_bytes(b"x")
        self.assertEqual(shots.shot_path(eng, "a.jpeg"), (eng.screenshots / "a.jpeg").resolve())

    def test_refuses_traversal_and_other_types(self):
        eng = make_eng()
        for bad in ("../secret.jpeg", "/etc/passwd", "a.txt", "", ".hidden.jpeg"):
            with self.subTest(name=bad):
                self.assertIsNone(shots.shot_path(eng, bad))

    def test_missing_file_is_none(self):
        eng = make_eng()
        self.assertIsNone(shots.shot_path(eng, "nope.jpeg"))


class TestRunLog(unittest.TestCase):
    def test_single_tool_run_clears_the_previous_log(self):
        from unittest import mock

        from reconx import dashboard

        manager = dashboard.RunManager()
        manager.emit({"kind": "done", "label": "old-tool"})
        manager.start = manager.start  # keep the attribute for readability

        eng = make_eng()
        (eng.artifacts / "alive.txt").write_text("https://a.example.com\n")
        with mock.patch.object(dashboard.toollib_mod, "run",
                               return_value={"count": 0, "artifacts": [], "notes": []}):
            ok, _ = manager.start_tool(eng, "recon", "httpx")
            self.assertTrue(ok)
            for _ in range(100):
                if not manager.busy():
                    break
                import time
                time.sleep(0.02)
        labels = [e.get("label") for e in manager.events if e.get("kind") == "done"]
        self.assertNotIn("old-tool", labels)

    def test_tool_run_emits_a_mode_banner(self):
        from unittest import mock

        from reconx import dashboard

        manager = dashboard.RunManager()
        eng = make_eng()
        (eng.artifacts / "alive.txt").write_text("https://a.example.com\n")
        with mock.patch.object(dashboard.toollib_mod, "run",
                               return_value={"count": 0, "artifacts": [], "notes": []}):
            manager.start_tool(eng, "recon", "httpx")
            import time
            for _ in range(100):
                if not manager.busy():
                    break
                time.sleep(0.02)
        starts = [e for e in manager.events if e.get("kind") == "run_start"]
        self.assertTrue(starts, "the log must say a single-tool run started")
        self.assertEqual(starts[0].get("mode"), "tool")

    def test_log_renders_tool_start_and_done(self):
        from reconx import dashboard

        page = dashboard.PAGE
        self.assertIn("case 'tool_start'", page)
        self.assertIn("case 'tool_done'", page)


class TestToolFailureDoesNotAbort(unittest.TestCase):
    """A broken or empty tool leaves the phase running: the next tool still gets its turn."""

    def _ctx(self):
        from reconx.governor import Governor
        from reconx.phases import Ctx
        from reconx.runner import Runner

        eng = make_eng()
        gov = Governor.auto("light", 2)
        return eng, Ctx(eng=eng, runner=Runner(gov, eng.logs, eng.artifacts), gov=gov,
                        deep=False, active=True, inject=False, opts={})

    def test_a_failing_tool_returns_a_result_and_execution_continues(self):
        eng, ctx = self._ctx()
        first = ctx.run(["false"], "broken.txt", timeout=15)
        self.assertEqual(first.state, "failed")
        second = ctx.run(["sh", "-c", "echo still-here"], "after.txt", timeout=15)
        self.assertEqual(second.state, "ok")
        self.assertIn("still-here", (eng.artifacts / "after.txt").read_text())

    def test_an_unknown_binary_is_a_skip_not_an_exception(self):
        eng, ctx = self._ctx()
        res = ctx.run(["definitely-not-a-binary"], "skip.txt", timeout=10)
        self.assertEqual(res.state, "skipped")

    def test_phase_reports_done_when_a_tool_fails(self):
        from reconx import phases

        eng, ctx = self._ctx()
        original = phases.DISPATCH[12]

        def phase_with_a_broken_tool(c):
            c.run(["false"], "broken.txt", timeout=10)
            c.run(["sh", "-c", "echo survived"], "after.txt", timeout=10)
            return {"count": 1, "artifacts": ["after.txt"], "tools": ["sh"], "notes": []}

        phases.DISPATCH[12] = phase_with_a_broken_tool
        try:
            result = phases.run_phase(ctx, 12)
        finally:
            phases.DISPATCH[12] = original
        self.assertEqual(result["status"], "done")
        self.assertEqual(eng.phase_status(12), "done")



class TestLiveToolState(unittest.TestCase):
    """A card turns green when its tool finishes, and only the running tool pulses."""

    def test_running_info_names_the_tool_key(self):
        from reconx import dashboard

        info = dashboard._running_info({"busy": True, "running_tool": "feroxbuster",
                                        "events": []})
        self.assertEqual(info["key"], "feroxbuster")
        self.assertTrue(info["busy"])

    def test_running_info_ignores_the_event_delta(self):
        """A poll with no new events must still report what is running."""
        from reconx import dashboard

        info = dashboard._running_info({"busy": True, "running_tool": "bfac", "events": []})
        self.assertEqual(info["key"], "bfac")

    def test_idle_reports_nothing_running(self):
        from reconx import dashboard

        self.assertFalse(dashboard._running_info({"busy": False, "events": []})["busy"])

    def test_manager_tracks_the_running_tool(self):
        from reconx import dashboard

        manager = dashboard.RunManager()
        manager.emit({"kind": "start", "label": "nuclei", "argv": ["nuclei"]})
        self.assertEqual(manager.running_tool, "nuclei")
        manager.emit({"kind": "done", "label": "nuclei", "state": "ok"})
        self.assertEqual(manager.running_tool, "")

    def test_snapshot_carries_the_running_tool_only_while_busy(self):
        from reconx import dashboard

        manager = dashboard.RunManager()
        manager.running_tool = "naabu"
        self.assertEqual(manager.snapshot(0).get("running_tool"), "",
                         "not busy means nothing is running")

    def test_the_page_keeps_a_live_tool_map(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ("liveTools", "rememberLive", "liveStateFor"):
            self.assertIn(needle, page)
        self.assertIn("liveStateFor(t.key)||liveStateFor(t.name)", page)

    def test_event_seq_is_never_reset(self):
        """A reset made every event of the new run older than the client's cursor."""
        import inspect

        from reconx import dashboard

        for method in (dashboard.RunManager.start, dashboard.RunManager.start_tool):
            source = inspect.getsource(method)
            self.assertNotIn("self._seq = 0", source)
        self.assertNotIn("self._seq = 0", inspect.getsource(dashboard.RunManager.emit))



class TestStatusCategories(unittest.TestCase):
    def test_classes(self):
        from reconx import shots

        self.assertEqual(shots.status_class(200), "2xx")
        self.assertEqual(shots.status_class(302), "3xx")
        self.assertEqual(shots.status_class(403), "4xx")
        self.assertEqual(shots.status_class(503), "5xx")
        self.assertEqual(shots.status_class(0), "failed")
        self.assertEqual(shots.status_class(None), "failed")
        self.assertEqual(shots.status_class("nonsense"), "failed")

    def test_counts_group_by_class(self):
        from reconx import shots

        rows = [{"status": 200, "failed": False}, {"status": 301, "failed": False},
                {"status": 404, "failed": False}, {"status": 500, "failed": True}]
        self.assertEqual(shots.categories(rows),
                         {"2xx": 1, "3xx": 1, "4xx": 1, "failed": 1})

    def test_shot_rows_carry_a_class(self):
        eng = make_eng()
        (eng.screenshots / "https---a.example.com-443.jpeg").write_bytes(b"x")
        write_db(eng, [{"url": "https://a.example.com", "status": 403,
                        "filename": "https---a.example.com-443.jpeg"}])
        data = shots.summary(eng)
        self.assertEqual(data["shots"][0]["class"], "4xx")
        self.assertEqual(data["categories"], {"4xx": 1})


class TestDeleteCapture(unittest.TestCase):
    def test_removes_the_file_and_the_row(self):
        eng = make_eng()
        name = "https---a.example.com-443.jpeg"
        (eng.screenshots / name).write_bytes(b"x")
        write_db(eng, [{"url": "https://a.example.com", "status": 200, "filename": name}])
        result = shots.delete(eng, name)
        self.assertTrue(result["deleted"])
        self.assertFalse((eng.screenshots / name).exists())
        self.assertEqual(shots.summary(eng)["total"], 0)

    def test_refuses_paths_outside_the_project(self):
        eng = make_eng()
        (eng.root / "meta.json").write_text("{}")
        result = shots.delete(eng, "../meta.json")
        self.assertFalse(result["deleted"])
        self.assertTrue((eng.root / "meta.json").exists())

    def test_unknown_name_is_not_an_error(self):
        eng = make_eng()
        self.assertFalse(shots.delete(eng, "nope.jpeg")["deleted"])

    def test_api_route_is_admin_only(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard)
        marker = 'if path == "/api/shot/delete":'
        self.assertIn(marker, source, "the delete route must be handled, not just listed")
        block = source[source.index(marker):]
        self.assertIn('role") != "admin"', block[:400])
        # and it must be a write action, so CSRF applies
        self.assertIn('"/api/shot/delete"', source[:source.index(marker)])

    def test_bulk_delete_a_whole_category(self):
        eng = make_eng()
        rows = [("https---a.example.com-443.jpeg", 200), ("https---b.example.com-443.jpeg", 301),
                ("https---c.example.com-443.jpeg", 403), ("https---d.example.com-443.jpeg", 404),
                ("https---e.example.com-443.jpeg", 500)]
        for name, _ in rows:
            (eng.screenshots / name).write_bytes(b"x")
        write_db(eng, [{"url": f"https://{n.split('---')[1].split('-443')[0]}",
                        "status": code, "filename": n} for n, code in rows])

        names = shots.filtered_names(eng, want_class="4xx")
        self.assertEqual(sorted(names),
                         ["https---c.example.com-443.jpeg", "https---d.example.com-443.jpeg"])
        result = shots.delete_many(eng, names)
        self.assertEqual(result["files"], 2)
        self.assertEqual(result["rows"], 2)
        self.assertEqual(shots.summary(eng)["total"], 3)
        remaining = {s["class"] for s in shots.summary(eng)["shots"]}
        self.assertNotIn("4xx", remaining)

    def test_bulk_delete_honours_the_visible_filter(self):
        eng = make_eng()
        rows = [("https---admin.example.com-443.jpeg", 200, "Admin panel"),
                ("https---api.example.com-443.jpeg", 200, "API docs")]
        for name, _, _ in rows:
            (eng.screenshots / name).write_bytes(b"x")
        write_db(eng, [{"url": n.split("---")[1].rsplit("-443", 1)[0],
                        "status": code, "title": title, "filename": n}
                       for n, code, title in rows])
        # 2xx + a search that matches one of them
        names = shots.filtered_names(eng, want_class="2xx", needle="admin")
        self.assertEqual(names, ["https---admin.example.com-443.jpeg"])
        self.assertEqual(shots.filtered_names(eng, want_class="2xx"), [r[0] for r in rows])

    def test_bulk_delete_ignores_names_outside_the_project(self):
        eng = make_eng()
        (eng.screenshots / "ok.jpeg").write_bytes(b"x")
        (eng.root / "meta.json").write_text("{}")
        write_db(eng, [{"url": "https://a", "status": 200, "filename": "ok.jpeg"}])
        result = shots.delete_many(eng, ["../meta.json", "ok.jpeg"])
        self.assertEqual(result["files"], 1)          # only the real one
        self.assertTrue((eng.root / "meta.json").exists())

    def test_api_bulk_delete_is_admin_only_and_filter_scoped(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard)
        marker = 'if path == "/api/shot/delete":'
        block = source[source.index(marker):source.index(marker) + 2600]
        self.assertIn('role") != "admin"', block)
        self.assertIn("filtered_names", block)
        self.assertIn("class_=klass", block, "the bulk delete must be audited")

    def test_ui_has_a_delete_all_for_the_selected_category(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ("shotsCatDel", "shotDeleteCategory", "Delete all ${n} in ${shotsState.cls}",
                       "confirmation did not match"):
            self.assertIn(needle, page)

    def test_ui_has_categories_and_delete(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ("shotsRenderCats", "data-cat", "shotDelete", "data-del", "/api/shot/delete"):
            self.assertIn(needle, page)


if __name__ == "__main__":
    unittest.main()
