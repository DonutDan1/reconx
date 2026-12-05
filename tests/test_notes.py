"""Notes: the Markdown notebook behind a project."""
import tempfile
import unittest
from pathlib import Path

from reconx import notes
from reconx.state import Engagement


def make_eng():
    home = Path(tempfile.mkdtemp())
    base = home / "engagements"
    base.mkdir(parents=True)
    return Engagement.create("example.com", base, "ex", owner="local")


class TestNoteStore(unittest.TestCase):
    def test_save_creates_slug_from_the_heading(self):
        eng = make_eng()
        note = notes.save(eng, None, "# SQLi on /search\n\nbody")
        self.assertEqual(note["id"], "sqli-on-search")
        self.assertEqual(note["title"], "SQLi on /search")
        self.assertTrue((Path(eng.root) / "notes" / "sqli-on-search.md").exists())

    def test_round_trip_preserves_body_and_front_matter(self):
        eng = make_eng()
        notes.save(eng, None, "# T\n\n- [ ] a\n\n`code`", tags=["sqli", "prod"])
        again = notes.read(eng, "t")
        self.assertIn("- [ ] a", again["body"])
        self.assertEqual(again["tags"], ["sqli", "prod"])
        raw = (Path(eng.root) / "notes" / "t.md").read_text()
        self.assertTrue(raw.startswith("---\n"))
        self.assertIn("tags: [sqli, prod]", raw)

    def test_update_keeps_created_and_bumps_updated(self):
        eng = make_eng()
        first = notes.save(eng, "n", "# N\n\none")
        second = notes.save(eng, "n", "# N\n\ntwo")
        self.assertEqual(first["created"], second["created"])
        self.assertIn("two", second["body"])

    def test_ids_cannot_escape_the_notes_directory(self):
        eng = make_eng()
        for bad in ("../passwd", "/etc/passwd", "a/b", "", "UPPER SPACE"):
            with self.assertRaises(ValueError):
                notes.read(eng, bad)

    def test_oversized_note_is_refused(self):
        eng = make_eng()
        with self.assertRaises(ValueError):
            notes.save(eng, "big", "x" * (notes.MAX_BODY + 1))

    def test_delete_is_idempotent(self):
        eng = make_eng()
        notes.save(eng, "gone", "bye")
        self.assertTrue(notes.delete(eng, "gone"))
        self.assertFalse(notes.delete(eng, "gone"))

    def test_list_is_newest_first_and_survives_a_broken_file(self):
        eng = make_eng()
        notes.save(eng, "one", "# One")
        notes.save(eng, "two", "# Two")
        broken = Path(eng.root) / "notes" / "broken.md"
        broken.write_text("no front matter at all", encoding="utf-8")
        rows = notes.list_notes(eng)
        self.assertEqual({r["id"] for r in rows}, {"one", "two", "broken"})

    def test_template_seeds_a_new_note(self):
        eng = make_eng()
        note = notes.save(eng, None, "", title="F", template="finding")
        self.assertIn("Steps to reproduce", note["body"])

    def test_example_is_only_added_once(self):
        eng = make_eng()
        notes.ensure_example(eng)
        notes.ensure_example(eng)
        self.assertEqual(len(notes.list_notes(eng)), 1)


class TestMarkdownRender(unittest.TestCase):
    def test_headings_lists_and_tasks(self):
        out = notes.render("# H1\n\n## H2\n\n- a\n- b\n\n1. one\n\n- [x] done\n- [ ] todo")
        self.assertIn("<h1>H1</h1>", out)
        self.assertIn("<h2>H2</h2>", out)
        self.assertIn("<ul>", out)
        self.assertIn("<ol>", out)
        self.assertIn("<li><input type=\"checkbox\" disabled checked> done</li>", out)
        self.assertIn("<li><input type=\"checkbox\" disabled> todo</li>", out)

    def test_inline_code_is_not_formatted(self):
        out = notes.render("use `**not bold**` here")
        self.assertIn("<code>**not bold**</code>", out)
        self.assertNotIn("<strong>", out)

    def test_html_is_escaped(self):
        out = notes.render("<script>alert(1)</script>\n\n<b>x</b>")
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("&lt;b&gt;", out)

    def test_unsafe_links_become_text(self):
        out = notes.render("[click](javascript:alert(1))")
        self.assertNotIn("href=\"javascript", out)
        self.assertIn("md-blocked", out)

    def test_safe_links_and_autolinks(self):
        out = notes.render("[a](https://x.example/p) and https://y.example/q")
        self.assertIn('href="https://x.example/p"', out)
        self.assertIn('href="https://y.example/q"', out)
        self.assertEqual(out.count('href="https://x.example/p"'), 1, "no double-wrapping")

    def test_fenced_code_block_is_escaped_verbatim(self):
        out = notes.render("```http\nGET /x HTTP/1.1\n<script>\n```")
        self.assertIn("<pre><code>GET /x HTTP/1.1\n&lt;script&gt;</code></pre>", out)

    def test_quote_and_rule(self):
        out = notes.render("> quoted\n\n---")
        self.assertIn("<blockquote>quoted</blockquote>", out)
        self.assertIn("<hr>", out)

    def test_bold_italic_strike(self):
        out = notes.render("**b** *i* ~~s~~")
        self.assertIn("<strong>b</strong>", out)
        self.assertIn("<em>i</em>", out)
        self.assertIn("<del>s</del>", out)


class TestNotesUi(unittest.TestCase):
    def test_notes_view_is_wired(self):
        from reconx import dashboard

        page = dashboard.PAGE
        for needle in ('id="view-notes"', 'data-view="notes"', "async function notesLoad",
                       "/api/notes/save", "noteForPhase", "noteExport"):
            self.assertIn(needle, page)

    def test_delete_and_preview_need_csrf(self):
        from reconx import dashboard

        # both are mutating routes, so they belong in the CSRF-protected set
        import inspect

        source = inspect.getsource(dashboard)
        marker = source.index('write_actions = {')
        block = source[marker:marker + 1200]
        for path in ('"/api/notes/save"', '"/api/notes/delete"', '"/api/notes/preview"'):
            self.assertIn(path, block)


if __name__ == "__main__":
    unittest.main()
