"""The patch notes: parsed as data, rendered as HTML, safe to put in a panel."""
import unittest
from pathlib import Path

from reconx import whatsnew


class TestParsing(unittest.TestCase):
    def test_releases_are_split_newest_first(self):
        entries = whatsnew.sections(
            "# Patch notes\n\nintro\n\n---\n\n## 0.2.0 — second\nbody two\n\n## 0.1.0 — first\nbody one\n")
        self.assertEqual([e["version"] for e in entries], ["0.2.0", "0.1.0"])
        self.assertEqual(entries[0]["title"], "second")
        self.assertIn("body two", entries[0]["body"])

    def test_latest_takes_n(self):
        self.assertEqual(len(whatsnew.latest(2)), 2)
        self.assertEqual(len(whatsnew.latest(1)), 1)
        self.assertEqual(whatsnew.latest(0)[0]["version"], whatsnew.latest(1)[0]["version"])

    def test_the_real_file_parses(self):
        entries = whatsnew.sections(whatsnew.read())
        self.assertGreaterEqual(len(entries), 5)
        self.assertRegex(entries[0]["version"], r"^\d+\.\d+\.\d+$")

    def test_the_intro_drops_the_files_own_title(self):
        intro = whatsnew.intro()
        self.assertNotIn("# Patch notes", intro)
        self.assertIn("reconx update", intro)


class TestRendering(unittest.TestCase):
    def render(self, text):
        return whatsnew.render_markdown(text)

    def test_headings_bullets_and_code(self):
        html = self.render("## 1.0 — x\n- one **bold** `code`\n- two\n")
        self.assertIn("<h3>1.0 — x</h3>", html)
        self.assertEqual(html.count("<li>"), 2)
        self.assertIn("<b>bold</b>", html)
        self.assertIn("<code>code</code>", html)

    def test_wrapped_lines_become_one_paragraph(self):
        html = self.render("first line\nsecond line\n\nnew paragraph\n")
        self.assertEqual(html.count("<p>"), 2)
        self.assertIn("first line second line", html)

    def test_a_wrapped_bullet_stays_in_its_item(self):
        html = self.render("- a long point that\n  continues here\n- next\n")
        self.assertEqual(html.count("<li>"), 2)
        self.assertIn("continues here", html)
        self.assertNotIn("<p>  continues", html)

    def test_html_in_the_notes_is_escaped(self):
        html = self.render("- payload `<script>alert(1)</script>` and <img src=x onerror=y>\n")
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;", html)

    def test_fenced_code_is_kept_verbatim(self):
        html = self.render("```\nreconx update --tools\n```\n")
        self.assertIn("<pre>", html)
        self.assertIn("reconx update --tools", html)


class TestWiring(unittest.TestCase):
    """The version badge opens a panel fed by /api/whatsnew."""

    def page(self):
        from reconx import dashboard

        return dashboard.PAGE

    def test_the_version_is_a_button(self):
        page = self.page()
        self.assertIn('id="ver" role="button" tabindex="0"', page)
        self.assertIn("v.addEventListener('click', wnOpen)", page)

    def test_the_panel_closes_three_ways(self):
        page = self.page()
        self.assertIn("if(e.key==='Escape')", page)
        self.assertIn("if(e.target===document.getElementById('wnOverlay')) wnClose();", page)
        self.assertIn("document.getElementById('wnClose')?.addEventListener", page)

    def test_focus_returns_to_the_version(self):
        page = self.page()
        self.assertIn("focus goes back to the trigger", page)
        self.assertIn("const back=document.getElementById('ver');", page)

    def test_the_api_ships_pre_rendered_html(self):
        import inspect

        from reconx import dashboard

        source = inspect.getsource(dashboard)
        self.assertIn('"/api/whatsnew"', source)
        self.assertIn("whatsnew_mod.render_markdown", source)

    def test_the_file_ships_with_the_release(self):
        root = Path(__file__).resolve().parent.parent
        self.assertTrue((root / "PATCHNOTES.md").is_file())
