"""The README is meant to be read in a terminal, and the docs it points at must exist."""
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"


class TestReadmeShape(unittest.TestCase):
    def test_it_fits_a_terminal(self):
        lines = README.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 150,
                             f"README is {len(lines)} lines — it is read with `reconx readme`")
        # and no line should need horizontal scrolling in an 100-column terminal
        long_lines = [n for n, line in enumerate(lines, 1) if len(line) > 100
                      and "|" not in line and "](" not in line]
        self.assertEqual(long_lines, [], "wrap these lines for an 100-column terminal")

    def test_every_doc_it_links_exists(self):
        import re

        text = README.read_text(encoding="utf-8")
        for target in re.findall(r"\]\((docs/[^)#]+|[A-Z]+\.md)\)", text):
            with self.subTest(target=target):
                self.assertTrue((ROOT / target).is_file(), f"README links {target}")

    def test_every_document_is_linked(self):
        text = README.read_text(encoding="utf-8")
        for path in (ROOT / "docs").glob("*.md"):
            with self.subTest(doc=path.name):
                self.assertIn(f"docs/{path.name}", text, "unlinked doc drifts and rots")

    def test_the_round_order_stated_in_the_readme_is_the_engine_order(self):
        from reconx import engine

        order = engine._canonical_order(range(1, 15))
        text = README.read_text(encoding="utf-8")
        import re

        tail = text.split("One round per phase", 1)[1]
        tail = tail.split(".", 1)[0]              # the sentence that lists the order
        stated = [int(n) for n in re.findall(r"\b(\d{1,2})\b", tail)]
        self.assertEqual(stated, order, f"README says {stated}, engine runs {order}")


class TestReadmeCommand(unittest.TestCase):
    def _run(self, *argv):
        from reconx import cli

        args = type("Args", (), {"topic": argv[0] if argv else None,
                                 "list": "--list" in argv})()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.cmd_readme(args)
        return code, buffer.getvalue()

    def test_it_prints_the_readme(self):
        code, out = self._run()
        self.assertEqual(code, 0)
        self.assertIn("# reconx", out)
        self.assertIn("The 14 rounds", out)

    def test_it_lists_the_documents(self):
        code, out = self._run(None, "--list")
        self.assertEqual(code, 0)
        for name in ("install", "phases", "dashboard", "bot", "troubleshooting"):
            self.assertIn(name, out)

    def test_it_prints_one_document(self):
        code, out = self._run("phases")
        self.assertEqual(code, 0)
        self.assertIn("phase", out.lower())

    def test_an_unknown_topic_is_a_clean_error(self):
        code, out = self._run("nope")
        self.assertEqual(code, 2)
        self.assertIn("no such document", out)

    def test_the_command_is_registered(self):
        from reconx import cli

        self.assertIs(cli.main.__globals__.get("cmd_readme"), cli.cmd_readme)


class TestPhaseTable(unittest.TestCase):
    """docs/phases.md is the table operators read to decide what runs when."""

    def _rows(self):
        import re

        text = (Path(__file__).resolve().parent.parent / "docs" / "phases.md").read_text()
        rows = []
        for line in text.splitlines():
            m = re.match(r"^\|\s*(\d{1,2})\s*\|\s*([^|]+?)\s*\|", line)
            if m:
                rows.append((int(m.group(1)), m.group(2).strip()))
        return rows

    def test_the_table_lists_every_phase_in_order(self):
        rows = self._rows()
        self.assertEqual([n for n, _ in rows[:14]], list(range(1, 15)),
                         "the table must read 1..14 top to bottom")

    def test_each_row_describes_the_phase_that_has_that_id(self):
        from reconx import phases

        stems = {1: "passive", 2: "active", 3: "merge", 4: "url", 5: "javascript",
                 6: "director", 7: "infrastructure", 8: "waf", 9: "port", 10: "vulnerab",
                 11: "subdomain", 12: "github", 13: "virtual", 14: "per-class"}
        rows = {n: name for n, name in self._rows()[:14]}
        for number, stem in stems.items():
            with self.subTest(phase=number):
                code_name = phases.PHASES[number]["name"].lower()
                self.assertIn(stem, code_name)
                self.assertIn(stem, rows[number].lower())
