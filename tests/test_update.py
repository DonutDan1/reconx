"""`reconx update` updates the framework; the tools are a separate command."""
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from reconx import cli, registry


def run_update(*argv, **kwargs):
    args = type("Args", (), {
        "tools": "--tools" in argv,
        "attack": "--attack" in argv,
        "tool": kwargs.get("tool") or ([a for i, a in enumerate(argv)
                                        if i and argv[i - 1] == "--tool"] or None),
        "check": "--check" in argv,
        "dry_run": "--dry-run" in argv,
        "yes": "-y" in argv or "--yes" in argv,
    })()
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = cli.cmd_update(args)
    return code, buffer.getvalue()


class TestUpdateSplit(unittest.TestCase):
    def test_plain_update_does_not_touch_tools(self):
        with mock.patch.object(registry, "framework_root", lambda: None), \
                mock.patch.object(registry, "latest_release", lambda: None), \
                mock.patch.object(registry, "plan_update") as plan:
            code, out = run_update()
        plan.assert_not_called()
        self.assertEqual(code, 0)
        self.assertIn("framework:", out)
        self.assertIn("tools were not touched", out)
        self.assertIn("reconx update --tools", out)

    def test_tools_updates_only_tools(self):
        with mock.patch.object(registry, "framework_root") as root, \
                mock.patch.object(registry, "plan_update", return_value=[]) as plan:
            code, out = run_update("--tools", "--dry-run")
        root.assert_not_called()
        plan.assert_called_once()
        self.assertNotIn("framework:", out)
        self.assertIn("framework is untouched", out)

    def test_a_single_tool_implies_tools(self):
        with mock.patch.object(registry, "framework_root") as root, \
                mock.patch.object(registry, "plan_update", return_value=[]) as plan:
            code, out = run_update("--tool", "nuclei", "--dry-run")
        root.assert_not_called()
        self.assertEqual(plan.call_args.kwargs["keys"], ["nuclei"])

    def test_check_reports_the_framework_and_changes_nothing(self):
        with mock.patch.object(registry, "framework_root", lambda: None), \
                mock.patch.object(registry, "latest_release", lambda: None), \
                mock.patch("subprocess.run") as run, \
                mock.patch.object(registry, "plan_update") as plan:
            code, out = run_update("--check")
        run.assert_not_called()
        plan.assert_not_called()
        self.assertEqual(code, 0)
        self.assertIn("framework:", out)

    def test_attack_catalogue_also_skips_the_framework(self):
        with mock.patch.object(registry, "framework_root") as root, \
                mock.patch.object(registry, "plan_update", return_value=[]) as plan:
            run_update("--attack", "--dry-run")
        root.assert_not_called()
        self.assertTrue(plan.call_args.kwargs["attack_only"])


class TestHelpText(unittest.TestCase):
    def test_the_parser_says_them_apart(self):
        import inspect

        source = inspect.getsource(cli.build_parser)
        self.assertIn("tools are a separate command", source)
        self.assertIn("instead of the framework", source)
