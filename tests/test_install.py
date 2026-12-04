"""The installer has to survive a hostile package manager.

Field failure this covers: on Arch, `pacman` answered "target not found: pipx" and
`set -e` took the whole script down — nothing was installed, and the error looked like a
reconx problem rather than a repository one. The installer now retries per package,
bootstraps pipx with pip, and never aborts on a single missing name.
"""

from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"


class TestInstallerScript(unittest.TestCase):
    def setUp(self):
        self.text = SCRIPT.read_text()

    def test_shell_syntax_is_valid(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        proc = subprocess.run([bash, "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_one_missing_package_cannot_abort_the_install(self):
        self.assertIn("install_one_pkg", self.text)
        self.assertIn("batch install failed", self.text)
        self.assertIn("continuing", self.text, "must keep going after a package failure")
        # the batch call must capture its status instead of dying under set -e
        self.assertIn("|| rc=$?", self.text)

    def test_pipx_is_bootstrapped_when_the_repository_lacks_it(self):
        self.assertIn("ensure_pipx()", self.text)
        self.assertIn("pip install --user --break-system-packages pipx", self.text)
        # and reconx still installs when pipx cannot be bootstrapped
        self.assertIn("pip install --user --break-system-packages -e", self.text)

    def test_arch_does_not_partial_upgrade_unnecessarily(self):
        lines = [l for l in self.text.splitlines() if "pacman" in l]
        joined = "\n".join(lines)
        self.assertIn("pacman -S --needed", joined,
                      "try the local database first; -Sy is a partial upgrade")
        # -Sy is only the fallback, never the first attempt
        first = next(l for l in lines if "--needed" in l)
        self.assertNotIn("-Sy", first.split("||")[0])

    def test_every_documented_flag_exists(self):
        for flag in ("--tools", "--attack", "--all", "--user", "--no-deps",
                     "--dry-run", "--check", "--update", "--help"):
            with self.subTest(flag=flag):
                self.assertIn(flag, self.text, f"{flag} is documented but not handled")
        # and each is actually matched by the argument loop
        loop = self.text.split("for arg in", 1)[1].split("esac", 1)[0]
        for flag in ("--tools", "--attack", "--all", "--user", "--no-deps",
                     "--dry-run", "--check", "--update"):
            with self.subTest(flag=flag, where="case"):
                self.assertIn(flag.lstrip("-"), loop.replace("--", ""))

    def test_distribution_families_are_covered(self):
        for family in ("debian", "fedora", "arch", "suse", "alpine", "void", "gentoo", "solus"):
            with self.subTest(family=family):
                self.assertIn(f"{family})", self.text)

    def test_unknown_distribution_still_installs_the_framework(self):
        self.assertIn('echo ""', self.text)          # empty package list
        self.assertIn("unsupported package manager", self.text)



class TestDependenciesScript(unittest.TestCase):
    """deps.sh owns the package tables; install.sh must not keep a second copy that drifts."""

    def setUp(self):
        self.path = ROOT / "deps.sh"
        self.text = self.path.read_text()
        self.install = SCRIPT.read_text()

    def test_script_exists_and_parses(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        self.assertTrue(self.path.exists())
        proc = subprocess.run([bash, "-n", str(self.path)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_list_mode_reports_the_detected_family(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        proc = subprocess.run([bash, str(self.path), "--list"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("dependencies:", proc.stdout)

    def test_package_names_that_differ_per_distro(self):
        # Arch: python-pipx. openSUSE: python3-pipx. Bare "pipx" fails on both.
        self.assertIn("python-pipx", self.text)
        self.assertIn("python3-pipx", self.text)

    def test_install_sh_delegates_to_deps_sh(self):
        self.assertIn('"$HERE/deps.sh"', self.install)
        self.assertIn("single source of truth", self.install)

    def test_both_scripts_cover_the_same_families(self):
        for family in ("debian", "fedora", "arch", "suse", "alpine", "void", "gentoo", "solus"):
            with self.subTest(family=family):
                self.assertIn(f"{family})", self.text)
                self.assertIn(f"{family})", self.install)

    def test_tool_sets_are_delegated_not_reimplemented(self):
        # deps.sh must hand tool installation to reconx rather than cloning things itself
        self.assertIn('reconx install "$flag" --yes', self.text)
        self.assertIn('install_tool_set "recon tools"  "--missing"', self.text)
        self.assertIn('install_tool_set "attack tools" "--attack"', self.text)

    def test_missing_package_never_aborts(self):
        self.assertIn("retrying package by package", self.text)
        self.assertNotIn("set -e", self.text.splitlines()[0] + "\n" + "\n".join(self.text.splitlines()[1:20]),
                         "deps.sh must not run under set -e")


if __name__ == "__main__":
    unittest.main()
