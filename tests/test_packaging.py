"""Packaging: all code under the `adre` package, console entry point, and the
source-checkout launcher used by the GitHub Action."""
import os
import subprocess
import sys
import tempfile
import unittest

from adre import __version__
from adre.core.config import ANALYZER_VERSION


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PackagingTests(unittest.TestCase):
    def test_no_top_level_modules_outside_adre(self):
        stray = []
        for name in sorted(os.listdir(ROOT)):
            path = os.path.join(ROOT, name)
            if name.endswith(".py"):
                stray.append(name)
            elif os.path.isdir(path) and os.path.isfile(os.path.join(path, "__init__.py")) and name not in {"adre", "tests"}:
                stray.append(name + "/")
        self.assertEqual(stray, [])

    def test_pyproject_declares_entry_point_and_web_extra(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn('adre = "adre.cli:main"', text)
        self.assertIn('name = "adre-cli"', text)
        self.assertIn('attr = "adre.__version__"', text)
        self.assertIn('include = ["adre", "adre.*"]', text)
        # The web UI is part of the default install; `[web]` stays as an alias.
        dependencies = text.split("dependencies = ", 1)[1].split("\n", 1)[0]
        self.assertIn("fastapi", dependencies)
        self.assertIn("web = []", text)

    def test_changelog_has_an_entry_for_this_version(self):
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as handle:
            self.assertIn("## [{0}]".format(__version__), handle.read())

    def test_checkout_launcher_runs_from_any_directory(self):
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run(
                [sys.executable, os.path.join(ROOT, "bin", "adre"), "--version"],
                cwd=cwd, capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "adre {0} (analyzer {1})".format(__version__, ANALYZER_VERSION))

    def test_cli_engine_imports_without_web_dependencies(self):
        code = (
            "import sys; sys.modules['fastapi'] = None; sys.modules['uvicorn'] = None\n"
            "import adre.cli\n"
            "raise SystemExit(adre.cli.main(['web']))\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("pip install --upgrade adre-cli", result.stderr)


if __name__ == "__main__":
    unittest.main()
