"""Windows behaviour that can be checked on any system."""
import io
import ntpath
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from adre import paths
from adre.cli import main
from adre.core.git_intelligence import run_git_command
from adre.parsers import go, javascript

WINDOWS = SimpleNamespace(path=ntpath, sep="\\")


class WindowsPathTests(unittest.TestCase):
    def setUp(self):
        for module in (paths, javascript, go):
            patcher = mock.patch.object(module, "os", WINDOWS)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_paths_use_forward_slashes(self):
        self.assertEqual(paths.posix_path("app\\api\\x.py"), "app/api/x.py")

    def test_javascript_imports_resolve(self):
        files = {"src/lib/db.ts", "src/ui/index.tsx", "index.ts"}
        resolve = javascript.resolve_javascript_specifier
        self.assertEqual(resolve("src/app/page.tsx", "../lib/db", files), "src/lib/db.ts")
        self.assertEqual(resolve("src/app/page.tsx", "../ui", files), "src/ui/index.tsx")
        self.assertEqual(resolve("main.ts", ".", files), "index.ts")
        self.assertIsNone(resolve("main.ts", "../outside", files))
        rules = {"base_url": "src", "paths": [["@/*", ["src/*"]]]}
        self.assertEqual(resolve("src/app/page.tsx", "@/lib/db", files, rules), "src/lib/db.ts")
        self.assertEqual(resolve("src/app/page.tsx", "lib/db", files, rules), "src/lib/db.ts")

    def test_go_imports_resolve(self):
        record = {"go_module": {"module": "example.com/app", "root": "server"}}
        by_dir = {"server/internal/db": ["server/internal/db/db.go"]}
        found = go.resolve_go_import({"module": "example.com/app/internal/db"}, "server/main.go", record, by_dir)
        self.assertEqual(found, ["server/internal/db/db.go"])


class WindowsOutputTests(unittest.TestCase):
    def test_output_survives_an_old_console_encoding(self):
        out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
        with mock.patch.object(sys, "stdout", out):
            main([])
            print("a \u2192 b \u2705")
            out.flush()
        self.assertIn(b"a ? b ?", out.buffer.getvalue())

    def test_git_output_is_read_as_utf8(self):
        with mock.patch("adre.core.git_intelligence.subprocess.run") as run:
            run_git_command(None, ["status"])
        self.assertEqual((run.call_args.kwargs["encoding"], run.call_args.kwargs["errors"]), ("utf-8", "replace"))

    def test_module_entry_point(self):
        result = subprocess.run([sys.executable, "-m", "adre", "--version"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("adre ", result.stdout)


if __name__ == "__main__":
    unittest.main()
