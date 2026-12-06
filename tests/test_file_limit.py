"""The source-file limit: it is configurable, always reported, and a pull
request that changes a file past the limit never passes silently."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from adre.analyzers.architecture import analyze_project_architecture
from adre.cli import main as cli_main
from adre.core.baseline import save_architecture_baseline
from adre.core.config import MAX_ANALYZED_FILES, MAX_FILES_ENV, max_analyzed_files
from adre.core.github_check import format_github_check, write_github_output
from adre.core.pr_review import DRIFT, INCOMPLETE, PASS, exit_code_for, review_pull_request
from adre.core.review import review_working_tree
from adre.core.sarif import build_sarif
from adre.parsers import collect_source_files, is_collectable_path
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import SCRATCH, commit_all, git, init_repo


def limit(value):
    return mock.patch.dict(os.environ, {MAX_FILES_ENV: str(value)})


class LimitSettingTests(unittest.TestCase):
    def test_default_env_and_validation(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(MAX_FILES_ENV, None)
            self.assertEqual(max_analyzed_files(), MAX_ANALYZED_FILES)
        with limit(12):
            self.assertEqual(max_analyzed_files(), 12)
        with limit(0):
            self.assertEqual(max_analyzed_files(), 0)
        for bad in ("-1", "lots"):
            with limit(bad), self.assertRaises(ValueError):
                max_analyzed_files()

    def test_collectable_paths_match_the_collector(self):
        self.assertTrue(is_collectable_path("services/user_service.py"))
        for path in ("node_modules/x.js", ".github/a.py", "tests/test_x.py", "src/x.spec.ts", "README.md"):
            self.assertFalse(is_collectable_path(path), path)


class LimitedProjectTestCase(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-limit-", dir=SCRATCH)
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root, CLEAN_LAYERED)


class CollectorTests(LimitedProjectTestCase):
    def test_counts_skipped_files(self):
        stats = {}
        files, truncated, _ = collect_source_files(self.root, max_files=2, stats=stats)
        self.assertEqual(len(files), 2)
        self.assertTrue(truncated)
        self.assertEqual(stats, {"max_files": 2, "total_files": 3, "skipped_files": 1})
        stats = {}
        files, truncated, _ = collect_source_files(self.root, max_files=0, stats=stats)
        self.assertEqual((len(files), truncated, stats["skipped_files"]), (3, False, 0))

    def test_analysis_scope_reports_the_cut(self):
        with limit(2):
            scope = analyze_project_architecture(self.root, persist_cache=False, reuse_cache=False)["scope"]
        self.assertTrue(scope["truncated"])
        self.assertEqual((scope["max_files"], scope["total_source_files"], scope["skipped_files"]), (2, 3, 1))

    def test_working_tree_review_and_cli_warn(self):
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        with limit(2):
            result = review_working_tree(self.root)
        self.assertIn("Only the first 2 of 3 source files", result["comparison"]["truncation"]["message"])
        output = io.StringIO()
        with redirect_stdout(output):
            cli_main(["review", self.root, "--max-files", "2"])
        self.assertIn("Warning: Only the first 2 of 3 source files", output.getvalue())
        self.assertNotIn(MAX_FILES_ENV, os.environ, "--max-files must not leak into the process")

    def test_cli_rejects_a_negative_limit(self):
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(cli_main(["analyze", self.root, "--max-files", "-3"]), 1)
        self.assertIn("--max-files", err.getvalue())


class PullRequestLimitTests(LimitedProjectTestCase):
    def setUp(self):
        super().setUp()
        init_repo(self.root)
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        commit_all(self.root, "baseline")
        git(self.root, ["checkout", "-q", "-b", "feature"])

    def review(self, max_files):
        with limit(max_files):
            return review_pull_request(self.root, "main", "HEAD")

    def test_change_past_the_limit_is_incomplete_not_pass(self):
        # Files are collected in sorted order: controllers, repositories, services.
        write_tree(self.root, {"services/user_service.py": CLEAN_LAYERED["services/user_service.py"] + "\n# touched\n"})
        commit_all(self.root, "touch a file past the limit")
        result = self.review(2)
        self.assertEqual(result["status"], INCOMPLETE)
        self.assertEqual(exit_code_for(result), 4)
        self.assertEqual(result["truncation"]["unreviewed_changed_files"], ["services/user_service.py"])
        markdown = format_github_check(result)
        self.assertIn("**INCOMPLETE**", markdown)
        self.assertIn("`services/user_service.py`", markdown)
        self.assertIn("max-files", markdown)
        sarif = build_sarif(result)
        notifications = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        self.assertEqual(notifications[0]["level"], "error")

        self.assertEqual(self.review(0)["status"], PASS)
        self.assertEqual(self.review(10)["truncation"], None)

    def test_change_inside_the_limit_passes_with_a_warning(self):
        write_tree(self.root, {"controllers/user_controller.py": CLEAN_LAYERED["controllers/user_controller.py"] + "\n# touched\n"})
        commit_all(self.root, "touch a file inside the limit")
        result = self.review(2)
        self.assertEqual(result["status"], PASS)
        self.assertEqual(result["truncation"]["unreviewed_changed_files"], [])
        self.assertIn("> **Warning:** Only the first 2 of 3", format_github_check(result))
        output = io.StringIO()
        with redirect_stdout(output), mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": os.path.join(self.root, "summary.md")}):
            write_github_output(result)
        self.assertIn("::warning title=ADRE file limit::Only the first 2 of 3", output.getvalue())

    def test_drift_stays_drift_and_lists_unreviewed_files(self):
        write_tree(self.root, {
            "controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n",
            "services/user_service.py": CLEAN_LAYERED["services/user_service.py"] + "\n# touched\n",
        })
        commit_all(self.root, "drift and a file past the limit")
        result = self.review(3)
        self.assertEqual(result["status"], DRIFT)
        self.assertEqual(result["truncation"]["unreviewed_changed_files"], ["services/user_service.py"])

    def test_deleted_and_non_source_files_are_not_unreviewed(self):
        git(self.root, ["rm", "-q", "services/user_service.py"])
        write_tree(self.root, {"docs/notes.md": "hello\n"})
        commit_all(self.root, "delete a file, add docs")
        result = self.review(1)
        self.assertEqual(result["truncation"]["unreviewed_changed_files"], [])
        self.assertNotEqual(result["status"], INCOMPLETE)

    def test_cli_json_and_exit_code(self):
        write_tree(self.root, {"services/user_service.py": CLEAN_LAYERED["services/user_service.py"] + "\n# touched\n"})
        commit_all(self.root, "touch a file past the limit")
        output = io.StringIO()
        with redirect_stdout(output):
            code = cli_main(["pr-review", "main", "HEAD", "--path", self.root, "--format", "json", "--max-files", "2"])
        self.assertEqual(code, 4)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["status"], "INCOMPLETE")
        self.assertEqual(payload["truncation"]["skipped_files"], 1)


if __name__ == "__main__":
    unittest.main()
