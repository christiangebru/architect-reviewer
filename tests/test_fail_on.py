"""The fail-on severity threshold: findings below it are reported as
warnings and do not fail the review."""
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
from adre.core.github_check import format_github_check, github_annotations, workflow_command
from adre.core.pr_review import DRIFT, ERROR, PASS, exit_code_for, review_pull_request
from adre.core.review import review_working_tree
from adre.core.sarif import build_sarif
from adre.core.severity import FAIL_ON_ENV, fail_on_setting, fails, split_by_severity
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import SCRATCH, commit_all, git, init_repo


ADMIN_SKIP = {"controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n"}


def fail_on(value):
    return mock.patch.dict(os.environ, {FAIL_ON_ENV: value})


class ThresholdTests(unittest.TestCase):
    def test_setting(self):
        with mock.patch.dict(os.environ, {}):
            os.environ.pop(FAIL_ON_ENV, None)
            self.assertEqual(fail_on_setting(), "low")
        with fail_on(" HIGH "):
            self.assertEqual(fail_on_setting(), "high")
        with fail_on("severe"), self.assertRaises(ValueError):
            fail_on_setting()

    def test_split(self):
        findings = [{"severity": "critical"}, {"severity": "high"}, {"severity": "medium"}, {"severity": "weird"}]
        failing, warnings = split_by_severity(findings, "high")
        self.assertEqual([item["severity"] for item in failing], ["critical", "high", "weird"])
        self.assertEqual([item["severity"] for item in warnings], ["medium"])
        self.assertEqual(split_by_severity(findings, "low")[1], [])
        self.assertEqual(split_by_severity(findings, "none")[0], [])
        self.assertTrue(fails({"severity": "critical"}, "critical"))
        self.assertFalse(fails({"severity": "high"}, "critical"))


class FailOnTestCase(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-failon-", dir=SCRATCH)
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root, CLEAN_LAYERED)


class WorkingTreeTests(FailOnTestCase):
    def test_high_finding_is_a_warning_when_only_critical_fails(self):
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        write_tree(self.root, ADMIN_SKIP)
        self.assertEqual(review_working_tree(self.root)["exit_code"], 2)
        with fail_on("critical"):
            result = review_working_tree(self.root)
        self.assertEqual(result["exit_code"], 0)
        comparison = result["comparison"]
        self.assertEqual(comparison["drift"], [])
        self.assertEqual([item["issue_type"] for item in comparison["warnings"]], ["layer_skip"])
        self.assertIn("reported as warnings", comparison["summary"])

        output = io.StringIO()
        with redirect_stdout(output):
            code = cli_main(["review", self.root, "--fail-on", "critical"])
        self.assertEqual(code, 0)
        self.assertIn("Warnings below the fail-on threshold (critical", output.getvalue())
        self.assertNotIn(FAIL_ON_ENV, os.environ)

    def test_invalid_setting_is_an_error(self):
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        with fail_on("everything"):
            result = review_working_tree(self.root)
        self.assertEqual(result["status"], "invalid")
        self.assertIn(FAIL_ON_ENV, result["error"])


class PullRequestTests(FailOnTestCase):
    def setUp(self):
        super().setUp()
        init_repo(self.root)
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        commit_all(self.root, "baseline")
        git(self.root, ["checkout", "-q", "-b", "feature"])
        write_tree(self.root, ADMIN_SKIP)
        commit_all(self.root, "skip the service layer")

    def review(self, value):
        with fail_on(value):
            return review_pull_request(self.root, "main", "HEAD")

    def test_default_fails_on_everything(self):
        result = self.review("low")
        self.assertEqual(result["status"], DRIFT)
        self.assertEqual(result["warnings"], [])

    def test_below_threshold_passes_with_warnings_everywhere(self):
        result = self.review("critical")
        self.assertEqual(result["status"], PASS)
        self.assertEqual(exit_code_for(result), 0)
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("lower-severity finding(s) reported as warnings", result["summary"])

        markdown = format_github_check(result)
        self.assertIn("**PASSED**", markdown)
        self.assertIn("## Warnings (1)", markdown)
        self.assertIn("controllers/admin_controller.py", markdown)

        annotations = github_annotations(result)
        self.assertEqual([item["level"] for item in annotations], ["warning"])
        self.assertTrue(workflow_command(annotations[0]).startswith("::warning file=controllers/admin_controller.py"))

        sarif = build_sarif(result)["runs"][0]
        self.assertEqual([item["level"] for item in sarif["results"]], ["note"])
        self.assertEqual(sarif["properties"]["failOn"], "critical")

    def test_advisory_mode(self):
        result = self.review("none")
        self.assertEqual(result["status"], PASS)
        self.assertEqual(len(result["warnings"]), 1)

    def test_drift_annotations_stay_errors(self):
        annotations = github_annotations(self.review("high"))
        self.assertEqual([item["level"] for item in annotations], ["error"])

    def test_invalid_setting_is_an_error(self):
        self.assertEqual(self.review("loud")["status"], ERROR)

    def test_cli_flag_and_json(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = cli_main(["pr-review", "main", "HEAD", "--path", self.root, "--format", "json", "--fail-on", "critical"])
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual((payload["status"], payload["fail_on"], len(payload["warnings"])), ("PASS", "critical", 1))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["pr-review", "main", "HEAD", "--path", self.root]), 2)


if __name__ == "__main__":
    unittest.main()
