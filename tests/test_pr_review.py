import io
import os
import posixpath
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout

from adre.analyzers.architecture import analyze_project_architecture
from adre.cli import print_pr_review
from adre.core.baseline import save_architecture_baseline
from adre.core.config import BASELINE_SCHEMA_VERSION
from adre.core.github_check import format_github_check, github_annotations
from adre.core.pr_review import (
    BASELINE_INVALID,
    BASELINE_REQUIRED,
    DRIFT,
    ERROR,
    PASS,
    exit_code_for,
    review_pull_request,
)
from tests.test_baseline import CLEAN_LAYERED, write_tree


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH = os.path.join(ROOT, ".test-scratch")


def git(cwd, args):
    result = subprocess.run(
        ["git", "-C", cwd] + args,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(
            "git {0} failed: {1}{2}".format(args, result.stdout, result.stderr)
        )
    return result


def init_repo(root):
    git(root, ["init", "--template=", "-b", "main"])
    git(root, ["config", "user.email", "adre@test.local"])
    git(root, ["config", "user.name", "ADRE Test"])
    git(root, ["config", "commit.gpgsign", "false"])
    git(root, ["config", "core.hooksPath", os.devnull])


def commit_all(root, message):
    git(root, ["add", "-A"])
    baseline = posixpath.join(".adre", "baseline.json")
    if os.path.isfile(os.path.join(root, ".adre", "baseline.json")):
        git(root, ["add", "-f", baseline])
    git(root, ["commit", "-m", message])
    return subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()


class PullRequestReviewTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-pr-", dir=SCRATCH)
        write_tree(self.root, CLEAN_LAYERED)
        init_repo(self.root)
        analysis = analyze_project_architecture(self.root)
        save_architecture_baseline(analysis["architecture"])
        self.base = commit_all(self.root, "accept layered architecture")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_clean_pr_passes(self):
        write_tree(self.root, {posixpath.join("notes", "readme.txt"): "docs only\n"})
        head = commit_all(self.root, "docs")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS)
        self.assertFalse(result["drift"])
        markdown = format_github_check(result)
        self.assertIn("PASSED", markdown)

    def test_existing_violation_is_not_new_pr_drift(self):
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n\n"
                "def admin_users():\n"
                "    return UserRepository().find()\n"
            ),
        })
        dirty_base = commit_all(self.root, "existing skip already on main")
        analysis = analyze_project_architecture(self.root)
        save_architecture_baseline(analysis["architecture"])
        accepted = commit_all(self.root, "update baseline to include existing skip")
        write_tree(self.root, {posixpath.join("notes", "todo.txt"): "unrelated\n"})
        head = commit_all(self.root, "unrelated notes")
        result = review_pull_request(self.root, accepted, head)
        self.assertEqual(result["status"], PASS, result.get("summary"))
        self.assertFalse(result["drift"])
        self.assertNotEqual(dirty_base, head)

    def test_new_layer_skip_is_drift(self):
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n\n"
                "def admin_users():\n"
                "    return UserRepository().find()\n"
            ),
        })
        head = commit_all(self.root, "skip service layer")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        types = {item["issue_type"] for item in result["drift"]}
        self.assertIn("layer_skip", types)
        markdown = format_github_check(result)
        self.assertIn("FAILED", markdown)
        self.assertIn("Changed:", markdown)
        self.assertIn("Established:", markdown)

    def test_new_repository_bypass_is_drift(self):
        write_tree(self.root, {
            posixpath.join("controllers", "user_controller.py"): (
                "import sqlite3\n"
                "from services.user_service import get_user\n\n\n"
                "def get_user_http():\n"
                "    sqlite3.connect(':memory:')\n"
                "    return get_user()\n"
            ),
        })
        head = commit_all(self.root, "bypass repository")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        types = {item["issue_type"] for item in result["drift"]}
        self.assertIn("repository_bypass", types)
        bypass = result["drift"][0]
        self.assertTrue(bypass.get("evidence"))
        self.assertTrue(bypass.get("changed"))

    def test_unrelated_code_comment_is_not_drift(self):
        path = os.path.join(self.root, "services", "user_service.py")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n# comment\n")
        head = commit_all(self.root, "comment only")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS)
        self.assertEqual(result["incremental"]["changed"], 1)

    def test_added_file_without_boundary_violation_passes(self):
        write_tree(self.root, {posixpath.join("scripts", "hello.py"): "VALUE = 1\n"})
        head = commit_all(self.root, "add helper")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS)

    def test_deleted_file_is_not_invented_drift(self):
        os.remove(os.path.join(self.root, "controllers", "user_controller.py"))
        head = commit_all(self.root, "remove controller")
        result = review_pull_request(self.root, self.base, head)
        self.assertIn(result["status"], {PASS, DRIFT})
        if result["status"] == DRIFT:
            types = {item["issue_type"] for item in result["drift"]}
            self.assertNotIn("repository_bypass", types)

    def test_missing_baseline_is_required(self):
        os.remove(os.path.join(self.root, ".adre", "baseline.json"))
        git(self.root, ["add", "-A"])
        missing = commit_all(self.root, "drop baseline")
        write_tree(self.root, {posixpath.join("notes", "x.txt"): "x\n"})
        head = commit_all(self.root, "follow up")
        result = review_pull_request(self.root, missing, head)
        # No saved baseline: the architecture is learned from the base branch.
        self.assertEqual(result["status"], PASS, result.get("summary"))
        self.assertEqual(result["baseline_source"], "inferred_from_base")
        self.assertIn("learned from the base branch", format_github_check(result))
        # An explicit baseline path that does not exist is still an error.
        result = review_pull_request(self.root, missing, head, baseline_path="missing/baseline.json")
        self.assertEqual(result["status"], BASELINE_REQUIRED)
        self.assertIn("BASELINE REQUIRED", format_github_check(result))

    def test_invalid_baseline_is_reported(self):
        path = os.path.join(self.root, ".adre", "baseline.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        git(self.root, ["add", "-A"])
        invalid = commit_all(self.root, "break baseline")
        write_tree(self.root, {posixpath.join("notes", "x.txt"): "x\n"})
        head = commit_all(self.root, "follow up")
        result = review_pull_request(self.root, invalid, head)
        self.assertEqual(result["status"], BASELINE_INVALID)

    def test_unsupported_baseline_schema_is_invalid(self):
        path = os.path.join(self.root, ".adre", "baseline.json")
        analysis = analyze_project_architecture(self.root)
        baseline = dict(analysis["architecture"])
        baseline["schema_version"] = BASELINE_SCHEMA_VERSION + 20
        save_architecture_baseline(baseline, destination=path)
        git(self.root, ["add", "-f", posixpath.join(".adre", "baseline.json")])
        unsupported = commit_all(self.root, "unsupported schema")
        write_tree(self.root, {posixpath.join("notes", "x.txt"): "x\n"})
        head = commit_all(self.root, "follow up")
        result = review_pull_request(self.root, unsupported, head)
        self.assertEqual(result["status"], BASELINE_INVALID)

    def test_new_dependency_direction_is_drift(self):
        write_tree(self.root, {
            posixpath.join("services", "user_service.py"): (
                "from controllers.user_controller import get_user_http\n"
                "from repositories.user_repository import UserRepository\n\n\n"
                "def get_user():\n"
                "    get_user_http()\n"
                "    return UserRepository().find()\n"
            ),
        })
        head = commit_all(self.root, "reverse direction")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        types = {item["issue_type"] for item in result["drift"]}
        self.assertTrue({"layer_violation", "cycle"} & types, types)

    def test_multiple_new_findings(self):
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n\n"
                "def admin_users():\n"
                "    return UserRepository().find()\n"
            ),
            posixpath.join("controllers", "user_controller.py"): (
                "import sqlite3\n"
                "from services.user_service import get_user\n\n\n"
                "def get_user_http():\n"
                "    sqlite3.connect(':memory:')\n"
                "    return get_user()\n"
            ),
        })
        head = commit_all(self.root, "skip and bypass")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        types = {item["issue_type"] for item in result["drift"]}
        self.assertIn("layer_skip", types)
        self.assertIn("repository_bypass", types)
        self.assertGreaterEqual(len(result["drift"]), 2)

    def test_invalid_ref_is_error(self):
        result = review_pull_request(self.root, "not-a-real-ref", "HEAD")
        self.assertEqual(result["status"], ERROR)
        self.assertEqual(exit_code_for(result), 1)

    def test_head_mismatch_is_error(self):
        write_tree(self.root, {posixpath.join("notes", "x.txt"): "x\n"})
        commit_all(self.root, "move head forward")
        result = review_pull_request(self.root, self.base, self.base)
        self.assertEqual(result["status"], ERROR)
        self.assertEqual(result.get("error"), "head_mismatch")

    def test_print_pr_review_does_not_crash(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            print_pr_review({
                "status": PASS,
                "summary": "No new architectural drift detected.",
                "drift": [],
                "incremental": {"discovered": 3, "parsed": 0, "reused": 3},
                "changed_files": ["notes/readme.txt"],
                "baseline_source": "base_ref",
                "base_sha": "abc",
                "head_sha": "def",
            })
        output = buffer.getvalue()
        self.assertIn("PASSED", output)
        self.assertIn("Status: PASS", output)
        self.assertNotIn("pr_analysis", output)

    def test_github_check_includes_evidence_and_confidence(self):
        markdown = format_github_check({
            "status": DRIFT,
            "summary": "1 new architectural drift finding(s) versus the accepted baseline.",
            "baseline_summary_path": "controllers -> services -> repositories",
            "drift": [{
                "title": "Architectural drift",
                "file": "controllers/admin_controller.py",
                "changed": "controllers/admin_controller.py -> repositories/user_repository.py",
                "established": "controllers -> services -> repositories",
                "reason": "The PR bypasses the established service/repository boundary.",
                "confidence": 0.94,
                "evidence": ["controllers/admin_controller.py directly imports repositories/user_repository.py"],
            }],
        })
        self.assertIn("FAILED", markdown)
        self.assertIn("Changed:", markdown)
        self.assertIn("Established:", markdown)
        self.assertIn("94%", markdown)
        self.assertIn("Evidence:", markdown)
        annotations = github_annotations({
            "status": DRIFT,
            "drift": [{
                "file": "controllers/admin_controller.py",
                "reason": "The PR bypasses the established service/repository boundary.\nextra",
            }],
        })
        self.assertEqual(len(annotations), 1)
        self.assertNotIn("\n", annotations[0]["message"])


CYCLIC_REPOSITORY = (
    "import sqlite3\n"
    "from services.user_service import get_user\n\n\n"
    "class UserRepository:\n"
    "    def find(self):\n"
    "        sqlite3.connect(':memory:')\n"
    "        return {'id': 1}\n"
)


def git_mv(root, old, new):
    git(root, ["mv", old, new])


def replace_in(root, rel_path, old, new):
    path = os.path.join(root, rel_path)
    with open(path, "r", encoding="utf-8") as handle:
        content = handle.read()
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content.replace(old, new))


class BaseTreeComparisonTests(unittest.TestCase):
    """PR review reports only what the PR adds relative to the base tree."""

    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-base-tree-", dir=SCRATCH)
        write_tree(self.root, CLEAN_LAYERED)
        init_repo(self.root)
        analysis = analyze_project_architecture(self.root)
        save_architecture_baseline(analysis["architecture"])
        self.base = commit_all(self.root, "accept layered architecture")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_normal_review_compares_against_base_tree(self):
        write_tree(self.root, {posixpath.join("notes", "x.txt"): "x\n"})
        head = commit_all(self.root, "docs")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS)
        self.assertEqual(result["comparison_mode"], "base_tree")
        self.assertIsNone(result["base_analysis_error"])

    def test_pure_rename_is_not_drift(self):
        git_mv(self.root, "services/user_service.py", "services/user_svc.py")
        replace_in(self.root, "controllers/user_controller.py", "user_service", "user_svc")
        head = commit_all(self.root, "rename service module")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS, result["drift"])
        self.assertEqual(
            result["renamed_files"],
            [{"from": "services/user_service.py", "to": "services/user_svc.py"}],
        )

    def test_rename_inside_accepted_cycle_is_not_drift(self):
        write_tree(self.root, {posixpath.join("repositories", "user_repository.py"): CYCLIC_REPOSITORY})
        commit_all(self.root, "cycle already on main")
        analysis = analyze_project_architecture(self.root)
        self.assertTrue(analysis["cycles"])
        save_architecture_baseline(analysis["architecture"])
        accepted = commit_all(self.root, "accept baseline with cycle")

        git_mv(self.root, "services/user_service.py", "services/user_svc.py")
        replace_in(self.root, "controllers/user_controller.py", "user_service", "user_svc")
        replace_in(self.root, "repositories/user_repository.py", "user_service", "user_svc")
        head = commit_all(self.root, "rename service module")
        result = review_pull_request(self.root, accepted, head)
        self.assertEqual(result["status"], PASS, result["drift"])

    def test_rename_of_file_with_accepted_db_access_is_not_drift(self):
        write_tree(self.root, {
            posixpath.join("controllers", "user_controller.py"): (
                "import sqlite3\n"
                "from services.user_service import get_user\n\n\n"
                "def get_user_http():\n"
                "    sqlite3.connect(':memory:')\n"
                "    return get_user()\n"
            ),
        })
        commit_all(self.root, "db access already on main")
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        accepted = commit_all(self.root, "accept baseline")
        git_mv(self.root, "controllers/user_controller.py", "controllers/account_controller.py")
        head = commit_all(self.root, "rename controller")
        result = review_pull_request(self.root, accepted, head)
        self.assertEqual(result["status"], PASS, result["drift"])

    def test_drift_on_base_after_baseline_is_not_blamed_on_pr(self):
        # Drift merged to main without refreshing the baseline.
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n\n"
                "def admin_users():\n"
                "    return UserRepository().find()\n"
            ),
        })
        stale_main = commit_all(self.root, "skip merged without baseline update")
        # The PR only edits that file in an unrelated way.
        with open(os.path.join(self.root, "controllers", "admin_controller.py"), "a", encoding="utf-8") as handle:
            handle.write("\n\ndef ping():\n    return 'ok'\n")
        head = commit_all(self.root, "unrelated edit")
        result = review_pull_request(self.root, stale_main, head)
        self.assertEqual(result["status"], PASS, result["drift"])
        self.assertEqual(result["baseline_source"], "base_ref")

    def test_new_drift_is_still_reported_alongside_rename(self):
        git_mv(self.root, "services/user_service.py", "services/user_svc.py")
        replace_in(self.root, "controllers/user_controller.py", "user_service", "user_svc")
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n\n"
                "def admin_users():\n"
                "    return UserRepository().find()\n"
            ),
        })
        head = commit_all(self.root, "rename and skip")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        changed = {item["file"] for item in result["drift"]}
        self.assertEqual(changed, {"controllers/admin_controller.py"})

    def test_new_cycle_is_still_reported(self):
        write_tree(self.root, {posixpath.join("repositories", "user_repository.py"): CYCLIC_REPOSITORY})
        head = commit_all(self.root, "introduce cycle")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        self.assertIn("cycle", {item["issue_type"] for item in result["drift"]})

    def test_project_in_subdirectory_maps_renames(self):
        sub_root = tempfile.mkdtemp(prefix="adre-base-tree-sub-", dir=SCRATCH)
        try:
            project = os.path.join(sub_root, "backend")
            write_tree(project, CLEAN_LAYERED)
            init_repo(sub_root)
            save_architecture_baseline(analyze_project_architecture(project)["architecture"])
            git(sub_root, ["add", "-A"])
            git(sub_root, ["add", "-f", posixpath.join("backend", ".adre", "baseline.json")])
            git(sub_root, ["commit", "-m", "baseline"])
            base = git(sub_root, ["rev-parse", "HEAD"]).stdout.strip()
            git_mv(sub_root, "backend/services/user_service.py", "backend/services/user_svc.py")
            replace_in(project, "controllers/user_controller.py", "user_service", "user_svc")
            git(sub_root, ["commit", "-am", "rename"])
            head = git(sub_root, ["rev-parse", "HEAD"]).stdout.strip()
            result = review_pull_request(project, base, head, baseline_path=".adre/baseline.json")
            self.assertEqual(result["status"], PASS, result["drift"])
            self.assertEqual(result["comparison_mode"], "base_tree")
            self.assertEqual(
                result["renamed_files"],
                [{"from": "services/user_service.py", "to": "services/user_svc.py"}],
            )
        finally:
            shutil.rmtree(sub_root, ignore_errors=True)

    def test_base_analysis_failure_falls_back_to_baseline_snapshot(self):
        from unittest import mock
        import adre.core.pr_review as pr_review

        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n\n"
                "def admin_users():\n"
                "    return UserRepository().find()\n"
            ),
        })
        head = commit_all(self.root, "skip service layer")
        with mock.patch.object(pr_review, "analyze_tree_at_ref", side_effect=OSError("clone failed")):
            result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        self.assertEqual(result["comparison_mode"], "baseline_snapshot")
        self.assertIn("clone failed", result["base_analysis_error"])


class GitSafetyTests(unittest.TestCase):
    def test_git_commands_disable_hooks(self):
        from adre.core.git_intelligence import git_argv
        argv = git_argv("/tmp/repo", ["status"])
        self.assertEqual(argv[0], "git")
        self.assertEqual(argv[1:3], ["-C", "/tmp/repo"])
        self.assertIn("core.hooksPath=" + os.devnull, argv)


if __name__ == "__main__":
    unittest.main()
