"""The sticky pull-request comment: content, create-or-update, and failure
handling. The GitHub API is replaced by a recording fake."""
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from adre.analyzers.architecture import analyze_project_architecture
from adre.cli import main as cli_main
from adre.core.baseline import save_architecture_baseline
from adre.core.pr_comment import (
    MARKER,
    MAX_BODY,
    PRCommentError,
    comment_context,
    format_pr_comment,
    pr_number_from_event,
    publish_pr_comment,
)
from adre.core.pr_review import review_pull_request
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import SCRATCH, commit_all, git, init_repo


SKIP = {
    "issue_type": "layer_skip",
    "severity": "high",
    "kind": "deterministic",
    "file": "controllers/admin_controller.py",
    "imported": "repositories/user_repository.py",
    "changed": "controllers/admin_controller.py -> repositories/user_repository.py",
    "established": "controllers -> services -> repositories",
    "reason": "controllers/admin_controller.py skips the services layer.",
    "why_it_matters": "Business rules in services are bypassed.",
    "line": 1,
}
DRIFT_RESULT = {"status": "DRIFT", "summary": "1 new architectural drift finding(s).", "drift": [SKIP],
                "baseline_summary_path": "controllers -> services -> repositories",
                "base_sha": "a" * 40, "head_sha": "b" * 40}
CLEAN_RESULT = {"status": "PASS", "summary": "No new architectural drift detected.", "drift": []}


class FakeGitHub:
    """Records calls; serves a list of existing comments split into pages."""

    def __init__(self, existing=None, write_status=201):
        self.existing = existing or []
        self.write_status = write_status
        self.calls = []

    def __call__(self, method, url, token, payload=None):
        self.calls.append((method, url, payload))
        if method == "GET":
            page = int(re.search(r"[?&]page=(\d+)", url).group(1))
            return 200, self.existing[(page - 1) * 100:page * 100]
        return self.write_status, {"html_url": "https://github.example/c/1"}

    def writes(self):
        return [call for call in self.calls if call[0] != "GET"]


def publish(result, fake):
    return publish_pr_comment(result, "https://api.github.com", "acme/shop", 7, "t0ken", send=fake)


class FormatTests(unittest.TestCase):
    def test_drift_comment_explains_each_finding(self):
        body = format_pr_comment(DRIFT_RESULT)
        self.assertTrue(body.startswith(MARKER))
        self.assertIn("## ❌ ADRE: 1 new architectural drift finding(s)", body)
        self.assertIn("### 1. Layer skipped", body)
        self.assertIn("**What happened:** controllers/admin_controller.py skips the services layer.", body)
        self.assertIn("**Why it matters:** Business rules in services are bypassed.", body)
        self.assertIn("**How to fix:** Go through the layer in between", body)
        snippet = re.search(r"```json\n(.*?)\n```", body, re.S).group(1)
        self.assertEqual(json.loads(snippet)["from"], "controllers/admin_controller.py")
        self.assertIn("compared aaaaaaa..bbbbbbb", body)

    def test_warnings_accepted_and_truncation_are_folded(self):
        result = dict(CLEAN_RESULT, warnings=[dict(SKIP, severity="medium")], fail_on="high",
                      accepted_drift=[dict(SKIP, accepted_by={"reason": "ARCH-12"})],
                      truncation={"message": "Only the first 2 of 3 source files were analyzed.",
                                  "unreviewed_changed_files": ["services/x.py"]})
        body = format_pr_comment(result)
        self.assertIn("<summary>Warnings below the fail-on threshold `high` (1)</summary>", body)
        self.assertIn("<summary>Accepted exceptions (1)</summary>", body)
        self.assertIn("ARCH-12", body)
        self.assertIn("> **Note:** Only the first 2 of 3", body)
        self.assertIn("`services/x.py`", body)

    def test_backticks_in_paths_cannot_break_formatting(self):
        body = format_pr_comment(dict(DRIFT_RESULT, drift=[dict(SKIP, changed="a`b -> c")]))
        self.assertIn("`a'b -> c`", body)

    def test_long_comments_are_shortened(self):
        many = [dict(SKIP, reason="x" * 9000, file="f{0}.py".format(index)) for index in range(10)]
        body = format_pr_comment(dict(DRIFT_RESULT, drift=many))
        self.assertLessEqual(len(body), MAX_BODY + 200)
        self.assertIn("comment shortened", body)


class PublishTests(unittest.TestCase):
    def test_clean_pr_without_a_comment_stays_quiet(self):
        fake = FakeGitHub()
        self.assertEqual(publish(CLEAN_RESULT, fake), ("skipped", ""))
        self.assertEqual(fake.writes(), [])

    def test_drift_creates_one_comment(self):
        fake = FakeGitHub()
        action, url = publish(DRIFT_RESULT, fake)
        self.assertEqual((action, url), ("created", "https://github.example/c/1"))
        method, endpoint, payload = fake.writes()[0]
        self.assertEqual((method, endpoint), ("POST", "https://api.github.com/repos/acme/shop/issues/7/comments"))
        self.assertTrue(payload["body"].startswith(MARKER))

    def test_existing_comment_is_updated_even_on_a_later_page(self):
        others = [{"id": index, "body": "lgtm"} for index in range(100)]
        fake = FakeGitHub(existing=others + [{"id": 555, "body": MARKER + "\nold"}])
        self.assertEqual(publish(DRIFT_RESULT, fake)[0], "updated")
        method, endpoint, _ = fake.writes()[0]
        self.assertEqual((method, endpoint), ("PATCH", "https://api.github.com/repos/acme/shop/issues/comments/555"))

    def test_fixed_pr_updates_the_comment_to_passed(self):
        fake = FakeGitHub(existing=[{"id": 9, "body": MARKER + "\nold"}], write_status=200)
        self.assertEqual(publish(CLEAN_RESULT, fake)[0], "updated")
        self.assertIn("✅ ADRE: no new architectural drift", fake.writes()[0][2]["body"])

    def test_unchanged_comment_is_not_rewritten(self):
        fake = FakeGitHub(existing=[{"id": 9, "body": format_pr_comment(DRIFT_RESULT)}])
        self.assertEqual(publish(DRIFT_RESULT, fake)[0], "updated")
        self.assertEqual(fake.writes(), [])

    def test_missing_permission_is_explained(self):
        with self.assertRaises(PRCommentError) as raised:
            publish(DRIFT_RESULT, FakeGitHub(write_status=403))
        self.assertIn("pull-requests: write", str(raised.exception))


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.mkdtemp(prefix="adre-event-")
        self.addCleanup(shutil.rmtree, self.temp, True)
        self.event = os.path.join(self.temp, "event.json")
        with open(self.event, "w", encoding="utf-8") as handle:
            json.dump({"pull_request": {"number": 42}}, handle)

    def env(self, **overrides):
        values = {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "acme/shop", "GITHUB_EVENT_PATH": self.event}
        values.update(overrides)
        return {key: value for key, value in values.items() if value is not None}

    def test_reads_the_actions_environment(self):
        self.assertEqual(comment_context(self.env()), ("https://api.github.com", "acme/shop", 42, "t"))
        self.assertEqual(comment_context(self.env(ADRE_GITHUB_TOKEN="a", GITHUB_API_URL="https://ghe.example/api/v3/"))[::3],
                         ("https://ghe.example/api/v3", "a"))
        self.assertEqual(pr_number_from_event(os.path.join(self.temp, "missing.json")), None)

    def test_rejects_incomplete_context(self):
        for overrides in ({"GITHUB_TOKEN": None}, {"GITHUB_REPOSITORY": "not a repo"}, {"GITHUB_EVENT_PATH": None},
                          {"GITHUB_API_URL": "file:///etc"}):
            with self.assertRaises(PRCommentError, msg=overrides):
                comment_context(self.env(**overrides))


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-comment-", dir=SCRATCH)
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root, CLEAN_LAYERED)
        init_repo(self.root)
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        commit_all(self.root, "baseline")
        git(self.root, ["checkout", "-q", "-b", "feature"])
        write_tree(self.root, {"controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n"})
        commit_all(self.root, "skip the service layer")

    def run_cli(self, *extra, env=None):
        output = io.StringIO()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, env or {}), redirect_stdout(output), mock.patch("sys.stderr", new=errors):
            code = cli_main(["pr-review", "main", "HEAD", "--path", self.root] + list(extra))
        return code, output.getvalue(), errors.getvalue()

    def test_comment_file(self):
        path = os.path.join(self.root, "comment.md")
        code, _, _ = self.run_cli("--comment-file", path)
        self.assertEqual(code, 2)
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        self.assertIn("### 1. Layer skipped", body)
        self.assertIn("controllers/admin_controller.py", body)

    def test_comment_failure_is_a_warning_not_a_result_change(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_TOKEN": "", "ADRE_GITHUB_TOKEN": ""}
        code, output, _ = self.run_cli("--comment", env=env)
        self.assertEqual(code, 2)
        self.assertIn("::warning title=ADRE::PR comment not posted: no GitHub token", output)

    def test_comment_is_published_with_the_review_result(self):
        with mock.patch("adre.cli.comment_context", return_value=("https://api.github.com", "acme/shop", 7, "t")), \
                mock.patch("adre.cli.publish_pr_comment", return_value=("created", "https://github.example/c/1")) as publisher:
            code, _, errors = self.run_cli("--comment")
        self.assertEqual(code, 2)
        self.assertEqual(publisher.call_args[0][0]["status"], "DRIFT")
        self.assertIn("PR comment created: https://github.example/c/1", errors)


if __name__ == "__main__":
    unittest.main()
