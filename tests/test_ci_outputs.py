"""CI integration: JSON/SARIF output, repository-relative annotations,
workflow-command escaping, and $GITHUB_OUTPUT values."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from adre.analyzers.architecture import analyze_project_architecture
from adre.cli import main as cli_main
from adre.core.baseline import save_architecture_baseline
from adre.core.github_check import github_annotations, workflow_command, write_step_outputs
from adre.core.pr_review import DRIFT, PASS
from adre.core.sarif import build_sarif, finding_fingerprint
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import SCRATCH, git, init_repo


ADMIN_SKIP = (
    "from repositories.user_repository import UserRepository\n\n\n"
    "def admin_users():\n"
    "    return UserRepository().find()\n"
)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARCHITECT = os.path.join(ROOT, "architect")


class SubdirectoryRepo(unittest.TestCase):
    """A repository whose analyzed project lives in backend/."""

    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.repo = tempfile.mkdtemp(prefix="architect-ci-", dir=SCRATCH)
        self.project = os.path.join(self.repo, "backend")
        write_tree(self.project, CLEAN_LAYERED)
        init_repo(self.repo)
        save_architecture_baseline(analyze_project_architecture(self.project)["architecture"])
        git(self.repo, ["add", "-A"])
        git(self.repo, ["add", "-f", "backend/.architect/baseline.json"])
        git(self.repo, ["commit", "-m", "baseline"])
        self.base = git(self.repo, ["rev-parse", "HEAD"]).stdout.strip()
        write_tree(self.project, {"controllers/admin_controller.py": ADMIN_SKIP})
        git(self.repo, ["add", "-A"])
        git(self.repo, ["commit", "-m", "skip service layer"])
        self.head = git(self.repo, ["rev-parse", "HEAD"]).stdout.strip()

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def run_cli(self, *extra, env=None):
        buffer = io.StringIO()
        with mock.patch.dict(os.environ, env or {}, clear=False), redirect_stdout(buffer), \
                redirect_stderr(io.StringIO()):
            code = cli_main([
                "pr-review", self.base, self.head,
                "--path", self.project,
                "--against", ".architect/baseline.json",
            ] + list(extra))
        return code, buffer.getvalue()

    def test_json_output_is_machine_readable(self):
        code, output = self.run_cli("--format", "json")
        self.assertEqual(code, 2)
        payload = json.loads(output)
        self.assertEqual(payload["status"], DRIFT)
        self.assertEqual(payload["project_prefix"], "backend/")
        self.assertNotIn("architecture", payload)
        self.assertEqual(payload["drift"][0]["file"], "controllers/admin_controller.py")

    def test_sarif_uses_repository_relative_paths(self):
        sarif_path = os.path.join(self.repo, "out", "adre.sarif")
        code, _output = self.run_cli("--sarif", sarif_path)
        self.assertEqual(code, 2)
        with open(sarif_path, encoding="utf-8") as handle:
            sarif = json.load(handle)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "ADRE")
        rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertIn("layer_skip", rule_ids)
        result = next(item for item in run["results"] if item["ruleId"] == "layer_skip")
        self.assertEqual(result["level"], "error")
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "backend/controllers/admin_controller.py")
        self.assertEqual(location["region"]["startLine"], 1)
        self.assertEqual(len(result["partialFingerprints"]["adreFinding/v1"]), 32)
        for item in run["results"]:
            self.assertIn(item["ruleId"], rule_ids)

    def test_github_outputs_and_annotations_in_actions(self):
        outputs = os.path.join(self.repo, "github_output")
        summary = os.path.join(self.repo, "summary.md")
        code, output = self.run_cli(env={
            "GITHUB_ACTIONS": "true",
            "GITHUB_OUTPUT": outputs,
            "GITHUB_STEP_SUMMARY": summary,
        })
        self.assertEqual(code, 2)
        self.assertIn("::error file=backend/controllers/admin_controller.py,line=1,title=ADRE%3A layer_skip::", output)
        with open(outputs, encoding="utf-8") as handle:
            values = dict(line.strip().split("=", 1) for line in handle if line.strip())
        self.assertEqual(values["status"], "DRIFT")
        self.assertGreaterEqual(int(values["drift-count"]), 1)
        self.assertEqual(values["accepted-count"], "0")
        with open(summary, encoding="utf-8") as handle:
            self.assertIn("FAILED", handle.read())

    def test_json_stdout_stays_pure_in_actions(self):
        code, output = self.run_cli("--format", "json", env={
            "GITHUB_ACTIONS": "true",
            "GITHUB_STEP_SUMMARY": os.path.join(self.repo, "summary.md"),
        })
        self.assertEqual(code, 2)
        json.loads(output)


class FormattingTests(unittest.TestCase):
    def test_workflow_command_escaping(self):
        command = workflow_command({
            "path": "a,b:c.py",
            "line": 3,
            "title": "ADRE: cycle",
            "message": "100% bad\nsecond line",
        })
        self.assertEqual(command, "::error file=a%2Cb%3Ac.py,line=3,title=ADRE%3A cycle::100%25 bad%0Asecond line")

    def test_annotations_only_for_drift(self):
        self.assertEqual(github_annotations({"status": PASS, "drift": [{"file": "a.py"}]}), [])
        annotations = github_annotations({
            "status": DRIFT,
            "project_prefix": "svc/",
            "drift": [{"file": "a.py", "issue_type": "cycle", "reason": "x"}],
        })
        self.assertEqual(annotations[0]["path"], "svc/a.py")

    def test_step_outputs_noop_without_env(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            write_step_outputs({"status": PASS})

    def test_fingerprint_is_stable_and_specific(self):
        finding = {"issue_type": "layer_skip", "file": "a.py", "imported": "b.py", "line": 3}
        self.assertEqual(finding_fingerprint(finding), finding_fingerprint(dict(finding, line=9)))
        self.assertNotEqual(finding_fingerprint(finding), finding_fingerprint(dict(finding, imported="c.py")))

    def test_empty_sarif_is_valid_shape(self):
        sarif = build_sarif({"status": PASS, "drift": []})
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertTrue(sarif["runs"][0]["tool"]["driver"]["rules"])


class ActionDefinitionTests(unittest.TestCase):
    def test_action_runs_the_bundled_cli_with_env_inputs(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("using: composite", text)
        self.assertIn('"$py" "$GITHUB_ACTION_PATH/architect"', text)
        # Inputs reach the shell through env, never by interpolation into the script.
        run_block = text.split("run: |", 1)[1]
        self.assertNotIn("${{", run_block)
        self.assertTrue(os.access(ARCHITECT, os.X_OK))


if __name__ == "__main__":
    unittest.main()
