"""Folder role precedence, local-module persistence false positives, and
accepted exceptions in .architect/accepted.json."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from adre.analyzers.architecture import analyze_project_architecture
from adre.cli import main as cli_main
from adre.core.accepted import apply_accepted, parse_accepted, rule_matches
from adre.core.baseline import save_architecture_baseline
from adre.core.github_check import format_github_check
from adre.core.layers import label_file, persistence_import_hits
from adre.core.pr_review import DRIFT, ERROR, PASS, review_pull_request
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import commit_all, git, init_repo


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH = os.path.join(ROOT, ".test-scratch")

ADMIN_SKIP = {
    os.path.join("controllers", "admin_controller.py"): (
        "from repositories.user_repository import UserRepository\n\n\n"
        "def admin_users():\n"
        "    return UserRepository().find()\n"
    ),
}


def accepted_file(entries):
    return {os.path.join(".architect", "accepted.json"): json.dumps({"accepted": entries}, indent=2)}


class FolderRoleTests(unittest.TestCase):
    def test_ambiguous_folder_inside_layer_folder_takes_outer_role(self):
        self.assertEqual(label_file("app/db/queries/queries.py"), {"cluster": "db", "role": "data"})
        self.assertEqual(label_file("backend/app/database/model/user.py"), {"cluster": "database", "role": "data"})
        self.assertEqual(label_file("app/api/schemas/user.py"), {"cluster": "api", "role": "presentation"})
        self.assertEqual(label_file("src/services/handlers/x.ts"), {"cluster": "services", "role": "application"})

    def test_ambiguous_folder_on_its_own_keeps_its_role(self):
        self.assertEqual(label_file("app/queries/get_user.py")["role"], "application")
        self.assertEqual(label_file("models/user.py")["role"], "domain")
        self.assertEqual(label_file("domain/models/user.py"), {"cluster": "models", "role": "domain"})

    def test_unambiguous_inner_folder_still_wins(self):
        self.assertEqual(label_file("app/api/routes/users.py"), {"cluster": "routes", "role": "presentation"})
        self.assertEqual(label_file("app/api/dependencies/database.py")["cluster"], "dependencies")
        self.assertEqual(label_file("infrastructure/repositories/x.py")["cluster"], "repositories")


class PersistenceImportTests(unittest.TestCase):
    def test_relative_and_local_modules_are_not_database_drivers(self):
        record = {"import_details": [
            {"module": "pg", "level": 1, "line": 1},
            {"module": "pg", "level": 0, "line": 2, "resolved": ["app/pg.py"]},
            {"module": "./mysql", "level": 1, "line": 3},
            {"module": "sqlite3", "level": 0, "line": 4},
            {"module": "@prisma/client", "level": 0, "line": 5},
            {"module": "sqlalchemy.orm", "level": 0, "line": 6},
        ]}
        self.assertEqual([hit["line"] for hit in persistence_import_hits(record)], [4, 5, 6])

    def test_local_db_module_does_not_create_repository_bypass(self):
        root = tempfile.mkdtemp(prefix="architect-localdb-", dir=SCRATCH)
        try:
            files = dict(CLEAN_LAYERED)
            # A project's own pg.py: `from . import pg` and, from the root,
            # `import pg` both load it instead of the PostgreSQL driver.
            files[os.path.join("controllers", "pg.py")] = "VALUE = 1\n"
            files["pg.py"] = "VALUE = 2\n"
            files[os.path.join("controllers", "user_controller.py")] = (
                "from . import pg\nfrom services.user_service import get_user\n\n\n"
                "def get_user_http():\n    return get_user()\n"
            )
            write_tree(root, files)
            analysis = analyze_project_architecture(root, persist_cache=False, reuse_cache=False)
            types = {item["issue_type"] for item in analysis["findings"]}
            self.assertNotIn("repository_bypass", types)
            write_tree(root, {"app.py": "import pg\n"})
            analysis = analyze_project_architecture(root, persist_cache=False, reuse_cache=False)
            self.assertEqual(
                [item["file"] for item in analysis["architecture"]["persistence_access"]],
                ["repositories/user_repository.py"],
            )
        finally:
            shutil.rmtree(root, ignore_errors=True)


class AcceptedRuleTests(unittest.TestCase):
    def test_validation(self):
        with self.assertRaises(ValueError):
            parse_accepted({"accepted": [{"from": "a.py", "to": "b.py"}]})
        with self.assertRaises(ValueError):
            parse_accepted({"accepted": [{"from": "a.py", "reason": "x", "type": "nope"}]})
        with self.assertRaises(ValueError):
            parse_accepted({"accepted": {"from": "a.py"}})
        with self.assertRaises(ValueError):
            parse_accepted([])
        rules = parse_accepted({"accepted": [{"from": "a.py", "reason": " ok "}]})
        self.assertEqual(rules[0]["to"], "*")
        self.assertEqual(rules[0]["reason"], "ok")

    def test_matching_by_type_and_globs(self):
        skip = {"issue_type": "layer_skip", "file": "controllers/admin.py", "imported": "repositories/user.py"}
        bypass = {"issue_type": "repository_bypass", "file": "services/report.py", "imported": "sqlite3"}
        cycle = {
            "issue_type": "cycle", "file": "pkg/d.py", "joined_files": ["pkg/d.py"],
            "cycle_group": ["pkg/a.py", "pkg/b.py", "pkg/d.py"],
        }
        rule = parse_accepted({"accepted": [
            {"from": "controllers/*", "to": "repositories/*", "type": "layer_skip", "reason": "r"},
        ]})[0]
        self.assertTrue(rule_matches(rule, skip))
        self.assertFalse(rule_matches(rule, dict(skip, issue_type="layer_violation")))
        self.assertFalse(rule_matches(rule, dict(skip, imported="services/user.py")))
        db_rule = parse_accepted({"accepted": [{"from": "services/report.py", "to": "sqlite3", "reason": "r"}]})[0]
        self.assertTrue(rule_matches(db_rule, bypass))
        cycle_rule = parse_accepted({"accepted": [{"from": "pkg/d.py", "to": "pkg/a.py", "type": ["cycle"], "reason": "r"}]})[0]
        self.assertTrue(rule_matches(cycle_rule, cycle))
        self.assertFalse(rule_matches(cycle_rule, dict(cycle, joined_files=["pkg/d.py", "pkg/e.py"])))

    def test_apply_records_the_rule(self):
        rules = parse_accepted({"accepted": [{"from": "a.py", "reason": "because"}]})
        remaining, accepted = apply_accepted(
            [{"issue_type": "layer_skip", "file": "a.py", "imported": "b.py"},
             {"issue_type": "layer_skip", "file": "c.py", "imported": "b.py"}],
            rules,
        )
        self.assertEqual([item["file"] for item in remaining], ["c.py"])
        self.assertEqual(accepted[0]["accepted_by"]["reason"], "because")
        self.assertEqual(accepted[0]["accepted_by"]["entry"], 1)


class AcceptedPullRequestTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="architect-accepted-", dir=SCRATCH)
        write_tree(self.root, CLEAN_LAYERED)
        init_repo(self.root)
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        self.base = commit_all(self.root, "accept layered architecture")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def commit(self, files, message):
        write_tree(self.root, files)
        git(self.root, ["add", "-A"])
        git(self.root, ["add", "-f", os.path.join(".architect", "accepted.json")])
        return commit_all(self.root, message)

    def test_crossing_accepted_in_same_pr_passes_and_is_listed(self):
        files = dict(ADMIN_SKIP)
        files.update(accepted_file([{
            "from": "controllers/admin_controller.py",
            "to": "repositories/*",
            "type": "layer_skip",
            "reason": "Admin bulk export reads repositories directly (ARCH-12).",
        }]))
        head = self.commit(files, "accepted skip")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS, result.get("summary"))
        self.assertEqual(len(result["accepted_drift"]), 1)
        self.assertTrue(result["accepted_file_changed"])
        markdown = format_github_check(result)
        self.assertIn("Accepted exceptions (1)", markdown)
        self.assertIn("ARCH-12", markdown)
        self.assertIn("changes `.architect/accepted.json`", markdown)

    def test_non_matching_entry_still_fails(self):
        files = dict(ADMIN_SKIP)
        files.update(accepted_file([{
            "from": "controllers/other_controller.py",
            "reason": "unrelated",
        }]))
        head = self.commit(files, "skip with unrelated entry")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        self.assertEqual(result["accepted_drift"], [])
        self.assertIn("accepted.json", format_github_check(result))

    def test_invalid_accepted_file_is_an_error(self):
        files = dict(ADMIN_SKIP)
        files[os.path.join(".architect", "accepted.json")] = json.dumps({"accepted": [{"from": "x"}]})
        head = self.commit(files, "broken accepted file")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], ERROR)
        self.assertEqual(result["error"], "accepted_invalid")
        self.assertIn("reason", result["summary"])

    def test_review_command_applies_accepted_file(self):
        write_tree(self.root, ADMIN_SKIP)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(cli_main(["review", self.root]), 2)
        write_tree(self.root, accepted_file([{"from": "controllers/admin_controller.py", "reason": "intentional"}]))
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(cli_main(["review", self.root]), 0)
        self.assertIn("Accepted exceptions (1)", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
