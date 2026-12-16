import os
import posixpath
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.baseline import compare_to_baseline, save_architecture_baseline
from adre.core.pr_review import DRIFT, PASS, review_pull_request
from adre.parsers import collect_source_files, is_test_filename
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import SCRATCH, commit_all, init_repo


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def finding_types(analysis):
    return {item.get("issue_type") for item in analysis.get("findings") or []}


class SourceDiscoveryTests(unittest.TestCase):
    def test_test_and_spec_filenames_are_detected(self):
        self.assertTrue(is_test_filename("test_user_controller.py"))
        self.assertTrue(is_test_filename("user_test.py"))
        self.assertTrue(is_test_filename("userController.test.ts"))
        self.assertTrue(is_test_filename("user.spec.js"))
        self.assertFalse(is_test_filename("user_controller.py"))
        self.assertTrue(is_test_filename("test_project.py"))

    def test_test_vendor_examples_and_generated_dirs_are_skipped(self):
        temp = tempfile.mkdtemp(prefix="adre-skip-")
        try:
            write_tree(temp, {
                posixpath.join("controllers", "user_controller.py"): "from services.user_service import get_user\n\ndef run():\n    return get_user()\n",
                posixpath.join("services", "user_service.py"): "def get_user():\n    return 1\n",
                posixpath.join("tests", "test_user_controller.py"): (
                    "from repositories.user_repository import UserRepository\n"
                    "def test_users():\n    return UserRepository().find()\n"
                ),
                posixpath.join("vendor", "legacy_controller.py"): "import sqlite3\n",
                posixpath.join("examples", "controllers", "demo_controller.py"): "from services.demo_service import run\n",
                posixpath.join("examples", "services", "demo_service.py"): "def run():\n    return 1\n",
                posixpath.join("generated", "controllers", "gen_controller.py"): "import sqlite3\n",
                "user_controller.test.ts": "import { getUser } from './services/userService'\n",
            })
            files, _, _ = collect_source_files(temp)
            rels = {rel.replace("\\", "/") for _absolute, rel in files}
            self.assertIn("controllers/user_controller.py", rels)
            self.assertIn("services/user_service.py", rels)
            self.assertNotIn("tests/test_user_controller.py", rels)
            self.assertFalse(any(path.startswith("vendor/") for path in rels))
            self.assertFalse(any(path.startswith("examples/") for path in rels))
            self.assertFalse(any(path.startswith("generated/") for path in rels))
            self.assertNotIn("user_controller.test.ts", rels)
        finally:
            shutil.rmtree(temp)


class RealisticArchitectureTests(unittest.TestCase):
    def test_tests_do_not_create_layer_skip_false_positives(self):
        temp = tempfile.mkdtemp(prefix="adre-tests-fp-")
        try:
            write_tree(temp, dict(CLEAN_LAYERED, **{
                posixpath.join("tests", "test_user_controller.py"): (
                    "from repositories.user_repository import UserRepository\n\n"
                    "def test_users():\n    return UserRepository().find()\n"
                ),
            }))
            analysis = analyze_project_architecture(temp, persist_cache=False)
            skip_files = [item.get("file") for item in analysis.get("findings") or [] if item.get("issue_type") == "layer_skip"]
            self.assertFalse(any("tests/" in (name or "").replace("\\", "/") for name in skip_files))
            self.assertFalse(any("test_user_controller" in (name or "") for name in skip_files))
        finally:
            shutil.rmtree(temp)

    def test_external_packages_are_not_internal_layers(self):
        temp = tempfile.mkdtemp(prefix="adre-ext-")
        try:
            write_tree(temp, {
                posixpath.join("controllers", "user_controller.py"): (
                    "import flask\n"
                    "from services.user_service import get_user\n\n"
                    "def get_user_http():\n    return get_user()\n"
                ),
                posixpath.join("services", "user_service.py"): (
                    "from repositories.user_repository import UserRepository\n\n"
                    "def get_user():\n    return UserRepository().find()\n"
                ),
                posixpath.join("repositories", "user_repository.py"): (
                    "import sqlite3\n\n"
                    "class UserRepository:\n"
                    "    def find(self):\n"
                    "        sqlite3.connect(':memory:')\n"
                    "        return {'id': 1}\n"
                ),
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            graph = analysis["resolved_graph"]
            controller = posixpath.join("controllers", "user_controller.py")
            for targets in graph.values():
                joined = " ".join(targets)
                self.assertNotIn("flask", joined)
            self.assertFalse(any("flask" in (layer.get("name") or "") for layer in analysis["architecture"]["layers"]))
            self.assertTrue(analysis["architecture"]["enough_structure"])
            self.assertNotIn("layer_violation", finding_types(analysis))
        finally:
            shutil.rmtree(temp)

    def test_library_examples_do_not_invent_service_layer(self):
        temp = tempfile.mkdtemp(prefix="adre-lib-")
        try:
            write_tree(temp, {
                posixpath.join("src", "app.py"): "def create():\n    return 1\n",
                posixpath.join("src", "context.py"): "from app import create\n\ndef current():\n    return create()\n",
                posixpath.join("examples", "controllers", "demo_controller.py"): (
                    "from services.demo_service import run\n\ndef handle():\n    return run()\n"
                ),
                posixpath.join("examples", "services", "demo_service.py"): "def run():\n    return 1\n",
                posixpath.join("test", "test_app.py"): "from src.app import create\n",
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            self.assertFalse(analysis["architecture"]["enough_structure"])
            self.assertNotIn("service_layer", {item.get("name") for item in analysis["architecture"].get("patterns") or []})
            self.assertFalse(findings_of_type(analysis, "layer_skip"))
        finally:
            shutil.rmtree(temp)

    def test_framework_orm_in_routes_is_not_repository_bypass(self):
        temp = tempfile.mkdtemp(prefix="adre-flask-app-")
        try:
            write_tree(temp, {
                posixpath.join("app", "__init__.py"): "import sqlalchemy\n\ndb = sqlalchemy\n",
                posixpath.join("app", "models.py"): (
                    "import sqlalchemy\n\nclass User:\n    id = 1\n"
                ),
                posixpath.join("app", "auth", "routes.py"): (
                    "import sqlalchemy\nfrom app.models import User\n\n"
                    "def login():\n    return User\n"
                ),
                posixpath.join("app", "main", "routes.py"): (
                    "import sqlalchemy\nfrom app.models import User\n\n"
                    "def index():\n    return User\n"
                ),
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            self.assertFalse(findings_of_type(analysis, "repository_bypass"))
            self.assertNotEqual(analysis["architecture"].get("architecture_type"), "layered")
        finally:
            shutil.rmtree(temp)

    def test_views_and_models_do_not_invent_missing_service(self):
        temp = tempfile.mkdtemp(prefix="adre-django-")
        try:
            write_tree(temp, {
                posixpath.join("views", "user_views.py"): (
                    "from models.user import User\n\ndef user_page():\n    return User().name\n"
                ),
                posixpath.join("models", "user.py"): (
                    "import sqlite3\n\nclass User:\n    name = 'a'\n    def save(self):\n        sqlite3.connect(':memory:')\n"
                ),
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            self.assertFalse(any("service" in (item.get("problem") or "").lower() for item in analysis.get("findings") or []))
            self.assertFalse(findings_of_type(analysis, "layer_skip"))
            self.assertNotIn("service_layer", {item.get("name") for item in analysis["architecture"].get("patterns") or []})
        finally:
            shutil.rmtree(temp)

    def test_monorepo_apps_are_not_one_fake_layered_violation(self):
        temp = tempfile.mkdtemp(prefix="adre-mono-")
        try:
            write_tree(temp, {
                posixpath.join("apps", "web", "pages", "home.py"): (
                    "from packages.shared.clock import now\n\ndef page():\n    return now()\n"
                ),
                posixpath.join("apps", "api", "routes", "users.py"): (
                    "from packages.shared.clock import now\n\ndef users():\n    return now()\n"
                ),
                posixpath.join("packages", "shared", "clock.py"): "def now():\n    return 1\n",
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            self.assertFalse(findings_of_type(analysis, "layer_skip"))
            self.assertFalse(findings_of_type(analysis, "layer_violation"))
            self.assertFalse(findings_of_type(analysis, "repository_bypass"))
        finally:
            shutil.rmtree(temp)

    def test_cycle_findings_collapse_to_one_component(self):
        temp = tempfile.mkdtemp(prefix="adre-scc-")
        try:
            write_tree(temp, {
                "a.py": "from b import b\n\ndef a():\n    return b()\n",
                "b.py": "from c import c\n\ndef b():\n    return c()\n",
                "c.py": "from a import a\n\ndef c():\n    return a()\n",
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            cycles = findings_of_type(analysis, "cycle")
            self.assertEqual(len(cycles), 1)
            self.assertGreaterEqual(len(cycles[0].get("affected_files") or []), 3)
        finally:
            shutil.rmtree(temp)

    def test_skip_finding_includes_peer_evidence_and_line(self):
        analysis = analyze_project_architecture(os.path.join(ROOT, "examples", "layered_python"), persist_cache=False)
        skip = findings_of_type(analysis, "layer_skip")[0]
        evidence = " ".join(skip.get("evidence") or [])
        self.assertIn("Established path", evidence)
        self.assertIn("other", evidence)
        self.assertIsNotNone(skip.get("line"))
        self.assertGreaterEqual(skip.get("confidence"), 0.8)
        bypass = findings_of_type(analysis, "repository_bypass")[0]
        self.assertIn("do not import a database driver", " ".join(bypass.get("evidence") or []))
        self.assertIsNotNone(bypass.get("line"))


class RealisticPullRequestTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-real-pr-", dir=SCRATCH)
        write_tree(self.root, CLEAN_LAYERED)
        init_repo(self.root)
        analysis = analyze_project_architecture(self.root, persist_cache=False)
        save_architecture_baseline(analysis["architecture"])
        self.base = commit_all(self.root, "accept architecture")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_adding_a_test_is_not_drift(self):
        write_tree(self.root, {
            posixpath.join("tests", "test_user_controller.py"): (
                "from repositories.user_repository import UserRepository\n"
                "def test_users():\n    UserRepository().find()\n"
            ),
        })
        head = commit_all(self.root, "add test")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS, result.get("summary"))

    def test_adding_a_utility_import_is_not_unexpected_drift(self):
        write_tree(self.root, {
            posixpath.join("utils", "clock.py"): "def now():\n    return 1\n",
            posixpath.join("controllers", "user_controller.py"): (
                "from services.user_service import get_user\n"
                "from utils.clock import now\n\n"
                "def get_user_http():\n    return get_user() or now()\n"
            ),
        })
        head = commit_all(self.root, "add util")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS, result.get("drift"))

    def test_docs_and_config_changes_do_not_resurrect_existing_skip(self):
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n"
                "def admin_users():\n    return UserRepository().find()\n"
            ),
        })
        dirty = commit_all(self.root, "existing skip")
        analysis = analyze_project_architecture(self.root, persist_cache=False)
        save_architecture_baseline(analysis["architecture"])
        accepted = commit_all(self.root, "accept skip in baseline")
        write_tree(self.root, {
            "README.md": "docs\n",
            posixpath.join("config", "settings.json"): "{}\n",
        })
        head = commit_all(self.root, "docs")
        result = review_pull_request(self.root, accepted, head)
        self.assertEqual(result["status"], PASS, result.get("summary"))
        self.assertNotEqual(dirty, head)

    def test_renaming_a_controller_file_without_new_skip_passes(self):
        old = os.path.join(self.root, "controllers", "user_controller.py")
        new = os.path.join(self.root, "controllers", "account_controller.py")
        os.rename(old, new)
        head = commit_all(self.root, "rename controller")
        result = review_pull_request(self.root, self.base, head)
        types = {item.get("issue_type") for item in result.get("drift") or []}
        self.assertNotIn("layer_skip", types)
        self.assertNotIn("repository_bypass", types)
        self.assertIn(result["status"], {PASS, DRIFT})

    def test_new_skip_still_fails(self):
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import UserRepository\n\n"
                "def admin_users():\n    return UserRepository().find()\n"
            ),
        })
        head = commit_all(self.root, "skip")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT)
        skip = result["drift"][0]
        self.assertEqual(skip["issue_type"], "layer_skip")
        self.assertTrue(any("Established path" in row for row in skip.get("evidence") or []))


def findings_of_type(analysis, issue_type):
    return [item for item in analysis.get("findings") or [] if item.get("issue_type") == issue_type]


if __name__ == "__main__":
    unittest.main()
