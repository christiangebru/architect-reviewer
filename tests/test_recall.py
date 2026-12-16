import os
import posixpath
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.analyzers.findings import relationship_confidence
from adre.core.baseline import compare_to_baseline, save_architecture_baseline
from adre.core.github_check import format_github_check
from adre.core.pr_review import (
    BASELINE_INVALID,
    BASELINE_REQUIRED,
    DRIFT,
    ERROR,
    PASS,
    review_pull_request,
)
from adre.graph.dependencies import unique_module_suffix_match
from tests.test_baseline import write_tree
from tests.test_pr_review import SCRATCH, commit_all, init_repo


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def finding_types(analysis):
    return {item.get("issue_type") for item in analysis.get("findings") or []}


def findings_of(analysis, issue_type):
    return [item for item in analysis.get("findings") or [] if item.get("issue_type") == issue_type]


def established_pairs(baseline):
    return {
        (item["source"], item["target"])
        for item in baseline.get("directions") or []
        if item.get("established")
    }


def skip_paths(baseline):
    return [item.get("path") for item in baseline.get("skip_paths") or []]


def layered_app_files():
    files = {
        posixpath.join("utils", "clock.py"): "def now():\n    return 1\n",
        posixpath.join("workers", "sync_worker.py"): (
            "from repositories.user_repository import UserRepository\n\n\n"
            "def sync():\n"
            "    return UserRepository().find()\n"
        ),
        "README.md": "Shop application\n",
    }
    for name in ("user", "order", "catalog"):
        files[posixpath.join("controllers", "{0}_controller.py".format(name))] = (
            "from services.{0}_service import get_{0}\n"
            "from utils.clock import now\n\n\n"
            "def {0}_http():\n"
            "    return get_{0}() or now()\n"
        ).format(name)
        files[posixpath.join("services", "{0}_service.py".format(name))] = (
            "from repositories.{0}_repository import Repo\n\n\n"
            "def get_{0}():\n"
            "    return Repo().find()\n"
        ).format(name)
        files[posixpath.join("repositories", "{0}_repository.py".format(name))] = (
            "import sqlite3\n\n\n"
            "class Repo:\n"
            "    def find(self):\n"
            "        sqlite3.connect(':memory:')\n"
            "        return {'id': 1}\n"
        )
    return files


def src_layout_files():
    return {
        posixpath.join("src", "shop", "api", "orders.py"): (
            "from shop.services.orders import get_order\n\n\n"
            "def orders_http():\n"
            "    return get_order()\n"
        ),
        posixpath.join("src", "shop", "services", "orders.py"): (
            "from shop.repositories.orders import OrderRepository\n\n\n"
            "def get_order():\n"
            "    return OrderRepository().find()\n"
        ),
        posixpath.join("src", "shop", "repositories", "orders.py"): (
            "import sqlite3\n\n\n"
            "class OrderRepository:\n"
            "    def find(self):\n"
            "        sqlite3.connect(':memory:')\n"
            "        return {'id': 1}\n"
        ),
    }


def backend_layout_files():
    return {
        posixpath.join("backend", "app", "api", "users.py"): (
            "from app.service.user import UserService\n\n\n"
            "def create_user():\n"
            "    return UserService().create()\n"
        ),
        posixpath.join("backend", "app", "service", "user.py"): (
            "from app.repository.user import UserRepository\n\n\n"
            "class UserService:\n"
            "    def create(self):\n"
            "        return UserRepository().save()\n"
        ),
        posixpath.join("backend", "app", "repository", "user.py"): (
            "import sqlite3\n\n\n"
            "class UserRepository:\n"
            "    def save(self):\n"
            "        sqlite3.connect(':memory:')\n"
            "        return {'id': 1}\n"
        ),
    }


def nestjs_style_files():
    files = {}
    for name in ("user", "article", "profile", "tag"):
        files[posixpath.join("src", name, "{0}.controller.ts".format(name))] = (
            "import {{ {0}Service }} from './{1}.service'\n"
            "import {{ {0}RO }} from './{1}.interface'\n"
            "import {{ Create{0}Dto }} from './dto'\n"
            "import {{ {0}Module }} from './{1}.module'\n\n"
            "export class {0}Controller {{\n"
            "  constructor(private readonly service: {0}Service) {{}}\n"
            "  get(): {0}RO {{ return this.service.find() }}\n"
            "}}\n"
        ).format(name.title(), name)
        files[posixpath.join("src", name, "{0}.service.ts".format(name))] = (
            "import {{ {0}Entity }} from './{1}.entity'\n\n"
            "export class {0}Service {{\n"
            "  find(): {0}Entity {{ return new {0}Entity() }}\n"
            "}}\n"
        ).format(name.title(), name)
        files[posixpath.join("src", name, "{0}.entity.ts".format(name))] = (
            "export class {0}Entity {{\n  id = 1\n}}\n"
        ).format(name.title())
        files[posixpath.join("src", name, "{0}.interface.ts".format(name))] = (
            "export interface {0}RO {{\n  id: number\n}}\n"
        ).format(name.title())
        files[posixpath.join("src", name, "{0}.module.ts".format(name))] = (
            "export class {0}Module {{}}\n"
        ).format(name.title())
        files[posixpath.join("src", name, "dto.ts")] = (
            "export class Create{0}Dto {{}}\n"
        ).format(name.title())
    return files


def majority_direct_to_repository_files():
    files = {}
    for name in ("users", "articles", "comments", "tags", "profiles"):
        files[posixpath.join("routes", "{0}.py".format(name))] = (
            "from repositories.{0} import Repo\n\n\n"
            "def list_{0}():\n"
            "    return Repo().all()\n"
        ).format(name)
        files[posixpath.join("repositories", "{0}.py".format(name))] = (
            "import sqlite3\n\n\n"
            "class Repo:\n"
            "    def all(self):\n"
            "        sqlite3.connect(':memory:')\n"
            "        return []\n"
        )
    files[posixpath.join("routes", "auth.py")] = (
        "from services.tokens import issue_token\n\n\n"
        "def login():\n"
        "    return issue_token()\n"
    )
    files[posixpath.join("services", "tokens.py")] = (
        "def issue_token():\n"
        "    return 'token'\n"
    )
    return files


class ModuleResolutionTests(unittest.TestCase):
    def test_unique_src_layout_suffix_matches(self):
        index = {
            "src.shop.services.orders": "src/shop/services/orders.py",
            "src.shop.api.orders": "src/shop/api/orders.py",
        }
        self.assertEqual(
            unique_module_suffix_match("shop.services.orders", index),
            "src/shop/services/orders.py",
        )

    def test_ambiguous_suffix_does_not_guess(self):
        index = {
            "backend.app.service.user": "backend/app/service/user.py",
            "app.service.user": "app/service/user.py",
        }
        self.assertIsNone(unique_module_suffix_match("app.service.user", index))

    def test_single_segment_import_is_not_suffix_matched(self):
        index = {"src.shop.sqlite3": "src/shop/sqlite3.py"}
        self.assertIsNone(unique_module_suffix_match("sqlite3", index))


class SrcAndBackendLayoutRecallTests(unittest.TestCase):
    def test_src_layout_package_resolves_and_detects_layers(self):
        temp = tempfile.mkdtemp(prefix="adre-src-layout-")
        try:
            write_tree(temp, src_layout_files())
            analysis = analyze_project_architecture(temp, persist_cache=False)
            api = posixpath.join("src", "shop", "api", "orders.py")
            service = posixpath.join("src", "shop", "services", "orders.py")
            repo = posixpath.join("src", "shop", "repositories", "orders.py")
            resolved = analysis["resolved_graph"]
            self.assertIn(service, resolved.get(api, []))
            self.assertIn(repo, resolved.get(service, []))
            baseline = analysis["architecture"]
            self.assertTrue(baseline["enough_structure"], baseline.get("summary_path"))
            self.assertIn(("api", "services"), established_pairs(baseline) | {
                (item["source"], item["target"]) for item in baseline.get("directions") or []
            })
            pairs = {(item["source"], item["target"]) for item in baseline.get("directions") or []}
            self.assertIn(("api", "services"), pairs)
            self.assertIn(("services", "repositories"), pairs)
        finally:
            shutil.rmtree(temp)

    def test_backend_layout_package_resolves_api_service_repository(self):
        temp = tempfile.mkdtemp(prefix="adre-backend-layout-")
        try:
            write_tree(temp, backend_layout_files())
            analysis = analyze_project_architecture(temp, persist_cache=False)
            api = posixpath.join("backend", "app", "api", "users.py")
            service = posixpath.join("backend", "app", "service", "user.py")
            repo = posixpath.join("backend", "app", "repository", "user.py")
            resolved = analysis["resolved_graph"]
            self.assertIn(service, resolved.get(api, []))
            self.assertIn(repo, resolved.get(service, []))
            baseline = analysis["architecture"]
            self.assertTrue(baseline["enough_structure"])
            established = established_pairs(baseline)
            self.assertIn(("api", "service"), established)
            self.assertIn(("service", "repository"), established)
            self.assertTrue(skip_paths(baseline))
        finally:
            shutil.rmtree(temp)

    def test_container_and_dto_files_do_not_drown_api_to_service(self):
        temp = tempfile.mkdtemp(prefix="adre-ddd-prefix-")
        try:
            files = dict(backend_layout_files())
            files[posixpath.join("backend", "app", "container.py")] = (
                "from app.service.user import UserService\n\n"
                "container = UserService\n"
            )
            files[posixpath.join("backend", "app", "dto", "user.py")] = "class UserDTO:\n    pass\n"
            files[posixpath.join("backend", "app", "api", "users.py")] = (
                "from app.service.user import UserService\n"
                "from app.container import container\n"
                "from app.dto.user import UserDTO\n\n\n"
                "def create_user():\n"
                "    return UserService().create()\n"
            )
            write_tree(temp, files)
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            names = {layer["name"]: layer["role"] for layer in baseline["layers"]}
            self.assertNotEqual(names.get("backend"), "data")
            established = established_pairs(baseline)
            self.assertIn(("api", "service"), established)
        finally:
            shutil.rmtree(temp)


class PeerEvidenceRecallTests(unittest.TestCase):
    def test_confidence_distinguishes_one_of_ten_from_nine_of_ten(self):
        weak = relationship_confidence(1, 10)
        strong = relationship_confidence(9, 10)
        self.assertLess(weak, strong)
        self.assertLess(weak, 0.90)
        self.assertGreaterEqual(strong, 0.94)

    def test_minority_service_hop_is_not_a_skip_path(self):
        temp = tempfile.mkdtemp(prefix="adre-minority-hop-")
        try:
            write_tree(temp, majority_direct_to_repository_files())
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            self.assertFalse(skip_paths(baseline), skip_paths(baseline))
            self.assertFalse(findings_of(analysis, "layer_skip"))
            pairs = established_pairs(baseline)
            self.assertIn(("routes", "repositories"), pairs)
            self.assertNotIn(("routes", "services"), pairs)
        finally:
            shutil.rmtree(temp)

    def test_fastapi_db_dependency_module_is_not_repository_bypass(self):
        temp = tempfile.mkdtemp(prefix="adre-fastapi-dep-")
        try:
            write_tree(temp, {
                posixpath.join("app", "api", "routes", "users.py"): (
                    "from app.db.repositories.users import UserRepository\n\n\n"
                    "def list_users():\n"
                    "    return UserRepository().all()\n"
                ),
                posixpath.join("app", "api", "dependencies", "database.py"): (
                    "import asyncpg\n\n\n"
                    "async def get_connection():\n"
                    "    return asyncpg\n"
                ),
                posixpath.join("app", "db", "repositories", "users.py"): (
                    "import asyncpg\n\n\n"
                    "class UserRepository:\n"
                    "    def all(self):\n"
                    "        return []\n"
                ),
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            bypass = findings_of(analysis, "repository_bypass")
            self.assertFalse(any("dependencies" in (item.get("file") or "") for item in bypass), bypass)
        finally:
            shutil.rmtree(temp)

    def test_unknown_src_cluster_does_not_drown_controller_to_service(self):
        temp = tempfile.mkdtemp(prefix="adre-nestjs-style-")
        try:
            write_tree(temp, nestjs_style_files())
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            self.assertTrue(baseline["enough_structure"], baseline.get("summary_path"))
            established = established_pairs(baseline)
            self.assertIn(("controller", "service"), established)
            controller_to_src = [
                item for item in baseline.get("directions") or []
                if item["source"] == "controller" and item["target"] == "src"
            ]
            service_dir = [
                item for item in baseline.get("directions") or []
                if item["source"] == "controller" and item["target"] == "service"
            ]
            self.assertTrue(service_dir)
            self.assertTrue(service_dir[0]["established"])
            if controller_to_src:
                self.assertGreaterEqual(
                    service_dir[0]["architectural_share"],
                    controller_to_src[0].get("architectural_share") or 0,
                )
        finally:
            shutil.rmtree(temp)


class LayeredAppBaselineTests(unittest.TestCase):
    def test_real_layered_baseline_records_relationships(self):
        temp = tempfile.mkdtemp(prefix="adre-layered-app-")
        try:
            write_tree(temp, layered_app_files())
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            self.assertTrue(baseline["enough_structure"])
            self.assertGreater(baseline["confidence"], 0.5)
            names = {layer["name"] for layer in baseline["layers"]}
            self.assertIn("controllers", names)
            self.assertIn("services", names)
            self.assertIn("repositories", names)
            established = established_pairs(baseline)
            self.assertIn(("controllers", "services"), established)
            self.assertIn(("services", "repositories"), established)
            self.assertTrue(skip_paths(baseline))
            self.assertIn("controllers -> services -> repositories", skip_paths(baseline)[0])
            patterns = {item["name"] for item in baseline["patterns"]}
            self.assertIn("service_layer", patterns)
            self.assertIn("repository_pattern", patterns)
            self.assertTrue(baseline["dependencies"])
            self.assertTrue(baseline["scope"]["analyzed_file_count"] >= 10)
            self.assertFalse(findings_of(analysis, "layer_skip"))
            self.assertFalse(findings_of(analysis, "repository_bypass"))
            worker = posixpath.join("workers", "sync_worker.py")
            self.assertIn(posixpath.join("repositories", "user_repository.py"), analysis["resolved_graph"].get(worker, []))
        finally:
            shutil.rmtree(temp)


class LayeredAppPullRequestTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-recall-pr-", dir=SCRATCH)
        write_tree(self.root, layered_app_files())
        init_repo(self.root)
        analysis = analyze_project_architecture(self.root, persist_cache=False)
        save_architecture_baseline(analysis["architecture"])
        self.base = commit_all(self.root, "accept layered architecture")
        self.baseline = analysis["architecture"]

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _review(self, message):
        head = commit_all(self.root, message)
        return review_pull_request(self.root, self.base, head)

    def test_1_clean_change_passes(self):
        path = os.path.join(self.root, "services", "user_service.py")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n# keep architecture\n")
        result = self._review("clean comment")
        self.assertEqual(result["status"], PASS, result.get("summary"))
        markdown = format_github_check(result)
        self.assertIn("PASSED", markdown)

    def test_2_controller_bypass_is_drift(self):
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import Repo\n\n\n"
                "def admin_http():\n"
                "    return Repo().find()\n"
            ),
        })
        result = self._review("controller to repository")
        self.assertEqual(result["status"], DRIFT, result.get("summary"))
        skip = [item for item in result["drift"] if item["issue_type"] == "layer_skip"]
        self.assertTrue(skip)
        item = skip[0]
        self.assertIn("admin_controller.py", item["file"])
        self.assertTrue(item.get("changed"))
        self.assertIn("services", item.get("established") or "")
        self.assertTrue(item.get("reason"))
        self.assertTrue(item.get("evidence"))
        self.assertGreaterEqual(item.get("confidence"), 0.8)
        markdown = format_github_check(result)
        self.assertIn("FAILED", markdown)
        self.assertIn("Changed:", markdown)
        self.assertIn("Established:", markdown)
        self.assertIn("Why this is drift:", markdown)
        self.assertIn("Evidence:", markdown)

    def test_3_controller_database_bypass_is_drift(self):
        write_tree(self.root, {
            posixpath.join("controllers", "user_controller.py"): (
                "import sqlite3\n"
                "from services.user_service import get_user\n"
                "from utils.clock import now\n\n\n"
                "def user_http():\n"
                "    sqlite3.connect(':memory:')\n"
                "    return get_user() or now()\n"
            ),
        })
        result = self._review("controller to database")
        self.assertEqual(result["status"], DRIFT, result.get("summary"))
        types = {item["issue_type"] for item in result["drift"]}
        self.assertIn("repository_bypass", types)

    def test_4_service_database_bypass_is_drift(self):
        write_tree(self.root, {
            posixpath.join("services", "user_service.py"): (
                "import sqlite3\n"
                "from repositories.user_repository import Repo\n\n\n"
                "def get_user():\n"
                "    sqlite3.connect(':memory:')\n"
                "    return Repo().find()\n"
            ),
        })
        result = self._review("service to database")
        self.assertEqual(result["status"], DRIFT, result.get("summary"))
        types = {item["issue_type"] for item in result["drift"]}
        self.assertIn("repository_bypass", types)

    def test_5_valid_layered_dependency_passes(self):
        write_tree(self.root, {
            posixpath.join("controllers", "report_controller.py"): (
                "from services.user_service import get_user\n\n\n"
                "def report_http():\n"
                "    return get_user()\n"
            ),
        })
        result = self._review("valid controller to service")
        self.assertEqual(result["status"], PASS, result.get("drift"))

    def test_6_utility_dependency_passes(self):
        write_tree(self.root, {
            posixpath.join("services", "order_service.py"): (
                "from repositories.order_repository import Repo\n"
                "from utils.clock import now\n\n\n"
                "def get_order():\n"
                "    return Repo().find() or now()\n"
            ),
        })
        result = self._review("service uses utils")
        self.assertEqual(result["status"], PASS, result.get("drift"))

    def test_7_test_only_change_passes(self):
        write_tree(self.root, {
            posixpath.join("tests", "test_user_controller.py"): (
                "from repositories.user_repository import Repo\n\n"
                "def test_user():\n"
                "    return Repo().find()\n"
            ),
        })
        result = self._review("tests only")
        self.assertEqual(result["status"], PASS, result.get("summary"))

    def test_8_documentation_and_config_pass(self):
        write_tree(self.root, {
            "README.md": "updated docs\n",
            posixpath.join("config", "settings.json"): "{}\n",
        })
        result = self._review("docs and config")
        self.assertEqual(result["status"], PASS, result.get("summary"))

    def test_9_rename_without_relationship_change_is_not_skip(self):
        old = os.path.join(self.root, "controllers", "user_controller.py")
        new = os.path.join(self.root, "controllers", "account_controller.py")
        os.rename(old, new)
        result = self._review("rename controller")
        types = {item.get("issue_type") for item in result.get("drift") or []}
        self.assertNotIn("layer_skip", types)
        self.assertNotIn("repository_bypass", types)
        self.assertIn(result["status"], {PASS, DRIFT})

    def test_10_existing_violation_is_not_new_drift(self):
        write_tree(self.root, {
            posixpath.join("controllers", "admin_controller.py"): (
                "from repositories.user_repository import Repo\n\n\n"
                "def admin_http():\n"
                "    return Repo().find()\n"
            ),
        })
        dirty = commit_all(self.root, "existing skip")
        analysis = analyze_project_architecture(self.root, persist_cache=False)
        save_architecture_baseline(analysis["architecture"])
        accepted = commit_all(self.root, "accept existing skip")
        write_tree(self.root, {posixpath.join("notes", "todo.txt"): "later\n"})
        head = commit_all(self.root, "unrelated notes")
        result = review_pull_request(self.root, accepted, head)
        self.assertEqual(result["status"], PASS, result.get("summary"))
        self.assertFalse(result["drift"])
        self.assertNotEqual(dirty, head)

    def test_worker_subsystem_is_not_forced_through_controllers(self):
        write_tree(self.root, {
            posixpath.join("workers", "catalog_worker.py"): (
                "from repositories.catalog_repository import Repo\n\n\n"
                "def run():\n"
                "    return Repo().find()\n"
            ),
        })
        result = self._review("new worker")
        self.assertEqual(result["status"], PASS, result.get("drift"))

    def test_github_check_missing_baseline_required(self):
        os.remove(os.path.join(self.root, ".adre", "baseline.json"))
        from tests.test_pr_review import git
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

    def test_github_check_invalid_baseline(self):
        path = os.path.join(self.root, ".adre", "baseline.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        from tests.test_pr_review import git
        git(self.root, ["add", "-A"])
        invalid = commit_all(self.root, "break baseline")
        write_tree(self.root, {posixpath.join("notes", "x.txt"): "x\n"})
        head = commit_all(self.root, "follow up")
        result = review_pull_request(self.root, invalid, head)
        self.assertEqual(result["status"], BASELINE_INVALID)
        self.assertIn("BASELINE INVALID", format_github_check(result))

    def test_github_check_error_invalid_ref(self):
        result = review_pull_request(self.root, "not-a-real-ref", "HEAD")
        self.assertEqual(result["status"], ERROR)
        self.assertIn("ERROR", format_github_check(result))

    def test_baseline_comparison_does_not_report_existing_edges(self):
        current = analyze_project_architecture(self.root, persist_cache=False)
        comparison = compare_to_baseline(self.baseline, current)
        self.assertFalse(comparison["drift"])


if __name__ == "__main__":
    unittest.main()
