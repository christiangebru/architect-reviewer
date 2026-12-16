import os
import posixpath
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.baseline import save_architecture_baseline
from adre.core.layers import filename_role_token, label_file, refine_relationship_clusters
from adre.core.pr_review import DRIFT, PASS, review_pull_request
from tests.test_baseline import write_tree
from tests.test_pr_review import SCRATCH, commit_all, init_repo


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


DOMAIN_HEXAGON = {
    posixpath.join("api", "orders.py"): (
        "from domain.service import get_order\n\n\n"
        "def orders_http():\n"
        "    return get_order()\n"
    ),
    posixpath.join("domain", "service.py"): (
        "from domain.client import OrderClient\n\n\n"
        "def get_order():\n"
        "    return OrderClient().find()\n"
    ),
    posixpath.join("domain", "client.py"): (
        "class OrderClient:\n"
        "    def find(self):\n"
        "        return {'id': 1}\n"
    ),
    posixpath.join("domain", "entity.py"): (
        "class Order:\n"
        "    id = 1\n"
    ),
    posixpath.join("infrastructure", "http_client.py"): (
        "from domain.client import OrderClient\n\n\n"
        "class HttpOrderClient(OrderClient):\n"
        "    def find(self):\n"
        "        return {'id': 2}\n"
    ),
}


class FilenameTokenTests(unittest.TestCase):
    def test_client_suffix_is_data_evidence_not_a_folder_role(self):
        self.assertEqual(filename_role_token("client.py"), "client")
        self.assertEqual(label_file("domain/client.py")["role"], "domain")
        self.assertEqual(label_file("infrastructure/http_client.py")["role"], "data")


class RelationshipSplitUnitTests(unittest.TestCase):
    def test_split_requires_internal_edges(self):
        graph = {
            "domain/service.py": {"cluster": "domain", "role": "domain"},
            "domain/client.py": {"cluster": "domain", "role": "domain"},
        }
        resolved = {"domain/service.py": set(), "domain/client.py": set()}
        self.assertEqual(refine_relationship_clusters(graph, resolved), 0)
        self.assertEqual(graph["domain/service.py"]["cluster"], "domain")

    def test_split_when_api_uses_service_that_uses_client(self):
        graph = {
            "api/orders.py": {"cluster": "api", "role": "presentation"},
            "domain/service.py": {"cluster": "domain", "role": "domain"},
            "domain/client.py": {"cluster": "domain", "role": "domain"},
        }
        resolved = {
            "api/orders.py": {"domain/service.py"},
            "domain/service.py": {"domain/client.py"},
            "domain/client.py": set(),
        }
        self.assertEqual(refine_relationship_clusters(graph, resolved), 2)
        self.assertEqual(graph["domain/service.py"]["cluster"], "domain/service")
        self.assertEqual(graph["domain/service.py"]["role"], "application")
        self.assertEqual(graph["domain/client.py"]["cluster"], "domain/client")
        self.assertEqual(graph["domain/client.py"]["role"], "data")
        self.assertEqual(graph["domain/service.py"]["physical_cluster"], "domain")


class DomainInternalArchitectureTests(unittest.TestCase):
    def test_case_a_hexagon_is_recognized_from_relationships(self):
        temp = tempfile.mkdtemp(prefix="adre-hexagon-")
        try:
            write_tree(temp, DOMAIN_HEXAGON)
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            self.assertTrue(baseline["enough_structure"], baseline.get("summary_path"))
            names = {layer["name"]: layer["role"] for layer in baseline["layers"]}
            self.assertEqual(names.get("domain/service"), "application")
            self.assertEqual(names.get("domain/client"), "data")
            self.assertIn(("api", "domain/service"), established_pairs(baseline) | {
                (item["source"], item["target"]) for item in baseline.get("directions") or []
            })
            pairs = {(item["source"], item["target"]) for item in baseline.get("directions") or []}
            self.assertIn(("api", "domain/service"), pairs)
            self.assertIn(("domain/service", "domain/client"), pairs)
            self.assertTrue(skip_paths(baseline))
            self.assertIn("domain/service", skip_paths(baseline)[0])
            service_layer = [
                layer for layer in baseline["layers"] if layer["name"] == "domain/service"
            ][0]
            evidence = " ".join(item.get("detail") or "" for item in service_layer["evidence"])
            self.assertIn("service/port", evidence)
        finally:
            shutil.rmtree(temp)

    def test_case_b_unrelated_domain_files_are_not_split(self):
        temp = tempfile.mkdtemp(prefix="adre-unrelated-domain-")
        try:
            write_tree(temp, {
                posixpath.join("domain", "service.py"): "VALUE = 1\n",
                posixpath.join("domain", "client.py"): "VALUE = 2\n",
                posixpath.join("domain", "notes.py"): "VALUE = 3\n",
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            names = {layer["name"] for layer in baseline["layers"]}
            self.assertNotIn("domain/service", names)
            self.assertFalse(baseline["enough_structure"])
            self.assertFalse(findings_of(analysis, "layer_skip"))
        finally:
            shutil.rmtree(temp)

    def test_case_c_lone_service_filename_does_not_invent_a_layer(self):
        temp = tempfile.mkdtemp(prefix="adre-lone-service-")
        try:
            write_tree(temp, {
                posixpath.join("api", "orders.py"): (
                    "from domain.service import get_order\n\n\n"
                    "def orders_http():\n"
                    "    return get_order()\n"
                ),
                posixpath.join("domain", "service.py"): (
                    "def get_order():\n"
                    "    return {'id': 1}\n"
                ),
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            names = {layer["name"] for layer in baseline["layers"]}
            self.assertNotIn("domain/service", names)
            patterns = {item["name"] for item in baseline.get("patterns") or []}
            self.assertNotIn("service_layer", patterns)
        finally:
            shutil.rmtree(temp)

    def test_case_d_repeated_service_to_repository_establishes_data_boundary(self):
        temp = tempfile.mkdtemp(prefix="adre-repeated-port-")
        try:
            files = {}
            for name in ("user", "order"):
                files[posixpath.join("domain", "{0}_service.py".format(name))] = (
                    "from domain.{0}_repository import Repo\n\n\n"
                    "def get_{0}():\n"
                    "    return Repo().find()\n"
                ).format(name)
                files[posixpath.join("domain", "{0}_repository.py".format(name))] = (
                    "class Repo:\n"
                    "    def find(self):\n"
                    "        return {'id': 1}\n"
                )
            write_tree(temp, files)
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            names = {layer["name"]: layer["role"] for layer in baseline["layers"]}
            self.assertEqual(names.get("domain/service"), "application")
            self.assertEqual(names.get("domain/repository"), "data")
            patterns = {item["name"] for item in baseline.get("patterns") or []}
            self.assertIn("repository_pattern", patterns)
        finally:
            shutil.rmtree(temp)

    def test_case_e_worker_using_domain_service_is_not_forced_through_api(self):
        temp = tempfile.mkdtemp(prefix="adre-worker-hexagon-")
        try:
            files = dict(DOMAIN_HEXAGON)
            files[posixpath.join("workers", "sync.py")] = (
                "from domain.service import get_order\n\n\n"
                "def run():\n"
                "    return get_order()\n"
            )
            write_tree(temp, files)
            analysis = analyze_project_architecture(temp, persist_cache=False)
            worker = posixpath.join("workers", "sync.py")
            service = posixpath.join("domain", "service.py")
            self.assertIn(service, analysis["resolved_graph"].get(worker, []))
            skip_files = [item.get("file") for item in findings_of(analysis, "layer_skip")]
            self.assertFalse(any("workers/" in (name or "").replace("\\", "/") for name in skip_files))
        finally:
            shutil.rmtree(temp)

    def test_health_subsystem_does_not_block_coffee_service_path(self):
        temp = tempfile.mkdtemp(prefix="adre-mixed-api-")
        try:
            files = dict(DOMAIN_HEXAGON)
            files[posixpath.join("api", "health.py")] = (
                "from infrastructure.http_client import HttpOrderClient\n\n\n"
                "def health():\n"
                "    return HttpOrderClient().find()\n"
            )
            write_tree(temp, files)
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            self.assertTrue(skip_paths(baseline), skip_paths(baseline))
            skip_files = [item.get("file") for item in findings_of(analysis, "layer_skip")]
            self.assertFalse(any("health.py" in (name or "") for name in skip_files), skip_files)
        finally:
            shutil.rmtree(temp)

    def test_named_files_without_relationships_do_not_invent_architecture(self):
        temp = tempfile.mkdtemp(prefix="adre-named-noise-")
        try:
            write_tree(temp, {
                posixpath.join("misc", "service.py"): "X = 1\n",
                posixpath.join("misc", "client.py"): "X = 2\n",
                posixpath.join("misc", "repository.py"): "X = 3\n",
                posixpath.join("misc", "manager.py"): "X = 4\n",
                posixpath.join("misc", "handler.py"): "X = 5\n",
                "app.py": "VALUE = 1\n",
            })
            analysis = analyze_project_architecture(temp, persist_cache=False)
            baseline = analysis["architecture"]
            self.assertFalse(baseline["enough_structure"])
            self.assertFalse(findings_of(analysis, "layer_skip"))
            self.assertFalse(findings_of(analysis, "repository_bypass"))
            patterns = {item["name"] for item in baseline.get("patterns") or []}
            self.assertNotIn("service_layer", patterns)
        finally:
            shutil.rmtree(temp)


class HexagonPullRequestTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-hex-pr-", dir=SCRATCH)
        write_tree(self.root, DOMAIN_HEXAGON)
        init_repo(self.root)
        analysis = analyze_project_architecture(self.root, persist_cache=False)
        save_architecture_baseline(analysis["architecture"])
        self.base = commit_all(self.root, "accept hexagon")
        self.baseline = analysis["architecture"]

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _review(self, message):
        head = commit_all(self.root, message)
        return review_pull_request(self.root, self.base, head)

    def test_clean_docs_pass(self):
        write_tree(self.root, {"README.md": "docs\n"})
        result = self._review("docs")
        self.assertEqual(result["status"], PASS, result.get("summary"))

    def test_api_to_domain_service_passes(self):
        write_tree(self.root, {
            posixpath.join("api", "catalog.py"): (
                "from domain.service import get_order\n\n\n"
                "def catalog_http():\n"
                "    return get_order()\n"
            ),
        })
        result = self._review("valid api to service")
        self.assertEqual(result["status"], PASS, result.get("drift"))

    def test_domain_service_to_client_passes(self):
        path = os.path.join(self.root, "domain", "service.py")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n# still uses client\n")
        result = self._review("service comment")
        self.assertEqual(result["status"], PASS, result.get("summary"))

    def test_api_to_infrastructure_is_drift(self):
        write_tree(self.root, {
            posixpath.join("api", "orders.py"): (
                "from domain.service import get_order\n"
                "from infrastructure.http_client import HttpOrderClient\n\n\n"
                "def orders_http():\n"
                "    return get_order() or HttpOrderClient().find()\n"
            ),
        })
        result = self._review("api to infrastructure")
        self.assertEqual(result["status"], DRIFT, result.get("summary"))
        types = {item["issue_type"] for item in result["drift"]}
        self.assertTrue({"layer_skip", "unexpected_dependency"} & types, types)
        item = result["drift"][0]
        self.assertTrue(item.get("changed"))
        self.assertTrue(item.get("established"))
        self.assertTrue(item.get("evidence"))
        self.assertGreaterEqual(item.get("confidence") or 0, 0.7)

    def test_utility_and_tests_pass(self):
        write_tree(self.root, {
            posixpath.join("utils", "clock.py"): "def now():\n    return 1\n",
            posixpath.join("api", "orders.py"): (
                "from domain.service import get_order\n"
                "from utils.clock import now\n\n\n"
                "def orders_http():\n"
                "    return get_order() or now()\n"
            ),
            posixpath.join("tests", "test_orders.py"): (
                "from domain.client import OrderClient\n"
                "def test_client():\n"
                "    return OrderClient().find()\n"
            ),
        })
        result = self._review("util and tests")
        self.assertEqual(result["status"], PASS, result.get("drift"))

    def test_worker_subsystem_passes(self):
        write_tree(self.root, {
            posixpath.join("workers", "sync.py"): (
                "from domain.service import get_order\n\n\n"
                "def run():\n"
                "    return get_order()\n"
            ),
        })
        result = self._review("worker")
        self.assertEqual(result["status"], PASS, result.get("drift"))

    def test_existing_skip_is_not_new_drift(self):
        write_tree(self.root, {
            posixpath.join("api", "orders.py"): (
                "from domain.service import get_order\n"
                "from infrastructure.http_client import HttpOrderClient\n\n\n"
                "def orders_http():\n"
                "    return get_order() or HttpOrderClient().find()\n"
            ),
        })
        dirty = commit_all(self.root, "existing skip")
        analysis = analyze_project_architecture(self.root, persist_cache=False)
        save_architecture_baseline(analysis["architecture"])
        accepted = commit_all(self.root, "accept skip")
        write_tree(self.root, {"NOTES.md": "later\n"})
        head = commit_all(self.root, "notes")
        result = review_pull_request(self.root, accepted, head)
        self.assertEqual(result["status"], PASS, result.get("summary"))
        self.assertNotEqual(dirty, head)


class MixedApiHexagonPullRequestTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-mixed-pr-", dir=SCRATCH)
        files = dict(DOMAIN_HEXAGON)
        files[posixpath.join("api", "health.py")] = (
            "from infrastructure.http_client import HttpOrderClient\n\n\n"
            "def health():\n"
            "    return HttpOrderClient().find()\n"
        )
        write_tree(self.root, files)
        init_repo(self.root)
        analysis = analyze_project_architecture(self.root, persist_cache=False)
        save_architecture_baseline(analysis["architecture"])
        self.base = commit_all(self.root, "accept mixed api hexagon")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_health_only_change_passes(self):
        path = os.path.join(self.root, "api", "health.py")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n# health still talks to infrastructure\n")
        head = commit_all(self.root, "health comment")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], PASS, result.get("summary"))

    def test_coffee_api_reaching_infrastructure_is_drift(self):
        write_tree(self.root, {
            posixpath.join("api", "orders.py"): (
                "from domain.service import get_order\n"
                "from infrastructure.http_client import HttpOrderClient\n\n\n"
                "def orders_http():\n"
                "    return get_order() or HttpOrderClient().find()\n"
            ),
        })
        head = commit_all(self.root, "coffee bypass")
        result = review_pull_request(self.root, self.base, head)
        self.assertEqual(result["status"], DRIFT, result.get("summary"))
        self.assertTrue(result["drift"])
        self.assertTrue(result["drift"][0].get("evidence"))


if __name__ == "__main__":
    unittest.main()
