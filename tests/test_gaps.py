"""Declared architecture, indirect layer violations, stale accepted entries,
and Java/Kotlin/Go support."""
import io
import json
import os
import posixpath
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from adre.analyzers.architecture import analyze_project_architecture
from adre.cli import main as cli_main
from adre.core.accepted import parse_accepted, stale_accepted_rules
from adre.core.baseline import compare_to_baseline, save_architecture_baseline
from adre.core.declared import (
    check_declared,
    declared_path,
    declared_to_json,
    draft_declared,
    load_declared,
    parse_declared,
    preview_declared,
    save_declared,
)
from adre.core.github_check import format_github_check
from adre.core.pr_review import DRIFT, PASS, review_pull_request
from adre.graph.dependencies import build_graph, build_project_index
from tests.test_baseline import CLEAN_LAYERED, EXAMPLES, write_tree
from tests.test_pr_review import SCRATCH, commit_all, git, init_repo


LAYERS = {
    "layers": [
        {"name": "presentation", "paths": ["controllers/*"]},
        {"name": "application", "paths": ["services/*"]},
        {"name": "data", "paths": ["repositories/*"]},
    ],
}


def analyze(root):
    return analyze_project_architecture(root, persist_cache=False, reuse_cache=False)


def declared_file(data):
    return {posixpath.join(".adre", "architecture.json"): json.dumps(data, indent=2)}


class DeclaredRuleTests(unittest.TestCase):
    def test_validation(self):
        for bad in (
            [],
            {},
            {"layers": [{"name": "a"}]},
            {"layers": [{"name": "a", "paths": ["x/*"]}, {"name": "a", "paths": ["y/*"]}]},
            {"forbidden": [{"from": "a/*"}]},
            {"layers": [{"name": "a", "paths": ["x/*"]}], "strict": "yes"},
        ):
            with self.assertRaises(ValueError, msg=bad):
                parse_declared(bad)

    def test_upward_skip_and_forbidden(self):
        declared = parse_declared(dict(LAYERS, strict=True, forbidden=[
            {"from": "services/*", "to": "vendor_sdk/*", "reason": "Use the gateway."},
        ]))
        graph = {
            "repositories/r.py": {"controllers/c.py"},       # upward
            "controllers/c.py": {"repositories/r.py", "services/s.py"},  # skip (strict) + allowed
            "services/s.py": {"vendor_sdk/client.py"},       # forbidden
        }
        findings = check_declared(declared, graph, prior_edges=set())
        changed = {(item["issue_type"], item["file"], item["imported"]) for item in findings}
        self.assertIn(("declared_violation", "repositories/r.py", "controllers/c.py"), changed)
        self.assertIn(("declared_violation", "controllers/c.py", "repositories/r.py"), changed)
        self.assertIn(("declared_violation", "services/s.py", "vendor_sdk/client.py"), changed)
        self.assertNotIn(("declared_violation", "controllers/c.py", "services/s.py"), changed)
        forbidden = next(item for item in findings if item["imported"] == "vendor_sdk/client.py")
        self.assertEqual(forbidden["reason"], "Use the gateway.")

    def test_only_new_edges_are_reported(self):
        declared = parse_declared(LAYERS)
        graph = {"repositories/r.py": {"controllers/c.py"}}
        self.assertEqual(check_declared(declared, graph, prior_edges={("repositories/r.py", "controllers/c.py")}), [])

    def test_indirect_violation_through_unassigned_module(self):
        declared = parse_declared(LAYERS)
        graph = {
            "repositories/r.py": {"utils/helper.py"},   # new
            "utils/helper.py": {"controllers/c.py"},    # existed
        }
        findings = check_declared(declared, graph, prior_edges={("utils/helper.py", "controllers/c.py")})
        self.assertEqual(len(findings), 1)
        item = findings[0]
        self.assertEqual(item["issue_type"], "indirect_violation")
        self.assertEqual(item["file"], "repositories/r.py")
        self.assertEqual(item["chain_from"], "repositories/r.py")
        self.assertEqual(item["chain_to"], "controllers/c.py")
        self.assertEqual(item["changed"], "repositories/r.py -> utils/helper.py -> controllers/c.py")

    def test_new_edge_upstream_of_the_lower_layer_is_found(self):
        declared = parse_declared(LAYERS)
        graph = {
            "repositories/r.py": {"lib/a.py"},
            "lib/a.py": {"lib/b.py"},          # the new edge
            "lib/b.py": {"services/s.py"},
        }
        prior = {("repositories/r.py", "lib/a.py"), ("lib/b.py", "services/s.py")}
        findings = check_declared(declared, graph, prior_edges=prior)
        self.assertEqual([item["issue_type"] for item in findings], ["indirect_violation"])
        self.assertEqual(findings[0]["file"], "lib/a.py")
        self.assertEqual(findings[0]["chain_from"], "repositories/r.py")
        self.assertEqual(findings[0]["chain_to"], "services/s.py")

    def test_existing_indirect_path_is_not_reported(self):
        declared = parse_declared(LAYERS)
        graph = {
            "repositories/r.py": {"utils/helper.py", "utils/other.py"},
            "utils/helper.py": {"controllers/c.py"},
            "utils/other.py": {"controllers/c.py"},
        }
        prior = {
            ("repositories/r.py", "utils/helper.py"),
            ("utils/helper.py", "controllers/c.py"),
            ("utils/other.py", "controllers/c.py"),
        }
        self.assertEqual(check_declared(declared, graph, prior_edges=prior), [])


class DeclaredIntegrationTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-declared-", dir=SCRATCH)
        write_tree(self.root, CLEAN_LAYERED)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_declared_finding_replaces_inferred_one_for_same_edge(self):
        baseline = analyze(self.root)["architecture"]
        write_tree(self.root, {"controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n"})
        comparison = compare_to_baseline(
            baseline, analyze(self.root),
            declared=parse_declared(dict(LAYERS, strict=True)),
        )
        edges = [(item["issue_type"], item["file"]) for item in comparison["drift"]]
        self.assertEqual(edges, [("declared_violation", "controllers/admin_controller.py")])

    def test_review_rules_only_mode_without_baseline(self):
        write_tree(self.root, declared_file(LAYERS))
        write_tree(self.root, {"repositories/user_repository.py": "from controllers.user_controller import get_user_http\n"})
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli_main(["review", self.root])
        self.assertEqual(code, 2, buffer.getvalue())
        self.assertIn("declared", buffer.getvalue())

    def test_pr_review_reads_declared_rules_from_base(self):
        init_repo(self.root)
        base = commit_all(self.root, "no rules, no baseline")
        # The PR adds rules and an upward import in the same change: rules come
        # from the base commit, so they are not active yet.
        write_tree(self.root, declared_file(LAYERS))
        write_tree(self.root, {"repositories/user_repository.py": "from controllers.user_controller import get_user_http\n"})
        git(self.root, ["add", "-f", ".adre/architecture.json"])
        head = commit_all(self.root, "rules plus violation")
        result = review_pull_request(self.root, base, head)
        # The upward import is still caught by the architecture learned from
        # the base branch, but not as a declared violation.
        self.assertNotIn("declared_violation", {item["issue_type"] for item in result["drift"]})

        # Once the rules are on the base branch they apply, even with no baseline.
        write_tree(self.root, {"repositories/user_repository.py": "X = 1\n"})
        rules_base = commit_all(self.root, "rules on main")
        write_tree(self.root, {"repositories/user_repository.py": "from controllers.user_controller import get_user_http\n"})
        head = commit_all(self.root, "violation")
        result = review_pull_request(self.root, rules_base, head)
        self.assertEqual(result["status"], DRIFT, result.get("summary"))
        self.assertEqual(result["baseline_source"], "inferred_from_base")
        declared = [item for item in result["drift"] if item["issue_type"] == "declared_violation"]
        self.assertEqual(len(declared), 1, result["drift"])
        self.assertEqual(declared[0]["line"], 1)

    def test_pr_changing_rules_gets_a_note(self):
        init_repo(self.root)
        write_tree(self.root, declared_file(LAYERS))
        git(self.root, ["add", "-f", ".adre/architecture.json"])
        base = commit_all(self.root, "rules")
        write_tree(self.root, declared_file(dict(LAYERS, strict=True)))
        head = commit_all(self.root, "tighten rules")
        result = review_pull_request(self.root, base, head)
        self.assertEqual(result["status"], PASS)
        self.assertTrue(result["declared_file_changed"])
        self.assertIn("takes effect after merge", format_github_check(result))


class RulesEditorSupportTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-rules-", dir=SCRATCH)
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root, CLEAN_LAYERED)

    def test_draft_follows_the_inferred_layers(self):
        analysis = analyze_project_architecture(self.root)
        draft = draft_declared(analysis["architecture"])
        self.assertEqual(
            draft["layers"],
            [
                {"name": "presentation", "paths": ["controllers/*"]},
                {"name": "application", "paths": ["services/*"]},
                {"name": "data", "paths": ["repositories/*"]},
            ],
        )
        self.assertFalse(draft["strict"])
        preview = preview_declared(parse_declared(draft), analysis)
        self.assertEqual([item["count"] for item in preview["layers"]], [1, 1, 1])
        self.assertEqual(preview["unassigned"], [])
        self.assertEqual(preview["violations"], [])

    def test_draft_is_empty_without_structure(self):
        self.assertEqual(draft_declared({})["layers"], [])

    def test_preview_lists_unassigned_files_and_current_violations(self):
        write_tree(self.root, {"repositories/user_repository.py": "from controllers.user_controller import get_user_http\n",
                               "scripts/tool.py": "import os\n"})
        analysis = analyze_project_architecture(self.root)
        declared = parse_declared({"layers": [
            {"name": "presentation", "paths": ["controllers/*"]},
            {"name": "data", "paths": ["repositories/*"]},
        ]})
        preview = preview_declared(declared, analysis)
        self.assertIn("services/user_service.py", preview["unassigned"])
        self.assertTrue(any(item["issue_type"] == "declared_violation" for item in preview["violations"]))

    def test_save_validates_and_round_trips(self):
        data = {"layers": [{"name": "web", "paths": ["controllers/*"]}, {"name": "db", "paths": ["repositories/*"]}],
                "strict": True, "forbidden": [{"from": ["controllers/*"], "to": ["repositories/*"], "reason": "Use a service."}]}
        save_declared(self.root, data)
        declared = load_declared(self.root)
        self.assertEqual(declared_to_json(declared), data)
        for bad in ({"layers": []}, {"layers": [{"name": "x", "paths": []}]},
                    {"layers": [{"name": "x", "paths": ["a/*"]}, {"name": "x", "paths": ["b/*"]}]},
                    {"layers": [{"name": "x", "paths": ["a/*"]}], "strict": "yes"}):
            with self.assertRaises(ValueError, msg=bad):
                save_declared(self.root, bad)
        self.assertEqual(declared_to_json(load_declared(self.root)), data)

    def test_save_creates_the_directory(self):
        self.assertFalse(os.path.exists(declared_path(self.root)))
        save_declared(self.root, {"layers": [{"name": "web", "paths": ["controllers/*"]}]})
        with open(declared_path(self.root), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"layers": [{"name": "web", "paths": ["controllers/*"]}], "strict": False})


class StaleAcceptedTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-stale-", dir=SCRATCH)
        write_tree(self.root, CLEAN_LAYERED)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_stale_detection(self):
        analysis = analyze(self.root)
        rules = parse_accepted({"accepted": [
            {"from": "controllers/user_controller.py", "to": "services/*", "reason": "still there"},
            {"from": "controllers/admin_controller.py", "reason": "file gone"},
            {"from": "repositories/*", "to": "sqlite3", "type": "repository_bypass", "reason": "db import"},
            {"from": "services/*", "to": "pymongo", "type": "repository_bypass", "reason": "no longer imported"},
        ]})
        stale = stale_accepted_rules(rules, analysis)
        self.assertEqual([item["index"] for item in stale], [2, 4])

    def test_pr_review_lists_stale_and_can_fail_on_it(self):
        init_repo(self.root)
        save_architecture_baseline(analyze(self.root)["architecture"])
        accepted = {"accepted": [{"from": "controllers/gone.py", "reason": "old exception"}]}
        write_tree(self.root, {".adre/accepted.json": json.dumps(accepted)})
        git(self.root, ["add", "-f", ".adre/accepted.json"])
        base = commit_all(self.root, "baseline with stale entry")
        write_tree(self.root, {"notes.txt": "x\n"})
        head = commit_all(self.root, "unrelated")
        result = review_pull_request(self.root, base, head)
        self.assertEqual(result["status"], PASS)
        self.assertEqual(len(result["stale_accepted"]), 1)
        self.assertIn("Stale accepted exceptions (1)", format_github_check(result))

        accepted["fail_on_stale"] = True
        write_tree(self.root, {".adre/accepted.json": json.dumps(accepted)})
        head = commit_all(self.root, "fail on stale")
        result = review_pull_request(self.root, base, head)
        self.assertEqual(result["status"], DRIFT)
        self.assertIn("stale", result["summary"])


class JvmAndGoTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-langs-", dir=SCRATCH)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def edges(self, files):
        write_tree(self.root, files)
        graph, _meta = build_project_index(self.root, persist_cache=False, reuse_cache=False)
        return {k: sorted(v) for k, v in build_graph(graph).items()}, graph

    def test_java_imports_static_wildcard_and_comments(self):
        edges, graph = self.edges({
            "src/main/java/a/web/Api.java": (
                "package a.web;\n"
                "// import a.gone.Nope;\n"
                "import a.svc.Service;\n"
                "import static a.util.Strings.trim;\n"
                "import a.model.*;\n"
                "import java.util.List;\n"
                "public class Api {}\n"
            ),
            "src/main/java/a/svc/Service.java": "package a.svc;\npublic interface Service {}\n",
            "src/main/java/a/util/Strings.java": "package a.util;\npublic final class Strings {}\n",
            "src/main/java/a/model/User.java": "package a.model;\npublic record User(String id) {}\n",
            "src/main/java/a/model/Order.java": "package a.model;\npublic class Order {}\n",
        })
        self.assertEqual(edges["src/main/java/a/web/Api.java"], [
            "src/main/java/a/model/Order.java",
            "src/main/java/a/model/User.java",
            "src/main/java/a/svc/Service.java",
            "src/main/java/a/util/Strings.java",
        ])
        self.assertEqual(graph["src/main/java/a/web/Api.java"]["package"], "a.web")

    def test_kotlin_alias_and_top_level_function(self):
        edges, _ = self.edges({
            "app/ui/Screen.kt": "package app.ui\n\nimport app.data.Repo as R\nimport app.data.loadAll\n\nclass Screen\n",
            "app/data/Repo.kt": "package app.data\n\nclass Repo\n",
            "app/data/Loaders.kt": "package app.data\n\nfun loadAll() = listOf<Int>()\n",
        })
        self.assertEqual(edges["app/ui/Screen.kt"], ["app/data/Loaders.kt", "app/data/Repo.kt"])

    def test_go_module_imports_resolve_to_package_files(self):
        edges, graph = self.edges({
            "svc/go.mod": "module example.com/svc\n\ngo 1.22\n",
            "svc/api/handler.go": (
                "package api\n\nimport (\n\t\"fmt\"\n\tstore \"example.com/svc/store\"\n\t// \"example.com/svc/gone\"\n)\n\n"
                "func H() { fmt.Println(store.Get()) }\n"
            ),
            "svc/store/get.go": "package store\n\nimport \"database/sql\"\n\nvar db *sql.DB\n\nfunc Get() int { return 1 }\n",
            "svc/store/put.go": "package store\n\nfunc Put() {}\n",
            "svc/store/get_test.go": "package store\n",
        })
        self.assertEqual(edges["svc/api/handler.go"], ["svc/store/get.go", "svc/store/put.go"])
        self.assertNotIn("svc/store/get_test.go", edges)
        self.assertEqual(graph["svc/api/handler.go"]["go_module"], {"module": "example.com/svc", "root": "svc"})

    def check_layer_skip(self, example, skip_file, skip_source):
        root = os.path.join(self.root, "repo")
        shutil.copytree(os.path.join(EXAMPLES, example), root, ignore=shutil.ignore_patterns(".adre"))
        baseline = analyze(root)["architecture"]
        self.assertTrue(baseline["enough_structure"], baseline.get("notes"))
        write_tree(root, {skip_file: skip_source})
        comparison = compare_to_baseline(baseline, analyze(root))
        return {(item["issue_type"], item["file"]) for item in comparison["drift"]}

    def test_java_layer_skip_and_repository_bypass(self):
        controller = "src/main/java/com/acme/shop/controller/AdminController.java"
        found = self.check_layer_skip("layered_java", controller, (
            "package com.acme.shop.controller;\n\n"
            "import com.acme.shop.repository.UserRepository;\n"
            "import jakarta.persistence.EntityManager;\n\n"
            "public class AdminController {}\n"
        ))
        self.assertIn(("layer_skip", controller), found)
        self.assertIn(("repository_bypass", controller), found)

    def test_go_layer_skip(self):
        handler = "internal/handler/admin.go"
        found = self.check_layer_skip("layered_go", handler, (
            "package handler\n\nimport \"github.com/acme/shop/internal/repository\"\n\nfunc Admin() { repository.Users() }\n"
        ))
        self.assertIn(("layer_skip", handler), found)


if __name__ == "__main__":
    unittest.main()
