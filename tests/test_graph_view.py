"""Dependency graph data and finding snippets."""
import os
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.review import review_working_tree
from adre.graph_view import build_graph_view, short_labels
from adre.snippets import changed_lines, highlight_line, language_for
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import commit_all, init_repo
from tests.test_web import WebTestCase

SKIP = {"controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n"}


def edges(view):
    return {(e["data"]["source"], e["data"]["target"]): e for e in view["elements"] if "source" in e["data"]}


def nodes(view):
    return {e["data"]["id"]: e for e in view["elements"] if "source" not in e["data"] and not e["data"].get("group")}


class GraphViewTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="adre-graph-")
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root, CLEAN_LAYERED)

    def test_layers_are_rows_top_to_bottom(self):
        view = build_graph_view(analyze_project_architecture(self.root))
        self.assertTrue(view["layered"])
        self.assertEqual(view["chain"], ["controllers", "services", "repositories"])
        found = nodes(view)
        y = {path: found[path]["position"]["y"] for path in found}
        self.assertLess(y["controllers/user_controller.py"], y["services/user_service.py"])
        self.assertLess(y["services/user_service.py"], y["repositories/user_repository.py"])
        # Every edge is an import between project files; counts add up.
        self.assertEqual(view["edge_count"], len(edges(view)))
        self.assertEqual(sum(view["counts"][k] for k in ("drift", "violation", "cycle", "upward", "normal")), view["edge_count"])

    def test_new_drift_is_marked_on_the_edge_and_the_file(self):
        init_repo(self.root)
        commit_all(self.root, "initial")
        write_tree(self.root, SKIP)
        review = review_working_tree(self.root)
        view = build_graph_view(review["analysis"], review["comparison"])
        edge = edges(view)[("controllers/admin_controller.py", "repositories/user_repository.py")]
        self.assertEqual(edge["data"]["status"], "drift")
        self.assertEqual(edge["data"]["lines"], [1])
        self.assertIn("has-drift", nodes(view)["controllers/admin_controller.py"]["classes"])
        self.assertEqual(view["counts"]["drift"], 1)

    def test_cycles_and_upward_imports(self):
        write_tree(self.root, {
            "services/user_service.py": "from repositories.user_repository import UserRepository\nfrom controllers.user_controller import x\n",
        })
        view = build_graph_view(analyze_project_architecture(self.root))
        found = edges(view)
        upward = found[("services/user_service.py", "controllers/user_controller.py")]["data"]["status"]
        self.assertIn(upward, {"cycle", "violation", "upward"})
        self.assertEqual(view["cycle_groups"], [["controllers/user_controller.py", "services/user_service.py"]])
        self.assertEqual(found[("controllers/user_controller.py", "services/user_service.py")]["data"]["status"] in {"cycle", "violation"}, True)

    def test_type_only_imports_are_soft(self):
        write_tree(self.root, {
            "controllers/admin_controller.py": (
                "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from services.user_service import UserService\n"
            ),
        })
        view = build_graph_view(analyze_project_architecture(self.root))
        edge = edges(view).get(("controllers/admin_controller.py", "services/user_service.py"))
        self.assertIsNotNone(edge)
        self.assertEqual(edge["data"]["kind"], "soft")
        self.assertIn("soft", edge["classes"])

    def test_folders_when_there_are_no_layers(self):
        root = tempfile.mkdtemp(prefix="adre-graph-flat-")
        self.addCleanup(shutil.rmtree, root, True)
        write_tree(root, {"app/a.py": "from lib import b\n", "lib/b.py": "x = 1\n", "lib/__init__.py": ""})
        view = build_graph_view(analyze_project_architecture(root))
        self.assertFalse(view["layered"])
        self.assertEqual({group["name"] for group in view["groups"]}, {"app", "lib"})

    def test_short_labels_are_unique(self):
        labels = short_labels(["a/__init__.py", "b/__init__.py", "a/x.py", "c/d/__init__.py"])
        self.assertEqual(labels["a/x.py"], "x.py")
        self.assertEqual(len(set(labels.values())), 4)
        self.assertEqual(labels["c/d/__init__.py"], "d/__init__.py")


class SnippetTests(unittest.TestCase):
    def test_highlighting_escapes_and_colours(self):
        html = highlight_line('from a import b  # "<x>"', "python")
        self.assertIn('<span class="tok-keyword">from</span>', html)
        self.assertIn('<span class="tok-comment"># &quot;&lt;x&gt;&quot;</span>', html)
        self.assertNotIn("<x>", html)
        self.assertEqual(highlight_line("<b>", ""), "&lt;b&gt;")
        self.assertEqual(language_for("x/y.tsx"), "javascript")
        self.assertIn("tok-comment", highlight_line("// note", "go"))

    def test_changed_lines_against_the_last_commit(self):
        root = tempfile.mkdtemp(prefix="adre-snippet-")
        self.addCleanup(shutil.rmtree, root, True)
        write_tree(root, {"a.py": "one\ntwo\nthree\n"})
        self.assertEqual(changed_lines(root, "a.py"), (set(), None))
        init_repo(root)
        commit_all(root, "initial")
        self.assertEqual(changed_lines(root, "a.py"), (set(), "unchanged"))
        write_tree(root, {"a.py": "one\nTWO\nthree\nfour\n", "b.py": "new\n"})
        self.assertEqual(changed_lines(root, "a.py"), ({2, 4}, "changed"))
        self.assertEqual(changed_lines(root, "b.py")[1], "new")


class GraphPageTests(WebTestCase):
    def setUp(self):
        super().setUp()
        from tests.test_web import request

        self.request = request
        init_repo(self.root)
        commit_all(self.root, "initial")
        write_tree(self.root, SKIP)

    def test_graph_page_and_snippets(self):
        status, _, body = self.request(self.web.app, "GET", "/graph?path={0}".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn("Files are grouped by layer", body)
        self.assertIn('id="graph-data"', body)
        self.assertIn('"status": "drift"', body)

        status, _, body = self.request(self.web.app, "GET", "/api/snippet?path={0}&file=controllers/admin_controller.py&line=1&note=hi".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn("is-highlighted", body)
        self.assertIn("↑ hi", body)
        self.assertIn("is-added", body)

        for bad in ("../outside.py", "/etc/hosts", "missing.py"):
            status, _, _ = self.request(self.web.app, "GET", "/api/snippet?path={0}&file={1}".format(self.root, bad))
            self.assertIn(status, (400, 404), bad)

    def test_finding_shows_code_with_a_note(self):
        status, _, body = self.request(self.web.app, "GET", "/dashboard?path={0}".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn('class="code-preview is-open"', body)
        self.assertIn("↑ Layer skipped: imports repositories/user_repository.py · added in this change", body)


if __name__ == "__main__":
    unittest.main()
