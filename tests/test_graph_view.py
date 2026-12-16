"""Dependency graph data and finding snippets."""
import os
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.review import review_working_tree
from adre.graph_view import build_graph_view
from adre.snippets import changed_lines, highlight_line, language_for
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import commit_all, init_repo
from tests.test_web import WebTestCase

SKIP = {"controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n"}


def imports(view):
    return {(item["source"], item["target"]): item for item in view["imports"]}


def boxes(view, view_id):
    return {box["id"]: box for box in view["views"][view_id]["boxes"]}


class GraphViewTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="adre-graph-")
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root, CLEAN_LAYERED)

    def build(self, files):
        root = tempfile.mkdtemp(prefix="adre-graph-flat-")
        self.addCleanup(shutil.rmtree, root, True)
        write_tree(root, files)
        return build_graph_view(analyze_project_architecture(root))

    def test_layers_are_boxes_top_to_bottom(self):
        view = build_graph_view(analyze_project_architecture(self.root))
        self.assertTrue(view["layered"])
        self.assertEqual(view["chain"], ["controllers", "services", "repositories"])
        row = {box_id: box["row"] for box_id, box in boxes(view, view["start"]).items()}
        self.assertLess(row["layer:controllers"], row["layer:services"])
        self.assertLess(row["layer:services"], row["layer:repositories"])
        self.assertIn("controllers/user_controller.py", view["views"]["layer:controllers"]["files"])
        self.assertEqual(sum(view["counts"].values()), view["import_count"])

    def test_new_drift_is_marked_on_the_import_the_arrow_and_the_file(self):
        init_repo(self.root)
        commit_all(self.root, "initial")
        write_tree(self.root, SKIP)
        review = review_working_tree(self.root)
        view = build_graph_view(review["analysis"], review["comparison"])
        item = imports(view)[("controllers/admin_controller.py", "repositories/user_repository.py")]
        self.assertEqual((item["status"], item["line"]), ("drift", 1))
        self.assertTrue(item["problem"])
        arrows = {(a["from"], a["to"]): a for a in view["views"][view["start"]]["arrows"]}
        self.assertEqual(arrows[("layer:controllers", "layer:repositories")]["status"], "drift")
        self.assertEqual(arrows[("layer:controllers", "layer:services")]["status"], "normal")
        self.assertEqual(view["files"]["controllers/admin_controller.py"]["findings"][0]["kind"], "drift")
        self.assertEqual(len(view["files"]["controllers/admin_controller.py"]["findings"]), 1)
        self.assertEqual(view["counts"]["drift"], 1)

    def test_cycles_and_upward_imports(self):
        write_tree(self.root, {
            "services/user_service.py": "from repositories.user_repository import UserRepository\nfrom controllers.user_controller import x\n",
        })
        view = build_graph_view(analyze_project_architecture(self.root))
        found = imports(view)
        self.assertEqual(view["cycle_groups"], [["controllers/user_controller.py", "services/user_service.py"]])
        self.assertIn(found[("services/user_service.py", "controllers/user_controller.py")]["status"], {"cycle", "violation", "upward"})
        self.assertIn(found[("controllers/user_controller.py", "services/user_service.py")]["status"], {"cycle", "violation"})

    def test_type_only_imports_are_soft(self):
        write_tree(self.root, {
            "controllers/admin_controller.py": (
                "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from services.user_service import UserService\n"
            ),
        })
        found = imports(build_graph_view(analyze_project_architecture(self.root)))
        self.assertTrue(found[("controllers/admin_controller.py", "services/user_service.py")]["soft"])
        self.assertFalse(found[("controllers/user_controller.py", "services/user_service.py")]["soft"])

    def test_folders_when_there_are_no_layers(self):
        view = self.build({
            "app/a.py": "from lib import b\nfrom lib import c\n", "lib/b.py": "x = 1\n", "lib/c.py": "", "lib/__init__.py": "",
        })
        self.assertFalse(view["layered"])
        start = view["views"][view["start"]]
        found = boxes(view, view["start"])
        self.assertEqual(set(found), {"app", "lib"})
        self.assertLess(found["app"]["row"], found["lib"]["row"])
        self.assertEqual([(a["from"], a["to"]) for a in start["arrows"]], [("app", "lib")])
        # The arrow adds up exactly the imports between the two folders.
        self.assertEqual(len(start["arrows"][0]["imports"]), view["import_count"])

    def test_every_file_can_be_reached_and_the_first_view_stays_small(self):
        files = {"src/main/java/app/pkg{0}/part{1}/m.py".format(a, b): "" for a in range(4) for b in range(6)}
        files.update({"src/main/java/app/pkg0/own.py": "", "tools/x.py": ""})
        view = self.build(files)
        views = view["views"]
        self.assertLessEqual(len(views[view["start"]]["boxes"]), 9)
        reached, waiting = set(), [view["start"]]
        while waiting:
            current = views[waiting.pop()]
            self.assertTrue(current["boxes"] or current["files"])
            self.assertTrue(all(crumb in views for crumb in current["crumbs"]))
            reached.update(current["files"])
            waiting.extend(box["id"] for box in current["boxes"])
        self.assertEqual(reached, set(view["files"]))
        for path, details in view["files"].items():
            self.assertIn(path, views[details["home"]]["files"])

    def test_folders_that_use_each_other_still_get_rows(self):
        view = self.build({
            "a/__init__.py": "", "b/__init__.py": "", "c/__init__.py": "",
            "a/x.py": "from b import y\nfrom b import z\n", "b/y.py": "from c import w\n", "b/z.py": "from a import v\n",
            "a/v.py": "", "c/w.py": "",
        })
        row = {box_id: box["row"] for box_id, box in boxes(view, view["start"]).items()}
        self.assertEqual((row["a"], row["b"], row["c"]), (0, 1, 2))

    def assert_layout(self, view):
        """Every file sits inside its own box, and no boxes or files overlap."""
        layout = view["graph"]
        self.assertEqual(set(layout["positions"]), set(view["files"]))
        self.assertEqual(sum(box["count"] for box in layout["boxes"]), view["file_count"])
        self.assertEqual(len({tuple(spot) for spot in layout["positions"].values()}), view["file_count"])
        inside = {box["name"]: 0 for box in layout["boxes"]}
        for x, y in layout["positions"].values():
            hits = [box["name"] for box in layout["boxes"]
                    if box["x"] < x < box["x"] + box["width"] and box["y"] < y < box["y"] + box["height"]]
            self.assertEqual(len(hits), 1)
            inside[hits[0]] += 1
        self.assertEqual(inside, {box["name"]: box["count"] for box in layout["boxes"]})
        for number, one in enumerate(layout["boxes"]):
            for two in layout["boxes"][number + 1:]:
                self.assertTrue(
                    one["x"] + one["width"] <= two["x"] or two["x"] + two["width"] <= one["x"]
                    or one["y"] + one["height"] <= two["y"] or two["y"] + two["height"] <= one["y"])

    def test_all_files_graph_stacks_layers(self):
        view = build_graph_view(analyze_project_architecture(self.root))
        self.assert_layout(view)
        boxes_in_order = view["graph"]["boxes"]
        self.assertEqual([box["name"] for box in boxes_in_order][:3], ["controllers", "services", "repositories"])
        self.assertEqual([box["y"] for box in boxes_in_order], sorted({box["y"] for box in boxes_in_order}))

    def test_all_files_graph_groups_folders(self):
        files = {"pkg{0}/m{1}.py".format(a, b): "" for a in range(7) for b in range(1 + a * 3)}
        files["top.py"] = ""
        view = self.build(files)
        self.assertFalse(view["layered"])
        self.assert_layout(view)
        self.assertIn("Top folder", [box["name"] for box in view["graph"]["boxes"]])

    def test_empty_project(self):
        view = self.build({"readme.txt": "hi"})
        self.assertEqual((view["file_count"], view["import_count"]), (0, 0))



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
        self.assertIn("Your layers, top to bottom", body)
        self.assertIn('id="graph-data"', body)
        self.assertIn('"status":"drift"', body)
        self.assertIn('id="map-switch"', body)
        self.assertIn('"positions":', body)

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
