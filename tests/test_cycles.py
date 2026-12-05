"""Cycle detection: runtime-only import graph, stable cycle groups (SCCs),
no recursion limits, and drift reported as files joining a cycle group."""
import os
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.baseline import compare_to_baseline
from adre.graph.dependencies import (
    build_graph,
    build_project_index,
    detect_cycle_groups,
    detect_cycles,
    shortest_cycle_through,
)
from tests.test_baseline import CLEAN_LAYERED, write_tree


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH = os.path.join(ROOT, ".test-scratch")


def analyze(root):
    return analyze_project_architecture(root, persist_cache=False, reuse_cache=False)


class CycleGroupAlgorithmTests(unittest.TestCase):
    def test_groups_are_complete_and_deterministic(self):
        graph = {
            "a": {"b"}, "b": {"c"}, "c": {"a", "d"}, "d": {"b"},
            "x": {"y"}, "y": {"x"},
            "solo": {"a"},
        }
        self.assertEqual(detect_cycle_groups(graph), [["a", "b", "c", "d"], ["x", "y"]])
        reordered = {key: graph[key] for key in reversed(list(graph))}
        self.assertEqual(detect_cycle_groups(reordered), detect_cycle_groups(graph))

    def test_edge_inside_group_does_not_change_group(self):
        before = {"a": {"b"}, "b": {"c"}, "c": {"a", "d"}, "d": {"b"}}
        after = {"a": {"b", "d"}, "b": {"c"}, "c": {"a", "d"}, "d": {"b"}}
        self.assertEqual(detect_cycle_groups(before), detect_cycle_groups(after))

    def test_representative_cycles_follow_real_edges(self):
        graph = {"a": {"b"}, "b": {"c"}, "c": {"a", "d"}, "d": {"b"}, "x": {"y"}, "y": {"x"}}
        for cycle in detect_cycles(graph):
            self.assertEqual(cycle[0], cycle[-1])
            for source, target in zip(cycle, cycle[1:]):
                self.assertIn(target, graph[source])

    def test_shortest_cycle_through_specific_node(self):
        graph = {"a": {"b"}, "b": {"a", "c"}, "c": {"b"}}
        self.assertEqual(shortest_cycle_through(graph, "c"), ["c", "b", "c"])
        self.assertIsNone(shortest_cycle_through({"a": {"b"}, "b": set()}, "a"))

    def test_very_deep_graph_does_not_hit_recursion_limit(self):
        size = 20000
        graph = {"m{0}".format(i): {"m{0}".format(i + 1)} for i in range(size)}
        graph["m{0}".format(size)] = {"m0"}
        groups = detect_cycle_groups(graph)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]), size + 1)
        self.assertEqual(len(detect_cycles(graph)[0]), size + 2)


class RuntimeImportTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="architect-cycles-", dir=SCRATCH)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def graphs(self, files):
        write_tree(self.root, files)
        graph, _meta = build_project_index(self.root, persist_cache=False, reuse_cache=False)
        full = {k: sorted(v) for k, v in build_graph(graph).items()}
        runtime = {k: sorted(v) for k, v in build_graph(graph, runtime_only=True).items()}
        return full, runtime

    def test_type_checking_import_is_an_edge_but_not_a_cycle(self):
        files = {
            "pkg/a.py": "from pkg.b import B\n",
            "pkg/b.py": (
                "from typing import TYPE_CHECKING\n"
                "import typing\n"
                "if TYPE_CHECKING:\n"
                "    from pkg.a import A\n"
                "if typing.TYPE_CHECKING:\n"
                "    from pkg.c import C\n"
                "else:\n"
                "    from pkg.d import D\n"
            ),
            "pkg/c.py": "C = 1\n",
            "pkg/d.py": "D = 1\n",
        }
        full, runtime = self.graphs(files)
        self.assertEqual(full["pkg/b.py"], ["pkg/a.py", "pkg/c.py", "pkg/d.py"])
        self.assertEqual(runtime["pkg/b.py"], ["pkg/d.py"])
        self.assertEqual(analyze(self.root)["cycles"], [])

    def test_function_local_import_is_not_a_cycle(self):
        self.graphs({
            "pkg/a.py": "from pkg.b import helper\n",
            "pkg/b.py": "def helper():\n    from pkg.a import thing\n    return thing\n",
        })
        self.assertEqual(analyze(self.root)["cycles"], [])

    def test_module_and_class_level_imports_still_form_cycles(self):
        self.graphs({
            "pkg/a.py": "from pkg.b import B\n",
            "pkg/b.py": "class B:\n    from pkg.a import A\n",
        })
        self.assertEqual(analyze(self.root)["cycle_groups"], [["pkg/a.py", "pkg/b.py"]])

    def test_typescript_type_only_and_dynamic_imports(self):
        full, runtime = self.graphs({
            "src/a.ts": "import { B } from './b';\n",
            "src/b.ts": (
                "import type { A } from './a';\n"
                "import {\n  type C,\n  type D,\n} from './c';\n"
                "import { type E, e } from './e';\n"
                "const lazy = () => import('./f');\n"
                "import type from './g';\n"
            ),
            "src/c.ts": "export type C = 1; export type D = 2;\n",
            "src/e.ts": "export type E = 1; export const e = 1;\n",
            "src/f.ts": "export const f = 1;\n",
            "src/g.ts": "export default 1;\n",
        })
        self.assertEqual(full["src/b.ts"], ["src/a.ts", "src/c.ts", "src/e.ts", "src/f.ts", "src/g.ts"])
        self.assertEqual(runtime["src/b.ts"], ["src/e.ts", "src/g.ts"])
        self.assertEqual(analyze(self.root)["cycles"], [])


class CycleDriftTests(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="architect-cycle-drift-", dir=SCRATCH)
        write_tree(self.root, {
            "pkg/a.py": "import pkg.b\n",
            "pkg/b.py": "import pkg.c\n",
            "pkg/c.py": "import pkg.a\n",
            "pkg/d.py": "X = 1\n",
            "pkg/x.py": "import pkg.y\n",
            "pkg/y.py": "import pkg.x\n",
        })
        self.baseline = analyze(self.root)["architecture"]
        self.assertEqual(len(self.baseline["cycle_groups"]), 2)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def compare(self, baseline=None):
        return compare_to_baseline(baseline or self.baseline, analyze(self.root))

    def cycle_drift(self, comparison):
        return [item for item in comparison["drift"] if item["issue_type"] == "cycle"]

    def test_new_edge_inside_existing_group_is_not_drift(self):
        write_tree(self.root, {"pkg/a.py": "import pkg.b\nimport pkg.c\n", "pkg/c.py": "import pkg.a\nimport pkg.b\n"})
        self.assertEqual(self.cycle_drift(self.compare()), [])

    def test_file_joining_group_is_drift_naming_that_file(self):
        write_tree(self.root, {"pkg/d.py": "import pkg.a\n", "pkg/c.py": "import pkg.a\nimport pkg.d\n"})
        drift = self.cycle_drift(self.compare())
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0]["file"], "pkg/d.py")
        self.assertEqual(drift[0]["joined_files"], ["pkg/d.py"])
        self.assertIn("pkg/d.py", drift[0]["changed"])
        self.assertIn("joined a group of 3", drift[0]["reason"])

    def test_merging_two_groups_is_drift(self):
        write_tree(self.root, {"pkg/a.py": "import pkg.b\nimport pkg.x\n", "pkg/y.py": "import pkg.x\nimport pkg.a\n"})
        drift = self.cycle_drift(self.compare())
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0]["joined_files"], ["pkg/x.py", "pkg/y.py"])
        self.assertEqual(len(drift[0]["cycle_group"]), 5)

    def test_shrinking_group_is_not_drift_and_is_reported_resolved(self):
        write_tree(self.root, {"pkg/y.py": "X = 1\n"})
        comparison = self.compare()
        self.assertEqual(self.cycle_drift(comparison), [])
        self.assertEqual(comparison["resolved_cycles"], [["pkg/x.py", "pkg/y.py"]])

    def test_old_baseline_without_cycle_groups_still_works(self):
        legacy = dict(self.baseline)
        legacy.pop("cycle_groups")
        legacy["cycles"] = [["pkg/a.py", "pkg/b.py", "pkg/c.py", "pkg/a.py"], ["pkg/x.py", "pkg/y.py", "pkg/x.py"]]
        write_tree(self.root, {"pkg/a.py": "import pkg.b\nimport pkg.c\n"})
        self.assertEqual(self.cycle_drift(self.compare(legacy)), [])
        write_tree(self.root, {"pkg/d.py": "import pkg.a\n", "pkg/c.py": "import pkg.a\nimport pkg.d\n"})
        self.assertEqual(len(self.cycle_drift(self.compare(legacy))), 1)

    def test_type_checking_cycle_is_not_drift(self):
        write_tree(self.root, {"pkg/d.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import pkg.a\n",
                               "pkg/c.py": "import pkg.a\nimport pkg.d\n"})
        self.assertEqual(self.cycle_drift(self.compare()), [])


class LayeredCycleTests(unittest.TestCase):
    def test_deep_chain_project_analyzes_without_crash(self):
        os.makedirs(SCRATCH, exist_ok=True)
        root = tempfile.mkdtemp(prefix="architect-deep-", dir=SCRATCH)
        try:
            size = 1500
            files = {"pkg/m{0}.py".format(i): "import pkg.m{0}\n".format(i + 1) for i in range(size)}
            files["pkg/m{0}.py".format(size)] = "import pkg.m0\n"
            files.update(CLEAN_LAYERED)
            write_tree(root, files)
            analysis = analyze(root)
            self.assertEqual(len(analysis["cycle_groups"]), 1)
            self.assertEqual(len(analysis["cycle_groups"][0]), size + 1)
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
