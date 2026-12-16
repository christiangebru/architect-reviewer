import os
import posixpath
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.layers import label_file
from adre.core.scope import resolve_selected_paths
from adre.graph.dependencies import build_graph, build_project_index, detect_cycles
from adre.parsers import parse_source_file
from adre.parsers.python import absolute_python_module


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")


def finding_types(analysis):
    return {item.get("issue_type") for item in analysis.get("findings") or []}


def findings_of(analysis, issue_type):
    return [item for item in analysis.get("findings") or [] if item.get("issue_type") == issue_type]


class ParserTests(unittest.TestCase):
    def test_python_relative_module_resolution(self):
        self.assertEqual(
            absolute_python_module("services/user_service.py", "models.user", 2),
            "models.user",
        )
        self.assertEqual(
            absolute_python_module("pkg/sub/mod.py", "foo", 1),
            "pkg.sub.foo",
        )

    def test_javascript_imports_and_symbols(self):
        path = os.path.join(EXAMPLES, "layered_ts", "src", "controllers", "userController.ts")
        parsed = parse_source_file(path, posixpath.join("src", "controllers", "userController.ts"))
        self.assertEqual(parsed["language"], "typescript")
        self.assertIn("../services/userService", parsed["imports"])
        self.assertTrue(any(symbol["name"] == "getUserHttp" for symbol in parsed["symbols"]))

    def test_malformed_python_is_recorded(self):
        path = os.path.join(EXAMPLES, "malformed_python", "broken.py")
        parsed = parse_source_file(path, "broken.py")
        self.assertIsNotNone(parsed["parse_error"])
        self.assertEqual(parsed["imports"], [])


class LayerLabelTests(unittest.TestCase):
    def test_folder_and_filename_roles(self):
        self.assertEqual(label_file("controllers/user_controller.py")["role"], "presentation")
        self.assertEqual(label_file("src/repositories/userRepository.ts")["role"], "data")
        self.assertEqual(label_file("app.py")["role"], "unknown")

    def test_generic_path_prefixes_are_not_the_cluster(self):
        labeled = label_file("src/user/user.module.ts")
        self.assertEqual(labeled["cluster"], "user")
        self.assertEqual(labeled["role"], "unknown")
        backend = label_file("backend/app/dto/user.py")
        self.assertEqual(backend["cluster"], "dto")
        self.assertEqual(backend["role"], "unknown")

    def test_fastapi_dependencies_folder_is_shared_wiring(self):
        labeled = label_file("app/api/dependencies/database.py")
        self.assertEqual(labeled["role"], "shared")
        self.assertEqual(labeled["cluster"], "dependencies")


class SelectionTests(unittest.TestCase):
    def test_rejects_paths_outside_project(self):
        selected, missing = resolve_selected_paths(
            os.path.join(EXAMPLES, "generic_python"),
            ["../layered_python/services/user_service.py"],
            ["app.py", "helper.py"],
        )
        self.assertEqual(selected, [])
        self.assertTrue(missing)

    def test_directory_selection(self):
        project = os.path.join(EXAMPLES, "layered_python")
        indexed = [
            posixpath.join("controllers", "user_controller.py"),
            posixpath.join("controllers", "order_controller.py"),
            posixpath.join("services", "user_service.py"),
        ]
        selected, missing = resolve_selected_paths(project, ["controllers"], indexed)
        self.assertEqual(missing, [])
        self.assertEqual(sorted(selected), sorted(indexed[:2]))


class ArchitectureFixtureTests(unittest.TestCase):
    def test_test_project_cycle_is_deterministic(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "test_project"))
        self.assertTrue(analysis["cycles"])
        cycles = findings_of(analysis, "cycle")
        self.assertTrue(cycles)
        self.assertEqual(cycles[0]["kind"], "deterministic")
        self.assertEqual(cycles[0]["confidence"], 1.0)
        self.assertTrue(cycles[0]["evidence"])
        self.assertTrue(cycles[0]["why_it_matters"])

    def test_layered_python_detects_bypass_and_skip(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "layered_python"))
        types = finding_types(analysis)
        self.assertIn("repository_bypass", types)
        self.assertIn("layer_skip", types)
        bypass = findings_of(analysis, "repository_bypass")[0]
        self.assertIn("order_controller.py", bypass["file"])
        self.assertGreaterEqual(bypass["confidence"], 0.9)
        skip = findings_of(analysis, "layer_skip")[0]
        self.assertIn("admin_controller.py", skip["file"])
        self.assertIn("services", analysis.get("established_pattern", ""))
        self.assertIn("scope", analysis)
        self.assertGreater(analysis["scope"]["analyzed_file_count"], 0)

    def test_layered_ts_resolves_relative_imports_and_skip(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "layered_ts"))
        self.assertEqual(analysis["scope"]["languages"].get("typescript"), 4)
        resolved = analysis["resolved_graph"]
        controller = posixpath.join("src", "controllers", "userController.ts")
        service = posixpath.join("src", "services", "userService.ts")
        self.assertIn(service, resolved.get(controller, []))
        self.assertTrue(findings_of(analysis, "layer_skip"))

    def test_generic_python_does_not_invent_layer_violations(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "generic_python"))
        self.assertFalse(findings_of(analysis, "layer_violation"))
        self.assertFalse(findings_of(analysis, "layer_skip"))
        self.assertFalse(findings_of(analysis, "repository_bypass"))
        self.assertFalse(analysis["cycles"])

    def test_empty_project_does_not_crash(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "empty_project"))
        self.assertEqual(analysis["issues"], [])
        self.assertEqual(analysis["scope"]["analyzed_file_count"], 0)

    def test_malformed_project_still_analyzes_valid_files(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "malformed_python"))
        self.assertGreaterEqual(analysis["scope"]["parse_errors"], 1)
        self.assertIn("ok.py", analysis["dependency_graph"])

    def test_selection_expands_related_dependencies(self):
        project = os.path.join(EXAMPLES, "layered_python")
        selected = [posixpath.join("controllers", "user_controller.py")]
        analysis = analyze_project_architecture(project, selected_paths=selected, expand_related=True)
        analyzed = set(analysis["scope"]["analyzed_files"])
        self.assertIn(posixpath.join("controllers", "user_controller.py"), analyzed)
        self.assertIn(posixpath.join("services", "user_service.py"), analyzed)
        self.assertIn(posixpath.join("repositories", "user_repository.py"), analyzed)
        self.assertEqual(analysis["scope"]["selection_mode"], "subset")

    def test_selection_without_expand_stays_narrow(self):
        project = os.path.join(EXAMPLES, "layered_python")
        selected = [posixpath.join("controllers", "user_controller.py")]
        analysis = analyze_project_architecture(project, selected_paths=selected, expand_related=False)
        self.assertEqual(analysis["scope"]["analyzed_files"], selected)

    def test_temp_directory_with_no_files(self):
        temp = tempfile.mkdtemp(prefix="adre-empty-")
        try:
            analysis = analyze_project_architecture(temp)
            self.assertEqual(analysis["dependency_graph"], {})
            self.assertEqual(analysis["findings"], [])
        finally:
            os.rmdir(temp)


class GraphTests(unittest.TestCase):
    def test_cycle_canonicalization(self):
        graph, _meta = build_project_index(os.path.join(EXAMPLES, "test_project"))
        resolved = build_graph(graph)
        cycles = detect_cycles(resolved)
        self.assertEqual(len(cycles), 1)
        self.assertEqual(cycles[0][0], cycles[0][-1])
        self.assertEqual(len(cycles[0]), 3)


if __name__ == "__main__":
    unittest.main()
