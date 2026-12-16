import os
import posixpath
import sys
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.baseline import (
    compare_to_baseline,
    load_architecture_baseline,
    save_architecture_baseline,
)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")


def finding_types(analysis):
    return {item.get("issue_type") for item in analysis.get("findings") or []}


def findings_of(analysis, issue_type):
    return [item for item in analysis.get("findings") or [] if item.get("issue_type") == issue_type]


def write_tree(root, files):
    for rel_path, content in files.items():
        absolute = os.path.join(root, rel_path)
        directory = os.path.dirname(absolute)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(absolute, "w", encoding="utf-8") as handle:
            handle.write(content)


CLEAN_LAYERED = {
    posixpath.join("controllers", "user_controller.py"): (
        "from services.user_service import get_user\n\n\n"
        "def get_user_http():\n"
        "    return get_user()\n"
    ),
    posixpath.join("services", "user_service.py"): (
        "from repositories.user_repository import UserRepository\n\n\n"
        "def get_user():\n"
        "    return UserRepository().find()\n"
    ),
    posixpath.join("repositories", "user_repository.py"): (
        "import sqlite3\n\n\n"
        "class UserRepository:\n"
        "    def find(self):\n"
        "        sqlite3.connect(':memory:')\n"
        "        return {'id': 1}\n"
    ),
}


class BaselineModelTests(unittest.TestCase):
    def test_layered_baseline_has_layers_directions_and_evidence(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "layered_python"))
        baseline = analysis["architecture"]
        self.assertTrue(baseline["enough_structure"])
        self.assertEqual(baseline["classification"], "inferred")
        self.assertGreater(baseline["confidence"], 0.5)
        layer_names = {layer["name"] for layer in baseline["layers"]}
        self.assertIn("controllers", layer_names)
        self.assertIn("services", layer_names)
        self.assertIn("repositories", layer_names)
        self.assertTrue(baseline["directions"])
        self.assertTrue(baseline["skip_paths"])
        established = {
            (item["source"], item["target"])
            for item in baseline["directions"]
            if item.get("established")
        }
        self.assertIn(("controllers", "services"), established)
        self.assertIn(("services", "repositories"), established)
        for layer in baseline["layers"]:
            if layer["role"] == "unknown":
                continue
            self.assertTrue(layer["evidence"])
            self.assertIn(layer["classification"], {"inferred", "proven", "insufficient"})
        patterns = {pattern["name"] for pattern in baseline["patterns"]}
        self.assertIn("service_layer", patterns)
        self.assertIn("repository_pattern", patterns)
        for pattern in baseline["patterns"]:
            self.assertTrue(pattern["evidence"])
        self.assertTrue(baseline["dependencies"])
        self.assertEqual(baseline["dependencies"][0]["classification"], "proven")
        self.assertIn("scope", baseline)
        self.assertGreater(baseline["scope"]["analyzed_file_count"], 0)
        self.assertIn(".git", baseline["scope"]["excluded_directories"])

    def test_generic_project_does_not_invent_architecture(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "generic_python"))
        baseline = analysis["architecture"]
        self.assertFalse(baseline["enough_structure"])
        self.assertEqual(baseline["classification"], "insufficient")
        self.assertFalse(findings_of(analysis, "layer_violation"))
        self.assertFalse(findings_of(analysis, "layer_skip"))
        self.assertFalse(findings_of(analysis, "repository_bypass"))
        self.assertFalse(findings_of(analysis, "unexpected_dependency"))
        self.assertFalse(any("service layer missing" in (item.get("problem") or "").lower() for item in analysis["findings"]))

    def test_flat_src_does_not_invent_layers(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "flat_src"))
        baseline = analysis["architecture"]
        self.assertFalse(baseline["enough_structure"])
        self.assertFalse(findings_of(analysis, "layer_skip"))
        self.assertFalse(findings_of(analysis, "repository_bypass"))
        known = [layer for layer in baseline["layers"] if layer["role"] != "unknown"]
        self.assertEqual(known, [])


class FixtureArchitectureTests(unittest.TestCase):
    def test_alt_naming_detects_skip_without_hardcoded_folder_names(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "alt_naming"))
        baseline = analysis["architecture"]
        self.assertTrue(baseline["enough_structure"])
        roles = {layer["role"] for layer in baseline["layers"] if layer["role"] != "unknown"}
        self.assertIn("presentation", roles)
        self.assertIn("application", roles)
        self.assertIn("data", roles)
        skip = findings_of(analysis, "layer_skip")
        self.assertTrue(skip)
        self.assertIn("admin_handler.py", skip[0]["file"])
        self.assertTrue(skip[0]["evidence"])
        self.assertIn("use_cases", skip[0]["established_pattern"])

    def test_direct_persistence_does_not_invent_service_layer(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "direct_persistence"))
        types = finding_types(analysis)
        self.assertNotIn("layer_skip", types)
        self.assertNotIn("repository_bypass", types)
        self.assertFalse(any("missing" in (item.get("problem") or "").lower() for item in analysis["findings"]))
        pattern_names = {pattern["name"] for pattern in analysis["architecture"]["patterns"]}
        self.assertNotIn("service_layer", pattern_names)
        self.assertIn("repository_pattern", pattern_names)

    def test_shared_util_import_is_not_a_layer_skip(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "shared_util"))
        self.assertFalse(findings_of(analysis, "layer_skip"))
        self.assertFalse(findings_of(analysis, "repository_bypass"))
        self.assertFalse(findings_of(analysis, "layer_violation"))
        resolved = analysis["resolved_graph"]
        controller = posixpath.join("controllers", "user_controller.py")
        self.assertIn(posixpath.join("utils", "clock.py"), resolved.get(controller, []))
        self.assertIn(posixpath.join("services", "user_service.py"), resolved.get(controller, []))

    def test_unsupported_language_is_counted_and_python_is_still_analyzed(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "unsupported_mix"))
        self.assertGreaterEqual(analysis["scope"]["unsupported_files"], 1)
        self.assertIn("app.py", analysis["dependency_graph"])
        self.assertEqual(analysis["scope"]["analyzed_file_count"], 1)

    def test_selected_file_baseline_records_subset_scope(self):
        project = os.path.join(EXAMPLES, "layered_python")
        selected = [posixpath.join("controllers", "user_controller.py")]
        analysis = analyze_project_architecture(project, selected_paths=selected, expand_related=False)
        baseline = analysis["architecture"]
        self.assertEqual(baseline["scope"]["selection_mode"], "subset")
        self.assertEqual(baseline["scope"]["analyzed_file_count"], 1)
        self.assertGreater(baseline["scope"]["indexed_file_count"], 1)
        self.assertFalse(baseline["enough_structure"])
        self.assertFalse(findings_of(analysis, "layer_skip"))

    def test_selected_file_with_expansion_stays_smaller_than_repository(self):
        project = os.path.join(EXAMPLES, "layered_python")
        selected = [posixpath.join("controllers", "user_controller.py")]
        analysis = analyze_project_architecture(project, selected_paths=selected, expand_related=True)
        baseline = analysis["architecture"]
        self.assertLess(baseline["scope"]["analyzed_file_count"], baseline["scope"]["indexed_file_count"])
        self.assertIn(posixpath.join("repositories", "user_repository.py"), baseline["scope"]["analyzed_files"])


class BaselinePersistenceTests(unittest.TestCase):
    def test_save_load_and_identical_review_has_no_drift(self):
        temp = tempfile.mkdtemp(prefix="adre-baseline-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analysis = analyze_project_architecture(temp)
            path = save_architecture_baseline(analysis["architecture"])
            self.assertTrue(path.endswith(os.path.join(".adre", "baseline.json")))
            loaded = load_architecture_baseline(path)
            comparison = compare_to_baseline(loaded, analysis)
            self.assertTrue(loaded["enough_structure"])
            self.assertFalse(comparison["drift"])
            self.assertIn("No architectural drift", comparison["summary"])
        finally:
            shutil.rmtree(temp)

    def test_new_layer_skip_is_reported_as_drift(self):
        temp = tempfile.mkdtemp(prefix="adre-skip-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            baseline_analysis = analyze_project_architecture(temp)
            save_architecture_baseline(baseline_analysis["architecture"])
            write_tree(temp, {
                posixpath.join("controllers", "admin_controller.py"): (
                    "from repositories.user_repository import UserRepository\n\n\n"
                    "def admin_users():\n"
                    "    return UserRepository().find()\n"
                ),
            })
            current = analyze_project_architecture(temp)
            comparison = compare_to_baseline(baseline_analysis["architecture"], current)
            types = {item["issue_type"] for item in comparison["drift"]}
            self.assertIn("layer_skip", types)
            skip = [item for item in comparison["drift"] if item["issue_type"] == "layer_skip"][0]
            self.assertIn("admin_controller.py", skip["file"])
            self.assertTrue(skip["evidence"])
        finally:
            shutil.rmtree(temp)

    def test_new_repository_bypass_is_reported_as_drift(self):
        temp = tempfile.mkdtemp(prefix="adre-bypass-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            baseline_analysis = analyze_project_architecture(temp)
            write_tree(temp, {
                posixpath.join("controllers", "user_controller.py"): (
                    "import sqlite3\n"
                    "from services.user_service import get_user\n\n\n"
                    "def get_user_http():\n"
                    "    sqlite3.connect(':memory:')\n"
                    "    return get_user()\n"
                ),
            })
            current = analyze_project_architecture(temp)
            comparison = compare_to_baseline(baseline_analysis["architecture"], current)
            types = {item["issue_type"] for item in comparison["drift"]}
            self.assertIn("repository_bypass", types)
        finally:
            shutil.rmtree(temp)

    def test_existing_bypass_is_not_new_drift_against_same_baseline(self):
        project = os.path.join(EXAMPLES, "layered_python")
        analysis = analyze_project_architecture(project)
        comparison = compare_to_baseline(analysis["architecture"], analysis)
        self.assertFalse(comparison["drift"])

    def test_relative_destination_cannot_escape_project(self):
        temp = tempfile.mkdtemp(prefix="adre-escape-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analysis = analyze_project_architecture(temp)
            with self.assertRaises(ValueError):
                save_architecture_baseline(analysis["architecture"], destination=posixpath.join("..", "escaped.json"))
        finally:
            shutil.rmtree(temp)

    def test_generic_baseline_does_not_invent_drift(self):
        project = os.path.join(EXAMPLES, "generic_python")
        analysis = analyze_project_architecture(project)
        comparison = compare_to_baseline(analysis["architecture"], analysis)
        self.assertFalse(comparison["baseline_enough_structure"])
        self.assertFalse(comparison["drift"])


try:
    import fastapi  # noqa: F401
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


@unittest.skipUnless(HAS_FASTAPI, "web UI tests need the optional fastapi dependency")
class FastAPIBaselineTests(unittest.TestCase):
    def setUp(self):
        # Keep the web UI's repository registry out of the working directory.
        from unittest import mock
        import adre.core.repositories as repositories

        state = tempfile.mkdtemp(prefix="adre-web-state-")
        self.addCleanup(shutil.rmtree, state, True)
        for name, value in (("REGISTRY_FILE", os.path.join(state, "registry.json")),
                            ("TEMP_REPOSITORY_ROOT", os.path.join(state, "clones"))):
            patch = mock.patch.object(repositories, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_dashboard_renders_architecture_panel(self):
        from adre.web import dashboard

        body = dashboard(path=os.path.join(EXAMPLES, "layered_python"))
        self.assertIn("Detected layers", body)
        self.assertIn("Dependency direction", body)
        self.assertIn("Established patterns", body)
        self.assertIn("What was analyzed", body)

    def test_review_without_baseline_asks_to_save_one(self):
        from adre.web import review_against_baseline

        # Outside git there is no last commit to learn from.
        temp = tempfile.mkdtemp(prefix="adre-nobaseline-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            response = review_against_baseline(path=temp)
        finally:
            shutil.rmtree(temp, ignore_errors=True)
        self.assertIn("architecture to start checking", response)
        self.assertIn("No baseline saved", response)

    def test_review_page_reports_baseline_verdict(self):
        from adre.web import review_against_baseline

        temp = tempfile.mkdtemp(prefix="adre-review-ui-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analysis = analyze_project_architecture(temp)
            save_architecture_baseline(analysis["architecture"])
            body = review_against_baseline(path=temp)
            self.assertIn("No architectural drift versus the saved baseline", body)
            self.assertIn("From the saved baseline (.adre/baseline.json).", body)
        finally:
            shutil.rmtree(temp)


class CLIBaselineTests(unittest.TestCase):
    def test_analyze_prints_architecture_and_scope(self):
        import subprocess

        python = sys.executable
        adre_bin = os.path.join(ROOT, "bin", "adre")
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [python, adre_bin, "analyze", os.path.join(EXAMPLES, "generic_python")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Analysis scope:", result.stdout)
        self.assertIn("Architecture:", result.stdout)
        self.assertIn("insufficient", result.stdout.lower())

    def test_baseline_and_review_commands(self):
        import subprocess

        python = sys.executable
        adre_bin = os.path.join(ROOT, "bin", "adre")
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        temp = tempfile.mkdtemp(prefix="adre-cli-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            baseline = subprocess.run(
                [python, adre_bin, "baseline", temp],
                cwd=ROOT,
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(baseline.returncode, 0, baseline.stderr)
            self.assertTrue(os.path.isfile(os.path.join(temp, ".adre", "baseline.json")))
            review = subprocess.run(
                [python, adre_bin, "review", temp],
                cwd=ROOT,
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(review.returncode, 0, review.stderr)
            self.assertIn("No architectural drift", review.stdout)
        finally:
            shutil.rmtree(temp)


if __name__ == "__main__":
    unittest.main()
