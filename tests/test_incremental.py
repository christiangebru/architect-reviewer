import os
import posixpath
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.baseline import (
    compare_to_baseline,
    load_architecture_baseline,
    save_architecture_baseline,
)
from adre.core.config import ANALYZER_VERSION, BASELINE_SCHEMA_VERSION
from tests.test_baseline import CLEAN_LAYERED, EXAMPLES, findings_of, write_tree


class IncrementalAnalysisTests(unittest.TestCase):
    def test_first_run_parses_all_second_run_reuses_unchanged(self):
        temp = tempfile.mkdtemp(prefix="adre-reuse-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            first = analyze_project_architecture(temp)
            second = analyze_project_architecture(temp)
            self.assertEqual(first["incremental"]["parsed"], first["incremental"]["discovered"])
            self.assertEqual(first["incremental"]["reused"], 0)
            self.assertEqual(second["incremental"]["reused"], second["incremental"]["discovered"])
            self.assertEqual(second["incremental"]["parsed"], 0)
            self.assertEqual(second["incremental"]["changed"], 0)
            self.assertTrue(second["incremental"]["cache_used"])
        finally:
            shutil.rmtree(temp)

    def test_changed_file_is_reparsed_and_unchanged_files_are_reused(self):
        temp = tempfile.mkdtemp(prefix="adre-changed-")
        try:
            files = dict(CLEAN_LAYERED)
            files[posixpath.join("scripts", "hello.py")] = "VALUE = 1\n"
            write_tree(temp, files)
            analyze_project_architecture(temp)
            service = os.path.join(temp, "services", "user_service.py")
            with open(service, "a", encoding="utf-8") as handle:
                handle.write("\n# comment only\n")
            current = analyze_project_architecture(temp)
            incremental = current["incremental"]
            self.assertIn(posixpath.join("services", "user_service.py"), incremental["changed_files"])
            self.assertIn(posixpath.join("scripts", "hello.py"), incremental["reused_files"])
            self.assertEqual(incremental["parsed"], 1)
            self.assertGreater(incremental["reused"], 0)
        finally:
            shutil.rmtree(temp)

    def test_added_and_deleted_files_are_detected(self):
        temp = tempfile.mkdtemp(prefix="adre-add-del-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analyze_project_architecture(temp)
            write_tree(temp, {posixpath.join("scripts", "hello.py"): "VALUE = 1\n"})
            os.remove(os.path.join(temp, "controllers", "user_controller.py"))
            current = analyze_project_architecture(temp)
            incremental = current["incremental"]
            self.assertIn(posixpath.join("scripts", "hello.py"), incremental["added_files"])
            self.assertIn(posixpath.join("controllers", "user_controller.py"), incremental["deleted_files"])
            self.assertEqual(incremental["added"], 1)
            self.assertEqual(incremental["deleted"], 1)
        finally:
            shutil.rmtree(temp)

    def test_dependency_change_invalidates_reverse_dependents(self):
        temp = tempfile.mkdtemp(prefix="adre-invalidate-")
        try:
            files = dict(CLEAN_LAYERED)
            files[posixpath.join("scripts", "hello.py")] = "VALUE = 1\n"
            write_tree(temp, files)
            analyze_project_architecture(temp)
            repo = os.path.join(temp, "repositories", "user_repository.py")
            with open(repo, "a", encoding="utf-8") as handle:
                handle.write("\n    def extra(self):\n        return 2\n")
            current = analyze_project_architecture(temp)
            incremental = current["incremental"]
            self.assertIn(posixpath.join("repositories", "user_repository.py"), incremental["changed_files"])
            self.assertIn(posixpath.join("services", "user_service.py"), incremental["invalidated_files"])
            self.assertIn(posixpath.join("scripts", "hello.py"), incremental["reused_files"])
            self.assertNotIn(posixpath.join("scripts", "hello.py"), incremental["invalidated_files"])
        finally:
            shutil.rmtree(temp)

    def test_analyze_does_not_write_baseline(self):
        temp = tempfile.mkdtemp(prefix="adre-no-baseline-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analyze_project_architecture(temp)
            self.assertFalse(os.path.isfile(os.path.join(temp, ".adre", "baseline.json")))
            self.assertTrue(os.path.isfile(os.path.join(temp, ".adre", "parse-cache.json")))
        finally:
            shutil.rmtree(temp)


class BaselineAuthorityTests(unittest.TestCase):
    def test_baseline_records_analyzer_version_and_hashes(self):
        analysis = analyze_project_architecture(os.path.join(EXAMPLES, "layered_python"))
        baseline = analysis["architecture"]
        self.assertEqual(baseline["analyzer_version"], ANALYZER_VERSION)
        self.assertEqual(baseline["schema_version"], BASELINE_SCHEMA_VERSION)
        self.assertTrue(baseline.get("repository"))
        self.assertTrue(baseline["files"])
        self.assertTrue(all(item.get("hash") for item in baseline["files"]))

    def test_architecture_type_comes_from_baseline_not_folder_heuristic(self):
        layered = analyze_project_architecture(os.path.join(EXAMPLES, "layered_python"))
        generic = analyze_project_architecture(os.path.join(EXAMPLES, "generic_python"))
        alt = analyze_project_architecture(os.path.join(EXAMPLES, "alt_naming"))
        direct = analyze_project_architecture(os.path.join(EXAMPLES, "direct_persistence"))
        self.assertEqual(layered["architecture_type"], layered["architecture"]["architecture_type"])
        self.assertEqual(layered["architecture_type"], "layered")
        self.assertEqual(generic["architecture_type"], "insufficient")
        self.assertEqual(alt["architecture_type"], "layered")
        self.assertEqual(direct["architecture_type"], "repository")
        self.assertNotEqual(alt["architecture_type"], "generic_python_project")

    def test_a_no_service_layer_baseline_does_not_invent_missing_service(self):
        temp = tempfile.mkdtemp(prefix="adre-a-")
        try:
            write_tree(temp, {
                "app.py": "from helper import greet\n\n\ndef run():\n    return greet()\n",
                "helper.py": "def greet():\n    return 'ok'\n",
            })
            baseline_analysis = analyze_project_architecture(temp)
            save_architecture_baseline(baseline_analysis["architecture"])
            write_tree(temp, {
                "app.py": (
                    "import sqlite3\n"
                    "from helper import greet\n\n\n"
                    "def run():\n"
                    "    sqlite3.connect(':memory:')\n"
                    "    return greet()\n"
                ),
            })
            current = analyze_project_architecture(temp)
            comparison = compare_to_baseline(baseline_analysis["architecture"], current)
            self.assertFalse(baseline_analysis["architecture"]["enough_structure"])
            self.assertFalse(any("service layer" in (item.get("problem") or "").lower() for item in comparison["drift"]))
            self.assertFalse(any(item.get("issue_type") == "repository_bypass" for item in comparison["drift"]))
            self.assertFalse(findings_of(current, "repository_bypass"))
        finally:
            shutil.rmtree(temp)

    def test_b_controller_to_database_is_bypass_against_layered_baseline(self):
        temp = tempfile.mkdtemp(prefix="adre-b-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            baseline_analysis = analyze_project_architecture(temp)
            save_architecture_baseline(baseline_analysis["architecture"])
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
            bypass = [item for item in comparison["drift"] if item["issue_type"] == "repository_bypass"][0]
            self.assertTrue(bypass.get("changed"))
            self.assertTrue(bypass.get("established"))
            self.assertTrue(bypass.get("reason"))
            self.assertTrue(bypass.get("evidence"))
        finally:
            shutil.rmtree(temp)

    def test_c_unrelated_folder_is_not_a_violation(self):
        temp = tempfile.mkdtemp(prefix="adre-c-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            baseline_analysis = analyze_project_architecture(temp)
            write_tree(temp, {posixpath.join("notes", "scratch.py"): "VALUE = 1\n"})
            current = analyze_project_architecture(temp)
            comparison = compare_to_baseline(baseline_analysis["architecture"], current)
            self.assertFalse(comparison["drift"])
            self.assertIn(posixpath.join("notes", "scratch.py"), current["incremental"]["added_files"])
        finally:
            shutil.rmtree(temp)

    def test_d_unchanged_repository_has_no_drift(self):
        temp = tempfile.mkdtemp(prefix="adre-d-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analysis = analyze_project_architecture(temp)
            path = save_architecture_baseline(analysis["architecture"])
            loaded = load_architecture_baseline(path)
            comparison = compare_to_baseline(loaded, analysis)
            self.assertFalse(comparison["drift"])
        finally:
            shutil.rmtree(temp)

    def test_e_non_architectural_change_has_no_false_drift(self):
        temp = tempfile.mkdtemp(prefix="adre-e-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            baseline_analysis = analyze_project_architecture(temp)
            save_architecture_baseline(baseline_analysis["architecture"])
            service = os.path.join(temp, "services", "user_service.py")
            with open(service, "a", encoding="utf-8") as handle:
                handle.write("\n# keep architecture the same\n")
            current = analyze_project_architecture(temp)
            comparison = compare_to_baseline(baseline_analysis["architecture"], current)
            self.assertFalse(comparison["drift"])
            self.assertEqual(current["incremental"]["changed"], 1)
        finally:
            shutil.rmtree(temp)

    def test_review_against_path_relative_to_cwd(self):
        temp = tempfile.mkdtemp(prefix="adre-against-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analysis = analyze_project_architecture(temp)
            saved = save_architecture_baseline(analysis["architecture"])
            from adre.core.baseline import resolve_baseline_path
            resolved = resolve_baseline_path(temp, saved)
            self.assertEqual(resolved, os.path.realpath(saved))
            # A relative path cannot cross Windows drives, so work from the
            # folder the project is in.
            previous = os.getcwd()
            os.chdir(os.path.dirname(os.path.realpath(temp)))
            try:
                resolved_rel = resolve_baseline_path(temp, os.path.relpath(saved))
                self.assertEqual(os.path.realpath(resolved_rel), os.path.realpath(saved))
            finally:
                os.chdir(previous)
        finally:
            shutil.rmtree(temp)

    def test_newer_schema_is_rejected(self):
        temp = tempfile.mkdtemp(prefix="adre-schema-")
        try:
            write_tree(temp, CLEAN_LAYERED)
            analysis = analyze_project_architecture(temp)
            path = save_architecture_baseline(analysis["architecture"])
            payload = load_architecture_baseline(path)
            payload["schema_version"] = BASELINE_SCHEMA_VERSION + 10
            import json
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            with self.assertRaises(ValueError):
                load_architecture_baseline(path)
        finally:
            shutil.rmtree(temp)


if __name__ == "__main__":
    unittest.main()
