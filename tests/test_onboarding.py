"""Simpler setup: reviews without a saved baseline, `adre init`, `adre ui`
helpers, and the no-argument help."""
import io
import json
import os
import shutil
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from adre.cli import free_port, main as cli_main, ui_start_url
from adre.core.review import review_working_tree
from adre.core.setup import workflow_yaml
from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import SCRATCH, commit_all, git, init_repo


ADMIN_SKIP = {"controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n"}


def run_cli(*argv):
    output = io.StringIO()
    errors = io.StringIO()
    with redirect_stdout(output), mock.patch("sys.stderr", new=errors):
        code = cli_main(list(argv))
    return code, output.getvalue(), errors.getvalue()


class RepoTestCase(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-setup-", dir=SCRATCH)
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root, CLEAN_LAYERED)


class ReviewWithoutBaselineTests(RepoTestCase):
    def test_uncommitted_changes_are_reviewed_against_the_last_commit(self):
        init_repo(self.root)
        commit_all(self.root, "initial")
        clean = review_working_tree(self.root)
        self.assertEqual((clean["status"], clean["exit_code"]), ("ok", 0))
        self.assertEqual(clean["comparison"]["baseline_inferred_from"], "HEAD")

        write_tree(self.root, ADMIN_SKIP)
        result = review_working_tree(self.root)
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual([item["issue_type"] for item in result["comparison"]["drift"]], ["layer_skip"])
        self.assertIn("the last commit", result["comparison"]["summary"])

        code, output, _ = run_cli("review", self.root)
        self.assertEqual(code, 2)
        self.assertIn("No saved baseline: comparing uncommitted changes", output)

    def test_committed_drift_is_not_reported_again(self):
        init_repo(self.root)
        write_tree(self.root, ADMIN_SKIP)
        commit_all(self.root, "already there")
        self.assertEqual(review_working_tree(self.root)["exit_code"], 0)

    def test_outside_git_a_baseline_is_still_needed(self):
        outside = tempfile.mkdtemp(prefix="adre-nogit-")
        self.addCleanup(shutil.rmtree, outside, True)
        write_tree(outside, CLEAN_LAYERED)
        self.assertEqual(review_working_tree(outside)["status"], "no_baseline")

    def test_untracked_project_inside_a_repository_is_not_inferred(self):
        # SCRATCH is inside this repository but not committed.
        self.assertEqual(review_working_tree(self.root)["status"], "no_baseline")


class ParseCacheIgnoreTests(RepoTestCase):
    def test_cache_is_ignored_by_git_after_an_analysis(self):
        from adre.analyzers.architecture import analyze_project_architecture

        init_repo(self.root)
        analyze_project_architecture(self.root)
        ignore = os.path.join(self.root, ".adre", ".gitignore")
        with open(ignore, encoding="utf-8") as handle:
            self.assertIn("parse-cache.json", handle.read())
        status = git(self.root, ["status", "--porcelain", "--untracked-files=all"])
        self.assertNotIn("parse-cache.json", status.stdout)

        with open(ignore, "w", encoding="utf-8") as handle:
            handle.write("# mine\n")
        analyze_project_architecture(self.root)
        with open(ignore, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "# mine\n")


class InitTests(RepoTestCase):
    def workflow(self, root=None):
        return os.path.join(root or self.root, ".github", "workflows", "architecture.yml")

    def test_init_writes_the_workflow_once(self):
        init_repo(self.root)
        code, output, _ = run_cli("init", self.root)
        self.assertEqual(code, 0, output)
        self.assertIn("ADRE sees this architecture: controllers -> services -> repositories", output)
        self.assertIn("Created .github/workflows/architecture.yml", output)
        self.assertIn("git add .github/workflows/architecture.yml", output)
        with open(self.workflow(), encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("uses: christiangebru/architect-reviewer@v0", text)
        self.assertIn("pull-requests: write", text)
        self.assertIn("fail-on: high", text)
        self.assertNotIn("path:", text)

        with open(self.workflow(), "w", encoding="utf-8") as handle:
            handle.write("custom\n")
        code, output, _ = run_cli("init", self.root)
        self.assertIn("already exists; left unchanged", output)
        with open(self.workflow(), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "custom\n")
        run_cli("init", self.root, "--force")
        with open(self.workflow(), encoding="utf-8") as handle:
            self.assertIn("architect-reviewer@v0", handle.read())

    def test_init_with_baseline(self):
        init_repo(self.root)
        code, output, _ = run_cli("init", self.root, "--baseline")
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(self.root, ".adre", "baseline.json")))
        self.assertIn("git add .github/workflows/architecture.yml .adre/baseline.json", output)

    def test_subfolder_project_gets_path_and_root_workflow(self):
        init_repo(self.root)
        sub = os.path.join(self.root, "backend")
        write_tree(sub, CLEAN_LAYERED)
        self.assertIn("path: backend", workflow_yaml(sub))
        run_cli("init", sub)
        self.assertTrue(os.path.isfile(self.workflow()))
        self.assertFalse(os.path.exists(self.workflow(sub)))

    def test_outside_git_and_without_sources(self):
        outside = tempfile.mkdtemp(prefix="adre-nogit-")
        self.addCleanup(shutil.rmtree, outside, True)
        write_tree(outside, CLEAN_LAYERED)
        code, output, _ = run_cli("init", outside)
        self.assertEqual(code, 0)
        self.assertIn("not a git repository", output)
        self.assertFalse(os.path.exists(self.workflow(outside)))

        empty = tempfile.mkdtemp(prefix="adre-empty-")
        self.addCleanup(shutil.rmtree, empty, True)
        code, output, _ = run_cli("init", empty)
        self.assertEqual(code, 1)
        self.assertIn("No Python, JavaScript/TypeScript, Java, Kotlin or Go files", output)


class UiHelperTests(RepoTestCase):
    def test_free_port_skips_a_busy_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            taken = busy.getsockname()[1]
            chosen = free_port("127.0.0.1", taken)
        self.assertNotEqual(chosen, taken)
        self.assertGreater(chosen, 0)

    def test_start_url_opens_the_project_dashboard(self):
        url = ui_start_url("127.0.0.1", 8123, self.root)
        self.assertTrue(url.startswith("http://127.0.0.1:8123/dashboard?path="))
        empty = tempfile.mkdtemp(prefix="adre-empty-")
        self.addCleanup(shutil.rmtree, empty, True)
        self.assertEqual(ui_start_url("127.0.0.1", 8123, empty), "http://127.0.0.1:8123/")
        self.assertEqual(ui_start_url("::1", 8123, empty), "http://[::1]:8123/")

    def test_ui_and_web_share_options(self):
        from adre.cli import build_parser, command_ui

        for name in ("ui", "web"):
            args = build_parser().parse_args([name, self.root, "--no-browser", "--port", "9001"])
            self.assertIs(args.func, command_ui)
            self.assertEqual((args.path, args.port, args.no_browser), (self.root, 9001, True))


class HelpTests(unittest.TestCase):
    def test_no_command_prints_getting_started_when_not_in_a_terminal(self):
        code, output, _ = run_cli()
        self.assertEqual(code, 0)
        self.assertIn("adre init", output)
        self.assertIn("open ADRE in your browser", output)

    def test_no_command_in_a_terminal_opens_the_ui(self):
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("sys.stdout.isatty", return_value=True), \
                mock.patch("adre.cli.command_ui", return_value=0) as command_ui:
            self.assertEqual(cli_main([]), 0)
        args = command_ui.call_args[0][0]
        self.assertEqual((args.path, args.port, args.no_browser), (None, None, False))


class StartPageTests(RepoTestCase):
    def test_current_folder_opens_only_when_it_is_a_project(self):
        from adre.cli import looks_like_project

        outside = tempfile.mkdtemp(prefix="adre-nogit-")
        self.addCleanup(shutil.rmtree, outside, True)
        write_tree(outside, CLEAN_LAYERED)
        self.assertFalse(looks_like_project(outside))
        self.assertEqual(ui_start_url("127.0.0.1", 8123, outside, explicit=False), "http://127.0.0.1:8123/")
        init_repo(outside)
        self.assertTrue(looks_like_project(outside))
        self.assertIn("/dashboard?path=", ui_start_url("127.0.0.1", 8123, outside, explicit=False))
        with mock.patch("os.path.expanduser", return_value=outside):
            self.assertFalse(looks_like_project(outside))


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        import adre.core.repositories as repositories

        self.repositories = repositories
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="adre-home-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        repositories._discovery_cache.update(at=0.0, home=None, projects=[])

    def repo(self, relative, files=None):
        path = os.path.normpath(os.path.join(self.home, relative))
        write_tree(path, files if files is not None else CLEAN_LAYERED)
        os.makedirs(os.path.join(path, ".git"), exist_ok=True)
        return path

    def test_finds_repositories_with_code_in_the_usual_folders(self):
        shop = self.repo("Projects/shop")
        deep = self.repo("code/team/api/service")
        top = self.repo("notes-app")
        self.repo("Projects/docs-only", {"README.md": "hi\n"})
        self.repo("Projects/shop/vendor/inner")  # inside another repository
        self.repo("Projects/node_modules/pkg")
        self.repo("code/a/b/c/too-deep")
        self.repo("Library/hidden-app")
        found = [item["path"] for item in self.repositories.discover_local_projects(home=self.home, cache_seconds=0)]
        self.assertEqual(sorted(found), sorted([shop, deep, top]))
        names = {item["name"] for item in self.repositories.discover_local_projects(home=self.home)}
        self.assertIn("shop", names)

    def test_macos_protected_folders_are_left_alone(self):
        documents = self.repo("Documents/app")
        with mock.patch("sys.platform", "darwin"):
            found = [item["path"] for item in self.repositories.discover_local_projects(home=self.home, cache_seconds=0)]
        self.assertNotIn(documents, found)
        with mock.patch("sys.platform", "linux"):
            found = [item["path"] for item in self.repositories.discover_local_projects(home=self.home, cache_seconds=0)]
        self.assertIn(documents, found)


if __name__ == "__main__":
    unittest.main()


class RepositoryListTests(unittest.TestCase):
    def setUp(self):
        import adre.core.repositories as repositories

        self.repositories = repositories
        self.state = tempfile.mkdtemp(prefix="adre-state-")
        self.addCleanup(shutil.rmtree, self.state, True)
        self.registry = os.path.join(self.state, "adre", "repositories.json")
        self.legacy = os.path.join(self.state, ".adre_repositories.json")
        for name, value in (("REGISTRY_FILE", self.registry), ("DEFAULT_REGISTRY_FILE", self.registry),
                            ("LEGACY_REGISTRY_FILE", self.legacy),
                            ("TEMP_REPOSITORY_ROOT", os.path.join(self.state, "adre", "clones"))):
            patch = mock.patch.object(repositories, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_state_folder_is_per_user(self):
        with mock.patch.dict(os.environ, {"ADRE_HOME": "~/adre-test-home", "XDG_CONFIG_HOME": ""}):
            self.assertEqual(self.repositories.adre_state_dir(), os.path.realpath(os.path.expanduser("~/adre-test-home")))
        with mock.patch.dict(os.environ, {"ADRE_HOME": "", "XDG_CONFIG_HOME": self.state}):
            self.assertEqual(self.repositories.adre_state_dir(), os.path.realpath(os.path.join(self.state, "adre")))

    def test_missing_folders_are_hidden_and_old_list_is_imported(self):
        kept = tempfile.mkdtemp(prefix="adre-kept-")
        self.addCleanup(shutil.rmtree, kept, True)
        with open(self.legacy, "w", encoding="utf-8") as handle:
            json.dump({"repositories": [
                {"name": "kept", "path": kept, "source_type": "local"},
                {"name": "gone", "path": os.path.join(self.state, "deleted"), "source_type": "local"},
            ]}, handle)
        names = [item["name"] for item in self.repositories.load_repository_registry()["repositories"]]
        self.assertEqual(names, ["kept"])

        self.repositories.upsert_repository("other", "local", kept)
        self.assertTrue(os.path.isfile(self.registry))
        shutil.rmtree(kept)
        self.assertEqual(self.repositories.get_recent_repositories(), [])


class HomePageTests(unittest.TestCase):
    def test_found_projects_have_one_click_open_buttons(self):
        try:
            import adre.web as web
        except ImportError:
            self.skipTest("web UI dependencies are not installed")
        import adre.core.repositories as repositories
        from tests.test_web import request

        state = tempfile.mkdtemp(prefix="adre-state-")
        self.addCleanup(shutil.rmtree, state, True)
        project = {"name": "shop", "path": os.path.join(state, "shop"), "changed": 0}
        with mock.patch.object(repositories, "REGISTRY_FILE", os.path.join(state, "r.json")), \
                mock.patch.object(web, "discover_local_projects", return_value=[project]):
            status, _, body = request(web.app, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Projects on this computer", body)
        self.assertIn('name="target" value="{0}"'.format(project["path"]), body)
        self.assertIn("Choose a folder", body)

        with mock.patch.object(repositories, "REGISTRY_FILE", os.path.join(state, "r.json")), \
                mock.patch.object(web, "discover_local_projects", return_value=[]):
            _, _, body = request(web.app, "GET", "/")
        self.assertIn("No projects found automatically", body)


class FaviconTests(unittest.TestCase):
    def test_favicon_is_served(self):
        try:
            import adre.web as web
        except ImportError:
            self.skipTest("web UI dependencies are not installed")
        from tests.test_web import request

        status, headers, body = request(web.app, "GET", "/favicon.ico")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "image/svg+xml")
        self.assertIn("<svg", body)
