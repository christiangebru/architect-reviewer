"""Web UI: local-only request guard, token-protected POST actions, and review
results that match the CLI. Calls the ASGI app directly (no httpx needed)."""
import asyncio
import html
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock
from urllib.parse import urlencode

from tests.test_baseline import CLEAN_LAYERED, write_tree
from tests.test_pr_review import SCRATCH, commit_all, git, init_repo

try:
    import fastapi  # noqa: F401
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


ADMIN_SKIP = {"controllers/admin_controller.py": "from repositories.user_repository import UserRepository\n"}


def request(app, method, path, headers=None, form=None):
    """Run one request through the ASGI app; return (status, headers, text)."""
    headers = dict({"host": "127.0.0.1:8000"}, **(headers or {}))
    body = b""
    if form is not None:
        body = urlencode(form).encode()
        headers.setdefault("content-type", "application/x-www-form-urlencoded")
    raw_path, _, query = path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": raw_path,
        "raw_path": raw_path.encode(),
        "query_string": query.encode(),
        "root_path": "",
        "headers": [(key.lower().encode(), str(value).encode()) for key, value in headers.items()],
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    messages = [{"type": "http.request", "body": body, "more_body": False}]
    result = {"status": None, "headers": {}, "body": b""}

    async def receive():
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            result["status"] = message["status"]
            result["headers"] = {k.decode().lower(): v.decode() for k, v in message.get("headers", [])}
        elif message["type"] == "http.response.body":
            result["body"] += message.get("body", b"")

    asyncio.run(app(scope, receive, send))
    return result["status"], result["headers"], result["body"].decode("utf-8", errors="replace")


@unittest.skipUnless(HAS_FASTAPI, "web UI tests need the optional fastapi dependency")
class WebTestCase(unittest.TestCase):
    def setUp(self):
        import adre.core.repositories as repositories
        import adre.web as web

        self.web = web
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="adre-web-", dir=SCRATCH)
        self.state = tempfile.mkdtemp(prefix="adre-web-state-", dir=SCRATCH)
        patches = [
            mock.patch.object(repositories, "REGISTRY_FILE", os.path.join(self.state, "registry.json")),
            mock.patch.object(repositories, "TEMP_REPOSITORY_ROOT", os.path.join(self.state, "clones")),
            # The home page lists projects found on this computer; keep tests off the real home folder.
            mock.patch.object(web, "discover_local_projects", return_value=[]),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        write_tree(self.root, CLEAN_LAYERED)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.state, ignore_errors=True)

    def get(self, path, headers=None):
        return request(self.web.app, "GET", path, headers=headers)

    def post(self, path, form, headers=None, token=True):
        form = dict(form)
        if token:
            form["csrf_token"] = self.web.SESSION_TOKEN
        return request(self.web.app, "POST", path, headers=headers, form=form)


class RequestGuardTests(WebTestCase):
    def test_only_localhost_host_names_are_served(self):
        for host in ("127.0.0.1:8000", "localhost:8000", "[::1]:8000", "localhost"):
            status, _, _ = self.get("/", headers={"host": host})
            self.assertEqual(status, 200, host)
        status, _, body = self.get("/", headers={"host": "attacker.example:8000"})
        self.assertEqual(status, 403)
        self.assertIn("localhost", body)

    def test_cross_site_requests_are_refused(self):
        status, _, _ = self.get("/", headers={"sec-fetch-site": "cross-site"})
        self.assertEqual(status, 403)
        status, _, _ = self.get("/", headers={"sec-fetch-site": "same-site"})
        self.assertEqual(status, 403)
        for site in ("same-origin", "none"):
            status, _, _ = self.get("/", headers={"sec-fetch-site": site})
            self.assertEqual(status, 200, site)

    def test_extra_hosts_can_be_allowed(self):
        with mock.patch.dict(os.environ, {"ADRE_WEB_ALLOWED_HOSTS": "devbox.local"}):
            status, _, _ = self.get("/", headers={"host": "devbox.local:8000"})
        self.assertEqual(status, 200)


class PostActionTests(WebTestCase):
    def test_state_changing_routes_reject_get(self):
        for route in ("/save-baseline", "/toggle-pin", "/load-repository", "/open", "/open-folder"):
            status, _, _ = self.get("{0}?path={1}".format(route, self.root))
            self.assertEqual(status, 405, route)

    def test_save_baseline_needs_the_token(self):
        baseline = os.path.join(self.root, ".adre", "baseline.json")
        status, _, _ = self.post("/save-baseline", {"path": self.root}, token=False)
        self.assertEqual(status, 403)
        status, _, _ = self.post("/save-baseline", {"path": self.root, "csrf_token": "wrong"}, token=False)
        self.assertEqual(status, 403)
        self.assertFalse(os.path.exists(baseline))
        status, headers, _ = self.post("/save-baseline", {"path": self.root})
        self.assertEqual(status, 303)
        self.assertTrue(headers["location"].startswith("/dashboard?path="))
        self.assertTrue(os.path.isfile(baseline))

    def test_cross_origin_post_is_refused_even_with_token(self):
        status, _, _ = self.post(
            "/save-baseline", {"path": self.root}, headers={"origin": "https://attacker.example"}
        )
        self.assertEqual(status, 403)
        status, _, _ = self.post(
            "/save-baseline", {"path": self.root}, headers={"origin": "http://localhost:8000"}
        )
        self.assertEqual(status, 303)

    def test_open_in_editor_requires_token_and_stays_inside_projects(self):
        target = os.path.join(self.root, "services", "user_service.py")
        with mock.patch.object(self.web, "open_in_vscode") as opener:
            status, _, _ = self.post("/open", {"path": target, "line": "3"}, token=False)
            self.assertEqual(status, 403)
            opener.assert_not_called()
            self.post("/load-repository", {"source_type": "local", "target": self.root})
            status, _, body = self.post("/open", {"path": target, "line": "3"})
            self.assertEqual(status, 200)
            opener.assert_called_once_with(os.path.realpath(target), 3)
            status, _, body = self.post("/open", {"path": "/etc/hosts", "line": "1"})
            self.assertIn("Source file blocked", body)
            self.assertEqual(opener.call_count, 1)

    def test_pages_use_token_forms_not_get_links(self):
        self.post("/load-repository", {"source_type": "local", "target": self.root})
        for page in ("/", "/dashboard?path={0}".format(self.root)):
            status, _, body = self.get(page)
            self.assertEqual(status, 200, page)
            for pattern in (r'href="/save-baseline', r'href="/toggle-pin', r'href="/open\?', r'href="/open-folder',
                            r'href="/load-repository', r'action="/load-repository" method="get"'):
                self.assertIsNone(re.search(pattern, body), (page, pattern))
            self.assertIn('name="csrf_token" value="{0}"'.format(self.web.SESSION_TOKEN), body)


class ReviewParityTests(WebTestCase):
    def review(self):
        status, _, body = self.get("/review?path={0}".format(self.root))
        return status, body

    def test_review_applies_declared_rules_accepted_and_stale(self):
        self.post("/save-baseline", {"path": self.root})
        write_tree(self.root, ADMIN_SKIP)
        write_tree(self.root, {
            ".adre/architecture.json": json.dumps({"layers": [
                {"name": "presentation", "paths": ["controllers/*"]},
                {"name": "application", "paths": ["services/*"]},
                {"name": "data", "paths": ["repositories/*"]},
            ], "strict": True}),
            ".adre/accepted.json": json.dumps({"accepted": [
                {"from": "controllers/admin_controller.py", "reason": "Admin export (ARCH-12)"},
                {"from": "controllers/gone.py", "reason": "old exception"},
            ]}),
        })
        status, body = self.review()
        self.assertEqual(status, 200)
        self.assertIn("Declared architecture from", body)
        self.assertIn("Accepted exceptions (1)", body)
        self.assertIn("ARCH-12", body)
        self.assertIn("Stale accepted exceptions (1)", body)
        self.assertIn("No architectural drift versus the saved baseline", body)

        from adre.core.review import review_working_tree
        self.assertEqual(review_working_tree(self.root)["exit_code"], 0)

    def test_review_shows_drift_the_cli_reports(self):
        self.post("/save-baseline", {"path": self.root})
        write_tree(self.root, ADMIN_SKIP)
        status, body = self.review()
        self.assertEqual(status, 200)
        self.assertIn("1 architectural drift finding(s)", body)
        self.assertIn("controllers/admin_controller.py", body)

        from adre.core.review import review_working_tree
        result = review_working_tree(self.root)
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(len(result["comparison"]["drift"]), 1)

    def test_rules_only_review_without_baseline(self):
        write_tree(self.root, {
            ".adre/architecture.json": json.dumps({"layers": [
                {"name": "presentation", "paths": ["controllers/*"]},
                {"name": "data", "paths": ["repositories/*"]},
            ]}),
            "repositories/user_repository.py": "from controllers.user_controller import get_user_http\n",
        })
        status, body = self.review()
        self.assertEqual(status, 200)
        self.assertIn("No saved baseline: checking every current dependency", body)
        # The upward import is a declared violation and also closes a cycle.
        self.assertIn("2 architectural drift finding(s)", body)
        self.assertIn("a layer above it in the declared order", body)

    def test_invalid_rules_file_is_reported(self):
        write_tree(self.root, {".adre/accepted.json": "{not json"})
        self.post("/save-baseline", {"path": self.root})
        status, body = self.review()
        self.assertEqual(status, 400)
        self.assertIn("Review could not run", body)

    def test_findings_below_fail_on_are_warnings(self):
        self.post("/save-baseline", {"path": self.root})
        write_tree(self.root, ADMIN_SKIP)
        with mock.patch.dict(os.environ, {"ADRE_FAIL_ON": "critical"}):
            status, body = self.review()
        self.assertEqual(status, 200)
        self.assertIn("Pass with warnings", body)
        self.assertIn("data-warnings", body)
        self.assertIn("Warnings (1)", body)
        self.assertIn("controllers/admin_controller.py", body)

    def test_file_limit_warning_is_shown(self):
        self.post("/save-baseline", {"path": self.root})
        with mock.patch.dict(os.environ, {"ADRE_MAX_FILES": "2"}):
            status, body = self.review()
        self.assertEqual(status, 200)
        self.assertIn("data-truncation", body)
        self.assertIn("Only the first 2 of 3 source files were analyzed", body)

    def test_no_baseline_page(self):
        status, body = self.review()
        self.assertEqual(status, 200)
        self.assertIn('data-status="setup"', body)
        self.assertIn("No baseline saved", body)
        self.assertIn('action="/save-baseline"', body)


class BranchReviewTests(WebTestCase):
    def test_branch_review_matches_pr_check(self):
        from adre.analyzers.architecture import analyze_project_architecture
        from adre.core.baseline import save_architecture_baseline

        init_repo(self.root)
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        git(self.root, ["add", "-A"])
        commit_all(self.root, "baseline")
        git(self.root, ["checkout", "-q", "-b", "feature"])
        write_tree(self.root, ADMIN_SKIP)
        commit_all(self.root, "skip service layer")

        status, _, body = self.get("/review-branch?path={0}".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn('name="base" value="main"', body)
        self.assertNotIn("New drift on this branch", body)

        status, _, body = self.get("/review-branch?path={0}&base=main".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn(">DRIFT<", body)
        self.assertIn("controllers/admin_controller.py", body)
        self.assertIn("New drift on this branch", body)

        status, _, body = self.get("/review-branch?path={0}&base=not-a-ref".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn(">ERROR<", body)



def accept_form_fields(body):
    """Hidden fields of the first 'Accept with reason' form on a page."""
    match = re.search(r'<form method="post" action="/accept".*?</form>', body, re.S)
    if not match:
        return None
    return {
        name: html.unescape(value)
        for name, value in re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', match.group(0))
    }


class AcceptWithReasonTests(WebTestCase):
    def accepted_file(self):
        return os.path.join(self.root, ".adre", "accepted.json")

    def test_accepting_a_finding_writes_accepted_json_and_clears_the_review(self):
        self.post("/save-baseline", {"path": self.root})
        write_tree(self.root, ADMIN_SKIP)
        _, _, body = self.get("/review?path={0}".format(self.root))
        self.assertIn("Accept with reason", body)
        fields = accept_form_fields(body)
        self.assertEqual(fields["from"], "controllers/admin_controller.py")
        self.assertEqual(fields["type"], "layer_skip")
        self.assertEqual(fields["csrf_token"], self.web.SESSION_TOKEN)

        fields.pop("csrf_token")
        status, headers, _ = self.post("/accept", dict(fields, reason="Admin export (ARCH-12)"))
        self.assertEqual(status, 303)
        self.assertIn("/review?path=", headers["location"])
        self.assertTrue(headers["location"].endswith("&accepted=added"))

        with open(self.accepted_file(), encoding="utf-8") as handle:
            entries = json.load(handle)["accepted"]
        self.assertEqual(entries[0]["reason"], "Admin export (ARCH-12)")

        status, _, body = self.get(headers["location"])
        self.assertEqual(status, 200)
        self.assertIn("Added to .adre/accepted.json", body)
        self.assertIn("Accepted exceptions (1)", body)
        self.assertIn("No architectural drift versus the saved baseline", body)
        self.assertIsNone(accept_form_fields(body))

        from adre.core.review import review_working_tree
        self.assertEqual(review_working_tree(self.root)["exit_code"], 0)

        status, headers, _ = self.post("/accept", dict(fields, reason="twice"))
        self.assertTrue(headers["location"].endswith("&accepted=exists"))
        with open(self.accepted_file(), encoding="utf-8") as handle:
            self.assertEqual(len(json.load(handle)["accepted"]), 1)

    def test_accept_needs_token_and_reason(self):
        fields = {"path": self.root, "from": "a.py", "to": "*", "type": "layer_skip", "return_to": "review"}
        status, _, _ = self.post("/accept", dict(fields, reason="r"), token=False)
        self.assertEqual(status, 403)
        status, _, body = self.post("/accept", dict(fields, reason="   "))
        self.assertEqual(status, 400)
        self.assertIn("Give a reason", body)
        status, _, _ = self.get("/accept?path={0}".format(self.root))
        self.assertEqual(status, 405)
        self.assertFalse(os.path.exists(self.accepted_file()))

    def test_branch_review_accept_returns_to_the_branch_review(self):
        from adre.analyzers.architecture import analyze_project_architecture
        from adre.core.baseline import save_architecture_baseline

        init_repo(self.root)
        save_architecture_baseline(analyze_project_architecture(self.root)["architecture"])
        commit_all(self.root, "baseline")
        git(self.root, ["checkout", "-q", "-b", "feature"])
        write_tree(self.root, ADMIN_SKIP)
        commit_all(self.root, "skip service layer")

        _, _, body = self.get("/review-branch?path={0}&base=main".format(self.root))
        fields = accept_form_fields(body)
        self.assertEqual(fields["return_to"], "branch")
        self.assertEqual(fields["base"], "main")
        fields.pop("csrf_token")
        status, headers, _ = self.post("/accept", dict(fields, reason="Admin export"))
        self.assertEqual(status, 303)
        self.assertIn("/review-branch?path=", headers["location"])
        self.assertIn("&base=main&accepted=added", headers["location"])
        status, _, body = self.get(headers["location"])
        self.assertIn(">PASS<", body)
        self.assertIn("Commit it on this branch", body)


class OnboardingTests(WebTestCase):
    def dashboard(self):
        status, _, body = self.get("/dashboard?path={0}".format(self.root))
        self.assertEqual(status, 200)
        return body

    def step_done(self, body, key):
        match = re.search(r'data-onboarding-step="{0}" data-done="(yes|no)"'.format(key), body)
        return None if match is None else match.group(1) == "yes"

    def test_checklist_follows_the_setup(self):
        init_repo(self.root)
        commit_all(self.root, "initial")
        body = self.dashboard()
        self.assertIn("Finish setting up · 0 of 1 done", body)
        self.assertIn("Next: Check every pull request on GitHub", body)
        # In git nothing needs saving: the check and the review work right away.
        self.assertFalse(self.step_done(body, "ci"))
        self.assertIn("christiangebru/architect-reviewer@v0", body)
        self.assertIn("pull-requests: write", body)
        self.assertIn("Pin today", body)
        self.assertFalse(self.step_done(body, "baseline"))

        self.post("/save-baseline", {"path": self.root})
        body = self.dashboard()
        self.assertIn("Saved but not committed", body)
        commit_all(self.root, "baseline")
        self.assertTrue(self.step_done(self.dashboard(), "baseline"))

        write_tree(self.root, {".github/workflows/architecture.yml": "steps:\n  - uses: christiangebru/architect-reviewer@v0\n"})
        body = self.dashboard()
        # Written but not pushed yet: the checklist says how to commit it.
        self.assertFalse(self.step_done(body, "ci_push"))
        then = "\n" if os.name == "nt" else " &amp;&amp; "
        self.assertIn("git add .github/workflows/architecture.yml" + then + "git commit", body)
        commit_all(self.root, "ci")
        self.assertNotIn("data-onboarding", self.dashboard())

    def test_add_the_github_check_in_one_click(self):
        init_repo(self.root)
        commit_all(self.root, "initial")
        self.assertIn("Add the GitHub check", self.dashboard())
        status, headers, _ = self.post("/add-workflow", {"path": self.root})
        self.assertEqual(status, 303)
        with open(os.path.join(self.root, ".github", "workflows", "architecture.yml"), encoding="utf-8") as handle:
            self.assertIn("christiangebru/architect-reviewer@v0", handle.read())
        body = self.dashboard()
        self.assertFalse(self.step_done(body, "ci_push"))
        self.assertNotIn("Add the GitHub check", body)

    def test_add_the_github_check_keeps_an_unrelated_workflow(self):
        init_repo(self.root)
        write_tree(self.root, {".github/workflows/architecture.yml": "name: mine\n"})
        commit_all(self.root, "initial")
        status, _, body = self.post("/add-workflow", {"path": self.root})
        self.assertEqual(status, 409)
        with open(os.path.join(self.root, ".github", "workflows", "architecture.yml"), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "name: mine\n")

    def test_ci_step_alone_completes_the_checklist(self):
        init_repo(self.root)
        write_tree(self.root, {".github/workflows/architecture.yml": "steps:\n  - uses: christiangebru/architect-reviewer@v0\n"})
        commit_all(self.root, "initial")
        self.assertNotIn("data-onboarding", self.dashboard())

    def test_outside_git_a_baseline_is_needed(self):
        # The scratch folder lives inside this repository, so use the system temp dir.
        outside = tempfile.mkdtemp(prefix="adre-nogit-")
        self.addCleanup(shutil.rmtree, outside, True)
        write_tree(outside, CLEAN_LAYERED)
        status, _, body = self.get("/dashboard?path={0}".format(outside))
        self.assertEqual(status, 200)
        # Outside git a saved baseline is required, and there is no PR check.
        self.assertFalse(self.step_done(body, "baseline"))
        self.assertIsNone(self.step_done(body, "ci"))
        self.assertIn("not a git repository", body)

    def test_ci_snippet_names_the_subdirectory(self):
        init_repo(self.root)
        sub = os.path.join(self.root, "service")
        write_tree(sub, CLEAN_LAYERED)
        _, _, body = self.get("/dashboard?path={0}".format(sub))
        self.assertIn("path: service", body)



class RulesEditorTests(WebTestCase):
    LAYERS = {"layers": [
        {"name": "presentation", "paths": ["controllers/*"]},
        {"name": "application", "paths": ["services/*"]},
        {"name": "data", "paths": ["repositories/*"]},
    ], "strict": True}

    def declared_file(self):
        return os.path.join(self.root, ".adre", "architecture.json")

    def test_draft_from_the_code(self):
        status, _, body = self.get("/rules?path={0}".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn("This draft comes from the layers ADRE found", body)
        for name in ("presentation", "application", "data"):
            self.assertIn('value="{0}"'.format(name), body)
        self.assertIn("controllers/*", body)
        self.assertIn("No current dependency breaks these rules", body)
        self.assertIn('href="/rules?path=', body)
        self.assertFalse(os.path.exists(self.declared_file()))

    def test_preview_does_not_write_and_shows_violations(self):
        write_tree(self.root, ADMIN_SKIP)
        status, _, body = self.post("/rules", {"path": self.root, "action": "preview", "rules_json": json.dumps(self.LAYERS)})
        self.assertEqual(status, 200)
        self.assertIn("Unsaved changes", body)
        self.assertIn("1 existing dependency breaks these rules", body)
        self.assertIn("strict layering", body)
        self.assertFalse(os.path.exists(self.declared_file()))

    def test_save_writes_the_file_and_review_uses_it(self):
        status, headers, _ = self.post("/rules", {"path": self.root, "action": "save", "rules_json": json.dumps(self.LAYERS)})
        self.assertEqual(status, 303)
        self.assertTrue(headers["location"].endswith("&saved=1"))
        with open(self.declared_file(), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), self.LAYERS)
        status, _, body = self.get(headers["location"])
        self.assertIn("Saved .adre/architecture.json", body)
        self.assertIn("Editing <code>.adre/architecture.json</code>", body)
        self.assertIn('aria-label="Strict layering" checked', body)

        self.post("/save-baseline", {"path": self.root})
        write_tree(self.root, ADMIN_SKIP)
        _, _, body = self.get("/review?path={0}".format(self.root))
        self.assertIn("Declared architecture from", body)
        self.assertIn("strict layering", body)

    def test_invalid_rules_are_not_saved(self):
        bad = {"layers": [{"name": "web", "paths": []}]}
        status, _, body = self.post("/rules", {"path": self.root, "action": "save", "rules_json": json.dumps(bad)})
        self.assertEqual(status, 400)
        self.assertIn("Not saved", body)
        self.assertFalse(os.path.exists(self.declared_file()))
        status, _, body = self.post("/rules", {"path": self.root, "action": "save", "rules_json": ""})
        self.assertEqual(status, 400)

    def test_save_needs_the_token(self):
        status, _, _ = self.post("/rules", {"path": self.root, "action": "save", "rules_json": json.dumps(self.LAYERS)}, token=False)
        self.assertEqual(status, 403)
        self.assertFalse(os.path.exists(self.declared_file()))

    def test_invalid_existing_file_falls_back_to_a_draft(self):
        write_tree(self.root, {".adre/architecture.json": "{oops"})
        status, _, body = self.get("/rules?path={0}".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn("is invalid, so a draft from the code is shown", body)
        self.assertIn('value="presentation"', body)


if __name__ == "__main__":
    unittest.main()


class ProjectPageTests(WebTestCase):
    def test_status_comes_first_with_fix_instructions(self):
        self.post("/save-baseline", {"path": self.root})
        write_tree(self.root, ADMIN_SKIP)
        status, _, body = self.get("/dashboard?path={0}".format(self.root))
        self.assertEqual(status, 200)
        self.assertIn('data-status="fail"', body)
        self.assertIn("1 change breaks your architecture", body)
        self.assertLess(body.index('data-status="fail"'), body.index("data-finding"))
        self.assertLess(body.index("data-finding"), body.index("data-project-details"))
        for label in ("What happened", "Why it matters", "How to fix", "Open in editor", "Accept with reason"):
            self.assertIn(label, body)
        # /review is the same page.
        _, _, review = self.get("/review?path={0}".format(self.root))
        self.assertIn("1 change breaks your architecture", review)

    def test_clean_project_passes(self):
        self.post("/save-baseline", {"path": self.root})
        _, _, body = self.get("/dashboard?path={0}".format(self.root))
        self.assertIn('data-status="pass"', body)
        self.assertIn("Your code keeps the architecture", body)
        self.assertIn('data-layer="controllers"', body)

    def test_menu_has_four_items_and_explore_has_tabs(self):
        _, _, body = self.get("/dashboard?path={0}".format(self.root))
        nav = re.search(r'<div class="nav-links">(.*?)</div>', body, re.S).group(1)
        self.assertEqual(re.findall(r'>([A-Za-z]+)</a>', nav), ["Projects", "Review", "Rules", "Explore"])
        self.assertIn('class="nav-link is-active" aria-current="page">Review<', body)
        for page, tab in (("/explore", "Overview"), ("/graph", "Map"), ("/decisions", "Decisions"),
                          ("/evolution", "History"), ("/stability", "Stability")):
            status, _, body = self.get("{0}?path={1}".format(page, self.root))
            self.assertEqual(status, 200, page)
            self.assertIn('is-active" aria-current="page">{0}<'.format(tab), body, page)
            self.assertIn('class="nav-link is-active" aria-current="page">Explore<', body, page)
