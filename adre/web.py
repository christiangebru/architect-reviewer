import hmac
import json
import os
import re
import platform
import secrets
import shutil
import subprocess
from datetime import datetime, timezone
from html import escape
from urllib.parse import parse_qs, quote, unquote, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response

from adre.analyzers.architecture import (
    analyze_project_architecture,
    count_severities,
)
from adre.core.baseline import (
    load_architecture_baseline,
    resolve_baseline_path,
    save_architecture_baseline,
)
from adre.core.accepted import accepted_rel_path, add_accepted_entry, suggested_entry
from adre.core.declared import (
    declared_path,
    declared_rel_path,
    draft_declared,
    parse_declared,
    preview_declared,
    save_declared,
)
from adre.core.git_intelligence import run_git, run_git_command
from adre.core.setup import WORKFLOW_REL_PATH, git_root, workflow_path, workflow_yaml, write_workflow
from adre.core.pr_comment import TITLES as FINDING_TITLES, fix_hint
from adre.graph_view import build_graph_view
from adre.paths import posix_path
from adre.snippets import changed_lines, highlight_line, language_for
from adre.core.pr_review import review_pull_request
from adre.core.review import review_working_tree
from adre.core.decision_engine import generate_architecture_decisions
from adre.core.evolution_intelligence import analyze_architecture_evolution
from adre.core.explainer import attach_explanation_context_to_decisions, generate_architecture_explanation
from adre.core.git_intelligence import extract_git_snapshots
from adre.core.project import analyze_project_drift, scan_project_structure
from adre.core.repositories import (
    allowed_source_roots,
    discover_local_projects,
    ensure_repository_context,
    get_pinned_repositories,
    get_recent_repositories,
    list_browsable_directories,
    normalize_local_path,
    register_github_repository,
    register_local_repository,
    repository_display_context,
    toggle_repository_pin,
)
from adre.core.stability_intelligence import analyze_architecture_stability
from adre.core.snapshots import (
    build_architecture_history,
    compare_snapshot_data,
    load_snapshot_file,
    save_architecture_snapshot,
)
from adre.graph.dependencies import build_dependency_graph
from adre.reports.architecture import build_architecture_report

app = FastAPI()

# --- Local-only security -----------------------------------------------------
#
# The web UI runs on the user's machine and can save files, clone
# repositories and launch the editor. Three layers keep other websites from
# driving it through the user's browser:
#   1. Host check: only localhost names are served, which defeats DNS
#      rebinding (a malicious domain re-pointed at 127.0.0.1).
#   2. Fetch metadata: requests a browser marks as cross-site are refused.
#   3. Every state-changing action is a POST that must carry a per-process
#      token embedded only in this app's own pages.

SESSION_TOKEN = secrets.token_urlsafe(32)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_FORM_BYTES = 64 * 1024


def allowed_hosts():
    hosts = set(LOCAL_HOSTS)
    for item in os.environ.get("ADRE_WEB_ALLOWED_HOSTS", "").split(","):
        item = item.strip().lower()
        if item:
            hosts.add(item)
    return hosts


def _hostname(value):
    value = (value or "").strip().lower()
    if not value:
        return ""
    if value.startswith("["):  # [::1]:8000
        return value[1:].split("]", 1)[0]
    if value.count(":") == 1:
        return value.split(":", 1)[0]
    return value


def request_is_allowed(method, headers):
    """Return None if the request may proceed, otherwise a reason string."""
    if _hostname(headers.get("host")) not in allowed_hosts():
        return "Unexpected Host header. The ADRE web UI only answers on localhost."
    site = (headers.get("sec-fetch-site") or "").lower()
    if site and site not in {"same-origin", "none"}:
        return "Cross-site requests to the ADRE web UI are not allowed."
    if method not in {"GET", "HEAD", "OPTIONS"}:
        origin = headers.get("origin")
        if origin and origin != "null" and _hostname(urlsplit(origin).netloc) not in allowed_hosts():
            return "Cross-origin form submissions are not allowed."
    return None


@app.middleware("http")
async def local_only_guard(request: Request, call_next):
    reason = request_is_allowed(request.method, request.headers)
    if reason:
        return PlainTextResponse(reason, status_code=403)
    return await call_next(request)


async def read_form(request: Request):
    """Parse a urlencoded POST body and verify the session token.

    Returns (fields, error_response). Parsed without python-multipart so the
    web extra needs no further dependencies.
    """
    body = await request.body()
    if len(body) > MAX_FORM_BYTES:
        return None, PlainTextResponse("Form too large.", status_code=413)
    parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    fields = {key: values[-1] for key, values in parsed.items()}
    token = fields.get("csrf_token") or request.headers.get("x-adre-token") or ""
    if not hmac.compare_digest(token, SESSION_TOKEN):
        return None, PlainTextResponse(
            "Missing or invalid form token. Reload the page and try again.", status_code=403
        )
    return fields, None


def csrf_input():
    return '<input type="hidden" name="csrf_token" value="{0}">'.format(escape(SESSION_TOKEN, quote=True))


def post_button(action, fields, label, button_class, form_class="contents", confirm=None):
    """A button that submits a token-protected POST form (replaces GET links)."""
    hidden = "".join(
        '<input type="hidden" name="{0}" value="{1}">'.format(escape(str(name), quote=True), escape(str(value), quote=True))
        for name, value in fields.items()
        if value is not None
    )
    onsubmit = ' onsubmit="return confirm({0})"'.format(escape(json.dumps(confirm), quote=True)) if confirm else ""
    return (
        '<form method="post" action="{action}" class="{form_class}"{onsubmit}>{csrf}{hidden}'
        '<button type="submit" class="{button_class}">{label}</button></form>'
    ).format(
        action=escape(action, quote=True),
        form_class=escape(form_class, quote=True),
        onsubmit=onsubmit,
        csrf=csrf_input(),
        hidden=hidden,
        button_class=escape(button_class, quote=True),
        label=label,
    )



SOURCE_ROOT = os.path.realpath(os.getcwd())
DEFAULT_EXAMPLE_PATH = os.path.join(SOURCE_ROOT, "examples", "test_project")
VSCODE_INSTALL_URL = "https://code.visualstudio.com/docs/setup/mac"


def resolve_repository_path(path):
    if not path:
        raise ValueError("Repository path is required.")
    return normalize_local_path(path)


def default_repository_path():
    recent = get_recent_repositories(limit=1)
    if recent:
        return recent[0]["path"]
    if os.path.isdir(DEFAULT_EXAMPLE_PATH):
        return DEFAULT_EXAMPLE_PATH
    return SOURCE_ROOT


def parse_select_query(select):
    if not select:
        return None
    parts = [part.strip() for part in select.replace(";", ",").split(",") if part.strip()]
    return parts or None


def vscode_cli_candidates():
    candidates = ["code"]
    if platform.system() == "Darwin":
        candidates.extend([
            "/usr/local/bin/code",
            "/opt/homebrew/bin/code",
            os.path.expanduser("~/bin/code"),
            "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
        ])
    elif platform.system() == "Windows":
        candidates.extend([
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Microsoft VS Code", "bin", "code.cmd"),
        ])
    return candidates


def vscode_cli_path():
    for candidate in vscode_cli_candidates():
        if os.path.isabs(candidate):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
            continue
        found = shutil.which(candidate)
        if found:
            return found
    return None


def open_in_vscode(file_path, line=1):
    target = f"{file_path}:{max(1, int(line or 1))}"
    cli = vscode_cli_path()
    if cli:
        subprocess.run([cli, "-g", target], check=True, capture_output=True, text=True)
        return "cli"

    if platform.system() == "Darwin":
        subprocess.run(
            ["open", "-a", "Visual Studio Code", "--args", "-g", target],
            check=True,
            capture_output=True,
            text=True,
        )
        return "app"

    raise FileNotFoundError("VS Code CLI unavailable")


def reveal_in_file_manager(file_path):
    absolute_path = os.path.realpath(file_path)
    system = platform.system()
    if system == "Darwin":
        subprocess.run(["open", "-R", absolute_path], check=True, capture_output=True, text=True)
        return "finder"
    if system == "Windows":
        # Explorer reports exit code 1 even when it opened the folder.
        subprocess.run(["explorer", "/select,", absolute_path], check=False, capture_output=True)
        return "explorer"
    parent = os.path.dirname(absolute_path)
    opener = shutil.which("xdg-open")
    if opener:
        subprocess.run([opener, parent], check=True, capture_output=True, text=True)
        return "file-manager"
    raise FileNotFoundError("No supported file manager command found.")


def safe_source_path(file_path):
    if not file_path:
        return None
    if os.path.isabs(file_path):
        candidate = file_path
    else:
        candidate = os.path.join(SOURCE_ROOT, file_path)
    absolute_path = os.path.realpath(candidate)
    source_roots = allowed_source_roots()
    if not any(absolute_path == root or absolute_path.startswith(root + os.sep) for root in source_roots):
        return None
    if not os.path.isfile(absolute_path):
        return None
    return absolute_path


def open_result_page(title, message, file_path=None, line=None, vscode_available=False, show_vscode_help=False):
    safe_line = max(1, int(line or 1))
    actions_html = ""
    install_help = ""
    if file_path:
        encoded_file = quote(file_path)
        finder_label = "Open in Finder" if platform.system() == "Darwin" else "Reveal in File Manager"
        retry_vscode_html = ""
        if not vscode_available:
            retry_vscode_html = post_button(
                "/open",
                {"path": file_path, "line": safe_line},
                "Retry VS Code",
                "glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200",
            )
        actions_html = f"""
        <div class="mt-5 flex flex-wrap gap-2">
            <button
                type="button"
                class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200"
                data-copy-path-button
                data-copy-path="{escape(file_path, quote=True)}"
            >
                Copy Path
            </button>
            {post_button("/open-folder", {"path": file_path}, escape(finder_label), "glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200")}
            {retry_vscode_html}
        </div>
        <div class="mt-4 glass rounded-xl px-4 py-3">
            <div class="text-xs uppercase tracking-wide text-slate-400">Source path</div>
            <div class="mt-2 break-all font-mono text-sm text-slate-200">{escape(file_path)}</div>
            <div class="mt-2 text-xs text-slate-400">Line {escape(str(safe_line))}</div>
        </div>
        """
        if show_vscode_help:
            install_help = f"""
            <div class="mt-4 glass rounded-xl px-4 py-3 text-sm leading-6 text-slate-400">
                Install the VS Code shell command from the Command Palette:
                <span class="font-mono text-slate-200">Shell Command: Install 'code' command in PATH</span>.
                <a href="{escape(VSCODE_INSTALL_URL)}" class="ml-1 text-slate-200 underline">VS Code setup guide</a>
            </div>
            """

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{escape(title)}</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(quote(default_repository_path()))}
        <main class="mx-auto max-w-3xl px-6 py-10">
            <section class="glass glass-card p-6">
                <p class="text-sm font-medium uppercase tracking-wide text-white/60">Source navigation</p>
                <h1 class="mt-2 text-3xl font-semibold tracking-tight text-white">{escape(title)}</h1>
                <p class="mt-4 text-sm leading-6 text-slate-400">{escape(message)}</p>
                {install_help}
                {actions_html}
                <button type="button" onclick="history.back()" class="glass-btn mt-5 rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                    Back
                </button>
            </section>
        </main>
        <script>
            document.querySelectorAll('[data-copy-path-button]').forEach((button) => {{
                button.addEventListener('click', async () => {{
                    const copyPath = button.dataset.copyPath;
                    const originalLabel = button.textContent;
                    try {{
                        await navigator.clipboard.writeText(copyPath);
                        button.textContent = 'Path Copied';
                    }} catch (error) {{
                        button.textContent = 'Copy Failed';
                    }}
                    window.setTimeout(() => {{ button.textContent = originalLabel; }}, 1400);
                }});
            }});
        </script>
    </body>
    </html>
    """


def liquid_glass_styles():
    return """
    <style>
        :root {
            --bg: #16181c;
            --panel: rgba(255,255,255,0.05);
            --panel-hover: rgba(255,255,255,0.08);
            --border: rgba(255,255,255,0.10);
            --text: #e5e7eb;
            --app-bg: var(--bg);
            --glass-border: rgba(255,255,255,0.12);
            --glass-border-strong: rgba(255,255,255,0.18);
            --glass-top: rgba(255,255,255,0.08);
            --glass-bottom: rgba(255,255,255,0.03);
        }
        body {
            background: var(--bg);
            color: var(--text);
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        }
        .app-bg {
            background:
                radial-gradient(circle at 20% 0%, rgba(255,255,255,0.055), transparent 32%),
                radial-gradient(circle at 90% 10%, rgba(255,255,255,0.035), transparent 28%),
                radial-gradient(rgba(255,255,255,0.04) 1px, transparent 1px),
                var(--app-bg);
            background-size: auto, auto, 22px 22px, auto;
        }
        .glass {
            position: relative;
            border: 1px solid rgba(255,255,255,0.10);
            background: linear-gradient(180deg, rgba(255,255,255,0.06), rgba(255,255,255,0.03));
            box-shadow:
                0 8px 24px rgba(0,0,0,0.35),
                inset 0 1px 0 rgba(255,255,255,0.06);
            backdrop-filter: blur(18px) saturate(140%);
            -webkit-backdrop-filter: blur(18px) saturate(140%);
        }
        .glass-card {
            width: 100%;
            border-radius: 16px;
            overflow: hidden;
            color: #e5e7eb;
            transition: border-color 180ms ease, background 180ms ease, box-shadow 180ms ease;
        }
        .glass-card:hover {
            border-color: rgba(255,255,255,0.14);
            background: linear-gradient(180deg, rgba(255,255,255,0.07), rgba(255,255,255,0.035));
            box-shadow:
                0 10px 26px rgba(0,0,0,0.36),
                inset 0 1px 0 rgba(255,255,255,0.07);
        }
        .glass-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            border: 1px solid rgba(255,255,255,0.11);
            background: linear-gradient(180deg, rgba(255,255,255,0.08), rgba(255,255,255,0.035));
            box-shadow:
                inset 0 1px 0 rgba(255,255,255,0.06),
                0 6px 18px rgba(0,0,0,0.20);
            backdrop-filter: blur(16px) saturate(135%);
            -webkit-backdrop-filter: blur(16px) saturate(135%);
            transition: transform 170ms ease, border-color 170ms ease, background 170ms ease;
            cursor: pointer;
            white-space: nowrap;
        }
        .glass-btn:hover {
            transform: translateY(-1px) scale(1.02);
            border-color: rgba(255,255,255,0.20);
            background: linear-gradient(180deg, rgba(255,255,255,0.10), rgba(255,255,255,0.045));
        }
        .glass-btn:active {
            transform: scale(0.98);
        }
        .glass-nav {
            border-bottom: 1px solid rgba(255,255,255,0.09);
            background: linear-gradient(180deg, rgba(255,255,255,0.055), rgba(255,255,255,0.02));
            backdrop-filter: blur(26px) saturate(170%);
            -webkit-backdrop-filter: blur(26px) saturate(170%);
            box-shadow: inset 0 1px 0 rgba(255,255,255,0.07), 0 14px 40px rgba(0,0,0,0.24);
        }
        .issue-card {
            border-left: 1px solid rgba(255,255,255,0.16);
        }
        .severity-badge {
            display: inline-flex;
            align-items: center;
            border-radius: 999px;
            border: 1px solid rgba(255,255,255,0.12);
            padding: 4px 10px;
            font-size: 0.72rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }
        .severity-critical {
            color: #fecaca;
            background: rgba(127,29,29,0.24);
            border-color: rgba(248,113,113,0.24);
        }
        .severity-high {
            color: #fed7aa;
            background: rgba(124,45,18,0.22);
            border-color: rgba(251,146,60,0.24);
        }
        .severity-medium {
            color: #fde68a;
            background: rgba(113,63,18,0.20);
            border-color: rgba(245,158,11,0.22);
        }
        .severity-low {
            color: #cbd5e1;
            background: rgba(51,65,85,0.28);
            border-color: rgba(148,163,184,0.20);
        }
        .source-btn {
            border-color: rgba(148,163,184,0.26);
            background: linear-gradient(180deg, rgba(226,232,240,0.18), rgba(148,163,184,0.08));
            color: #f8fafc;
        }
        .code-preview {
            display: grid;
            grid-template-rows: 0fr;
            opacity: 0;
            transition: grid-template-rows 180ms ease, opacity 180ms ease, margin-top 180ms ease;
            margin-top: 0;
        }
        .code-preview.is-open {
            grid-template-rows: 1fr;
            opacity: 1;
            margin-top: 16px;
        }
        .code-preview-inner {
            min-height: 0;
            overflow: hidden;
        }
        .snippet { border-radius: 14px; border: 1px solid rgba(255,255,255,0.09); background: rgba(10,12,15,0.58); overflow: hidden; }
        .snippet-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
            padding: 8px 14px; font-size: 12px; color: rgb(203,213,225); border-bottom: 1px solid rgba(255,255,255,0.07); background: rgba(255,255,255,0.03); }
        .snippet-tags { display: flex; flex-wrap: wrap; gap: 6px; }
        .snippet-tag { border-radius: 999px; border: 1px solid rgba(255,255,255,0.12); padding: 1px 8px; font-size: 11px; color: rgb(148,163,184); }
        .code-block {
            color: #d1d5db;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
            font-size: 12.5px;
            line-height: 1.7;
            overflow-x: auto;
            padding: 8px 0;
        }
        .code-line {
            display: grid;
            grid-template-columns: 1.4rem 3rem minmax(0, 1fr);
            gap: 0.75rem;
            padding: 0 14px 0 6px;
            white-space: pre;
            min-width: max-content;
        }
        .code-text { min-width: 0; }
        .code-gutter { color: rgb(110,231,183); text-align: center; user-select: none; font-weight: 700; }
        .code-line-number {
            color: rgba(148,163,184,0.75);
            text-align: right;
            user-select: none;
        }
        .code-line.is-added { background: rgba(16,185,129,0.08); }
        .code-line.is-highlighted {
            background: rgba(244,63,94,0.16);
            box-shadow: inset 3px 0 0 rgba(251,113,133,0.85);
        }
        .code-note { padding: 2px 14px 6px 5.6rem; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 12px; color: rgb(253,164,175); white-space: normal; }
        .code-more { padding: 6px 14px 8px; font-size: 11.5px; color: rgb(148,163,184); border-top: 1px solid rgba(255,255,255,0.06); }
        .tok-keyword { color: #c4b5fd; }
        .tok-string { color: #86efac; }
        .tok-comment { color: #64748b; font-style: italic; }
        .tok-number { color: #fcd34d; }
        .code-empty {
            border-radius: 14px;
            border: 1px solid rgba(255,255,255,0.09);
            background: rgba(10,12,15,0.40);
            padding: 14px;
            color: #94a3b8;
            font-size: 0.86rem;
        }
        .canvas-bg {
            background:
                radial-gradient(circle at 20% 0%, rgba(255,255,255,0.045), transparent 32%),
                radial-gradient(circle at 90% 10%, rgba(255,255,255,0.035), transparent 28%),
                radial-gradient(rgba(255,255,255,0.05) 1px, transparent 1px),
                var(--app-bg);
            background-size: auto, auto, 22px 22px, auto;
        }
        .liquid-action {
            position: relative;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-height: 48px;
            min-width: 152px;
            overflow: hidden;
            isolation: isolate;
            padding: 13px 26px;
            border-radius: 28px;
            border: 1px solid rgba(255,255,255,0.24);
            color: #0f172a;
            font-weight: 700;
            letter-spacing: 0;
            box-shadow:
                0 18px 42px rgba(0,0,0,0.38),
                0 1px 0 rgba(255,255,255,0.18),
                inset 0 1px 0 rgba(255,255,255,0.42);
            transform: translateZ(0);
            transition: transform 180ms ease, border-color 180ms ease, box-shadow 180ms ease;
            cursor: pointer;
            white-space: nowrap;
        }
        .liquid-action::before {
            content: "";
            position: absolute;
            inset: 1px;
            z-index: 4;
            border-radius: inherit;
            background:
                linear-gradient(180deg, rgba(255,255,255,0.62), rgba(255,255,255,0.08) 38%, rgba(255,255,255,0.0) 64%),
                radial-gradient(circle at 26% 20%, rgba(255,255,255,0.72), transparent 20%);
            opacity: 0.72;
            mix-blend-mode: screen;
            pointer-events: none;
            transition: opacity 180ms ease, transform 180ms ease;
        }
        .liquid-action::after {
            content: "";
            position: absolute;
            inset: 0;
            z-index: 5;
            border-radius: inherit;
            background:
                radial-gradient(ellipse at 50% 0%, rgba(255,255,255,0.85), transparent 45%),
                linear-gradient(180deg, rgba(255,255,255,0.16), rgba(255,255,255,0.0));
            opacity: 0.34;
            pointer-events: none;
        }
        .liquid-action:hover {
            transform: translateY(-2px) scale(1.025);
            border-color: rgba(255,255,255,0.34);
            box-shadow:
                0 22px 48px rgba(0,0,0,0.42),
                0 1px 0 rgba(255,255,255,0.20),
                inset 0 1px 0 rgba(255,255,255,0.48);
        }
        .liquid-action:hover::before {
            opacity: 0.88;
            transform: translateY(-1px);
        }
        .liquid-action:active {
            transform: scale(0.975);
        }
        .liquid-action:active .liquid-depth {
            filter: saturate(1.04) brightness(0.98);
        }
        .liquid-depth,
        .liquid-layer,
        .liquid-shine,
        .liquid-shadow,
        .text-overlay {
            position: absolute;
            inset: 0;
            border-radius: inherit;
        }
        .liquid-depth {
            z-index: 1;
            overflow: hidden;
            background:
                radial-gradient(circle at 22% 20%, rgba(255,255,255,0.95), transparent 26%),
                linear-gradient(120deg, rgba(255,255,255,0.95), rgba(180,200,255,0.95));
        }
        .liquid-layer {
            z-index: 1;
            inset: -42%;
            background:
                conic-gradient(
                    from 0deg,
                    rgba(255,255,255,0.95),
                    rgba(180,200,255,0.95),
                    rgba(226,232,240,0.92),
                    rgba(255,255,255,0.95),
                    rgba(180,200,255,0.95)
                );
            filter: blur(9px) saturate(145%);
            mix-blend-mode: soft-light;
            animation: liquidRotate 7.5s linear infinite;
            opacity: 0.92;
        }
        .liquid-layer.layer-b {
            inset: -54%;
            animation-duration: 11s;
            animation-direction: reverse;
            opacity: 0.58;
            filter: blur(14px) saturate(155%);
            transform-origin: 46% 52%;
        }
        .liquid-layer.layer-c {
            inset: -30%;
            animation-duration: 5.8s;
            opacity: 0.38;
            filter: blur(20px);
            mix-blend-mode: overlay;
        }
        .liquid-shine {
            z-index: 3;
            background:
                radial-gradient(circle at 18% 18%, rgba(255,255,255,0.92), transparent 19%),
                linear-gradient(105deg, rgba(255,255,255,0.62), rgba(255,255,255,0.10) 36%, rgba(255,255,255,0.0) 62%);
            opacity: 0.58;
            transform: translateX(-10%);
            animation: liquidHighlight 4.8s ease-in-out infinite;
            mix-blend-mode: screen;
        }
        .liquid-shadow {
            z-index: 2;
            background:
                radial-gradient(circle at 72% 78%, rgba(15,23,42,0.22), transparent 32%),
                linear-gradient(180deg, rgba(255,255,255,0.18), rgba(15,23,42,0.10));
            mix-blend-mode: multiply;
            opacity: 0.45;
        }
        .text-overlay {
            z-index: 6;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 0 24px;
            color: rgba(15,23,42,0.92);
            text-shadow: 0 1px 0 rgba(255,255,255,0.46);
            transition: color 180ms ease, transform 180ms ease, text-shadow 180ms ease;
        }
        .liquid-action:hover .text-overlay {
            color: rgba(2,6,23,0.96);
            transform: translateY(-1px);
            text-shadow: 0 1px 0 rgba(255,255,255,0.62);
        }
        .liquid-action:active .text-overlay {
            transform: translateY(1px);
        }
        @keyframes liquidRotate {
            from { transform: rotate(0deg) scale(1.02); }
            to { transform: rotate(360deg) scale(1.02); }
        }
        @keyframes liquidHighlight {
            0%, 100% { transform: translateX(-12%) translateY(-2%); opacity: 0.50; }
            50% { transform: translateX(10%) translateY(3%); opacity: 0.74; }
        }
        @media (prefers-reduced-motion: reduce) {
            .liquid-layer,
            .liquid-shine {
                animation: none;
            }
        }

        /* Navigation */
        .nav-project { display: inline-flex; min-width: 0; max-width: 46vw; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
            border: 1px solid rgba(255,255,255,0.10); border-radius: 999px; padding: 4px 12px; font-size: 12px; background: rgba(255,255,255,0.04); }
        .nav-links { display: flex; gap: 4px; overflow-x: auto; scrollbar-width: none; }
        .nav-link { white-space: nowrap; border-radius: 10px; padding: 7px 12px; font-size: 14px; color: rgb(203,213,225); transition: background .15s, color .15s; }
        .nav-link:hover { background: rgba(255,255,255,0.07); color: white; }
        .nav-link.is-active { background: rgba(255,255,255,0.12); color: white; font-weight: 600; }
        .explore-tabs { display: flex; gap: 4px; overflow-x: auto; scrollbar-width: none; border-bottom: 1px solid rgba(255,255,255,0.10); }
        .explore-tab { white-space: nowrap; padding: 8px 14px; font-size: 14px; color: rgb(148,163,184); border-bottom: 2px solid transparent; margin-bottom: -1px; }
        .explore-tab:hover { color: white; }
        .explore-tab.is-active { color: white; border-bottom-color: rgb(125,211,252); font-weight: 600; }

        /* Project page */
        .status-hero { display: flex; gap: 18px; align-items: flex-start; border-radius: 20px; padding: 22px 24px;
            border: 1px solid rgba(255,255,255,0.12); background: rgba(255,255,255,0.04); }
        .status-icon { flex: none; display: flex; align-items: center; justify-content: center; width: 48px; height: 48px;
            border-radius: 999px; font-size: 24px; font-weight: 700; }
        .status-pass { border-color: rgba(52,211,153,0.35); background: linear-gradient(135deg, rgba(16,185,129,0.14), rgba(255,255,255,0.03)); }
        .status-pass .status-icon { background: rgba(16,185,129,0.22); color: rgb(167,243,208); }
        .status-fail { border-color: rgba(251,113,133,0.40); background: linear-gradient(135deg, rgba(244,63,94,0.15), rgba(255,255,255,0.03)); }
        .status-fail .status-icon { background: rgba(244,63,94,0.22); color: rgb(254,205,211); }
        .status-warn, .status-error { border-color: rgba(251,191,36,0.35); background: linear-gradient(135deg, rgba(245,158,11,0.13), rgba(255,255,255,0.03)); }
        .status-warn .status-icon, .status-error .status-icon { background: rgba(245,158,11,0.22); color: rgb(253,230,138); }
        .status-setup { border-color: rgba(125,211,252,0.35); background: linear-gradient(135deg, rgba(14,165,233,0.13), rgba(255,255,255,0.03)); }
        .status-setup .status-icon { background: rgba(14,165,233,0.22); color: rgb(186,230,253); }
        @media (max-width: 640px) { .status-hero { padding: 18px; gap: 14px; } .status-icon { width: 38px; height: 38px; font-size: 19px; } }

        .setup-bar { margin-top: 24px; border-radius: 16px; padding: 14px 18px; border: 1px solid rgba(125,211,252,0.25); background: rgba(14,165,233,0.07); }

        .finding-card { border-radius: 18px; padding: 20px; background: rgba(255,255,255,0.045); border: 1px solid rgba(255,255,255,0.10); border-left-width: 4px; }
        .severity-edge-critical { border-left-color: rgb(248,113,113); }
        .severity-edge-high { border-left-color: rgb(251,146,60); }
        .severity-edge-medium { border-left-color: rgb(251,191,36); }
        .severity-edge-low { border-left-color: rgb(148,163,184); }
        .finding-row { display: grid; grid-template-columns: 130px 1fr; gap: 12px; }
        .finding-row dt { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: rgb(148,163,184); padding-top: 3px; }
        .finding-row dd { font-size: 14px; line-height: 1.6; color: rgb(226,232,240); }
        .finding-row code, .status-hero code { font-size: 12.5px; background: rgba(255,255,255,0.08); border-radius: 6px; padding: 1px 5px; }
        @media (max-width: 640px) { .finding-row { grid-template-columns: 1fr; gap: 2px; } }

        .layer-stack { display: flex; flex-direction: column; align-items: stretch; max-width: 420px; }
        .layer-block { border-radius: 12px; padding: 10px 14px; text-align: center; font-weight: 600; color: rgb(226,232,240);
            background: rgba(125,211,252,0.08); border: 1px solid rgba(125,211,252,0.25); }
        .layer-block.layer-involved { background: rgba(244,63,94,0.12); border-color: rgba(251,113,133,0.55); color: rgb(254,205,211); }
        .layer-arrow { text-align: center; color: rgb(100,116,139); font-size: 14px; line-height: 20px; }
        .project-details > summary { list-style: none; }
        .project-details > summary::-webkit-details-marker { display: none; }

        /* Dependency map */
        .map-muted, .map-path { color: rgb(148,163,184); font-size: 12px; }
        .map-path { display: block; overflow-wrap: anywhere; }
        .map-lead { margin-top: 4px; font-size: 13px; color: rgb(148,163,184); }
        .map-empty { padding: 8px 2px; font-size: 13px; color: rgb(148,163,184); }
        .map-find { position: relative; width: min(280px, 100%); }
        .map-search { width: 100%; border-radius: 10px; padding: 8px 12px; font-size: 14px; color: #e2e8f0; background: rgba(0,0,0,0.3); border: 1px solid rgba(255,255,255,0.16); }
        .map-results { position: absolute; right: 0; top: calc(100% + 6px); z-index: 20; width: min(380px, 90vw); padding: 6px; border-radius: 12px;
            background: #1c2129; border: 1px solid rgba(255,255,255,0.16); box-shadow: 0 16px 40px rgba(0,0,0,0.5); }
        .map-result { display: block; padding: 7px 10px; border-radius: 8px; }
        .map-result:hover, .map-result:focus-visible { background: rgba(255,255,255,0.08); }
        .map-crumbs { display: flex; flex-wrap: wrap; gap: 4px 8px; align-items: center; margin-bottom: 14px; font-size: 14px; color: white; }
        .map-crumbs a { color: #bae6fd; }
        .map-crumbs a:hover, .map-file:hover { text-decoration: underline; }
        .map-crumbs span, .map-crumbs a { overflow-wrap: anywhere; }
        .map-good { margin-bottom: 14px; font-size: 14px; color: #a7f3d0; }
        .map-problems, .map-card { min-width: 0; padding: 16px 18px; border-radius: 16px; background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.10); }
        .map-problems { margin-bottom: 18px; border-color: rgba(251,146,60,0.45); }
        .map-problem-part + .map-problem-part { margin-top: 12px; }
        .map-problem-part summary { cursor: pointer; font-size: 16px; font-weight: 600; color: white; }
        .map-card h2 { font-size: 16px; font-weight: 600; color: white; overflow-wrap: anywhere; }
        .map-caption { min-height: 42px; font-size: 13px; color: rgb(203,213,225); }
        .map-canvas { position: relative; display: flex; flex-direction: column; gap: 46px; padding: 6px 0 24px; }
        .map-arrows { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; }
        .map-boxes { display: flex; flex-wrap: wrap; justify-content: center; gap: 28px 40px; pointer-events: none; }
        .map-box { position: relative; z-index: 1; pointer-events: auto; display: flex; flex-direction: column; gap: 2px; width: 210px; padding: 12px 16px; text-align: center;
            border-radius: 14px; background: #27303d; border: 1px solid rgba(148,163,184,0.4); transition: border-color .12s, opacity .12s; }
        .map-box:hover, .map-box:focus-visible { border-color: #7dd3fc; outline: none; box-shadow: 0 0 0 2px rgba(125,211,252,0.35); }
        .map-box.is-alone { border-style: dashed; }
        .map-box.is-off { opacity: 0.3; }
        .map-box-name { font-size: 15px; font-weight: 600; color: white; overflow-wrap: anywhere; }
        .map-line { fill: none; stroke: #94a3b8; stroke-width: 1.5; opacity: 0.6; }
        .map-hit { fill: none; stroke: transparent; stroke-width: 14; pointer-events: stroke; cursor: pointer; }
        .map-number { display: none; font-size: 12px; font-weight: 600; text-anchor: middle; fill: white; stroke: #1b1e23; stroke-width: 5px; paint-order: stroke; pointer-events: none; }
        .map-arrow.is-extra:not(.is-on) { display: none; }
        .has-focus .map-arrow:not(.is-on) { opacity: 0.12; }
        .map-arrow.is-on .map-line, .map-arrow:hover .map-line { stroke-width: 2.5; opacity: 1; }
        .map-arrow.is-on .map-number, .map-arrow:hover .map-number, .map-arrow.is-bad .map-number { display: block; }
        .map-arrow.is-bad .map-line { stroke-width: 2.5; opacity: 1; stroke: #fb923c; }
        .map-arrow.is-drift .map-line { stroke: #fb7185; } .map-arrow.is-cycle .map-line { stroke: #fbbf24; }
        .map-columns { display: grid; grid-template-columns: minmax(0,1fr) minmax(0,0.8fr) minmax(0,1fr); gap: 18px; align-items: start; }
        .map-this { border-color: rgba(125,211,252,0.5); background: rgba(125,211,252,0.07); }
        .map-open { margin-top: 14px; border-radius: 10px; padding: 7px 14px; font-size: 14px; font-weight: 600; }
        .map-list { margin-top: 10px; display: grid; gap: 6px; }
        .map-row { min-width: 0; padding: 8px 12px; border-radius: 10px; background: rgba(255,255,255,0.04); border: 1px solid transparent; }
        .map-row.is-drift { border-color: rgba(251,113,133,0.5); } .map-row.is-violation, .map-row.is-upward { border-color: rgba(251,146,60,0.45); } .map-row.is-cycle { border-color: rgba(251,191,36,0.4); }
        .map-row-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
        .map-row-name { flex: 1; min-width: 0; font-size: 14px; overflow-wrap: anywhere; }
        .map-file { color: #bae6fd; font-weight: 500; }
        .map-file-link { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; }
        .map-code-button, .map-more { flex: none; font-size: 12px; color: rgb(203,213,225); text-decoration: underline; text-underline-offset: 3px; }
        .map-code-button:hover, .map-more:hover { color: white; }
        .map-more { margin-top: 10px; }
        .map-code { margin-top: 8px; }
        .map-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }
        .map-chip { border-radius: 999px; padding: 1px 8px; font-size: 11px; color: rgb(203,213,225); border: 1px solid rgba(255,255,255,0.2); }
        .map-chip.is-drift { color: #fecdd3; border-color: #fb7185; } .map-chip.is-violation, .map-chip.is-upward { color: #fed7aa; border-color: #fb923c; } .map-chip.is-cycle { color: #fde68a; border-color: #fbbf24; }
        .map-problem-text { margin-top: 4px; font-size: 13px; line-height: 1.5; color: rgb(203,213,225); }
        .map-finding { margin-top: 12px; padding: 8px 10px; border-radius: 10px; font-size: 13px; line-height: 1.5; border: 1px solid rgba(251,146,60,0.45); overflow-wrap: anywhere; }
        .map-finding.is-drift { border-color: rgba(251,113,133,0.6); }
        .map-switch { display: inline-flex; gap: 2px; margin-bottom: 16px; padding: 3px; border-radius: 11px; background: rgba(0,0,0,0.28); border: 1px solid rgba(255,255,255,0.12); }
        .map-switch a { padding: 5px 16px; border-radius: 8px; font-size: 14px; font-weight: 500; color: rgb(203,213,225); }
        .map-switch a:hover { color: white; }
        .map-switch a.is-active { color: white; background: rgba(255,255,255,0.14); }
        /* All files at once */
        .all-frame { border-radius: 16px; overflow: hidden; background: rgba(0,0,0,0.18); border: 1px solid rgba(255,255,255,0.10); }
        .all-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 18px; padding: 9px 14px; font-size: 13px; color: rgb(203,213,225); border-bottom: 1px solid rgba(255,255,255,0.10); }
        .all-bar label { display: inline-flex; align-items: center; gap: 7px; cursor: pointer; }
        .all-bar label:has(:disabled) { opacity: 0.55; cursor: default; }
        .all-key { display: inline-flex; align-items: center; gap: 7px; font-size: 12px; color: #fb923c; }
        .all-key i { width: 18px; border-top: 3px solid currentColor; }
        .all-key.is-drift { color: #fb7185; } .all-key.is-cycle { color: #fbbf24; }
        .all-key.is-file i { width: 16px; height: 11px; border: 2px solid currentColor; border-radius: 3px; }
        .all-tools { display: flex; gap: 6px; margin-left: auto; }
        .all-tool { min-width: 32px; padding: 3px 10px; border-radius: 8px; color: white; background: rgba(255,255,255,0.08); border: 1px solid rgba(255,255,255,0.14); }
        .all-tool:hover { background: rgba(255,255,255,0.16); }
        .all-stage { position: relative; }
        .all-svg { display: block; width: 100%; height: max(440px, calc(100vh - 330px)); cursor: grab; touch-action: none; user-select: none; -webkit-user-select: none; }
        .all-svg.is-moving { cursor: grabbing; }
        .all-box rect { fill: rgba(148,163,184,0.05); stroke: rgba(148,163,184,0.28); }
        .all-box text { fill: rgb(203,213,225); font-size: 18px; font-weight: 600; }
        .all-node rect { fill: #27303d; stroke: rgba(148,163,184,0.45); }
        .all-node text { fill: #e2e8f0; font-size: 12px; text-anchor: middle; }
        .all-node:focus { outline: none; }
        .all-node:hover rect, .all-node:focus-visible rect, .all-node.is-chosen rect { stroke: #7dd3fc; stroke-width: 2.5; }
        .all-node.is-violation rect, .all-node.is-upward rect { stroke: #fb923c; stroke-width: 2; }
        .all-node.is-drift rect { stroke: #fb7185; stroke-width: 2; } .all-node.is-cycle rect { stroke: #fbbf24; stroke-width: 2; }
        .all-line { fill: none; stroke: #94a3b8; stroke-width: 1.2; opacity: 0.32; }
        .all-hit { fill: none; stroke: transparent; stroke-width: 10; pointer-events: stroke; cursor: pointer; }
        .all-edge.is-soft .all-line { stroke-dasharray: 5 4; }
        .all-edge.is-bad .all-line { stroke: #fb923c; stroke-width: 2.6; opacity: 1; }
        .all-edge.is-drift .all-line { stroke: #fb7185; } .all-edge.is-cycle .all-line { stroke: #fbbf24; }
        .all-edge:hover .all-line, .all-edge.is-on .all-line { stroke-width: 2.6; opacity: 1; }
        .has-focus .all-edge:not(.is-on) .all-line { opacity: 0.05; }
        .has-focus .all-edge:not(.is-on) .all-hit { pointer-events: none; }
        .has-focus .all-node:not(.is-on) { opacity: 0.25; }
        .all-svg .is-hidden { display: none; }
        .all-svg.is-filtered .all-box { opacity: 0.35; }
        .all-panel { position: absolute; top: 12px; right: 12px; width: min(340px, calc(100% - 24px)); max-height: calc(100% - 24px); overflow: auto; padding: 16px;
            border-radius: 14px; background: #1c2129; border: 1px solid rgba(255,255,255,0.16); box-shadow: 0 16px 40px rgba(0,0,0,0.45); }
        .all-panel[hidden] { display: none; }
        .all-panel h2 { padding-right: 24px; font-size: 16px; font-weight: 600; color: white; overflow-wrap: anywhere; }
        .all-panel h3 { margin-top: 18px; font-size: 14px; font-weight: 600; color: white; }
        .all-close { position: absolute; top: 8px; right: 14px; font-size: 22px; color: rgb(148,163,184); }
        .all-close:hover { color: white; }
        .all-actions { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 14px; font-size: 13px; }
        @media (max-width: 700px) { .all-panel { position: relative; top: 0; right: 0; width: auto; max-height: none; border-radius: 0; border-width: 1px 0 0; box-shadow: none; } .all-svg { height: 420px; } }
        @media (max-width: 860px) { .map-columns { grid-template-columns: minmax(0,1fr); } .map-this { order: -1; } }
        @media (max-width: 560px) { .map-box { width: 138px; padding: 10px; } .map-boxes { gap: 22px 16px; } .map-box-name { font-size: 13px; } }
    </style>
    """


def landing_visual_styles():
    return """
    <style>
        .hero-visual {
            min-height: 520px;
            perspective: 1200px;
        }
        .local-folder-entry {
            min-height: 260px;
            border-radius: 16px;
            transition: border-color 180ms ease, background 180ms ease, box-shadow 180ms ease;
        }
        .local-folder-entry:hover {
            border-color: rgba(245, 158, 11, 0.24);
            background:
                radial-gradient(circle at 50% 26%, rgba(245,158,11,0.08), transparent 38%),
                linear-gradient(180deg, rgba(255,255,255,0.07), rgba(255,255,255,0.035));
            box-shadow:
                0 14px 32px rgba(0,0,0,0.38),
                0 0 34px rgba(245,158,11,0.08),
                inset 0 1px 0 rgba(255,255,255,0.07);
        }
        .file {
            transition: transform 220ms ease;
        }
        .local-folder-entry:hover .file,
        .file:focus-visible {
            transform: translateY(-4px) rotateX(5deg);
            outline: none;
        }
        .work-5,
        .work-4,
        .work-3,
        .work-2,
        .work-1 {
            transition: transform 260ms ease, filter 260ms ease, opacity 260ms ease;
            box-shadow: 0 18px 28px rgba(0,0,0,0.22);
        }
        .work-5::before {
            content: "";
            position: absolute;
            left: 0;
            top: -18px;
            width: 96px;
            height: 34px;
            border-radius: 16px 16px 0 0;
            background: rgb(217 119 6);
        }
        .local-folder-entry:hover .work-5 {
            transform: rotateX(-15deg);
            filter: brightness(1.05);
        }
        .local-folder-entry:hover .work-4 {
            transform: translateY(-8px) rotateX(-18deg);
        }
        .local-folder-entry:hover .work-3 {
            transform: translateY(-14px) rotateX(-22deg);
        }
        .local-folder-entry:hover .work-2 {
            transform: translateY(-20px) rotateX(-26deg);
        }
        .local-folder-entry:hover .work-1 {
            transform: translateY(2px) rotateX(-8deg);
            filter: brightness(1.04);
        }
        .architecture-orbit {
            position: relative;
            height: 520px;
            transform-style: preserve-3d;
            animation: architectureOrbit 28s linear infinite;
        }
        .architecture-node {
            position: absolute;
            left: 50%;
            top: 50%;
            width: 168px;
            min-height: 88px;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 18px;
            border-radius: 16px;
            border: 1px solid rgba(255,255,255,0.15);
            background:
                linear-gradient(180deg, rgba(255,255,255,0.12), rgba(255,255,255,0.035)),
                radial-gradient(circle at 24% 18%, rgba(255,255,255,0.18), transparent 34%);
            box-shadow:
                0 24px 54px rgba(0,0,0,0.34),
                inset 0 1px 0 rgba(255,255,255,0.10);
            backdrop-filter: blur(20px) saturate(155%);
            -webkit-backdrop-filter: blur(20px) saturate(155%);
            color: rgba(229,231,235,0.92);
            font-size: 0.88rem;
            font-weight: 650;
            text-align: center;
            line-height: 1.35;
            letter-spacing: 0;
            transform-style: preserve-3d;
        }
        .architecture-node::before {
            content: "";
            position: absolute;
            inset: 0;
            border-radius: inherit;
            background: linear-gradient(135deg, rgba(255,255,255,0.16), rgba(170,190,220,0.07), rgba(120,140,170,0.05));
            opacity: 0.8;
            pointer-events: none;
        }
        .architecture-node span {
            position: relative;
            z-index: 1;
        }
        .architecture-core {
            position: absolute;
            left: 50%;
            top: 50%;
            width: 230px;
            min-height: 132px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            gap: 8px;
            padding: 22px;
            border-radius: 16px;
            border: 1px solid rgba(255,255,255,0.18);
            background:
                linear-gradient(180deg, rgba(255,255,255,0.14), rgba(255,255,255,0.04)),
                radial-gradient(circle at 50% 0%, rgba(210,220,235,0.16), transparent 58%);
            box-shadow:
                0 28px 64px rgba(0,0,0,0.42),
                inset 0 1px 0 rgba(255,255,255,0.13);
            backdrop-filter: blur(24px) saturate(165%);
            -webkit-backdrop-filter: blur(24px) saturate(165%);
            transform: translate3d(-50%, -50%, 90px);
            transform-style: preserve-3d;
        }
        .architecture-core .core-label {
            color: rgba(255,255,255,0.9);
            font-size: 0.78rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.08em;
        }
        .architecture-core .core-value {
            color: white;
            font-size: 1.55rem;
            font-weight: 720;
        }
        .architecture-node:nth-child(1) { transform: translate3d(-50%, -50%, 0) rotateY(0deg) translateZ(250px); }
        .architecture-node:nth-child(2) { transform: translate3d(-50%, -50%, 0) rotateY(40deg) translateZ(250px); }
        .architecture-node:nth-child(3) { transform: translate3d(-50%, -50%, 0) rotateY(80deg) translateZ(250px); }
        .architecture-node:nth-child(4) { transform: translate3d(-50%, -50%, 0) rotateY(120deg) translateZ(250px); }
        .architecture-node:nth-child(5) { transform: translate3d(-50%, -50%, 0) rotateY(160deg) translateZ(250px); }
        .architecture-node:nth-child(6) { transform: translate3d(-50%, -50%, 0) rotateY(200deg) translateZ(250px); }
        .architecture-node:nth-child(7) { transform: translate3d(-50%, -50%, 0) rotateY(240deg) translateZ(250px); }
        .architecture-node:nth-child(8) { transform: translate3d(-50%, -50%, 0) rotateY(280deg) translateZ(250px); }
        .architecture-node:nth-child(9) { transform: translate3d(-50%, -50%, 0) rotateY(320deg) translateZ(250px); }
        .architecture-rail {
            position: absolute;
            left: 50%;
            top: 50%;
            width: 440px;
            height: 440px;
            border-radius: 999px;
            border: 1px solid rgba(210,220,235,0.11);
            transform: translate(-50%, -50%) rotateX(72deg);
            box-shadow: inset 0 0 42px rgba(255,255,255,0.035);
        }
        @keyframes architectureOrbit {
            from { transform: rotateX(-8deg) rotateY(0deg); }
            to { transform: rotateX(-8deg) rotateY(360deg); }
        }
        @media (prefers-reduced-motion: reduce) {
            .architecture-orbit {
                animation: none;
            }
        }
    </style>
    """


def liquid_action_button(label, href=None, extra_class=""):
    safe_label = escape(label)
    content = f"""
        <span class="liquid-depth">
            <span class="liquid-layer layer-a"></span>
            <span class="liquid-layer layer-b"></span>
            <span class="liquid-layer layer-c"></span>
            <span class="liquid-shadow"></span>
            <span class="liquid-shine"></span>
        </span>
        <span class="text-overlay">{safe_label}</span>
    """
    class_name = f"liquid-action {extra_class}".strip()

    if href:
        return f'<a href="{escape(href, quote=True)}" class="{class_name}">{content}</a>'

    return f'<span class="{class_name}">{content}</span>'


def repository_context_chip(repo):
    if not repo:
        return ""
    checked = relative_time_label(repo.get("last_analyzed")) if repo.get("last_analyzed") else ""
    return (
        '<span class="nav-project" title="{path}"><span class="font-semibold text-slate-100">{name}</span>'
        '{checked}</span>'
    ).format(
        path=escape(repo.get("path", ""), quote=True),
        name=escape(repo.get("name", "Project")),
        checked='<span class="hidden text-slate-400 sm:inline"> · checked {0}</span>'.format(escape(checked.lower())) if checked else "",
    )


NAV_ITEMS = (
    ("projects", "Projects", "/"),
    ("review", "Review", "/dashboard?path={0}"),
    ("rules", "Rules", "/rules?path={0}"),
    ("explore", "Explore", "/explore?path={0}"),
)


def product_nav(encoded_path=None, repo=None, active=None):
    if not encoded_path:
        encoded_path = quote(default_repository_path())
    links = "".join(
        '<a href="{href}" class="nav-link{current}"{aria}>{label}</a>'.format(
            href=escape(template.format(encoded_path), quote=True),
            current=" is-active" if key == active else "",
            aria=' aria-current="page"' if key == active else "",
            label=label,
        )
        for key, label, template in NAV_ITEMS
    )
    return f"""
    <nav class="glass-nav">
        <div class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3 md:px-6">
            <div class="flex min-w-0 items-center gap-3">
                <a href="/" class="text-sm font-semibold uppercase tracking-wide text-white/90">ADRE</a>
                {repository_context_chip(repo)}
            </div>
            <div class="nav-links">{links}</div>
        </div>
    </nav>
    """


EXPLORE_TABS = (
    ("overview", "Overview", "/explore"),
    ("graph", "Map", "/graph"),
    ("decisions", "Decisions", "/decisions"),
    ("evolution", "History", "/evolution"),
    ("stability", "Stability", "/stability"),
)


def explore_tabs(active, encoded_path):
    """Second-level tabs for the Explore pages."""
    tabs = "".join(
        '<a href="{0}?path={1}" class="explore-tab{2}"{3}>{4}</a>'.format(
            route, encoded_path, " is-active" if key == active else "", ' aria-current="page"' if key == active else "", label
        )
        for key, label, route in EXPLORE_TABS
    )
    return '<div class="mx-auto max-w-6xl px-4 pt-5 md:px-6"><div class="explore-tabs" role="navigation" aria-label="Explore">{0}</div></div>'.format(tabs)


def resolve_project_file(project_path, file_path):
    if not file_path:
        return None
    if os.path.isabs(file_path):
        return os.path.normpath(file_path)
    return os.path.normpath(os.path.join(project_path, file_path))


def issue_search_terms(issue):
    terms = []
    imported = issue.get("imported", "")
    if issue.get("issue_type") == "cycle" and " -> " in imported:
        imported = imported.split(" -> ", 1)[0]
    if imported:
        terms.extend([
            imported,
            imported.replace("/", ".").replace(".py", ""),
            os.path.splitext(os.path.basename(imported))[0],
        ])
    return [term for term in dict.fromkeys(terms) if term]


def find_issue_line(project_path, issue):
    if issue.get("line"):
        try:
            return max(1, int(issue["line"]))
        except (TypeError, ValueError):
            pass
    absolute_path = resolve_project_file(project_path, issue.get("file"))
    if not absolute_path or not os.path.isfile(absolute_path):
        return 1

    terms = issue_search_terms(issue)
    try:
        with open(absolute_path, "r", encoding="utf-8") as source:
            lines = source.readlines()
    except OSError:
        return 1

    for index, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ("import " in stripped or "from " in stripped) and any(term in stripped for term in terms):
            return index

    for index, line in enumerate(lines, start=1):
        if line.strip():
            return index
    return 1


def code_preview(project_path, issue, context=4, diff_base=None, note=None, show_changes=True):
    """The finding's line in context: line numbers, light syntax colours,
    lines this change added marked with +, and a note under the offending
    line. `diff_base` is the branch to compare with (default: last commit)."""
    file_path = issue.get("file") or ""
    absolute_path = resolve_project_file(project_path, file_path)

    def empty(message, line=1):
        return {
            "line_start": line, "line_end": line, "highlight_start": line, "highlight_end": line,
            "html": '<div class="code-empty">{0}</div>'.format(escape(message)),
        }

    if not absolute_path or not os.path.isfile(absolute_path):
        return empty("Source file is not available from this runtime.")
    highlight = find_issue_line(project_path, issue)
    try:
        with open(absolute_path, "r", encoding="utf-8", errors="replace") as source:
            lines = source.read().splitlines()
    except OSError:
        return empty("Source preview could not be read.", highlight)
    if not lines:
        return empty("Source file is empty.")
    highlight = min(max(1, highlight), len(lines))

    changed, state = (set(), None)
    if show_changes:
        changed, state = changed_lines(project_path, file_path, diff_base)
    if state == "new":
        changed = set(range(1, len(lines) + 1))
    language = language_for(file_path)
    start = max(1, highlight - context)
    end = min(len(lines), highlight + context)
    outside = sorted(line for line in changed if line < start or line > end)

    rows = []
    for number in range(start, end + 1):
        classes = ["code-line"]
        if number == highlight:
            classes.append("is-highlighted")
        if number in changed:
            classes.append("is-added")
        rows.append(
            '<div class="{0}"><span class="code-gutter">{1}</span><span class="code-line-number">{2}</span>'
            '<span class="code-text">{3}</span></div>'.format(
                " ".join(classes), "+" if number in changed else "", number,
                highlight_line(lines[number - 1], language) or " ",
            )
        )
        if number == highlight and note:
            added = " · added in this change" if highlight in changed else ""
            rows.append('<div class="code-note">↑ {0}{1}</div>'.format(escape(note), added))

    if state == "new":
        status = "New file"
    elif state == "changed":
        status = "Lines marked + changed since {0}".format("the base branch" if diff_base else "the last commit")
    elif state == "unchanged":
        status = "Unchanged since {0}".format("the base branch" if diff_base else "the last commit")
    else:
        status = ""
    more = ""
    if outside and state == "changed":
        more = '<div class="code-more">{0} more changed line{1} elsewhere in this file</div>'.format(
            len(outside), "" if len(outside) == 1 else "s"
        )
    head = (
        '<div class="snippet-head"><span class="font-mono">{0}:{1}</span>'
        '<span class="snippet-tags">{2}{3}</span></div>'
    ).format(
        escape(file_path), highlight,
        '<span class="snippet-tag">{0}</span>'.format(escape(language.title())) if language else "",
        '<span class="snippet-tag">{0}</span>'.format(escape(status)) if status else "",
    )
    return {
        "line_start": start,
        "line_end": end,
        "highlight_start": highlight,
        "highlight_end": highlight,
        "html": '<div class="snippet">{0}<div class="code-block">{1}</div>{2}</div>'.format(head, "".join(rows), more),
    }


def source_targets(project_path, issue, preview):
    file_path = issue.get("file", "")
    absolute_path = resolve_project_file(project_path, file_path) or file_path
    line_start = preview["highlight_start"]
    line_end = preview["highlight_end"]
    github_repository = os.environ.get("GITHUB_REPOSITORY")
    branch = os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME") or "main"
    remote_url = ""
    if github_repository:
        remote_url = (
            f"https://github.com/{github_repository}/blob/{quote(branch)}/"
            f"{quote(file_path)}#L{line_start}-L{line_end}"
        )
    return {
        "absolute_path": absolute_path,
        "open_fields": {"path": absolute_path, "line": line_start},
        "remote_url": remote_url,
    }


def issue_title(issue):
    if issue.get("title"):
        return issue["title"]
    if issue.get("issue_type") == "cycle":
        return "Circular dependency detected"
    if issue.get("issue_type") == "repository_bypass":
        return "Architecture drift detected"
    if issue.get("issue_type") == "layer_skip":
        return "Architecture drift detected"
    source_layer = issue.get("layer", "unknown")
    imported_layer = issue.get("imported_layer", "unknown")
    return f"Layer boundary violation: {source_layer} -> {imported_layer}"


def short_issue_explanation(issue):
    explanation = issue.get("explanation", "")
    if ". " in explanation:
        return explanation.split(". ", 1)[0] + "."
    return explanation


def render_accept_form(project_path, issue, accept):
    """'Accept with reason': writes one entry to .adre/accepted.json."""
    entry = suggested_entry(issue)
    if entry is None:
        return (
            '<p class="mt-4 text-xs text-slate-400">Several files joined this cycle at once; '
            'to accept it, add an entry to <code>{0}</code> by hand.</p>'.format(accepted_rel_path())
        )
    hidden = dict(accept, path=project_path, **{"from": entry["from"], "to": entry["to"], "type": entry["type"]})
    hidden_html = "".join(
        '<input type="hidden" name="{0}" value="{1}">'.format(escape(name, quote=True), escape(str(value), quote=True))
        for name, value in hidden.items()
        if value
    )
    return f"""
                <details class="accept-details mt-4">
                    <summary class="glass-btn inline-flex cursor-pointer rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Accept with reason</summary>
                    <form method="post" action="/accept" class="glass mt-3 rounded-xl p-4">
                        {csrf_input()}{hidden_html}
                        <p class="text-xs leading-5 text-slate-400">
                            Records this crossing as intentional in <code>{accepted_rel_path()}</code>
                            (<span class="font-mono">{escape(entry["from"])} → {escape(entry["to"])}</span>, {escape(entry["type"])}).
                            It stops failing the review once the file is committed, and reviewers see the reason in the pull request diff.
                        </p>
                        <label class="mt-3 block">
                            <span class="text-xs uppercase tracking-wide text-slate-400">Reason</span>
                            <textarea name="reason" required maxlength="500" rows="2" placeholder="Why is this allowed? e.g. Admin export reads repositories directly (ARCH-12)"
                                class="glass mt-1 w-full rounded-xl px-3 py-2 text-sm text-slate-100"></textarea>
                        </label>
                        <button type="submit" class="glass-btn source-btn mt-3 rounded-xl px-4 py-2 text-sm font-semibold">Accept exception</button>
                    </form>
                </details>
    """


def render_issue_cards(project_path, issues, accept=None):
    """Issue cards. `accept` (return fields for /accept) adds the
    'Accept with reason' form; only drift findings get it."""
    if not issues:
        return '<div class="text-sm text-slate-400">No architecture issues detected.</div>'

    cards = []
    for index, issue in enumerate(issues[:12], start=1):
        preview = code_preview(project_path, issue)
        targets = source_targets(project_path, issue, preview)
        severity = issue.get("severity", "low")
        kind = issue.get("kind") or "deterministic"
        kind_label = "Proven from code" if kind == "deterministic" else "Inferred"
        confidence = issue.get("confidence")
        confidence_label = "{0:.0%}".format(confidence) if confidence is not None else ""
        safe_file = escape(issue.get("file", "unknown"))
        problem = escape(issue.get("problem") or short_issue_explanation(issue) or "")
        evidence_items = issue.get("evidence") or []
        evidence_html = "".join(
            f'<div class="font-mono text-xs text-slate-300">{escape(item)}</div>'
            for item in evidence_items[:4]
        )
        pattern = escape(issue.get("established") or issue.get("established_pattern") or "")
        why = escape(issue.get("reason") or issue.get("why_it_matters") or "")
        changed = escape(issue.get("changed") or "")
        affected = issue.get("affected_files") or []
        affected_html = escape(", ".join(affected[:8])) if affected else safe_file
        cards.append(
            f"""
            <article class="glass glass-card issue-card p-5" data-issue-card>
                <div class="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                    <div class="min-w-0">
                        <div class="flex flex-wrap items-center gap-3">
                            <h3 class="text-base font-semibold text-slate-100">{escape(FINDING_TITLES.get(issue.get("issue_type")) or issue_title(issue))}</h3>
                            <span class="severity-badge severity-{escape(severity)}">{escape(severity)}</span>
                            <span class="glass-btn rounded-xl px-3 py-1 text-xs text-slate-200">{escape(kind_label)}</span>
                            {f'<span class="text-xs text-slate-400">Confidence {escape(confidence_label)}</span>' if confidence_label else ""}
                        </div>
                        <div class="mt-2 break-all font-mono text-xs text-slate-400">{safe_file}</div>
                        <p class="mt-3 max-w-3xl text-sm leading-6 text-slate-300">{problem}</p>
                        {f'<div class="mt-2 text-xs text-slate-400">Changed: {changed}</div>' if changed else ""}
                        <div class="mt-4 grid gap-3 text-sm text-slate-400 md:grid-cols-2">
                            <div>
                                <div class="text-xs uppercase tracking-wide text-slate-400">Evidence</div>
                                <div class="mt-2 space-y-1">{evidence_html or '<div class="text-xs text-slate-400">No extra evidence attached.</div>'}</div>
                            </div>
                            <div>
                                <div class="text-xs uppercase tracking-wide text-slate-400">Established</div>
                                <div class="mt-2 font-mono text-xs text-slate-300">{pattern or "Not inferred"}</div>
                            </div>
                        </div>
                        <div class="mt-3 text-xs text-slate-400">Affected files: {affected_html}</div>
                        {f'<p class="mt-3 max-w-3xl text-sm leading-6 text-slate-400">Reason: {why}</p>' if why else ""}
                    </div>
                    <div class="flex shrink-0 flex-wrap gap-2">
                        {post_button("/open", targets["open_fields"], "View Source", "glass-btn source-btn rounded-xl px-4 py-2 text-sm font-semibold")}
                        <button
                            type="button"
                            class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200"
                            data-copy-path-button
                            data-copy-path="{escape(targets["absolute_path"], quote=True)}"
                        >
                            Copy Path
                        </button>
                        <button
                            type="button"
                            class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200"
                            data-preview-button
                            aria-expanded="false"
                            aria-controls="issue-preview-{index}"
                        >
                            Preview Code
                        </button>
                    </div>
                </div>
                {render_accept_form(project_path, issue, accept) if accept is not None else ""}
                <div id="issue-preview-{index}" class="code-preview" data-code-preview>
                    <div class="code-preview-inner">
                        <div class="mb-2 flex items-center justify-between gap-3 text-xs text-slate-400">
                            <span>Lines {preview["line_start"]}-{preview["line_end"]}</span>
                            <span>Highlighted line {preview["highlight_start"]}</span>
                        </div>
                        {preview["html"]}
                    </div>
                </div>
            </article>
            """
        )
    return "\n".join(cards)


def render_scope_panel(scope, encoded_path, select_value=""):
    scope = scope or {}
    languages = scope.get("languages") or {}
    language_text = ", ".join(
        "{0}: {1}".format(name, count) for name, count in sorted(languages.items())
    ) or "none parsed"
    selected = ", ".join(scope.get("selected_files") or []) or "entire repository"
    expanded = ", ".join(scope.get("expanded_files") or []) or "none"
    incremental = scope.get("incremental") or {}
    if incremental:
        incremental_html = """
        <div class="mt-4 grid gap-3 text-xs text-slate-400 md:grid-cols-3 lg:grid-cols-6">
            <div class="glass rounded-xl px-3 py-2">Discovered {0}</div>
            <div class="glass rounded-xl px-3 py-2">Unchanged {1}</div>
            <div class="glass rounded-xl px-3 py-2">Changed {2}</div>
            <div class="glass rounded-xl px-3 py-2">Added {3}</div>
            <div class="glass rounded-xl px-3 py-2">Deleted {4}</div>
            <div class="glass rounded-xl px-3 py-2">Parsed {5} · Reused {1}</div>
        </div>
        """.format(
            incremental.get("discovered", 0),
            incremental.get("reused", 0),
            incremental.get("changed", 0),
            incremental.get("added", 0),
            incremental.get("deleted", 0),
            incremental.get("parsed", 0),
        )
    else:
        incremental_html = ""
    return f"""
    <section class="glass glass-card mb-6 p-5">
        <div class="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
            <div>
                <div class="text-sm font-medium text-slate-400">What was analyzed</div>
                <p class="mt-2 text-sm leading-6 text-slate-400">
                    Indexed {scope.get("indexed_file_count", 0)} files and analyzed {scope.get("analyzed_file_count", 0)} files ({escape(language_text)}).
                </p>
            </div>
            <div class="text-xs text-slate-400">{escape(scope.get("selection_mode", "repository"))}</div>
        </div>
        <div class="mt-4 grid gap-3 text-sm text-slate-300 md:grid-cols-3">
            <div class="glass rounded-xl px-4 py-3">
                <div class="text-xs uppercase tracking-wide text-slate-400">Selected</div>
                <div class="mt-2 break-all font-mono text-xs">{escape(selected)}</div>
            </div>
            <div class="glass rounded-xl px-4 py-3">
                <div class="text-xs uppercase tracking-wide text-slate-400">Expanded from dependencies</div>
                <div class="mt-2 break-all font-mono text-xs">{escape(expanded)}</div>
            </div>
            <div class="glass rounded-xl px-4 py-3">
                <div class="text-xs uppercase tracking-wide text-slate-400">Parse errors</div>
                <div class="mt-2">{scope.get("parse_errors", 0)}</div>
            </div>
        </div>
        <div class="mt-3 grid gap-3 text-xs text-slate-400 md:grid-cols-2">
            <div>Unsupported files: {scope.get("unsupported_files", 0)}</div>
            <div>Excluded: {escape(", ".join((scope.get("excluded_directories") or [])[:8]))}</div>
        </div>
        {incremental_html}
        <form action="/dashboard" method="get" class="mt-5 grid gap-3 md:grid-cols-[1fr_auto]">
            <input type="hidden" name="path" value="{escape(scope.get("project_root") or "", quote=True)}">
            <input
                name="select"
                value="{escape(select_value)}"
                placeholder="controllers, services/user_service.py"
                class="rounded-xl border border-white/10 bg-black/25 px-4 py-3 font-mono text-sm text-slate-100 outline-none transition focus:border-white/20"
            >
            <button type="submit" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                Analyze selection
            </button>
        </form>
        <p class="mt-3 text-xs leading-5 text-slate-400">
            Enter files or directories relative to the repository. Related imports are included automatically.
        </p>
    </section>
    """


def render_architecture_panel(baseline, encoded_path="", select_value="", baseline_saved=False, saved_summary="", show_actions=True):
    baseline = baseline or {}
    if not baseline:
        return ""
    enough = baseline.get("enough_structure")
    classification = escape(str(baseline.get("classification") or "insufficient"))
    if enough:
        summary = escape(baseline.get("summary_path") or "Observed layers and dependency directions.")
    else:
        notes = baseline.get("notes") or []
        summary = escape(notes[0] if notes else "Not enough repeated structure to establish architecture.")
    extra = "&select={0}".format(quote(select_value)) if select_value else ""
    if baseline_saved:
        status = "Saved baseline: {0}".format(escape(saved_summary or baseline.get("summary_path") or "accepted architecture"))
    else:
        status = "No saved baseline. This panel is the current analysis, not an accepted architecture."
    layers = [layer for layer in baseline.get("layers") or [] if layer.get("role") != "unknown"]
    layer_html = "\n".join(
        """
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-center justify-between gap-3">
                <div class="font-semibold text-slate-100">{name}</div>
                <div class="text-xs text-slate-400">{role} · {confidence:.0%}</div>
            </div>
            <div class="mt-2 text-xs leading-5 text-slate-400">{evidence}</div>
        </div>
        """.format(
            name=escape(layer.get("name") or ""),
            role=escape(layer.get("role") or "unknown"),
            confidence=float(layer.get("confidence") or 0),
            evidence=escape(((layer.get("evidence") or [{}])[0].get("detail") if layer.get("evidence") else "") or layer.get("classification") or ""),
        )
        for layer in layers[:8]
    ) or '<div class="text-sm text-slate-400">No named layers were established from this scope.</div>'

    direction_html = "\n".join(
        """
        <div class="font-mono text-xs text-slate-300">{source} → {target} <span class="text-slate-400">({mark}, {count})</span></div>
        """.format(
            source=escape(item.get("source") or ""),
            target=escape(item.get("target") or ""),
            mark="established" if item.get("established") else "observed",
            count=item.get("count", 0),
        )
        for item in (baseline.get("directions") or [])[:10]
    ) or '<div class="text-sm text-slate-400">No cross-layer directions observed.</div>'

    pattern_html = "\n".join(
        """
        <div class="glass rounded-xl px-4 py-3">
            <div class="font-semibold text-slate-100">{name}</div>
            <div class="mt-1 text-xs text-slate-400">{classification} · {confidence:.0%}</div>
            <div class="mt-2 text-xs leading-5 text-slate-400">{evidence}</div>
        </div>
        """.format(
            name=escape((pattern.get("name") or "").replace("_", " ")),
            classification=escape(pattern.get("classification") or "inferred"),
            confidence=float(pattern.get("confidence") or 0),
            evidence=escape(((pattern.get("evidence") or [{}])[0].get("detail") if pattern.get("evidence") else "") or pattern.get("summary") or ""),
        )
        for pattern in (baseline.get("patterns") or [])[:6]
    ) or '<div class="text-sm text-slate-400">No patterns had enough evidence to establish.</div>'

    notes = "\n".join(
        '<p class="mt-2 text-sm leading-6 text-slate-400">{0}</p>'.format(escape(note))
        for note in (baseline.get("notes") or [])
    )
    panel_actions = ""
    if show_actions:
        panel_actions = f"""<div class="flex flex-wrap gap-2">
                {post_button("/save-baseline", {"path": unquote(encoded_path), "select": select_value or None}, "Save baseline", "glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200", confirm="Save the current architecture as the accepted baseline (.adre/baseline.json)?")}
                <a href="/review?path={encoded_path}{extra}" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Review against baseline</a>
                <a href="/review-branch?path={encoded_path}" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Review a branch</a>
                <a href="/rules?path={encoded_path}" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Edit layer rules</a>
            </div>"""
    return f"""
    <section class="glass glass-card mb-6 p-5">
        <div class="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
            <div>
                <div class="text-sm font-medium text-slate-400">Architecture</div>
                <p class="mt-2 text-sm leading-6 text-slate-300">{summary}</p>
                <p class="mt-2 text-xs text-slate-400">{status}</p>
                <p class="mt-2 text-xs text-slate-400">{"From your rules" if classification == "declared" else "Learned from the code"} · {float(baseline.get("confidence") or 0):.0%} confident</p>
                {notes}
            </div>
            {panel_actions}
        </div>
        <div class="mt-5 grid gap-4 lg:grid-cols-3">
            <div>
                <div class="text-xs uppercase tracking-wide text-slate-400">Detected layers</div>
                <div class="mt-3 space-y-2">{layer_html}</div>
            </div>
            <div>
                <div class="text-xs uppercase tracking-wide text-slate-400">Dependency direction</div>
                <div class="mt-3 space-y-2">{direction_html}</div>
            </div>
            <div>
                <div class="text-xs uppercase tracking-wide text-slate-400">Established patterns</div>
                <div class="mt-3 space-y-2">{pattern_html}</div>
            </div>
        </div>
    </section>
    """


def issue_card_script():
    return """
    <script>
        document.querySelectorAll('[data-preview-button]').forEach((button) => {
            button.addEventListener('click', () => {
                const card = button.closest('[data-issue-card]');
                const preview = card.querySelector('[data-code-preview]');
                const isOpen = preview.classList.toggle('is-open');
                button.setAttribute('aria-expanded', String(isOpen));
                button.textContent = isOpen ? (button.dataset.hideLabel || 'Hide Code') : (button.dataset.showLabel || 'Preview Code');
            });
        });

        document.querySelectorAll('[data-copy-path-button]').forEach((button) => {
            button.addEventListener('click', async () => {
                const copyPath = button.dataset.copyPath;
                const originalLabel = button.textContent;
                try {
                    await navigator.clipboard.writeText(copyPath);
                    button.textContent = 'Path Copied';
                    window.setTimeout(() => { button.textContent = originalLabel; }, 1400);
                } catch (error) {
                    button.textContent = 'Source Path Ready';
                    window.setTimeout(() => { button.textContent = originalLabel; }, 1400);
                }
            });
        });
    </script>
    """


def open_source(path: str, line: int = 1):
    absolute_path = safe_source_path(path)
    safe_line = max(1, int(line or 1))

    if not absolute_path:
        return open_result_page(
            "Source file blocked",
            "The requested source file is missing or outside the allowed project directory.",
            path,
            safe_line,
        )

    try:
        open_in_vscode(absolute_path, safe_line)
    except FileNotFoundError:
        return open_result_page(
            "VS Code CLI unavailable",
            "The file is valid, but VS Code could not be launched from this environment. Use Copy Path, reveal the file in Finder, or install the VS Code shell command.",
            absolute_path,
            safe_line,
            show_vscode_help=True,
        )
    except subprocess.CalledProcessError as exc:
        return open_result_page(
            "Could not open VS Code",
            f"VS Code launch returned exit code {exc.returncode}. Use Copy Path or reveal the file in Finder while you fix the VS Code CLI.",
            absolute_path,
            safe_line,
            show_vscode_help=True,
        )

    return open_result_page(
        "Opened in VS Code",
        "VS Code was asked to open the source file at the relevant line.",
        absolute_path,
        safe_line,
        vscode_available=True,
    )


def open_folder(path: str):
    absolute_path = safe_source_path(path)
    if not absolute_path:
        return open_result_page(
            "Source file blocked",
            "The requested source file is missing or outside the allowed project directory.",
            path,
        )

    try:
        reveal_in_file_manager(absolute_path)
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        message = str(exc) or "Could not reveal the file in the system file manager."
        return open_result_page(
            "File manager unavailable",
            message,
            absolute_path,
            show_vscode_help=False,
        )

    label = "Finder" if platform.system() == "Darwin" else "file manager"
    return open_result_page(
        f"Opened in {label}",
        f"The source file was revealed in the system {label}.",
        absolute_path,
    )


def repository_error_page(title, message, target=""):
    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{escape(title)}</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(quote(default_repository_path()))}
        <main class="mx-auto max-w-5xl px-6 py-10">
            <section class="glass glass-card p-6">
                <p class="text-sm font-medium uppercase tracking-wide text-white/60">Repository loading</p>
                <h1 class="mt-2 text-3xl font-semibold tracking-tight text-white">{escape(title)}</h1>
                <p class="mt-4 text-sm leading-6 text-slate-400">{escape(message)}</p>
                {f'<div class="mt-4 break-all font-mono text-sm text-slate-400">{escape(target)}</div>' if target else ''}
                <a href="/" class="glass-btn mt-5 rounded-xl px-4 py-3 text-sm font-medium text-slate-200">Try another repository</a>
            </section>
            <section class="mt-6 glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">Recent Repositories</div>
                <div class="mt-4 grid gap-3 md:grid-cols-2">{render_recent_repositories(show_pin=True)}</div>
            </section>
        </main>
    </body>
    </html>
    """


def render_repository_list_items(repositories, selectable=False, show_pin=False):
    if not repositories:
        return '<div class="text-sm text-slate-400">No repositories available.</div>'

    items = []
    for item in repositories:
        encoded = quote(item["path"])
        pin_badge = '<span class="ml-2 text-xs text-amber-200/80">pinned</span>' if item.get("pinned") else ""
        if selectable:
            items.append(
                f"""
                <button
                    type="button"
                    class="repo-picker-item glass glass-card w-full p-4 text-left"
                    data-repo-path="{escape(item["path"], quote=True)}"
                >
                    <div class="flex items-start justify-between gap-3">
                        <div class="min-w-0">
                            <div class="truncate font-semibold text-slate-100">{escape(item.get("name", "Repository"))}{pin_badge}</div>
                            <div class="mt-1 text-xs uppercase tracking-wide text-slate-400">{escape(item.get("source_type", "local"))}</div>
                        </div>
                        <div class="shrink-0 text-xs text-slate-400">{escape(relative_time_label(item.get("last_analyzed")))}</div>
                    </div>
                    <div class="mt-3 break-all font-mono text-xs text-slate-400">{escape(item.get("path", ""))}</div>
                </button>
                """
            )
        else:
            pin_action = ""
            if show_pin:
                pin_action = post_button(
                    "/toggle-pin",
                    {"path": item.get("path", "")},
                    "Unpin" if item.get("pinned") else "Pin",
                    "glass-btn rounded-xl px-3 py-2 text-xs text-slate-300",
                )
            items.append(
                f"""
                <div class="glass glass-card p-4">
                    <div class="flex items-start justify-between gap-3">
                        <a href="/dashboard?path={encoded}" class="min-w-0 flex-1">
                            <div class="truncate font-semibold text-slate-100">{escape(item.get("name", "Repository"))}{pin_badge}</div>
                            <div class="mt-1 text-xs uppercase tracking-wide text-slate-400">{escape(item.get("source_type", "local"))}</div>
                            <div class="mt-3 break-all font-mono text-xs text-slate-400">{escape(item.get("path", ""))}</div>
                        </a>
                        <div class="flex shrink-0 flex-col items-end gap-2">
                            <div class="text-xs text-slate-400">{escape(relative_time_label(item.get("last_analyzed")))}</div>
                            {pin_action}
                        </div>
                    </div>
                </div>
                """
            )
    return "\n".join(items)


def render_recent_repositories(selectable=False, show_pin=False):
    return render_repository_list_items(get_recent_repositories(), selectable=selectable, show_pin=show_pin)


def readable_source_type(source_type):
    if source_type == "github":
        return "From GitHub"
    return "Folder on this computer"


def steadiness_word(score):
    """Stability signals as a word, so Health stays the only /100 number."""
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "Unknown"
    return "Steady" if score >= 80 else "Some churn" if score >= 50 else "Unsteady"


def short_timestamp(value):
    """2026-12-07T20:41:32+03:00 -> 2026-12-07 20:41"""
    text = str(value or "")
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return text


def relative_time_label(value):
    if not value:
        return "not analyzed"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    seconds = max(0, int((datetime.now(timezone.utc) - parsed).total_seconds()))
    if seconds < 60:
        return "just now"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    days = hours // 24
    if days == 1:
        return "Yesterday"
    if days < 30:
        return f"{days} days ago"
    return parsed.date().isoformat()


def render_home_repository_cards(repositories, empty_message="No repositories yet.", favorite=False):
    if not repositories:
        return f'<div class="glass rounded-xl px-4 py-4 text-sm text-slate-400">{escape(empty_message)}</div>'

    cards = []
    for item in repositories:
        encoded_path = quote(item.get("path", ""))
        reanalyze_target = item.get("source_url") if item.get("source_type") == "github" and item.get("source_url") else item.get("path", "")
        reanalyze_button = post_button(
            "/load-repository",
            {"source_type": item.get("source_type", "local"), "target": reanalyze_target},
            "Check again",
            "glass-btn rounded-xl px-3 py-2 text-sm font-medium text-slate-200",
        )
        pin_button = post_button(
            "/toggle-pin",
            {"path": item.get("path", "")},
            "Unpin" if item.get("pinned") else "Pin",
            "glass-btn rounded-xl px-3 py-2 text-sm font-medium text-slate-400",
        )
        pin_label = "Unpin" if item.get("pinned") else "Pin"
        favorite_badge = '<span class="rounded-full border border-amber-300/20 px-2 py-1 text-xs text-amber-200/80">Favorite</span>' if favorite or item.get("pinned") else ""
        cards.append(
            f"""
            <article class="glass glass-card p-4">
                <div class="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
                    <div class="min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <h3 class="truncate text-base font-semibold text-slate-100">{escape(item.get("name", "Repository"))}</h3>
                            {favorite_badge}
                        </div>
                        <div class="mt-2 text-sm text-slate-400">{escape(readable_source_type(item.get("source_type", "local")))}</div>
                        <div class="mt-1 text-xs text-slate-400">Checked {escape(relative_time_label(item.get("last_analyzed")).lower())}</div>
                        <div class="mt-3 break-all font-mono text-xs text-slate-400">{escape(home_relative(item.get("path", "")))}</div>
                    </div>
                    <div class="flex shrink-0 flex-wrap gap-2 md:justify-end">
                        <a href="/dashboard?path={encoded_path}" class="glass-btn source-btn rounded-xl px-4 py-2 text-sm font-semibold">Open</a>
                        {reanalyze_button}
                        {pin_button}
                    </div>
                </div>
            </article>
            """
        )
    return "\n".join(cards)


def render_discovered_projects(projects):
    """Compact rows with a one-click Open button for projects found on disk."""
    rows = []
    home = os.path.expanduser("~")
    for item in projects:
        path = item["path"]
        shown = "~" + path[len(home):] if path.startswith(home + os.sep) else path
        open_button = post_button(
            "/load-repository",
            {"source_type": "local", "target": path},
            "Open",
            "glass-btn rounded-xl px-4 py-2 text-sm font-semibold text-slate-100",
            form_class="open-project shrink-0",
        )
        rows.append(
            f"""
            <div class="glass rounded-xl flex items-center justify-between gap-4 px-4 py-3">
                <div class="min-w-0">
                    <div class="truncate text-sm font-semibold text-slate-100">{escape(item["name"])}</div>
                    <div class="truncate font-mono text-xs text-slate-400">{escape(shown)}</div>
                </div>
                {open_button}
            </div>
            """
        )
    return "\n".join(rows)


def open_project_script():
    """Show that a project is opening (the first analysis can take a moment)."""
    return """
    <script>
        document.querySelectorAll('form.open-project').forEach((form) => {
            form.addEventListener('submit', () => {
                const button = form.querySelector('button');
                if (button) { button.textContent = 'Opening…'; button.disabled = true; }
            });
        });
    </script>
    """


def decision_one_line_reason(item):
    reasons = [reason.strip() for reason in item.get("reason", []) if reason and reason.strip()]
    if reasons:
        first_reason = reasons[0]
        if len(first_reason) > 140:
            return first_reason[:137] + "..."
        return first_reason
    context = item.get("explanation_context", {}).get("why_it_matters", "")
    if context:
        return context.split(". ", 1)[0] + ("." if ". " in context else "")
    return "Architectural pressure detected in the selected repository."


def decision_severity_label(item):
    impact = item.get("impact_level", "low")
    if impact == "high":
        return "High"
    if impact == "medium":
        return "Medium"
    return "Low"


def decision_group_key(item):
    signals = set(item.get("source_signals", []))
    if "cycle" in signals:
        return "cycles"
    if "hotspot" in signals:
        return "hotspots"
    if "layer_violation" in signals:
        return "layer_violations"
    return "other"


def render_decision_cards(report):
    grouped = {
        "cycles": [],
        "hotspots": [],
        "layer_violations": [],
        "other": [],
    }
    for item in report.get("decisions", [])[:20]:
        grouped[decision_group_key(item)].append(item)

    group_labels = {
        "cycles": "Cycles",
        "hotspots": "Hotspots",
        "layer_violations": "Layer Violations",
        "other": "Other Decisions",
    }
    sections = []
    card_index = 0

    for group_name in ("cycles", "hotspots", "layer_violations", "other"):
        items = grouped[group_name]
        if not items:
            continue

        cards = []
        for item in items[:8]:
            card_index += 1
            affected = ", ".join(item.get("affected_files", [])[:4]) or "Repository-wide"
            details = "\n".join(reason.strip() for reason in item.get("reason", []) if reason and reason.strip())
            extra_context = item.get("explanation_context", {}).get("why_it_matters", "")
            if extra_context and extra_context not in details:
                details = f"{details}\n\n{extra_context}".strip()
            severity = decision_severity_label(item).lower()
            cards.append(
                f"""
                <article class="glass rounded-xl px-4 py-4" data-decision-card>
                    <div class="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
                        <div class="min-w-0">
                            <div class="flex flex-wrap items-center gap-3">
                                <h3 class="text-base font-semibold text-slate-100">{escape(item.get("action", "Architecture decision"))}</h3>
                                <span class="severity-badge severity-{escape(severity)}">{escape(decision_severity_label(item))}</span>
                            </div>
                            <p class="mt-2 text-sm leading-6 text-slate-400">{escape(decision_one_line_reason(item))}</p>
                            <div class="mt-3 break-all text-xs text-slate-400">{escape(affected)}</div>
                        </div>
                        <button
                            type="button"
                            class="glass-btn shrink-0 rounded-xl px-4 py-2 text-sm font-medium text-slate-200"
                            data-decision-toggle
                            aria-expanded="false"
                            aria-controls="decision-details-{card_index}"
                        >
                            Details
                        </button>
                    </div>
                    <div id="decision-details-{card_index}" class="decision-details mt-0 hidden text-sm leading-6 text-slate-400">
                        <div class="mt-4 whitespace-pre-wrap">{escape(details or "No additional details available.")}</div>
                    </div>
                </article>
                """
            )

        sections.append(
            f"""
            <section class="space-y-3">
                <div class="text-sm font-medium text-slate-400">{escape(group_labels[group_name])}</div>
                <div class="space-y-3">{"".join(cards)}</div>
            </section>
            """
        )

    if not sections:
        return '<div class="text-sm text-slate-400">No architecture decisions generated.</div>'
    return "\n".join(sections)


def decision_card_script():
    return """
    <script>
        document.querySelectorAll('[data-decision-toggle]').forEach((button) => {
            button.addEventListener('click', () => {
                const card = button.closest('[data-decision-card]');
                const details = card.querySelector('.decision-details');
                const isOpen = details.classList.toggle('hidden') === false;
                button.setAttribute('aria-expanded', String(isOpen));
                button.textContent = isOpen ? 'Hide Details' : 'Details';
            });
        });
    </script>
    """


def repository_picker_script():
    return """
    <script>
        const form = document.getElementById('repository-form');
        const progress = document.getElementById('analysis-progress');
        const stages = Array.from(document.querySelectorAll('.progress-stage'));
        const targetInput = document.getElementById('repository-target');
        const sourceTypeInput = document.getElementById('repository-source-type');
        const drawer = document.getElementById('folder-drawer');
        const drawerList = document.getElementById('folder-drawer-list');
        const drawerPath = document.getElementById('folder-drawer-path');
        const browseButton = document.getElementById('browse-folders');
        const analyzeSelectedButton = document.getElementById('analyze-selected-folder');
        const closeDrawerButton = document.getElementById('close-folder-drawer');
        const selectedFolderLabel = document.getElementById('selected-folder-label');
        const selectedPanel = document.getElementById('selected-repository-panel');
        const selectedName = document.getElementById('selected-repository-name');
        const manualLocalPath = document.getElementById('manual-local-path');
        const useManualLocalPath = document.getElementById('use-manual-local-path');
        const analyzeGithubButton = document.getElementById('analyze-github-button');
        const githubTarget = document.getElementById('github-target');

        function openFolderDrawer() {
            drawer.classList.remove('hidden');
            drawer.classList.add('flex');
        }

        function closeFolderDrawer() {
            drawer.classList.add('hidden');
            drawer.classList.remove('flex');
        }

        function setSelectedFolder(path) {
            targetInput.value = path;
            sourceTypeInput.value = 'local';
            selectedFolderLabel.textContent = path || 'No local folder selected.';
            selectedName.textContent = path ? (path.split('/').filter(Boolean).pop() || path) : 'Repository';
            selectedPanel.classList.toggle('hidden', !path);
            if (manualLocalPath) {
                manualLocalPath.value = path || '';
            }
        }

        function escapeHtml(value) {
            return String(value || '')
                .replaceAll('&', '&amp;')
                .replaceAll('<', '&lt;')
                .replaceAll('>', '&gt;')
                .replaceAll('"', '&quot;')
                .replaceAll("'", '&#39;');
        }

        async function loadDirectories(path = '') {
            const query = path ? `?path=${encodeURIComponent(path)}` : '';
            const response = await fetch(`/api/browse-directories${query}`);
            const data = await response.json();
            if (!response.ok) {
                drawerList.innerHTML = `<div class="text-sm text-red-300">${data.detail || 'Could not load folders.'}</div>`;
                return;
            }
            drawerPath.textContent = data.parent || 'Quick locations';
            const rows = [];
            if (data.can_go_up && data.parent_up) {
                const parentPath = escapeHtml(data.parent_up);
                rows.push(`<button type="button" class="folder-entry glass rounded-xl px-4 py-3 text-left text-sm text-slate-200" data-folder-path="${parentPath}">.. Parent folder</button>`);
            }
            data.directories.forEach((entry) => {
                const safePath = escapeHtml(entry.path);
                const safeName = escapeHtml(entry.name);
                const selectButton = `<button type="button" class="select-folder glass-btn rounded-xl px-3 py-2 text-xs font-medium text-slate-200" data-folder-path="${safePath}">Select</button>`;
                rows.push(`
                    <div class="glass rounded-xl px-4 py-3 text-sm text-slate-200">
                        <div class="flex items-start justify-between gap-3">
                            <button type="button" class="folder-entry min-w-0 flex-1 text-left" data-folder-path="${safePath}">
                                <span class="font-medium text-white">${safeName}</span>
                                <div class="mt-1 break-all font-mono text-xs text-slate-400">${safePath}</div>
                            </button>
                            ${selectButton}
                        </div>
                    </div>
                `);
            });
            drawerList.innerHTML = rows.join('') || '<div class="text-sm text-slate-400">No readable folders found.</div>';
            drawerList.querySelectorAll('.folder-entry').forEach((button) => {
                button.addEventListener('click', () => {
                    setSelectedFolder(button.dataset.folderPath);
                    loadDirectories(button.dataset.folderPath);
                });
            });
            drawerList.querySelectorAll('.select-folder').forEach((button) => {
                button.addEventListener('click', () => {
                    setSelectedFolder(button.dataset.folderPath);
                    closeFolderDrawer();
                });
            });
        }

        browseButton?.addEventListener('click', async () => {
            openFolderDrawer();
            await loadDirectories('');
        });

        closeDrawerButton?.addEventListener('click', closeFolderDrawer);
        drawer?.addEventListener('click', (event) => {
            if (event.target === drawer) {
                closeFolderDrawer();
            }
        });

        useManualLocalPath?.addEventListener('click', () => {
            const path = manualLocalPath.value.trim();
            if (!path) {
                return;
            }
            setSelectedFolder(path);
            closeFolderDrawer();
        });

        function submitSelectedFolder() {
            if (!targetInput.value) {
                openFolderDrawer();
                return;
            }
            sourceTypeInput.value = 'local';
            form.requestSubmit();
        }

        analyzeSelectedButton?.addEventListener('click', submitSelectedFolder);

        analyzeGithubButton?.addEventListener('click', () => {
            sourceTypeInput.value = 'github';
        });

        githubTarget?.addEventListener('keydown', (event) => {
            if (event.key === 'Enter') {
                sourceTypeInput.value = 'github';
            }
        });

        form.addEventListener('submit', (event) => {
            const sourceType = sourceTypeInput.value || 'local';
            if (sourceType === 'github') {
                const githubValue = document.getElementById('github-target')?.value?.trim();
                if (!githubValue) {
                    event.preventDefault();
                    return;
                }
                targetInput.value = githubValue;
            } else if (!targetInput.value) {
                event.preventDefault();
                openFolderDrawer();
                return;
            }

            progress.classList.remove('hidden');
            stages.forEach((stage, index) => {
                stage.style.borderColor = 'rgba(255,255,255,0.10)';
                stage.style.color = 'rgb(203,213,225)';
                window.setTimeout(() => {
                    stage.style.borderColor = 'rgba(226,232,240,0.28)';
                    stage.style.color = 'white';
                }, index * 420);
            });
        });
    </script>
    """


@app.get("/api/browse-directories")
def browse_directories(path: str = ""):
    try:
        return list_browsable_directories(path or None)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})


def pin_repository(path: str):
    entry = toggle_repository_pin(resolve_repository_path(path))
    if not entry:
        return RedirectResponse(url="/", status_code=303)
    return RedirectResponse(url=f"/dashboard?path={quote(entry['path'])}", status_code=303)


def load_repository(source_type: str, target: str):
    try:
        if source_type == "local":
            entry = register_local_repository(target)
        elif source_type == "github":
            entry = register_github_repository(target)
        else:
            raise ValueError("Choose either Local Folder or GitHub Repository.")
    except Exception as exc:
        return repository_error_page("Repository could not be loaded", str(exc), target)

    return RedirectResponse(url=f"/dashboard?path={quote(entry['path'])}", status_code=303)


FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="14" fill="#0f172a"/>'
    '<rect x="14" y="14" width="36" height="9" rx="3" fill="#7dd3fc"/>'
    '<rect x="14" y="28" width="36" height="9" rx="3" fill="#a5b4fc"/>'
    '<rect x="14" y="42" width="36" height="9" rx="3" fill="#c4b5fd"/>'
    '</svg>'
)


STYLESHEET_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "adre.css")


@app.get("/static/adre.css", include_in_schema=False)
def stylesheet():
    """The UI's stylesheet, shipped with the package so pages work offline."""
    try:
        with open(STYLESHEET_PATH, "r", encoding="utf-8") as handle:
            css = handle.read()
    except OSError:
        return Response("/* adre.css missing: reinstall adre-cli */", media_type="text/css", status_code=404)
    return Response(css, media_type="text/css", headers={"Cache-Control": "no-cache"})


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(FAVICON_SVG, media_type="image/svg+xml", headers={"Cache-Control": "max-age=86400"})


@app.get("/", response_class=HTMLResponse)
def root():
    default_path = default_repository_path()
    encoded_path = quote(default_path)
    pinned = get_pinned_repositories()
    recent = [item for item in get_recent_repositories() if not item.get("pinned")]
    pinned_html = render_home_repository_cards(pinned, favorite=True) if pinned else ""
    recent_html = render_home_repository_cards(recent) if recent else ""
    known = {os.path.realpath(item.get("path", "")) for item in pinned + recent}
    try:
        discovered = [item for item in discover_local_projects() if item["path"] not in known]
    except OSError:
        discovered = []
    discovered_html = render_discovered_projects(discovered)
    your_projects = ""
    if pinned_html or recent_html:
        your_projects = f"""
            <section class="mx-auto mt-10 max-w-4xl">
                <h2 class="mb-4 text-xl font-semibold text-white">Your projects</h2>
                <div class="grid gap-3">{pinned_html}{recent_html}</div>
            </section>
        """
    found_section = ""
    if discovered_html:
        found_section = f"""
            <section class="mx-auto mt-10 max-w-4xl">
                <div class="mb-4 flex flex-wrap items-baseline justify-between gap-2">
                    <h2 class="text-xl font-semibold text-white">Projects on this computer</h2>
                    <div class="text-sm text-slate-400">Click Open to check one.</div>
                </div>
                <div class="grid gap-2">{discovered_html}</div>
            </section>
        """
    elif not your_projects:
        found_section = """
            <section class="mx-auto mt-10 max-w-4xl glass rounded-xl px-5 py-4 text-sm text-slate-400">
                No projects found automatically. Use <b>Choose a folder</b> below to open one.
            </section>
        """

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>ADRE</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, active="projects")}
        <main class="mx-auto max-w-6xl px-4 py-12 md:px-6">
            <section class="mx-auto max-w-4xl text-center">
                <p class="mb-4 text-sm font-medium uppercase tracking-wide text-white/60">ADRE</p>
                <h1 class="text-4xl font-semibold tracking-tight text-white md:text-5xl">
                    Pick a project to check its architecture.
                </h1>
                <p class="mx-auto mt-5 max-w-2xl text-lg leading-8 text-slate-400">
                    ADRE learns how your code is layered and points out changes that break those layers.
                </p>
            </section>
            {your_projects}
            {found_section}

            <section class="mx-auto mt-10 max-w-4xl glass glass-card p-6 md:p-8">
                <div class="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                    <div>
                        <h2 class="text-2xl font-semibold tracking-tight text-white">Open another project</h2>
                        <p class="mt-2 text-sm leading-6 text-slate-400">
                            Choose a folder on this computer, or paste a public GitHub link.
                        </p>
                    </div>
                </div>

                <form id="repository-form" action="/load-repository" method="post" class="mt-6 space-y-5">
                    {csrf_input()}
                    <input type="hidden" name="source_type" id="repository-source-type" value="local">
                    <input type="hidden" name="target" id="repository-target" value="">

                    <div class="grid gap-4 md:grid-cols-[1.1fr_0.9fr]">
                        <section class="glass rounded-2xl p-5">
                            <div class="text-sm font-medium text-slate-300">Folder on this computer</div>
                            <p class="mt-2 text-sm leading-6 text-slate-400">Any folder with Python, JavaScript/TypeScript, Java, Kotlin or Go code.</p>
                            <button type="button" id="browse-folders" class="source-btn glass-btn mt-5 w-full rounded-xl px-5 py-4 text-base font-semibold">
                                Choose a folder
                            </button>

                            <div id="selected-repository-panel" class="mt-5 hidden rounded-2xl border border-emerald-300/15 bg-emerald-950/10 p-4">
                                <div class="text-sm font-semibold text-emerald-200">✓ Repository Selected</div>
                                <div id="selected-repository-name" class="mt-2 text-lg font-semibold text-white">Repository</div>
                                <div id="selected-folder-label" class="mt-1 break-all font-mono text-xs text-slate-400"></div>
                                <button type="button" id="analyze-selected-folder" class="glass-btn mt-4 rounded-xl px-4 py-3 text-sm font-semibold text-slate-100">
                                    Analyze Repository
                                </button>
                            </div>
                        </section>

                        <section class="glass rounded-2xl p-5">
                            <div class="text-sm font-medium text-slate-300">GitHub link</div>
                            <p class="mt-2 text-sm leading-6 text-slate-400">Paste a public GitHub repository URL.</p>
                            <input
                                id="github-target"
                                placeholder="https://github.com/user/repo"
                                class="mt-5 w-full rounded-xl border border-white/10 bg-black/25 px-4 py-3 font-mono text-sm text-slate-100 outline-none transition focus:border-white/20"
                            >
                            <button type="submit" id="analyze-github-button" class="glass-btn mt-3 w-full rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                                Analyze GitHub Repository
                            </button>
                        </section>
                    </div>
                </form>
            </section>

            <section id="analysis-progress" class="mx-auto mt-5 hidden max-w-4xl glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">Analysis Progress</div>
                <div class="mt-4 grid gap-3 text-sm text-slate-300 md:grid-cols-5">
                    <div class="progress-stage glass rounded-xl px-4 py-3">Loading repository</div>
                    <div class="progress-stage glass rounded-xl px-4 py-3">Building dependency graph</div>
                    <div class="progress-stage glass rounded-xl px-4 py-3">Running architecture analysis</div>
                    <div class="progress-stage glass rounded-xl px-4 py-3">Calculating intelligence reports</div>
                    <div class="progress-stage glass rounded-xl px-4 py-3">Rendering dashboard</div>
                </div>
            </section>

            <div id="folder-drawer" class="fixed inset-0 z-50 hidden items-center justify-center bg-black/60 px-4 py-8 backdrop-blur-sm">
                <div class="glass glass-card max-h-[86vh] w-full max-w-3xl overflow-hidden p-5">
                    <div class="flex items-start justify-between gap-4">
                        <div>
                            <div class="text-sm font-medium text-slate-300">Select Local Repository</div>
                            <div id="folder-drawer-path" class="mt-2 break-all font-mono text-xs text-slate-400">Quick locations</div>
                        </div>
                        <button type="button" id="close-folder-drawer" class="glass-btn rounded-xl px-3 py-2 text-sm text-slate-200">Close</button>
                    </div>
                    <div class="mt-4 grid gap-3 md:grid-cols-[1fr_auto]">
                        <input
                            id="manual-local-path"
                            placeholder="~/projects/my-app"
                            class="rounded-xl border border-white/10 bg-black/25 px-4 py-3 font-mono text-sm text-slate-100 outline-none transition focus:border-white/20"
                        >
                        <button type="button" id="use-manual-local-path" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                            Use Path
                        </button>
                    </div>
                    <div id="folder-drawer-list" class="mt-4 max-h-[48vh] space-y-2 overflow-y-auto"></div>
                </div>
            </div>

        </main>
        {repository_picker_script()}
        {open_project_script()}
    </body>
    </html>
    """


@app.get("/scan-structure")
def scan_structure(path: str = ""):
    project_root = resolve_repository_path(path) if path else default_repository_path()
    return scan_project_structure(project_root)


@app.get("/analyze-drift")
def analyze_drift(path: str = ""):
    project_root = resolve_repository_path(path) if path else default_repository_path()
    return analyze_project_drift(project_root)


@app.get("/dependency-graph")
def dependency_graph(path: str = ""):
    project_root = resolve_repository_path(path) if path else default_repository_path()
    graph = build_dependency_graph(project_root)
    return {
        "project_root": project_root,
        "dependency_graph": graph
    }


@app.get("/analyze-architecture")
def analyze_architecture(path: str = "", select: str = ""):
    project_root = resolve_repository_path(path) if path else default_repository_path()
    analysis = analyze_project_architecture(project_root, selected_paths=parse_select_query(select))
    save_architecture_snapshot(analysis)
    severity_counts = analysis["severity_counts"]
    display_score = analysis["score"]

    return {
        "score": display_score,
        "raw_score": analysis["score"],
        "summary": {
            "total_issues": len(analysis["issues"]),
            "critical_severity": severity_counts["critical"],
            "high_severity": severity_counts["high"],
            "medium_severity": severity_counts["medium"],
            "low_severity": severity_counts["low"],
            "cycle_count": len(analysis["cycles"]),
            "indirect_dependency_count": len(analysis["indirect_dependencies"]),
            "hotspot_count": len(analysis["hotspot_files"])
        },
        "issues": analysis["issues"],
        "findings": analysis.get("findings", []),
        "scope": analysis.get("scope"),
        "established_pattern": analysis.get("established_pattern"),
        "architecture_type": analysis.get("architecture_type"),
        "incremental": analysis.get("incremental"),
        "architecture": {
            "classification": (analysis.get("architecture") or {}).get("classification"),
            "enough_structure": (analysis.get("architecture") or {}).get("enough_structure"),
            "confidence": (analysis.get("architecture") or {}).get("confidence"),
            "summary_path": (analysis.get("architecture") or {}).get("summary_path"),
            "layers": [
                {
                    "name": layer.get("name"),
                    "role": layer.get("role"),
                    "confidence": layer.get("confidence"),
                    "classification": layer.get("classification"),
                }
                for layer in (analysis.get("architecture") or {}).get("layers") or []
                if layer.get("role") != "unknown"
            ],
            "patterns": [
                {
                    "name": pattern.get("name"),
                    "classification": pattern.get("classification"),
                    "confidence": pattern.get("confidence"),
                }
                for pattern in (analysis.get("architecture") or {}).get("patterns") or []
            ],
        },
        "cycles": analysis["cycles"],
        "indirect_dependencies": analysis["indirect_dependencies"],
        "hotspot_files": analysis["hotspot_files"],
        "architecture_risk_model": analysis["risk_scores"],
        "priority_issues": analysis["priority_issues"],
        "file_risk_ranking": analysis["file_risk_ranking"],
        "refactor_recommendations": analysis["refactor_recommendations"],
        "dependency_graph": analysis["dependency_graph"]
    }


@app.get("/architecture-report")
def architecture_report(path: str = ""):
    project_root = resolve_repository_path(path) if path else default_repository_path()
    analysis = analyze_project_architecture(project_root)
    return build_architecture_report(analysis)


@app.get("/architecture-history")
def architecture_history():
    return build_architecture_history()


@app.get("/compare-snapshots")
def compare_snapshots(file1: str, file2: str):
    before = load_snapshot_file(file1)
    after = load_snapshot_file(file2)
    before["file"] = os.path.basename(file1)
    after["file"] = os.path.basename(file2)
    return compare_snapshot_data(before, after)


@app.get("/decisions", response_class=HTMLResponse)
def decisions(path: str):
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)

    try:
        report = generate_architecture_decisions(project_path)
        explanation = generate_architecture_explanation(project_path)
        report = attach_explanation_context_to_decisions(report, explanation)
    except Exception as exc:
        safe_error = escape(str(exc))
        return f"""
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Architecture Decisions</title>
            {liquid_glass_styles()}
            <link rel="stylesheet" href="/static/adre.css">
        </head>
        <body class="app-bg min-h-screen text-slate-100 antialiased">
            {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("decisions", encoded_path)}
            <main class="mx-auto max-w-6xl px-6 py-10">
                <section class="glass glass-card p-6">
                    <p class="text-sm font-medium uppercase tracking-wide text-white/60">Architecture Decisions</p>
                    <h1 class="mt-2 text-3xl font-semibold tracking-tight text-white">Decision report unavailable</h1>
                    <p class="mt-4 text-sm leading-6 text-slate-400">The decision engine could not aggregate this project.</p>
                    <div class="mt-4 glass rounded-xl px-4 py-3 text-sm text-slate-300">{safe_error}</div>
                </section>
            </main>
        </body>
        </html>
        """

    summary = report.get("executive_summary", {})
    health = summary.get("current_architecture_health", {})
    impact = report.get("impact_overview", {})
    decisions_html = render_decision_cards(report)
    has_structural_issues = any(
        decision_group_key(item) in {"cycles", "layer_violations"}
        for item in report.get("decisions", [])
    )
    health_score = min(int(health.get("score", 0)), 99) if has_structural_issues else int(health.get("score", 0))

    risks_html = "\n".join(
        f'<div class="glass rounded-xl px-4 py-3 text-sm leading-6 text-slate-300">{escape(risk)}</div>'
        for risk in report.get("key_risks", [])[:4]
    ) or '<div class="text-sm text-slate-400">No systemic risks detected.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Decisions</title>
        {liquid_glass_styles()}
        <style>
            .decision-details.hidden {{ display: none; }}
        </style>
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("decisions", encoded_path)}
        <main class="mx-auto max-w-6xl px-6 py-10">
            <header class="mb-8">
                <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">What to fix first</h1>
                <p class="mt-3 max-w-3xl text-sm leading-6 text-slate-300">The changes that would improve this project's structure most, ranked by impact. Each card names the files and the reason.</p>
            </header>

            <section class="grid gap-4 md:grid-cols-4">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Health</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{health_score}/100</div>
                    <p class="mt-3 text-sm text-slate-400">How tidy the structure is today. The same number as on the Review page.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Stability</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{escape(steadiness_word(health.get("stability_score", 0)))}</div>
                    <p class="mt-3 text-sm text-slate-400">How steady the most-relied-on files are (see the Stability tab).</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Trajectory</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{escape(str(summary.get("overall_trajectory", "stable")).capitalize())}</div>
                    <p class="mt-3 text-sm text-slate-400">Whether the structure is getting better or worse (see the History tab).</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">High-impact fixes</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{impact.get("high", 0)}</div>
                    <p class="mt-3 text-sm text-slate-400">Circular imports, overloaded files and layer breaks.</p>
                </div>
            </section>

            <section class="mt-6 glass glass-card p-5">
                <div class="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                    <div>
                        <div class="text-sm font-medium text-slate-400">Suggested fixes</div>
                        <p class="mt-2 text-sm text-slate-400">Open a card for the full explanation.</p>
                    </div>
                    <div class="text-xs text-slate-400">Weakest spot: {escape(str(summary.get("main_structural_weakness", "unknown")))}</div>
                </div>
                <div class="mt-5 space-y-6">{decisions_html}</div>
            </section>

            <section class="mt-6 glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">Biggest risks</div>
                <div class="mt-4 space-y-3">{risks_html}</div>
            </section>
        </main>
        {decision_card_script()}
    </body>
    </html>
    """


@app.get("/explore", response_class=HTMLResponse)
def explore(path: str):
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)

    try:
        explanation = generate_architecture_explanation(project_path)
    except Exception as exc:
        safe_error = escape(str(exc))
        return f"""
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Architecture Explorer</title>
            {liquid_glass_styles()}
            <link rel="stylesheet" href="/static/adre.css">
        </head>
        <body class="app-bg min-h-screen text-slate-100 antialiased">
            {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("overview", encoded_path)}
            <main class="mx-auto max-w-4xl px-6 py-10">
                <section class="glass glass-card p-6">
                    <p class="text-sm font-medium uppercase tracking-wide text-white/60">Architecture Explorer</p>
                    <h1 class="mt-2 text-3xl font-semibold tracking-tight text-white">Explanation unavailable</h1>
                    <p class="mt-4 text-sm leading-6 text-slate-400">The explainer could not interpret this project.</p>
                    <div class="mt-4 glass rounded-xl px-4 py-3 text-sm text-slate-300">{safe_error}</div>
                </section>
            </main>
        </body>
        </html>
        """

    patterns_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-4">
            <div class="font-semibold text-slate-100">{escape(item["name"])}</div>
            <div class="mt-2 text-sm leading-6 text-slate-400">{escape(item["explanation"])}</div>
        </div>
        """
        for item in explanation.get("core_patterns", [])
    ) or '<div class="text-sm text-slate-400">No dominant architecture patterns detected.</div>'

    subsystems_html = "\n".join(
        f"""
        <article class="glass rounded-xl px-5 py-5">
            <div class="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                    <h3 class="text-lg font-semibold text-white">{escape(item["subsystem"])}/</h3>
                    <p class="mt-1 text-sm text-slate-400">{escape(item["role"])}</p>
                </div>
                <div class="glass-btn rounded-xl px-3 py-2 text-xs font-medium text-slate-200">
                    {escape(item["risk_level"])} risk
                </div>
            </div>
            <p class="mt-4 text-sm leading-7 text-slate-300">{escape(item["story"])}</p>
            <div class="mt-4 grid gap-2 text-xs text-slate-400 sm:grid-cols-4">
                <div class="glass rounded-xl px-3 py-2">Files: {item["file_count"]}</div>
                <div class="glass rounded-xl px-3 py-2">Issues: {item["issue_count"]}</div>
                <div class="glass rounded-xl px-3 py-2">Cycles: {item["cycle_participants"]}</div>
                <div class="glass rounded-xl px-3 py-2">Hotspots: {item["hotspots"]}</div>
            </div>
        </article>
        """
        for item in explanation.get("key_subsystems", [])
    ) or '<div class="text-sm text-slate-400">No subsystem stories available.</div>'

    coupling_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-4">
            <div class="text-xs uppercase tracking-wide text-slate-400">{escape(item["type"])}</div>
            <div class="mt-2 text-sm leading-6 text-slate-300">{escape(item["explanation"])}</div>
        </div>
        """
        for item in explanation.get("coupling_explanation", [])
    ) or '<div class="text-sm text-slate-400">No coupling narrative available.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Explorer</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("overview", encoded_path)}
        <main class="mx-auto max-w-4xl px-6 py-10">
            <header class="mb-8">
                <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">How this project is built</h1>
                <p class="mt-3 max-w-3xl text-sm leading-6 text-slate-300">A plain-language tour of the layers ADRE found, how files depend on each other and where the pressure points are.</p>
            </header>

            <section class="glass glass-card p-6">
                <p class="text-sm font-medium text-slate-400">Overview</p>
                <p class="mt-4 text-lg leading-8 text-slate-200">{escape(explanation["architecture_summary"])}</p>
            </section>

            <section class="mt-6 grid gap-4 md:grid-cols-2">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Patterns found</div>
                    <div class="mt-4 space-y-3">{patterns_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">How files depend on each other</div>
                    <p class="mt-4 text-sm leading-7 text-slate-300">{escape(explanation.get("dependency_narrative", ""))}</p>
                    <div class="mt-4 space-y-3">{coupling_html}</div>
                </div>
            </section>

            <section class="mt-6 glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">Folders</div>
                <div class="mt-4 space-y-4">{subsystems_html}</div>
            </section>

            <section class="mt-6 glass glass-card p-6">
                <p class="text-sm font-medium text-slate-400">Main risk</p>
                <p class="mt-4 text-lg leading-8 text-slate-200">{escape(explanation.get("risk_narrative", ""))}</p>
            </section>
        </main>
    </body>
    </html>
    """


CI_MARKERS = ("christiangebru/architect-reviewer", "adre pr-check", "adre pr-review")


def git_file_state(project_path, file_path):
    """'committed', 'changed', 'untracked', or None outside a git repository."""
    try:
        inside = run_git_command(project_path, ["rev-parse", "--is-inside-work-tree"], check=False, timeout=10)
        if inside.returncode != 0:
            return None
        relative = os.path.relpath(file_path, project_path)
        tracked = run_git_command(project_path, ["ls-files", "--error-unmatch", "--", relative], check=False, timeout=10)
        if tracked.returncode != 0:
            return "untracked"
        status = run_git_command(project_path, ["status", "--porcelain", "--", relative], check=False, timeout=10)
        return "changed" if status.stdout.strip() else "committed"
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def ci_workflow_uses_adre(project_path):
    """True when a workflow in the project (or at its repository root) runs ADRE."""
    folders = [os.path.join(project_path, ".github", "workflows"), os.path.dirname(workflow_path(project_path))]
    names = []
    for workflows in dict.fromkeys(os.path.realpath(folder) for folder in folders):
        try:
            names.extend(os.path.join(workflows, name) for name in sorted(os.listdir(workflows)))
        except OSError:
            continue
    for name in names:
        if not name.endswith((".yml", ".yaml")):
            continue
        try:
            with open(name, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(200000)
        except OSError:
            continue
        if any(marker in text for marker in CI_MARKERS):
            return True
    return False


def onboarding_steps(project_path):
    """The first-run path. In a git repository nothing needs saving: reviews
    learn the architecture from the last commit (or the PR's base branch);
    a committed baseline is an optional way to pin it."""
    baseline_file = resolve_baseline_path(project_path)
    has_baseline = os.path.isfile(baseline_file)
    git_state = git_file_state(project_path, baseline_file)
    in_git = git_state is not None
    steps = []
    if not in_git:
        steps.append({
            "key": "baseline",
            "title": "Save the architecture baseline",
            "detail": "This folder is not a git repository, so ADRE needs a saved snapshot of today's architecture to compare against.",
            "done": has_baseline or os.path.isfile(declared_path(project_path)),
        })
    steps.append({
        "key": "review",
        "title": "Review your current changes",
        "detail": (
            "Checks your uncommitted changes against the architecture of the last commit. Fix a finding, or accept it with a reason."
            if in_git else "Shows drift against the saved baseline. Fix a finding, or accept it with a reason."
        ),
        "done": None,
    })
    if in_git:
        steps.append({
            "key": "branch",
            "title": "Review a branch before opening a pull request",
            "detail": "The same check the GitHub Action runs, on your checked-out branch.",
            "done": None,
        })
        ci_file = workflow_path(project_path)
        ci_state = git_file_state(project_path, ci_file) if os.path.isfile(ci_file) else None
        if ci_state in ("untracked", "changed"):
            steps.append({
                "key": "ci_push",
                "title": "Check every pull request on GitHub",
                "detail": "The check is added to {0}. Commit and push it; pull requests are checked from then on.".format(WORKFLOW_REL_PATH),
                "done": False,
                "command": ci_commit_command(project_path, ci_file),
            })
        else:
            steps.append({
                "key": "ci",
                "title": "Check every pull request on GitHub",
                "detail": "One click adds a GitHub workflow file to this repository; then you commit and push it. No other setup is needed.",
                "done": ci_workflow_uses_adre(project_path),
            })
        pinned_detail = {
            "untracked": "Saved but not committed: commit .adre/baseline.json on your main branch.",
            "changed": "The saved baseline has uncommitted changes: commit them on your main branch.",
        }.get(git_state if has_baseline else None,
              "Optional. Without it ADRE learns the architecture from your main branch on every PR. "
              "A committed baseline pins today's architecture so merged drift cannot become the new normal.")
        steps.append({
            "key": "baseline",
            "title": "Pin today's architecture (optional)",
            "detail": pinned_detail,
            "done": has_baseline and git_state == "committed",
            "optional": True,
        })
    return steps


def ci_snippet(project_path):
    return workflow_yaml(project_path)


def ci_commit_command(project_path, ci_file):
    relative = posix_path(os.path.relpath(ci_file, os.path.realpath(project_path)))
    commands = ["git add {0}".format(relative), 'git commit -m "Add ADRE architecture check"', "git push"]
    # Windows PowerShell 5 does not know "&&"; pasted lines run one by one.
    return ("\n" if os.name == "nt" else " && ").join(commands)


def add_workflow(path):
    project_path = resolve_repository_path(path)
    ensure_repository_context(project_path)
    if git_root(project_path) is None:
        return HTMLResponse("This folder is not a git repository, so there is nothing to push to GitHub.", status_code=400)
    try:
        path, outcome = write_workflow(project_path)
    except (OSError, ValueError) as exc:
        return HTMLResponse("The workflow could not be written: {0}".format(escape(str(exc))), status_code=500)
    if outcome == "exists" and not ci_workflow_uses_adre(project_path):
        return HTMLResponse(
            "{0} already exists and does not run ADRE; it was left unchanged.".format(escape(path)), status_code=409
        )
    return RedirectResponse("/dashboard?path={0}".format(quote(project_path)), status_code=303)


def onboarding_action(project_path, encoded_path, select, step, primary=False):
    """The button (or command) that completes one setup step."""
    strong = "glass-btn source-btn rounded-xl px-4 py-2 text-sm font-semibold"
    plain = "glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200"
    key = step["key"]
    if step.get("command"):
        return '<pre class="glass w-full overflow-x-auto rounded-xl p-3 font-mono text-xs text-slate-200">{0}</pre>'.format(escape(step["command"]))
    if key == "baseline":
        return post_button("/save-baseline", {"path": project_path, "select": select or None}, "Save baseline", strong)
    if key == "review":
        extra = "&select={0}".format(quote(select)) if select else ""
        return '<a href="/review?path={0}{1}" class="{2}">Open review</a>'.format(encoded_path, extra, plain)
    if key == "branch":
        return '<a href="/review-branch?path={0}" class="{1}">Review a branch</a>'.format(encoded_path, plain)
    if key == "ci":
        button = post_button("/add-workflow", {"path": project_path}, "Add the GitHub check", strong)
        if primary:
            return button
        return button + (
            '<details class="w-full"><summary class="glass-btn inline-flex cursor-pointer rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Show the file it adds</summary>'
            '<p class="mt-3 text-xs text-slate-400">It adds <code>.github/workflows/architecture.yml</code>:</p>'
            '<pre class="glass mt-2 overflow-x-auto rounded-xl p-3 font-mono text-xs text-slate-200">{0}</pre></details>'
        ).format(escape(ci_snippet(project_path)))
    return ""


def render_onboarding(project_path, encoded_path, select="", steps=None, compact=False):
    steps = onboarding_steps(project_path) if steps is None else steps
    trackable = [step for step in steps if step["done"] is not None and not step.get("optional")]
    if not compact and trackable and all(step["done"] for step in trackable):
        return ""
    done_count = sum(1 for step in trackable if step["done"])
    items = []
    for number, step in enumerate(steps, start=1):
        if step["done"]:
            marker = '<span class="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-emerald-500/20 text-sm text-emerald-200">✓</span>'
        else:
            marker = '<span class="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-white/20 text-sm text-slate-300">{0}</span>'.format(number)
        action = "" if step["done"] else onboarding_action(project_path, encoded_path, select, step)
        items.append(
            '<li class="flex gap-4" data-onboarding-step="{key}" data-done="{done}">{marker}<div class="min-w-0 flex-1">'
            '<div class="font-medium {title_class}">{title}</div>'
            '<p class="mt-1 text-sm leading-6 text-slate-400">{detail}</p>'
            '{action}</div></li>'.format(
                key=escape(step["key"], quote=True),
                done="yes" if step["done"] else "no",
                marker=marker,
                title_class="text-slate-400 line-through" if step["done"] else "text-slate-100",
                title=escape(step["title"]),
                detail=escape(step["detail"]),
                action='<div class="mt-3 flex flex-wrap gap-2">{0}</div>'.format(action) if action else "",
            )
        )
    listing = '<ol class="space-y-5">{0}</ol>'.format("".join(items))
    if compact:
        return listing
    return f"""
            <section class="glass glass-card mb-6 p-6" data-onboarding>
                <div class="flex flex-wrap items-baseline justify-between gap-3">
                    <div>
                        <div class="text-sm font-medium uppercase tracking-wide text-white/60">Get started</div>
                        <h2 class="mt-1 text-xl font-semibold text-white">Protect this repository from architecture drift</h2>
                    </div>
                    <div class="text-xs text-slate-400">{done_count} of {len(trackable)} set up</div>
                </div>
                <div class="mt-5">{listing}</div>
            </section>
    """


def plural(count, one, many=None):
    return "{0} {1}".format(count, one if count == 1 else (many or one + "s"))


def inline_code(text):
    """Escape text and turn `backticked` spans into <code>."""
    return re.sub(r"`([^`]*)`", r"<code>\1</code>", escape(str(text or "")))


def home_relative(path):
    home = os.path.expanduser("~")
    path = str(path or "")
    return "~" + path[len(home):] if path == home or path.startswith(home + os.sep) else path


def render_finding_cards(project_path, issues, accept=None, diff_base=None):
    """New-drift findings: what happened, why it matters, how to fix, and
    the actions (open in editor, show code, accept with reason)."""
    cards = []
    for index, issue in enumerate(issues[:25], start=1):
        title_for_note = FINDING_TITLES.get(issue.get("issue_type")) or issue_title(issue)
        imported = issue.get("imported") or ""
        note = "{0}: imports {1}".format(title_for_note, imported) if imported and " -> " not in imported else title_for_note
        preview = code_preview(project_path, issue, diff_base=diff_base, note=note)
        targets = source_targets(project_path, issue, preview)
        severity = issue.get("severity", "low")
        title = FINDING_TITLES.get(issue.get("issue_type")) or issue_title(issue)
        location = issue.get("file") or "unknown"
        if issue.get("line"):
            location = "{0}:{1}".format(location, issue["line"])
        happened = issue.get("problem") or issue.get("reason") or short_issue_explanation(issue)
        why = issue.get("why_it_matters") or ""
        reason = issue.get("reason") or ""
        evidence = [item for item in (issue.get("evidence") or []) if item]
        if reason and reason != happened:
            evidence.insert(0, reason)
        evidence_html = "".join('<li class="font-mono text-xs text-slate-300">{0}</li>'.format(escape(item)) for item in evidence[:6])
        established = issue.get("established") or issue.get("established_pattern") or ""
        rows = [("What happened", escape(happened))]
        if why:
            rows.append(("Why it matters", escape(why)))
        rows.append(("How to fix", inline_code(fix_hint(issue))))
        rows_html = "".join(
            '<div class="finding-row"><dt>{0}</dt><dd>{1}</dd></div>'.format(label, value) for label, value in rows
        )
        details_html = ""
        if evidence_html or established:
            details_html = (
                '<details class="mt-3"><summary class="cursor-pointer text-xs text-slate-400 hover:text-slate-200">Evidence</summary>'
                '<ul class="mt-2 space-y-1">{0}</ul>{1}</details>'
            ).format(
                evidence_html,
                '<div class="mt-2 text-xs text-slate-400">Established path: <span class="font-mono text-slate-300">{0}</span></div>'.format(escape(established))
                if established else "",
            )
        cards.append(
            f"""
            <article class="finding-card severity-edge-{escape(severity)}" data-issue-card data-finding>
                <div class="flex flex-wrap items-center gap-2">
                    <span class="severity-badge severity-{escape(severity)}">{escape(severity)}</span>
                    <h3 class="text-base font-semibold text-white">{escape(title)}</h3>
                </div>
                <div class="mt-1 break-all font-mono text-xs text-slate-400">{escape(location)}</div>
                <dl class="mt-4 space-y-3">{rows_html}</dl>
                <div id="finding-preview-{index}" class="code-preview is-open" data-code-preview>
                    <div class="code-preview-inner">
                        {preview["html"]}
                    </div>
                </div>
                {details_html}
                <div class="mt-4 flex flex-wrap items-center gap-2">
                    {post_button("/open", targets["open_fields"], "Open in editor", "glass-btn source-btn rounded-xl px-4 py-2 text-sm font-semibold")}
                    <button type="button" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200"
                        data-preview-button data-show-label="Show code" data-hide-label="Hide code"
                        aria-expanded="true" aria-controls="finding-preview-{index}">Hide code</button>
                    <button type="button" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-300"
                        data-copy-path-button data-copy-path="{escape(targets["absolute_path"], quote=True)}">Copy path</button>
                </div>
                {render_accept_form(project_path, issue, accept) if accept is not None else ""}
            </article>
            """
        )
    if len(issues) > 25:
        cards.append('<p class="text-sm text-slate-400">{0} more not shown; run <code>adre review</code> for the full list.</p>'.format(len(issues) - 25))
    return "\n".join(cards)


def render_status_hero(tone, headline, detail, badge="", actions=""):
    icons = {"pass": "✓", "fail": "✕", "warn": "!", "setup": "→", "error": "!"}
    return f"""
            <section class="status-hero status-{tone}" data-status="{tone}">
                <div class="status-icon" aria-hidden="true">{icons.get(tone, "•")}</div>
                <div class="min-w-0 flex-1">
                    <div class="flex flex-wrap items-center gap-3">
                        <h2 class="text-2xl font-semibold tracking-tight text-white md:text-3xl">{escape(headline)}</h2>
                        {badge}
                    </div>
                    <div class="mt-2 max-w-3xl text-sm leading-6 text-slate-300">{detail}</div>
                    {f'<div class="mt-4 flex flex-wrap gap-2">{actions}</div>' if actions else ""}
                </div>
            </section>
    """


def render_setup_bar(project_path, encoded_path, select=""):
    """The first-run checklist as a slim bar: progress, the next step and
    its button, with every step one click away."""
    steps = [step for step in onboarding_steps(project_path) if step["key"] != "review"]
    trackable = [step for step in steps if step["done"] is not None and not step.get("optional")]
    if not trackable or all(step["done"] for step in trackable):
        return ""
    done_count = sum(1 for step in trackable if step["done"])
    next_step = next(step for step in trackable if not step["done"])
    full_list = render_onboarding(project_path, encoded_path, select, steps=steps, compact=True)
    next_action = onboarding_action(project_path, encoded_path, select, next_step, primary=True)
    return f"""
            <section class="setup-bar" data-onboarding>
                <div class="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                    <div class="min-w-0">
                        <div class="text-xs font-medium uppercase tracking-wide text-sky-200/80">Finish setting up · {done_count} of {len(trackable)} done</div>
                        <div class="mt-1 font-medium text-white">Next: {escape(next_step["title"])}</div>
                        {"" if next_step.get("command") else '<p class="mt-1 text-sm leading-6 text-slate-400">{0}</p>'.format(escape(next_step["detail"]))}
                    </div>
                    {"" if next_step.get("command") else '<div class="flex shrink-0 flex-wrap gap-2">{0}</div>'.format(next_action)}
                </div>
                {'<p class="mt-2 text-sm leading-6 text-slate-400">{0}</p><div class="mt-2">{1}</div>'.format(escape(next_step["detail"]), next_action) if next_step.get("command") else ""}
                <details class="mt-3">
                    <summary class="cursor-pointer text-xs text-slate-400 hover:text-slate-200">All setup steps</summary>
                    <div class="mt-3">{full_list}</div>
                </details>
            </section>
    """


def render_layer_picture(comparison, drift):
    """The established architecture as stacked layers; layers touched by a
    finding are outlined."""
    summary = (comparison or {}).get("baseline_summary_path") or ""
    involved = set()
    for item in drift or []:
        involved.update(name for name in (item.get("layer"), item.get("imported_layer")) if name)
    layers = [part.strip() for part in summary.split("->")] if "->" in summary else []
    if layers:
        blocks = []
        for position, name in enumerate(layers):
            mark = " layer-involved" if name in involved else ""
            blocks.append('<div class="layer-block{0}" data-layer="{1}">{1}</div>'.format(mark, escape(name)))
            if position < len(layers) - 1:
                blocks.append('<div class="layer-arrow" aria-hidden="true">↓</div>')
        picture = '<div class="layer-stack">{0}</div>'.format("".join(blocks))
        caption = "Each layer may use the layers below it. Code should not skip a layer or point back up."
    else:
        picture = '<div class="text-sm text-slate-300">{0}</div>'.format(escape(summary or "Not enough structure to show layers yet."))
        caption = ""
    if comparison and comparison.get("baseline_inferred_from"):
        source = "Learned from the last commit."
    elif comparison and comparison.get("rules_only"):
        source = "From your rules in .adre/architecture.json."
    elif comparison:
        source = "From the saved baseline (.adre/baseline.json)."
    else:
        source = ""
    return picture, caption, source


def review_verdict(comparison):
    """(tone, headline, detail, badge, short verdict) for a working-tree review."""
    drift = comparison.get("drift") or []
    warnings = comparison.get("warnings") or []
    stale_fails = bool(comparison.get("stale_accepted")) and comparison.get("fail_on_stale")
    inferred = bool(comparison.get("baseline_inferred_from"))
    against = "the last commit" if inferred else "the saved baseline"
    compared = (
        "Your uncommitted changes, compared with the last commit." if inferred
        else "Your code, compared with the saved architecture." if not comparison.get("rules_only")
        else "Every dependency, checked against your rules."
    )
    if drift:
        verdict = "{0} architectural drift finding(s) versus {1}.".format(len(drift), against)
        headline = "{0} {1} your architecture".format(plural(len(drift), "change"), "breaks" if len(drift) == 1 else "break")
        return "fail", headline, compared + " Fix each one below, or accept it with a reason.", status_badge("Drift", "fail"), verdict
    if warnings and not stale_fails:
        verdict = "No drift at or above the fail-on threshold; {0} lower-severity warning(s).".format(len(warnings))
        return "warn", "Nothing breaks your architecture", compared + " {0} below your fail-on level {1} listed as warnings.".format(
            plural(len(warnings), "smaller finding"), "is" if len(warnings) == 1 else "are"
        ), status_badge("Pass with warnings", "warn"), verdict
    if stale_fails:
        verdict = "No drift, but stale accepted exceptions fail the review."
        return "warn", "Some accepted exceptions are out of date", "They no longer match any code. Remove them from .adre/accepted.json.", status_badge("Stale exceptions", "warn"), verdict
    verdict = "No architectural drift versus {0}.".format(against)
    headline = "Your changes keep the architecture" if inferred else "Your code keeps the architecture"
    return "pass", headline, compared, status_badge("Pass", "pass"), verdict


def render_project_details(project_path, encoded_path, analysis, select):
    """Whole-project numbers that are not about your change, folded away."""
    severity_counts = analysis.get("severity_counts") or {}
    top_risks = analysis.get("file_risk_ranking", [])[:5]
    recommendations = analysis.get("refactor_recommendations", [])[:5]
    top_risks_html = "\n".join(
        '<div class="glass rounded-xl px-4 py-3"><div class="flex items-start justify-between gap-4"><div class="min-w-0">'
        '<div class="break-all font-medium text-slate-100">{0}</div><div class="mt-1 text-xs text-slate-400">{1}</div></div>'
        '<div class="text-lg font-semibold text-white">{2}</div></div></div>'.format(
            escape(item["file"]), escape(", ".join(item.get("reasons", []))), item["risk_score"]
        )
        for item in top_risks
    ) or '<div class="text-sm text-slate-400">No high-risk files.</div>'
    recommendations_html = "\n".join(
        '<div class="glass rounded-xl px-4 py-3"><div class="font-medium text-slate-100">{0}</div>'
        '<div class="mt-1 text-sm leading-6 text-slate-400">{1}</div></div>'.format(escape(item["title"]), escape(item["expected_benefit"]))
        for item in recommendations
    ) or '<div class="text-sm text-slate-400">No refactors suggested.</div>'
    counts = " · ".join(
        "{0} {1}".format(severity_counts.get(level, 0), level) for level in ("critical", "high", "medium", "low")
    )
    existing = analysis.get("issues") or []
    scope_html = render_scope_panel(analysis.get("scope"), encoded_path, select_value=select)
    architecture_html = render_architecture_panel(analysis.get("architecture"), encoded_path, select_value=select, show_actions=False)
    return f"""
            <details class="project-details mt-8" data-project-details>
                <summary class="glass glass-card flex cursor-pointer flex-wrap items-center justify-between gap-3 px-5 py-4">
                    <span>
                        <span class="block font-medium text-white">Whole-project details</span>
                        <span class="block text-sm text-slate-400">Health score, problems that already exist, risky files and what was analyzed. Not about your change.</span>
                    </span>
                    <span class="text-sm text-slate-300">Health {analysis.get("score", 0)}/100 · {plural(len(existing), "existing problem")}</span>
                </summary>
                <div class="mt-4 space-y-6">
                    <section class="glass glass-card p-5">
                        <div class="text-sm font-medium text-slate-300">Health score</div>
                        <div class="mt-2 text-4xl font-semibold text-white">{analysis.get("score", 0)}<span class="text-xl text-slate-400">/100</span></div>
                        <p class="mt-2 text-sm text-slate-400">How tidy the whole codebase is today ({escape(counts)} problems). It does not decide whether a change passes.</p>
                    </section>
                    <section class="glass glass-card p-5">
                        <div class="text-sm font-medium text-slate-300">Problems that already exist ({len(existing)})</div>
                        <p class="mt-1 text-sm text-slate-400">Already in the code before your change, so they never fail a review.</p>
                        <div class="mt-4 space-y-4">{render_issue_cards(project_path, existing)}</div>
                    </section>
                    <section class="grid gap-4 lg:grid-cols-2">
                        <div class="glass glass-card p-5"><div class="text-sm font-medium text-slate-300">Riskiest files</div><div class="mt-4 space-y-3">{top_risks_html}</div></div>
                        <div class="glass glass-card p-5"><div class="text-sm font-medium text-slate-300">Suggested refactors</div><div class="mt-4 space-y-3">{recommendations_html}</div></div>
                    </section>
                    {scope_html}
                    {architecture_html}
                </div>
            </details>
    """


def project_page(path, select="", accepted=""):
    """The project page: is the current change OK, what to do about it,
    then setup and whole-project details. /dashboard and /review render it."""
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)
    selected_paths = parse_select_query(select)
    result = review_working_tree(project_path, selected_paths=selected_paths)
    analysis = result.get("analysis") or analyze_project_architecture(project_path, selected_paths=selected_paths)
    comparison = result.get("comparison") or {}
    drift = comparison.get("drift") or []
    extra = "&select={0}".format(quote(select)) if select else ""
    check_again = '<a href="/dashboard?path={0}{1}" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Check again</a>'.format(encoded_path, extra)
    branch_link = '<a href="/review-branch?path={0}" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Review a branch</a>'.format(encoded_path)
    save_label = "Update saved baseline" if os.path.isfile(resolve_baseline_path(project_path)) else "Save as baseline"
    save_button = post_button(
        "/save-baseline",
        {"path": project_path, "select": select or None},
        save_label,
        "glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200",
        confirm="Save the current architecture as the accepted baseline (.adre/baseline.json)?",
    )
    status_code = 200
    accept = {"return_to": "review", "select": select}

    if result["status"] == "no_baseline":
        hero = render_status_hero(
            "setup",
            "Save today's architecture to start checking",
            "No baseline saved. This folder is not a git repository, so ADRE needs a saved snapshot of today's architecture "
            "(<code>.adre/baseline.json</code>) to compare future changes against.",
            actions=post_button("/save-baseline", {"path": project_path, "select": select or None}, "Save baseline",
                                "glass-btn source-btn rounded-xl px-4 py-2 text-sm font-semibold"),
        )
        findings_html = ""
    elif result["status"] != "ok":
        hero = render_status_hero(
            "error", "Review could not run",
            '<span class="text-rose-200">{0}</span>'.format(escape(result.get("error") or "Unknown error.")),
            actions=check_again,
        )
        findings_html = ""
        status_code = 400
    else:
        tone, headline, detail, badge, verdict = review_verdict(comparison)
        summary = comparison.get("summary") or ""
        detail_html = escape(detail) + '<div class="mt-1 text-xs text-slate-400" data-verdict>{0}{1}</div>'.format(
            escape(verdict), (" " + escape(summary)) if summary and summary != verdict and drift else ""
        )
        hero = render_status_hero(tone, headline, detail_html + accepted_notice(accepted), badge=badge, actions=check_again + branch_link)
        warnings_html = render_warning_section(project_path, comparison, accept)
        findings_html = ""
        if drift:
            findings_html = '<section class="mt-6 space-y-4" data-drift-findings>{0}</section>'.format(
                render_finding_cards(project_path, drift, accept=accept)
            )
        findings_html += warnings_html
        # Where the architecture came from is shown on the "Your architecture" card.
        extras = render_review_extras(comparison, show_inferred=False)
        if extras:
            findings_html += '<div class="mt-6 space-y-4">{0}</div>'.format(extras)

    picture, caption, source = render_layer_picture(comparison if result["status"] == "ok" else None, drift)
    if result["status"] != "ok":
        architecture = analysis.get("architecture") or {}
        picture, caption, _ = render_layer_picture({"baseline_summary_path": architecture.get("summary_path") or ""}, [])
        source = "What ADRE sees in the code today."
    architecture_card = f"""
            <section class="glass glass-card mt-6 p-5" data-layer-picture>
                <div class="flex flex-wrap items-start justify-between gap-3">
                    <div>
                        <div class="text-sm font-medium text-slate-300">Your architecture</div>
                        <div class="mt-1 text-xs text-slate-400">{escape(source)}</div>
                    </div>
                    <div class="flex flex-wrap gap-2">
                        <a href="/rules?path={encoded_path}" class="glass-btn rounded-xl px-3 py-2 text-sm text-slate-200">Edit rules</a>
                        {save_button.replace("px-4 py-2", "px-3 py-2")}
                    </div>
                </div>
                <div class="mt-4">{picture}</div>
                {f'<p class="mt-3 text-xs text-slate-400">{escape(caption)}</p>' if caption else ""}
            </section>
    """
    name = repo_context.get("name") if repo_context else os.path.basename(project_path)
    body = f"""
            <header class="mb-6">
                <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">{escape(name or "Project")}</h1>
                <p class="mt-1 break-all font-mono text-xs text-slate-400">{escape(home_relative(project_path))}</p>
            </header>
            {hero}
            {findings_html}
            {render_setup_bar(project_path, encoded_path, select)}
            {architecture_card}
            {render_project_details(project_path, encoded_path, analysis, select)}
    """
    page = page_shell("{0} · ADRE".format(name or "Project"), encoded_path, repo_context, body, active="review")
    return page if status_code == 200 else HTMLResponse(page, status_code=status_code)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(path: str, select: str = "", accepted: str = ""):
    return project_page(path, select, accepted)


def save_baseline(path: str, select: str = ""):
    project_path = resolve_repository_path(path)
    ensure_repository_context(project_path)
    selected_paths = parse_select_query(select)
    analysis = analyze_project_architecture(project_path, selected_paths=selected_paths)
    baseline = analysis.get("architecture")
    if not baseline:
        return HTMLResponse("Analysis did not produce an architecture baseline.", status_code=500)
    save_architecture_baseline(baseline)
    encoded_path = quote(project_path)
    extra = "&select={0}".format(quote(select)) if select else ""
    return RedirectResponse("/dashboard?path={0}{1}".format(encoded_path, extra), status_code=303)


def page_shell(title, encoded_path, repo_context, body, width="max-w-6xl", active=None):
    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{escape(title)}</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active=active)}
        <main class="mx-auto {width} px-4 py-8 md:px-6 md:py-10">
            {body}
        </main>
        {issue_card_script()}
    </body>
    </html>
    """


def status_badge(label, tone):
    tones = {
        "pass": "border-emerald-300/30 bg-emerald-950/30 text-emerald-200",
        "fail": "border-rose-300/30 bg-rose-950/30 text-rose-200",
        "warn": "border-amber-300/30 bg-amber-950/30 text-amber-200",
    }
    return '<span class="rounded-full border px-3 py-1 text-xs font-semibold uppercase tracking-wide {0}">{1}</span>'.format(
        tones.get(tone, tones["warn"]), escape(label)
    )


def render_review_extras(comparison, notes=None, show_inferred=True):
    """Declared rules, accepted exceptions and stale entries: the same
    information `adre review` and the GitHub check show."""
    comparison = comparison or {}
    sections = []
    truncation = comparison.get("truncation") or {}
    if truncation:
        unreviewed = truncation.get("unreviewed_changed_files") or []
        listing = (
            '<div class="mt-2 break-all font-mono text-xs text-amber-100/80">Not reviewed: {0}</div>'.format(
                escape(", ".join(unreviewed[:20]) + (" …" if len(unreviewed) > 20 else ""))
            )
            if unreviewed else ""
        )
        sections.append(
            '<div class="rounded-xl border border-amber-300/30 bg-amber-950/30 px-4 py-3 text-sm leading-6 text-amber-200" data-truncation>'
            '{0}{1}</div>'.format(escape(truncation.get("message") or "The analysis hit the file limit."), listing)
        )
    rule_lines = []
    if comparison.get("declared_rules"):
        rule_lines.append("Declared architecture from <code>.adre/architecture.json</code> is applied.")
    if comparison.get("rules_only"):
        rule_lines.append("No saved baseline: checking every current dependency against the declared rules only.")
    if comparison.get("baseline_inferred_from") and show_inferred:
        rule_lines.append(
            "No saved baseline: the architecture was learned from the last commit, so only uncommitted changes are reviewed. "
            "Save a baseline to pin today's architecture."
        )
    for note in notes or []:
        rule_lines.append(escape(note))
    if rule_lines:
        sections.append(
            '<div class="glass rounded-xl px-4 py-3 text-sm leading-6 text-slate-300">{0}</div>'.format("<br>".join(rule_lines))
        )
    accepted = comparison.get("accepted_drift") or []
    if accepted:
        rows = "".join(
            '<li class="glass rounded-xl px-4 py-3"><div class="font-mono text-xs text-slate-200">{changed}</div>'
            '<div class="mt-1 text-xs text-slate-400">{kind} · accepted: {reason}</div></li>'.format(
                changed=escape(item.get("changed") or item.get("file") or ""),
                kind=escape(item.get("issue_type") or "drift"),
                reason=escape((item.get("accepted_by") or {}).get("reason") or ""),
            )
            for item in accepted
        )
        sections.append(
            '<section class="glass glass-card p-5"><div class="text-sm font-medium text-slate-400">'
            'Accepted exceptions ({0})</div><p class="mt-2 text-xs text-slate-400">Matched by entries in '
            '<code>.adre/accepted.json</code>; they do not fail the review.</p><ul class="mt-4 space-y-2">{1}</ul></section>'.format(len(accepted), rows)
        )
    stale = comparison.get("stale_accepted") or []
    if stale:
        rows = "".join(
            '<li class="glass rounded-xl px-4 py-3"><div class="font-mono text-xs text-slate-200">entry {index}: {source} → {target}</div>'
            '<div class="mt-1 text-xs text-slate-400">{reason}</div></li>'.format(
                index=escape(str(rule.get("index"))),
                source=escape(rule.get("from") or ""),
                target=escape(rule.get("to") or ""),
                reason=escape(rule.get("reason") or ""),
            )
            for rule in stale
        )
        consequence = "They fail the review because <code>fail_on_stale</code> is on." if comparison.get("fail_on_stale") else "Remove them so they cannot hide a future regression."
        sections.append(
            '<section class="glass glass-card p-5"><div class="text-sm font-medium text-amber-200">'
            'Stale accepted exceptions ({0})</div><p class="mt-2 text-xs text-slate-400">These entries no longer match any dependency. {1}</p>'
            '<ul class="mt-4 space-y-2">{2}</ul></section>'.format(len(stale), consequence, rows)
        )
    return "\n".join(sections)


def render_warning_section(project_path, result, accept, diff_base=None):
    """Findings below the fail-on threshold: shown, not failing."""
    warnings = result.get("warnings") or []
    if not warnings:
        return ""
    return f"""
            <section class="glass glass-card mt-6 p-5" data-warnings>
                <div class="text-sm font-medium text-amber-200">Warnings ({len(warnings)})</div>
                <p class="mt-2 text-xs text-slate-400">
                    Below the fail-on threshold <code>{escape(str(result.get("fail_on") or ""))}</code>
                    ({escape(result.get("fail_on_description") or "")}). Change it with <code>--fail-on</code>,
                    <code>ADRE_FAIL_ON</code> or the action's <code>fail-on</code> input.
                </p>
                <div class="mt-5 space-y-4">{render_finding_cards(project_path, warnings, accept=accept, diff_base=diff_base)}</div>
            </section>
    """


def accepted_notice(state):
    messages = {
        "added": "Added to {0}. Commit it on this branch so the pull-request check accepts the finding too.",
        "exists": "{0} already has that entry.",
    }
    if state not in messages:
        return ""
    return '<p class="mt-3 rounded-xl border border-emerald-300/30 bg-emerald-950/30 px-4 py-2 text-sm text-emerald-200">{0}</p>'.format(
        escape(messages[state].format(accepted_rel_path()))
    )


def accept_finding(fields):
    """Handle the 'Accept with reason' form: write accepted.json, go back."""
    project_path = resolve_repository_path(fields.get("path", ""))
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)
    if fields.get("return_to") == "branch":
        back = "/review-branch?path={0}&base={1}".format(encoded_path, quote(fields.get("base", "")))
    else:
        select = fields.get("select", "")
        back = "/review?path={0}{1}".format(encoded_path, "&select={0}".format(quote(select)) if select else "")
    if not os.path.isdir(project_path):
        return HTMLResponse("Repository not found.", status_code=404)
    try:
        state = add_accepted_entry(
            project_path, fields.get("from", ""), fields.get("to", ""), fields.get("type", ""), fields.get("reason", "")
        )
    except (OSError, ValueError) as exc:
        body = f"""
            <h1 class="text-3xl font-semibold text-white">Exception not saved</h1>
            <p class="mt-4 text-sm leading-6 text-rose-200">{escape(str(exc))}</p>
            <div class="mt-6"><a href="{escape(back, quote=True)}" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">Back to the review</a></div>
        """
        return HTMLResponse(page_shell("Exception not saved", encoded_path, repo_context, body, width="max-w-3xl"), status_code=400)
    return RedirectResponse("{0}&accepted={1}".format(back, state), status_code=303)


@app.get("/review", response_class=HTMLResponse)
def review_against_baseline(path: str, select: str = "", accepted: str = ""):
    return project_page(path, select, accepted)


def suggested_base_ref(project_path):
    """origin's default branch if known, else main or master."""
    try:
        head = run_git(project_path, ["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"])
        if head:
            return head
    except (OSError, subprocess.CalledProcessError):
        pass
    for candidate in ("origin/main", "main", "origin/master", "master"):
        try:
            run_git(project_path, ["rev-parse", "--verify", "--quiet", candidate + "^{commit}"])
            return candidate
        except (OSError, subprocess.CalledProcessError):
            continue
    return "main"


@app.get("/review-branch", response_class=HTMLResponse)
def review_branch(path: str, base: str = "", accepted: str = ""):
    """The pull-request review the GitHub Action runs, for the checked-out branch."""
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)
    base = (base or "").strip()
    suggested = base or suggested_base_ref(project_path)
    form = f"""
            <form action="/review-branch" method="get" class="mt-5 flex flex-wrap items-end gap-3">
                <input type="hidden" name="path" value="{escape(project_path, quote=True)}">
                <label class="text-sm text-slate-300">
                    <span class="block text-xs uppercase tracking-wide text-slate-400">Base branch or commit</span>
                    <input name="base" value="{escape(suggested, quote=True)}" class="glass mt-1 rounded-xl px-4 py-3 font-mono text-sm text-slate-100" />
                </label>
                <button type="submit" class="glass-btn source-btn rounded-xl px-5 py-3 text-sm font-semibold">Review current branch</button>
            </form>
    """
    header = f"""
            <header class="mb-8">
                <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Review a branch</h1>
                <p class="mt-4 max-w-3xl text-sm leading-6 text-slate-300">
                    Compares the checked-out branch (HEAD) with a base branch, exactly like the pull-request check:
                    only drift that this branch adds is reported, renamed files are matched, and the baseline and
                    declared rules come from the base commit.
                </p>
                {form}
            </header>
    """
    if not base:
        return page_shell("Review a branch", encoded_path, repo_context, header, width="max-w-5xl", active="review")

    result = review_pull_request(project_path, base, "HEAD")
    status = result.get("status") or "ERROR"
    tone = {"PASS": "pass", "DRIFT": "fail"}.get(status, "warn")
    drift = result.get("drift") or []
    notes = []
    if result.get("comparison_mode") == "baseline_snapshot":
        notes.append("The base tree could not be analyzed, so the saved baseline's edges were used: {0}".format(result.get("base_analysis_error") or ""))
    if result.get("renamed_files"):
        notes.append("{0} renamed file(s) were matched to their old paths.".format(len(result["renamed_files"])))
    if result.get("working_tree_dirty"):
        notes.append("The working tree has uncommitted changes; they are included in this review.")
    if result.get("baseline_source") == "inferred_from_base":
        notes.append("No saved baseline: the architecture was learned from the base branch. Commit .adre/baseline.json to pin it.")
    if result.get("declared_file_changed"):
        notes.append("This branch changes .adre/architecture.json; declared rules come from the base, so the change applies after merge.")
    if result.get("accepted_file_changed"):
        notes.append("This branch changes .adre/accepted.json; check the accepted exceptions below.")
    details = "Base {0} · HEAD {1} · {2} changed file(s)".format(
        (result.get("base_sha") or base)[:12], (result.get("head_sha") or "HEAD")[:12], len(result.get("changed_files") or [])
    )
    body = header + f"""
            <section class="glass glass-card mb-6 p-5">
                <div class="flex flex-wrap items-center gap-3">
                    {status_badge(status.replace("_", " "), tone)}
                    <span class="text-sm text-slate-300">{escape(result.get("summary") or "")}</span>
                </div>
                <p class="mt-3 font-mono text-xs text-slate-400">{escape(details)}</p>
                {accepted_notice(accepted)}
            </section>
            <section class="glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">New drift on this branch</div>
                <div class="mt-5 space-y-4">
                    {render_finding_cards(project_path, drift, accept={"return_to": "branch", "base": base}, diff_base=base) if drift else '<div class="text-sm text-slate-400">No new drift.</div>'}
                </div>
            </section>
            {render_warning_section(project_path, result, {"return_to": "branch", "base": base}, diff_base=base)}
            <div class="mt-6 space-y-6">{render_review_extras(result, notes)}</div>
    """
    return page_shell("Review a branch", encoded_path, repo_context, body, width="max-w-5xl", active="review")


# --- Rules editor: .adre/architecture.json ---------------------------------

MAX_RULES_JSON = 60000


def _lines(value):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ""
    return "\n".join(str(item) for item in value)


def render_layer_row(layer):
    layer = layer if isinstance(layer, dict) else {}
    return f"""
        <li class="glass rounded-xl p-4" data-layer>
            <div class="flex flex-wrap items-start gap-3">
                <span class="mt-7 w-14 shrink-0 text-xs font-semibold uppercase tracking-wide text-slate-400" data-layer-rank></span>
                <label class="min-w-[10rem] flex-1">
                    <span class="text-xs uppercase tracking-wide text-slate-400">Layer name</span>
                    <input data-layer-name value="{escape(str(layer.get("name") or ""), quote=True)}" placeholder="presentation"
                        class="glass mt-1 w-full rounded-xl px-3 py-2 text-sm text-slate-100">
                </label>
                <label class="min-w-[16rem] flex-[2]">
                    <span class="text-xs uppercase tracking-wide text-slate-400">Paths (one glob per line)</span>
                    <textarea data-layer-paths rows="2" placeholder="controllers/*"
                        class="glass mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs text-slate-100">{escape(_lines(layer.get("paths")))}</textarea>
                </label>
                <div class="mt-5 flex gap-1">
                    <button type="button" data-move="up" title="Move up" class="glass-btn rounded-lg px-2 py-1 text-sm text-slate-200">↑</button>
                    <button type="button" data-move="down" title="Move down" class="glass-btn rounded-lg px-2 py-1 text-sm text-slate-200">↓</button>
                    <button type="button" data-remove title="Remove layer" class="glass-btn rounded-lg px-2 py-1 text-sm text-rose-200">✕</button>
                </div>
            </div>
        </li>
    """


def render_forbidden_row(rule):
    rule = rule if isinstance(rule, dict) else {}
    return f"""
        <li class="glass rounded-xl p-4" data-forbidden>
            <div class="flex flex-wrap items-start gap-3">
                <label class="min-w-[12rem] flex-1">
                    <span class="text-xs uppercase tracking-wide text-slate-400">From (globs)</span>
                    <textarea data-forbidden-from rows="2" placeholder="controllers/*"
                        class="glass mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs text-slate-100">{escape(_lines(rule.get("from")))}</textarea>
                </label>
                <label class="min-w-[12rem] flex-1">
                    <span class="text-xs uppercase tracking-wide text-slate-400">May not import (globs)</span>
                    <textarea data-forbidden-to rows="2" placeholder="repositories/*"
                        class="glass mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs text-slate-100">{escape(_lines(rule.get("to")))}</textarea>
                </label>
                <label class="min-w-[12rem] flex-1">
                    <span class="text-xs uppercase tracking-wide text-slate-400">Reason (shown in findings)</span>
                    <input data-forbidden-reason value="{escape(str(rule.get("reason") or ""), quote=True)}" placeholder="Go through a service."
                        class="glass mt-1 w-full rounded-xl px-3 py-2 text-sm text-slate-100">
                </label>
                <button type="button" data-remove title="Remove rule" class="glass-btn mt-5 rounded-lg px-2 py-1 text-sm text-rose-200">✕</button>
            </div>
        </li>
    """


def render_rules_preview(preview):
    layer_rows = "".join(
        '<li class="glass rounded-xl px-4 py-3"><div class="flex justify-between gap-3"><span class="font-medium text-slate-100">{name}</span>'
        '<span class="text-sm {tone}">{count} file(s)</span></div><div class="mt-1 break-all font-mono text-xs text-slate-400">{sample}</div></li>'.format(
            name=escape(item["name"]),
            count=item["count"],
            tone="text-amber-200" if not item["count"] else "text-slate-300",
            sample=escape(", ".join(item["sample"])) + (" …" if item["count"] > len(item["sample"]) else "")
            if item["count"] else "No file matches these paths.",
        )
        for item in preview["layers"]
    )
    unassigned = preview["unassigned"]
    unassigned_html = (
        '<p class="mt-4 text-sm text-slate-400">{0} of {1} file(s) belong to no layer; they are not checked by layer order. '
        '<span class="break-all font-mono text-xs text-slate-400">{2}</span></p>'.format(
            len(unassigned), preview["file_count"], escape(", ".join(unassigned[:12]) + (" …" if len(unassigned) > 12 else ""))
        )
        if unassigned else '<p class="mt-4 text-sm text-emerald-200">Every analyzed file belongs to a layer.</p>'
    )
    violations = preview["violations"]
    if violations:
        rows = "".join(
            '<li class="glass rounded-xl px-4 py-3 text-sm text-slate-300">{0}</li>'.format(escape(item.get("reason") or item.get("changed") or ""))
            for item in violations[:15]
        )
        more = '<p class="mt-2 text-xs text-slate-400">and {0} more.</p>'.format(len(violations) - 15) if len(violations) > 15 else ""
        violations_html = f"""
            <div class="mt-6 text-sm font-medium text-amber-200">{len(violations)} existing dependenc{"y breaks" if len(violations) == 1 else "ies break"} these rules</div>
            <p class="mt-1 text-xs leading-5 text-slate-400">
                With a saved baseline these are grandfathered: reviews only fail on new violations.
                Without a baseline (rules-only mode) every one of them fails the review.
            </p>
            <ul class="mt-3 space-y-2">{rows}</ul>{more}
        """
    else:
        violations_html = '<p class="mt-6 text-sm text-emerald-200">No current dependency breaks these rules.</p>'
    return f"""
        <section class="glass glass-card p-5" data-rules-preview>
            <div class="text-sm font-medium text-slate-400">What these rules mean for the current code</div>
            <ul class="mt-4 space-y-2">{layer_rows or '<li class="text-sm text-slate-400">No layers declared.</li>'}</ul>
            {unassigned_html}
            {violations_html}
        </section>
    """


def rules_editor_script():
    return r"""
    <script>
    (() => {
        const form = document.querySelector('[data-rules-form]');
        if (!form) return;
        const layers = form.querySelector('[data-layer-list]');
        const forbidden = form.querySelector('[data-forbidden-list]');
        const lines = (value) => value.split('\n').map((item) => item.trim()).filter(Boolean);
        const renumber = () => {
            const rows = layers.querySelectorAll('[data-layer]');
            rows.forEach((row, index) => {
                row.querySelector('[data-layer-rank]').textContent = index === 0 ? 'Top' : (index === rows.length - 1 ? 'Bottom' : String(index + 1));
            });
        };
        form.addEventListener('click', (event) => {
            const button = event.target.closest('button');
            if (!button) return;
            const row = button.closest('[data-layer], [data-forbidden]');
            if (button.dataset.move === 'up' && row.previousElementSibling) row.parentNode.insertBefore(row, row.previousElementSibling);
            if (button.dataset.move === 'down' && row.nextElementSibling) row.parentNode.insertBefore(row.nextElementSibling, row);
            if (button.hasAttribute('data-remove')) row.remove();
            if (button.hasAttribute('data-add-layer')) layers.insertAdjacentHTML('beforeend', document.getElementById('layer-template').innerHTML);
            if (button.hasAttribute('data-add-forbidden')) forbidden.insertAdjacentHTML('beforeend', document.getElementById('forbidden-template').innerHTML);
            renumber();
        });
        form.addEventListener('submit', () => {
            const data = {
                layers: [...layers.querySelectorAll('[data-layer]')].map((row) => ({
                    name: row.querySelector('[data-layer-name]').value.trim(),
                    paths: lines(row.querySelector('[data-layer-paths]').value),
                })).filter((layer) => layer.name || layer.paths.length),
                strict: form.querySelector('[data-strict]').checked,
                forbidden: [...forbidden.querySelectorAll('[data-forbidden]')].map((row) => {
                    const rule = {
                        from: lines(row.querySelector('[data-forbidden-from]').value),
                        to: lines(row.querySelector('[data-forbidden-to]').value),
                    };
                    const reason = row.querySelector('[data-forbidden-reason]').value.trim();
                    if (reason) rule.reason = reason;
                    return rule;
                }).filter((rule) => rule.from.length || rule.to.length),
            };
            form.querySelector('[name=rules_json]').value = JSON.stringify(data);
        });
        renumber();
    })();
    </script>
    """


def rules_page(project_path, data, source, message="", error="", status_code=200):
    """The editor for `data` (a dict in the architecture.json format)."""
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)
    data = data if isinstance(data, dict) else {}
    layers = data.get("layers") if isinstance(data.get("layers"), list) else []
    forbidden = data.get("forbidden") if isinstance(data.get("forbidden"), list) else []
    preview_html = ""
    try:
        declared = parse_declared(data, source=declared_rel_path())
    except ValueError as exc:
        declared = None
        if source == "unsaved":
            error = error or str(exc)
    if declared is not None:
        analysis = analyze_project_architecture(project_path)
        preview_html = render_rules_preview(preview_declared(declared, analysis))
    source_note = {
        "file": "Editing <code>{0}</code>.".format(declared_rel_path()),
        "draft": (
            "No <code>{0}</code> yet. This draft comes from the layers ADRE found in the code; adjust it and save.".format(declared_rel_path())
            if layers else
            "No <code>{0}</code> yet, and ADRE found no clear layers to start from. Add your layers below.".format(declared_rel_path())
        ),
        "unsaved": "Unsaved changes. Save to write <code>{0}</code>.".format(declared_rel_path()),
        "invalid": "The existing <code>{0}</code> is invalid, so a draft from the code is shown instead. Saving replaces the file.".format(declared_rel_path()),
    }.get(source, "")
    message_html = (
        '<p class="mt-4 rounded-xl border border-emerald-300/30 bg-emerald-950/30 px-4 py-2 text-sm text-emerald-200">{0}</p>'.format(message)
        if message else ""
    )
    error_html = (
        '<p class="mt-4 rounded-xl border border-rose-300/30 bg-rose-950/30 px-4 py-2 text-sm text-rose-200">{0}</p>'.format(escape(error))
        if error else ""
    )
    body = f"""
        <header class="mb-8">
            <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Architecture rules</h1>
            <p class="mt-4 max-w-3xl text-sm leading-6 text-slate-300">
                Declare the layering you intend. Layers are listed top to bottom: a layer may import any layer below it,
                never one above it, directly or through other modules. ADRE checks these rules on every review, on top of
                the baseline it learned from the code.
            </p>
            <p class="mt-2 text-sm text-slate-400">{source_note}</p>
            {message_html}{error_html}
        </header>
        <form method="post" action="/rules" class="space-y-6" data-rules-form>
            {csrf_input()}
            <input type="hidden" name="path" value="{escape(project_path, quote=True)}">
            <input type="hidden" name="rules_json" value="">
            <noscript><p class="text-sm text-rose-200">The rules editor needs JavaScript. You can also edit {declared_rel_path()} by hand.</p></noscript>
            <section class="glass glass-card p-5">
                <div class="flex flex-wrap items-center justify-between gap-3">
                    <div class="text-sm font-medium text-slate-400">Layers, top to bottom</div>
                    <button type="button" data-add-layer class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Add layer</button>
                </div>
                <ol class="mt-4 space-y-3" data-layer-list>{"".join(render_layer_row(layer) for layer in layers)}</ol>
                <label class="mt-5 flex items-start gap-3 text-sm text-slate-300">
                    <input type="checkbox" data-strict class="mt-1" aria-label="Strict layering" {"checked" if data.get("strict") is True else ""}>
                    <span><span class="font-medium text-slate-100">Strict layering</span>: a layer may only import the layer directly below it (no skipping, e.g. controllers may not import repositories).</span>
                </label>
            </section>
            <section class="glass glass-card p-5">
                <div class="flex flex-wrap items-center justify-between gap-3">
                    <div>
                        <div class="text-sm font-medium text-slate-400">Forbidden dependencies</div>
                        <p class="mt-1 text-xs text-slate-400">Extra imports that are never allowed, inside or across layers.</p>
                    </div>
                    <button type="button" data-add-forbidden class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">Add rule</button>
                </div>
                <ul class="mt-4 space-y-3" data-forbidden-list>{"".join(render_forbidden_row(rule) for rule in forbidden)}</ul>
            </section>
            <div class="flex flex-wrap gap-3">
                <button type="submit" name="action" value="preview" class="glass-btn rounded-xl px-5 py-3 text-sm font-medium text-slate-200">Preview</button>
                <button type="submit" name="action" value="save" class="glass-btn source-btn rounded-xl px-5 py-3 text-sm font-semibold">Save rules</button>
                <a href="/review?path={encoded_path}" class="glass-btn rounded-xl px-5 py-3 text-sm font-medium text-slate-200">Open review</a>
            </div>
            <p class="text-xs leading-5 text-slate-400">
                Pull-request checks read <code>{declared_rel_path()}</code> from the base branch, so commit it on your main branch
                before relying on it in CI. Paths are globs over project-relative paths; <code>*</code> also matches <code>/</code>,
                and a file belongs to the first layer that matches it.
            </p>
        </form>
        <div class="mt-8">{preview_html}</div>
        <template id="layer-template">{render_layer_row({})}</template>
        <template id="forbidden-template">{render_forbidden_row({})}</template>
        {rules_editor_script()}
    """
    return HTMLResponse(page_shell("Architecture rules", encoded_path, repo_context, body, width="max-w-5xl", active="rules"), status_code=status_code)


@app.get("/rules", response_class=HTMLResponse)
def rules_editor(path: str, saved: str = ""):
    project_path = resolve_repository_path(path)
    if not os.path.isdir(project_path):
        return HTMLResponse("Repository not found.", status_code=404)
    file_path = declared_path(project_path)
    source = "draft"
    data = None
    error = ""
    if os.path.isfile(file_path) and not os.path.islink(file_path):
        try:
            with open(file_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            parse_declared(data, source=declared_rel_path())
            source = "file"
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            error = "{0}: {1}".format(declared_rel_path(), exc)
            data = None
            source = "invalid"
    if data is None:
        data = draft_declared((analyze_project_architecture(project_path) or {}).get("architecture"))
    message = "Saved {0}. Commit it so pull-request checks use it.".format(escape(declared_rel_path())) if saved else ""
    return rules_page(project_path, data, source, message=message, error=error)


def save_rules(fields):
    project_path = resolve_repository_path(fields.get("path", ""))
    if not os.path.isdir(project_path):
        return HTMLResponse("Repository not found.", status_code=404)
    raw = fields.get("rules_json", "")
    if len(raw) > MAX_RULES_JSON:
        return rules_page(project_path, {}, "unsaved", error="The rules are too large.", status_code=400)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return rules_page(project_path, {}, "unsaved", error="The editor sent no rules. Reload the page and try again.", status_code=400)
    if fields.get("action") != "save":
        return rules_page(project_path, data, "unsaved")
    try:
        save_declared(project_path, data)
    except (OSError, ValueError) as exc:
        return rules_page(project_path, data, "unsaved", error="Not saved: {0}".format(exc), status_code=400)
    return RedirectResponse("/rules?path={0}&saved=1".format(quote(project_path)), status_code=303)


@app.get("/evolution", response_class=HTMLResponse)
def evolution(path: str):
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)

    try:
        snapshots = extract_git_snapshots(project_path)
        evolution_report = analyze_architecture_evolution(snapshots)
    except Exception as exc:
        safe_error = escape(str(exc))
        return f"""
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Architecture Evolution</title>
            {liquid_glass_styles()}
            <link rel="stylesheet" href="/static/adre.css">
        </head>
        <body class="app-bg min-h-screen text-slate-100 antialiased">
            {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("evolution", encoded_path)}
            <main class="mx-auto max-w-6xl px-6 py-10">
                <section class="glass glass-card p-6">
                    <p class="text-sm font-medium uppercase tracking-wide text-white/60">Architecture Evolution</p>
                    <h1 class="mt-2 text-3xl font-semibold tracking-tight text-white">Git history unavailable</h1>
                    <p class="mt-4 text-sm leading-6 text-slate-400">
                        Evolution intelligence requires a git repository with commit history.
                    </p>
                    <div class="mt-4 glass rounded-xl px-4 py-3 text-sm text-slate-300">{safe_error}</div>
                </section>
            </main>
        </body>
        </html>
        """

    timeline = evolution_report.get("architecture_timeline", [])
    drift_events = evolution_report.get("drift_events", [])[:10]
    repeat_offenders = evolution_report.get("repeat_offenders", [])[:10]
    subsystem_health = evolution_report.get("subsystem_health", {})
    root_causes = evolution_report.get("root_causes", [])

    if timeline:
        first_score = timeline[0]["architecture_score"]
        last_score = timeline[-1]["architecture_score"]
        score_delta = last_score - first_score
    else:
        first_score = 0
        last_score = 0
        score_delta = 0

    timeline_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-center justify-between gap-4">
                <div>
                    <div class="font-semibold text-slate-100">{escape((item.get("commit") or "unknown")[:12])}</div>
                    <div class="mt-1 text-xs text-slate-400">{escape(short_timestamp(item.get("timestamp")))}</div>
                </div>
                <div class="text-right">
                    <div class="font-semibold text-white">{item["architecture_score"]}/100</div>
                    <div class="mt-1 text-xs text-slate-400">
                        {item["issue_count"]} issues · {item["cycle_count"]} cycles · {item["hotspot_count"]} hotspots
                    </div>
                </div>
            </div>
        </div>
        """
        for item in timeline[-8:]
    ) or '<div class="text-sm text-slate-400">No git architecture timeline available.</div>'

    drift_events_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex flex-col gap-2 md:flex-row md:items-start md:justify-between">
                <div>
                    <div class="font-semibold text-slate-100">{escape(event["event"].title())}</div>
                    <div class="mt-1 text-sm text-slate-400">{escape(event.get("details", ""))}</div>
                </div>
                <div class="glass-btn rounded-xl px-3 py-2 text-xs font-medium text-slate-200">
                    {escape(event["severity"])} · {escape((event.get("commit") or "unknown")[:12])}
                </div>
            </div>
        </div>
        """
        for event in drift_events
    ) or '<div class="text-sm text-slate-400">No major drift events detected.</div>'

    offenders_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="break-all font-semibold text-slate-100">{escape(item["file"])}</div>
                    <div class="mt-1 text-xs text-slate-400">{escape(", ".join(item.get("reasons", [])))}</div>
                </div>
                <div class="text-lg font-semibold text-white">{item["offender_score"]}</div>
            </div>
        </div>
        """
        for item in repeat_offenders
    ) or '<div class="text-sm text-slate-400">No repeat architecture offenders detected.</div>'

    subsystem_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="font-semibold text-slate-100">{escape(subsystem)}</div>
                    <div class="mt-1 text-xs text-slate-400">
                        issues {data["issue_growth"]:+} · dependencies {data["dependency_growth"]:+} · cycles {data["cycle_involvement"]}
                    </div>
                </div>
                <div class="glass-btn rounded-xl px-3 py-2 text-xs font-medium text-slate-200">{escape(data["trend"])}</div>
            </div>
        </div>
        """
        for subsystem, data in sorted(
            subsystem_health.items(),
            key=lambda item: (-item[1].get("risk_delta", 0), item[0]),
        )[:8]
    ) or '<div class="text-sm text-slate-400">No subsystem health data available.</div>'

    root_causes_html = "\n".join(
        f'<div class="glass rounded-xl px-4 py-3 text-sm leading-6 text-slate-300">{escape(insight)}</div>'
        for insight in root_causes
    ) or '<div class="text-sm text-slate-400">No root cause signal detected.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Evolution</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("evolution", encoded_path)}
        <main class="mx-auto max-w-6xl px-6 py-10">
            <header class="mb-8">
                <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">How the structure changed over time</h1>
                <p class="mt-3 max-w-3xl text-sm leading-6 text-slate-300">Your git history, commit by commit: when the health went up or down and which changes caused it.</p>
            </header>

            <section class="grid gap-4 md:grid-cols-3">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Trend</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{escape(str(evolution_report["trend"]).capitalize())}</div>
                    <p class="mt-3 text-sm text-slate-400">Health changed {score_delta:+} points over the commits looked at.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Swings between commits</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{escape(steadiness_word(evolution_report["stability_score"]))}</div>
                    <p class="mt-3 text-sm text-slate-400">Whether single commits caused big jumps in the structure.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Health, oldest → newest</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{first_score} → {last_score}</div>
                    <p class="mt-3 text-sm text-slate-400">{len(timeline)} commits looked at.</p>
                </div>
            </section>

            <section class="mt-6 grid gap-4 lg:grid-cols-2">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Health by commit</div>
                    <div class="mt-4 space-y-3">{timeline_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Notable changes</div>
                    <div class="mt-4 space-y-3">{drift_events_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Files that keep showing up</div>
                    <div class="mt-4 space-y-3">{offenders_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Folders</div>
                    <div class="mt-4 space-y-3">{subsystem_html}</div>
                </div>
            </section>

            <section class="glass glass-card mt-6 p-5">
                <div class="text-sm font-medium text-slate-400">Root causes</div>
                <div class="mt-4 grid gap-3 md:grid-cols-2">{root_causes_html}</div>
            </section>
        </main>
    </body>
    </html>
    """


@app.get("/stability", response_class=HTMLResponse)
def stability(path: str):
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    encoded_path = quote(project_path)

    try:
        stability_report = analyze_architecture_stability(project_path)
    except Exception as exc:
        safe_error = escape(str(exc))
        return f"""
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Architecture Stability</title>
            {liquid_glass_styles()}
            <link rel="stylesheet" href="/static/adre.css">
        </head>
        <body class="app-bg min-h-screen text-slate-100 antialiased">
            {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("stability", encoded_path)}
            <main class="mx-auto max-w-6xl px-6 py-10">
                <section class="glass glass-card p-6">
                    <p class="text-sm font-medium uppercase tracking-wide text-white/60">Architecture Stability</p>
                    <h1 class="mt-2 text-3xl font-semibold tracking-tight text-white">Git history unavailable</h1>
                    <p class="mt-4 text-sm leading-6 text-slate-400">
                        Stability intelligence requires a git repository with commit history.
                    </p>
                    <div class="mt-4 glass rounded-xl px-4 py-3 text-sm text-slate-300">{safe_error}</div>
                </section>
            </main>
        </body>
        </html>
        """

    volatile_files = stability_report.get("volatile_files", [])[:10]
    fragile_subsystems = stability_report.get("fragile_subsystems", [])[:8]
    blast_radius = stability_report.get("blast_radius_ranking", [])[:10]
    governance_insights = stability_report.get("governance_insights", [])

    volatile_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="break-all font-semibold text-slate-100">{escape(item["file"])}</div>
                    <div class="mt-1 text-xs text-slate-400">{escape(", ".join(item.get("reasons", [])))}</div>
                </div>
                <div class="text-lg font-semibold text-white">{item["volatility_score"]}</div>
            </div>
        </div>
        """
        for item in volatile_files
    ) or '<div class="text-sm text-slate-400">No volatile architecture files detected.</div>'

    fragile_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="font-semibold text-slate-100">{escape(item["subsystem"])}</div>
                    <div class="mt-1 text-xs text-slate-400">
                        issues {item["issue_density"]} · regressions {item["regression_frequency"]} · dependencies +{item["dependency_growth"]}
                    </div>
                </div>
                <div class="glass-btn rounded-xl px-3 py-2 text-xs font-medium text-slate-200">
                    {escape(item["trend"])} · {item["fragility_score"]}
                </div>
            </div>
        </div>
        """
        for item in fragile_subsystems
    ) or '<div class="text-sm text-slate-400">No fragile subsystem concentration detected.</div>'

    blast_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="break-all font-semibold text-slate-100">{escape(item["file"])}</div>
                    <div class="mt-1 text-xs text-slate-400">
                        inbound {item["inbound_dependencies"]} · transitive {item["transitive_dependents"]} · hotspot {str(item["hotspot"]).lower()}
                    </div>
                </div>
                <div class="glass-btn rounded-xl px-3 py-2 text-xs font-medium text-slate-200">
                    {escape(item["blast_radius"])} · {item["blast_radius_score"]}
                </div>
            </div>
        </div>
        """
        for item in blast_radius
    ) or '<div class="text-sm text-slate-400">No blast radius data available.</div>'

    insights_html = "\n".join(
        f'<div class="glass rounded-xl px-4 py-3 text-sm leading-6 text-slate-300">{escape(insight)}</div>'
        for insight in governance_insights
    ) or '<div class="text-sm text-slate-400">No governance insight detected.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Stability</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("stability", encoded_path)}
        <main class="mx-auto max-w-6xl px-6 py-10">
            <header class="mb-8">
                <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Stability</h1>
                <p class="mt-3 max-w-3xl text-sm leading-6 text-slate-300">Which files and folders change most often and how many other files depend on them. Frequently changed files that many others rely on are the riskiest to touch.</p>
            </header>

            <section class="grid gap-4 md:grid-cols-3">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Overall</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{escape(steadiness_word(stability_report["stability_score"]))}</div>
                    <p class="mt-3 text-sm text-slate-400">Based on how often the same files keep causing trouble.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Busy, relied-on files</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{len(stability_report.get("volatile_files", []))}</div>
                    <p class="mt-3 text-sm text-slate-400">Files that keep showing up in circular imports, layer breaks or as hubs.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Commits looked at</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{stability_report.get("commit_count", 0)}</div>
                    <p class="mt-3 text-sm text-slate-400">The most recent commits in this repository.</p>
                </div>
            </section>

            <section class="mt-6 grid gap-4 lg:grid-cols-2">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Busy, relied-on files</div>
                    <div class="mt-4 space-y-3">{volatile_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Fragile folders</div>
                    <div class="mt-4 space-y-3">{fragile_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Files with the widest reach</div>
                    <div class="mt-4 space-y-3">{blast_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Takeaways</div>
                    <div class="mt-4 space-y-3">{insights_html}</div>
                </div>
            </section>
        </main>
    </body>
    </html>
    """


GRAPH_SCRIPT = r"""
<script>
(() => {
  const store = document.getElementById('graph-data');
  const data = JSON.parse(store.textContent);
  const PROJECT = store.dataset.project;
  const page = document.getElementById('map-page');
  const STATUS = {
    drift: 'New drift',
    violation: 'Breaks the layers',
    upward: 'Points up a layer',
    cycle: 'Circular import',
  };
  const SEVERITY = ['drift', 'violation', 'upward', 'cycle'];
  const LIST_LIMIT = 30;
  // 'map' opens a few boxes at a time; 'graph' draws every file at once.
  let mode = 'map';
  let zoomToFile = false;

  const importsOf = {};
  const usersOf = {};
  data.imports.forEach((item) => {
    (importsOf[item.source] = importsOf[item.source] || []).push(item);
    (usersOf[item.target] = usersOf[item.target] || []).push(item);
  });
  const problems = data.imports.filter((item) => item.status !== 'normal')
    .sort((a, b) => SEVERITY.indexOf(a.status) - SEVERITY.indexOf(b.status));

  // Files with a problem that is not an import between project files, such as
  // using the database package directly.
  const inProblems = new Set(problems.map((item) => item.source));
  const otherFiles = Object.keys(data.files).filter((path) => data.files[path].findings.length && !inProblems.has(path));

  // Small DOM builder: text is always set as text, never parsed as HTML.
  function h(tag, attributes, ...children) {
    const node = document.createElement(tag);
    Object.entries(attributes || {}).forEach(([name, value]) => {
      if (value === null || value === undefined || value === false) return;
      if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
      else node.setAttribute(name, value === true ? '' : value);
    });
    children.flat().forEach((child) => { if (child !== null && child !== undefined && child !== '') node.append(child); });
    return node;
  }
  const count = (number, word) => number + ' ' + word + (number === 1 ? '' : 's');
  const link = (kind, ...ids) => '#' + [kind, ...ids].map(encodeURIComponent).join('&');
  const fileHref = (path) => link(mode === 'graph' ? 'graph' : 'file', path);
  const folderOf = (path) => path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : 'top folder';
  const nameOf = (path) => path.slice(path.lastIndexOf('/') + 1);
  const chip = (item) => [
    STATUS[item.status] ? h('span', { class: 'map-chip is-' + item.status }, STATUS[item.status]) : null,
    item.soft ? h('span', { class: 'map-chip', title: 'Only for type checking, or inside a function' }, 'Type-only or late') : null,
  ];

  function openInEditor(file, line) {
    const form = h('form', { method: 'post', action: '/open', target: '_blank' });
    Object.entries({ csrf_token: store.dataset.csrf, path: PROJECT + '/' + file, line: line || 1 })
      .forEach(([name, value]) => form.append(h('input', { type: 'hidden', name, value })));
    document.body.append(form);
    form.submit();
    form.remove();
  }

  function codeButton(item, holder) {
    const button = h('button', { type: 'button', class: 'map-code-button', 'aria-expanded': 'false' }, 'Show code');
    button.addEventListener('click', async () => {
      const open = button.getAttribute('aria-expanded') === 'true';
      button.setAttribute('aria-expanded', String(!open));
      button.textContent = open ? 'Show code' : 'Hide code';
      holder.hidden = open;
      if (open || holder.childNodes.length) return;
      const query = new URLSearchParams({ path: PROJECT, file: item.source, line: item.line, note: STATUS[item.status] || '' });
      let html = '';
      try {
        const response = await fetch('/api/snippet?' + query);
        html = response.ok ? await response.text() : '';
      } catch (error) { html = ''; }
      holder.innerHTML = html || '<div class="code-empty">The code could not be loaded.</div>';
    });
    return button;
  }

  // One import as a row. `show` is the end to name: 'source', 'target' or both.
  function importRow(item, show) {
    const holder = h('div', { class: 'map-code', hidden: true });
    const file = (path) => h('a', { href: fileHref(path), class: 'map-file', title: path }, nameOf(path));
    const title = show === 'both'
      ? [file(item.source), h('span', { class: 'map-muted' }, ' uses '), file(item.target)]
      : [file(item[show])];
    return h('li', { class: 'map-row' + (STATUS[item.status] ? ' is-' + item.status : '') },
      h('div', { class: 'map-row-top' },
        h('div', { class: 'map-row-name' }, h('div', {}, title),
          show === 'both' ? null : h('div', { class: 'map-path' }, folderOf(item[show]))),
        codeButton(item, holder)),
      (STATUS[item.status] || item.soft) ? h('div', { class: 'map-chips' }, chip(item)) : null,
      item.problem ? h('p', { class: 'map-problem-text' }, item.problem) : null,
      holder);
  }

  // A list that shows the first rows and a button for the rest.
  function list(rows, make, empty) {
    if (!rows.length) return h('p', { class: 'map-empty' }, empty);
    const items = h('ul', { class: 'map-list' }, rows.slice(0, LIST_LIMIT).map(make));
    if (rows.length <= LIST_LIMIT) return items;
    const more = h('button', { type: 'button', class: 'map-more', onclick: () => {
      items.append(...rows.slice(LIST_LIMIT).map(make));
      more.remove();
    } }, 'Show all ' + rows.length);
    return h('div', {}, items, more);
  }
  const worstFirst = (items, end) => [...items].sort((a, b) =>
    (a.status === 'normal') - (b.status === 'normal') || a[end].localeCompare(b[end]));

  function crumbs(ids, last) {
    const parts = ids.map((id, index) => {
      const view = data.views[id];
      const before = index ? data.views[ids[index - 1]].label + '/' : '';
      let text = index === 0 ? 'Whole project' : view.own ? 'own files' : view.label;
      if (index && text.startsWith(before)) text = text.slice(before.length);
      const current = index === ids.length - 1 && !last;
      return current ? h('span', { 'aria-current': 'page' }, text) : h('a', { href: link('view', id) }, text);
    });
    if (last) parts.push(h('span', { 'aria-current': 'page' }, last));
    return h('nav', { class: 'map-crumbs', 'aria-label': 'Where you are' },
      parts.flatMap((part, index) => index ? [h('span', { class: 'map-muted', 'aria-hidden': 'true' }, '›'), part] : [part]));
  }

  function problemStrip() {
    if (!problems.length && !otherFiles.length) {
      return h('p', { class: 'map-good' }, '✓ Nothing here breaks the architecture.');
    }
    // Long lists start closed, so the map stays in sight.
    const part = (title, rows, make) => rows.length
      ? h('details', { class: 'map-problem-part', open: rows.length <= 4 }, h('summary', {}, title), list(rows, make, '')) : null;
    return h('section', { class: 'map-problems' },
      part(count(problems.length, 'import') + ' to look at', problems, (item) => importRow(item, 'both')),
      part(count(otherFiles.length, 'file') + ' with ' + (problems.length ? 'another' : 'a') + ' problem', otherFiles, (path) =>
        h('li', { class: 'map-row is-violation' }, h('a', { href: link('file', path), class: 'map-file' }, nameOf(path)),
          h('span', { class: 'map-path' }, folderOf(path)),
          h('p', { class: 'map-problem-text' }, data.files[path].findings[0].text))));
  }

  function fileList(paths) {
    const rows = [...paths].sort((a, b) =>
      (usersOf[b] || []).length - (usersOf[a] || []).length || a.localeCompare(b));
    return list(rows, (path) => {
      const bad = [...(importsOf[path] || []), ...(usersOf[path] || [])].find((item) => item.status !== 'normal');
      return h('li', { class: 'map-row' }, h('a', { href: link('file', path), class: 'map-file-link' },
        h('span', { class: 'map-row-name' }, h('span', { class: 'map-file' }, nameOf(path)),
          data.layered ? h('span', { class: 'map-path' }, folderOf(path)) : null),
        bad ? h('span', { class: 'map-chip is-' + bad.status }, STATUS[bad.status])
          : data.files[path].findings.length ? h('span', { class: 'map-chip is-violation' }, 'Problem') : null,
        h('span', { class: 'map-muted' }, 'used by ' + (usersOf[path] || []).length + ' · uses ' + (importsOf[path] || []).length)));
    }, 'No files here.');
  }

  function drawMap(view, id) {
    const rows = [];
    view.boxes.forEach((box) => { (rows[box.row] = rows[box.row] || []).push(box); });
    const linked = new Set(view.arrows.flatMap((arrow) => [arrow.from, arrow.to]));
    const labels = Object.fromEntries(view.boxes.map((box) => [box.id, box.label + (box.own ? ' (own files)' : '')]));
    // At rest, skip arrows a longer way down already implies (A > C when
    // A > B > C is drawn) and arrows back up. Problems are always drawn.
    const rowOf = Object.fromEntries(view.boxes.map((box) => [box.id, box.row]));
    const down = {};
    view.arrows.forEach((arrow) => {
      if (rowOf[arrow.to] > rowOf[arrow.from]) (down[arrow.from] = down[arrow.from] || []).push(arrow.to);
    });
    const reaches = (from, to) => (down[from] || []).some((next) => next === to || reaches(next, to));
    const main = new Set(view.arrows.filter((arrow) => STATUS[arrow.status]
      || (rowOf[arrow.to] > rowOf[arrow.from] && !down[arrow.from].some((next) => next !== arrow.to && reaches(next, arrow.to)))));
    const partial = main.size < view.arrows.length;
    const hint = !view.arrows.length ? 'These parts do not import each other. Click one to open it.'
      : partial ? 'An arrow means “uses”. Only the main arrows are drawn: point at a box to see all of its arrows. Click it to open it.'
      : 'An arrow means “uses”. Point at a box to see its arrows only. Click it to open it.';
    const caption = h('p', { class: 'map-caption', 'aria-live': 'polite' }, hint);
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'map-arrows');
    svg.setAttribute('aria-hidden', 'true');
    const boxes = {};
    const canvas = h('div', { class: 'map-canvas' }, svg,
      rows.filter(Boolean).map((row) => h('div', { class: 'map-boxes' }, row.map((box) => {
        boxes[box.id] = h('a', { href: link('view', box.id), class: 'map-box' + (linked.has(box.id) ? '' : ' is-alone') },
          h('span', { class: 'map-box-name' }, box.label.split('/').flatMap((part, index) => index ? ['/', h('wbr', {}), part] : [part])),
          h('span', { class: 'map-muted' }, count(box.count, 'file') + (box.own ? ' directly in this folder' : '')));
        const focus = () => highlight(box.id);
        boxes[box.id].addEventListener('mouseenter', focus);
        boxes[box.id].addEventListener('focus', focus);
        boxes[box.id].addEventListener('mouseleave', () => highlight(null));
        boxes[box.id].addEventListener('blur', () => highlight(null));
        return boxes[box.id];
      }))));

    const shapes = [];
    function svgNode(tag, attributes, parent) {
      const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
      Object.entries(attributes).forEach(([name, value]) => node.setAttribute(name, value));
      parent.append(node);
      return node;
    }
    function place() {
      svg.replaceChildren();
      shapes.length = 0;
      const area = canvas.getBoundingClientRect();
      const rect = (key) => {
        const r = boxes[key].getBoundingClientRect();
        return { left: r.left - area.left, right: r.right - area.left, top: r.top - area.top, bottom: r.bottom - area.top,
          x: r.left - area.left + r.width / 2, y: r.top - area.top + r.height / 2, w: r.width };
      };
      // Spread arrow ends along a box edge, ordered by where the other end is.
      // Arrows drawn at rest and the extra ones on hover are spread apart.
      const stacked = view.boxes.length > 2 && rows.filter(Boolean).every((row) => row.length === 1);
      const ends = {};
      view.arrows.forEach((arrow) => {
        const a = rect(arrow.from); const b = rect(arrow.to);
        const way = b.top >= a.bottom ? 'down' : b.bottom <= a.top ? 'up' : 'side';
        arrow.way = way;
        if (way === 'side') return;
        // One box per row: go around the boxes in between.
        arrow.around = stacked && Object.keys(boxes).some((key) => {
          const r = rect(key);
          return key !== arrow.from && key !== arrow.to && r.top > Math.min(a.top, b.top) && r.top < Math.max(a.top, b.top);
        });
        if (arrow.around) return;
        [[arrow.from, way === 'down' ? 'bottom' : 'top', b.x, 'from'], [arrow.to, way === 'down' ? 'top' : 'bottom', a.x, 'to']]
          .forEach(([key, edge, other, end]) => { const slot = [key, edge, main.has(arrow)].join('\n'); (ends[slot] = ends[slot] || []).push({ arrow, end, other }); });
      });
      const at = new Map();
      Object.entries(ends).forEach(([slot, items]) => {
        const r = rect(slot.split('\n')[0]);
        items.sort((p, q) => p.other - q.other).forEach((item, index) => {
          at.set(item.arrow, { ...(at.get(item.arrow) || {}), [item.end]: r.left + r.w * (index + 1) / (items.length + 1) + (main.has(item.arrow) ? 0 : 26) });
        });
      });
      view.arrows.forEach((arrow) => {
        const a = rect(arrow.from); const b = rect(arrow.to);
        let path; let label;
        if (arrow.around) {
          const left = arrow.way === 'up';
          const out = 46 + 14 * Math.abs(view.boxes.findIndex((x) => x.id === arrow.from) - view.boxes.findIndex((x) => x.id === arrow.to));
          const x1 = left ? a.left : a.right; const x2 = left ? b.left : b.right; const bend = left ? Math.min(x1, x2) - out : Math.max(x1, x2) + out;
          path = `M ${x1} ${a.y} C ${bend} ${a.y}, ${bend} ${b.y}, ${x2} ${b.y}`;
          label = { x: (x1 + x2) / 8 + bend * 0.75, y: (a.y + b.y) / 2 };
        } else if (arrow.way === 'side') {
          const right = b.x > a.x;
          const x1 = right ? a.right : a.left; const x2 = right ? b.left : b.right;
          path = `M ${x1} ${a.y} L ${x2} ${b.y}`;
          label = { x: (x1 + x2) / 2, y: (a.y + b.y) / 2 };
        } else {
          const p = at.get(arrow); const down = arrow.way === 'down';
          const y1 = down ? a.bottom : a.top; const y2 = down ? b.top : b.bottom; const pull = (y2 - y1) / 2;
          path = `M ${p.from} ${y1} C ${p.from} ${y1 + pull}, ${p.to} ${y2 - pull}, ${p.to} ${y2}`;
          label = { x: (p.from + p.to) / 2, y: (y1 + y2) / 2 };
        }
        const bad = STATUS[arrow.status];
        const group = svgNode('g', { class: 'map-arrow' + (main.has(arrow) ? '' : ' is-extra') + (bad ? ' is-bad is-' + arrow.status : '') }, svg);
        svgNode('path', { d: path, class: 'map-line', 'marker-end': bad ? 'url(#map-tip-' + arrow.status + ')' : 'url(#map-tip)' }, group);
        const hit = svgNode('path', { d: path, class: 'map-hit' }, group);
        svgNode('title', {}, hit).textContent = labels[arrow.from] + ' uses ' + labels[arrow.to] + ': ' + count(arrow.imports.length, 'import');
        hit.addEventListener('click', () => { location.hash = link('between', id, arrow.from, arrow.to); });
        const text = svgNode('text', { x: label.x, y: label.y + 4, class: 'map-number' }, group);
        text.textContent = arrow.imports.length;
        shapes.push({ arrow, group });
      });
    }
    function highlight(key) {
      canvas.classList.toggle('has-focus', key !== null);
      const uses = []; const usedBy = [];
      shapes.forEach(({ arrow, group }) => {
        const on = key !== null && (arrow.from === key || arrow.to === key);
        group.classList.toggle('is-on', on);
        if (on) (arrow.from === key ? uses : usedBy).push(labels[arrow.from === key ? arrow.to : arrow.from]);
      });
      const near = new Set(view.arrows.filter((arrow) => arrow.from === key || arrow.to === key).flatMap((arrow) => [arrow.from, arrow.to]));
      Object.entries(boxes).forEach(([name, box]) => box.classList.toggle('is-off', key !== null && name !== key && !near.has(name)));
      caption.textContent = key === null ? hint
        : labels[key] + (uses.length ? ' uses ' + uses.join(', ') : ' uses nothing here')
          + (usedBy.length ? '. Used by ' + usedBy.join(', ') + '.' : '. Nothing here uses it.');
    }
    const watcher = new ResizeObserver(() => { if (canvas.isConnected) place(); else watcher.disconnect(); });
    watcher.observe(canvas);
    return h('section', { class: 'map-frame' }, caption, canvas);
  }

  function showView(id) {
    const view = data.views[id];
    const first = id === data.start;
    const body = [];
    if (first && (data.hasImports || otherFiles.length)) body.push(problemStrip());
    if (view.boxes.length) {
      body.push(drawMap(view, id));
    } else {
      const inside = new Set(view.files);
      const outside = (items, end) => new Set(items.filter((item) => !inside.has(item[end])).map((item) => item[end])).size;
      const uses = outside(view.files.flatMap((path) => importsOf[path] || []), 'target');
      const usedBy = outside(view.files.flatMap((path) => usersOf[path] || []), 'source');
      body.push(h('section', { class: 'map-card' },
        h('h2', {}, view.own ? 'Files directly in ' + view.label : view.label),
        h('p', { class: 'map-lead' }, count(view.files.length, 'file') + ', most used first. Used by ' + count(usedBy, 'file')
          + ' elsewhere; uses ' + count(uses, 'file') + ' elsewhere. Click a file to see which.'),
        fileList(view.files)));
    }
    return [first && view.crumbs.length === 1 ? null : crumbs(view.crumbs), ...body];
  }

  function findingsOf(path) {
    const file = data.files[path];
    return [
      ...file.findings.map((item) => h('p', { class: 'map-finding' + (item.kind === 'drift' ? ' is-drift' : '') },
        h('b', {}, item.kind === 'drift' ? 'New drift: ' : 'Existing problem: '), item.text || item.type)),
      ...(file.parseError ? [h('p', { class: 'map-finding' }, 'ADRE could not read this file fully, so imports may be missing.')] : []),
    ];
  }

  function showFile(path) {
    const file = data.files[path];
    const uses = worstFirst(importsOf[path] || [], 'target');
    const users = worstFirst(usersOf[path] || [], 'source');
    const column = (title, note, rows, end, empty) => h('section', { class: 'map-card' },
      h('h2', {}, title + ' (' + rows.length + ')'), h('p', { class: 'map-lead' }, note),
      list(rows, (item) => importRow(item, end), empty));
    return [
      crumbs(data.views[file.home].crumbs, nameOf(path)),
      h('div', { class: 'map-columns' },
        column('Used by', 'Files that import this one', users, 'source', 'No other file imports it.'),
        h('section', { class: 'map-card map-this' },
          h('h2', { class: 'map-this-name' }, nameOf(path)),
          h('p', { class: 'map-path' }, folderOf(path)),
          findingsOf(path),
          h('button', { type: 'button', class: 'glass-btn source-btn map-open', onclick: () => openInEditor(path, 1) }, 'Open in editor')),
        column('Uses', 'Files this one imports', uses, 'target', 'It imports no other file in this project.')),
    ];
  }

  function showBetween(id, from, to) {
    const view = data.views[id];
    const arrow = view.arrows.find((item) => item.from === from && item.to === to);
    const label = (key) => { const box = view.boxes.find((item) => item.id === key); return box.label + (box.own ? ' (own files)' : ''); };
    const rows = worstFirst(arrow.imports.map((number) => data.imports[number]), 'source');
    return [
      crumbs(view.crumbs, label(from) + ' → ' + label(to)),
      h('section', { class: 'map-card' },
        h('h2', {}, h('a', { href: link('view', from), class: 'map-file' }, label(from)), ' uses ', h('a', { href: link('view', to), class: 'map-file' }, label(to))),
        h('p', { class: 'map-lead' }, 'Through ' + count(rows.length, 'import') + '.'),
        list(rows, (item) => importRow(item, 'both'), '')),
    ];
  }

  // Every file and import in one drawing. Built once, so the zoom, position
  // and switches stay as they were when coming back to it.
  const SVG = 'http://www.w3.org/2000/svg';
  const NODE_WIDTH = 168;
  const NODE_HEIGHT = 34;
  let allFiles = null;
  function buildGraph() {
    const s = (tag, attributes, ...children) => {
      const node = document.createElementNS(SVG, tag);
      Object.entries(attributes).forEach(([name, value]) => node.setAttribute(name, value));
      node.append(...children);
      return node;
    };
    const place = data.graph.positions;
    const shorten = (text, size) => text.length > size ? text.slice(0, size - 1) + '…' : text;
    const shortenStart = (text, size) => text.length > size ? '…' + text.slice(text.length - size + 1) : text;
    const edges = data.imports.map((item) => {
      const [x1, y1] = place[item.source]; const [x2, y2] = place[item.target];
      const dx = x2 - x1; const dy = y2 - y1; const length = Math.hypot(dx, dy) || 1;
      // A slight bend keeps the two directions of a circular import apart.
      const bend = Math.min(40, length * 0.12);
      const mx = (x1 + x2) / 2 - dy / length * bend; const my = (y1 + y2) / 2 + dx / length * bend;
      const border = (x, y) => {
        const ex = mx - x; const ey = my - y;
        const t = Math.min(NODE_WIDTH / 2 / (Math.abs(ex) || 1e-6), NODE_HEIGHT / 2 / (Math.abs(ey) || 1e-6), 1);
        return (x + ex * t).toFixed(1) + ' ' + (y + ey * t).toFixed(1);
      };
      const path = 'M ' + border(x1, y1) + ' Q ' + mx.toFixed(1) + ' ' + my.toFixed(1) + ' ' + border(x2, y2);
      const bad = STATUS[item.status];
      const hit = s('path', { d: path, class: 'all-hit' });
      const node = s('g', { class: 'all-edge' + (bad ? ' is-bad is-' + item.status : '') + (item.soft ? ' is-soft' : '') },
        s('path', { d: path, class: 'all-line', 'marker-end': 'url(#map-tip' + (bad ? '-' + item.status : '') + ')' }), hit,
        s('title', {}, nameOf(item.source) + ' uses ' + nameOf(item.target) + (bad ? ': ' + bad : '')));
      hit.addEventListener('click', () => { if (!moved) location.hash = link('graph', item.source, item.target); });
      return { item, node };
    });
    const worst = {};
    [...problems].reverse().forEach((item) => { worst[item.source] = item.status; worst[item.target] = worst[item.target] || item.status; });
    const nodes = {};
    Object.entries(place).forEach(([path, [x, y]]) => {
      const flag = data.files[path].findings.some((item) => item.kind === 'drift') ? 'drift'
        : data.files[path].findings.length ? 'violation' : worst[path];
      const node = s('a', { href: link('graph', path), class: 'all-node' + (flag ? ' is-' + flag : ''), transform: `translate(${x} ${y})`, 'aria-label': path },
        s('rect', { x: -NODE_WIDTH / 2, y: -NODE_HEIGHT / 2, width: NODE_WIDTH, height: NODE_HEIGHT, rx: 8 }),
        s('text', { y: 4 }, shorten(nameOf(path), 25)), s('title', {}, path));
      node.addEventListener('mouseenter', () => { if (!chosen) light([path]); });
      node.addEventListener('mouseleave', () => { if (!chosen) light(null); });
      nodes[path] = node;
    });
    const boxes = data.graph.boxes.map((box) => s('g', { class: 'all-box' },
      s('rect', { x: box.x, y: box.y, width: box.width, height: box.height, rx: 16 }),
      s('text', { x: box.x + 18, y: box.y + 32 }, shortenStart(box.name, Math.floor((box.width - 36) / 10.5))),
      s('title', {}, box.name + ': ' + count(box.count, 'file'))));
    const stage = s('g', {}, ...boxes, ...edges.map((edge) => edge.node), ...Object.values(nodes));
    const svg = s('svg', { class: 'all-svg', role: 'group', 'aria-label': 'Every file and import' }, stage);
    const panel = h('aside', { class: 'all-panel', hidden: true, 'aria-live': 'polite' });

    const view = { x: 0, y: 0, scale: 1 };
    const draw = () => stage.setAttribute('transform', `translate(${view.x} ${view.y}) scale(${view.scale})`);
    const size = () => svg.getBoundingClientRect();
    function zoom(factor, x, y) {
      const area = size();
      const px = x === undefined ? area.width / 2 : x - area.left; const py = y === undefined ? area.height / 2 : y - area.top;
      const scale = Math.min(2.5, Math.max(0.05, view.scale * factor));
      view.x = px - (px - view.x) * scale / view.scale;
      view.y = py - (py - view.y) * scale / view.scale;
      view.scale = scale;
      draw();
    }
    function fit() {
      const area = size();
      const shown = Object.keys(place).filter((path) => !nodes[path].classList.contains('is-hidden')).map((path) => place[path]);
      const rects = onlyProblems.checked
        ? shown.map(([x, y]) => [x - NODE_WIDTH / 2, y - NODE_HEIGHT / 2, x + NODE_WIDTH / 2, y + NODE_HEIGHT / 2])
        : data.graph.boxes.map((box) => [box.x, box.y, box.x + box.width, box.y + box.height]);
      if (!rects.length || !area.width) return;
      const left = Math.min(...rects.map((r) => r[0])); const top = Math.min(...rects.map((r) => r[1]));
      const right = Math.max(...rects.map((r) => r[2])); const bottom = Math.max(...rects.map((r) => r[3]));
      view.scale = Math.min(1.2, (area.width - 40) / (right - left), (area.height - 40) / (bottom - top));
      view.x = (area.width - (left + right) * view.scale) / 2;
      view.y = (area.height - (top + bottom) * view.scale) / 2;
      draw();
    }

    // Light up some files or one import, and dim everything else.
    let chosen = false;
    function light(paths, only) {
      svg.classList.toggle('has-focus', Boolean(paths));
      const near = new Set(paths || []);
      edges.forEach(({ item, node }) => {
        const on = Boolean(paths) && (only ? item === only : item.source === paths[0] || item.target === paths[0]);
        node.classList.toggle('is-on', on);
        if (on) { near.add(item.source); near.add(item.target); }
      });
      Object.entries(nodes).forEach(([path, node]) => {
        node.classList.toggle('is-on', near.has(path));
        node.classList.toggle('is-chosen', Boolean(paths) && !only && path === paths[0]);
      });
    }

    const onlyProblems = h('input', { type: 'checkbox', disabled: !problems.length && !otherFiles.length });
    const typeOnly = h('input', { type: 'checkbox', checked: true });
    function filter() {
      const keep = new Set(Object.keys(nodes).filter((path) => data.files[path].findings.length));
      edges.forEach(({ item, node }) => {
        const hide = (item.soft && !typeOnly.checked) || (onlyProblems.checked && item.status === 'normal');
        node.classList.toggle('is-hidden', hide);
        if (!hide) { keep.add(item.source); keep.add(item.target); }
      });
      Object.entries(nodes).forEach(([path, node]) => node.classList.toggle('is-hidden', onlyProblems.checked && !keep.has(path)));
      svg.classList.toggle('is-filtered', onlyProblems.checked);
    }
    onlyProblems.addEventListener('change', () => { filter(); fit(); });
    typeOnly.addEventListener('change', filter);

    // Scroll to zoom, drag to move. A drag must not also count as a click.
    let moved = false;
    svg.addEventListener('wheel', (event) => {
      event.preventDefault();
      const lines = event.deltaMode === 1 ? event.deltaY * 16 : event.deltaY;
      zoom(Math.exp(-Math.max(-120, Math.min(120, lines)) * (event.ctrlKey ? 0.01 : 0.0025)), event.clientX, event.clientY);
    }, { passive: false });
    svg.addEventListener('dragstart', (event) => event.preventDefault());
    svg.addEventListener('pointerdown', (event) => {
      if (event.button !== 0 || !event.isPrimary) return;
      const from = { x: event.clientX - view.x, y: event.clientY - view.y };
      const start = { x: event.clientX, y: event.clientY };
      moved = false;
      const move = (next) => {
        if (!next.isPrimary) return;
        if (!moved && Math.hypot(next.clientX - start.x, next.clientY - start.y) < 5) return;
        moved = true;
        svg.classList.add('is-moving');
        view.x = next.clientX - from.x;
        view.y = next.clientY - from.y;
        draw();
      };
      const stop = () => {
        svg.classList.remove('is-moving');
        window.removeEventListener('pointermove', move);
        window.removeEventListener('pointerup', stop);
        window.removeEventListener('pointercancel', stop);
      };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', stop);
      window.addEventListener('pointercancel', stop);
    });
    svg.addEventListener('click', (event) => {
      if (moved) event.preventDefault();
      else if (chosen && !event.target.closest('.all-node, .all-hit')) location.hash = link('graph');
    });

    function center(path) {
      const area = size();
      const free = panel.hidden || getComputedStyle(panel).position !== 'absolute' ? area.width : area.width - panel.offsetWidth - 16;
      const [x, y] = place[path];
      const px = x * view.scale + view.x; const py = y * view.scale + view.y;
      const visible = px > 20 && px < free - 20 && py > 15 && py < area.height - 15;
      if (visible && !zoomToFile) return;
      if (zoomToFile) view.scale = Math.max(view.scale, 0.9);
      view.x = free / 2 - x * view.scale;
      view.y = area.height / 2 - y * view.scale;
      draw();
    }
    function select(source, target) {
      const item = target && data.imports.find((entry) => entry.source === source && entry.target === target);
      chosen = Boolean(source);
      panel.hidden = !chosen;
      if (!chosen) { light(null); return; }
      const close = h('a', { href: link('graph'), class: 'all-close', 'aria-label': 'Close' }, '×');
      if (item) {
        const row = importRow(item, 'both');
        panel.replaceChildren(close, h('h2', {}, 'Import'), h('ul', { class: 'map-list' }, row));
        row.querySelector('.map-code-button').click();
        light([source], item);
      } else {
        const side = (title, rows, end, empty) => [h('h3', {}, title + ' (' + rows.length + ')'), list(rows, (entry) => importRow(entry, end), empty)];
        panel.replaceChildren(close,
          h('h2', {}, nameOf(source)), h('p', { class: 'map-path' }, folderOf(source)),
          ...findingsOf(source),
          h('div', { class: 'all-actions' },
            h('button', { type: 'button', class: 'glass-btn source-btn map-open', onclick: () => openInEditor(source, 1) }, 'Open in editor'),
            h('a', { href: link('file', source), class: 'map-file' }, 'See it in the map')),
          ...side('Used by', worstFirst(usersOf[source] || [], 'source'), 'source', 'No other file imports it.'),
          ...side('Uses', worstFirst(importsOf[source] || [], 'target'), 'target', 'It imports no other file in this project.'));
        light([source]);
      }
      panel.scrollTop = 0;
      // A file hidden by the switches is shown again when it is opened.
      if (nodes[source].classList.contains('is-hidden')) { onlyProblems.checked = false; filter(); }
      center(source);
    }

    const tool = (label, text, action) => h('button', { type: 'button', class: 'all-tool', 'aria-label': label, title: label, onclick: action }, text);
    const key = (name, text) => problems.some((item) => item.status === name)
      ? h('span', { class: 'all-key is-' + name }, h('i', {}), text) : null;
    const element = h('section', { class: 'all-frame' },
      h('div', { class: 'all-bar' },
        h('label', {}, onlyProblems, 'Only problems'),
        data.imports.some((item) => item.soft) ? h('label', { title: 'Imports only for type checking, or inside a function' }, typeOnly, 'Type-only and late imports') : null,
        Object.entries(STATUS).map(([name, text]) => key(name, text)),
        otherFiles.length ? h('span', { class: 'all-key is-file' }, h('i', {}), 'File with a problem') : null,
        h('span', { class: 'all-tools' }, tool('Zoom out', '−', () => zoom(0.8)), tool('Zoom in', '+', () => zoom(1.25)), tool('Show everything', 'Fit', fit))),
      h('div', { class: 'all-stage' }, svg, panel));
    return { element, fit, select };
  }

  function showGraph(ids) {
    const first = !allFiles;
    if (first) allFiles = buildGraph();
    const known = ids.filter((path) => Object.hasOwn(data.files, path));
    if (allFiles.element.parentNode !== page) page.replaceChildren(allFiles.element);
    if (first) allFiles.fit();
    allFiles.select(...known);
    zoomToFile = false;
  }

  const switcher = document.getElementById('map-switch');
  const how = document.getElementById('map-how');
  const mapText = how.textContent;
  function showSwitch(file) {
    const option = (name, text, target) => h('a', { href: target, class: mode === name ? 'is-active' : '', 'aria-current': mode === name ? 'true' : null }, text);
    switcher.replaceChildren(
      option('map', 'Map', file ? link('file', file) : link('view', data.start)),
      option('graph', 'All files', file ? link('graph', file) : link('graph')));
    how.textContent = mode === 'graph'
      ? 'Every file and import at once. Scroll to zoom, drag to move, and click a file or a line to see its details.' : mapText;
  }

  // The address holds what is open, so the browser's Back button works.
  function render() {
    let content;
    let parts = [''];
    try { parts = location.hash.slice(1).split('&').map(decodeURIComponent); } catch (error) { /* a broken link opens the map */ }
    const [kind, ...ids] = parts;
    mode = kind === 'graph' ? 'graph' : 'map';
    showSwitch((kind === 'graph' || kind === 'file') && Object.hasOwn(data.files, ids[0] || '') ? ids[0] : null);
    if (mode === 'graph') { showGraph(ids); return; }
    try {
      if (kind === 'file' && Object.hasOwn(data.files, ids[0])) content = showFile(ids[0]);
      else if (kind === 'between') content = showBetween(...ids);
      else content = showView(kind === 'view' && Object.hasOwn(data.views, ids[0]) ? ids[0] : data.start);
    } catch (error) {
      content = showView(data.start);
    }
    page.replaceChildren(...content.filter(Boolean));
    window.scrollTo(0, 0);
  }

  const search = document.getElementById('map-search');
  const results = document.getElementById('map-results');
  function find() {
    const query = search.value.trim().toLowerCase();
    results.hidden = !query;
    if (!query) return;
    const paths = Object.keys(data.files).filter((path) => path.toLowerCase().includes(query))
      .sort((a, b) => nameOf(b).toLowerCase().includes(query) - nameOf(a).toLowerCase().includes(query) || a.length - b.length);
    results.replaceChildren(...(paths.length ? paths.slice(0, 8).map((path) => h('a', { href: fileHref(path), class: 'map-result' },
      h('span', { class: 'map-file' }, nameOf(path)), h('span', { class: 'map-path' }, folderOf(path))))
      : [h('p', { class: 'map-empty' }, 'No file matches.')]));
    if (paths.length > 8) results.append(h('p', { class: 'map-empty' }, (paths.length - 8) + ' more. Keep typing to narrow it down.'));
  }
  function closeSearch() { search.value = ''; results.hidden = true; }
  search.addEventListener('input', find);
  search.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeSearch();
    if (event.key === 'Enter') { const first = results.querySelector('a'); if (first && !results.hidden) first.click(); }
  });
  results.addEventListener('click', (event) => { if (event.target.closest('a')) { zoomToFile = true; closeSearch(); } });
  document.addEventListener('click', (event) => { if (!event.target.closest('.map-find')) results.hidden = true; });

  data.hasImports = data.imports.length > 0;
  window.addEventListener('hashchange', render);
  render();
})();
</script>
"""


@app.get("/api/snippet", response_class=HTMLResponse)
def snippet(path: str, file: str, line: int = 1, note: str = ""):
    """One code snippet (HTML) for the dependency map. Only files inside
    the project are served."""
    project_path = resolve_repository_path(path)
    root = os.path.realpath(project_path)
    if not file or os.path.isabs(file):
        return HTMLResponse('<div class="code-empty">No file.</div>', status_code=400)
    full = os.path.realpath(os.path.join(root, file))
    if not full.startswith(root + os.sep) or not os.path.isfile(full):
        return HTMLResponse('<div class="code-empty">File not found in this project.</div>', status_code=404)
    preview = code_preview(root, {"file": os.path.relpath(full, root), "line": max(1, int(line or 1))}, note=note[:200] or None)
    return HTMLResponse(preview["html"])


@app.get("/graph", response_class=HTMLResponse)
def graph(path: str, select: str = ""):
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    selected_paths = parse_select_query(select)
    analysis = analyze_project_architecture(project_path, selected_paths=selected_paths)
    comparison = None
    try:
        review = review_working_tree(project_path, selected_paths=selected_paths, analysis=analysis)
        if review.get("status") == "ok":
            comparison = review.get("comparison")
    except Exception:
        comparison = None
    view = build_graph_view(analysis, comparison)
    encoded_path = quote(project_path)
    graph_json = json.dumps(
        {key: view[key] for key in ("layered", "start", "views", "graph", "files", "imports")}, separators=(",", ":")
    ).replace("</", "<\\/")

    if view["layered"]:
        how = "Your layers, top to bottom. Each layer should only use the ones below it."
    else:
        how = "The main folders of your project and which ones use each other. Open a folder to look inside."
    notes = []
    if view["file_count"] and not view["import_count"]:
        notes.append("None of these files import each other. Imports of outside packages are not shown.")
    if view["file_count"] and not view["has_review"]:
        notes.append("ADRE has nothing to compare your code with yet, so new drift is not marked here.")
    notes_html = "".join('<p class="map-lead">{0}</p>'.format(note) for note in notes)
    if view["file_count"]:
        body = '<nav id="map-switch" class="map-switch" aria-label="How to show it"></nav><div id="map-page"></div>'
    else:
        body = '<p class="map-card">No Python, JavaScript/TypeScript, Java, Kotlin or Go files were found in this project.</p>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Dependency map · ADRE</title>
        {liquid_glass_styles()}
        <link rel="stylesheet" href="/static/adre.css">
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("graph", encoded_path)}
        <main class="mx-auto max-w-6xl px-4 py-6 md:px-6">
            <header class="mb-5 flex flex-wrap items-end justify-between gap-4">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight text-white">How your code connects</h1>
                    <p id="map-how" class="mt-1 max-w-3xl text-sm text-slate-300">{how}</p>
                    {notes_html}
                </div>
                <div class="map-find">
                    <input id="map-search" type="search" placeholder="Find a file…" aria-label="Find a file" autocomplete="off" class="map-search">
                    <div id="map-results" class="map-results" hidden></div>
                </div>
            </header>
            {body}
        </main>
        <svg width="0" height="0" class="absolute" aria-hidden="true"><defs>{map_arrow_tips()}</defs></svg>
        <script id="graph-data" type="application/json" data-csrf="{escape(SESSION_TOKEN, quote=True)}" data-project="{escape(project_path, quote=True)}">{graph_json}</script>
        {GRAPH_SCRIPT if view["file_count"] else ""}
    </body>
    </html>
    """


def map_arrow_tips():
    colors = {"": "#94a3b8", "-drift": "#fb7185", "-violation": "#fb923c", "-upward": "#fb923c", "-cycle": "#fbbf24"}
    return "".join(
        '<marker id="map-tip{0}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" '
        'markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0L10 5L0 10z" fill="{1}"/></marker>'.format(name, color)
        for name, color in colors.items()
    )


def _form_int(value, default=1):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@app.post("/open", response_class=HTMLResponse)
async def open_source_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return open_source(fields.get("path", ""), _form_int(fields.get("line")))


@app.post("/open-folder", response_class=HTMLResponse)
async def open_folder_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return open_folder(fields.get("path", ""))


@app.post("/toggle-pin")
async def pin_repository_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return pin_repository(fields.get("path", ""))


@app.post("/load-repository", response_class=HTMLResponse)
async def load_repository_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return load_repository(fields.get("source_type", ""), fields.get("target", ""))


@app.post("/save-baseline")
async def save_baseline_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return save_baseline(fields.get("path", ""), fields.get("select", ""))


@app.post("/add-workflow")
async def add_workflow_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return add_workflow(fields.get("path", ""))


@app.post("/accept")
async def accept_finding_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return accept_finding(fields)


@app.post("/rules", response_class=HTMLResponse)
async def save_rules_post(request: Request):
    fields, error = await read_form(request)
    if error:
        return error
    return save_rules(fields)
