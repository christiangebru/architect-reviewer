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
        subprocess.run(["explorer", "/select,", absolute_path], check=True, capture_output=True, text=True)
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
            <div class="text-xs uppercase tracking-wide text-slate-500">Source path</div>
            <div class="mt-2 break-all font-mono text-sm text-slate-200">{escape(file_path)}</div>
            <div class="mt-2 text-xs text-slate-500">Line {escape(str(safe_line))}</div>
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
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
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
        .code-block {
            border-radius: 14px;
            border: 1px solid rgba(255,255,255,0.09);
            background: rgba(10,12,15,0.58);
            color: #d1d5db;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
            font-size: 12px;
            line-height: 1.65;
            overflow-x: auto;
        }
        .code-line {
            display: grid;
            grid-template-columns: 4.25rem minmax(0, 1fr);
            gap: 1rem;
            padding: 0 14px;
            white-space: pre;
        }
        .code-line-number {
            color: rgba(148,163,184,0.68);
            text-align: right;
            user-select: none;
        }
        .code-line.is-highlighted {
            background: rgba(245,158,11,0.13);
            box-shadow: inset 2px 0 0 rgba(245,158,11,0.48);
        }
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
    ("graph", "Graph", "/graph"),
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


def code_preview(project_path, issue, context=5):
    absolute_path = resolve_project_file(project_path, issue.get("file"))
    if not absolute_path or not os.path.isfile(absolute_path):
        return {
            "line_start": 1,
            "line_end": 1,
            "highlight_start": 1,
            "highlight_end": 1,
            "html": '<div class="code-empty">Source file is not available from this runtime.</div>',
        }

    highlight_line = find_issue_line(project_path, issue)
    try:
        with open(absolute_path, "r", encoding="utf-8") as source:
            lines = source.readlines()
    except OSError:
        return {
            "line_start": highlight_line,
            "line_end": highlight_line,
            "highlight_start": highlight_line,
            "highlight_end": highlight_line,
            "html": '<div class="code-empty">Source preview could not be read.</div>',
        }

    if not lines:
        return {
            "line_start": 1,
            "line_end": 1,
            "highlight_start": 1,
            "highlight_end": 1,
            "html": '<div class="code-empty">Source file is empty.</div>',
        }

    start = max(1, highlight_line - context)
    end = min(len(lines), highlight_line + context)
    rendered_lines = []
    for line_number in range(start, end + 1):
        line = lines[line_number - 1].rstrip("\n")
        highlighted = " is-highlighted" if line_number == highlight_line else ""
        rendered_lines.append(
            f"""
            <div class="code-line{highlighted}">
                <span class="code-line-number">{line_number}</span>
                <span>{escape(line) or " "}</span>
            </div>
            """
        )

    return {
        "line_start": start,
        "line_end": end,
        "highlight_start": highlight_line,
        "highlight_end": highlight_line,
        "html": f'<div class="code-block py-3">{"".join(rendered_lines)}</div>',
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
            '<p class="mt-4 text-xs text-slate-500">Several files joined this cycle at once; '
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
                            <span class="text-xs uppercase tracking-wide text-slate-500">Reason</span>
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
        return '<div class="text-sm text-slate-500">No architecture issues detected.</div>'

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
                            <h3 class="text-base font-semibold text-slate-100">{escape(issue_title(issue))}</h3>
                            <span class="severity-badge severity-{escape(severity)}">{escape(severity)}</span>
                            <span class="glass-btn rounded-xl px-3 py-1 text-xs text-slate-200">{escape(kind_label)}</span>
                            {f'<span class="text-xs text-slate-400">Confidence {escape(confidence_label)}</span>' if confidence_label else ""}
                        </div>
                        <div class="mt-2 break-all font-mono text-xs text-slate-400">{safe_file}</div>
                        <p class="mt-3 max-w-3xl text-sm leading-6 text-slate-300">{problem}</p>
                        {f'<div class="mt-2 text-xs text-slate-400">Changed: {changed}</div>' if changed else ""}
                        <div class="mt-4 grid gap-3 text-sm text-slate-400 md:grid-cols-2">
                            <div>
                                <div class="text-xs uppercase tracking-wide text-slate-500">Evidence</div>
                                <div class="mt-2 space-y-1">{evidence_html or '<div class="text-xs text-slate-500">No extra evidence attached.</div>'}</div>
                            </div>
                            <div>
                                <div class="text-xs uppercase tracking-wide text-slate-500">Established</div>
                                <div class="mt-2 font-mono text-xs text-slate-300">{pattern or "Not inferred"}</div>
                            </div>
                        </div>
                        <div class="mt-3 text-xs text-slate-500">Affected files: {affected_html}</div>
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
                        <div class="mb-2 flex items-center justify-between gap-3 text-xs text-slate-500">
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
                <p class="mt-2 text-sm leading-6 text-slate-500">
                    Indexed {scope.get("indexed_file_count", 0)} files and analyzed {scope.get("analyzed_file_count", 0)} files ({escape(language_text)}).
                </p>
            </div>
            <div class="text-xs text-slate-500">{escape(scope.get("selection_mode", "repository"))}</div>
        </div>
        <div class="mt-4 grid gap-3 text-sm text-slate-300 md:grid-cols-3">
            <div class="glass rounded-xl px-4 py-3">
                <div class="text-xs uppercase tracking-wide text-slate-500">Selected</div>
                <div class="mt-2 break-all font-mono text-xs">{escape(selected)}</div>
            </div>
            <div class="glass rounded-xl px-4 py-3">
                <div class="text-xs uppercase tracking-wide text-slate-500">Expanded from dependencies</div>
                <div class="mt-2 break-all font-mono text-xs">{escape(expanded)}</div>
            </div>
            <div class="glass rounded-xl px-4 py-3">
                <div class="text-xs uppercase tracking-wide text-slate-500">Parse errors</div>
                <div class="mt-2">{scope.get("parse_errors", 0)}</div>
            </div>
        </div>
        <div class="mt-3 grid gap-3 text-xs text-slate-500 md:grid-cols-2">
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
        <p class="mt-3 text-xs leading-5 text-slate-500">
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
            <div class="mt-2 text-xs leading-5 text-slate-500">{evidence}</div>
        </div>
        """.format(
            name=escape(layer.get("name") or ""),
            role=escape(layer.get("role") or "unknown"),
            confidence=float(layer.get("confidence") or 0),
            evidence=escape(((layer.get("evidence") or [{}])[0].get("detail") if layer.get("evidence") else "") or layer.get("classification") or ""),
        )
        for layer in layers[:8]
    ) or '<div class="text-sm text-slate-500">No named layers were established from this scope.</div>'

    direction_html = "\n".join(
        """
        <div class="font-mono text-xs text-slate-300">{source} → {target} <span class="text-slate-500">({mark}, {count})</span></div>
        """.format(
            source=escape(item.get("source") or ""),
            target=escape(item.get("target") or ""),
            mark="established" if item.get("established") else "observed",
            count=item.get("count", 0),
        )
        for item in (baseline.get("directions") or [])[:10]
    ) or '<div class="text-sm text-slate-500">No cross-layer directions observed.</div>'

    pattern_html = "\n".join(
        """
        <div class="glass rounded-xl px-4 py-3">
            <div class="font-semibold text-slate-100">{name}</div>
            <div class="mt-1 text-xs text-slate-400">{classification} · {confidence:.0%}</div>
            <div class="mt-2 text-xs leading-5 text-slate-500">{evidence}</div>
        </div>
        """.format(
            name=escape((pattern.get("name") or "").replace("_", " ")),
            classification=escape(pattern.get("classification") or "inferred"),
            confidence=float(pattern.get("confidence") or 0),
            evidence=escape(((pattern.get("evidence") or [{}])[0].get("detail") if pattern.get("evidence") else "") or pattern.get("summary") or ""),
        )
        for pattern in (baseline.get("patterns") or [])[:6]
    ) or '<div class="text-sm text-slate-500">No patterns had enough evidence to establish.</div>'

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
                <p class="mt-2 text-xs text-slate-500">{status}</p>
                <p class="mt-2 text-xs text-slate-500">Classification: {classification} · Confidence {float(baseline.get("confidence") or 0):.2f}</p>
                {notes}
            </div>
            {panel_actions}
        </div>
        <div class="mt-5 grid gap-4 lg:grid-cols-3">
            <div>
                <div class="text-xs uppercase tracking-wide text-slate-500">Detected layers</div>
                <div class="mt-3 space-y-2">{layer_html}</div>
            </div>
            <div>
                <div class="text-xs uppercase tracking-wide text-slate-500">Dependency direction</div>
                <div class="mt-3 space-y-2">{direction_html}</div>
            </div>
            <div>
                <div class="text-xs uppercase tracking-wide text-slate-500">Established patterns</div>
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
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(quote(default_repository_path()))}
        <main class="mx-auto max-w-5xl px-6 py-10">
            <section class="glass glass-card p-6">
                <p class="text-sm font-medium uppercase tracking-wide text-white/60">Repository loading</p>
                <h1 class="mt-2 text-3xl font-semibold tracking-tight text-white">{escape(title)}</h1>
                <p class="mt-4 text-sm leading-6 text-slate-400">{escape(message)}</p>
                {f'<div class="mt-4 break-all font-mono text-sm text-slate-500">{escape(target)}</div>' if target else ''}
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
        return '<div class="text-sm text-slate-500">No repositories available.</div>'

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
                            <div class="mt-1 text-xs uppercase tracking-wide text-slate-500">{escape(item.get("source_type", "local"))}</div>
                        </div>
                        <div class="shrink-0 text-xs text-slate-500">{escape(item.get("last_analyzed", ""))}</div>
                    </div>
                    <div class="mt-3 break-all font-mono text-xs text-slate-500">{escape(item.get("path", ""))}</div>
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
                            <div class="mt-1 text-xs uppercase tracking-wide text-slate-500">{escape(item.get("source_type", "local"))}</div>
                            <div class="mt-3 break-all font-mono text-xs text-slate-500">{escape(item.get("path", ""))}</div>
                        </a>
                        <div class="flex shrink-0 flex-col items-end gap-2">
                            <div class="text-xs text-slate-500">{escape(item.get("last_analyzed", ""))}</div>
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
        return "GitHub Repository"
    return "Local Repository"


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
        return f'<div class="glass rounded-xl px-4 py-4 text-sm text-slate-500">{escape(empty_message)}</div>'

    cards = []
    for item in repositories:
        encoded_path = quote(item.get("path", ""))
        reanalyze_target = item.get("source_url") if item.get("source_type") == "github" and item.get("source_url") else item.get("path", "")
        reanalyze_button = post_button(
            "/load-repository",
            {"source_type": item.get("source_type", "local"), "target": reanalyze_target},
            "Reanalyze",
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
                        <div class="mt-1 text-xs text-slate-500">Last analyzed: {escape(relative_time_label(item.get("last_analyzed")))}</div>
                        <div class="mt-3 break-all font-mono text-xs text-slate-600">{escape(item.get("path", ""))}</div>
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
                    <div class="truncate font-mono text-xs text-slate-500">{escape(shown)}</div>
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
                            <div class="mt-3 break-all text-xs text-slate-500">{escape(affected)}</div>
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
                    <div id="decision-details-{card_index}" class="decision-details mt-0 hidden text-sm leading-6 text-slate-500">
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
        return '<div class="text-sm text-slate-500">No architecture decisions generated.</div>'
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
                                <div class="mt-1 break-all font-mono text-xs text-slate-500">${safePath}</div>
                            </button>
                            ${selectButton}
                        </div>
                    </div>
                `);
            });
            drawerList.innerHTML = rows.join('') || '<div class="text-sm text-slate-500">No readable folders found.</div>';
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
                    <div class="text-sm text-slate-500">Click Open to check one.</div>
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
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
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
                            <p class="mt-2 text-sm leading-6 text-slate-500">Any folder with Python, JavaScript/TypeScript, Java, Kotlin or Go code.</p>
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
                            <p class="mt-2 text-sm leading-6 text-slate-500">Paste a public GitHub repository URL.</p>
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
                            <div id="folder-drawer-path" class="mt-2 break-all font-mono text-xs text-slate-500">Quick locations</div>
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
            <script src="https://cdn.tailwindcss.com"></script>
            {liquid_glass_styles()}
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
    ) or '<div class="text-sm text-slate-500">No systemic risks detected.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Decisions</title>
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
        <style>
            .decision-details.hidden {{ display: none; }}
        </style>
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("decisions", encoded_path)}
        <main class="mx-auto max-w-6xl px-6 py-10">
            <header class="mb-8">
                <p class="mb-2 text-sm font-medium uppercase tracking-wide text-white/60">Architecture decision engine</p>
                <div class="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
                    <div>
                        <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Architecture Decisions</h1>
                        <p class="mt-3 break-all text-sm text-slate-400">{escape(project_path)}</p>
                    </div>
                    <div class="flex flex-wrap gap-2">
                        <a href="/dashboard?path={encoded_path}" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                            Open dashboard
                        </a>
                        <a href="/explore?path={encoded_path}" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                            Explore architecture
                        </a>
                    </div>
                </div>
            </header>

            <section class="grid gap-4 md:grid-cols-4">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Architecture Health</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{health_score}/100</div>
                    <p class="mt-3 text-sm text-slate-500">{escape(str(health.get("architecture_type", "unknown")))}</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Stability</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{health.get("stability_score", 0)}/100</div>
                    <p class="mt-3 text-sm text-slate-500">Governance stability signal.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Trajectory</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{escape(summary.get("overall_trajectory", "stable"))}</div>
                    <p class="mt-3 text-sm text-slate-500">Architecture movement over time.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">High Impact</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{impact.get("high", 0)}</div>
                    <p class="mt-3 text-sm text-slate-500">Grouped by cycles, hotspots, and layer violations.</p>
                </div>
            </section>

            <section class="mt-6 glass glass-card p-5">
                <div class="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                    <div>
                        <div class="text-sm font-medium text-slate-400">Decision Cards</div>
                        <p class="mt-2 text-sm text-slate-500">Each card shows the title, severity, affected files, and one-line reason. Long explanations stay collapsed until expanded.</p>
                    </div>
                    <div class="text-xs text-slate-500">Main weakness: {escape(str(summary.get("main_structural_weakness", "unknown")))}</div>
                </div>
                <div class="mt-5 space-y-6">{decisions_html}</div>
            </section>

            <section class="mt-6 glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">Key Risks</div>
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
            <script src="https://cdn.tailwindcss.com"></script>
            {liquid_glass_styles()}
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
    ) or '<div class="text-sm text-slate-500">No dominant architecture patterns detected.</div>'

    subsystems_html = "\n".join(
        f"""
        <article class="glass rounded-xl px-5 py-5">
            <div class="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                    <h3 class="text-lg font-semibold text-white">{escape(item["subsystem"])}/</h3>
                    <p class="mt-1 text-sm text-slate-500">{escape(item["role"])}</p>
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
    ) or '<div class="text-sm text-slate-500">No subsystem stories available.</div>'

    coupling_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-4">
            <div class="text-xs uppercase tracking-wide text-slate-500">{escape(item["type"])}</div>
            <div class="mt-2 text-sm leading-6 text-slate-300">{escape(item["explanation"])}</div>
        </div>
        """
        for item in explanation.get("coupling_explanation", [])
    ) or '<div class="text-sm text-slate-500">No coupling narrative available.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Explorer</title>
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("overview", encoded_path)}
        <main class="mx-auto max-w-4xl px-6 py-10">
            <header class="mb-8">
                <p class="mb-2 text-sm font-medium uppercase tracking-wide text-white/60">Architecture explainability</p>
                <div class="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
                    <div>
                        <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Architecture Explorer</h1>
                        <p class="mt-3 break-all text-sm text-slate-400">{escape(project_path)}</p>
                    </div>
                    <a href="/decisions?path={encoded_path}" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                        View decisions
                    </a>
                </div>
            </header>

            <section class="glass glass-card p-6">
                <p class="text-sm font-medium text-slate-400">System Overview</p>
                <p class="mt-4 text-lg leading-8 text-slate-200">{escape(explanation["architecture_summary"])}</p>
            </section>

            <section class="mt-6 grid gap-4 md:grid-cols-2">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Detected Patterns</div>
                    <div class="mt-4 space-y-3">{patterns_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Dependency Narrative</div>
                    <p class="mt-4 text-sm leading-7 text-slate-300">{escape(explanation.get("dependency_narrative", ""))}</p>
                    <div class="mt-4 space-y-3">{coupling_html}</div>
                </div>
            </section>

            <section class="mt-6 glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">Subsystem Stories</div>
                <div class="mt-4 space-y-4">{subsystems_html}</div>
            </section>

            <section class="mt-6 glass glass-card p-6">
                <p class="text-sm font-medium text-slate-400">Risk Narrative</p>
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
    relative = os.path.relpath(ci_file, os.path.realpath(project_path))
    return 'git add {0} && git commit -m "Add ADRE architecture check" && git push'.format(relative)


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
                    <div class="text-xs text-slate-500">{done_count} of {len(trackable)} set up</div>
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


def render_finding_cards(project_path, issues, accept=None):
    """New-drift findings: what happened, why it matters, how to fix, and
    the actions (open in editor, show code, accept with reason)."""
    cards = []
    for index, issue in enumerate(issues[:25], start=1):
        preview = code_preview(project_path, issue)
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
                {details_html}
                <div class="mt-4 flex flex-wrap items-center gap-2">
                    {post_button("/open", targets["open_fields"], "Open in editor", "glass-btn source-btn rounded-xl px-4 py-2 text-sm font-semibold")}
                    <button type="button" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200"
                        data-preview-button data-show-label="Show code" data-hide-label="Hide code"
                        aria-expanded="false" aria-controls="finding-preview-{index}">Show code</button>
                    <button type="button" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-300"
                        data-copy-path-button data-copy-path="{escape(targets["absolute_path"], quote=True)}">Copy path</button>
                </div>
                {render_accept_form(project_path, issue, accept) if accept is not None else ""}
                <div id="finding-preview-{index}" class="code-preview" data-code-preview>
                    <div class="code-preview-inner">
                        <div class="mb-2 text-xs text-slate-500">Lines {preview["line_start"]}-{preview["line_end"]}</div>
                        {preview["html"]}
                    </div>
                </div>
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
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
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
            'Accepted exceptions ({0})</div><p class="mt-2 text-xs text-slate-500">Matched by entries in '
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


def render_warning_section(project_path, result, accept):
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
                <div class="mt-5 space-y-4">{render_issue_cards(project_path, warnings, accept=accept)}</div>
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
                    <span class="block text-xs uppercase tracking-wide text-slate-500">Base branch or commit</span>
                    <input name="base" value="{escape(suggested, quote=True)}" class="glass mt-1 rounded-xl px-4 py-3 font-mono text-sm text-slate-100" />
                </label>
                <button type="submit" class="glass-btn source-btn rounded-xl px-5 py-3 text-sm font-semibold">Review current branch</button>
            </form>
    """
    header = f"""
            <header class="mb-8">
                <p class="mb-2 text-sm font-medium uppercase tracking-wide text-white/60">ADRE</p>
                <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Review a branch</h1>
                <p class="mt-3 break-all text-sm text-slate-400">{escape(project_path)}</p>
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
                <p class="mt-3 font-mono text-xs text-slate-500">{escape(details)}</p>
                {accepted_notice(accepted)}
            </section>
            <section class="glass glass-card p-5">
                <div class="text-sm font-medium text-slate-400">New drift on this branch</div>
                <div class="mt-5 space-y-4">
                    {render_issue_cards(project_path, drift, accept={"return_to": "branch", "base": base}) if drift else '<div class="text-sm text-slate-500">No new drift.</div>'}
                </div>
            </section>
            {render_warning_section(project_path, result, {"return_to": "branch", "base": base})}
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
                <span class="mt-7 w-14 shrink-0 text-xs font-semibold uppercase tracking-wide text-slate-500" data-layer-rank></span>
                <label class="min-w-[10rem] flex-1">
                    <span class="text-xs uppercase tracking-wide text-slate-500">Layer name</span>
                    <input data-layer-name value="{escape(str(layer.get("name") or ""), quote=True)}" placeholder="presentation"
                        class="glass mt-1 w-full rounded-xl px-3 py-2 text-sm text-slate-100">
                </label>
                <label class="min-w-[16rem] flex-[2]">
                    <span class="text-xs uppercase tracking-wide text-slate-500">Paths (one glob per line)</span>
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
                    <span class="text-xs uppercase tracking-wide text-slate-500">From (globs)</span>
                    <textarea data-forbidden-from rows="2" placeholder="controllers/*"
                        class="glass mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs text-slate-100">{escape(_lines(rule.get("from")))}</textarea>
                </label>
                <label class="min-w-[12rem] flex-1">
                    <span class="text-xs uppercase tracking-wide text-slate-500">May not import (globs)</span>
                    <textarea data-forbidden-to rows="2" placeholder="repositories/*"
                        class="glass mt-1 w-full rounded-xl px-3 py-2 font-mono text-xs text-slate-100">{escape(_lines(rule.get("to")))}</textarea>
                </label>
                <label class="min-w-[12rem] flex-1">
                    <span class="text-xs uppercase tracking-wide text-slate-500">Reason (shown in findings)</span>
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
        '<span class="text-sm {tone}">{count} file(s)</span></div><div class="mt-1 break-all font-mono text-xs text-slate-500">{sample}</div></li>'.format(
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
        '<span class="break-all font-mono text-xs text-slate-500">{2}</span></p>'.format(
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
        more = '<p class="mt-2 text-xs text-slate-500">and {0} more.</p>'.format(len(violations) - 15) if len(violations) > 15 else ""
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
            <ul class="mt-4 space-y-2">{layer_rows or '<li class="text-sm text-slate-500">No layers declared.</li>'}</ul>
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
            <p class="mb-2 text-sm font-medium uppercase tracking-wide text-white/60">ADRE</p>
            <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Architecture rules</h1>
            <p class="mt-3 break-all text-sm text-slate-400">{escape(project_path)}</p>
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
                        <p class="mt-1 text-xs text-slate-500">Extra imports that are never allowed, inside or across layers.</p>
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
            <p class="text-xs leading-5 text-slate-500">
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
            <script src="https://cdn.tailwindcss.com"></script>
            {liquid_glass_styles()}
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
                    <div class="mt-1 text-xs text-slate-500">{escape(str(item.get("timestamp") or ""))}</div>
                </div>
                <div class="text-right">
                    <div class="font-semibold text-white">{item["architecture_score"]}/100</div>
                    <div class="mt-1 text-xs text-slate-500">
                        {item["issue_count"]} issues · {item["cycle_count"]} cycles · {item["hotspot_count"]} hotspots
                    </div>
                </div>
            </div>
        </div>
        """
        for item in timeline[-8:]
    ) or '<div class="text-sm text-slate-500">No git architecture timeline available.</div>'

    drift_events_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex flex-col gap-2 md:flex-row md:items-start md:justify-between">
                <div>
                    <div class="font-semibold text-slate-100">{escape(event["event"].title())}</div>
                    <div class="mt-1 text-sm text-slate-500">{escape(event.get("details", ""))}</div>
                </div>
                <div class="glass-btn rounded-xl px-3 py-2 text-xs font-medium text-slate-200">
                    {escape(event["severity"])} · {escape((event.get("commit") or "unknown")[:12])}
                </div>
            </div>
        </div>
        """
        for event in drift_events
    ) or '<div class="text-sm text-slate-500">No major drift events detected.</div>'

    offenders_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="break-all font-semibold text-slate-100">{escape(item["file"])}</div>
                    <div class="mt-1 text-xs text-slate-500">{escape(", ".join(item.get("reasons", [])))}</div>
                </div>
                <div class="text-lg font-semibold text-white">{item["offender_score"]}</div>
            </div>
        </div>
        """
        for item in repeat_offenders
    ) or '<div class="text-sm text-slate-500">No repeat architecture offenders detected.</div>'

    subsystem_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="font-semibold text-slate-100">{escape(subsystem)}</div>
                    <div class="mt-1 text-xs text-slate-500">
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
    ) or '<div class="text-sm text-slate-500">No subsystem health data available.</div>'

    root_causes_html = "\n".join(
        f'<div class="glass rounded-xl px-4 py-3 text-sm leading-6 text-slate-300">{escape(insight)}</div>'
        for insight in root_causes
    ) or '<div class="text-sm text-slate-500">No root cause signal detected.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Evolution</title>
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("evolution", encoded_path)}
        <main class="mx-auto max-w-6xl px-6 py-10">
            <header class="mb-8">
                <p class="mb-2 text-sm font-medium uppercase tracking-wide text-white/60">Architecture observability</p>
                <div class="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
                    <div>
                        <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Architecture Evolution</h1>
                        <p class="mt-3 break-all text-sm text-slate-400">{escape(project_path)}</p>
                    </div>
                    <a href="/dashboard?path={encoded_path}" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                        Current dashboard
                    </a>
                </div>
            </header>

            <section class="grid gap-4 md:grid-cols-3">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Trend</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{escape(evolution_report["trend"])}</div>
                    <p class="mt-3 text-sm text-slate-500">Architecture score changed {score_delta:+} points across analyzed history.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Stability Score</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{evolution_report["stability_score"]}/100</div>
                    <p class="mt-3 text-sm text-slate-500">Higher stability means fewer large architectural swings between commits.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Score Range</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{first_score} → {last_score}</div>
                    <p class="mt-3 text-sm text-slate-500">{len(timeline)} commits analyzed.</p>
                </div>
            </section>

            <section class="mt-6 grid gap-4 lg:grid-cols-2">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Score Trend</div>
                    <div class="mt-4 space-y-3">{timeline_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Drift Events</div>
                    <div class="mt-4 space-y-3">{drift_events_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Repeat Offenders</div>
                    <div class="mt-4 space-y-3">{offenders_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Subsystem Health</div>
                    <div class="mt-4 space-y-3">{subsystem_html}</div>
                </div>
            </section>

            <section class="glass glass-card mt-6 p-5">
                <div class="text-sm font-medium text-slate-400">Root Cause Signals</div>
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
            <script src="https://cdn.tailwindcss.com"></script>
            {liquid_glass_styles()}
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
                    <div class="mt-1 text-xs text-slate-500">{escape(", ".join(item.get("reasons", [])))}</div>
                </div>
                <div class="text-lg font-semibold text-white">{item["volatility_score"]}</div>
            </div>
        </div>
        """
        for item in volatile_files
    ) or '<div class="text-sm text-slate-500">No volatile architecture files detected.</div>'

    fragile_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="font-semibold text-slate-100">{escape(item["subsystem"])}</div>
                    <div class="mt-1 text-xs text-slate-500">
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
    ) or '<div class="text-sm text-slate-500">No fragile subsystem concentration detected.</div>'

    blast_html = "\n".join(
        f"""
        <div class="glass rounded-xl px-4 py-3">
            <div class="flex items-start justify-between gap-4">
                <div>
                    <div class="break-all font-semibold text-slate-100">{escape(item["file"])}</div>
                    <div class="mt-1 text-xs text-slate-500">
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
    ) or '<div class="text-sm text-slate-500">No blast radius data available.</div>'

    insights_html = "\n".join(
        f'<div class="glass rounded-xl px-4 py-3 text-sm leading-6 text-slate-300">{escape(insight)}</div>'
        for insight in governance_insights
    ) or '<div class="text-sm text-slate-500">No governance insight detected.</div>'

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Architecture Stability</title>
        <script src="https://cdn.tailwindcss.com"></script>
        {liquid_glass_styles()}
    </head>
    <body class="app-bg min-h-screen text-slate-100 antialiased">
        {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("stability", encoded_path)}
        <main class="mx-auto max-w-6xl px-6 py-10">
            <header class="mb-8">
                <p class="mb-2 text-sm font-medium uppercase tracking-wide text-white/60">Architecture governance</p>
                <div class="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
                    <div>
                        <h1 class="text-3xl font-semibold tracking-tight text-white md:text-4xl">Architecture Stability</h1>
                        <p class="mt-3 break-all text-sm text-slate-400">{escape(project_path)}</p>
                    </div>
                    <a href="/evolution?path={encoded_path}" class="glass-btn rounded-xl px-4 py-3 text-sm font-medium text-slate-200">
                        View evolution
                    </a>
                </div>
            </header>

            <section class="grid gap-4 md:grid-cols-3">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Stability Score</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{stability_report["stability_score"]}/100</div>
                    <p class="mt-3 text-sm text-slate-500">Higher means fewer recurring architectural instability signals.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Volatile Files</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{len(stability_report.get("volatile_files", []))}</div>
                    <p class="mt-3 text-sm text-slate-500">Files repeatedly involved in cycles, violations, hotspots, or drift.</p>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Commits Analyzed</div>
                    <div class="mt-3 text-3xl font-semibold text-white">{stability_report.get("commit_count", 0)}</div>
                    <p class="mt-3 text-sm text-slate-500">Git history used for governance signals.</p>
                </div>
            </section>

            <section class="mt-6 grid gap-4 lg:grid-cols-2">
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Volatile Files</div>
                    <div class="mt-4 space-y-3">{volatile_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Fragile Subsystems</div>
                    <div class="mt-4 space-y-3">{fragile_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Largest Blast Radius</div>
                    <div class="mt-4 space-y-3">{blast_html}</div>
                </div>
                <div class="glass glass-card p-5">
                    <div class="text-sm font-medium text-slate-400">Governance Insights</div>
                    <div class="mt-4 space-y-3">{insights_html}</div>
                </div>
            </section>
        </main>
    </body>
    </html>
    """


@app.get("/graph", response_class=HTMLResponse)
def graph(path: str, select: str = ""):
    project_path = resolve_repository_path(path)
    repo_context = ensure_repository_context(project_path)
    analysis = analyze_project_architecture(project_path, selected_paths=parse_select_query(select))
    dependency_graph = analysis.get("dependency_graph", {})
    resolved_graph = analysis.get("resolved_graph", {})
    hotspot_nodes = {item.get("file") for item in analysis.get("hotspot_files", [])}
    cycle_edges = set()
    encoded_path = quote(project_path)

    for cycle in analysis.get("cycles", []):
        for source, target in zip(cycle, cycle[1:]):
            cycle_edges.add((source, target))

    elements = []
    node_ids = set()

    for file_path in sorted(dependency_graph):
        label = os.path.basename(file_path) or file_path
        classes = []

        if file_path in hotspot_nodes:
            classes.append("hotspot")

        node_ids.add(file_path)
        elements.append({
            "data": {
                "id": file_path,
                "label": label,
                "fullLabel": file_path,
            },
            "classes": " ".join(classes),
        })

    edge_count = 0

    for source, targets in sorted(resolved_graph.items()):
        for target in sorted(targets):
            if source not in dependency_graph or target not in dependency_graph:
                continue

            edge_count += 1
            elements.append({
                "data": {
                    "id": f"edge-{edge_count}",
                    "source": source,
                    "target": target,
                },
                "classes": "cycle-edge" if (source, target) in cycle_edges else "normal-edge",
            })

    if edge_count == 0:
        for source, data in sorted(dependency_graph.items()):
            for imported in sorted(data.get("imports", [])):
                external_id = f"external::{imported}"

                if external_id not in node_ids:
                    node_ids.add(external_id)
                    elements.append({
                        "data": {
                            "id": external_id,
                            "label": imported.split(".")[-1],
                            "fullLabel": imported,
                        },
                        "classes": "external",
                    })

                edge_count += 1
                elements.append({
                    "data": {
                        "id": f"edge-{edge_count}",
                        "source": source,
                        "target": external_id,
                    },
                    "classes": "normal-edge",
                })

    graph_data = json.dumps(elements).replace("</", "<\\/")

    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>ADRE Dependency Graph</title>
        <script src="https://cdn.tailwindcss.com"></script>
        <script src="https://unpkg.com/cytoscape/dist/cytoscape.min.js"></script>
        {liquid_glass_styles()}
    </head>
    <body class="app-bg h-screen overflow-hidden text-slate-100 antialiased">
        <main class="flex h-screen flex-col">
            {product_nav(encoded_path, repo_context, active="explore")}
        {explore_tabs("graph", encoded_path)}
            <header class="glass-nav px-6 py-4">
                <div class="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                    <div>
                        <p class="text-xs font-medium uppercase tracking-wide text-white/60">ADRE</p>
                        <h1 class="mt-1 text-2xl font-semibold tracking-tight text-white">Interactive Dependency Graph</h1>
                        <p class="mt-1 break-all text-sm text-slate-400">{escape(project_path)}</p>
                        <p class="mt-1 text-xs text-slate-500">{escape(repo_context.get("name", "Repository"))} · {escape(repo_context.get("source_type", "local"))}</p>
                    </div>
                    <div class="flex flex-wrap items-center gap-3">
                        <div class="glass rounded-xl px-4 py-2 text-sm text-slate-300">
                            <span class="text-slate-500">Files</span>
                            <span class="ml-2 font-semibold text-white">{len(dependency_graph)}</span>
                        </div>
                        <div class="glass rounded-xl px-4 py-2 text-sm text-slate-300">
                            <span class="text-slate-500">Edges</span>
                            <span class="ml-2 font-semibold text-white">{edge_count}</span>
                        </div>
                        <div class="glass rounded-xl px-4 py-2 text-sm text-slate-300">
                            <span class="text-slate-500">Cycles</span>
                            <span class="ml-2 font-semibold text-amber-200">{len(analysis.get("cycles", []))}</span>
                        </div>
                        <a href="/dashboard?path={encoded_path}" class="glass-btn rounded-xl px-4 py-2 text-sm font-medium text-slate-200">
                            Dashboard
                        </a>
                    </div>
                </div>
            </header>

            <section class="canvas-bg relative min-h-0 flex-1">
                <div id="cy" class="absolute inset-0"></div>
                <div id="tooltip" class="glass pointer-events-none fixed z-20 hidden max-w-sm rounded-xl px-3 py-2 text-xs text-slate-200"></div>

                <div class="glass absolute left-5 top-5 z-10 rounded-xl p-4">
                    <div class="mb-3 text-sm font-semibold text-white">Controls</div>
                    <div class="flex gap-2">
                        <button id="zoom-in" class="glass-btn rounded-xl px-3 py-2 text-sm font-medium text-slate-200">Zoom +</button>
                        <button id="zoom-out" class="glass-btn rounded-xl px-3 py-2 text-sm font-medium text-slate-200">Zoom -</button>
                        <button id="fit" class="glass-btn rounded-xl px-3 py-2 text-sm font-medium text-slate-200">Fit</button>
                    </div>
                    <div class="mt-4 space-y-2 text-xs text-slate-400">
                        <div><span class="mr-2 inline-block h-2 w-2 rounded-full bg-amber-500"></span>Hotspot file</div>
                        <div><span class="mr-2 inline-block h-2 w-5 rounded-full bg-amber-400"></span>Cycle edge</div>
                        <div><span class="mr-2 inline-block h-2 w-2 rounded-full bg-slate-400"></span>Normal file</div>
                    </div>
                </div>

                <div class="glass absolute bottom-5 right-5 z-10 rounded-xl px-4 py-3 text-xs text-slate-400">
                    Click a node to highlight its dependency neighborhood. Drag to pan. Scroll to zoom.
                </div>
            </section>
        </main>
        <script>
            const elements = {graph_data};
            const cy = cytoscape({{
                container: document.getElementById('cy'),
                elements,
                wheelSensitivity: 0.18,
                minZoom: 0.15,
                maxZoom: 2.6,
                style: [
                    {{
                        selector: 'node',
                        style: {{
                            'background-color': 'rgba(255,255,255,0.16)',
                            'shape': 'ellipse',
                            'border-width': 1,
                            'border-color': 'rgba(255,255,255,0.22)',
                            'color': 'rgba(255,255,255,0.82)',
                            'font-size': 11,
                            'label': 'data(label)',
                            'text-valign': 'bottom',
                            'text-halign': 'center',
                            'text-margin-y': 8,
                            'width': 34,
                            'height': 34,
                            'underlay-opacity': 0,
                            'underlay-padding': 0,
                            'overlay-opacity': 0,
                            'transition-property': 'opacity, border-color, border-width, background-color, line-color, target-arrow-color',
                            'transition-duration': 180
                        }}
                    }},
                    {{
                        selector: 'node.hotspot',
                        style: {{
                            'background-color': 'rgba(217,119,6,0.55)',
                            'border-color': 'rgba(251,191,36,0.70)'
                        }}
                    }},
                    {{
                        selector: 'node.external',
                        style: {{
                            'background-color': 'rgba(255,255,255,0.10)',
                            'border-color': 'rgba(255,255,255,0.18)',
                            'shape': 'round-rectangle',
                            'width': 28,
                            'height': 28
                        }}
                    }},
                    {{
                        selector: 'edge',
                        style: {{
                            'width': 2,
                            'line-color': 'rgba(255,255,255,0.24)',
                            'target-arrow-color': 'rgba(255,255,255,0.24)',
                            'target-arrow-shape': 'triangle',
                            'curve-style': 'bezier',
                            'arrow-scale': 1,
                            'opacity': 0.72,
                            'transition-property': 'opacity, line-color, target-arrow-color, width',
                            'transition-duration': 180
                        }}
                    }},
                    {{
                        selector: 'edge.cycle-edge',
                        style: {{
                            'line-color': 'rgba(217,119,6,0.78)',
                            'target-arrow-color': 'rgba(217,119,6,0.78)',
                            'width': 3,
                            'opacity': 1
                        }}
                    }},
                    {{
                        selector: '.dimmed',
                        style: {{
                            'opacity': 0.38,
                            'text-opacity': 0.32
                        }}
                    }},
                    {{
                        selector: '.secondary',
                        style: {{
                            'opacity': 0.66,
                            'text-opacity': 0.58
                        }}
                    }},
                    {{
                        selector: '.primary',
                        style: {{
                            'opacity': 1,
                            'text-opacity': 1,
                            'z-index': 30,
                            'border-width': 3,
                            'border-color': 'rgba(255,255,255,0.78)',
                            'background-color': 'rgba(255,255,255,0.24)',
                            'underlay-color': 'rgba(255,255,255,0.14)',
                            'underlay-opacity': 0.72,
                            'underlay-padding': 7,
                            'shadow-blur': 16,
                            'shadow-color': 'rgba(255,255,255,0.12)',
                            'shadow-opacity': 0.38,
                            'shadow-offset-x': 0,
                            'shadow-offset-y': 8
                        }}
                    }},
                    {{
                        selector: '.neighbor',
                        style: {{
                            'opacity': 0.86,
                            'text-opacity': 0.82,
                            'border-width': 2,
                            'border-color': 'rgba(255,255,255,0.48)',
                            'background-color': 'rgba(255,255,255,0.18)'
                        }}
                    }},
                    {{
                        selector: 'edge.active-edge',
                        style: {{
                            'opacity': 0.92,
                            'line-color': 'rgba(255,255,255,0.72)',
                            'target-arrow-color': 'rgba(255,255,255,0.72)',
                            'width': 3
                        }}
                    }}
                ],
                layout: {{
                    name: 'cose',
                    animate: false,
                    fit: true,
                    padding: 70,
                    nodeRepulsion: 9000,
                    idealEdgeLength: 120,
                    edgeElasticity: 120,
                    gravity: 0.25
                }}
            }});

            const tooltip = document.getElementById('tooltip');

            cy.on('mouseover', 'node', (event) => {{
                const node = event.target;
                tooltip.textContent = node.data('fullLabel');
                tooltip.classList.remove('hidden');
            }});

            cy.on('mousemove', 'node', (event) => {{
                const rendered = event.renderedPosition;
                const bounds = cy.container().getBoundingClientRect();
                tooltip.style.left = `${{bounds.left + rendered.x + 14}}px`;
                tooltip.style.top = `${{bounds.top + rendered.y + 14}}px`;
            }});

            cy.on('mouseout', 'node', () => {{
                tooltip.classList.add('hidden');
            }});

            cy.on('tap', 'node', (event) => {{
                const node = event.target;
                const directEdges = node.connectedEdges();
                const directNodes = directEdges.connectedNodes().difference(node);
                const secondaryEdges = directNodes.connectedEdges().difference(directEdges);
                const secondaryNodes = secondaryEdges.connectedNodes().difference(node).difference(directNodes);

                cy.elements().removeClass('dimmed secondary neighbor primary active-edge');
                cy.elements().addClass('dimmed');

                secondaryNodes.removeClass('dimmed').addClass('secondary');
                secondaryEdges.removeClass('dimmed').addClass('secondary');
                directNodes.removeClass('dimmed secondary').addClass('neighbor');
                directEdges.removeClass('dimmed secondary').addClass('active-edge');
                node.removeClass('dimmed secondary neighbor').addClass('primary');
            }});

            cy.on('tap', (event) => {{
                if (event.target === cy) {{
                    cy.elements().removeClass('dimmed secondary neighbor primary active-edge');
                }}
            }});

            document.getElementById('zoom-in').addEventListener('click', () => {{
                cy.zoom({{ level: cy.zoom() * 1.2, renderedPosition: {{ x: cy.width() / 2, y: cy.height() / 2 }} }});
            }});

            document.getElementById('zoom-out').addEventListener('click', () => {{
                cy.zoom({{ level: cy.zoom() / 1.2, renderedPosition: {{ x: cy.width() / 2, y: cy.height() / 2 }} }});
            }});

            document.getElementById('fit').addEventListener('click', () => {{
                cy.fit(undefined, 70);
            }});
        </script>
    </body>
    </html>
    """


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
