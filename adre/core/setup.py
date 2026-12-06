"""Project setup shared by `adre init` and the web UI: the GitHub workflow
that runs the ADRE check on every pull request."""
import os
import subprocess

from adre.core.git_intelligence import run_git_command


WORKFLOW_REL_PATH = os.path.join(".github", "workflows", "architecture.yml")
ACTION_REF = "christiangebru/architect-reviewer@v0"


def git_prefix(project_path):
    """The project folder relative to the repository root ("" at the root),
    or None outside a git repository."""
    try:
        result = run_git_command(project_path, ["rev-parse", "--show-prefix"], check=False, timeout=10)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip().rstrip("/")


def git_root(project_path):
    try:
        result = run_git_command(project_path, ["rev-parse", "--show-toplevel"], check=False, timeout=10)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return os.path.realpath(result.stdout.strip())


def workflow_yaml(project_path):
    """The workflow file content for this project."""
    prefix = git_prefix(project_path) or ""
    lines = [
        "name: Architecture",
        "on: pull_request",
        "",
        "permissions:",
        "  contents: read",
        "  pull-requests: write  # lets ADRE keep one explanatory comment on the PR",
        "",
        "jobs:",
        "  adre:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "        with:",
        "          fetch-depth: 0  # ADRE compares the PR with its base branch",
        "      - uses: {0}".format(ACTION_REF),
        "        with:",
        "          fail-on: high  # proven problems fail; inferred ones are warnings",
    ]
    if prefix:
        lines.append("          path: {0}".format(prefix))
    return "\n".join(lines) + "\n"


def workflow_path(project_path):
    """Where the workflow goes: .github/workflows at the repository root."""
    root = git_root(project_path) or os.path.realpath(project_path)
    return os.path.join(root, WORKFLOW_REL_PATH)


def write_workflow(project_path, force=False):
    """Write the workflow. Returns (path, "created" | "exists" | "replaced")."""
    path = workflow_path(project_path)
    exists = os.path.exists(path)
    if exists and not force:
        return path, "exists"
    if os.path.islink(path):
        raise ValueError("{0} is a symlink; not overwriting it.".format(path))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(workflow_yaml(project_path))
    return path, "replaced" if exists else "created"
