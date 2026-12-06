import json
import os
import shutil
import subprocess
import tempfile

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.accepted import (
    accepted_fail_on_stale,
    accepted_rel_path,
    apply_accepted,
    load_accepted,
    stale_accepted_rules,
)
from adre.core.baseline import (
    compare_to_baseline,
    default_baseline_path,
    load_architecture_baseline,
    validate_architecture_baseline,
)
from adre.core.declared import declared_rel_path, load_declared_text
from adre.core.config import BASELINE_DIRNAME, BASELINE_FILENAME
from adre.core.git_intelligence import get_repo_root, run_git, run_git_command
from adre.core.scope import truncation_info, truncation_message
from adre.core.severity import fail_on_description, fail_on_setting, split_by_severity
from adre.parsers import SUPPORTED_EXTENSIONS, is_collectable_path


PASS = "PASS"
DRIFT = "DRIFT"
ERROR = "ERROR"
BASELINE_REQUIRED = "BASELINE_REQUIRED"
BASELINE_INVALID = "BASELINE_INVALID"
INCOMPLETE = "INCOMPLETE"

EXIT_CODES = {
    PASS: 0,
    DRIFT: 2,
    BASELINE_REQUIRED: 3,
    BASELINE_INVALID: 1,
    ERROR: 1,
    INCOMPLETE: 4,
}


def _safe_ref(ref):
    value = (ref or "").strip()
    if not value or value.startswith("-") or "\x00" in value:
        raise ValueError("Unsafe git ref.")
    if any(char in value for char in "|;&$\n\r"):
        raise ValueError("Unsafe git ref.")
    return value


def _safe_git_path(rel_path):
    value = (rel_path or "").replace("\\", "/").lstrip("/")
    if not value or value.startswith("-") or ".." in value.split("/"):
        raise ValueError("Unsafe git path.")
    return value


def verify_ref(repo_root, ref):
    safe = _safe_ref(ref)
    run_git(repo_root, ["rev-parse", "--verify", "{0}^{{commit}}".format(safe)])
    return run_git(repo_root, ["rev-parse", safe])


def changed_files_between(repo_root, base_ref, head_ref):
    output = run_git(
        repo_root,
        ["diff", "--name-only", "{0}...{1}".format(_safe_ref(base_ref), _safe_ref(head_ref))],
    )
    return [line.strip().replace("\\", "/") for line in output.splitlines() if line.strip()]


def _project_prefix(repo_root, project_path):
    rel = os.path.relpath(project_path, repo_root).replace("\\", "/")
    return "" if rel in {"", "."} else rel.rstrip("/") + "/"


def renamed_files_between(repo_root, base_ref, head_ref, project_prefix=""):
    """Return {old_path: new_path} for files git detects as renamed.

    Paths are relative to the analyzed project directory. Renames that move a
    file into or out of the project are ignored.
    """
    output = run_git_command(
        repo_root,
        [
            "diff", "-M", "--name-status", "-z", "--no-color",
            "{0}...{1}".format(_safe_ref(base_ref), _safe_ref(head_ref)),
        ],
    ).stdout
    tokens = output.split("\0")
    renames = {}
    index = 0
    while index < len(tokens):
        status = tokens[index]
        if not status:
            index += 1
            continue
        if status[0] in {"R", "C"}:
            if index + 2 >= len(tokens):
                break
            old, new = tokens[index + 1], tokens[index + 2]
            index += 3
            if status[0] != "R":
                continue
            if project_prefix:
                if not (old.startswith(project_prefix) and new.startswith(project_prefix)):
                    continue
                old, new = old[len(project_prefix):], new[len(project_prefix):]
            renames[old] = new
        else:
            index += 2
    return renames


def analyze_tree_at_ref(repo_root, ref, project_prefix=""):
    """Analyze the project as it exists at `ref`, in a throwaway clone.

    The parse cache is neither read nor written, and the user's checkout is
    never touched.
    """
    temp_root = tempfile.mkdtemp(prefix="adre-base-")
    clone_path = os.path.join(temp_root, "tree")
    try:
        run_git_command(
            None,
            ["clone", "--quiet", "--no-checkout", "--shared", "--template=", repo_root, clone_path],
        )
        run_git_command(clone_path, ["checkout", "--quiet", "--detach", _safe_ref(ref)])
        analysis_path = os.path.join(clone_path, project_prefix) if project_prefix else clone_path
        if not os.path.isdir(analysis_path):
            return {"architecture": {"dependencies": [], "cycles": [], "persistence_access": []}}
        return analyze_project_architecture(
            analysis_path,
            persist_cache=False,
            reuse_cache=False,
        )
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def analyze_last_commit(project_path, ref="HEAD"):
    """The project as committed at `ref`, or None when that is not possible
    (not a git repository, no commits, or the project folder is not in the
    commit). Used as the reference when no baseline is saved."""
    project_path = os.path.realpath(project_path)
    try:
        repo_root = get_repo_root(project_path)
        verify_ref(repo_root, ref)
        prefix = _project_prefix(repo_root, project_path)
        if prefix and not run_git(repo_root, ["ls-tree", "--name-only", _safe_ref(ref), "--", prefix.rstrip("/")]):
            return None
        analysis = analyze_tree_at_ref(repo_root, ref, prefix)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.CalledProcessError):
        return None
    if not (analysis.get("architecture") or {}).get("dependencies") and not analysis.get("resolved_graph"):
        return None
    return analysis


def load_declared_from_git(repo_root, ref, rel_path):
    git_path = _safe_git_path(rel_path)
    result = run_git_command(
        repo_root,
        ["show", "{0}:{1}".format(_safe_ref(ref), git_path)],
        check=False,
    )
    if result.returncode != 0:
        return None
    return load_declared_text(result.stdout, "{0}:{1}".format(ref, git_path))


def load_baseline_from_git(repo_root, ref, rel_path=None):
    git_path = _safe_git_path(rel_path or "{0}/{1}".format(BASELINE_DIRNAME, BASELINE_FILENAME))
    result = run_git_command(
        repo_root,
        ["show", "{0}:{1}".format(_safe_ref(ref), git_path)],
        check=False,
    )
    if result.returncode != 0:
        return None
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise ValueError("Baseline in {0} is not valid JSON.".format(ref))
    return validate_architecture_baseline(data, source="{0}:{1}".format(ref, git_path))


def resolve_pr_baseline(repo_root, project_path, base_ref, explicit_path=None):
    if explicit_path:
        path = explicit_path if os.path.isabs(explicit_path) else os.path.join(project_path, explicit_path)
        if not os.path.isfile(path):
            return None, "explicit", path
        return load_architecture_baseline(path), "explicit", path

    git_rel = "{0}/{1}".format(BASELINE_DIRNAME, BASELINE_FILENAME)
    from_base = load_baseline_from_git(repo_root, base_ref, git_rel)
    if from_base is not None:
        return from_base, "base_ref", "{0}:{1}".format(base_ref, git_rel)

    working = default_baseline_path(project_path)
    if os.path.isfile(working):
        return load_architecture_baseline(working), "working_tree", working
    return None, "missing", git_rel


def _normalize_name(value):
    return (value or "").replace("\\", "/")


def _path_matches(candidate, changed_path):
    if not candidate or not changed_path:
        return False
    if candidate == changed_path:
        return True
    return changed_path.endswith("/" + candidate) or candidate.endswith("/" + changed_path)


def finding_touches_changes(finding, changed_files):
    if not changed_files:
        return True
    changed = {_normalize_name(item) for item in changed_files}
    candidates = []
    for key in ("file", "imported"):
        value = _normalize_name(finding.get(key))
        if value:
            candidates.append(value)
    for item in finding.get("affected_files") or []:
        value = _normalize_name(item)
        if value:
            candidates.append(value)
    for candidate in candidates:
        for path in changed:
            if _path_matches(candidate, path):
                return True
    return False


def filter_pr_drift(drift, changed_files):
    source_changes = [
        path for path in changed_files
        if os.path.splitext(path)[1].lower() in SUPPORTED_EXTENSIONS
    ]
    if not source_changes:
        return []
    return [item for item in drift if finding_touches_changes(item, source_changes)]


def unreviewed_changed_files(changed, project_prefix, project_path, analysis):
    """Changed source files the file limit left out of the head analysis.

    Empty unless the analysis was truncated. Paths are repository-relative.
    """
    scope = (analysis or {}).get("scope") or {}
    if not scope.get("truncated"):
        return []
    analyzed = set(scope.get("analyzed_files") or [])
    missing = []
    for path in changed or []:
        if project_prefix and not path.startswith(project_prefix):
            continue
        rel_path = path[len(project_prefix):]
        if not is_collectable_path(rel_path) or rel_path in analyzed:
            continue
        if not os.path.isfile(os.path.join(project_path, rel_path)):
            continue  # deleted in this change
        missing.append(path)
    return missing


def review_pull_request(project_path=".", base_ref="HEAD", head_ref="HEAD", baseline_path=None):
    project_path = os.path.realpath(os.path.abspath(project_path))
    try:
        fail_on = fail_on_setting()
    except ValueError as exc:
        return {
            "status": ERROR,
            "title": "ADRE",
            "summary": str(exc),
            "drift": [],
            "changed_files": [],
            "error": str(exc),
        }
    try:
        repo_root = get_repo_root(project_path)
        base_sha = verify_ref(repo_root, base_ref)
        head_sha = verify_ref(repo_root, head_ref)
        checked_out = run_git(repo_root, ["rev-parse", "HEAD"])
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        return {
            "status": ERROR,
            "title": "ADRE",
            "summary": "Could not resolve git refs: {0}".format(exc),
            "drift": [],
            "changed_files": [],
            "error": str(exc),
        }

    if checked_out != head_sha:
        return {
            "status": ERROR,
            "title": "ADRE",
            "summary": (
                "Working tree HEAD {0} does not match requested head {1} ({2}). "
                "Check out the pull request head (or merge commit) before running pr-review."
            ).format(checked_out, head_ref, head_sha),
            "drift": [],
            "changed_files": [],
            "error": "head_mismatch",
            "base_ref": base_ref,
            "head_ref": head_ref,
            "base_sha": base_sha,
            "head_sha": head_sha,
        }

    try:
        changed = changed_files_between(repo_root, base_sha, head_sha)
        # ADRE's own parse cache is not a change to the code.
        dirty = bool(run_git(repo_root, ["status", "--porcelain", "--", ".", ":(exclude,glob)**/.adre/parse-cache.json"]))
    except subprocess.CalledProcessError as exc:
        return {
            "status": ERROR,
            "title": "ADRE",
            "summary": "Could not compute PR diff: {0}".format(exc),
            "drift": [],
            "changed_files": [],
            "error": str(exc),
        }

    try:
        baseline, baseline_source, baseline_location = resolve_pr_baseline(
            repo_root,
            project_path,
            base_sha,
            explicit_path=baseline_path,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "status": BASELINE_INVALID,
            "title": "ADRE",
            "summary": "Saved baseline could not be loaded: {0}".format(exc),
            "drift": [],
            "changed_files": changed,
            "baseline_source": "invalid",
            "error": str(exc),
            "working_tree_dirty": dirty,
        }

    project_prefix = _project_prefix(repo_root, project_path)
    declared_file = project_prefix + declared_rel_path()
    try:
        # Declared rules are policy: they take effect from the base commit, so
        # a pull request cannot loosen the rules it is checked against.
        declared = load_declared_from_git(repo_root, base_sha, declared_file)
    except ValueError as exc:
        return {
            "status": ERROR,
            "title": "ADRE",
            "summary": "Declared architecture is invalid at the base commit: {0}".format(exc),
            "drift": [],
            "changed_files": changed,
            "error": "declared_invalid",
            "base_ref": base_ref,
            "head_ref": head_ref,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "working_tree_dirty": dirty,
        }
    declared_file_changed = declared_file in changed

    reference = None
    renames = {}
    base_analysis_error = None
    try:
        renames = renamed_files_between(repo_root, base_sha, head_sha, project_prefix)
        reference = analyze_tree_at_ref(repo_root, base_sha, project_prefix)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.CalledProcessError) as exc:
        # Fall back to the saved baseline's edges. That comparison is stricter
        # (it can report drift that already exists on the base branch), so it
        # never hides drift.
        reference = None
        base_analysis_error = str(exc) or exc.__class__.__name__

    if baseline is None and baseline_source != "explicit" and reference and reference.get("architecture"):
        # No saved baseline: learn the architecture from the base branch, so a
        # repository needs no setup beyond the workflow. A committed baseline
        # still wins, because it pins the architecture against slow erosion.
        baseline = reference["architecture"]
        baseline_source = "inferred_from_base"
        baseline_location = "learned from {0}".format(base_ref)

    if baseline is None and declared is not None and baseline_source != "explicit":
        # Rules-only mode: the base tree could not be analyzed; check the
        # declared rules alone.
        baseline = {"enough_structure": False, "layers": [], "scope": {}, "dependencies": [], "cycles": []}
        baseline_source = "declared_only"
        baseline_location = "{0}:{1}".format(base_ref, declared_file)

    if baseline is None:
        return {
            "status": BASELINE_REQUIRED,
            "title": "ADRE",
            "summary": (
                "The baseline file {0} does not exist.".format(baseline_location)
                if baseline_source == "explicit" else
                "No architecture baseline was found and the base branch could not be analyzed{0}. "
                "Save one on the default branch with `adre baseline .` and commit `.adre/baseline.json`.".format(
                    ": {0}".format(base_analysis_error) if base_analysis_error else ""
                )
            ),
            "drift": [],
            "changed_files": changed,
            "baseline_source": baseline_source,
            "baseline_location": baseline_location,
            "base_ref": base_ref,
            "head_ref": head_ref,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "working_tree_dirty": dirty,
        }

    try:
        analysis = analyze_project_architecture(project_path)
        comparison = compare_to_baseline(
            baseline, analysis, reference=reference, renames=renames, declared=declared,
        )
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        return {
            "status": ERROR,
            "title": "ADRE",
            "summary": "Architecture analysis failed: {0}".format(exc),
            "drift": [],
            "changed_files": changed,
            "baseline_source": baseline_source,
            "baseline_location": baseline_location,
            "error": str(exc),
            "working_tree_dirty": dirty,
            "base_ref": base_ref,
            "head_ref": head_ref,
            "base_sha": base_sha,
            "head_sha": head_sha,
        }

    raw_drift = comparison.get("drift") or []
    drift = filter_pr_drift(raw_drift, changed)
    accepted_file = project_prefix + accepted_rel_path()
    accepted_file_changed = accepted_file in changed
    try:
        accepted_rules = load_accepted(project_path)
    except ValueError as exc:
        return {
            "status": ERROR,
            "title": "ADRE",
            "summary": "Accepted exceptions file is invalid: {0}".format(exc),
            "drift": drift,
            "changed_files": changed,
            "error": "accepted_invalid",
            "base_ref": base_ref,
            "head_ref": head_ref,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "working_tree_dirty": dirty,
        }
    drift, accepted_drift = apply_accepted(drift, accepted_rules)
    drift, warnings = split_by_severity(drift, fail_on)
    stale_accepted = stale_accepted_rules(accepted_rules, analysis)
    fail_on_stale = accepted_fail_on_stale(project_path)
    if drift:
        status = DRIFT
        summary = "{0} new architectural drift finding(s) versus {1}.".format(
            len(drift),
            "the architecture of the base branch" if baseline_source == "inferred_from_base" else "the accepted baseline",
        )
    elif stale_accepted and fail_on_stale:
        status = DRIFT
        summary = "{0} stale entr(y/ies) in {1} no longer match any dependency; remove them.".format(
            len(stale_accepted), accepted_rel_path()
        )
    else:
        status = PASS
        summary = "No new architectural drift detected."
        if accepted_drift:
            summary = "No new architectural drift detected; {0} finding(s) accepted in {1}.".format(
                len(accepted_drift), accepted_rel_path()
            )

    if warnings and status == PASS:
        summary = "No new drift at or above the fail-on threshold ({0}); {1} lower-severity finding(s) reported as warnings.".format(
            fail_on, len(warnings)
        )

    # Never pass a change that was not fully reviewed: files past the
    # analyzer's file limit are invisible to the comparison.
    truncation = truncation_info(analysis.get("scope"))
    unreviewed = unreviewed_changed_files(changed, project_prefix, project_path, analysis)
    if truncation is not None:
        truncation["unreviewed_changed_files"] = unreviewed
        truncation["message"] = truncation_message(truncation)
    if unreviewed and status == PASS:
        status = INCOMPLETE
        summary = (
            "{0} changed source file(s) were not reviewed because the project has more source files than the "
            "file limit ({1}). Raise the limit with --max-files N, the ADRE_MAX_FILES environment variable, "
            "or the action's max-files input."
        ).format(len(unreviewed), truncation["max_files"])

    return {
        "status": status,
        "title": "ADRE",
        "summary": summary,
        "drift": drift,
        "raw_drift_count": len(raw_drift),
        "warnings": warnings,
        "fail_on": fail_on,
        "fail_on_description": fail_on_description(fail_on),
        "accepted_drift": accepted_drift,
        "accepted_rules": len(accepted_rules),
        "accepted_file_changed": accepted_file_changed,
        "stale_accepted": stale_accepted,
        "declared_rules": declared is not None,
        "declared_file_changed": declared_file_changed,
        "changed_files": changed,
        "baseline_source": baseline_source,
        "baseline_location": baseline_location,
        "baseline_summary_path": comparison.get("baseline_summary_path") or baseline.get("summary_path") or "",
        "current_summary_path": comparison.get("current_summary_path") or analysis.get("established_pattern") or "",
        "baseline_enough_structure": bool(baseline.get("enough_structure")),
        "current_enough_structure": bool((analysis.get("architecture") or {}).get("enough_structure")),
        "incremental": analysis.get("incremental") or {},
        "architecture": analysis.get("architecture") or {},
        "base_ref": base_ref,
        "head_ref": head_ref,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "project_path": project_path,
        "project_prefix": project_prefix,
        "comparison_mode": comparison.get("comparison_mode"),
        "base_analysis_error": base_analysis_error,
        "renamed_files": comparison.get("renamed_files") or [],
        "added_dependencies": comparison.get("added_dependencies") or [],
        "removed_dependencies": comparison.get("removed_dependencies") or [],
        "working_tree_dirty": dirty,
        "truncation": truncation,
    }


def exit_code_for(result):
    return EXIT_CODES.get(result.get("status"), 1)
