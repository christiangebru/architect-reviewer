"""Working-tree review shared by `adre review` and the web UI.

Both interfaces must give the same answer: compare the current tree with the
saved baseline, apply the declared architecture (`.adre/architecture.json`),
move findings covered by `.adre/accepted.json` aside, and list stale accepted
entries.
"""
import json
import os

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.accepted import (
    accepted_fail_on_stale,
    apply_accepted,
    load_accepted,
    stale_accepted_rules,
)
from adre.core.baseline import compare_to_baseline, load_architecture_baseline, resolve_baseline_path
from adre.core.declared import load_declared
from adre.core.pr_review import analyze_last_commit
from adre.core.scope import truncation_info, truncation_message
from adre.core.severity import fail_on_description, fail_on_setting, split_by_severity


OK = "ok"
NO_BASELINE = "no_baseline"
INVALID = "invalid"

RULES_ONLY_BASELINE = {"enough_structure": False, "layers": [], "scope": {}, "dependencies": [], "cycles": []}


def review_working_tree(project_path, baseline_path=None, selected_paths=None, expand_related=True, analysis=None):
    """Review the current tree. Returns a dict with:

    status: "ok", "no_baseline" (no baseline and no declared rules) or
        "invalid" (baseline, architecture.json or accepted.json unreadable)
    error: message for "invalid"
    comparison: compare_to_baseline result plus accepted_drift,
        stale_accepted, fail_on_stale and rules_only
    analysis: the current analysis
    baseline_path: the baseline file used (or that would be used)
    exit_code: 0 clean, 2 drift (or stale entries with fail_on_stale), 1 error
    """
    explicit = baseline_path
    baseline_path = resolve_baseline_path(project_path, explicit)
    result = {
        "status": OK,
        "error": "",
        "comparison": None,
        "analysis": analysis,
        "baseline_path": baseline_path,
        "exit_code": 0,
    }
    try:
        fail_on = fail_on_setting()
        declared = load_declared(project_path)
        accepted_rules = load_accepted(project_path)
    except ValueError as exc:
        result.update(status=INVALID, error=str(exc), exit_code=1)
        return result

    rules_only = False
    reference = None
    inferred_from = None
    if os.path.isfile(baseline_path):
        try:
            baseline = load_architecture_baseline(baseline_path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            result.update(status=INVALID, error="could not load baseline {0}: {1}".format(baseline_path, exc), exit_code=1)
            return result
    elif not explicit and (reference := analyze_last_commit(project_path)) is not None:
        # No saved baseline: learn the architecture from the last commit and
        # review the uncommitted changes against it.
        baseline = reference["architecture"]
        inferred_from = "HEAD"
    elif declared is not None and not explicit:
        # Rules-only mode: every current dependency is checked against the
        # declared architecture.
        baseline = dict(RULES_ONLY_BASELINE)
        rules_only = True
    else:
        result.update(
            status=NO_BASELINE if not explicit else INVALID,
            error="no baseline at {0}".format(baseline_path),
            exit_code=1,
        )
        return result

    if analysis is None:
        analysis = analyze_project_architecture(
            project_path,
            selected_paths=selected_paths,
            expand_related=expand_related,
        )
    comparison = compare_to_baseline(baseline, analysis, reference=reference, declared=declared)
    comparison["drift"], comparison["accepted_drift"] = apply_accepted(comparison.get("drift"), accepted_rules)
    comparison["drift"], comparison["warnings"] = split_by_severity(comparison["drift"], fail_on)
    comparison["fail_on"] = fail_on
    comparison["fail_on_description"] = fail_on_description(fail_on)
    if comparison["warnings"]:
        comparison["summary"] = (
            "{0} architectural drift finding(s) versus {3}; {1} lower-severity finding(s) below the fail-on threshold ({2}) reported as warnings."
            if comparison["drift"] else
            "No drift at or above the fail-on threshold ({2}); {1} lower-severity finding(s) reported as warnings."
        ).format(len(comparison["drift"]), len(comparison["warnings"]), fail_on,
                 "the last commit" if inferred_from else "the saved baseline")
    comparison["stale_accepted"] = stale_accepted_rules(accepted_rules, analysis)
    comparison["fail_on_stale"] = accepted_fail_on_stale(project_path)
    comparison["rules_only"] = rules_only
    comparison["baseline_inferred_from"] = inferred_from
    if inferred_from and comparison.get("summary"):
        comparison["summary"] = comparison["summary"].replace("the saved baseline", "the last commit")
    comparison["baseline_path"] = baseline_path
    comparison["incremental"] = analysis.get("incremental") or (analysis.get("scope") or {}).get("incremental")
    truncation = truncation_info(analysis.get("scope"))
    if truncation is not None:
        truncation["message"] = truncation_message(truncation)
    comparison["truncation"] = truncation

    exit_code = 0
    if comparison["drift"] or (comparison["stale_accepted"] and comparison["fail_on_stale"]):
        exit_code = 2
    result.update(comparison=comparison, analysis=analysis, exit_code=exit_code)
    return result
