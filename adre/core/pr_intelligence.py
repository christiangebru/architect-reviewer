"""Legacy snapshot-score PR comparison.

The CI and CLI path is core.pr_review.review_pull_request, which compares
the current checkout against ArchitectureBaseline. This module is kept for
older snapshot-based reports and is not used by GitHub checks.
"""
import os
import shutil
import tempfile

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.git_intelligence import get_repo_root, run_git, run_git_command
from adre.core.rules_shared import classify_architecture_change, recommendation_from_risk
from adre.core.snapshots import compare_snapshot_data, snapshot_from_analysis


def get_changed_files(base_branch, head_branch, repo_path):
    output = run_git(repo_path, ["diff", "--name-only", base_branch, head_branch])
    return sorted(line.strip() for line in output.splitlines() if line.strip())


def checkout_and_analyze(repo_root, ref, relative_project_path, temp_root, label):
    safe_ref = ref.replace("/", "_").replace(":", "_")
    clone_path = os.path.join(temp_root, f"{label}-{safe_ref}")
    run_git_command(None, ["clone", "--quiet", "--no-checkout", "--template=", repo_root, clone_path])
    run_git_command(clone_path, ["checkout", "--quiet", "--detach", ref])
    analysis_path = os.path.join(clone_path, relative_project_path) if relative_project_path else clone_path
    return analyze_project_architecture(analysis_path)


def normalize_changed_files(changed_files, relative_project_path):
    if not relative_project_path:
        return set(changed_files)

    prefix = relative_project_path.rstrip(os.sep).replace(os.sep, "/") + "/"
    normalized = set()

    for file in changed_files:
        if file == relative_project_path:
            normalized.add(os.path.basename(file))
        elif file.startswith(prefix):
            normalized.add(file[len(prefix):])

    return normalized


def item_touches_changed_file(item, changed_files):
    if not changed_files:
        return False

    file_value = item.get("file")
    imported_value = item.get("imported")
    source_value = item.get("source")
    target_value = item.get("target")

    return any(
        value in changed_files
        for value in [file_value, imported_value, source_value, target_value]
        if value
    )


def cycle_touches_changed_file(cycle, changed_files):
    return any(file in changed_files for file in cycle)


def filter_pr_comparison(comparison, changed_files):
    filtered = dict(comparison)
    filtered["new_cycles"] = [
        cycle for cycle in comparison.get("new_cycles", [])
        if cycle_touches_changed_file(cycle, changed_files)
    ]
    filtered["new_cycles_introduced"] = filtered["new_cycles"]
    filtered["resolved_cycles"] = [
        cycle for cycle in comparison.get("resolved_cycles", [])
        if cycle_touches_changed_file(cycle, changed_files)
    ]
    filtered["new_issues_introduced"] = [
        issue for issue in comparison.get("new_issues_introduced", [])
        if item_touches_changed_file(issue, changed_files)
    ]
    filtered["issues_fixed"] = [
        issue for issue in comparison.get("issues_fixed", [])
        if item_touches_changed_file(issue, changed_files)
    ]
    filtered["added_dependencies"] = [
        edge for edge in comparison.get("added_dependencies", [])
        if item_touches_changed_file(edge, changed_files)
    ]
    filtered["removed_dependencies"] = [
        edge for edge in comparison.get("removed_dependencies", [])
        if item_touches_changed_file(edge, changed_files)
    ]
    filtered["dependency_growth_per_file"] = [
        growth for growth in comparison.get("dependency_growth_per_file", [])
        if growth.get("file") in changed_files
    ]
    return filtered


def risk_level_from_pr(new_cycles, score_delta, hotspot_growth, layer_violation_delta):
    return classify_architecture_change(
        score_delta=score_delta,
        new_cycle_count=len(new_cycles),
        layer_violation_delta=layer_violation_delta,
        hotspot_growth=hotspot_growth,
    )


def summarize_responsible_files(pr_comparison):
    files = set()

    for issue in pr_comparison.get("new_issues_introduced", []):
        if issue.get("file"):
            files.add(issue["file"])

    for cycle in pr_comparison.get("new_cycles", []):
        files.update(cycle)

    for edge in pr_comparison.get("added_dependencies", []):
        if edge.get("source"):
            files.add(edge["source"])

    for growth in pr_comparison.get("dependency_growth_per_file", []):
        if growth.get("file") and growth.get("net_dependency_delta", 0) > 0:
            files.add(growth["file"])

    return sorted(files)


def analyze_pr_diff(base_branch, head_branch, repo_path="."):
    repo_path = os.path.realpath(os.path.abspath(repo_path))
    repo_root = get_repo_root(repo_path)
    relative_project_path = os.path.relpath(repo_path, repo_root)

    if relative_project_path == ".":
        relative_project_path = ""

    changed_files = get_changed_files(base_branch, head_branch, repo_root)
    changed_project_files = normalize_changed_files(changed_files, relative_project_path)
    temp_root = tempfile.mkdtemp(prefix="architect-pr-")

    try:
        baseline_analysis = checkout_and_analyze(repo_root, base_branch, relative_project_path, temp_root, "base")
        head_analysis = checkout_and_analyze(repo_root, head_branch, relative_project_path, temp_root, "head")
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)

    baseline_snapshot = snapshot_from_analysis(baseline_analysis, name=base_branch)
    head_snapshot = snapshot_from_analysis(head_analysis, name=head_branch)
    comparison = compare_snapshot_data(baseline_snapshot, head_snapshot)
    pr_comparison = filter_pr_comparison(comparison, changed_project_files)
    hotspot_growth = sum(
        max(0, growth.get("inbound_dependency_delta", 0))
        for growth in pr_comparison.get("dependency_growth_per_file", [])
    )
    layer_violation_delta = (
        len(pr_comparison.get("new_issues_introduced", []))
        - len(pr_comparison.get("issues_fixed", []))
    )
    score_delta = head_analysis["score"] - baseline_analysis["score"]
    risk_level = risk_level_from_pr(
        pr_comparison.get("new_cycles", []),
        score_delta,
        hotspot_growth,
        layer_violation_delta,
    )

    return {
        "base_branch": base_branch,
        "head_branch": head_branch,
        "changed_files": changed_files,
        "changed_project_files": sorted(changed_project_files),
        "pr_score": head_analysis["score"],
        "baseline_score": baseline_analysis["score"],
        "score_delta": score_delta,
        "new_cycles": pr_comparison.get("new_cycles", []),
        "resolved_cycles": pr_comparison.get("resolved_cycles", []),
        "new_layer_violations": pr_comparison.get("new_issues_introduced", []),
        "removed_violations": pr_comparison.get("issues_fixed", []),
        "hotspot_growth": hotspot_growth,
        "added_dependencies": pr_comparison.get("added_dependencies", []),
        "removed_dependencies": pr_comparison.get("removed_dependencies", []),
        "dependency_growth_per_file": pr_comparison.get("dependency_growth_per_file", []),
        "responsible_files": summarize_responsible_files(pr_comparison),
        "risk_level": risk_level,
        "recommendation": recommendation_from_risk(risk_level),
        "comparison": pr_comparison,
    }


def detect_pr_architecture_regression(pr_analysis):
    reasons = []
    violation_delta = (
        len(pr_analysis.get("new_layer_violations", []))
        - len(pr_analysis.get("removed_violations", []))
    )
    severity = classify_architecture_change(
        score_delta=pr_analysis.get("score_delta", 0),
        new_cycle_count=len(pr_analysis.get("new_cycles", [])),
        layer_violation_delta=violation_delta,
        hotspot_growth=pr_analysis.get("hotspot_growth", 0),
    )

    if pr_analysis.get("new_cycles"):
        reasons.append(f"{len(pr_analysis['new_cycles'])} new cycle(s) introduced")

    if pr_analysis.get("score_delta", 0) < -10:
        reasons.append(f"architecture score dropped by {abs(pr_analysis['score_delta'])}")

    if pr_analysis.get("hotspot_growth", 0) >= 3:
        reasons.append(f"hotspot inbound dependency pressure increased by {pr_analysis['hotspot_growth']}")

    if violation_delta > 0:
        reasons.append(f"{violation_delta} net new layer violation(s)")

    return {
        "regression_detected": bool(reasons),
        "severity": severity,
        "reasons": reasons,
    }


def generate_pr_architecture_summary(pr_analysis):
    regression = detect_pr_architecture_regression(pr_analysis)
    recommendation = pr_analysis.get("recommendation", "allow")
    verdict = {
        "allow": "Safe to merge",
        "warn": "Review suggested before merge",
        "block": "Block merge until architecture regression is fixed",
    }.get(recommendation, "Review suggested before merge")

    suggested_fixes = []

    for cycle in pr_analysis.get("new_cycles", []):
        suggested_fixes.append("Break cycle: " + " -> ".join(cycle))

    for issue in pr_analysis.get("new_layer_violations", []):
        suggested_fixes.append(
            f"Route {issue.get('file')} dependency on {issue.get('imported')} through an allowed architecture boundary."
        )

    for growth in pr_analysis.get("dependency_growth_per_file", []):
        if growth.get("net_dependency_delta", 0) > 0:
            suggested_fixes.append(
                f"Reduce coupling pressure in {growth.get('file')} by narrowing imports or extracting a facade."
            )

    return {
        "architecture_score_change": {
            "baseline_score": pr_analysis.get("baseline_score"),
            "pr_score": pr_analysis.get("pr_score"),
            "score_delta": pr_analysis.get("score_delta"),
        },
        "key_risks_introduced": regression["reasons"],
        "files_responsible_for_risk": pr_analysis.get("responsible_files", []),
        "suggested_fixes": suggested_fixes[:10],
        "merge_safety_verdict": verdict,
        "recommendation": recommendation,
        "risk_level": pr_analysis.get("risk_level"),
    }
