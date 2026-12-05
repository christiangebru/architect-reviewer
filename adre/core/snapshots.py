import json
import os
from datetime import datetime

from adre.core.config import SNAPSHOT_DIR
from adre.core.rules_shared import calculate_structural_drift_score
from adre.analyzers.architecture import calculate_dependency_growth_per_file
from adre.graph.dependencies import dependency_graph_edges
from adre.reports.architecture import (
    build_architecture_narrative,
    calculate_change_impact_scores,
    compare_dependency_graphs,
    generate_refactor_plan,
    identify_primary_cause_files,
    summarize_drift_intelligence,
)


def ensure_snapshot_dir(snapshot_dir=SNAPSHOT_DIR):
    os.makedirs(snapshot_dir, exist_ok=True)


def get_snapshot_timestamp():
    return datetime.now().isoformat(timespec="microseconds")


def get_snapshot_filename(timestamp):
    safe_timestamp = timestamp.replace(":", "-")
    return f"architecture_snapshot_{safe_timestamp}.json"


def create_snapshot_payload(analysis):
    return {
        "timestamp": get_snapshot_timestamp(),
        "architecture_score": analysis["score"],
        "architecture_type": analysis.get("architecture_type"),
        "architecture_confidence": analysis.get("architecture_confidence"),
        "low_confidence": analysis.get("low_confidence", False),
        "issues": analysis["issues"],
        "cycles": analysis["cycles"],
        "indirect_dependencies": analysis["indirect_dependencies"],
        "hotspot_files": analysis["hotspot_files"],
        "dependency_graph": analysis.get("dependency_graph", {})
    }


def save_architecture_snapshot(analysis, snapshot_dir=SNAPSHOT_DIR):
    ensure_snapshot_dir(snapshot_dir)
    snapshot = create_snapshot_payload(analysis)
    filename = get_snapshot_filename(snapshot["timestamp"])
    snapshot_path = os.path.join(snapshot_dir, filename)
    with open(snapshot_path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2)
    return {"file": filename, "path": snapshot_path, "snapshot": snapshot}


def get_snapshot_path(filename, snapshot_dir=SNAPSHOT_DIR):
    if os.path.isabs(filename) and os.path.exists(filename):
        return filename
    safe_filename = os.path.basename(filename)
    return os.path.join(snapshot_dir, safe_filename)


def load_snapshot_file(filename, snapshot_dir=SNAPSHOT_DIR):
    snapshot_path = get_snapshot_path(filename, snapshot_dir)
    with open(snapshot_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_all_snapshots(snapshot_dir=SNAPSHOT_DIR):
    if not os.path.isdir(snapshot_dir):
        return []
    snapshots = []
    for filename in os.listdir(snapshot_dir):
        if not filename.endswith(".json"):
            continue
        try:
            snapshot = load_snapshot_file(filename, snapshot_dir)
        except (OSError, json.JSONDecodeError):
            continue
        snapshot["file"] = filename
        snapshots.append(snapshot)
    return sorted(snapshots, key=lambda item: item.get("timestamp", ""))


def calculate_score_trend(timeline):
    if len(timeline) < 2:
        return "stable"
    first_score = timeline[0]["architecture_score"]
    last_score = timeline[-1]["architecture_score"]
    if last_score > first_score:
        return "improving"
    if last_score < first_score:
        return "degrading"
    return "stable"


def build_architecture_history(snapshot_dir=SNAPSHOT_DIR):
    snapshots = load_all_snapshots(snapshot_dir)
    timeline = [
        {"timestamp": snapshot.get("timestamp"), "architecture_score": snapshot.get("architecture_score")}
        for snapshot in snapshots
    ]
    return {
        "snapshot_count": len(snapshots),
        "timeline": timeline,
        "trend": calculate_score_trend(timeline),
        "last_5_snapshots": snapshots[-5:]
    }


def issue_identity(issue):
    return (
        issue.get("file", ""),
        issue.get("layer", ""),
        issue.get("imported", ""),
        issue.get("issue_type", ""),
        issue.get("severity", "")
    )


def cycle_identity(cycle):
    return tuple(cycle)


def issue_maps_by_identity(snapshot):
    return {issue_identity(issue): issue for issue in snapshot.get("issues", [])}


def cycle_maps_by_identity(snapshot):
    return {cycle_identity(cycle): cycle for cycle in snapshot.get("cycles", [])}


def format_dependency_edges(edges):
    return [{"source": source, "target": target} for source, target in sorted(edges)]


def compare_snapshot_data(before, after):
    before_issues = issue_maps_by_identity(before)
    after_issues = issue_maps_by_identity(after)
    before_cycles = cycle_maps_by_identity(before)
    after_cycles = cycle_maps_by_identity(after)
    before_score = before.get("architecture_score", 0)
    after_score = after.get("architecture_score", 0)
    before_graph = before.get("dependency_graph", {})
    after_graph = after.get("dependency_graph", {})
    before_edges = dependency_graph_edges(before_graph)
    after_edges = dependency_graph_edges(after_graph)
    added_edges = after_edges - before_edges
    removed_edges = before_edges - after_edges
    new_issues = [after_issues[key] for key in sorted(after_issues.keys() - before_issues.keys())]
    fixed_issues = [before_issues[key] for key in sorted(before_issues.keys() - after_issues.keys())]
    new_cycles = [after_cycles[key] for key in sorted(after_cycles.keys() - before_cycles.keys())]
    resolved_cycles = [before_cycles[key] for key in sorted(before_cycles.keys() - after_cycles.keys())]
    dependency_growth_per_file = calculate_dependency_growth_per_file(before_graph, after_graph)
    structural_drift_score = calculate_structural_drift_score(
        added_edges,
        removed_edges,
        new_cycles,
        resolved_cycles,
        new_issues,
        fixed_issues,
        dependency_growth_per_file
    )
    change_impact_scores = calculate_change_impact_scores(
        added_edges,
        new_cycles,
        dependency_growth_per_file,
        new_issues,
        fixed_issues,
        after_graph
    )
    primary_cause_files = identify_primary_cause_files(change_impact_scores)
    refactor_plan = generate_refactor_plan(
        change_impact_scores,
        new_cycles,
        new_issues,
        dependency_growth_per_file,
        added_edges
    )
    score_difference = after_score - before_score
    architecture_narrative = build_architecture_narrative(
        structural_drift_score,
        score_difference,
        new_cycles,
        resolved_cycles,
        new_issues,
        fixed_issues,
        dependency_growth_per_file,
        added_edges,
        primary_cause_files
    )
    return {
        "file1": before.get("file"),
        "file2": after.get("file"),
        "score_difference": score_difference,
        "previous_score": before_score,
        "current_score": after_score,
        "new_issues_introduced": new_issues,
        "issues_fixed": fixed_issues,
        "new_cycles_introduced": new_cycles,
        "added_dependencies": format_dependency_edges(added_edges),
        "removed_dependencies": format_dependency_edges(removed_edges),
        "new_cycles": new_cycles,
        "resolved_cycles": resolved_cycles,
        "dependency_growth_per_file": dependency_growth_per_file,
        "structural_drift_score": structural_drift_score,
        "root_cause_analysis": {
            "primary_cause_files": primary_cause_files,
            "change_impact_score_per_file": change_impact_scores
        },
        "refactor_plan": refactor_plan,
        "drift_intelligence_summary": summarize_drift_intelligence(
            added_edges,
            removed_edges,
            new_cycles,
            resolved_cycles,
            new_issues,
            fixed_issues,
            primary_cause_files,
            refactor_plan,
            score_difference
        ),
        "architecture_narrative": architecture_narrative,
        "dependency_graph_changes": compare_dependency_graphs(before_graph, after_graph)
    }


def snapshot_from_analysis(analysis, name=None):
    return {
        "file": name,
        "timestamp": None,
        "architecture_score": analysis["score"],
        "architecture_type": analysis.get("architecture_type"),
        "architecture_confidence": analysis.get("architecture_confidence"),
        "low_confidence": analysis.get("low_confidence", False),
        "issues": analysis["issues"],
        "cycles": analysis["cycles"],
        "indirect_dependencies": analysis["indirect_dependencies"],
        "hotspot_files": analysis["hotspot_files"],
        "dependency_graph": analysis["dependency_graph"]
    }
