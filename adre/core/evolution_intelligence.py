from collections import defaultdict

from adre.core.snapshots import compare_snapshot_data
from adre.graph.dependencies import dependency_graph_edges


SCORE_DROP_THRESHOLD = 10
DEPENDENCY_EXPLOSION_THRESHOLD = 5


def short_commit(commit_hash):
    if not commit_hash:
        return "unknown"
    return commit_hash[:12]


def snapshot_hotspots(snapshot):
    return snapshot.get("hotspots", snapshot.get("hotspot_files", [])) or []


def snapshot_score(snapshot):
    return snapshot.get("architecture_score", 0)


def snapshot_confidence(snapshot):
    return snapshot.get("confidence", snapshot.get("architecture_confidence", 0))


def file_subsystem(file_path):
    if not file_path:
        return "unknown"
    normalized = file_path.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if len(parts) > 1:
        return f"{parts[0]}/"
    return "root/"


def collect_issue_files(issues):
    files = []
    for issue in issues:
        file = issue.get("file")
        imported = issue.get("imported")
        if file:
            files.append(file)
        if imported and imported.endswith(".py") and " -> " not in imported:
            files.append(imported)
    return files


def collect_cycle_files(cycles):
    files = []
    for cycle in cycles:
        files.extend(file for file in cycle if file)
    return files


def dependency_edge_count(snapshot):
    return len(dependency_graph_edges(snapshot.get("dependency_graph", {})))


def build_evolution_timeline(git_snapshots):
    timeline = []
    for snapshot in git_snapshots:
        timeline.append({
            "commit": snapshot.get("commit_hash"),
            "timestamp": snapshot.get("timestamp"),
            "architecture_score": snapshot_score(snapshot),
            "issue_count": len(snapshot.get("issues", [])),
            "cycle_count": len(snapshot.get("cycles", [])),
            "hotspot_count": len(snapshot_hotspots(snapshot)),
            "dependency_count": dependency_edge_count(snapshot),
            "architecture_type": snapshot.get("architecture_type"),
            "confidence": snapshot_confidence(snapshot),
        })
    return timeline


def calculate_trend(scores):
    if len(scores) < 2:
        return "stable"
    delta = scores[-1] - scores[0]
    if delta >= 5:
        return "improving"
    if delta <= -5:
        return "degrading"
    return "stable"


def calculate_stability_score(scores):
    if len(scores) < 2:
        return 100
    total_delta = sum(abs(scores[index] - scores[index - 1]) for index in range(1, len(scores)))
    average_delta = total_delta / (len(scores) - 1)
    return max(0, min(100, int(round(100 - average_delta * 4))))


def event_severity(score_delta=0, new_cycles=0, dependency_delta=0, type_shift=False):
    if new_cycles or score_delta <= -20:
        return "critical"
    if score_delta <= -SCORE_DROP_THRESHOLD or dependency_delta >= DEPENDENCY_EXPLOSION_THRESHOLD or type_shift:
        return "high"
    if score_delta < 0 or dependency_delta > 0:
        return "medium"
    return "low"


def detect_drift_events(git_snapshots):
    events = []
    first_cycle_seen = any(snapshot.get("cycles") for snapshot in git_snapshots[:1])
    first_hotspot_seen = bool(snapshot_hotspots(git_snapshots[0])) if git_snapshots else False

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        comparison = compare_snapshot_data(
            {**before, "file": before.get("commit_hash")},
            {**after, "file": after.get("commit_hash")},
        )
        score_delta = snapshot_score(after) - snapshot_score(before)
        before_edges = dependency_edge_count(before)
        after_edges = dependency_edge_count(after)
        dependency_delta = after_edges - before_edges
        new_cycles = comparison.get("new_cycles", [])
        before_hotspots = {item.get("file") for item in snapshot_hotspots(before)}
        after_hotspots = {item.get("file") for item in snapshot_hotspots(after)}
        new_hotspots = sorted(file for file in after_hotspots - before_hotspots if file)
        type_shift = before.get("architecture_type") != after.get("architecture_type")

        if new_cycles and not first_cycle_seen:
            events.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "event": "first cycle introduced",
                "severity": "critical",
                "details": f"{len(new_cycles)} new cycle(s) appeared.",
            })
            first_cycle_seen = True
        elif new_cycles:
            events.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "event": "cycle introduced",
                "severity": "critical",
                "details": f"{len(new_cycles)} new cycle(s) appeared.",
            })

        if new_hotspots and not first_hotspot_seen:
            events.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "event": "first hotspot created",
                "severity": "high",
                "details": ", ".join(new_hotspots[:5]),
            })
            first_hotspot_seen = True
        elif new_hotspots:
            events.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "event": "hotspot created",
                "severity": "medium",
                "details": ", ".join(new_hotspots[:5]),
            })

        if score_delta <= -SCORE_DROP_THRESHOLD:
            events.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "event": "architecture score regression",
                "severity": event_severity(score_delta=score_delta),
                "details": f"Architecture score dropped by {abs(score_delta)} points.",
            })

        if dependency_delta >= DEPENDENCY_EXPLOSION_THRESHOLD:
            events.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "event": "dependency explosion",
                "severity": event_severity(dependency_delta=dependency_delta),
                "details": f"Dependency edge count increased by {dependency_delta}.",
            })

        if type_shift:
            events.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "event": "architecture type shift",
                "severity": "high",
                "details": (
                    f"{before.get('architecture_type') or 'unknown'} -> "
                    f"{after.get('architecture_type') or 'unknown'}"
                ),
            })

    return sorted(events, key=lambda item: (item.get("timestamp") or "", item.get("event") or ""))


def identify_repeat_offenders(git_snapshots):
    file_scores = defaultdict(int)
    reasons = defaultdict(lambda: defaultdict(int))

    for snapshot in git_snapshots:
        for file in collect_cycle_files(snapshot.get("cycles", [])):
            file_scores[file] += 12
            reasons[file]["cycle involvement"] += 1
        for file in collect_issue_files(snapshot.get("issues", [])):
            file_scores[file] += 7
            reasons[file]["layer violation"] += 1
        for hotspot in snapshot_hotspots(snapshot):
            file = hotspot.get("file")
            if not file:
                continue
            file_scores[file] += 6 + min(10, hotspot.get("dependency_count", 0) * 2)
            reasons[file]["hotspot"] += 1

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        if snapshot_score(after) >= snapshot_score(before):
            continue
        comparison = compare_snapshot_data(
            {**before, "file": before.get("commit_hash")},
            {**after, "file": after.get("commit_hash")},
        )
        files = set()
        files.update(collect_cycle_files(comparison.get("new_cycles", [])))
        files.update(collect_issue_files(comparison.get("new_issues_introduced", [])))
        for file in files:
            file_scores[file] += 10
            reasons[file]["regression involvement"] += 1

    offenders = []
    for file, score in file_scores.items():
        offenders.append({
            "file": file,
            "offender_score": min(100, score),
            "reasons": [
                f"{reason} ({count})"
                for reason, count in sorted(reasons[file].items())
            ],
        })

    return sorted(offenders, key=lambda item: (-item["offender_score"], item["file"]))


def subsystem_snapshot_metrics(snapshot):
    metrics = defaultdict(lambda: {
        "issue_count": 0,
        "cycle_involvement": 0,
        "dependency_count": 0,
        "hotspot_count": 0,
    })

    for issue in snapshot.get("issues", []):
        metrics[file_subsystem(issue.get("file"))]["issue_count"] += 1

    for file in collect_cycle_files(snapshot.get("cycles", [])):
        metrics[file_subsystem(file)]["cycle_involvement"] += 1

    for source, target in dependency_graph_edges(snapshot.get("dependency_graph", {})):
        metrics[file_subsystem(source)]["dependency_count"] += 1
        metrics[file_subsystem(target)]["dependency_count"] += 1

    for hotspot in snapshot_hotspots(snapshot):
        metrics[file_subsystem(hotspot.get("file"))]["hotspot_count"] += 1

    return metrics


def subsystem_risk(metrics):
    return (
        metrics.get("issue_count", 0) * 10
        + metrics.get("cycle_involvement", 0) * 12
        + metrics.get("hotspot_count", 0) * 8
        + metrics.get("dependency_count", 0)
    )


def build_subsystem_health(git_snapshots):
    if not git_snapshots:
        return {}

    first_metrics = subsystem_snapshot_metrics(git_snapshots[0])
    last_metrics = subsystem_snapshot_metrics(git_snapshots[-1])
    all_subsystems = sorted(set(first_metrics) | set(last_metrics))
    health = {}

    for subsystem in all_subsystems:
        first = first_metrics[subsystem]
        last = last_metrics[subsystem]
        risk_delta = subsystem_risk(last) - subsystem_risk(first)

        if risk_delta >= 10:
            trend = "degrading"
        elif risk_delta <= -10:
            trend = "improving"
        else:
            trend = "stable"

        health[subsystem] = {
            "trend": trend,
            "issue_growth": last["issue_count"] - first["issue_count"],
            "cycle_involvement": last["cycle_involvement"],
            "dependency_growth": last["dependency_count"] - first["dependency_count"],
            "hotspot_growth": last["hotspot_count"] - first["hotspot_count"],
            "risk_delta": risk_delta,
        }

    return health


def discover_root_causes(git_snapshots):
    if len(git_snapshots) < 2:
        return ["Not enough git history is available to infer architecture root causes."]

    subsystem_regressions = defaultdict(int)
    total_regressions = 0

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        if snapshot_score(after) >= snapshot_score(before):
            continue
        total_regressions += 1
        comparison = compare_snapshot_data(
            {**before, "file": before.get("commit_hash")},
            {**after, "file": after.get("commit_hash")},
        )
        files = set()
        files.update(collect_cycle_files(comparison.get("new_cycles", [])))
        files.update(collect_issue_files(comparison.get("new_issues_introduced", [])))
        for growth in comparison.get("dependency_growth_per_file", []):
            if growth.get("net_dependency_delta", 0) > 0:
                files.add(growth.get("file"))

        if not files:
            subsystem_regressions["unknown"] += 1
            continue

        for subsystem in {file_subsystem(file) for file in files if file}:
            subsystem_regressions[subsystem] += 1

    if not total_regressions:
        return ["No recurring architecture regression source is visible in the analyzed history."]

    insights = []
    total_subsystem_contributions = max(1, sum(subsystem_regressions.values()))
    for subsystem, count in sorted(subsystem_regressions.items(), key=lambda item: (-item[1], item[0]))[:3]:
        percentage = int(round((count / total_subsystem_contributions) * 100))
        insights.append(
            f"The {subsystem} subsystem accounts for {percentage}% of architecture regressions."
        )

    return insights


def analyze_architecture_evolution(git_snapshots):
    timeline = build_evolution_timeline(git_snapshots)
    scores = [item["architecture_score"] for item in timeline]
    subsystem_health = build_subsystem_health(git_snapshots)
    degrading_subsystems = [
        {"subsystem": subsystem, **data}
        for subsystem, data in sorted(
            subsystem_health.items(),
            key=lambda item: (-item[1].get("risk_delta", 0), item[0]),
        )
        if data.get("trend") == "degrading"
    ]
    improving_subsystems = [
        {"subsystem": subsystem, **data}
        for subsystem, data in sorted(
            subsystem_health.items(),
            key=lambda item: (item[1].get("risk_delta", 0), item[0]),
        )
        if data.get("trend") == "improving"
    ]

    return {
        "trend": calculate_trend(scores),
        "stability_score": calculate_stability_score(scores),
        "architecture_timeline": timeline,
        "timeline": timeline,
        "degrading_subsystems": degrading_subsystems,
        "improving_subsystems": improving_subsystems,
        "drift_events": detect_drift_events(git_snapshots),
        "repeat_offenders": identify_repeat_offenders(git_snapshots),
        "subsystem_health": subsystem_health,
        "root_causes": discover_root_causes(git_snapshots),
    }
