from collections import defaultdict, deque

from adre.core.git_intelligence import extract_git_snapshots
from adre.core.snapshots import compare_snapshot_data
from adre.graph.dependencies import build_graph, dependency_graph_edges


def clamp_score(value):
    return max(0, min(100, int(round(value))))


def file_subsystem(file_path):
    if not file_path:
        return "unknown/"
    normalized = file_path.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if len(parts) > 1:
        return f"{parts[0]}/"
    return "root/"


def snapshot_hotspots(snapshot):
    return snapshot.get("hotspots", snapshot.get("hotspot_files", [])) or []


def collect_cycle_files(cycles):
    files = []
    seen = set()
    for cycle in cycles:
        for file in cycle:
            if file and file not in seen:
                seen.add(file)
                files.append(file)
    return files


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


def compare_git_snapshots(before, after):
    return compare_snapshot_data(
        {**before, "file": before.get("commit_hash")},
        {**after, "file": after.get("commit_hash")},
    )


def recurrence_counts(git_snapshots):
    counts = defaultdict(lambda: {
        "issue_recurrence": 0,
        "hotspot_recurrence": 0,
        "cycle_recurrence": 0,
        "drift_participation": 0,
    })

    for snapshot in git_snapshots:
        for file in collect_issue_files(snapshot.get("issues", [])):
            counts[file]["issue_recurrence"] += 1
        for file in collect_cycle_files(snapshot.get("cycles", [])):
            counts[file]["cycle_recurrence"] += 1
        for hotspot in snapshot_hotspots(snapshot):
            file = hotspot.get("file")
            if file:
                counts[file]["hotspot_recurrence"] += 1

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        if after.get("architecture_score", 0) >= before.get("architecture_score", 0):
            continue

        comparison = compare_git_snapshots(before, after)
        files = set()
        files.update(collect_issue_files(comparison.get("new_issues_introduced", [])))
        files.update(collect_cycle_files(comparison.get("new_cycles", [])))
        for growth in comparison.get("dependency_growth_per_file", []):
            if growth.get("net_dependency_delta", 0) > 0 and growth.get("file"):
                files.add(growth["file"])

        for file in files:
            counts[file]["drift_participation"] += 1

    return counts


def file_volatility_score(counts):
    return clamp_score(
        counts.get("issue_recurrence", 0) * 9
        + counts.get("hotspot_recurrence", 0) * 8
        + counts.get("cycle_recurrence", 0) * 14
        + counts.get("drift_participation", 0) * 16
    )


def build_volatile_files(git_snapshots):
    counts = recurrence_counts(git_snapshots)
    files = []
    for file, file_counts in counts.items():
        score = file_volatility_score(file_counts)
        if score <= 0:
            continue
        reasons = []
        for key, label in [
            ("issue_recurrence", "issue recurrence"),
            ("hotspot_recurrence", "hotspot recurrence"),
            ("cycle_recurrence", "cycle recurrence"),
            ("drift_participation", "drift participation"),
        ]:
            if file_counts.get(key, 0):
                reasons.append(f"{label} ({file_counts[key]})")
        files.append({
            "file": file,
            "volatility_score": score,
            "reasons": reasons,
        })

    return sorted(files, key=lambda item: (-item["volatility_score"], item["file"]))


def all_project_files(git_snapshots):
    files = set()
    for snapshot in git_snapshots:
        files.update(snapshot.get("dependency_graph", {}).keys())
    return files


def build_stable_files(git_snapshots, volatile_files):
    volatile_by_file = {item["file"]: item for item in volatile_files}
    stable = []
    for file in sorted(all_project_files(git_snapshots)):
        volatility = volatile_by_file.get(file, {}).get("volatility_score", 0)
        if volatility <= 15:
            stable.append({
                "file": file,
                "stability_score": 100 - volatility,
                "reasons": ["low architectural recurrence"],
            })
    return sorted(stable, key=lambda item: (-item["stability_score"], item["file"]))


def subsystem_metrics(git_snapshots):
    metrics = defaultdict(lambda: {
        "issue_count": 0,
        "cycle_involvement": 0,
        "hotspot_count": 0,
        "regression_count": 0,
        "dependency_growth": 0,
    })

    for snapshot in git_snapshots:
        for file in collect_issue_files(snapshot.get("issues", [])):
            metrics[file_subsystem(file)]["issue_count"] += 1
        for file in collect_cycle_files(snapshot.get("cycles", [])):
            metrics[file_subsystem(file)]["cycle_involvement"] += 1
        for hotspot in snapshot_hotspots(snapshot):
            file = hotspot.get("file")
            if file:
                metrics[file_subsystem(file)]["hotspot_count"] += 1

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        comparison = compare_git_snapshots(before, after)
        if after.get("architecture_score", 0) < before.get("architecture_score", 0):
            touched = set()
            touched.update(collect_issue_files(comparison.get("new_issues_introduced", [])))
            touched.update(collect_cycle_files(comparison.get("new_cycles", [])))
            for file in touched:
                metrics[file_subsystem(file)]["regression_count"] += 1

        for growth in comparison.get("dependency_growth_per_file", []):
            if growth.get("net_dependency_delta", 0) > 0 and growth.get("file"):
                metrics[file_subsystem(growth["file"])]["dependency_growth"] += growth["net_dependency_delta"]

    return metrics


def subsystem_fragility_score(metrics):
    return clamp_score(
        metrics.get("issue_count", 0) * 7
        + metrics.get("cycle_involvement", 0) * 10
        + metrics.get("hotspot_count", 0) * 8
        + metrics.get("regression_count", 0) * 14
        + metrics.get("dependency_growth", 0) * 4
    )


def subsystem_trend(metrics):
    pressure = (
        metrics.get("regression_count", 0)
        + metrics.get("dependency_growth", 0)
        + metrics.get("cycle_involvement", 0)
    )
    if pressure >= 5:
        return "degrading"
    if pressure <= 1 and metrics.get("issue_count", 0) <= 1:
        return "stable"
    return "watch"


def build_fragile_subsystems(git_snapshots):
    fragile = []
    for subsystem, metrics in subsystem_metrics(git_snapshots).items():
        score = subsystem_fragility_score(metrics)
        if score <= 0:
            continue
        fragile.append({
            "subsystem": subsystem,
            "fragility_score": score,
            "trend": subsystem_trend(metrics),
            "issue_density": metrics.get("issue_count", 0),
            "regression_frequency": metrics.get("regression_count", 0),
            "dependency_growth": metrics.get("dependency_growth", 0),
            "cycle_involvement": metrics.get("cycle_involvement", 0),
        })
    return sorted(fragile, key=lambda item: (-item["fragility_score"], item["subsystem"]))


def build_resilient_subsystems(git_snapshots, fragile_subsystems):
    fragile_by_name = {item["subsystem"]: item for item in fragile_subsystems}
    subsystems = {file_subsystem(file) for file in all_project_files(git_snapshots)}
    resilient = []
    for subsystem in sorted(subsystems):
        fragility = fragile_by_name.get(subsystem, {}).get("fragility_score", 0)
        if fragility <= 25:
            resilient.append({
                "subsystem": subsystem,
                "resilience_score": 100 - fragility,
                "trend": "stable",
            })
    return sorted(resilient, key=lambda item: (-item["resilience_score"], item["subsystem"]))


def reverse_graph(graph):
    reversed_graph = defaultdict(set)
    for source, targets in graph.items():
        reversed_graph[source] |= set()
        for target in targets:
            reversed_graph[target].add(source)
    return reversed_graph


def transitive_dependents(file, graph):
    reversed_graph = reverse_graph(graph)
    seen = set()
    queue = deque(reversed_graph.get(file, set()))
    while queue:
        current = queue.popleft()
        if current in seen:
            continue
        seen.add(current)
        queue.extend(reversed_graph.get(current, set()) - seen)
    return seen


def blast_radius_level(score):
    if score >= 70:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def calculate_blast_radius(file, dependency_graph=None, hotspot_files=None):
    dependency_graph = dependency_graph or {}
    hotspot_files = hotspot_files or []
    graph = build_graph(dependency_graph) if dependency_graph else {}
    inbound_count = sum(1 for targets in graph.values() if file in targets)
    transitive_count = len(transitive_dependents(file, graph)) if graph else 0
    hotspot = any(item.get("file") == file for item in hotspot_files)
    score = clamp_score(inbound_count * 18 + transitive_count * 10 + (25 if hotspot else 0))
    return {
        "file": file,
        "blast_radius": blast_radius_level(score),
        "blast_radius_score": score,
        "inbound_dependencies": inbound_count,
        "transitive_dependents": transitive_count,
        "hotspot": hotspot,
    }


def build_blast_radius_ranking(git_snapshots):
    if not git_snapshots:
        return []
    latest = git_snapshots[-1]
    dependency_graph = latest.get("dependency_graph", {})
    hotspot_files = snapshot_hotspots(latest)
    ranking = [
        calculate_blast_radius(file, dependency_graph, hotspot_files)
        for file in dependency_graph
    ]
    return sorted(ranking, key=lambda item: (-item["blast_radius_score"], item["file"]))


def governance_insights(git_snapshots, fragile_subsystems, volatile_files):
    insights = []
    total_fragility = sum(item["fragility_score"] for item in fragile_subsystems)
    if fragile_subsystems and total_fragility:
        top = fragile_subsystems[0]
        percentage = int(round((top["fragility_score"] / total_fragility) * 100))
        insights.append(f"{top['subsystem']} accounts for {percentage}% of subsystem architecture fragility.")

    cycle_files = [
        item for item in volatile_files
        if any("cycle recurrence" in reason for reason in item.get("reasons", []))
    ]
    if cycle_files:
        top_cycle_score = sum(item["volatility_score"] for item in cycle_files[:3])
        total_volatility = max(1, sum(item["volatility_score"] for item in volatile_files))
        percentage = int(round((top_cycle_score / total_volatility) * 100))
        insights.append(f"{len(cycle_files[:3])} files participate in {percentage}% of observed volatility from cycles.")

    dependency_growth_by_subsystem = defaultdict(int)
    for subsystem in fragile_subsystems:
        dependency_growth_by_subsystem[subsystem["subsystem"]] += subsystem.get("dependency_growth", 0)
    if dependency_growth_by_subsystem:
        subsystem, growth = max(dependency_growth_by_subsystem.items(), key=lambda item: (item[1], item[0]))
        if growth > 0:
            insights.append(f"Dependency growth is concentrated in {subsystem}.")

    if not insights:
        insights.append("No concentrated architecture governance hotspot is visible in the analyzed history.")

    return insights


def analyze_architecture_stability(project_path):
    git_snapshots = extract_git_snapshots(project_path)
    volatile_files = build_volatile_files(git_snapshots)
    stable_files = build_stable_files(git_snapshots, volatile_files)
    fragile_subsystems = build_fragile_subsystems(git_snapshots)
    resilient_subsystems = build_resilient_subsystems(git_snapshots, fragile_subsystems)
    blast_radius_ranking = build_blast_radius_ranking(git_snapshots)

    if volatile_files or fragile_subsystems:
        average_pressure = (
            sum(item["volatility_score"] for item in volatile_files[:10])
            + sum(item["fragility_score"] for item in fragile_subsystems[:5])
        ) / max(1, min(10, len(volatile_files)) + min(5, len(fragile_subsystems)))
        stability_score = clamp_score(100 - average_pressure)
    else:
        stability_score = 100

    return {
        "stability_score": stability_score,
        "volatile_files": volatile_files,
        "stable_files": stable_files,
        "fragile_subsystems": fragile_subsystems,
        "resilient_subsystems": resilient_subsystems,
        "blast_radius_ranking": blast_radius_ranking,
        "governance_insights": governance_insights(git_snapshots, fragile_subsystems, volatile_files),
        "commit_count": len(git_snapshots),
    }
