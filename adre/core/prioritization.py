from collections import defaultdict


SEVERITY_PRIORITY = {
    "critical": 55,
    "high": 40,
    "medium": 24,
    "low": 10,
}


def clamp_score(value, minimum=0, maximum=100):
    return max(minimum, min(maximum, int(round(value))))


def priority_level(score):
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def inbound_dependency_counts(analysis):
    counts = defaultdict(int)
    resolved_graph = analysis.get("resolved_graph") or {}

    if resolved_graph:
        for targets in resolved_graph.values():
            for target in targets:
                counts[target] += 1
        return counts

    dependency_graph = analysis.get("dependency_graph", {})
    for source, data in dependency_graph.items():
        for imported in data.get("imports", []):
            if imported in dependency_graph:
                counts[imported] += 1
            counts[source] += 0
    return counts


def cycle_file_set(analysis):
    files = set()
    for cycle in analysis.get("cycles", []):
        files.update(file for file in cycle if file)
    return files


def hotspot_file_set(analysis):
    return {
        item.get("file")
        for item in analysis.get("hotspot_files", [])
        if item.get("file")
    }


def issue_layers(issue):
    return {
        layer
        for layer in [issue.get("layer"), issue.get("imported_layer")]
        if layer and layer != "unknown"
    }


def layer_violation_impact(issue):
    if issue.get("issue_type") == "cycle":
        return 0
    layers = issue_layers(issue)
    if issue.get("imported_layer") == "multiple":
        return 15
    if len(layers) >= 2:
        return 10
    if len(layers) == 1:
        return 5
    return 0


def issue_priority_score(issue, inbound_counts, hotspots, cycle_files):
    file = issue.get("file")
    imported = issue.get("imported")
    severity_score = SEVERITY_PRIORITY.get(issue.get("severity"), 8)
    centrality_score = min(18, inbound_counts.get(file, 0) * 6)

    hotspot_score = 0
    if file in hotspots:
        hotspot_score += 12
    if imported in hotspots:
        hotspot_score += 6

    cycle_score = 0
    if issue.get("issue_type") == "cycle":
        cycle_score += 18
    if file in cycle_files:
        cycle_score += 12
    if imported in cycle_files:
        cycle_score += 8

    score = (
        severity_score
        + centrality_score
        + hotspot_score
        + cycle_score
        + layer_violation_impact(issue)
    )
    return clamp_score(score)


def rank_architecture_issues(analysis):
    inbound_counts = inbound_dependency_counts(analysis)
    hotspots = hotspot_file_set(analysis)
    cycle_files = cycle_file_set(analysis)

    ranked = []
    for issue in analysis.get("issues", []):
        score = issue_priority_score(issue, inbound_counts, hotspots, cycle_files)
        enriched_issue = dict(issue)
        enriched_issue["priority_score"] = score
        enriched_issue["priority_level"] = priority_level(score)
        ranked.append(enriched_issue)

    return sorted(
        ranked,
        key=lambda item: (
            -item["priority_score"],
            item.get("file", ""),
            item.get("imported", ""),
            item.get("issue_type", ""),
        ),
    )


def add_reason(reasons, reason):
    if reason not in reasons:
        reasons.append(reason)


def build_file_risk_ranking(analysis):
    inbound_counts = inbound_dependency_counts(analysis)
    hotspots = hotspot_file_set(analysis)
    cycle_files = cycle_file_set(analysis)
    dependency_graph = analysis.get("dependency_graph", {})
    scores = defaultdict(int)
    reasons_by_file = defaultdict(list)

    for file, count in inbound_counts.items():
        if count:
            scores[file] += min(30, count * 8)
            if count >= 3:
                add_reason(reasons_by_file[file], "high dependency centrality")
            else:
                add_reason(reasons_by_file[file], "dependency centrality")

    for file in hotspots:
        scores[file] += 24
        add_reason(reasons_by_file[file], "hotspot")

    for file in cycle_files:
        scores[file] += 32
        add_reason(reasons_by_file[file], "cycle participant")

    for issue in analysis.get("issues", []):
        file = issue.get("file")
        if not file:
            continue
        severity = issue.get("severity", "low")
        scores[file] += {
            "critical": 24,
            "high": 18,
            "medium": 10,
            "low": 4,
        }.get(severity, 4)
        if issue.get("issue_type") == "cycle":
            add_reason(reasons_by_file[file], "cycle participant")
        else:
            add_reason(reasons_by_file[file], "layer rule violation")

    for file in dependency_graph:
        scores[file] += 0

    ranking = []
    for file, score in scores.items():
        if score <= 0:
            continue
        ranking.append({
            "file": file,
            "risk_score": clamp_score(score),
            "reasons": reasons_by_file[file],
        })

    return sorted(
        ranking,
        key=lambda item: (-item["risk_score"], item["file"]),
    )
