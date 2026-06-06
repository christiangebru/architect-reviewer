SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


def layer_violation_weight(issue):
    severity = issue.get("severity", "low")
    if severity == "critical":
        return 18
    if severity == "high":
        return 14
    if severity == "medium":
        return 9
    return 4


def hotspot_growth_score(dependency_growth_per_file):
    score = 0
    for growth in dependency_growth_per_file:
        inbound_delta = growth.get("inbound_dependency_delta", 0)
        if inbound_delta > 0:
            score += min(20, inbound_delta * 5)
    return score


def calculate_structural_drift_score(
    added_edges,
    removed_edges,
    new_cycles,
    resolved_cycles,
    new_issues,
    fixed_issues,
    dependency_growth_per_file,
):
    raw_score = (
        min(12, len(added_edges) * 2)
        + min(70, len(new_cycles) * 35)
        + min(45, sum(layer_violation_weight(issue) for issue in new_issues))
        + min(35, hotspot_growth_score(dependency_growth_per_file))
        - min(10, len(removed_edges) * 2)
        - min(50, len(resolved_cycles) * 25)
        - min(30, sum(layer_violation_weight(issue) for issue in fixed_issues) // 2)
    )
    return max(0, min(100, raw_score))


def classify_architecture_change(
    score_delta=0,
    new_cycle_count=0,
    coupling_growth=0,
    layer_violation_delta=0,
    hotspot_growth=0,
):
    if new_cycle_count > 0:
        return "critical"
    if score_delta <= -20:
        return "critical"
    if score_delta < -10:
        return "high"
    if coupling_growth >= 8 or hotspot_growth >= 5 or layer_violation_delta >= 2:
        return "high"
    if score_delta < 0 or coupling_growth >= 4 or hotspot_growth >= 3 or layer_violation_delta >= 1:
        return "medium"
    return "low"


def recommendation_from_risk(risk_level):
    if risk_level == "critical":
        return "block"
    if risk_level in {"high", "medium"}:
        return "warn"
    return "allow"
