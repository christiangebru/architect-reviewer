from collections import defaultdict

from rules import RULES
from core.config import SEVERITY_WEIGHTS
from graph.dependencies import dependency_graph_edges, get_layer
from analyzers.architecture import count_severities, layer_violation_weight


def get_rating_label(score):
    if score >= 90:
        return "excellent"
    if score >= 75:
        return "healthy"
    if score >= 60:
        return "needs attention"
    if score >= 40:
        return "high risk"
    return "critical risk"


def build_executive_summary(score, issues, cycles, indirect_dependencies, hotspot_files):
    severity_counts = count_severities(issues)
    rating_label = get_rating_label(score)
    if not issues and not cycles:
        status = "No major architectural drift was detected."
    elif severity_counts["critical"]:
        status = "Critical architectural drift is present and should be addressed before expanding the system."
    elif severity_counts["high"]:
        status = "The system is functional but has high-priority dependency boundaries to tighten."
    else:
        status = "The system has manageable architecture drift that can be improved incrementally."
    return {
        "status": status,
        "rating_label": rating_label,
        "overall_architecture_rating": score,
        "total_issues": len(issues),
        "critical_issues": severity_counts["critical"],
        "high_issues": severity_counts["high"],
        "medium_issues": severity_counts["medium"],
        "low_issues": severity_counts["low"],
        "cycle_count": len(cycles),
        "indirect_dependency_count": len(indirect_dependencies),
        "hotspot_count": len(hotspot_files)
    }


def build_prioritized_refactor_plan(issues, cycles, hotspot_files, architecture_type=None):
    plan = []
    if cycles:
        plan.append({
            "priority": 1,
            "title": "Break circular dependencies",
            "reason": "Cycles are the highest-risk architecture smell because they make imports fragile and blur ownership.",
            "action": "Extract shared contracts or helper functions into lower-level modules, then point both sides at the extracted module.",
            "affected_items": cycles[:5]
        })
    critical_or_high = [issue for issue in issues if issue["severity"] in {"critical", "high"} and issue["issue_type"] != "cycle"]
    if critical_or_high:
        plan.append({
            "priority": len(plan) + 1,
            "title": "Restore layer boundaries",
            "reason": f"Critical and high severity imports violate the intended dependency direction for {architecture_type or 'the detected architecture'}.",
            "action": "Move behavior behind the allowed layer boundary and keep lower-level modules free of higher-level application imports.",
            "affected_items": critical_or_high[:10]
        })
    if hotspot_files:
        plan.append({
            "priority": len(plan) + 1,
            "title": "Reduce hotspot module pressure",
            "reason": "Highly depended-on files increase blast radius and make unrelated changes more risky.",
            "action": "Split broad modules by responsibility and expose small, stable APIs for common behavior.",
            "affected_items": hotspot_files[:5]
        })
    medium_or_low = [issue for issue in issues if issue["severity"] in {"medium", "low"} and issue["issue_type"] != "cycle"]
    if medium_or_low:
        plan.append({
            "priority": len(plan) + 1,
            "title": "Clean up remaining drift",
            "reason": "Lower-priority drift compounds over time if it is allowed to become the default pattern.",
            "action": "Review each dependency and either move it behind an explicit boundary or document why it is acceptable.",
            "affected_items": medium_or_low[:10]
        })
    return plan


def build_risk_breakdown_by_layer(issues, dependency_graph, rules=None):
    active_rules = rules or RULES
    layers = sorted(set(active_rules.get("layer_rules", {}).keys()) | {"root"})
    breakdown = {}
    for layer in layers:
        layer_files = [file for file, data in dependency_graph.items() if data["layer"] == layer]
        layer_issues = [issue for issue in issues if issue["layer"] == layer]
        severity_counts = count_severities(layer_issues)
        risk_score = sum(SEVERITY_WEIGHTS.get(issue["severity"], 5) for issue in layer_issues)
        if risk_score >= 50:
            risk_level = "critical"
        elif risk_score >= 25:
            risk_level = "high"
        elif risk_score >= 10:
            risk_level = "medium"
        elif risk_score > 0:
            risk_level = "low"
        else:
            risk_level = "none"
        breakdown[layer] = {
            "file_count": len(layer_files),
            "issue_count": len(layer_issues),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "severity_counts": severity_counts
        }
    return breakdown


def prioritize_issues(issues):
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(issues, key=lambda issue: (severity_order.get(issue["severity"], 4), issue["file"], issue["imported"]))


def build_architecture_report(analysis):
    issues = analysis["issues"]
    return {
        "overall_architecture_rating": analysis["score"],
        "architecture_type": analysis.get("architecture_type"),
        "architecture_confidence": analysis.get("architecture_confidence"),
        "low_confidence": analysis.get("low_confidence", False),
        "executive_summary": build_executive_summary(
            analysis["score"],
            issues,
            analysis["cycles"],
            analysis["indirect_dependencies"],
            analysis["hotspot_files"]
        ),
        "prioritized_refactor_plan": build_prioritized_refactor_plan(
            issues,
            analysis["cycles"],
            analysis["hotspot_files"],
            analysis.get("architecture_type")
        ),
        "risk_breakdown_by_layer": build_risk_breakdown_by_layer(
            issues,
            analysis["dependency_graph"],
            analysis.get("architecture_rules")
        ),
        "top_10_issues": prioritize_issues(issues)[:10],
        "architecture_risk_model": analysis["risk_scores"],
        "dependency_intelligence": {
            "indirect_dependencies": analysis["indirect_dependencies"],
            "hotspot_files": analysis["hotspot_files"]
        }
    }


def compare_dependency_graphs(before_graph, after_graph):
    before_files = set(before_graph.keys())
    after_files = set(after_graph.keys())
    before_edges = dependency_graph_edges(before_graph)
    after_edges = dependency_graph_edges(after_graph)
    return {
        "files_added": sorted(after_files - before_files),
        "files_removed": sorted(before_files - after_files),
        "imports_added": [{"file": file, "imported": imported} for file, imported in sorted(after_edges - before_edges)],
        "imports_removed": [{"file": file, "imported": imported} for file, imported in sorted(before_edges - after_edges)]
    }


def hotspot_growth_score(dependency_growth_per_file):
    score = 0
    for growth in dependency_growth_per_file:
        inbound_delta = growth.get("inbound_dependency_delta", 0)
        if inbound_delta > 0:
            score += min(20, inbound_delta * 5)
    return score


def calculate_structural_drift_score(added_edges, removed_edges, new_cycles, resolved_cycles, new_issues, fixed_issues, dependency_growth_per_file):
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


def calculate_change_impact_scores(added_edges, new_cycles, dependency_growth_per_file, new_issues, fixed_issues, after_graph):
    impact_scores = defaultdict(int)
    reasons = defaultdict(list)
    project_files = set(after_graph.keys())
    for source, target in added_edges:
        if source in project_files:
            impact_scores[source] += 2
            reasons[source].append(f"introduced dependency on {target}")
    for cycle in new_cycles:
        for file in sorted(set(cycle)):
            if file in project_files:
                impact_scores[file] += 18
                reasons[file].append("participates in a newly introduced cycle")
    for growth in dependency_growth_per_file:
        file = growth["file"]
        if file not in project_files:
            continue
        if growth["inbound_dependency_delta"] > 0:
            impact_scores[file] += growth["inbound_dependency_delta"] * 6
            reasons[file].append("increased inbound dependency pressure")
        if growth["outbound_dependency_delta"] > 0:
            impact_scores[file] += growth["outbound_dependency_delta"] * 2
            reasons[file].append("increased outbound coupling")
    for issue in new_issues:
        file = issue.get("file", "")
        if file in project_files:
            impact_scores[file] += max(2, layer_violation_weight(issue))
            reasons[file].append("introduced or exposed a layer violation")
    for issue in fixed_issues:
        file = issue.get("file", "")
        if file in project_files:
            impact_scores[file] -= max(1, SEVERITY_WEIGHTS.get(issue.get("severity", "low"), 3) // 4)
            reasons[file].append("resolved an architecture issue")
    return sorted(
        [{"file": file, "impact_score": max(0, impact_scores[file]), "reasons": sorted(set(reasons[file]))} for file in sorted(impact_scores)],
        key=lambda item: (-item["impact_score"], item["file"])
    )


def identify_primary_cause_files(change_impact_scores, limit=5):
    return [item["file"] for item in change_impact_scores if item["impact_score"] >= 4][:limit]


def generate_refactor_plan(change_impact_scores, new_cycles, new_issues, dependency_growth_per_file, added_edges):
    plan_by_file = {}
    for cycle in new_cycles:
        cycle_path = " -> ".join(cycle)
        for file in sorted(set(cycle)):
            item = plan_by_file.setdefault(file, {"file": file, "reasons": set(), "expected_impacts": set(), "actions": set(), "priority_score": 1})
            item["reasons"].add(f"File participates in newly introduced cycle: {cycle_path}.")
            item["expected_impacts"].add("cycle reduction")
            item["actions"].add("Break the cycle by extracting the shared dependency into a lower-level module or moving orchestration into a service.")
            item["priority_score"] = max(item["priority_score"], 10)
    for issue in new_issues:
        file = issue.get("file", "")
        item = plan_by_file.setdefault(file, {"file": file, "reasons": set(), "expected_impacts": set(), "actions": set(), "priority_score": 1})
        imported = issue.get("imported", "unknown dependency")
        layer = issue.get("layer", "unknown")
        imported_layer = issue.get("imported_layer", "unknown")
        item["reasons"].add(f"{layer} layer now depends on {imported_layer} via {imported}.")
        item["expected_impacts"].add("layer fix")
        item["actions"].add(f"Replace the direct import of {imported} with an allowed service boundary or move the shared behavior into the lower layer.")
        item["priority_score"] = max(item["priority_score"], min(10, max(5, layer_violation_weight(issue) // 2)))
    for growth in dependency_growth_per_file:
        if growth["net_dependency_delta"] <= 0:
            continue
        file = growth["file"]
        item = plan_by_file.setdefault(file, {"file": file, "reasons": set(), "expected_impacts": set(), "actions": set(), "priority_score": 1})
        item["reasons"].add(
            f"Dependency pressure increased by {growth['net_dependency_delta']} "
            f"(inbound {growth['inbound_dependency_delta']}, outbound {growth['outbound_dependency_delta']})."
        )
        item["expected_impacts"].add("coupling reduction")
        item["actions"].add("Split broad responsibilities or introduce a narrow facade so callers depend on a smaller API.")
        item["priority_score"] = max(item["priority_score"], min(10, 3 + abs(growth["net_dependency_delta"])))
    added_by_source = defaultdict(list)
    for source, target in added_edges:
        added_by_source[source].append(target)
    for source, targets in added_by_source.items():
        item = plan_by_file.get(source)
        if item:
            item["actions"].add("Review newly added imports: " + ", ".join(sorted(targets)) + ".")
    impact_by_file = {item["file"]: item["impact_score"] for item in change_impact_scores}
    plan = []
    for file, item in plan_by_file.items():
        priority_score = min(10, max(item["priority_score"], 1 + impact_by_file.get(file, 0) // 3))
        plan.append({
            "file": file,
            "reason": " ".join(sorted(item["reasons"])),
            "action": " ".join(sorted(item["actions"])),
            "expected_impact": sorted(item["expected_impacts"]),
            "priority_score": priority_score
        })
    return sorted(plan, key=lambda item: (-item["priority_score"], item["file"]))


def summarize_drift_intelligence(added_edges, removed_edges, new_cycles, resolved_cycles, new_issues, fixed_issues, primary_cause_files, refactor_plan, score_difference):
    if added_edges or removed_edges or new_cycles or resolved_cycles or new_issues or fixed_issues:
        what_changed = (
            f"{len(added_edges)} dependencies added, {len(removed_edges)} dependencies removed, "
            f"{len(new_cycles)} cycles introduced, {len(resolved_cycles)} cycles resolved, "
            f"{len(new_issues)} issues introduced, and {len(fixed_issues)} issues fixed."
        )
    else:
        what_changed = "No structural architecture changes were detected between the snapshots."
    why_it_changed = "Primary change drivers are: " + ", ".join(primary_cause_files) + "." if primary_cause_files else "No single primary cause file was identified."
    if new_cycles:
        what_is_risky = "New cycles are the highest risk because they make module ownership and import order fragile."
    elif new_issues:
        what_is_risky = "New layer violations are risky because they weaken the intended dependency direction."
    elif score_difference < 0:
        what_is_risky = "The architecture score decreased, indicating higher coupling or structural drift."
    else:
        what_is_risky = "No new high-risk drift was detected."
    if refactor_plan:
        first = refactor_plan[0]
        what_should_be_fixed_first = f"Fix {first['file']} first to target {', '.join(first['expected_impact'])}."
    else:
        what_should_be_fixed_first = "No immediate refactor action is required from this comparison."
    return {
        "what_changed": what_changed,
        "why_it_changed": why_it_changed,
        "what_is_risky": what_is_risky,
        "what_should_be_fixed_first": what_should_be_fixed_first
    }


def dominant_impacted_layer(new_issues, dependency_growth_per_file):
    layer_scores = defaultdict(int)
    for issue in new_issues:
        layer_scores[issue.get("layer", "unknown")] += layer_violation_weight(issue)
    for growth in dependency_growth_per_file:
        file = growth.get("file", "")
        layer_scores[get_layer(file)] += max(0, growth.get("inbound_dependency_delta", 0)) * 3
        layer_scores[get_layer(file)] += max(0, growth.get("outbound_dependency_delta", 0))
    if not layer_scores:
        return "none"
    return sorted(layer_scores.items(), key=lambda item: (-item[1], item[0]))[0][0]


def detect_structural_pattern(new_cycles, new_issues, dependency_growth_per_file, added_edges):
    inbound_growth = [growth for growth in dependency_growth_per_file if growth.get("inbound_dependency_delta", 0) > 0]
    if new_cycles:
        return "cyclic coupling is forming between modules"
    if new_issues:
        return "cross-layer dependency drift is forming"
    if inbound_growth:
        return "hotspot centralization is forming around highly reused files"
    if added_edges:
        return "incremental coupling is increasing through new imports"
    return "no significant degradation pattern is forming"


def build_architecture_narrative(structural_drift_score, score_difference, new_cycles, resolved_cycles, new_issues, fixed_issues, dependency_growth_per_file, added_edges, primary_cause_files):
    impacted_layer = dominant_impacted_layer(new_issues, dependency_growth_per_file)
    pattern = detect_structural_pattern(new_cycles, new_issues, dependency_growth_per_file, added_edges)
    if structural_drift_score >= 70:
        direction = "degrading sharply"
    elif structural_drift_score >= 35 or score_difference < 0:
        direction = "degrading"
    elif resolved_cycles or fixed_issues or score_difference > 0:
        direction = "improving"
    else:
        direction = "stable"
    causes = ", ".join(primary_cause_files) if primary_cause_files else "no dominant cause file"
    return {
        "trend_direction": direction,
        "degrading_subsystem": impacted_layer,
        "structural_pattern": pattern,
        "explanation": (
            f"Architecture is {direction} because this comparison shows {len(new_cycles)} new cycles, "
            f"{len(new_issues)} new layer issues, and a structural drift score of {structural_drift_score}. "
            f"The most affected subsystem is {impacted_layer}, with primary drivers: {causes}. "
            f"The emerging pattern is that {pattern}."
        )
    }
