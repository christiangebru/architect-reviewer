from adre.core.prioritization import build_file_risk_ranking, rank_architecture_issues


LEVEL_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
}


def clean_files(files):
    result = []
    for file in files:
        if file and file != "multiple" and file not in result:
            result.append(file)
    return result


def impact_level(score):
    if score >= 75:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def strongest_level(levels):
    return max(levels, key=lambda level: LEVEL_ORDER[level])


def estimate_refactor_impact(recommendation):
    category = recommendation.get("category")
    priority_score = recommendation.get("priority_score", 0)

    if category == "cycle":
        return {
            "risk_reduction": "high",
            "cycle_reduction": "high",
            "coupling_reduction": "medium",
            "maintainability_improvement": "high",
        }

    if category == "hotspot":
        level = impact_level(priority_score)
        return {
            "risk_reduction": level,
            "cycle_reduction": "low",
            "coupling_reduction": "high" if level == "high" else "medium",
            "maintainability_improvement": level,
        }

    if category == "layer_violation":
        level = impact_level(priority_score)
        return {
            "risk_reduction": level,
            "cycle_reduction": "low",
            "coupling_reduction": "medium",
            "maintainability_improvement": level,
        }

    return {
        "risk_reduction": "medium",
        "cycle_reduction": "low",
        "coupling_reduction": "medium",
        "maintainability_improvement": "medium",
    }


def recommendation_overall_impact(impact):
    return strongest_level([
        impact["risk_reduction"],
        impact["cycle_reduction"],
        impact["coupling_reduction"],
        impact["maintainability_improvement"],
    ])


def cycle_recommendations(analysis):
    recommendations = []
    for cycle in analysis.get("cycles", []):
        files = clean_files(cycle)
        if len(files) < 2:
            continue
        recommendation = {
            "title": "Break circular dependency",
            "category": "cycle",
            "affected_files": files,
            "rationale": (
                "These files depend on each other in a cycle, which makes import order fragile "
                "and blurs ownership boundaries."
            ),
            "recommended_action": (
                "Extract the shared contract, DTO, or helper behavior into a neutral lower-level module, "
                "then update the cycle participants to depend on that module instead of each other."
            ),
            "expected_benefit": (
                "Removes circular dependency pressure and restores clearer module responsibility."
            ),
            "priority_score": 100,
        }
        recommendation["impact_estimate"] = estimate_refactor_impact(recommendation)
        recommendation["impact"] = recommendation_overall_impact(recommendation["impact_estimate"])
        recommendations.append(recommendation)
    return recommendations


def layer_recommendation(issue):
    file = issue.get("file")
    imported = issue.get("imported")
    source_layer = issue.get("layer", "unknown")
    imported_layer = issue.get("imported_layer", "unknown")
    affected_files = clean_files([file, imported if imported and imported.endswith(".py") else None])

    recommendation = {
        "title": f"Restore {source_layer} to {imported_layer} boundary",
        "category": "layer_violation",
        "affected_files": affected_files or clean_files([file]),
        "rationale": (
            f"{file} crosses from {source_layer} into {imported_layer}. "
            "That dependency direction increases coupling and makes the layer boundary harder to enforce."
        ),
        "recommended_action": (
            "Move the depended-on behavior behind an allowed layer boundary. Keep orchestration in services, "
            "keep route handlers thin, and place shared contracts in a neutral module used by both sides."
        ),
        "expected_benefit": (
            "Reduces cross-layer coupling and makes future changes easier to isolate."
        ),
        "priority_score": issue.get("priority_score", 0),
    }
    recommendation["impact_estimate"] = estimate_refactor_impact(recommendation)
    recommendation["impact"] = recommendation_overall_impact(recommendation["impact_estimate"])
    return recommendation


def hotspot_recommendation(file_risk):
    file = file_risk["file"]
    recommendation = {
        "title": f"Reduce hotspot pressure in {file}",
        "category": "hotspot",
        "affected_files": [file],
        "rationale": (
            f"{file} is accumulating architectural pressure: {', '.join(file_risk.get('reasons', []))}."
        ),
        "recommended_action": (
            "Split stable contracts from volatile implementation details. Move broadly reused types or helpers "
            "into a smaller interface module and keep feature-specific behavior close to its owning layer."
        ),
        "expected_benefit": (
            "Reduces coupling concentration and lowers the blast radius of future changes."
        ),
        "priority_score": file_risk.get("risk_score", 0),
    }
    recommendation["impact_estimate"] = estimate_refactor_impact(recommendation)
    recommendation["impact"] = recommendation_overall_impact(recommendation["impact_estimate"])
    return recommendation


def recommendation_key(recommendation):
    return (
        recommendation.get("category"),
        recommendation.get("title"),
        tuple(recommendation.get("affected_files", [])),
    )


def generate_refactor_recommendations(analysis):
    recommendations = []
    seen = set()

    for recommendation in cycle_recommendations(analysis):
        key = recommendation_key(recommendation)
        if key not in seen:
            seen.add(key)
            recommendations.append(recommendation)

    for issue in rank_architecture_issues(analysis):
        if issue.get("issue_type") == "cycle":
            continue
        if issue.get("priority_level") not in {"critical", "high"}:
            continue
        recommendation = layer_recommendation(issue)
        key = recommendation_key(recommendation)
        if key not in seen:
            seen.add(key)
            recommendations.append(recommendation)

    for file_risk in build_file_risk_ranking(analysis):
        reasons = set(file_risk.get("reasons", []))
        if "hotspot" not in reasons:
            continue
        recommendation = hotspot_recommendation(file_risk)
        key = recommendation_key(recommendation)
        if key not in seen:
            seen.add(key)
            recommendations.append(recommendation)

    return sorted(
        recommendations,
        key=lambda item: (-item.get("priority_score", 0), item.get("title", "")),
    )
