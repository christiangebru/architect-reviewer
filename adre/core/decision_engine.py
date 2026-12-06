from adre.analyzers.architecture import analyze_project_architecture
from adre.core.evolution_intelligence import analyze_architecture_evolution
from adre.core.git_intelligence import detect_architecture_drift, extract_git_snapshots
from adre.core.stability_intelligence import analyze_architecture_stability


SIGNAL_WEIGHTS = {
    "cycle": 35,
    "hotspot": 24,
    "drift": 20,
    "volatility": 16,
    "blast_radius": 14,
    "stability": 12,
    "pr_risk": 10,
    "layer_violation": 10,
}


def clamp_score(value):
    return max(0, min(100, int(round(value))))


def impact_level(score):
    if score >= 75:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def effort_from_signals(signals, affected_files):
    if "cycle" in signals or len(affected_files) >= 3:
        return "high"
    if "drift" in signals or "blast_radius" in signals or len(affected_files) == 2:
        return "medium"
    return "low"


def decision_key(decision):
    files = tuple(sorted(decision.get("affected_files", [])))
    return decision.get("action"), files


def normalize_decision(action, priority_score, affected_files, reason, source_signals):
    source_signals = sorted(set(source_signals), key=lambda signal: (-SIGNAL_WEIGHTS.get(signal, 0), signal))
    affected_files = sorted(set(file for file in affected_files if file))
    score = clamp_score(priority_score + sum(SIGNAL_WEIGHTS.get(signal, 0) for signal in source_signals[:3]) // 3)
    return {
        "action": action,
        "priority_score": score,
        "impact_level": impact_level(score),
        "effort_estimate": effort_from_signals(source_signals, affected_files),
        "affected_files": affected_files,
        "reason": reason,
        "source_signals": source_signals,
    }


def merge_decisions(decisions):
    merged = {}
    for decision in decisions:
        key = decision_key(decision)
        if key not in merged:
            merged[key] = decision
            continue
        existing = merged[key]
        existing["priority_score"] = max(existing["priority_score"], decision["priority_score"])
        existing["impact_level"] = impact_level(existing["priority_score"])
        existing["reason"] = sorted(set(existing.get("reason", []) + decision.get("reason", [])))
        existing["source_signals"] = sorted(
            set(existing.get("source_signals", []) + decision.get("source_signals", [])),
            key=lambda signal: (-SIGNAL_WEIGHTS.get(signal, 0), signal),
        )
        existing["effort_estimate"] = effort_from_signals(existing["source_signals"], existing["affected_files"])
    return sorted(
        merged.values(),
        key=lambda item: (
            -item["priority_score"],
            -max(SIGNAL_WEIGHTS.get(signal, 0) for signal in item.get("source_signals", ["stability"])),
            item["action"],
        ),
    )


def decisions_from_refactors(analysis):
    decisions = []
    for recommendation in analysis.get("refactor_recommendations", []):
        signals = []
        category = recommendation.get("category")
        if category == "cycle":
            signals.append("cycle")
        elif category == "hotspot":
            signals.append("hotspot")
        elif category == "layer_violation":
            signals.append("layer_violation")
        score = recommendation.get("priority_score", 50)
        decisions.append(normalize_decision(
            recommendation.get("title", "Refactor architecture boundary"),
            score,
            recommendation.get("affected_files", []),
            [
                recommendation.get("rationale", ""),
                recommendation.get("recommended_action", ""),
                recommendation.get("expected_benefit", ""),
            ],
            signals or ["stability"],
        ))
    return decisions


def decisions_from_file_risks(analysis):
    decisions = []
    for item in analysis.get("file_risk_ranking", [])[:10]:
        signals = []
        reasons = set(item.get("reasons", []))
        if "cycle participant" in reasons:
            signals.append("cycle")
        if "hotspot" in reasons:
            signals.append("hotspot")
        if "layer rule violation" in reasons:
            signals.append("layer_violation")
        decisions.append(normalize_decision(
            f"Stabilize architectural pressure in {item['file']}",
            item.get("risk_score", 0),
            [item["file"]],
            [
                "This file ranks highly in the current architectural risk model.",
                "Reasons: " + ", ".join(item.get("reasons", [])),
            ],
            signals or ["stability"],
        ))
    return decisions


def decisions_from_evolution(evolution):
    decisions = []
    for subsystem in evolution.get("degrading_subsystems", [])[:5]:
        decisions.append(normalize_decision(
            f"Review degrading subsystem {subsystem['subsystem']}",
            55 + max(0, subsystem.get("risk_delta", 0)),
            [],
            [
                f"{subsystem['subsystem']} is trending {subsystem.get('trend', 'degrading')}.",
                f"Issue growth {subsystem.get('issue_growth', 0):+}; dependency growth {subsystem.get('dependency_growth', 0):+}.",
            ],
            ["drift", "stability"],
        ))

    for event in evolution.get("drift_events", [])[:5]:
        severity_bonus = {"critical": 35, "high": 25, "medium": 12, "low": 5}.get(event.get("severity"), 5)
        decisions.append(normalize_decision(
            f"Investigate {event.get('event', 'architecture drift')}",
            45 + severity_bonus,
            [],
            [
                f"Detected at commit {(event.get('commit') or 'unknown')[:12]}.",
                event.get("details", ""),
            ],
            ["drift"],
        ))
    return decisions


def decisions_from_stability(stability):
    decisions = []
    for item in stability.get("volatile_files", [])[:8]:
        signals = ["volatility", "stability"]
        if any("cycle recurrence" in reason for reason in item.get("reasons", [])):
            signals.append("cycle")
        if any("hotspot recurrence" in reason for reason in item.get("reasons", [])):
            signals.append("hotspot")
        decisions.append(normalize_decision(
            f"Establish ownership for {item['file']}",
            item.get("volatility_score", 0),
            [item["file"]],
            [
                "This file repeatedly appears in architectural instability signals.",
                "Reasons: " + ", ".join(item.get("reasons", [])),
            ],
            signals,
        ))

    for item in stability.get("blast_radius_ranking", [])[:5]:
        if item.get("blast_radius_score", 0) < 35:
            continue
        decisions.append(normalize_decision(
            f"Reduce blast radius of {item['file']}",
            item.get("blast_radius_score", 0),
            [item["file"]],
            [
                f"{item['file']} has {item.get('inbound_dependencies', 0)} inbound dependencies "
                f"and {item.get('transitive_dependents', 0)} transitive dependents.",
            ],
            ["blast_radius"] + (["hotspot"] if item.get("hotspot") else []),
        ))

    for subsystem in stability.get("fragile_subsystems", [])[:5]:
        decisions.append(normalize_decision(
            f"Create governance checkpoint for {subsystem['subsystem']}",
            subsystem.get("fragility_score", 0),
            [],
            [
                f"{subsystem['subsystem']} has fragility score {subsystem.get('fragility_score', 0)}.",
                f"Trend: {subsystem.get('trend', 'watch')}.",
            ],
            ["stability", "volatility"],
        ))
    return decisions


def decisions_from_drift(drift):
    decisions = []
    for point in drift.get("drift_points", [])[:5]:
        severity_bonus = {"critical": 35, "high": 25, "medium": 12, "low": 5}.get(point.get("severity"), 5)
        decisions.append(normalize_decision(
            f"Audit drift point {(point.get('commit') or 'unknown')[:12]}",
            45 + severity_bonus,
            [],
            [point.get("reason", "Architecture drift was detected in git history.")],
            ["drift"],
        ))
    return decisions


def decisions_from_pr_risk(analysis):
    decisions = []
    if analysis.get("cycles"):
        decisions.append(normalize_decision(
            "Fix cycle before enforcing PR architecture gate",
            82,
            sorted({file for cycle in analysis.get("cycles", []) for file in cycle if file}),
            [
                "Current cycles would be treated as critical risk if introduced in a pull request.",
                "Resolving them reduces future PR gate noise and merge risk.",
            ],
            ["cycle", "pr_risk"],
        ))
    high_issues = [issue for issue in analysis.get("issues", []) if issue.get("severity") in {"critical", "high"}]
    if high_issues:
        decisions.append(normalize_decision(
            "Reduce high-severity layer violations before tightening PR checks",
            65,
            [issue.get("file") for issue in high_issues],
            [
                f"{len(high_issues)} critical/high architecture issue(s) exist in the current baseline.",
                "Lowering baseline violations makes PR enforcement more actionable.",
            ],
            ["layer_violation", "pr_risk"],
        ))
    return decisions


def architecture_executive_summary_from_data(analysis, evolution, stability, decisions):
    systemic_risks = []
    if analysis.get("cycles"):
        systemic_risks.append(f"{len(analysis['cycles'])} dependency cycle(s) are present.")
    if analysis.get("hotspot_files"):
        systemic_risks.append(f"{len(analysis['hotspot_files'])} hotspot file(s) concentrate dependency pressure.")
    if stability.get("volatile_files"):
        top = stability["volatile_files"][0]
        systemic_risks.append(f"{top['file']} is the most volatile architecture file.")
    if evolution.get("drift_events"):
        systemic_risks.append(f"{len(evolution['drift_events'])} major architecture drift event(s) were detected.")

    if not systemic_risks:
        systemic_risks.append("No major systemic architecture risk is currently visible.")

    if stability.get("fragile_subsystems"):
        main_weakness = stability["fragile_subsystems"][0]["subsystem"]
    elif evolution.get("degrading_subsystems"):
        main_weakness = evolution["degrading_subsystems"][0]["subsystem"]
    elif analysis.get("file_risk_ranking"):
        main_weakness = analysis["file_risk_ranking"][0]["file"]
    else:
        main_weakness = "No concentrated weakness detected"

    return {
        "current_architecture_health": {
            "score": analysis.get("score", 0),
            "architecture_type": analysis.get("architecture_type", "unknown"),
            "stability_score": stability.get("stability_score", 0),
        },
        "top_3_systemic_risks": systemic_risks[:3],
        "top_3_recommended_actions": [decision["action"] for decision in decisions[:3]],
        "main_structural_weakness": main_weakness,
        "overall_trajectory": evolution.get("trend", "stable"),
    }


def generate_architecture_decisions(project_path):
    analysis = analyze_project_architecture(project_path)
    git_snapshots = []
    evolution = {
        "trend": "stable",
        "drift_events": [],
        "degrading_subsystems": [],
    }
    drift = {"drift_points": []}

    try:
        git_snapshots = extract_git_snapshots(project_path)
        evolution = analyze_architecture_evolution(git_snapshots)
        drift = detect_architecture_drift(git_snapshots)
    except Exception as exc:
        evolution = {
            "trend": "stable",
            "drift_events": [],
            "degrading_subsystems": [],
            "unavailable_reason": str(exc),
        }
        drift = {"drift_points": []}

    try:
        stability = analyze_architecture_stability(project_path)
    except Exception as exc:
        stability = {
            "stability_score": 100,
            "volatile_files": [],
            "stable_files": [],
            "fragile_subsystems": [],
            "resilient_subsystems": [],
            "blast_radius_ranking": [],
            "governance_insights": [f"Stability history unavailable: {exc}"],
            "commit_count": len(git_snapshots),
        }

    decisions = []
    decisions.extend(decisions_from_refactors(analysis))
    decisions.extend(decisions_from_file_risks(analysis))
    decisions.extend(decisions_from_evolution(evolution))
    decisions.extend(decisions_from_stability(stability))
    decisions.extend(decisions_from_drift(drift))
    decisions.extend(decisions_from_pr_risk(analysis))
    decisions = merge_decisions(decisions)
    executive_summary = architecture_executive_summary_from_data(
        analysis,
        evolution,
        stability,
        decisions,
    )

    return {
        "project_path": project_path,
        "decisions": decisions,
        "executive_summary": executive_summary,
        "impact_overview": {
            "high": sum(1 for decision in decisions if decision["impact_level"] == "high"),
            "medium": sum(1 for decision in decisions if decision["impact_level"] == "medium"),
            "low": sum(1 for decision in decisions if decision["impact_level"] == "low"),
        },
        "key_risks": executive_summary["top_3_systemic_risks"],
        "source_status": {
            "git_snapshots": len(git_snapshots),
            "stability_score": stability.get("stability_score", 0),
            "trajectory": evolution.get("trend", "stable"),
        },
    }


def architecture_executive_summary(project_path):
    return generate_architecture_decisions(project_path)["executive_summary"]
