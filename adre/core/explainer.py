import os
from collections import Counter, defaultdict

from adre.analyzers.architecture import analyze_project_architecture
from adre.paths import posix_path


def subsystem_name(file_path):
    parts = file_path.replace("\\", "/").split("/")
    if len(parts) > 1:
        return parts[0]
    return "root"


def human_architecture_type(architecture_type):
    return architecture_type.replace("_", " ") if architecture_type else "unknown architecture"


def risk_level(score):
    if score >= 75:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def attention_level(score, cycle_participant=False, hotspot=False):
    if cycle_participant or score >= 80:
        return "high"
    if hotspot or score >= 45:
        return "medium"
    return "low"


def build_inbound_map(resolved_graph):
    inbound = defaultdict(set)
    for source, targets in resolved_graph.items():
        for target in targets:
            inbound[target].add(source)
    return inbound


def files_in_cycles(cycles):
    return {file for cycle in cycles for file in cycle if file}


def issue_subsystem_counts(issues):
    counts = Counter()
    for issue in issues:
        file_path = issue.get("file")
        if file_path:
            counts[subsystem_name(file_path)] += 1
    return counts


def subsystem_role(subsystem):
    roles = {
        "routes": "entrypoint and request handling boundary",
        "controllers": "entrypoint and orchestration boundary",
        "services": "business logic and workflow coordination layer",
        "models": "domain data and persistence-facing layer",
        "repositories": "data access layer",
        "schemas": "data contract layer",
        "core": "shared platform and configuration layer",
        "utils": "shared helper layer",
        "root": "top-level module boundary",
    }
    return roles.get(subsystem, "application subsystem")


def describe_subsystem(subsystem, files, issue_count, cycle_count, inbound_count, outbound_count, hotspot_count):
    role = subsystem_role(subsystem)
    pressure = []
    if cycle_count:
        pressure.append("cycle participation")
    if hotspot_count:
        pressure.append("hotspot pressure")
    if issue_count:
        pressure.append("layer boundary violations")
    if inbound_count > outbound_count and inbound_count:
        pressure.append("incoming dependency concentration")
    if outbound_count > inbound_count and outbound_count:
        pressure.append("outgoing dependency reach")

    if pressure:
        return (
            f"{subsystem}/ is acting as the {role}. Its current pressure comes from "
            f"{', '.join(pressure)}, which makes changes in this area more likely to affect other parts of the system."
        )

    return (
        f"{subsystem}/ is acting as the {role}. It currently has a relatively quiet architecture signal, "
        "so it is not a primary source of structural risk."
    )


def summarize_architecture(analysis):
    architecture_type = human_architecture_type(analysis.get("architecture_type"))
    confidence = analysis.get("architecture_confidence", 0)
    file_count = len(analysis.get("dependency_graph", {}))
    detected_layers = analysis.get("detected_layers", {})
    if isinstance(detected_layers, dict):
        layer_names = sorted(detected_layers.keys())
    else:
        layer_names = sorted(detected_layers)
    score = analysis.get("score", 0)

    if layer_names:
        layer_text = ", ".join(layer_names)
    else:
        layer_text = "no strong layer boundaries"

    if score >= 80:
        verdict = "healthy"
    elif score >= 50:
        verdict = "under some pressure"
    else:
        verdict = "fragile"
    if architecture_type in ("insufficient", "unknown", None, ""):
        first = "ADRE could not find clear layers in this project yet ({0} files looked at).".format(file_count)
    else:
        first = "This project looks like a {0} architecture ({1:.0%} confident), with {2} files across {3}.".format(
            architecture_type, confidence, file_count, layer_text
        )
    return "{0} Its health is {1}/100, so the structure is {2}.".format(first, score, verdict)


def detect_core_patterns(analysis):
    patterns = []
    architecture_type = analysis.get("architecture_type", "unknown")
    detected_layers = analysis.get("detected_layers", {})
    if isinstance(detected_layers, dict):
        layers = sorted(detected_layers.keys())
    else:
        layers = sorted(detected_layers)

    if architecture_type not in ("insufficient", "unknown", None, ""):
        patterns.append({
            "name": human_architecture_type(architecture_type).title(),
            "explanation": "The codebase is organized around recognizable layer or subsystem boundaries.",
        })

    if layers:
        patterns.append({
            "name": "Layered Boundaries",
            "explanation": f"Detected boundaries include {', '.join(layers)}.",
        })

    if analysis.get("cycles"):
        patterns.append({
            "name": "Bidirectional Coupling",
            "explanation": "At least one dependency cycle shows that two or more modules depend on each other directly or indirectly.",
        })

    if analysis.get("hotspot_files"):
        patterns.append({
            "name": "Centralized Dependency Pressure",
            "explanation": "Some files have become dependency hubs, increasing blast radius when they change.",
        })

    if analysis.get("indirect_dependencies"):
        patterns.append({
            "name": "Transitive Dependency Chains",
            "explanation": "The system contains multi-step dependency paths where changes can propagate through several modules.",
        })

    return patterns


def build_subsystem_explanations(analysis):
    dependency_graph = analysis.get("dependency_graph", {})
    resolved_graph = analysis.get("resolved_graph", {})
    inbound = build_inbound_map(resolved_graph)
    cycle_files = files_in_cycles(analysis.get("cycles", []))
    hotspot_files = {item.get("file") for item in analysis.get("hotspot_files", [])}
    issue_counts = issue_subsystem_counts(analysis.get("issues", []))

    files_by_subsystem = defaultdict(list)
    for file_path in dependency_graph:
        files_by_subsystem[subsystem_name(file_path)].append(file_path)

    subsystem_rows = []
    for subsystem, files in sorted(files_by_subsystem.items()):
        outbound_count = sum(len(resolved_graph.get(file_path, [])) for file_path in files)
        inbound_count = sum(len(inbound.get(file_path, [])) for file_path in files)
        cycle_count = sum(1 for file_path in files if file_path in cycle_files)
        hotspot_count = sum(1 for file_path in files if file_path in hotspot_files)
        issue_count = issue_counts.get(subsystem, 0)
        subsystem_score = issue_count * 18 + cycle_count * 28 + hotspot_count * 20 + max(0, inbound_count - outbound_count) * 3

        subsystem_rows.append({
            "subsystem": subsystem,
            "role": subsystem_role(subsystem),
            "file_count": len(files),
            "issue_count": issue_count,
            "cycle_participants": cycle_count,
            "hotspots": hotspot_count,
            "inbound_dependencies": inbound_count,
            "outbound_dependencies": outbound_count,
            "risk_level": risk_level(subsystem_score),
            "story": describe_subsystem(
                subsystem,
                files,
                issue_count,
                cycle_count,
                inbound_count,
                outbound_count,
                hotspot_count,
            ),
        })

    return sorted(
        subsystem_rows,
        key=lambda item: (
            {"high": 2, "medium": 1, "low": 0}[item["risk_level"]],
            item["issue_count"],
            item["cycle_participants"],
            item["hotspots"],
            item["subsystem"],
        ),
        reverse=True,
    )


def explain_coupling(analysis):
    resolved_graph = analysis.get("resolved_graph", {})
    inbound = build_inbound_map(resolved_graph)
    hotspot_files = analysis.get("hotspot_files", [])
    issues = analysis.get("issues", [])
    cycles = analysis.get("cycles", [])

    explanations = []
    for hotspot in hotspot_files[:5]:
        file_path = hotspot.get("file")
        explanations.append({
            "type": "hotspot",
            "file": file_path,
            "explanation": (
                f"{file_path} is depended on by {hotspot.get('dependency_count', len(inbound.get(file_path, [])))} file(s). "
                "That makes it a coordination point where unrelated changes may become coupled."
            ),
        })

    for cycle in cycles[:5]:
        explanations.append({
            "type": "cycle",
            "file": cycle[0] if cycle else "",
            "explanation": (
                f"{' -> '.join(cycle)} forms a loop, so ownership is unclear and import order can become fragile."
            ),
        })

    for issue in issues[:5]:
        if issue.get("issue_type") == "cycle":
            continue
        explanations.append({
            "type": "layer_violation",
            "file": issue.get("file"),
            "explanation": (
                f"{issue.get('file')} reaches from {issue.get('layer', 'unknown')} into "
                f"{issue.get('imported_layer', 'unknown')}, which weakens the expected boundary."
            ),
        })

    if not explanations:
        explanations.append({
            "type": "healthy",
            "file": "",
            "explanation": "No major coupling concentration was detected in the current dependency graph.",
        })

    return explanations


def build_risk_narrative(analysis, subsystems):
    cycles = len(analysis.get("cycles", []))
    hotspots = len(analysis.get("hotspot_files", []))
    severity = analysis.get("severity_counts", {})
    top_subsystem = subsystems[0]["subsystem"] if subsystems else "the project"

    if cycles:
        return (
            f"The highest architectural risk is circular dependency pressure, concentrated around {top_subsystem}/. "
            "Cycles usually mean responsibilities are flowing in both directions, so fixes should start by extracting "
            "shared contracts or moving orchestration back into the intended layer."
        )

    if severity.get("critical", 0) or severity.get("high", 0):
        return (
            f"The main risk is boundary erosion around {top_subsystem}/. High-severity layer violations indicate that "
            "modules are bypassing the intended architecture and coupling directly to implementation details."
        )

    if hotspots:
        return (
            f"The main risk is dependency concentration. {hotspots} hotspot file(s) are collecting inbound dependencies, "
            "which increases blast radius and makes future changes harder to isolate."
        )

    return "The current architecture has no dominant structural failure mode. Continue monitoring dependency growth and subsystem boundaries."


def build_dependency_narrative(analysis):
    resolved_graph = analysis.get("resolved_graph", {})
    inbound = build_inbound_map(resolved_graph)
    edge_count = sum(len(targets) for targets in resolved_graph.values())
    file_count = max(1, len(resolved_graph))
    average_outbound = edge_count / file_count
    hotspots = analysis.get("hotspot_files", [])

    if hotspots:
        top = hotspots[0]
        return (
            f"The dependency graph has {edge_count} resolved edge(s), averaging {average_outbound:.1f} outgoing dependencies per file. "
            f"The strongest dependency hub is {top.get('file')}, with {top.get('dependency_count', len(inbound.get(top.get('file'), [])))} inbound dependency signal(s)."
        )

    return (
        f"The dependency graph has {edge_count} resolved edge(s), averaging {average_outbound:.1f} outgoing dependencies per file. "
        "No single file currently dominates inbound dependency pressure."
    )


def generate_architecture_explanation(project_path):
    analysis = analyze_project_architecture(project_path)
    subsystems = build_subsystem_explanations(analysis)
    coupling = explain_coupling(analysis)

    return {
        "project_path": project_path,
        "architecture_summary": summarize_architecture(analysis),
        "core_patterns": detect_core_patterns(analysis),
        "key_subsystems": subsystems,
        "subsystem_stories": {
            item["subsystem"]: item["story"]
            for item in subsystems
        },
        "coupling_explanation": coupling,
        "dependency_narrative": build_dependency_narrative(analysis),
        "risk_narrative": build_risk_narrative(analysis, subsystems),
    }


def normalize_file_path(file_path, project_path):
    if not file_path:
        return file_path
    if os.path.isabs(file_path):
        return posix_path(os.path.relpath(file_path, project_path))
    if file_path.startswith(project_path):
        return posix_path(os.path.relpath(file_path, project_path))
    return file_path


def explain_path(file_path, project_path=None):
    project_path = project_path or os.getcwd()
    analysis = analyze_project_architecture(project_path)
    target = normalize_file_path(file_path, project_path)
    resolved_graph = analysis.get("resolved_graph", {})
    inbound = build_inbound_map(resolved_graph)
    cycle_files = files_in_cycles(analysis.get("cycles", []))
    hotspot_files = {item.get("file") for item in analysis.get("hotspot_files", [])}
    file_risks = {
        item.get("file"): item
        for item in analysis.get("file_risk_ranking", [])
    }

    if target not in analysis.get("dependency_graph", {}):
        return {
            "file": target,
            "role": "unknown",
            "dependency_impact": "This file was not found in the analyzed dependency graph.",
            "depends_on": [],
            "depended_on_by": [],
            "risk_contribution": "unknown",
            "recommended_attention_level": "low",
        }

    depends_on = sorted(resolved_graph.get(target, []))
    depended_on_by = sorted(inbound.get(target, []))
    layer = analysis["dependency_graph"].get(target, {}).get("layer", "unknown")
    subsystem = subsystem_name(target)
    risk = file_risks.get(target, {})
    score = risk.get("risk_score", len(depended_on_by) * 12 + len(depends_on) * 4)
    is_cycle_file = target in cycle_files
    is_hotspot = target in hotspot_files

    reasons = []
    if is_cycle_file:
        reasons.append("it participates in a dependency cycle")
    if is_hotspot:
        reasons.append("it is a dependency hotspot")
    if depended_on_by:
        reasons.append(f"{len(depended_on_by)} file(s) depend on it")
    if depends_on:
        reasons.append(f"it depends on {len(depends_on)} file(s)")
    if not reasons:
        reasons.append("it has low current dependency pressure")

    return {
        "file": target,
        "role": f"{target} belongs to the {subsystem}/ subsystem and acts within the {layer} layer.",
        "depends_on": depends_on,
        "depended_on_by": depended_on_by,
        "dependency_impact": (
            f"This file matters architecturally because {', '.join(reasons)}."
        ),
        "risk_contribution": risk_level(score),
        "recommended_attention_level": attention_level(score, cycle_participant=is_cycle_file, hotspot=is_hotspot),
    }


def attach_explanation_context_to_decisions(decision_report, explanation):
    subsystem_stories = explanation.get("subsystem_stories", {})
    for decision in decision_report.get("decisions", []):
        affected_files = decision.get("affected_files", [])
        subsystems = sorted({subsystem_name(file_path) for file_path in affected_files})
        stories = [subsystem_stories[subsystem] for subsystem in subsystems if subsystem in subsystem_stories]
        decision["explanation_context"] = {
            "subsystems": subsystems,
            "why_it_matters": stories[0] if stories else explanation.get("risk_narrative", ""),
        }
    return decision_report
