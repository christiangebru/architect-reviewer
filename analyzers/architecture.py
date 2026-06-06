from collections import defaultdict

from rules import RULES
from core.adaptive import detect_project_architecture_type, generate_rules_from_architecture
from core.config import PROJECT_ROOT, SEVERITY_WEIGHTS
from graph.dependencies import (
    build_dependency_graph,
    build_graph,
    build_module_index,
    detect_cycles,
    detect_indirect_dependencies,
    dependency_graph_edges,
    find_hotspot_files,
    get_layer,
    resolve_import_to_file,
)


def get_imported_layer(import_name, rules=None):
    active_rules = rules or RULES
    for layer_name in active_rules.get("layer_rules", {}):
        if layer_name in import_name.split(".") or f"{layer_name}." in import_name:
            return layer_name
    for layer_name, aliases in active_rules.get("layer_aliases", {}).items():
        if set(import_name.split(".")) & set(aliases):
            return layer_name

    return None


def rank_severity(source_layer, imported_layer, rules=None, has_cycle=False, is_hotspot=False):
    if has_cycle:
        return "critical"
    active_rules = rules or RULES
    allowed_layers = active_rules.get("layer_rules", {}).get(source_layer, [])
    if imported_layer and imported_layer not in allowed_layers:
        if not allowed_layers:
            return "critical"
        if source_layer == "root" or imported_layer == "root":
            return "medium"
        return "high"
    if source_layer == "models" and imported_layer:
        return "critical"
    if source_layer == "routes" and imported_layer == "models":
        return "high"
    if source_layer == "services" and imported_layer in {"routes", "services"}:
        return "high"
    if source_layer == "root" and imported_layer in {"routes", "services", "models"}:
        return "medium"
    if is_hotspot:
        return "medium"
    return "low"


def analyze_issue(file, imp, layer, imported_layer=None, issue_type="layer_violation", has_cycle=False, rules=None):
    imported_layer = imported_layer or get_imported_layer(imp, rules=rules) or "unknown"
    severity = rank_severity(layer, imported_layer, rules=rules, has_cycle=has_cycle)
    explanations = {
        "critical": (
            f"{file} is in the {layer} layer but imports {imp} from the {imported_layer} layer. "
            "This breaks a core architectural boundary and can make lower-level code depend on higher-level application behavior."
        ),
        "high": (
            f"{file} imports {imp}, which crosses from {layer} into {imported_layer} outside the allowed dependency direction. "
            "This creates tight coupling and makes future changes harder to isolate."
        ),
        "medium": f"{file} depends on {imp}. The dependency is outside the preferred layer rules and may increase coupling over time.",
        "low": f"{file} imports {imp} in a way that should be reviewed for consistency with the project's layering rules.",
    }
    fixes = {
        "critical": (
            "Invert the dependency immediately: move shared data contracts into models or a neutral module, "
            "move orchestration into services, and remove imports from lower layers to higher layers."
        ),
        "high": (
            "Route this dependency through the allowed layer. Keep route handlers thin, move business logic into services, "
            "and expose model access through service functions instead of importing across layers directly."
        ),
        "medium": "Introduce a small service or shared utility boundary for this behavior, then update the caller to depend on that boundary.",
        "low": "Confirm the dependency is intentional. If it is shared behavior, place it in an explicit shared module with a narrow API.",
    }
    return {
        "file": file,
        "layer": layer,
        "imported": imp,
        "imported_layer": imported_layer,
        "issue_type": issue_type,
        "severity": severity,
        "explanation": explanations[severity],
        "fix": fixes[severity]
    }


def find_layer_violations(dependency_graph, rules=None):
    active_rules = rules or RULES
    issues = []
    module_index = build_module_index(dependency_graph)
    for rel_path, data in dependency_graph.items():
        layer = data["layer"]
        allowed_layers = active_rules.get("layer_rules", {}).get(layer, [])
        for imp in data["imports"]:
            resolved_file = resolve_import_to_file(imp, module_index)
            imported_layer = None
            imported_display = imp
            if resolved_file:
                imported_layer = dependency_graph.get(resolved_file, {}).get("layer")
                imported_display = resolved_file
            else:
                imported_layer = get_imported_layer(imp, rules=active_rules)
            if imported_layer and imported_layer not in allowed_layers:
                issues.append(analyze_issue(rel_path, imported_display, layer, imported_layer, rules=active_rules))
    return issues


def count_severities(issues):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for issue in issues:
        counts[issue["severity"]] = counts.get(issue["severity"], 0) + 1
    return counts


def calculate_risk_scores(issues, cycles, indirect_dependencies, hotspot_files, dependency_graph):
    file_count = max(1, len(dependency_graph))
    edge_count = sum(len(data.get("imports", [])) for data in dependency_graph.values())
    severity_counts = count_severities(issues)
    coupling_risk_score = min(100, int((edge_count / file_count) * 15) + min(len(indirect_dependencies) * 4, 40))
    cycle_risk_score = min(100, len(cycles) * 35)
    layer_violation_score = min(
        100,
        severity_counts["critical"] * 30
        + severity_counts["high"] * 20
        + severity_counts["medium"] * 10
        + severity_counts["low"] * 4
    )
    hotspot_pressure_score = min(100, sum(item.get("dependency_count", 0) for item in hotspot_files) * 8)
    weighted_risk_score = int(
        coupling_risk_score * 0.25
        + cycle_risk_score * 0.30
        + layer_violation_score * 0.30
        + hotspot_pressure_score * 0.15
    )
    return {
        "coupling_risk_score": coupling_risk_score,
        "cycle_risk_score": cycle_risk_score,
        "layer_violation_score": layer_violation_score,
        "hotspot_pressure_score": hotspot_pressure_score,
        "weighted_risk_score": weighted_risk_score
    }


def calculate_architecture_score(issues, cycles, indirect_dependencies):
    legacy_score = 100
    for issue in issues:
        legacy_score -= SEVERITY_WEIGHTS.get(issue["severity"], 5)
    legacy_score -= len(cycles) * 20
    legacy_score -= min(len(indirect_dependencies), 10) * 2
    return max(0, legacy_score)


def calculate_weighted_architecture_score(risk_scores):
    return max(0, 100 - risk_scores["weighted_risk_score"])


def confidence_penalty(confidence):
    if confidence >= 0.6:
        return 0
    if confidence >= 0.45:
        return 10
    if confidence >= 0.3:
        return 20
    return 30


def analyze_project_architecture(project_root=PROJECT_ROOT):
    architecture_detection = detect_project_architecture_type(project_root)
    dynamic_rules = generate_rules_from_architecture(architecture_detection)
    dependency_graph = build_dependency_graph(project_root, rules=dynamic_rules)
    graph = build_graph(dependency_graph)
    cycles = detect_cycles(graph)
    indirect_dependencies = detect_indirect_dependencies(graph)
    hotspot_files = find_hotspot_files(graph)
    for hotspot in hotspot_files:
        hotspot["layer"] = dependency_graph.get(
            hotspot["file"], {}
        ).get("layer", get_layer(hotspot["file"], rules=dynamic_rules))
    issues = find_layer_violations(dependency_graph, rules=dynamic_rules)

    for cycle in cycles:
        if not cycle:
            continue
        cycle_file = cycle[0]
        cycle_layer = dependency_graph.get(cycle_file, {}).get("layer", get_layer(cycle_file, rules=dynamic_rules))
        issues.append({
            "file": cycle_file,
            "layer": cycle_layer,
            "imported": " -> ".join(cycle[1:]),
            "imported_layer": "multiple",
            "issue_type": "cycle",
            "severity": "critical",
            "explanation": (
                f"{' -> '.join(cycle)} forms a circular dependency. Circular imports make module initialization fragile "
                "and usually indicate that responsibilities are not clearly separated."
            ),
            "fix": (
                "Break the cycle by extracting shared contracts or helper behavior into a lower-level module, "
                "then make both sides depend on that module instead of each other."
            )
        })

    severity_counts = count_severities(issues)
    risk_scores = calculate_risk_scores(issues, cycles, indirect_dependencies, hotspot_files, dependency_graph)
    base_score = calculate_weighted_architecture_score(risk_scores)
    architecture_confidence = architecture_detection["confidence"]
    penalty = confidence_penalty(architecture_confidence)
    score = max(0, base_score - penalty)
    return {
        "project_root": project_root,
        "architecture_type": architecture_detection["architecture_type"],
        "architecture_confidence": architecture_confidence,
        "detected_layers": architecture_detection["detected_layers"],
        "architecture_detection": architecture_detection,
        "architecture_rules": dynamic_rules,
        "low_confidence": architecture_confidence < 0.6,
        "confidence_penalty": penalty,
        "dependency_graph": dependency_graph,
        "resolved_graph": {file: sorted(targets) for file, targets in graph.items()},
        "issues": issues,
        "cycles": cycles,
        "indirect_dependencies": indirect_dependencies,
        "hotspot_files": hotspot_files,
        "score": score,
        "base_score": base_score,
        "risk_scores": risk_scores,
        "legacy_score": calculate_architecture_score(issues, cycles, indirect_dependencies),
        "severity_counts": severity_counts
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


def format_dependency_edges(edges):
    return [{"source": source, "target": target} for source, target in sorted(edges)]


def count_inbound_dependencies(dependency_graph):
    inbound_counts = defaultdict(int)
    for source, target in dependency_graph_edges(dependency_graph):
        inbound_counts[target] += 1
    return inbound_counts


def count_outbound_dependencies(dependency_graph):
    outbound_counts = defaultdict(int)
    for source, target in dependency_graph_edges(dependency_graph):
        outbound_counts[source] += 1
    return outbound_counts


def calculate_dependency_growth_per_file(before_graph, after_graph):
    before_inbound = count_inbound_dependencies(before_graph)
    after_inbound = count_inbound_dependencies(after_graph)
    before_outbound = count_outbound_dependencies(before_graph)
    after_outbound = count_outbound_dependencies(after_graph)
    files = sorted(set(before_graph.keys()) | set(after_graph.keys()) | set(before_inbound.keys()) | set(after_inbound.keys()))
    growth = []
    for file in files:
        inbound_delta = after_inbound.get(file, 0) - before_inbound.get(file, 0)
        outbound_delta = after_outbound.get(file, 0) - before_outbound.get(file, 0)
        if inbound_delta == 0 and outbound_delta == 0:
            continue
        growth.append({
            "file": file,
            "inbound_dependency_delta": inbound_delta,
            "outbound_dependency_delta": outbound_delta,
            "net_dependency_delta": inbound_delta + outbound_delta
        })
    return sorted(growth, key=lambda item: (-abs(item["net_dependency_delta"]), item["file"]))
