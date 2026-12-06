from collections import defaultdict

from adre.analyzers.findings import findings_to_issues, generate_findings
from adre.analyzers.inference import infer_architecture_model
from adre.core.baseline import architecture_type_from_baseline, build_architecture_baseline
from adre.core.config import ANALYZER_VERSION, PROJECT_ROOT, SEVERITY_WEIGHTS, SKIP_DIRS
from adre.core.incremental import finalize_incremental_index
from adre.core.layers import get_layer, refine_relationship_clusters
from adre.core.prioritization import build_file_risk_ranking, rank_architecture_issues
from adre.core.refactor_intelligence import generate_refactor_recommendations
from adre.core.scope import build_analysis_scope
from adre.graph.dependencies import (
    build_graph,
    build_project_index,
    detect_cycle_groups,
    detect_cycles,
    detect_indirect_dependencies,
    dependency_graph_edges,
    find_hotspot_files,
)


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


def _subgraph(resolved_graph, analyzed_files):
    analyzed = set(analyzed_files)
    return {
        file_path: set(target for target in targets if target in analyzed)
        for file_path, targets in resolved_graph.items()
        if file_path in analyzed
    }


def analyze_project_architecture(
    project_root=PROJECT_ROOT,
    selected_paths=None,
    expand_related=True,
    persist_cache=True,
    reuse_cache=True,
):
    dependency_graph, index_meta = build_project_index(
        project_root,
        persist_cache=persist_cache,
        reuse_cache=reuse_cache,
    )
    full_resolved = build_graph(dependency_graph)
    refine_relationship_clusters(dependency_graph, full_resolved)
    incremental = finalize_incremental_index(
        project_root,
        dependency_graph,
        full_resolved,
        index_meta.get("incremental") or {},
        persist_cache=persist_cache and index_meta.get("persist_cache", True),
    )
    inferred = infer_architecture_model(dependency_graph, full_resolved)
    scope = build_analysis_scope(
        project_root,
        dependency_graph,
        full_resolved,
        selected_paths=selected_paths,
        expand_related=expand_related,
        truncated=index_meta.get("truncated", False),
        unsupported_files=index_meta.get("unsupported_files", 0),
    )
    scope["excluded_directories"] = sorted(SKIP_DIRS)
    scope["incremental"] = incremental
    scope["max_files"] = index_meta.get("max_files")
    scope["total_source_files"] = index_meta.get("total_files", scope.get("indexed_file_count", 0))
    scope["skipped_files"] = index_meta.get("skipped_files", 0)

    analyzed_files = scope["analyzed_files"]
    analyzed_graph = {path: dependency_graph[path] for path in analyzed_files if path in dependency_graph}
    resolved_graph = _subgraph(full_resolved, analyzed_files)
    # Cycles only count imports that execute at module load time.
    runtime_graph = _subgraph(build_graph(dependency_graph, runtime_only=True), analyzed_files)
    cycle_groups = detect_cycle_groups(runtime_graph)
    cycles = detect_cycles(runtime_graph)
    current_architecture = build_architecture_baseline(
        project_root,
        scope,
        analyzed_graph,
        resolved_graph,
        inferred=inferred,
        cycles=cycles,
        cycle_groups=cycle_groups,
        runtime_graph=runtime_graph,
    )
    inferred["enough_structure"] = current_architecture.get("enough_structure", False)
    inferred["established_pattern"] = current_architecture.get("summary_path") or ""
    inferred["confidence"] = current_architecture.get("confidence") or 0
    architecture_type = architecture_type_from_baseline(current_architecture)
    detected_layers = [
        layer["name"]
        for layer in current_architecture.get("layers") or []
        if layer.get("role") != "unknown"
    ]
    indirect_dependencies = detect_indirect_dependencies(resolved_graph)
    hotspot_files = find_hotspot_files(resolved_graph)
    for hotspot in hotspot_files:
        hotspot["layer"] = analyzed_graph.get(hotspot["file"], {}).get(
            "layer",
            get_layer(hotspot["file"]),
        )

    findings = generate_findings(
        analyzed_graph,
        resolved_graph,
        inferred,
        cycles,
        analyzed_files=analyzed_files,
        baseline=current_architecture,
    )
    issues = findings_to_issues(findings)
    severity_counts = count_severities(issues)
    risk_scores = calculate_risk_scores(issues, cycles, indirect_dependencies, hotspot_files, analyzed_graph)
    architecture_confidence = float(current_architecture.get("confidence") or 0)
    penalty = confidence_penalty(architecture_confidence)
    base_score = calculate_weighted_architecture_score(risk_scores)
    score = max(0, base_score - penalty)
    analysis = {
        "project_root": project_root,
        "scope": scope,
        "incremental": incremental,
        "architecture_type": architecture_type,
        "architecture_confidence": architecture_confidence,
        "detected_layers": detected_layers,
        "inferred_architecture": inferred,
        "architecture": current_architecture,
        "established_pattern": current_architecture.get("summary_path") or "",
        "architecture_rules": {
            "architecture_type": architecture_type,
            "layer_rules": {
                item["source"]: [item["target"]]
                for item in current_architecture.get("directions") or []
                if item.get("established")
            },
        },
        "low_confidence": architecture_confidence < 0.6,
        "confidence_penalty": penalty,
        "dependency_graph": analyzed_graph,
        "full_dependency_graph": dependency_graph,
        "resolved_graph": {file: sorted(targets) for file, targets in resolved_graph.items()},
        "findings": findings,
        "issues": issues,
        "cycles": cycles,
        "cycle_groups": cycle_groups,
        "runtime_graph": {file: sorted(targets) for file, targets in runtime_graph.items()},
        "indirect_dependencies": indirect_dependencies,
        "hotspot_files": hotspot_files,
        "score": score,
        "base_score": base_score,
        "risk_scores": risk_scores,
        "legacy_score": calculate_architecture_score(issues, cycles, indirect_dependencies),
        "severity_counts": severity_counts,
        "analyzer_version": ANALYZER_VERSION,
    }
    analysis["priority_issues"] = rank_architecture_issues(analysis)
    analysis["file_risk_ranking"] = build_file_risk_ranking(analysis)
    analysis["refactor_recommendations"] = generate_refactor_recommendations(analysis)
    return analysis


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
