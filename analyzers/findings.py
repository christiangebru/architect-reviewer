from collections import defaultdict

from core.layers import PERSISTENCE_IMPORTS


def generate_findings(
    dependency_graph,
    resolved_graph,
    inferred,
    cycles,
    analyzed_files=None,
    baseline=None,
):
    analyzed = set(analyzed_files or dependency_graph.keys())
    findings = []
    findings.extend(_cycle_findings(cycles, inferred, analyzed, baseline=baseline))
    if baseline is not None and not baseline.get("enough_structure"):
        return _dedupe_findings(findings)
    findings.extend(_skip_findings(dependency_graph, resolved_graph, inferred, analyzed, baseline))
    findings.extend(_direction_findings(dependency_graph, resolved_graph, inferred, analyzed, baseline))
    findings.extend(_repository_bypass_findings(dependency_graph, inferred, analyzed, baseline=baseline))
    if baseline is None or any(pattern.get("name") == "service_layer" for pattern in baseline.get("patterns") or []):
        findings.extend(_business_logic_findings(dependency_graph, inferred, analyzed))
    return _dedupe_findings(findings)


def findings_to_issues(findings):
    issues = []
    for finding in findings:
        imported = finding.get("imported") or ""
        if not imported and finding.get("evidence"):
            imported = finding["evidence"][0]
        issues.append({
            "file": finding.get("file"),
            "layer": finding.get("layer"),
            "imported": imported,
            "imported_layer": finding.get("imported_layer") or "unknown",
            "issue_type": finding.get("issue_type"),
            "severity": finding.get("severity"),
            "explanation": finding.get("problem"),
            "fix": finding.get("fix"),
            "kind": finding.get("kind"),
            "confidence": finding.get("confidence"),
            "title": finding.get("title"),
            "problem": finding.get("problem"),
            "evidence": finding.get("evidence"),
            "established_pattern": finding.get("established_pattern"),
            "changed": finding.get("changed"),
            "established": finding.get("established") or finding.get("established_pattern"),
            "reason": finding.get("reason") or finding.get("why_it_matters"),
            "affected_files": finding.get("affected_files"),
            "why_it_matters": finding.get("why_it_matters"),
            "line": finding.get("line"),
        })
    return issues


def relationship_confidence(peer_followed, peer_total, established=True, proven_edge=True):
    if not established or not proven_edge:
        return 0.62
    if peer_total <= 0:
        return 0.84
    ratio = peer_followed / float(peer_total)
    return round(min(0.97, 0.80 + 0.17 * ratio), 2)


def peer_follow_counts(inferred, resolved_graph, source_cluster, expected_cluster, source_file):
    peers = inferred.get("files_by_cluster", {}).get(source_cluster) or []
    followed = 0
    considered = 0
    for peer in peers:
        if peer == source_file:
            continue
        targets = resolved_graph.get(peer) or set()
        if not targets:
            continue
        dest = {(inferred.get("file_layers", {}).get(target) or {}).get("cluster") for target in targets}
        dest.discard(None)
        if not dest:
            continue
        considered += 1
        if expected_cluster in dest:
            followed += 1
    return followed, considered


def _cycle_components(cycles, inferred):
    parent = {}

    def find(node):
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(left, right):
        parent[find(left)] = find(right)

    valid_cycles = []
    for cycle in cycles:
        files = []
        for file_path in cycle:
            if file_path in inferred.get("file_layers", {}) and file_path not in files:
                files.append(file_path)
        if len(files) < 2:
            continue
        valid_cycles.append(files)
        for source, target in zip(files, files[1:] + files[:1]):
            union(source, target)

    grouped = defaultdict(list)
    members = defaultdict(list)
    for files in valid_cycles:
        grouped[find(files[0])].append(files)
        for file_path in files:
            if file_path not in members[find(files[0])]:
                members[find(files[0])].append(file_path)
    return grouped, members


def _cycle_findings(cycles, inferred, analyzed, baseline=None):
    findings = []
    grouped, members = _cycle_components(cycles, inferred)
    for key, group in grouped.items():
        unique_files = [file_path for file_path in members[key] if not analyzed or file_path in analyzed]
        if len(unique_files) < 2:
            continue
        shortest = min(group, key=len)
        path = " -> ".join(shortest + [shortest[0]])
        start = unique_files[0]
        extra = ""
        if len(unique_files) > len(shortest):
            extra = " {0} modules are involved in the same strongly connected component.".format(len(unique_files))
        findings.append(_finding(
            issue_type="cycle",
            kind="deterministic",
            severity="critical",
            confidence=1.0,
            file=start,
            layer=(inferred["file_layers"].get(start) or {}).get("cluster", "unknown"),
            imported=path,
            imported_layer="multiple",
            title="Circular dependency detected",
            changed=path,
            established="acyclic module dependencies",
            reason="These modules import each other, which is a proven graph fact." + extra,
            problem="{0} forms a circular dependency.".format(path),
            evidence=[path, "{0} module(s) in this component.".format(len(unique_files))],
            established_pattern=(baseline or {}).get("summary_path") or inferred.get("established_pattern") or "acyclic module dependencies",
            affected_files=unique_files,
            why_it_matters=(
                "Circular imports make module initialization fragile and usually mean "
                "responsibilities are flowing in both directions."
            ),
            fix=(
                "Extract the shared contract or helper into a lower-level module, "
                "then make both sides depend on that module instead of each other."
            ),
            line=None,
        ))
    return findings


def _skip_findings(dependency_graph, resolved_graph, inferred, analyzed, baseline):
    findings = []
    skip_paths = (baseline or {}).get("skip_paths") or []
    if not skip_paths:
        return findings
    summary = (baseline or {}).get("summary_path") or inferred.get("established_pattern") or ""
    for source, targets in resolved_graph.items():
        if source not in analyzed:
            continue
        source_meta = inferred["file_layers"].get(source) or dependency_graph.get(source) or {}
        source_cluster = source_meta.get("cluster") or "unknown"
        for target in sorted(targets):
            target_meta = inferred["file_layers"].get(target) or dependency_graph.get(target) or {}
            target_cluster = target_meta.get("cluster") or "unknown"
            for path in skip_paths:
                if source_cluster != path["source"] or target_cluster != path["target"]:
                    continue
                followed, considered = peer_follow_counts(
                    inferred, resolved_graph, source_cluster, path.get("intermediate"), source
                )
                evidence = [
                    "{0} -> {1}".format(source, target),
                    "Established path: {0}".format(path["path"]),
                ]
                if considered:
                    evidence.append(
                        "{0} of {1} other {2} module(s) depend on {3}.".format(
                            followed, considered, source_cluster, path.get("intermediate")
                        )
                    )
                findings.append(_finding(
                    issue_type="layer_skip",
                    kind="deterministic",
                    severity="high",
                    confidence=relationship_confidence(followed, considered),
                    file=source,
                    layer=source_cluster,
                    imported=target,
                    imported_layer=target_cluster,
                    title="Observed architecture inconsistency",
                    changed="{0} -> {1}".format(source, target),
                    established=path["path"] or summary,
                    reason="{0} skips the established path {1}.".format(source, path["path"]),
                    problem=(
                        "{0} in {1} depends on {2} in {3}, skipping {4}."
                        .format(source, source_cluster, target, target_cluster, path["path"])
                    ),
                    evidence=evidence,
                    established_pattern=path["path"] or summary,
                    affected_files=[source, target],
                    why_it_matters=(
                        "This repository already demonstrates {0}. The direct edge bypasses that boundary."
                        .format(path["path"])
                    ),
                    fix="Call the intermediate {0} module instead of depending on {1} directly.".format(
                        path["intermediate"], target_cluster
                    ),
                    line=_import_line_for_file(dependency_graph.get(source), target),
                ))
    return findings


def _direction_findings(dependency_graph, resolved_graph, inferred, analyzed, baseline):
    findings = []
    forward = [
        item for item in (baseline or {}).get("directions") or []
        if item.get("source_role") == "presentation" and item.get("target_role") == "application"
    ]
    if not forward:
        return findings
    reverse_pairs = {(item["target"], item["source"]) for item in forward}
    summary = (baseline or {}).get("summary_path") or inferred.get("established_pattern") or ""
    for source, targets in resolved_graph.items():
        if source not in analyzed:
            continue
        source_meta = inferred["file_layers"].get(source) or dependency_graph.get(source) or {}
        source_cluster = source_meta.get("cluster") or "unknown"
        for target in sorted(targets):
            target_meta = inferred["file_layers"].get(target) or dependency_graph.get(target) or {}
            target_cluster = target_meta.get("cluster") or "unknown"
            if (source_cluster, target_cluster) not in reverse_pairs:
                continue
            findings.append(_finding(
                issue_type="layer_violation",
                kind="deterministic",
                severity="high",
                confidence=0.92,
                file=source,
                layer=source_cluster,
                imported=target,
                imported_layer=target_cluster,
                title="Dependency direction violation",
                changed="{0} -> {1}".format(source, target),
                established="{0} -> {1}".format(target_cluster, source_cluster),
                reason="This import reverses the observed {0} -> {1} direction.".format(target_cluster, source_cluster),
                problem=(
                    "{0} ({1}) imports {2} ({3}), reversing established {3} -> {1}."
                    .format(source, source_cluster, target, target_cluster)
                ),
                evidence=["{0} -> {1}".format(source, target)],
                established_pattern="{0} -> {1}".format(target_cluster, source_cluster),
                affected_files=[source, target],
                why_it_matters="Lower layers depending on higher layers make the boundary bidirectional and fragile.",
                fix="Remove the import of presentation/UI modules from the lower layer. Move shared contracts down, not up.",
                line=_import_line_for_file(dependency_graph.get(source), target),
            ))
    return findings


def _repository_bypass_findings(dependency_graph, inferred, analyzed, baseline=None):
    findings = []
    repository_established = True
    if baseline is not None:
        repository_established = any(
            pattern.get("name") == "repository_pattern"
            for pattern in baseline.get("patterns") or []
        )
        data_files = []
        for layer in baseline.get("layers") or []:
            if layer.get("role") == "data":
                data_files.extend(layer.get("files") or [])
        established = baseline.get("summary_path") or inferred.get("established_pattern") or ""
    else:
        data_files = inferred.get("files_by_role", {}).get("data") or []
        established = inferred.get("established_pattern") or ""
    if not repository_established or not data_files:
        return findings

    data_uses_db = [path for path in data_files if _db_imports(dependency_graph.get(path) or {})]
    if not data_uses_db:
        return findings

    peers_without_db = 0
    peers_considered = 0
    for peer, peer_record in dependency_graph.items():
        peer_role = peer_record.get("role") or "unknown"
        if peer_role not in {"presentation", "application"}:
            continue
        peers_considered += 1
        if not _db_imports(peer_record):
            peers_without_db += 1

    for file_path in analyzed:
        record = dependency_graph.get(file_path) or {}
        role = record.get("role") or "unknown"
        if role in {"data", "unknown"}:
            continue
        if role not in {"presentation", "application"}:
            continue
        db_hits = _db_imports(record)
        if not db_hits:
            continue
        followed = peers_without_db
        considered = max(0, peers_considered - 1)
        if considered >= 2 and followed / float(considered) <= 0.5:
            continue
        evidence = ["{0} -> {1}".format(file_path, db_hits[0]["module"])]
        if data_uses_db:
            evidence.append("Database access is contained in: {0}.".format(", ".join(data_uses_db[:5])))
        if considered:
            evidence.append(
                "{0} of {1} other presentation/application module(s) do not import a database driver.".format(
                    followed, considered
                )
            )
        findings.append(_finding(
            issue_type="repository_bypass",
            kind="deterministic",
            severity="high",
            confidence=relationship_confidence(followed, considered),
            file=file_path,
            layer=record.get("cluster") or role,
            imported=db_hits[0]["module"],
            imported_layer="database",
            title="Observed architecture inconsistency",
            changed="{0} -> {1}".format(file_path, db_hits[0]["module"]),
            established=established,
            reason="{0} reaches persistence directly instead of through the observed data boundary.".format(file_path),
            problem="Direct database access was introduced in {0}.".format(file_path),
            evidence=evidence,
            established_pattern=established,
            affected_files=[file_path] + data_files[:5],
            why_it_matters=(
                "This repository already routes persistence through a data/repository boundary. "
                "Bypassing it makes data access harder to keep consistent."
            ),
            fix="Move database access into the existing repository/data module and call that module from {0}.".format(record.get("cluster") or file_path),
            line=db_hits[0].get("line"),
        ))
    return findings


def _business_logic_findings(dependency_graph, inferred, analyzed):
    findings = []
    for file_path in analyzed:
        record = dependency_graph.get(file_path) or {}
        if record.get("role") != "presentation":
            continue
        heavy = [
            symbol for symbol in record.get("symbols") or []
            if symbol.get("kind") == "function" and (symbol.get("loc", 0) >= 50 or symbol.get("complexity", 0) >= 8)
        ]
        if not heavy:
            continue
        symbol = heavy[0]
        findings.append(_finding(
            issue_type="misplaced_logic",
            kind="probabilistic",
            severity="medium",
            confidence=0.58,
            file=file_path,
            layer=record.get("cluster") or "presentation",
            imported=symbol.get("name"),
            imported_layer="application",
            title="Possible business logic in a presentation layer",
            changed="{0}:{1} {2}()".format(file_path, symbol.get("line"), symbol.get("name")),
            established=inferred.get("established_pattern") or "presentation -> application",
            reason="A large branching function in a presentation module is inconsistent with the observed thin-adapter pattern.",
            problem=(
                "This appears inconsistent with thin controllers/handlers: {0} in {1} is {2} lines with complexity {3}."
                .format(symbol.get("name"), file_path, symbol.get("loc"), symbol.get("complexity"))
            ),
            evidence=["{0}:{1} {2}()".format(file_path, symbol.get("line"), symbol.get("name"))],
            established_pattern=inferred.get("established_pattern") or "presentation -> application",
            affected_files=[file_path],
            why_it_matters=(
                "Large branching logic in controllers or UI-facing modules often means business rules "
                "will be duplicated and harder to test than in an application/service layer."
            ),
            fix="Move orchestration and business rules into a service/use-case module and keep this file as a thin adapter.",
            line=symbol.get("line"),
        ))
    return findings


def _db_imports(record):
    hits = []
    for detail in record.get("import_details") or []:
        module = (detail.get("module") or "").strip()
        if not module:
            continue
        root = module.split("/")[0].split(".")[0]
        if module in PERSISTENCE_IMPORTS or root in PERSISTENCE_IMPORTS or module.startswith("django.db"):
            hits.append(detail)
    return hits


def _fix_for(issue_type, source_role, target_role):
    if issue_type == "layer_skip" or (source_role == "presentation" and target_role == "data"):
        return "Call the application/service layer instead of reaching into repositories or the database from presentation code."
    if source_role == "application" and target_role == "presentation":
        return "Remove the import of presentation/UI modules from services. Move shared contracts down, not up."
    return "Restore the expected dependency direction by moving shared behavior behind the allowed layer boundary."


def import_line_for_file(record, target_file):
    if not record:
        return None
    target_name = (target_file or "").replace("\\", "/")
    for detail in record.get("import_details") or []:
        if target_file in (detail.get("resolved") or []):
            return detail.get("line")
    for detail in record.get("import_details") or []:
        module = (detail.get("module") or "").replace("\\", "/")
        if not module:
            continue
        if module in target_name or target_name.endswith(module.replace(".", "/") + ".py") or module.replace(".", "/") in target_name:
            return detail.get("line")
        base = target_name.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        if base and base in module:
            return detail.get("line")
    return None


def _import_line_for_file(record, target_file):
    return import_line_for_file(record, target_file)


def _finding(**kwargs):
    kwargs.setdefault("evidence", [])
    kwargs.setdefault("affected_files", [kwargs.get("file")] if kwargs.get("file") else [])
    kwargs.setdefault("established", kwargs.get("established_pattern") or "")
    kwargs.setdefault("reason", kwargs.get("why_it_matters") or "")
    return kwargs


def _dedupe_findings(findings):
    seen = set()
    unique = []
    for finding in findings:
        key = (
            finding.get("issue_type"),
            finding.get("file"),
            finding.get("imported"),
            finding.get("imported_layer"),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
