import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timezone

from adre.analyzers.findings import import_line_for_file, peer_follow_counts, relationship_confidence
from adre.core.config import (
    ANALYZER_VERSION,
    BASELINE_DIRNAME,
    BASELINE_FILENAME,
    BASELINE_SCHEMA_VERSION,
    SKIP_DIRS,
)
from adre.core.declared import check_declared
from adre.core.incremental import hash_source_file
from adre.graph.dependencies import shortest_cycle_through
from adre.core.layers import GENERIC_CLUSTER_NAMES, persistence_import_hits, role_from_filename, role_for_token


def architecture_type_from_baseline(baseline):
    baseline = baseline or {}
    if not baseline.get("enough_structure"):
        return "insufficient"
    names = {pattern.get("name") for pattern in baseline.get("patterns") or []}
    if "service_layer" in names and "repository_pattern" in names:
        return "layered"
    if "repository_pattern" in names:
        return "repository"
    if "service_layer" in names:
        return "service_layer"
    if baseline.get("summary_path"):
        return "layered"
    return "observed"


def _drift_item(**kwargs):
    changed = kwargs.get("changed") or ""
    established = kwargs.get("established") or kwargs.get("established_pattern") or ""
    reason = kwargs.get("reason") or kwargs.get("why_it_matters") or ""
    kwargs.setdefault("title", "Architectural drift")
    kwargs["changed"] = changed
    kwargs["established"] = established
    kwargs["established_pattern"] = kwargs.get("established_pattern") or established
    kwargs["reason"] = reason
    if not kwargs.get("problem") and changed and established:
        kwargs["problem"] = "{0} violates established {1}.".format(changed, established)
    return kwargs


ARCHITECTURAL_ROLES = {"application", "domain", "data"}


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_baseline_path(project_root):
    return os.path.join(os.path.realpath(project_root), BASELINE_DIRNAME, BASELINE_FILENAME)


def evidence_item(signal, detail, classification="inferred"):
    return {
        "signal": signal,
        "detail": detail,
        "classification": classification,
    }


def evidence_lines(items):
    lines = []
    for item in items or []:
        if isinstance(item, dict):
            detail = item.get("detail") or item.get("signal") or ""
            if detail:
                lines.append(detail)
        elif item:
            lines.append(str(item))
    return lines


def _persistence_imports(record):
    return persistence_import_hits(record)


def _file_hash(project_root, rel_path):
    absolute = os.path.join(project_root, rel_path)
    return hash_source_file(absolute, project_root=project_root)


def _cluster_edge_counts(dependency_graph, resolved_graph):
    counts = Counter()
    examples = defaultdict(list)
    for source, targets in resolved_graph.items():
        source_meta = dependency_graph.get(source) or {}
        src_cluster = source_meta.get("cluster") or "root"
        for target in targets:
            target_meta = dependency_graph.get(target) or {}
            dst_cluster = target_meta.get("cluster") or "root"
            if src_cluster == dst_cluster:
                continue
            counts[(src_cluster, dst_cluster)] += 1
            pair = "{0} -> {1}".format(source, target)
            if pair not in examples[(src_cluster, dst_cluster)]:
                examples[(src_cluster, dst_cluster)].append(pair)
    return counts, examples


def _build_layers(dependency_graph, cluster_edges, edge_examples):
    files_by_cluster = defaultdict(list)
    for file_path, record in dependency_graph.items():
        files_by_cluster[record.get("cluster") or "root"].append(file_path)

    layers = []
    for cluster, files in sorted(files_by_cluster.items()):
        role_votes = Counter()
        evidence = []
        directory_role = role_for_token(cluster)
        if directory_role:
            role_votes[directory_role] += 2
            evidence.append(evidence_item(
                "directory_name",
                "{0} file(s) live under a {1}/ directory, which is commonly used as a {2} boundary.".format(
                    len(files), cluster, directory_role
                ),
                "inferred",
            ))

        suffix_hits = 0
        persistence_files = 0
        for file_path in files:
            record = dependency_graph.get(file_path) or {}
            suffix_role = role_from_filename(os.path.basename(file_path))
            if suffix_role:
                suffix_hits += 1
                role_votes[suffix_role] += 1
            if _persistence_imports(record):
                persistence_files += 1
                role_votes["data"] += 1

        split_files = [
            file_path for file_path in files
            if (dependency_graph.get(file_path) or {}).get("relationship_split")
        ]
        if split_files:
            physical = (dependency_graph.get(split_files[0]) or {}).get("physical_cluster") or cluster
            split_role = (dependency_graph.get(split_files[0]) or {}).get("role")
            if split_role:
                role_votes[split_role] += 2
            evidence.append(evidence_item(
                "internal_relationship",
                "{0} file(s) in {1}/ were separated from physical {2}/ because they participate in a proven service/port dependency.".format(
                    len(split_files), cluster, physical
                ),
                "proven",
            ))

        if suffix_hits:
            evidence.append(evidence_item(
                "filename_suffix",
                "{0} file name(s) in {1}/ use a role suffix such as Controller, Service, or Repository.".format(
                    suffix_hits, cluster
                ),
                "inferred",
            ))
        if persistence_files:
            evidence.append(evidence_item(
                "persistence_import",
                "{0} file(s) in {1}/ import a database driver or ORM.".format(persistence_files, cluster),
                "proven",
            ))

        outgoing = []
        incoming = 0
        for (source, target), count in cluster_edges.items():
            if source == cluster:
                outgoing.append((target, count))
            if target == cluster:
                incoming += count
        if outgoing:
            outgoing.sort(key=lambda item: (-item[1], item[0]))
            top_target, top_count = outgoing[0]
            evidence.append(evidence_item(
                "dependency_direction",
                "{0} resolved import(s) leave {1}/ toward {2}/.".format(top_count, cluster, top_target),
                "proven",
            ))

        if role_votes:
            role, vote_score = role_votes.most_common(1)[0]
        else:
            role, vote_score = "unknown", 0

        signal_count = len(evidence)
        if vote_score >= 4 and signal_count >= 2:
            confidence = 0.9
        elif vote_score >= 2 and signal_count >= 2:
            confidence = 0.78
        elif signal_count >= 2:
            confidence = 0.64
        elif signal_count == 1:
            confidence = 0.48
        else:
            confidence = 0.2
            role = "unknown"

        if cluster in GENERIC_CLUSTER_NAMES and not directory_role and suffix_hits == 0:
            role = "unknown"
            confidence = min(confidence, 0.4)
            classification = "insufficient"
        elif role == "unknown":
            classification = "insufficient"
        elif confidence >= 0.85 and any(item["classification"] == "proven" for item in evidence):
            classification = "inferred"
        else:
            classification = "inferred"

        layers.append({
            "name": cluster,
            "role": role,
            "confidence": round(confidence, 2),
            "classification": classification,
            "file_count": len(files),
            "files": sorted(files),
            "evidence": evidence,
        })
    return layers


def _build_directions(cluster_edges, edge_examples, layers, cycles, resolved_graph):
    del cycles, resolved_graph
    role_by_cluster = {layer["name"]: layer["role"] for layer in layers}

    outgoing_totals = Counter()
    architectural_outgoing = Counter()
    for (source, target), count in cluster_edges.items():
        outgoing_totals[source] += count
        if role_by_cluster.get(target, "unknown") in ARCHITECTURAL_ROLES:
            architectural_outgoing[source] += count

    directions = []
    for (source, target), count in sorted(cluster_edges.items(), key=lambda item: (-item[1], item[0])):
        source_role = role_by_cluster.get(source, "unknown")
        target_role = role_by_cluster.get(target, "unknown")
        total = outgoing_totals.get(source) or 1
        share = count / float(total)
        examples = edge_examples.get((source, target), [])[:5]
        if source_role == "presentation" and target_role in {"application", "data"}:
            depth_roles = {"application", "data"}
            depth_total = sum(
                other_count
                for (src, dst), other_count in cluster_edges.items()
                if src == source and role_by_cluster.get(dst, "unknown") in depth_roles
            )
            decision_share = count / float(depth_total or 1)
            competing = [
                other_count
                for (src, dst), other_count in cluster_edges.items()
                if src == source and dst != target
                and role_by_cluster.get(dst, "unknown") in depth_roles
            ]
        elif target_role in ARCHITECTURAL_ROLES and architectural_outgoing.get(source):
            decision_share = count / float(architectural_outgoing[source])
            competing = [
                other_count
                for (src, dst), other_count in cluster_edges.items()
                if src == source and dst != target
                and role_by_cluster.get(dst, "unknown") in ARCHITECTURAL_ROLES
            ]
        else:
            decision_share = share
            competing = [
                other_count
                for (src, dst), other_count in cluster_edges.items()
                if src == source and dst != target
            ]

        # Unknown/generic clusters (src, modules, dto files) must not drown a
        # real role→role plurality such as controller → service.
        established = decision_share > 0.5 or (decision_share >= 0.5 and count >= 1)
        if competing and count < max(competing):
            established = False

        directions.append({
            "source": source,
            "target": target,
            "source_role": source_role,
            "target_role": target_role,
            "count": count,
            "share": round(share, 2),
            "architectural_share": round(decision_share, 2),
            "established": bool(established and count >= 1),
            "classification": "proven",
            "confidence": round(min(0.99, 0.55 + decision_share * 0.4 + min(count, 4) * 0.05), 2),
            "evidence": [
                evidence_item("resolved_import", example, "proven")
                for example in examples
            ],
        })
    return directions


def _observed_skip_paths(directions):
    by_source = defaultdict(list)
    data_counts = Counter()
    for direction in directions:
        by_source[direction["source"]].append(direction)
        if direction.get("target_role") == "data":
            data_counts[direction["source"]] += direction.get("count") or 0

    paths = []
    for first in directions:
        if first["source_role"] == "unknown" or first["target_role"] == "unknown":
            continue
        if not first.get("established"):
            continue
        if first["source_role"] != "presentation":
            continue
        if first["target_role"] not in {"application", "domain"}:
            continue
        # A minority helper (1/10 controllers → services) is not a skip path
        # when most peers already go straight to data.
        if (first.get("count") or 0) < (data_counts.get(first["source"]) or 0):
            continue
        for second in by_source.get(first["target"], []):
            if second["target"] == first["source"]:
                continue
            if not second.get("established"):
                continue
            if second["target_role"] != "data":
                continue
            paths.append({
                "source": first["source"],
                "intermediate": first["target"],
                "target": second["target"],
                "path": "{0} -> {1} -> {2}".format(first["source"], first["target"], second["target"]),
                "classification": "inferred",
            })
    return paths


def _build_patterns(layers, directions, skip_paths, dependency_graph, resolved_graph):
    patterns = []
    role_clusters = defaultdict(list)
    for layer in layers:
        if layer["role"] != "unknown" and layer["confidence"] >= 0.6:
            role_clusters[layer["role"]].append(layer)

    established_presentation_to_application = any(
        direction.get("established")
        and direction.get("source_role") == "presentation"
        and direction.get("target_role") == "application"
        for direction in directions
    )
    if role_clusters.get("presentation") and role_clusters.get("application") and established_presentation_to_application:
        path = " -> ".join(
            layer["name"]
            for role in ("presentation", "application", "domain", "data")
            for layer in role_clusters.get(role, [])[:1]
        )
        evidence = []
        for role in ("presentation", "application"):
            layer = role_clusters[role][0]
            evidence.extend(layer["evidence"][:2])
        for direction in directions:
            if (
                direction.get("established")
                and direction["source_role"] == "presentation"
                and direction["target_role"] == "application"
            ):
                evidence.append(evidence_item(
                    "dependency_direction",
                    "{0} -> {1} is observed {2} time(s).".format(
                        direction["source"], direction["target"], direction["count"]
                    ),
                    "proven",
                ))
                break
        patterns.append({
            "name": "service_layer",
            "classification": "inferred",
            "confidence": round(min(layer["confidence"] for layer in (
                role_clusters["presentation"][0],
                role_clusters["application"][0],
            )), 2),
            "affected_files": role_clusters["presentation"][0]["files"][:8] + role_clusters["application"][0]["files"][:8],
            "summary": path,
            "evidence": evidence[:6],
        })

    named_data_layers = []
    for layer in role_clusters.get("data") or []:
        if role_for_token(layer["name"]) == "data":
            named_data_layers.append(layer)
            continue
        if any(role_from_filename(os.path.basename(path)) == "data" for path in layer.get("files") or []):
            named_data_layers.append(layer)
    data_layers = named_data_layers
    if data_layers:
        data_files = []
        for layer in data_layers:
            data_files.extend(layer["files"])
        dependents = []
        db_files = []
        for file_path in data_files:
            record = dependency_graph.get(file_path) or {}
            if _persistence_imports(record):
                db_files.append(file_path)
            for source, targets in resolved_graph.items():
                if file_path in targets and source not in data_files:
                    dependents.append("{0} -> {1}".format(source, file_path))
        if dependents:
            evidence = [
                evidence_item(
                    "inbound_dependency",
                    "{0} module(s) depend on {1} data/persistence module(s).".format(
                        len(set(item.split(" -> ")[0] for item in dependents)),
                        len(data_files),
                    ),
                    "proven",
                )
            ]
            if db_files:
                evidence.append(evidence_item(
                    "persistence_import",
                    "Database access is contained in: {0}.".format(", ".join(db_files[:5])),
                    "proven",
                ))
            evidence.append(evidence_item(
                "directory_name",
                "Data-layer directories: {0}.".format(", ".join(layer["name"] for layer in data_layers)),
                "inferred",
            ))
            patterns.append({
                "name": "repository_pattern",
                "classification": "inferred",
                "confidence": 0.86 if db_files and len(dependents) >= 1 else 0.7,
                "affected_files": data_files[:12],
                "summary": "{0} used as persistence boundary".format(data_layers[0]["name"]),
                "evidence": evidence,
            })

    if skip_paths:
        patterns.append({
            "name": "layered_dependency_direction",
            "classification": "inferred",
            "confidence": 0.84,
            "affected_files": [],
            "summary": skip_paths[0]["path"],
            "evidence": [
                evidence_item("observed_path", item["path"], "proven")
                for item in skip_paths[:4]
            ],
        })
    return patterns


def _enough_structure(layers, directions, patterns):
    known_layers = [layer for layer in layers if layer["role"] != "unknown" and layer["confidence"] >= 0.6]
    proven_directions = [item for item in directions if item["count"] >= 1]
    if len(known_layers) < 2 or not proven_directions:
        return False
    if any(pattern["name"] in {"service_layer", "repository_pattern", "layered_dependency_direction"} for pattern in patterns):
        return True
    established_role_dirs = [
        item for item in directions
        if item.get("established")
        and item.get("source_role") not in {None, "unknown"}
        and item.get("target_role") not in {None, "unknown"}
        and item.get("source_role") != item.get("target_role")
    ]
    return len(known_layers) >= 3 and len(established_role_dirs) >= 2


def _summary_path(layers, skip_paths, patterns):
    del layers
    if skip_paths:
        return skip_paths[0]["path"]
    for name in ("layered_dependency_direction", "service_layer", "repository_pattern"):
        for pattern in patterns:
            if pattern.get("name") == name and pattern.get("summary"):
                return pattern["summary"]
    return ""


def _persistence_access(dependency_graph):
    access = []
    for file_path, record in sorted(dependency_graph.items()):
        for hit in _persistence_imports(record or {}):
            access.append({
                "file": file_path,
                "module": hit.get("module"),
                "line": hit.get("line"),
                "classification": "proven",
            })
    return access


def _file_entries(project_root, dependency_graph, resolved_graph):
    entries = []
    inbound = Counter()
    for source, targets in resolved_graph.items():
        for target in targets:
            inbound[target] += 1
    for file_path, record in sorted(dependency_graph.items()):
        entries.append({
            "path": file_path,
            "cluster": record.get("cluster") or "root",
            "role": record.get("role") or "unknown",
            "language": record.get("language"),
            "symbols": [symbol.get("name") for symbol in (record.get("symbols") or []) if symbol.get("name")][:12],
            "depends_on": sorted(resolved_graph.get(file_path, [])),
            "depended_on_by_count": inbound.get(file_path, 0),
            "hash": _file_hash(project_root, file_path),
        })
    return entries


def build_architecture_baseline(
    project_root,
    scope,
    dependency_graph,
    resolved_graph,
    inferred=None,
    cycles=None,
    architecture_detection=None,
    cycle_groups=None,
    runtime_graph=None,
):
    del runtime_graph
    inferred = inferred or {}
    cycles = cycles or []
    cycle_groups = _groups_from_cycles(cycles) if cycle_groups is None else [list(group) for group in cycle_groups]
    del architecture_detection
    cluster_edges, edge_examples = _cluster_edge_counts(dependency_graph, resolved_graph)
    layers = _build_layers(dependency_graph, cluster_edges, edge_examples)
    directions = _build_directions(cluster_edges, edge_examples, layers, cycles, resolved_graph)
    skip_paths = _observed_skip_paths(directions)
    skip_hops = {
        (item["source"], item["intermediate"]) for item in skip_paths
    } | {
        (item["intermediate"], item["target"]) for item in skip_paths
    }
    for direction in directions:
        if (direction["source"], direction["target"]) in skip_hops:
            direction["established"] = True
    patterns = _build_patterns(layers, directions, skip_paths, dependency_graph, resolved_graph)
    enough = _enough_structure(layers, directions, patterns)
    known_layers = [layer for layer in layers if layer["role"] != "unknown"]
    if enough and known_layers:
        confidence = round(sum(layer["confidence"] for layer in known_layers) / float(len(known_layers)), 2)
        classification = "inferred"
    elif known_layers:
        confidence = round(min(0.49, sum(layer["confidence"] for layer in known_layers) / float(len(known_layers))), 2)
        classification = "insufficient"
        enough = False
    else:
        confidence = 0.2
        classification = "insufficient"
        enough = False

    scope_payload = dict(scope or {})
    scope_payload.setdefault("excluded_directories", sorted(SKIP_DIRS))

    dependencies = []
    for source, targets in sorted(resolved_graph.items()):
        for target in sorted(targets):
            dependencies.append({
                "source": source,
                "target": target,
                "classification": "proven",
            })

    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "analyzer_version": ANALYZER_VERSION,
        "created_at": utc_now(),
        "project_root": project_root,
        "repository": os.path.basename(os.path.realpath(project_root)),
        "scope": scope_payload,
        "classification": classification,
        "confidence": confidence,
        "enough_structure": enough,
        "summary_path": _summary_path(layers, skip_paths, patterns) if enough else "",
        "architecture_type": architecture_type_from_baseline({
            "enough_structure": enough,
            "patterns": patterns,
            "summary_path": _summary_path(layers, skip_paths, patterns) if enough else "",
        }),
        "layers": layers,
        "directions": directions,
        "skip_paths": skip_paths,
        "patterns": patterns,
        "boundaries": [
            {
                "from": direction["source"],
                "to": direction["target"],
                "established": direction["established"],
            }
            for direction in directions
            if direction["established"]
        ],
        "dependencies": dependencies,
        "persistence_access": _persistence_access(dependency_graph),
        "cycles": cycles,
        "cycle_groups": cycle_groups,
        "files": _file_entries(project_root, dependency_graph, resolved_graph),
        "notes": [] if enough else [
            "Not enough repeated structure to treat this as an established architecture. Findings are limited to proven graph facts such as cycles."
        ],
    }


def save_architecture_baseline(baseline, destination=None):
    project_root = os.path.realpath(baseline.get("project_root") or os.getcwd())
    if destination:
        raw = destination
        path = destination if os.path.isabs(destination) else os.path.join(project_root, destination)
        path = os.path.realpath(path)
        if not os.path.isabs(raw) and path != project_root and not path.startswith(project_root + os.sep):
            raise ValueError("Baseline destination must stay inside the project.")
    else:
        path = default_baseline_path(project_root)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    payload = dict(baseline)
    payload["saved_at"] = utc_now()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
    return path


def validate_architecture_baseline(data, source="baseline"):
    if not isinstance(data, dict) or "layers" not in data or "scope" not in data:
        raise ValueError("{0} is not an architecture baseline.".format(source))
    schema = data.get("schema_version") or 1
    try:
        schema = int(schema)
    except (TypeError, ValueError):
        raise ValueError("{0} has an invalid schema version.".format(source))
    if schema < 1:
        raise ValueError("{0} has an unsupported schema version.".format(source))
    if schema > BASELINE_SCHEMA_VERSION:
        raise ValueError(
            "Baseline schema {0} is newer than analyzer schema {1}.".format(
                schema, BASELINE_SCHEMA_VERSION
            )
        )
    return data


def load_architecture_baseline(path):
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return validate_architecture_baseline(data, source=path)



def resolve_baseline_path(project_root, explicit_path=None):
    if explicit_path:
        if os.path.isabs(explicit_path):
            return os.path.realpath(explicit_path)
        cwd_candidate = os.path.realpath(explicit_path)
        if os.path.isfile(cwd_candidate):
            return cwd_candidate
        return os.path.realpath(os.path.join(project_root, explicit_path))
    return default_baseline_path(project_root)


def _edge_set(baseline):
    return {
        (item["source"], item["target"])
        for item in baseline.get("dependencies") or []
        if item.get("source") and item.get("target")
    }


def _groups_from_cycles(cycles):
    """Merge cycles that share files into cycle groups (for old baselines)."""
    parent = {}

    def find(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for cycle in cycles or []:
        members = [item for item in cycle if item]
        for item in members:
            parent.setdefault(item, item)
        for item in members[1:]:
            root_a, root_b = find(members[0]), find(item)
            if root_a != root_b:
                parent[root_b] = root_a
    groups = defaultdict(set)
    for item in parent:
        groups[find(item)].add(item)
    return [sorted(group) for group in groups.values() if len(group) > 1]


def _cycle_groups(container, renames=None):
    """Cycle groups (strongly connected files) from a baseline or architecture dict."""
    renames = renames or {}
    container = container or {}
    groups = container.get("cycle_groups")
    if groups is None:
        groups = _groups_from_cycles(container.get("cycles"))
    mapped = []
    for group in groups or []:
        members = sorted({renames.get(item, item) for item in group if item})
        if len(members) > 1:
            mapped.append(members)
    return sorted(mapped, key=lambda group: (-len(group), group))


def _analysis_cycle_groups(analysis, renames=None):
    current = analysis.get("architecture") or {}
    if current.get("cycle_groups") is not None or current.get("cycles") is not None:
        return _cycle_groups(current, renames)
    return _cycle_groups(analysis, renames)


def _new_cycle_groups(current_groups, prior_groups, runtime_graph):
    """Current cycle groups that are not contained in a single prior group.

    A group that only lost files, or gained edges among the same files, is not
    new. A group that gained files (or merged two groups) is new, and the
    files that joined are named so the finding points at the change.
    """
    prior_sets = [set(group) for group in prior_groups]
    new_groups = []
    for group in current_groups:
        members = set(group)
        if any(members <= prior for prior in prior_sets):
            continue
        overlap = max(prior_sets, key=lambda prior: (len(members & prior), sorted(prior)), default=set())
        joined = sorted(members - overlap) if members & overlap else sorted(members)
        cycle = None
        if runtime_graph:
            cycle = shortest_cycle_through(runtime_graph, joined[0], members)
        if not cycle:
            cycle = list(group) + [group[0]]
        new_groups.append({
            "members": sorted(members),
            "joined": joined,
            "previous_members": sorted(members & overlap),
            "cycle": cycle,
        })
    return new_groups


def _resolved_cycle_groups(current_groups, prior_groups):
    current_sets = [set(group) for group in current_groups]
    resolved = []
    for group in prior_groups:
        if not any(set(group) <= current for current in current_sets):
            resolved.append(list(group))
    return resolved


def _cycle_drift_item(item, cluster_of=None):
    cycle = item["cycle"]
    path = " -> ".join(cycle)
    joined = item["joined"]
    previous = item["previous_members"]
    if previous:
        reason = "{0} joined a group of {1} file(s) that import each other at load time.".format(
            ", ".join(joined), len(previous)
        )
    else:
        reason = "{0} files now import each other at load time; this cycle did not exist before.".format(
            len(item["members"])
        )
    evidence = [path]
    if len(item["members"]) > len(cycle) - 1:
        evidence.append("Cycle group ({0} files): {1}".format(
            len(item["members"]), ", ".join(item["members"][:12])
        ))
    first = joined[0] if joined else (cycle[0] if cycle else "")
    return _drift_item(
        issue_type="cycle",
        severity="critical",
        kind="deterministic",
        confidence=1.0,
        title="Architectural drift",
        changed=path,
        established="acyclic module dependencies",
        reason=reason,
        problem="{0} is a new circular dependency compared with the baseline.".format(path),
        evidence=evidence,
        established_pattern="acyclic module dependencies",
        affected_files=list(item["members"]),
        why_it_matters="Files in an import cycle cannot be loaded, tested, or changed independently.",
        classification="proven",
        file=first,
        imported=path,
        layer=(cluster_of or {}).get(first, "unknown"),
        imported_layer="multiple",
        cycle_group=list(item["members"]),
        joined_files=list(joined),
    )


def _analysis_edge_set(analysis):
    current = analysis.get("architecture") or {}
    if current.get("dependencies"):
        return _edge_set(current)
    return {
        (source, target)
        for source, targets in (analysis.get("resolved_graph") or {}).items()
        for target in targets
    }


def _persistence_set(items, renames=None):
    renames = renames or {}
    return {
        (renames.get(item.get("file"), item.get("file")), item.get("module"))
        for item in items or []
        if item.get("file") and item.get("module")
    }


def _compare_inferred(baseline, analysis, reference=None, renames=None):
    """Compare the current analysis against the accepted baseline.

    `baseline` supplies the accepted architecture model (layers, directions,
    skip paths, patterns). `reference`, when given, is the analysis of the
    base tree (e.g. the PR base commit): only edges, cycles, and persistence
    imports that are new relative to that tree count as drift. `renames`
    maps reference paths to their current paths so that moving a file does
    not look like a new dependency. Without `reference`, the saved
    baseline's own edges are used.
    """
    renames = dict(renames or {})
    current = analysis.get("architecture") or {}
    baseline_enough = bool(baseline.get("enough_structure"))
    current_edges = _analysis_edge_set(analysis)
    if reference is not None:
        prior_edges_raw = _analysis_edge_set(reference)
        prior_groups = _analysis_cycle_groups(reference, renames)
        prior_persistence = _persistence_set(
            (reference.get("architecture") or {}).get("persistence_access"), renames
        )
        comparison_mode = "base_tree"
    else:
        prior_edges_raw = _edge_set(baseline)
        prior_groups = _cycle_groups(baseline, renames)
        prior_persistence = _persistence_set(baseline.get("persistence_access"), renames)
        comparison_mode = "baseline_snapshot"
    baseline_edges = {
        (renames.get(source, source), renames.get(target, target))
        for source, target in prior_edges_raw
    }
    current_groups = _analysis_cycle_groups(analysis)
    runtime_graph = analysis.get("runtime_graph")
    if runtime_graph is None:
        runtime_graph = analysis.get("resolved_graph") or {}
    added_edges = sorted(current_edges - baseline_edges)
    removed_edges = sorted(baseline_edges - current_edges)
    new_groups = _new_cycle_groups(current_groups, prior_groups, runtime_graph)
    new_cycles = [item["cycle"] for item in new_groups]
    resolved_cycles = _resolved_cycle_groups(current_groups, prior_groups)

    drift = []
    if not baseline_enough:
        for item in new_groups:
            drift.append(_cycle_drift_item(item))
        if drift:
            summary = "{0} new cycle(s); baseline has no established layered architecture.".format(len(drift))
        else:
            summary = "Baseline has no established architecture to drift from."
        return {
            "baseline_enough_structure": False,
            "current_enough_structure": bool(current.get("enough_structure")),
            "added_dependencies": [{"source": source, "target": target} for source, target in added_edges],
            "removed_dependencies": [{"source": source, "target": target} for source, target in removed_edges],
            "new_cycles": new_cycles,
            "new_cycle_groups": new_groups,
            "resolved_cycles": resolved_cycles,
            "drift": drift,
            "summary": summary,
            "baseline_path": baseline.get("project_root"),
            "baseline_summary_path": baseline.get("summary_path") or "",
            "current_summary_path": current.get("summary_path") or analysis.get("established_pattern") or "",
            "comparison_mode": comparison_mode,
        "renamed_files": [{"from": old, "to": new} for old, new in sorted(renames.items())],
        "baseline_analyzer_version": baseline.get("analyzer_version"),
            "current_analyzer_version": ANALYZER_VERSION,
            "analyzer_version_mismatch": bool(
                baseline.get("analyzer_version") and baseline.get("analyzer_version") != ANALYZER_VERSION
            ),
        }

    skip_paths = baseline.get("skip_paths") or []
    cluster_of = {}
    for layer in baseline.get("layers") or []:
        for file_path in layer.get("files") or []:
            cluster_of[file_path] = layer["name"]
    for file_path, record in (analysis.get("dependency_graph") or {}).items():
        cluster_of.setdefault(file_path, record.get("cluster") or "root")

    role_of = {layer["name"]: layer["role"] for layer in baseline.get("layers") or []}
    for file_path, record in (analysis.get("dependency_graph") or {}).items():
        cluster = record.get("cluster") or "root"
        role_of.setdefault(cluster, record.get("role") or "unknown")
    repository_established = any(pattern.get("name") == "repository_pattern" for pattern in baseline.get("patterns") or [])
    data_clusters = {layer["name"] for layer in baseline.get("layers") or [] if layer.get("role") == "data"}
    inferred = analysis.get("inferred_architecture") or {}
    resolved_graph = analysis.get("resolved_graph") or {}
    established_role_pairs = {
        (item.get("source_role"), item.get("target_role"))
        for item in baseline.get("directions") or []
        if item.get("established")
        and item.get("source_role") not in {None, "unknown"}
        and item.get("target_role") not in {None, "unknown"}
    }

    def matching_skip(src_cluster, dst_cluster, source_file=None):
        for path in skip_paths:
            if src_cluster == path["source"] and dst_cluster == path["target"]:
                return path
        if (
            role_of.get(src_cluster) == "presentation"
            and role_of.get(dst_cluster) == "data"
            and skip_paths
            and source_file
        ):
            dest = {
                cluster_of.get(target_file)
                for target_file in (resolved_graph.get(source_file) or [])
            }
            dest.discard(None)
            for path in skip_paths:
                if src_cluster == path["source"] and path.get("intermediate") in dest:
                    return path
        return None

    for source, target in added_edges:
        src_cluster = cluster_of.get(source)
        dst_cluster = cluster_of.get(target)
        path = matching_skip(src_cluster, dst_cluster, source)
        if path:
            followed, considered = peer_follow_counts(
                inferred, resolved_graph, src_cluster, path.get("intermediate"), source
            )
            evidence = ["{0} -> {1}".format(source, target), "Established path: {0}".format(path["path"])]
            if considered:
                evidence.append(
                    "{0} of {1} other {2} module(s) depend on {3}.".format(
                        followed, considered, src_cluster, path.get("intermediate")
                    )
                )
            drift.append(_drift_item(
                issue_type="layer_skip",
                severity="high",
                kind="deterministic",
                confidence=relationship_confidence(followed, considered),
                title="Architectural drift",
                changed="{0} -> {1}".format(source, target),
                established=path["path"],
                reason="{0} bypasses the established repository/layer path {1}.".format(source, path["path"]),
                problem="{0} now depends on {1}, skipping {2}.".format(source, target, path["path"]),
                evidence=evidence,
                established_pattern=path["path"],
                affected_files=[source, target],
                why_it_matters="This change bypasses the established layered dependency direction recorded in the baseline.",
                classification="proven",
                file=source,
                imported=target,
                layer=src_cluster,
                imported_layer=dst_cluster,
                line=import_line_for_file((analysis.get("dependency_graph") or {}).get(source), target),
            ))
        established_forward = [
            item for item in baseline.get("directions") or []
            if item.get("established") and item["source"] == dst_cluster and item["target"] == src_cluster
        ]
        if established_forward:
            drift.append(_drift_item(
                issue_type="layer_violation",
                severity="high",
                kind="deterministic",
                confidence=0.92,
                title="Architectural drift",
                changed="{0} -> {1}".format(source, target),
                established="{0} -> {1}".format(dst_cluster, src_cluster),
                reason="The saved baseline recorded the opposite dependency direction between these layers.",
                problem="{0} now depends on {1}, reversing established {2} -> {3}.".format(
                    source, target, dst_cluster, src_cluster
                ),
                evidence=["{0} -> {1}".format(source, target)],
                established_pattern="{0} -> {1}".format(dst_cluster, src_cluster),
                affected_files=[source, target],
                why_it_matters="The baseline recorded the opposite dependency direction between these layers.",
                classification="proven",
                file=source,
                imported=target,
                layer=src_cluster,
                imported_layer=dst_cluster,
                line=import_line_for_file((analysis.get("dependency_graph") or {}).get(source), target),
            ))
        baseline_pairs = {(item["source"], item["target"]) for item in baseline.get("directions") or []}
        src_role = role_of.get(src_cluster)
        dst_role = role_of.get(dst_cluster)
        if (
            src_cluster and dst_cluster and src_cluster != dst_cluster
            and (src_cluster, dst_cluster) not in baseline_pairs
            and src_role not in {None, "unknown", "shared"}
            and dst_role not in {None, "unknown", "shared"}
            and (src_role, dst_role) not in established_role_pairs
        ):
            skip_match = path is not None
            reverse_match = bool(established_forward)
            if not skip_match and not reverse_match:
                drift.append(_drift_item(
                    issue_type="unexpected_dependency",
                    severity="medium",
                    kind="inferred",
                    confidence=0.7,
                    title="Architectural drift",
                    changed="{0} -> {1}".format(source, target),
                    established=current.get("summary_path") or baseline.get("summary_path") or "",
                    reason="{0} introduced a {1} -> {2} dependency that was not part of the saved baseline.".format(
                        source, src_cluster, dst_cluster
                    ),
                    problem="{0} introduced a {1} -> {2} dependency that was not part of the baseline.".format(
                        source, src_cluster, dst_cluster
                    ),
                    evidence=["{0} -> {1}".format(source, target)],
                    established_pattern=current.get("summary_path") or baseline.get("summary_path") or "",
                    affected_files=[source, target],
                    why_it_matters="New edges between established layers can silently change the architecture.",
                    classification="inferred",
                    file=source,
                    imported=target,
                    layer=src_cluster,
                    imported_layer=dst_cluster,
                    line=import_line_for_file((analysis.get("dependency_graph") or {}).get(source), target),
                ))

    baseline_persistence = prior_persistence
    if repository_established:
        for file_path, record in (analysis.get("dependency_graph") or {}).items():
            cluster = record.get("cluster")
            if cluster in data_clusters:
                continue
            if (record.get("role") or role_of.get(cluster)) not in {"presentation", "application"}:
                continue
            hits = [
                hit for hit in _persistence_imports(record)
                if (file_path, hit.get("module")) not in baseline_persistence
            ]
            if not hits:
                continue
            drift.append(_drift_item(
                issue_type="repository_bypass",
                severity="high",
                kind="deterministic",
                confidence=0.94,
                title="Architectural drift",
                changed="{0} -> {1}".format(file_path, hits[0].get("module")),
                established=baseline.get("summary_path") or "service -> repository -> database",
                reason="{0} bypasses the established repository boundary by importing {1} directly.".format(
                    file_path, hits[0].get("module")
                ),
                problem="Direct database access was introduced in {0}.".format(file_path),
                evidence=["{0} -> {1}".format(file_path, hits[0].get("module"))],
                established_pattern=baseline.get("summary_path") or "service -> repository -> database",
                affected_files=[file_path],
                why_it_matters="The baseline established a persistence boundary. This change bypasses it.",
                classification="proven",
                file=file_path,
                imported=hits[0].get("module"),
                layer=cluster,
                imported_layer="database",
                line=hits[0].get("line"),
            ))

    for item in new_groups:
        drift.append(_cycle_drift_item(item, cluster_of))

    unique = []
    seen = set()
    for item in drift:
        key = (item.get("issue_type"), item.get("file"), item.get("imported"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)

    if unique:
        summary = "{0} architectural drift finding(s) versus the saved baseline.".format(len(unique))
    elif added_edges:
        summary = "Dependencies changed, but none crossed an established architectural boundary."
    else:
        summary = "No architectural drift detected versus the saved baseline."

    return {
        "baseline_enough_structure": True,
        "current_enough_structure": bool(current.get("enough_structure")),
        "added_dependencies": [{"source": source, "target": target} for source, target in added_edges],
        "removed_dependencies": [{"source": source, "target": target} for source, target in removed_edges],
        "new_cycles": new_cycles,
        "new_cycle_groups": new_groups,
        "resolved_cycles": resolved_cycles,
        "drift": unique,
        "summary": summary,
        "baseline_path": baseline.get("project_root"),
        "baseline_summary_path": baseline.get("summary_path") or "",
        "current_summary_path": current.get("summary_path") or analysis.get("established_pattern") or "",
        "comparison_mode": comparison_mode,
        "renamed_files": [{"from": old, "to": new} for old, new in sorted(renames.items())],
        "baseline_analyzer_version": baseline.get("analyzer_version"),
        "current_analyzer_version": ANALYZER_VERSION,
        "analyzer_version_mismatch": bool(
            baseline.get("analyzer_version") and baseline.get("analyzer_version") != ANALYZER_VERSION
        ),
    }


def compare_to_baseline(baseline, analysis, reference=None, renames=None, declared=None):
    """Compare against the inferred baseline and, if given, declared rules.

    `declared` is a parsed `.architect/architecture.json` (see
    adre.core.declared). Its findings are added whether or not inference
    found enough structure, and replace inferred findings for the same edge.
    """
    comparison = _compare_inferred(baseline, analysis, reference=reference, renames=renames)
    comparison["declared_rules"] = bool(declared)
    if not declared:
        return comparison

    renames = dict(renames or {})
    if reference is not None:
        prior_raw = _analysis_edge_set(reference)
    else:
        prior_raw = _edge_set(baseline)
    prior_edges = {
        (renames.get(source, source), renames.get(target, target))
        for source, target in prior_raw
    }
    dependency_graph = analysis.get("dependency_graph") or {}

    def line_for(source, target):
        return import_line_for_file(dependency_graph.get(source), target)

    declared_findings = check_declared(
        declared,
        analysis.get("resolved_graph") or {},
        prior_edges,
        line_for=line_for,
    )
    if not declared_findings:
        return comparison
    declared_edges = {(item["file"], item["imported"]) for item in declared_findings}
    inferred = [
        item for item in comparison.get("drift") or []
        if (item.get("file"), item.get("imported")) not in declared_edges
    ]
    comparison["drift"] = declared_findings + inferred
    comparison["summary"] = "{0} architectural drift finding(s) ({1} against the declared architecture).".format(
        len(comparison["drift"]), len(declared_findings)
    )
    return comparison
