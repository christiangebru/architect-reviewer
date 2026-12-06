from collections import Counter, defaultdict

from adre.core.layers import established_pattern_from_roles


def infer_architecture_model(dependency_graph, resolved_graph, architecture_detection=None):
    del architecture_detection
    file_layers = {}
    role_counts = Counter()
    cluster_counts = Counter()
    role_edges = Counter()
    cluster_edges = Counter()
    outgoing_roles = defaultdict(Counter)
    outgoing_clusters = defaultdict(Counter)
    files_by_cluster = defaultdict(list)
    files_by_role = defaultdict(list)

    for file_path, data in dependency_graph.items():
        cluster = data.get("cluster") or data.get("layer") or "root"
        role = data.get("role") or "unknown"
        file_layers[file_path] = {
            "cluster": cluster,
            "role": role,
            "layer": data.get("layer") or cluster,
        }
        cluster_counts[cluster] += 1
        role_counts[role] += 1
        files_by_cluster[cluster].append(file_path)
        files_by_role[role].append(file_path)

    for source, targets in resolved_graph.items():
        source_meta = file_layers.get(source)
        if not source_meta:
            continue
        for target in targets:
            target_meta = file_layers.get(target)
            if not target_meta:
                continue
            src_cluster = source_meta["cluster"]
            dst_cluster = target_meta["cluster"]
            src_role = source_meta["role"]
            dst_role = target_meta["role"]
            if src_cluster != dst_cluster:
                cluster_edges[(src_cluster, dst_cluster)] += 1
                outgoing_clusters[src_cluster][dst_cluster] += 1
            if src_role != dst_role and src_role != "unknown" and dst_role != "unknown":
                role_edges[(src_role, dst_role)] += 1
                outgoing_roles[src_role][dst_role] += 1

    majority_cluster_targets = {}
    for cluster, targets in outgoing_clusters.items():
        total = sum(targets.values())
        majority_cluster_targets[cluster] = [
            name for name, count in targets.most_common()
            if total and (count / total >= 0.34 or count == targets.most_common(1)[0][1])
        ]

    majority_role_targets = {}
    for role, targets in outgoing_roles.items():
        total = sum(targets.values())
        majority_role_targets[role] = [
            name for name, count in targets.most_common()
            if total and (count / total >= 0.34 or count == targets.most_common(1)[0][1])
        ]

    present_roles = {role for role, count in role_counts.items() if role != "unknown" and count}
    established_pattern = _pattern_from_roles(files_by_role, file_layers, present_roles)
    if not established_pattern:
        established_pattern = _pattern_from_majority(majority_cluster_targets, cluster_counts)

    inter_layer_edges = sum(cluster_edges.values())
    inferred_confidence = 0.0
    if inter_layer_edges >= 6 and len(present_roles) >= 3:
        inferred_confidence = 0.86
    elif inter_layer_edges >= 3 and len(present_roles) >= 2:
        inferred_confidence = 0.72
    elif inter_layer_edges >= 1:
        inferred_confidence = 0.5

    return {
        "file_layers": file_layers,
        "cluster_counts": dict(cluster_counts),
        "role_counts": dict(role_counts),
        "present_roles": sorted(present_roles),
        "cluster_edges": _counter_to_pairs(cluster_edges),
        "role_edges": _counter_to_pairs(role_edges),
        "majority_cluster_targets": majority_cluster_targets,
        "majority_role_targets": majority_role_targets,
        "files_by_cluster": {key: sorted(value) for key, value in files_by_cluster.items()},
        "files_by_role": {key: sorted(value) for key, value in files_by_role.items()},
        "established_pattern": established_pattern,
        "confidence": inferred_confidence,
        "enough_structure": inter_layer_edges >= 1 and len(present_roles) >= 2,
    }


def peer_destination_roles(file_path, inferred, resolved_graph, dependency_graph):
    meta = inferred["file_layers"].get(file_path) or {}
    cluster = meta.get("cluster")
    peers = inferred["files_by_cluster"].get(cluster) or [file_path]
    role_hits = Counter()
    files_with_internal_imports = 0
    for peer in peers:
        peer_roles = set()
        for target in resolved_graph.get(peer, set()):
            target_role = (inferred["file_layers"].get(target) or {}).get("role")
            if target_role and target_role != "unknown":
                peer_roles.add(target_role)
        if peer_roles:
            files_with_internal_imports += 1
            for role in peer_roles:
                role_hits[role] += 1
    return role_hits, max(1, files_with_internal_imports), len(peers)


def _pattern_from_roles(files_by_role, file_layers, present_roles):
    cluster_for_role = {}
    for role, files in files_by_role.items():
        clusters = Counter((file_layers.get(file_path) or {}).get("cluster") for file_path in files)
        clusters.pop(None, None)
        if clusters:
            cluster_for_role[role] = clusters.most_common(1)[0][0]
    sequence = []
    for role in ("presentation", "application", "domain", "data"):
        cluster = cluster_for_role.get(role)
        if cluster:
            sequence.append(cluster)
    if len(sequence) >= 2:
        return " -> ".join(sequence)
    return established_pattern_from_roles(present_roles)


def _pattern_from_majority(majority_targets, cluster_counts):
    if not majority_targets:
        return ""
    nodes = sorted(majority_targets.keys(), key=lambda name: (-cluster_counts.get(name, 0), name))
    if not nodes:
        return ""
    start = nodes[0]
    path = [start]
    seen = {start}
    current = start
    while current in majority_targets:
        nxt = None
        for candidate in majority_targets[current]:
            if candidate not in seen:
                nxt = candidate
                break
        if not nxt:
            break
        path.append(nxt)
        seen.add(nxt)
        current = nxt
    if len(path) < 2:
        return ""
    return " -> ".join(path)


def _counter_to_pairs(counter):
    return [
        {"source": source, "target": target, "count": count}
        for (source, target), count in sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    ]
