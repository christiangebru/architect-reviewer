"""Declared (intended) architecture: `.adre/architecture.json`.

Inference covers repositories that already show a clear structure. Teams that
know the architecture they want can state it, and declared rules are checked
whether or not inference found enough structure:

    {
      "layers": [
        {"name": "presentation", "paths": ["controllers/*", "routes/*"]},
        {"name": "application", "paths": ["services/*"]},
        {"name": "data", "paths": ["repositories/*"]}
      ],
      "strict": false,
      "forbidden": [
        {"from": "controllers/*", "to": "repositories/*", "reason": "Go through a service."}
      ]
    }

Layers are listed top to bottom. A layer may import any layer below it, never
one above it, directly or through a chain of other modules. With
`"strict": true` a layer may only import the layer directly below it.
`forbidden` lists extra dependencies that are never allowed. Paths are glob
patterns over project-relative paths (`*` also matches `/`); a file belongs to
the first layer whose pattern matches it.

Only dependencies that are new relative to the reference (the PR base tree, or
the saved baseline) are reported, like every other ADRE finding.
"""
import json
import os
from collections import deque
from fnmatch import fnmatchcase

from adre.core.config import BASELINE_DIRNAME


DECLARED_FILENAME = "architecture.json"
MAX_INDIRECT_EDGES = 500


def declared_rel_path():
    return "{0}/{1}".format(BASELINE_DIRNAME, DECLARED_FILENAME)


def declared_path(project_root):
    return os.path.join(os.path.realpath(project_root), BASELINE_DIRNAME, DECLARED_FILENAME)


def _patterns(value, where):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value or not all(isinstance(item, str) and item.strip() for item in value):
        raise ValueError("{0} needs one or more path patterns.".format(where))
    return [item.strip().replace("\\", "/") for item in value]


def parse_declared(data, source=DECLARED_FILENAME):
    if not isinstance(data, dict):
        raise ValueError("{0} must be a JSON object.".format(source))
    layers = []
    names = set()
    for index, layer in enumerate(data.get("layers") or [], start=1):
        where = "{0} layer {1}".format(source, index)
        if not isinstance(layer, dict) or not isinstance(layer.get("name"), str) or not layer["name"].strip():
            raise ValueError('{0} needs a "name".'.format(where))
        name = layer["name"].strip()
        if name in names:
            raise ValueError("{0}: layer name {1!r} is used twice.".format(where, name))
        names.add(name)
        layers.append({"name": name, "paths": _patterns(layer.get("paths"), where), "rank": index - 1})
    forbidden = []
    for index, rule in enumerate(data.get("forbidden") or [], start=1):
        where = "{0} forbidden rule {1}".format(source, index)
        if not isinstance(rule, dict):
            raise ValueError("{0} must be an object.".format(where))
        forbidden.append({
            "from": _patterns(rule.get("from"), where + ' "from"'),
            "to": _patterns(rule.get("to"), where + ' "to"'),
            "reason": str(rule.get("reason") or "").strip(),
            "index": index,
        })
    if not layers and not forbidden:
        raise ValueError('{0} declares no "layers" and no "forbidden" rules.'.format(source))
    strict = data.get("strict", False)
    if not isinstance(strict, bool):
        raise ValueError('{0}: "strict" must be true or false.'.format(source))
    return {"layers": layers, "forbidden": forbidden, "strict": strict}


def load_declared_text(text, source):
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("{0} is not valid JSON: {1}".format(source, exc))
    return parse_declared(data, source=source)


def load_declared(project_root):
    """Declared rules from the working tree; None when the file is absent."""
    path = declared_path(project_root)
    if not os.path.exists(path):
        return None
    if os.path.islink(path):
        raise ValueError("{0} must not be a symlink.".format(declared_rel_path()))
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("{0} could not be read: {1}".format(declared_rel_path(), exc))
    return load_declared_text(text, declared_rel_path())


def _matches(path, patterns):
    return any(fnmatchcase(path, pattern) for pattern in patterns)


def layer_of(path, declared):
    for layer in declared["layers"]:
        if _matches(path, layer["paths"]):
            return layer
    return None


def _adjacency(edges):
    graph = {}
    for source, target in edges:
        graph.setdefault(source, set()).add(target)
    return graph


def _bfs(graph, start, reverse=False):
    """Return {node: parent} for nodes reachable from start (start maps to None)."""
    parents = {start: None}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for neighbor in sorted(graph.get(node, ())):
            if neighbor not in parents:
                parents[neighbor] = node
                queue.append(neighbor)
    return parents


def _path_to(parents, node):
    path = [node]
    while parents.get(path[-1]) is not None:
        path.append(parents[path[-1]])
    return path


def _reachable(graph, source, target):
    if source == target:
        return True
    seen = {source}
    queue = deque([source])
    while queue:
        node = queue.popleft()
        for neighbor in graph.get(node, ()):
            if neighbor == target:
                return True
            if neighbor not in seen:
                seen.add(neighbor)
                queue.append(neighbor)
    return False


def _finding(issue_type, source, target, changed, established, reason, evidence, line=None, path=None):
    item = {
        "issue_type": issue_type,
        "title": "Architectural drift",
        "severity": "high",
        "kind": "deterministic",
        "classification": "declared",
        "confidence": 1.0,
        "file": source,
        "imported": target,
        "changed": changed,
        "established": established,
        "established_pattern": established,
        "reason": reason,
        "problem": reason,
        "why_it_matters": "The declared architecture in {0} does not allow this dependency.".format(declared_rel_path()),
        "evidence": evidence,
        "affected_files": list(path or [source, target]),
        "line": line,
    }
    return item


def _layer_order(declared):
    return " -> ".join(layer["name"] for layer in declared["layers"])


def check_declared(declared, current_graph, prior_edges, line_for=None):
    """Findings for new dependencies that break the declared architecture.

    current_graph: {file: iterable of files} for the current tree.
    prior_edges: set of (source, target) that already existed (renames applied).
    line_for: optional callable (source, target) -> import line.
    """
    if not declared:
        return []
    line_for = line_for or (lambda source, target: None)
    current_edges = {
        (source, target)
        for source, targets in (current_graph or {}).items()
        for target in targets
        if source != target
    }
    new_edges = sorted(current_edges - set(prior_edges or ()))
    order = _layer_order(declared)
    findings = []
    direct_keys = set()

    for source, target in new_edges:
        src_layer = layer_of(source, declared)
        dst_layer = layer_of(target, declared)
        if src_layer and dst_layer and src_layer["name"] != dst_layer["name"]:
            reason = None
            if dst_layer["rank"] < src_layer["rank"]:
                reason = "{0} ({1}) imports {2} ({3}), a layer above it in the declared order {4}.".format(
                    source, src_layer["name"], target, dst_layer["name"], order
                )
            elif declared["strict"] and dst_layer["rank"] > src_layer["rank"] + 1:
                reason = "{0} ({1}) skips a layer by importing {2} ({3}); strict layering only allows the next layer down in {4}.".format(
                    source, src_layer["name"], target, dst_layer["name"], order
                )
            if reason:
                direct_keys.add((source, target))
                findings.append(_finding(
                    "declared_violation", source, target,
                    "{0} -> {1}".format(source, target),
                    order, reason,
                    ["{0} -> {1}".format(source, target), "Declared layers: {0}".format(order)],
                    line=line_for(source, target),
                ))
                continue
        for rule in declared["forbidden"]:
            if _matches(source, rule["from"]) and _matches(target, rule["to"]):
                direct_keys.add((source, target))
                reason = rule["reason"] or "{0} -> {1} matches a forbidden dependency rule.".format(source, target)
                findings.append(_finding(
                    "declared_violation", source, target,
                    "{0} -> {1}".format(source, target),
                    "forbidden: {0} -> {1}".format(", ".join(rule["from"]), ", ".join(rule["to"])),
                    reason,
                    ["{0} -> {1}".format(source, target),
                     "{0} forbidden rule {1}".format(declared_rel_path(), rule["index"])],
                    line=line_for(source, target),
                ))
                break

    findings.extend(_indirect_findings(declared, current_edges, new_edges, prior_edges, direct_keys, line_for, order))
    return findings


def _indirect_findings(declared, current_edges, new_edges, prior_edges, direct_keys, line_for, order):
    """New chains from a lower declared layer up to a higher one.

    For each new edge u -> v, look for a lower-layer file a that reaches u and
    a higher-layer file d reachable from v, where a could not reach d before.
    One finding (the shortest such path) per new edge.
    """
    if not declared["layers"] or not new_edges or len(new_edges) > MAX_INDIRECT_EDGES:
        return []
    forward = _adjacency(current_edges)
    backward = _adjacency((target, source) for source, target in current_edges)
    prior = _adjacency(prior_edges or ())
    findings = []
    reported_pairs = set()
    for source, target in new_edges:
        ancestors = _bfs(backward, source)
        descendants = _bfs(forward, target)
        best = None
        for low in ancestors:
            low_layer = layer_of(low, declared)
            if not low_layer:
                continue
            for high in descendants:
                high_layer = layer_of(high, declared)
                if not high_layer or high_layer["rank"] >= low_layer["rank"]:
                    continue
                if (low, high) in direct_keys or (low, high) in reported_pairs:
                    continue
                if low == source and high == target:
                    continue  # a direct upward edge is reported as declared_violation
                path = _path_to(ancestors, low)  # low ... source (forward order)
                path += list(reversed(_path_to(descendants, high)))  # target ... high
                if best is not None and len(path) >= len(best[2]):
                    continue
                if _reachable(prior, low, high):
                    continue
                best = (low, high, path, low_layer, high_layer)
        if not best:
            continue
        low, high, path, low_layer, high_layer = best
        reported_pairs.add((low, high))
        chain = " -> ".join(path)
        finding = _finding(
            "indirect_violation", source, target, chain, order,
            "{0} ({1}) now reaches {2} ({3}) through {4} -> {5}; the declared order {6} does not allow a lower layer to depend on a higher one, even indirectly.".format(
                low, low_layer["name"], high, high_layer["name"], source, target, order
            ),
            [chain, "New import: {0} -> {1}".format(source, target)],
            line=line_for(source, target),
            path=path,
        )
        # The finding sits on the new import; chain_from/chain_to name the
        # layers that are now connected the wrong way.
        finding["chain_from"] = low
        finding["chain_to"] = high
        findings.append(finding)
    return findings


# --- Rules editor support (web UI) ---------------------------------------

ROLE_RANK = {"presentation": 0, "application": 1, "data": 2, "domain": 3, "shared": 4}


def _cluster_patterns(layer):
    """Glob patterns covering an inferred layer's files."""
    name = (layer.get("name") or "").strip("/")
    files = [_norm_path(item) for item in layer.get("files") or []]
    if name and files and all(item.startswith(name + "/") for item in files):
        return [name + "/*"]
    patterns = []
    for item in files:
        directory = os.path.dirname(item)
        pattern = directory + "/*" if directory else item
        if pattern not in patterns:
            patterns.append(pattern)
    return patterns


def _norm_path(value):
    return (value or "").replace("\\", "/")


def draft_declared(architecture):
    """A starting architecture.json from the inferred layers.

    Layers follow the inferred dependency order (summary path) where known,
    otherwise their role: presentation, application, data, domain, shared.
    Layers without a known role are left out for the user to place.
    """
    architecture = architecture or {}
    summary = [item.strip() for item in (architecture.get("summary_path") or "").split("->") if item.strip()]
    candidates = [layer for layer in architecture.get("layers") or [] if layer.get("role") in ROLE_RANK]

    def order(layer):
        name = layer.get("name")
        if name in summary:
            return (0, summary.index(name), 0)
        return (1, ROLE_RANK[layer["role"]], name or "")

    layers = []
    used_names = set()
    for layer in sorted(candidates, key=order):
        patterns = _cluster_patterns(layer)
        if not patterns:
            continue
        name = layer["role"] if layer["role"] not in used_names else layer.get("name") or layer["role"]
        if name in used_names:
            continue
        used_names.add(name)
        layers.append({"name": name, "paths": patterns})
    return {"layers": layers, "strict": False, "forbidden": []}


def declared_to_json(declared):
    """Parsed rules back to the file format (drops internal keys)."""
    data = {
        "layers": [{"name": layer["name"], "paths": list(layer["paths"])} for layer in declared["layers"]],
        "strict": bool(declared["strict"]),
    }
    forbidden = []
    for rule in declared["forbidden"]:
        item = {"from": list(rule["from"]), "to": list(rule["to"])}
        if rule.get("reason"):
            item["reason"] = rule["reason"]
        forbidden.append(item)
    if forbidden:
        data["forbidden"] = forbidden
    return data


def save_declared(project_root, data):
    """Validate and write .adre/architecture.json. Returns the parsed rules.

    Raises ValueError (nothing is written) when the rules are invalid.
    """
    declared = parse_declared(data, source=declared_rel_path())
    path = declared_path(project_root)
    if os.path.islink(path) or os.path.islink(os.path.dirname(path)):
        raise ValueError("{0} must not be a symlink.".format(declared_rel_path()))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(declared_to_json(declared), handle, indent=2)
        handle.write("\n")
    os.replace(temporary, path)
    return declared


def preview_declared(declared, analysis, sample=8):
    """What the rules mean for the current code.

    layers: [{name, count, sample}] files each layer claims;
    unassigned: source files no layer claims;
    violations: current dependencies that break the rules (all of them, as if
        nothing were in a baseline);
    """
    graph = (analysis or {}).get("resolved_graph") or {}
    files = sorted(set(graph) | {target for targets in graph.values() for target in targets})
    claimed = {layer["name"]: [] for layer in declared["layers"]}
    unassigned = []
    for path in files:
        layer = layer_of(path, declared)
        if layer is None:
            unassigned.append(path)
        else:
            claimed[layer["name"]].append(path)
    violations = check_declared(declared, graph, set())
    return {
        "layers": [
            {"name": layer["name"], "count": len(claimed[layer["name"]]), "sample": claimed[layer["name"]][:sample]}
            for layer in declared["layers"]
        ],
        "file_count": len(files),
        "unassigned": unassigned,
        "violations": violations,
    }
