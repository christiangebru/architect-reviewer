"""Data for the web UI's dependency graph.

Turns an analysis (and optionally a review comparison) into Cytoscape
elements with a deterministic layout:

- Layered projects (an established chain such as controllers -> services ->
  repositories) get one row per layer, top to bottom, so an import that
  points *up* is visibly wrong. Files outside the chain go in a last row.
- Other projects are grouped by folder, boxes flowing left to right.

Edges are only imports ADRE resolved to project files (no external
packages). Each edge says how it was found and whether it is new drift,
breaks the established layering, is part of a cycle, or is only used for
type checking / inside a function.
"""
import math
import os

CELL_WIDTH = 190
CELL_HEIGHT = 86
GROUP_GAP_X = 90
GROUP_GAP_Y = 120
MAX_COLUMNS = 7
ROW_WIDTH = 1900


def _layer_chain(analysis):
    architecture = analysis.get("architecture") or {}
    summary = architecture.get("summary_path") or ""
    if "->" not in summary:
        return []
    return [part.strip() for part in summary.split("->") if part.strip()]


def _strongly_connected(graph):
    """Tarjan's algorithm, iterative. Returns the components with 2+ files."""
    index = {}
    low = {}
    on_stack = set()
    stack = []
    components = []
    counter = [0]
    for root in sorted(graph):
        if root in index:
            continue
        work = [(root, iter(sorted(graph.get(root, ()))))]
        index[root] = low[root] = counter[0]
        counter[0] += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, children = work[-1]
            advanced = False
            for child in children:
                if child not in graph:
                    continue
                if child not in index:
                    index[child] = low[child] = counter[0]
                    counter[0] += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(sorted(graph.get(child, ())))))
                    advanced = True
                    break
                if child in on_stack:
                    low[node] = min(low[node], index[child])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1:
                    components.append(sorted(component))
    return components


def short_labels(paths):
    """File name, or as many parent folders as needed to tell files apart."""
    labels = {}
    parts = {path: path.split("/") for path in paths}
    depth = {path: 1 for path in paths}
    while True:
        seen = {}
        for path in paths:
            label = "/".join(parts[path][-depth[path]:])
            seen.setdefault(label, []).append(path)
            labels[path] = label
        clashes = [group for group in seen.values() if len(group) > 1]
        if not clashes:
            return labels
        grew = False
        for group in clashes:
            for path in group:
                if depth[path] < len(parts[path]):
                    depth[path] += 1
                    grew = True
        if not grew:
            return labels


def _edge_kind(details, target):
    """'runtime', or 'soft' when every import of target is type-only or
    deferred (inside a function), plus the import lines."""
    matching = [item for item in details if target in (item.get("resolved") or [])]
    lines = sorted({item.get("line") for item in matching if item.get("line")})
    raw = next((item.get("raw") for item in matching if item.get("raw")), "")
    soft = bool(matching) and all(item.get("type_only") or item.get("deferred") for item in matching)
    return ("soft" if soft else "runtime"), lines, raw


def _finding_pairs(items):
    pairs = {}
    for item in items or []:
        source, target = item.get("file"), item.get("imported")
        if source and target and " -> " not in str(target):
            pairs.setdefault((source, target), item)
    return pairs


def build_graph_view(analysis, comparison=None):
    dependency_graph = analysis.get("dependency_graph") or {}
    resolved_graph = analysis.get("resolved_graph") or {}
    files = sorted(dependency_graph)
    file_set = set(files)
    chain = _layer_chain(analysis)
    layered = len(chain) >= 2
    hotspots = {item.get("file") for item in analysis.get("hotspot_files") or []}

    drift_items = list((comparison or {}).get("drift") or [])
    drift_pairs = _finding_pairs(drift_items)
    existing_pairs = _finding_pairs(analysis.get("issues"))
    findings_by_file = {}
    for item in drift_items:
        findings_by_file.setdefault(item.get("file"), []).append(("drift", item))
    for item in analysis.get("issues") or []:
        findings_by_file.setdefault(item.get("file"), []).append(("existing", item))

    graph = {source: [t for t in resolved_graph.get(source) or [] if t in file_set] for source in files}
    cycle_groups = _strongly_connected(graph)
    in_cycle = {}
    for number, group in enumerate(cycle_groups, start=1):
        for member in group:
            in_cycle[member] = number

    # Grouping: layer rows, or folders.
    def group_of(path):
        if layered:
            layer = (dependency_graph.get(path) or {}).get("layer")
            return layer if layer in chain else "Other files"
        return os.path.dirname(path) or "(top folder)"

    groups = {}
    for path in files:
        groups.setdefault(group_of(path), []).append(path)
    if layered:
        order = [name for name in chain if name in groups] + (["Other files"] if "Other files" in groups else [])
    else:
        order = sorted(groups)
    rank = {name: position for position, name in enumerate(chain)}

    inbound = {path: 0 for path in files}
    for source in files:
        for target in graph[source]:
            inbound[target] += 1
    labels = short_labels(files)

    # Deterministic positions: each group is a grid box.
    positions = {}
    boxes = []
    cursor_x = cursor_y = 0
    row_height = 0
    for name in order:
        members = sorted(groups[name])
        columns = min(len(members), MAX_COLUMNS) or 1
        rows = math.ceil(len(members) / columns)
        width = columns * CELL_WIDTH
        height = rows * CELL_HEIGHT
        if layered:
            origin_x = -width / 2
            origin_y = cursor_y
            cursor_y += height + GROUP_GAP_Y
        else:
            if cursor_x and cursor_x + width > ROW_WIDTH:
                cursor_x = 0
                cursor_y += row_height + GROUP_GAP_Y
                row_height = 0
            origin_x, origin_y = cursor_x, cursor_y
            cursor_x += width + GROUP_GAP_X
            row_height = max(row_height, height)
        for position, path in enumerate(members):
            column, row = position % columns, position // columns
            positions[path] = {"x": origin_x + column * CELL_WIDTH + CELL_WIDTH / 2, "y": origin_y + row * CELL_HEIGHT + CELL_HEIGHT / 2}
        boxes.append({"name": name, "count": len(members)})

    elements = []
    for position, name in enumerate(order):
        elements.append({
            "data": {
                "id": "group::" + name,
                "label": "{0}{1} · {2} file{3}".format(
                    "{0}. ".format(position + 1) if layered and name != "Other files" else "",
                    name, len(groups[name]), "" if len(groups[name]) == 1 else "s",
                ),
                "group": True,
            },
            "classes": "group" + (" layer-group" if layered else " folder-group"),
            "selectable": False,
        })
    for path in files:
        info = dependency_graph.get(path) or {}
        problems = findings_by_file.get(path, [])
        classes = []
        if path in hotspots:
            classes.append("hotspot")
        if any(kind == "drift" for kind, _ in problems):
            classes.append("has-drift")
        elif problems:
            classes.append("has-issue")
        if path in in_cycle:
            classes.append("in-cycle")
        if info.get("parse_error"):
            classes.append("parse-error")
        elements.append({
            "data": {
                "id": path,
                "parent": "group::" + group_of(path),
                "label": labels[path],
                "path": path,
                "layer": group_of(path),
                "role": info.get("role") or "",
                "language": info.get("language") or "",
                "imports": len(graph[path]),
                "importedBy": inbound[path],
                "cycle": in_cycle.get(path, 0),
                "parseError": info.get("parse_error") or "",
                "findings": [
                    {"kind": kind, "type": item.get("issue_type") or "", "imported": item.get("imported") or "",
                     "line": item.get("line") or 0, "text": item.get("problem") or item.get("reason") or ""}
                    for kind, item in problems[:8]
                ],
            },
            "position": positions[path],
            "classes": " ".join(classes),
        })

    counts = {"drift": 0, "violation": 0, "cycle": 0, "upward": 0, "soft": 0, "normal": 0}
    edge_number = 0
    for source in files:
        details = (dependency_graph.get(source) or {}).get("import_details") or []
        for target in sorted(graph[source]):
            edge_number += 1
            kind, lines, raw = _edge_kind(details, target)
            classes = []
            status = "normal"
            if (source, target) in drift_pairs:
                status = "drift"
            elif (source, target) in existing_pairs:
                status = "violation"
            elif in_cycle.get(source) and in_cycle.get(source) == in_cycle.get(target):
                status = "cycle"
            upward = False
            if layered:
                source_layer, target_layer = group_of(source), group_of(target)
                if source_layer in rank and target_layer in rank and rank[target_layer] < rank[source_layer]:
                    upward = True
            if status == "normal" and upward:
                status = "upward"
            classes.append(status)
            if kind == "soft":
                classes.append("soft")
                counts["soft"] += 1
            counts[status] += 1
            finding = drift_pairs.get((source, target)) or existing_pairs.get((source, target)) or {}
            elements.append({
                "data": {
                    "id": "edge-{0}".format(edge_number),
                    "source": source,
                    "target": target,
                    "status": status,
                    "kind": kind,
                    "lines": lines,
                    "raw": raw,
                    "issueType": finding.get("issue_type") or "",
                    "problem": finding.get("problem") or finding.get("reason") or "",
                },
                "classes": " ".join(classes),
            })

    return {
        "elements": elements,
        "layered": layered,
        "chain": chain,
        "groups": boxes,
        "file_count": len(files),
        "edge_count": edge_number,
        "cycle_groups": cycle_groups,
        "counts": counts,
        "has_review": comparison is not None,
    }
