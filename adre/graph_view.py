"""Data for the web UI's dependency map.

A project's imports are too many to read as one drawing, so the map is a
set of small views that are opened one at a time:

- The first view shows a handful of boxes: the layers of a layered project
  (controllers -> services -> repositories), or the main folders.
- Opening a folder shows the boxes inside it; a folder without subfolders
  lists its files. Opening a file shows what uses it and what it uses.

Arrows between boxes add up the imports between their files, and only
imports ADRE resolved to project files count (no external packages). Each
import says whether it is new drift, breaks the established layering, is
part of a cycle, or is only used for type checking / inside a function.

The page can also draw every file and import at once. `graph` holds the fixed
positions for that: one box per layer or folder, with its files in a grid.
"""
import math


# A view expands its biggest folder until it has MIN_BOXES, if the result
# still fits in MAX_BOXES.
MIN_BOXES = 5
MAX_BOXES = 9
OTHER_FILES = "Other files"
# The all-files graph: the space one file takes, and the space around boxes.
CELL_WIDTH = 190
CELL_HEIGHT = 58
BOX_PADDING = 18
BOX_TITLE = 34
BOX_GAP = 70
# Most important first: an arrow shows the worst status among its imports.
STATUS_ORDER = ("drift", "violation", "upward", "cycle", "normal")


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


def _edge_kind(details, target):
    """'runtime', or 'soft' when every import of target is type-only or
    deferred (inside a function), plus the import lines."""
    matching = [item for item in details if target in (item.get("resolved") or [])]
    lines = sorted({item.get("line") for item in matching if item.get("line")})
    soft = bool(matching) and all(item.get("type_only") or item.get("deferred") for item in matching)
    return ("soft" if soft else "runtime"), lines


def _finding_pairs(items):
    pairs = {}
    for item in items or []:
        source, target = item.get("file"), item.get("imported")
        if source and target and " -> " not in str(target):
            pairs.setdefault((source, target), item)
    return pairs


class _Folders:
    """The folder tree, with chains such as src/main/java joined together."""

    def __init__(self, files):
        self.subfolders = {"": set()}
        self.direct = {}
        self.totals = {}
        for path in files:
            parts = path.split("/")[:-1]
            self.direct.setdefault("/".join(parts), []).append(path)
            for depth in range(len(parts) + 1):
                folder = "/".join(parts[:depth])
                self.totals[folder] = self.totals.get(folder, 0) + 1
                self.subfolders.setdefault(folder, set())
                if depth < len(parts):
                    self.subfolders[folder].add("/".join(parts[:depth + 1]))

    def join(self, folder):
        while len(self.subfolders.get(folder, ())) == 1 and not self.direct.get(folder):
            folder = next(iter(self.subfolders[folder]))
        return folder

    def children(self, folder):
        """View ids directly inside a folder; its own files are one box."""
        found = [self.join(child) for child in sorted(self.subfolders.get(folder, ()))]
        if found and self.direct.get(folder):
            found.append("files:" + folder)
        return found

    def count(self, view_id):
        if view_id.startswith("files:"):
            return len(self.direct.get(view_id[len("files:"):], ()))
        return self.totals.get(view_id, 0)

    def home(self, path):
        """The view that lists this file."""
        folder = path.rpartition("/")[0]
        return "files:" + folder if self.subfolders.get(folder) else folder

    def boxes(self, folder):
        boxes = self.children(folder)
        while 0 < len(boxes) < MIN_BOXES:
            for box in sorted(boxes, key=lambda item: (-self.count(item), item)):
                inside = [] if box.startswith("files:") else self.children(box)
                if inside and len(boxes) - 1 + len(inside) <= MAX_BOXES:
                    position = boxes.index(box)
                    boxes[position:position + 1] = inside
                    break
            else:
                break
        return boxes


def _rows(boxes, weights):
    """A row number per box so that arrows mostly point down: a box sits
    below everything that uses it. Where two boxes use each other, the
    busier direction decides. Boxes without arrows share the last row."""
    graph = {box: set() for box in boxes}
    for (source, target), weight in weights.items():
        back = weights.get((target, source), 0)
        if weight > back or (weight == back and source < target):
            graph[source].add(target)
    group_of = {box: (box,) for box in boxes}
    for component in _strongly_connected(graph):
        for box in component:
            group_of[box] = tuple(component)
    users = {group: set() for group in group_of.values()}
    for source, targets in graph.items():
        for target in targets:
            if group_of[source] != group_of[target]:
                users[group_of[target]].add(group_of[source])
    level = {}
    waiting = sorted(users)
    while waiting:
        ready = [group for group in waiting if all(user in level for user in users[group])]
        for group in ready:
            level[group] = 1 + max((level[user] for user in users[group]), default=-1)
        waiting = [group for group in waiting if group not in level]
    connected = {box for pair in weights for box in pair}
    last = 1 + max((level[group_of[box]] for box in connected), default=-1)
    return {box: level[group_of[box]] if box in connected else last for box in boxes}


def _arrows(box_of, imports, numbers):
    """Imports between different boxes, added up per direction."""
    found = {}
    for number in numbers:
        item = imports[number]
        pair = (box_of(item["source"]), box_of(item["target"]))
        if pair[0] and pair[1] and pair[0] != pair[1]:
            found.setdefault(pair, []).append(number)
    return [
        {
            "from": pair[0],
            "to": pair[1],
            "imports": members,
            "status": min((imports[number]["status"] for number in members), key=STATUS_ORDER.index),
        }
        for pair, members in sorted(found.items())
    ]


def _folder_views(files, imports):
    folders = _Folders(files)
    start = folders.join("")
    home = {path: folders.home(path) for path in files}
    touching = {}
    for number, item in enumerate(imports):
        parts = item["source"].split("/")[:-1]
        for depth in range(len(parts) + 1):
            touching.setdefault("/".join(parts[:depth]), []).append(number)

    views = {}

    def add(folder, crumbs):
        if folder in views:
            return
        crumbs = crumbs + [folder]
        boxes = folders.boxes(folder)
        view = {"label": folder or "Whole project", "crumbs": crumbs, "boxes": [], "arrows": [], "files": []}
        views[folder] = view
        if not boxes:
            view["files"] = sorted(folders.direct.get(folder, ()))
            return
        shown = set(boxes)

        def box_of(path):
            own = "files:" + path.rpartition("/")[0]
            if own in shown:
                return own
            parts = path.split("/")[:-1]
            for depth in range(len(parts), 0, -1):
                name = "/".join(parts[:depth])
                if name in shown:
                    return name
            return None

        view["arrows"] = _arrows(box_of, imports, touching.get(folder, ()))
        rows = _rows(boxes, {(arrow["from"], arrow["to"]): len(arrow["imports"]) for arrow in view["arrows"]})
        prefix = folder + "/" if folder else ""
        for box in boxes:
            own = box.startswith("files:")
            name = box[len("files:"):] if own else box
            short = name[len(prefix):] if name.startswith(prefix) else ""
            view["boxes"].append({
                "id": box,
                "label": short or (name.rpartition("/")[2] if name else "Top folder"),
                "own": own,
                "count": folders.count(box),
                "row": rows[box],
            })
        for child in folders.children(folder):
            if child.startswith("files:"):
                views[child] = {
                    "label": folder or "Top folder", "own": True, "crumbs": crumbs + [child],
                    "boxes": [], "arrows": [], "files": sorted(folders.direct[folder]),
                }
            else:
                add(child, crumbs)

    add(start, [])
    return start, views, home


def _layer_views(files, imports, chain, layer_of):
    home = {path: "layer:" + layer_of(path) for path in files}
    present = set(home.values())
    boxes = [box for box in ["layer:" + name for name in chain + [OTHER_FILES]] if box in present]
    views = {"": {
        "label": "Whole project",
        "crumbs": [""],
        "boxes": [],
        "arrows": _arrows(home.get, imports, range(len(imports))),
        "files": [],
    }}
    for row, box in enumerate(boxes):
        name = box[len("layer:"):]
        members = [path for path in files if home[path] == box]
        views[""]["boxes"].append({"id": box, "label": name, "own": False, "count": len(members), "row": row})
        views[box] = {"label": name, "crumbs": ["", box], "boxes": [], "arrows": [], "files": members}
    return "", views, home


def _graph_layout(groups, stacked):
    """Positions for every file. `groups` is an ordered list of (name, files).

    Layers are stacked top to bottom. Folders fill rows from left to right,
    and the row width follows the total size so the drawing stays landscape.
    """
    sizes = []
    for _, members in groups:
        columns = min(len(members), max(6, math.ceil(math.sqrt(len(members) * 4)))) if stacked \
            else math.ceil(math.sqrt(len(members)))
        rows = math.ceil(len(members) / columns)
        sizes.append((
            columns,
            columns * CELL_WIDTH + 2 * BOX_PADDING,
            rows * CELL_HEIGHT + 2 * BOX_PADDING + BOX_TITLE,
        ))
    widest = max((width for _, width, _ in sizes), default=0)
    area = sum((width + BOX_GAP) * (height + BOX_GAP) for _, width, height in sizes)
    row_width = max(widest, math.sqrt(area * 3))

    boxes, positions = [], {}
    x = y = row_height = 0
    for (name, members), (columns, width, height) in zip(groups, sizes):
        if x and (stacked or x + width > row_width):
            x, y, row_height = 0, y + row_height + BOX_GAP, 0
        left = (widest - width) / 2 if stacked else x
        boxes.append({"name": name, "count": len(members), "x": left, "y": y, "width": width, "height": height})
        for number, path in enumerate(members):
            positions[path] = [
                left + BOX_PADDING + (number % columns + 0.5) * CELL_WIDTH,
                y + BOX_PADDING + BOX_TITLE + (number // columns + 0.5) * CELL_HEIGHT,
            ]
        x += width + BOX_GAP
        row_height = max(row_height, height)
    return {"boxes": boxes, "positions": positions}


def build_graph_view(analysis, comparison=None):
    dependency_graph = analysis.get("dependency_graph") or {}
    resolved_graph = analysis.get("resolved_graph") or {}
    files = sorted(dependency_graph)
    file_set = set(files)
    chain = _layer_chain(analysis)
    layered = len(chain) >= 2
    rank = {name: position for position, name in enumerate(chain)}

    def layer_of(path):
        layer = (dependency_graph.get(path) or {}).get("layer")
        return layer if layer in rank else OTHER_FILES

    drift_items = list((comparison or {}).get("drift") or [])
    existing_items = list(analysis.get("issues") or [])
    drift_pairs = _finding_pairs(drift_items)
    existing_pairs = _finding_pairs(existing_items)
    findings = {}
    for kind, items in (("drift", drift_items), ("existing", existing_items)):
        for item in items:
            if kind == "existing" and _finding_pairs([item]).keys() & drift_pairs.keys():
                continue  # the same problem, already listed as new drift
            findings.setdefault(item.get("file"), []).append({
                "kind": kind,
                "type": item.get("issue_type") or "",
                "text": item.get("problem") or item.get("reason") or "",
            })

    graph = {source: sorted({t for t in resolved_graph.get(source) or [] if t in file_set}) for source in files}
    cycle_groups = _strongly_connected(graph)
    in_cycle = {member: number for number, group in enumerate(cycle_groups, start=1) for member in group}

    imports = []
    counts = {status: 0 for status in STATUS_ORDER}
    for source in files:
        details = (dependency_graph.get(source) or {}).get("import_details") or []
        for target in graph[source]:
            kind, lines = _edge_kind(details, target)
            pair = (source, target)
            if pair in drift_pairs:
                status = "drift"
            elif pair in existing_pairs:
                status = "violation"
            elif in_cycle.get(source) and in_cycle.get(source) == in_cycle.get(target):
                status = "cycle"
            elif layered and rank.get(layer_of(target), len(rank)) < rank.get(layer_of(source), -1):
                status = "upward"
            else:
                status = "normal"
            counts[status] += 1
            finding = drift_pairs.get(pair) or existing_pairs.get(pair) or {}
            imports.append({
                "source": source,
                "target": target,
                "status": status,
                "soft": kind == "soft",
                "line": lines[0] if lines else 1,
                "problem": finding.get("problem") or finding.get("reason") or "",
            })

    if layered:
        start, views, home = _layer_views(files, imports, chain, layer_of)
    else:
        start, views, home = _folder_views(files, imports)

    grouped = {}
    for path in files:
        name = layer_of(path) if layered else (path.rpartition("/")[0] or "Top folder")
        grouped.setdefault(name, []).append(path)
    order = [name for name in chain + [OTHER_FILES] if name in grouped] if layered else sorted(grouped)

    return {
        "layered": layered,
        "chain": chain,
        "start": start,
        "views": views,
        "graph": _graph_layout([(name, grouped[name]) for name in order], layered),
        "files": {
            path: {
                "home": home[path],
                "findings": findings.get(path, [])[:8],
                "parseError": str((dependency_graph.get(path) or {}).get("parse_error") or ""),
            }
            for path in files
        },
        "imports": imports,
        "file_count": len(files),
        "import_count": len(imports),
        "cycle_groups": cycle_groups,
        "counts": counts,
        "has_review": comparison is not None,
    }
