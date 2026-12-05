import os
from collections import defaultdict, deque

from adre.core.config import MAX_INDIRECT_CHAINS, MAX_INDIRECT_GRAPH_SIZE
from adre.core.incremental import build_incremental_index
from adre.core.layers import get_layer
from adre.parsers import collect_source_files, parse_source_file
from adre.parsers.go import build_go_index, is_go_file, resolve_go_import
from adre.parsers.jvm import build_jvm_index, is_jvm_file, resolve_jvm_import
from adre.parsers.javascript import JS_EXTENSIONS, resolve_javascript_specifier
from adre.parsers.python import absolute_python_module, python_module_from_path


def get_imports(file_path):
    record = parse_source_file(file_path, os.path.basename(file_path))
    if not record:
        return []
    return list(record.get("imports") or [])


def collect_python_files(project_root):
    files, _, _ = collect_source_files(project_root)
    return [(path, rel) for path, rel in files if rel.endswith(".py")]


def build_project_index(project_root, rules=None, persist_cache=True, reuse_cache=True):
    return build_incremental_index(
        project_root,
        rules=rules,
        persist_cache=persist_cache,
        reuse_cache=reuse_cache,
    )


def build_dependency_graph(project_root, rules=None):
    dependency_graph, _meta = build_project_index(project_root, rules=rules)
    return dependency_graph


def graph_records(dependency_graph):
    return {
        path: data
        for path, data in dependency_graph.items()
        if isinstance(data, dict) and "imports" in data
    }


def build_module_index(dependency_graph):
    module_index = {}
    records = graph_records(dependency_graph)
    for file_path in records:
        if not file_path.endswith(".py"):
            continue
        module_name = python_module_from_path(file_path)
        module_index[module_name] = file_path
        if module_name.endswith(".__init__"):
            module_index[module_name.replace(".__init__", "")] = file_path
    return module_index


def unique_module_suffix_match(resolved_name, module_index):
    """Match `app.foo` to `backend.app.foo` or `src.app.foo` when unique.

    src-layout and backend-layout packages are imported without the extra
    directory prefix. Refuse to guess when more than one file matches.
    """
    if not resolved_name or "." not in resolved_name:
        return None
    suffix = "." + resolved_name
    hits = []
    seen = set()
    for name, path in module_index.items():
        if name == resolved_name or name.endswith(suffix):
            if path not in seen:
                seen.add(path)
                hits.append(path)
    if len(hits) == 1:
        return hits[0]
    return None


def _exact_or_suffix(name, module_index):
    if not name:
        return None
    if name in module_index:
        return module_index[name]
    return unique_module_suffix_match(name, module_index)


def _resolve_python_module(resolved_name, module_index):
    """Resolve a dotted module name, falling back to the deepest known package."""
    if not resolved_name or resolved_name == ".":
        return None
    hit = _exact_or_suffix(resolved_name, module_index)
    if hit:
        return hit
    parts = resolved_name.split(".")
    for index in range(len(parts) - 1, 0, -1):
        candidate = ".".join(parts[:index])
        if candidate in module_index:
            return module_index[candidate]
    return None


def _is_from_import(detail):
    kind = detail.get("kind")
    if kind:
        return kind == "from"
    return (detail.get("raw") or "").startswith("from ")


def resolve_python_import(detail, from_file, module_index):
    """Return the project files a Python import statement depends on.

    `from pkg import name` depends on `pkg/name.py` when `name` is a submodule
    (this also works for namespace packages without `__init__.py`), and on
    `pkg` itself for names that are plain attributes of the package.
    """
    module = detail.get("module") or ""
    level = detail.get("level") or 0
    base = absolute_python_module(from_file, module, level) if (level and from_file) else module

    targets = []
    attribute_names = []
    if _is_from_import(detail):
        for name in detail.get("names") or []:
            if not name or name == "*":
                attribute_names.append(name)
                continue
            submodule = "{0}.{1}".format(base, name) if base else name
            hit = _exact_or_suffix(submodule, module_index)
            if hit:
                targets.append(hit)
            else:
                attribute_names.append(name)
    if attribute_names or not targets:
        hit = _resolve_python_module(base, module_index)
        if hit:
            targets.append(hit)
    return targets


def resolve_import_to_file(import_name, module_index, from_file=None, level=0, dependency_graph=None, module_resolution=None):
    if from_file and _is_javascript_file(from_file):
        file_index = set(graph_records(dependency_graph or {}).keys()) if dependency_graph is not None else set(module_index.values())
        return resolve_javascript_specifier(from_file, import_name, file_index, module_resolution)

    resolved_name = import_name
    if from_file and from_file.endswith(".py") and level:
        resolved_name = absolute_python_module(from_file, import_name, level)
    return _resolve_python_module(resolved_name, module_index)


def _is_javascript_file(path):
    return os.path.splitext(path)[1].lower() in JS_EXTENSIONS


def is_runtime_import(detail):
    """False for imports that never execute at module load time.

    Type-only imports (`if TYPE_CHECKING:`, TypeScript `import type`) are
    erased, and function-local or dynamic imports run later, so neither can
    form an import-time cycle.
    """
    if not isinstance(detail, dict):
        return True
    return not (detail.get("type_only") or detail.get("deferred"))


def build_graph(dependency_graph, runtime_only=False):
    """Resolve imports to project files.

    With runtime_only=True, imports that do not run at module load time are
    left out; that graph is the one used for cycle detection.
    """
    graph = {}
    records = graph_records(dependency_graph)
    module_index = build_module_index(dependency_graph)
    file_index = set(records.keys())
    jvm_by_name, jvm_by_package = build_jvm_index(records)
    go_by_dir = build_go_index(records)

    for file_path, data in records.items():
        graph[file_path] = set()
        details = data.get("import_details") or [
            {"module": imported, "level": 0} for imported in data.get("imports", [])
        ]
        javascript = _is_javascript_file(file_path)
        for detail in details:
            if runtime_only and not is_runtime_import(detail):
                continue
            if javascript:
                hit = resolve_javascript_specifier(
                    file_path,
                    detail.get("module") or "",
                    file_index,
                    data.get("module_resolution"),
                )
                resolved_files = [hit] if hit else []
            elif file_path.endswith(".py"):
                resolved_files = resolve_python_import(detail, file_path, module_index)
            elif is_jvm_file(file_path):
                resolved_files = resolve_jvm_import(detail, jvm_by_name, jvm_by_package)
            elif is_go_file(file_path):
                resolved_files = resolve_go_import(detail, file_path, data, go_by_dir)
            else:
                resolved_files = []
            if not runtime_only and isinstance(detail, dict) and data.get("import_details"):
                detail["resolved"] = list(resolved_files)
            for resolved_file in resolved_files:
                if resolved_file != file_path and resolved_file in records:
                    graph[file_path].add(resolved_file)
    return graph


def strongly_connected_components(graph):
    """Tarjan's algorithm, iterative so deep import chains cannot overflow the stack."""
    index_of = {}
    lowlink = {}
    on_stack = set()
    stack = []
    components = []
    counter = 0

    for root in sorted(graph):
        if root in index_of:
            continue
        work = [(root, iter(sorted(n for n in graph.get(root, ()) if n in graph)))]
        index_of[root] = lowlink[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, neighbors = work[-1]
            advanced = False
            for neighbor in neighbors:
                if neighbor not in index_of:
                    index_of[neighbor] = lowlink[neighbor] = counter
                    counter += 1
                    stack.append(neighbor)
                    on_stack.add(neighbor)
                    work.append((neighbor, iter(sorted(n for n in graph.get(neighbor, ()) if n in graph))))
                    advanced = True
                    break
                if neighbor in on_stack:
                    lowlink[node] = min(lowlink[node], index_of[neighbor])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                lowlink[parent] = min(lowlink[parent], lowlink[node])
            if lowlink[node] == index_of[node]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                components.append(sorted(component))
    return components


def detect_cycle_groups(graph):
    """Groups of files that import each other, directly or indirectly.

    Each group is a strongly connected component with more than one file.
    Groups are stable: adding or removing an edge inside a group does not
    change it, unlike an enumeration of individual cycles.
    """
    groups = [component for component in strongly_connected_components(graph) if len(component) > 1]
    return sorted(groups, key=lambda group: (-len(group), group))


def shortest_cycle_through(graph, node, members=None):
    """Shortest closed path node -> ... -> node, staying inside `members`."""
    allowed = set(members) if members is not None else None
    previous = {}
    queue = deque()
    for neighbor in sorted(graph.get(node, ())):
        if allowed is not None and neighbor not in allowed:
            continue
        if neighbor == node:
            return [node, node]
        if neighbor not in previous:
            previous[neighbor] = node
            queue.append(neighbor)
    while queue:
        current = queue.popleft()
        for neighbor in sorted(graph.get(current, ())):
            if allowed is not None and neighbor not in allowed:
                continue
            if neighbor == node:
                path = [current]
                while path[-1] != node:
                    path.append(previous[path[-1]])
                path.reverse()
                return path + [node]
            if neighbor not in previous:
                previous[neighbor] = current
                queue.append(neighbor)
    return None


def detect_cycles(graph):
    """One representative cycle per cycle group, through the group's first file."""
    cycles = []
    for group in detect_cycle_groups(graph):
        cycle = shortest_cycle_through(graph, group[0], group)
        if cycle:
            cycles.append(cycle)
    return cycles


def detect_indirect_dependencies(graph, max_depth=4):
    if len(graph) > MAX_INDIRECT_GRAPH_SIZE:
        return []

    chains = []
    seen = set()

    def dfs(node, path):
        if len(chains) >= MAX_INDIRECT_CHAINS:
            return
        if len(path) > max_depth:
            return
        for neighbor in sorted(graph.get(node, [])):
            if neighbor in path:
                continue
            next_path = path + [neighbor]
            if len(next_path) >= 3:
                chain_key = tuple(next_path)
                if chain_key not in seen:
                    seen.add(chain_key)
                    chains.append(next_path)
                    if len(chains) >= MAX_INDIRECT_CHAINS:
                        return
            dfs(neighbor, next_path)

    for node in sorted(graph):
        dfs(node, [node])
        if len(chains) >= MAX_INDIRECT_CHAINS:
            break
    return sorted(chains, key=lambda chain: (-len(chain), chain))


def find_hotspot_files(graph, limit=10):
    inbound_counts = defaultdict(int)
    dependents = defaultdict(list)

    for source, targets in graph.items():
        for target in targets:
            inbound_counts[target] += 1
            dependents[target].append(source)

    hotspots = []
    for file_path, count in inbound_counts.items():
        if count < 2:
            continue
        hotspots.append({
            "file": file_path,
            "dependency_count": count,
            "dependents": sorted(dependents[file_path]),
        })

    return sorted(
        hotspots,
        key=lambda item: (-item["dependency_count"], item["file"]),
    )[:limit]


def dependency_graph_edges(dependency_graph):
    edges = set()
    resolved = build_graph(dependency_graph)
    for source, targets in resolved.items():
        for target in sorted(targets):
            edges.add((source, target))
    return edges
