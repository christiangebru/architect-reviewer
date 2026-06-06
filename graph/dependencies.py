import ast
import os
from collections import defaultdict

from core.config import SKIP_DIRS


def get_imports(file_path):
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=file_path)

        imports = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for n in node.names:
                    imports.append(n.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(node.module)

        return imports
    except Exception:
        return []


def get_layer(file_path, rules=None):
    parts = file_path.split(os.sep)
    layer_aliases = {}

    if rules:
        layer_aliases = rules.get("layer_aliases", {})

    if layer_aliases:
        normalized_parts = {part.lower().replace("-", "_") for part in parts}
        for layer, aliases in layer_aliases.items():
            if normalized_parts & set(aliases):
                return layer

    for p in parts:
        if p in ["routes", "services", "models"]:
            return p

    return "root"


def collect_python_files(project_root):
    files = []

    for root, dirs, filenames in os.walk(project_root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for f in filenames:
            if not f.endswith(".py"):
                continue

            file_path = os.path.join(root, f)
            rel_path = os.path.relpath(file_path, project_root)
            files.append((file_path, rel_path))

    return files


def build_dependency_graph(project_root, rules=None):
    dependency_graph = {}

    for file_path, rel_path in collect_python_files(project_root):
        dependency_graph[rel_path] = {
            "layer": get_layer(rel_path, rules=rules),
            "imports": get_imports(file_path)
        }

    return dependency_graph


def module_name_from_path(file_path):
    if file_path.endswith("__init__.py"):
        module_path = os.path.dirname(file_path)
    else:
        module_path = file_path[:-3]

    return module_path.replace(os.sep, ".")


def build_module_index(dependency_graph):
    module_index = {}

    for file_path in dependency_graph:
        module_name = module_name_from_path(file_path)
        module_index[module_name] = file_path

        if module_name.endswith(".__init__"):
            module_index[module_name.replace(".__init__", "")] = file_path

    return module_index


def resolve_import_to_file(import_name, module_index):
    candidates = [import_name]
    parts = import_name.split(".")

    for i in range(len(parts), 0, -1):
        candidates.append(".".join(parts[:i]))

    for candidate in candidates:
        if candidate in module_index:
            return module_index[candidate]

    return None


def build_graph(dependency_graph):
    graph = {}
    module_index = build_module_index(dependency_graph)

    for file, data in dependency_graph.items():
        graph[file] = set()

        for imp in data["imports"]:
            resolved_file = resolve_import_to_file(imp, module_index)

            if resolved_file and resolved_file != file:
                graph[file].add(resolved_file)

    return graph


def detect_cycles(graph):
    visited = set()
    stack = set()
    cycles = []

    def dfs(node, path):
        if node in stack:
            cycle_start = path.index(node)
            cycles.append(path[cycle_start:] + [node])
            return

        if node in visited:
            return

        visited.add(node)
        stack.add(node)

        for neighbor in graph.get(node, []):
            if neighbor in graph:
                dfs(neighbor, path + [neighbor])

        stack.remove(node)

    for node in graph:
        dfs(node, [node])

    return cycles


def detect_indirect_dependencies(graph, max_depth=4):
    chains = []
    seen = set()

    def dfs(node, path):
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

            dfs(neighbor, next_path)

    for node in sorted(graph):
        dfs(node, [node])

    return sorted(chains, key=lambda chain: (-len(chain), chain))


def find_hotspot_files(graph, limit=10):
    inbound_counts = defaultdict(int)
    dependents = defaultdict(list)

    for source, targets in graph.items():
        for target in targets:
            inbound_counts[target] += 1
            dependents[target].append(source)

    hotspots = []

    for file, count in inbound_counts.items():
        hotspots.append({
            "file": file,
            "dependency_count": count,
            "dependents": sorted(dependents[file])
        })

    return sorted(
        hotspots,
        key=lambda item: (-item["dependency_count"], item["file"])
    )[:limit]


def dependency_graph_edges(dependency_graph):
    edges = set()
    module_index = build_module_index(dependency_graph)

    for file, data in dependency_graph.items():
        for imported in data.get("imports", []):
            resolved_import = resolve_import_to_file(imported, module_index) or imported
            edges.add((file, resolved_import))

    return edges
