import ast
import os


def _read_source(file_path, max_bytes):
    with open(file_path, "r", encoding="utf-8") as handle:
        return handle.read(max_bytes + 1)


def parse_python_file(file_path, rel_path, max_bytes=512000):
    record = {
        "path": rel_path,
        "language": "python",
        "imports": [],
        "import_details": [],
        "symbols": [],
        "parse_error": None,
    }

    try:
        source = _read_source(file_path, max_bytes)
    except (OSError, UnicodeDecodeError) as exc:
        record["parse_error"] = str(exc)
        return record

    if len(source.encode("utf-8", errors="ignore")) > max_bytes:
        record["parse_error"] = "file exceeds analysis size limit"
        return record

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        record["parse_error"] = "syntax error: {0}".format(exc.msg or "invalid Python")
        return record
    except (ValueError, RecursionError, MemoryError) as exc:
        record["parse_error"] = "could not parse: {0}".format(exc.__class__.__name__)
        return record

    for node, type_only, deferred in _iter_imports(tree):
        flags = {"type_only": type_only, "deferred": deferred}
        if isinstance(node, ast.Import):
            for alias in node.names:
                record["import_details"].append(dict({
                    "module": alias.name,
                    "names": [alias.asname or alias.name],
                    "line": getattr(node, "lineno", 1),
                    "level": 0,
                    "kind": "import",
                    "raw": "import {0}".format(alias.name),
                }, **flags))
                record["imports"].append(alias.name)
        else:
            module = node.module or ""
            names = [alias.name for alias in node.names]
            record["import_details"].append(dict({
                "module": module,
                "names": names,
                "line": getattr(node, "lineno", 1),
                "level": node.level or 0,
                "kind": "from",
                "raw": "from {0}{1} import {2}".format(
                    "." * (node.level or 0),
                    module,
                    ", ".join(names),
                ),
            }, **flags))
            if module or node.level:
                record["imports"].append(module or ".")

    for node in getattr(tree, "body", []):
        if isinstance(node, ast.ClassDef):
            record["symbols"].append({
                "name": node.name,
                "kind": "class",
                "line": getattr(node, "lineno", 1),
                "loc": _node_loc(node),
                "complexity": _complexity(node),
            })
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            record["symbols"].append({
                "name": node.name,
                "kind": "function",
                "line": getattr(node, "lineno", 1),
                "loc": _node_loc(node),
                "complexity": _complexity(node),
            })

    return record


def _is_type_checking_test(test):
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


def _iter_imports(tree):
    """Yield (import_node, type_only, deferred) without recursion.

    type_only: inside an `if TYPE_CHECKING:` block, never executed at runtime.
    deferred: inside a function body, executed only when the function runs,
    so it cannot take part in an import-time cycle.
    """
    stack = [(tree, False, False)]
    while stack:
        node, type_only, deferred = stack.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node, type_only, deferred
            continue
        if isinstance(node, ast.If) and _is_type_checking_test(node.test):
            children = [(child, True, deferred) for child in node.body]
            children += [(child, type_only, deferred) for child in node.orelse]
        else:
            in_function = deferred or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            children = [(child, type_only, in_function) for child in ast.iter_child_nodes(node)]
        stack.extend(reversed(children))


def _node_loc(node):
    start = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", start)
    return max(1, end - start + 1)


def _complexity(node):
    count = 0
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.BoolOp)):
            count += 1
    return count


def python_module_from_path(rel_path):
    if rel_path.endswith("__init__.py"):
        module_path = os.path.dirname(rel_path)
    else:
        module_path = rel_path[:-3] if rel_path.endswith(".py") else rel_path
    return module_path.replace(os.sep, ".").replace("/", ".")


def absolute_python_module(from_rel_path, module, level):
    if not level:
        return module
    package_parts = [part for part in os.path.dirname(from_rel_path).replace("\\", "/").split("/") if part]
    drop = level - 1
    if drop > len(package_parts):
        return module
    base = package_parts[:len(package_parts) - drop]
    if module:
        return ".".join(base + module.split("."))
    return ".".join(base)
