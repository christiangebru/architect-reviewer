"""Go import parsing and resolution.

Go imports name packages by import path. A path inside the project's module
(from the nearest go.mod) maps to a directory; the importing file depends on
every non-test .go file in that directory.
"""
import os
import re

from adre.parsers.javascript import strip_comments
from adre.paths import posix_path


GO_EXTENSIONS = {".go"}
MODULE_PATTERN = re.compile(r"^\s*module\s+(\S+)", re.M)
IMPORT_BLOCK_PATTERN = re.compile(r"\bimport\s*\((.*?)\)", re.S)
IMPORT_SPEC_PATTERN = re.compile(r"""(?:^|\n)\s*(?:[\w.]+\s+)?"([^"]+)\"""")
SINGLE_IMPORT_PATTERN = re.compile(r"""\bimport\s+(?:[\w.]+\s+)?"([^"]+)\"""")
PACKAGE_PATTERN = re.compile(r"^\s*package\s+(\w+)", re.M)
FUNC_PATTERN = re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", re.M)
TYPE_PATTERN = re.compile(r"^type\s+([A-Za-z_]\w*)\s+(struct|interface)", re.M)


def parse_go_file(file_path, rel_path, max_bytes=512000):
    record = {
        "path": rel_path,
        "language": "go",
        "imports": [],
        "import_details": [],
        "symbols": [],
        "parse_error": None,
        "package": "",
    }
    try:
        with open(file_path, "r", encoding="utf-8") as handle:
            source = handle.read(max_bytes + 1)
    except (OSError, UnicodeDecodeError) as exc:
        record["parse_error"] = str(exc)
        return record
    if len(source.encode("utf-8", errors="ignore")) > max_bytes:
        record["parse_error"] = "file exceeds analysis size limit"
        return record

    code = strip_comments(source)
    package = PACKAGE_PATTERN.search(code)
    if package:
        record["package"] = package.group(1)

    found = {}
    for block in IMPORT_BLOCK_PATTERN.finditer(code):
        for spec in IMPORT_SPEC_PATTERN.finditer(block.group(1)):
            found[block.start(1) + spec.start(1)] = spec.group(1)
    for match in SINGLE_IMPORT_PATTERN.finditer(code):
        found.setdefault(match.start(1), match.group(1))
    for position in sorted(found):
        path = found[position]
        line = code.count("\n", 0, position) + 1
        record["imports"].append(path)
        record["import_details"].append({
            "module": path,
            "names": [],
            "line": line,
            "level": 0,
            "kind": "import",
            "raw": 'import "{0}"'.format(path),
            "type_only": False,
            "deferred": False,
        })

    for pattern, kind in ((TYPE_PATTERN, "class"), (FUNC_PATTERN, "function")):
        for match in pattern.finditer(code):
            record["symbols"].append({
                "name": match.group(1),
                "kind": kind,
                "line": code.count("\n", 0, match.start(1)) + 1,
                "loc": 1,
                "complexity": 0,
            })
    return record


def is_go_file(path):
    return os.path.splitext(path)[1].lower() in GO_EXTENSIONS


def nearest_go_module(rel_path, project_root, cache):
    """{"module": import path, "root": project-relative dir} from the closest go.mod."""
    root = os.path.realpath(project_root)
    directory = os.path.dirname(rel_path)
    visited = []
    result = None
    while True:
        if directory in cache:
            result = cache[directory]
            break
        visited.append(directory)
        candidate = os.path.join(root, directory, "go.mod")
        if os.path.isfile(candidate) and not os.path.islink(candidate):
            try:
                with open(candidate, "r", encoding="utf-8") as handle:
                    match = MODULE_PATTERN.search(strip_comments(handle.read(65536)))
            except (OSError, UnicodeDecodeError):
                match = None
            if match:
                result = {"module": match.group(1).strip('"'), "root": directory}
            break
        if not directory:
            break
        directory = os.path.dirname(directory)
    for item in visited:
        cache[item] = result
    return result


def build_go_index(records):
    """Return directory -> [go files] for Go source records."""
    by_dir = {}
    for path in records:
        if is_go_file(path):
            by_dir.setdefault(os.path.dirname(path), []).append(path)
    for files in by_dir.values():
        files.sort()
    return by_dir


def resolve_go_import(detail, from_file, record, by_dir):
    module_info = (record or {}).get("go_module")
    import_path = (detail.get("module") or "").strip()
    if not module_info or not import_path:
        return []
    module = module_info["module"]
    if import_path == module:
        relative = ""
    elif import_path.startswith(module + "/"):
        relative = import_path[len(module) + 1:]
    else:
        return []  # standard library or third-party module
    directory = posix_path(os.path.normpath(os.path.join(module_info["root"], relative))) if (module_info["root"] or relative) else ""
    if directory == ".":
        directory = ""
    return [path for path in by_dir.get(directory, []) if path != from_file]
