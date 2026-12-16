import bisect
import json
import os
import re

from adre.paths import posix_path


JS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
RESOLVE_EXTENSIONS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]
INDEX_FILES = ["index" + extension for extension in RESOLVE_EXTENSIONS]
# TypeScript ESM code imports "./x.js" while the source file is x.ts.
JS_TO_TS_EXTENSIONS = {
    ".js": [".ts", ".tsx"],
    ".jsx": [".tsx"],
    ".mjs": [".mts"],
    ".cjs": [".cts"],
}
CONFIG_FILENAMES = ("tsconfig.json", "jsconfig.json")
MAX_EXTENDS_DEPTH = 5

# Patterns run over the whole comment-stripped source, so statements may span
# lines (Prettier breaks long import lists across lines).
# Patterns run over the whole comment-stripped source, so statements may span
# lines (Prettier breaks long import lists across lines). Each pattern names
# the specifier group "spec".
STATIC_IMPORT = re.compile(
    # import x from 'm' / import { a,\n b } from 'm' / export * from 'm' / import type T from 'm'
    r"""\b(?:import|export)\s+(?P<type>type\s+)?(?P<clause>[\w\s{},*$]*?)\bfrom\s*(?P<q>['"])(?P<spec>[^'"\n]+)(?P=q)"""
)
SIDE_EFFECT_IMPORT = re.compile(r"""\bimport\s*(?P<q>['"])(?P<spec>[^'"\n]+)(?P=q)""")
REQUIRE_CALL = re.compile(r"""\brequire\s*\(\s*(?P<q>['"])(?P<spec>[^'"\n]+)(?P=q)\s*\)""")
DYNAMIC_IMPORT = re.compile(r"""\bimport\s*\(\s*(?P<q>['"])(?P<spec>[^'"\n]+)(?P=q)\s*\)""")
IMPORT_PATTERNS = [STATIC_IMPORT, SIDE_EFFECT_IMPORT, REQUIRE_CALL, DYNAMIC_IMPORT]


def _type_only_clause(match):
    """True for `import type …` and `import { type A, type B } from …`.

    TypeScript erases these, so they never load the module at runtime.
    """
    clause = (match.group("clause") or "").strip()
    if match.group("type"):
        # `import type from './x'` is a default import named "type".
        return bool(clause)
    if not clause.startswith("{") or not clause.endswith("}"):
        return False
    specifiers = [item.strip() for item in clause[1:-1].split(",") if item.strip()]
    return bool(specifiers) and all(item.startswith("type ") for item in specifiers)


STATEMENT_KEYWORD = re.compile(r"\b(?:import|export|require)\b")

SYMBOL_PATTERNS = [
    (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_][\w]*)"), "class"),
    (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][\w]*)"), "function"),
    (re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][\w]*)\s*="), "function"),
]


def strip_comments(source):
    """Blank out // and /* */ comments, keeping strings and line numbers intact."""
    out = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        nxt = source[index + 1] if index + 1 < length else ""
        if char == "/" and nxt == "/":
            end = source.find("\n", index)
            end = length if end == -1 else end
            out.append(" " * (end - index))
            index = end
        elif char == "/" and nxt == "*":
            end = source.find("*/", index + 2)
            end = length if end == -1 else end + 2
            out.append("".join("\n" if c == "\n" else " " for c in source[index:end]))
            index = end
        elif char in {"'", '"', "`"}:
            end = index + 1
            while end < length:
                current = source[end]
                if current == "\\":
                    end += 2
                    continue
                if current == char:
                    end += 1
                    break
                if current == "\n" and char != "`":
                    break
                end += 1
            out.append(source[index:end])
            index = end
        else:
            out.append(char)
            index += 1
    return "".join(out)


def parse_javascript_file(file_path, rel_path, max_bytes=512000):
    language = "typescript" if os.path.splitext(rel_path)[1].lower() in {".ts", ".tsx", ".mts", ".cts"} else "javascript"
    record = {
        "path": rel_path,
        "language": language,
        "imports": [],
        "import_details": [],
        "symbols": [],
        "parse_error": None,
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
    lines = source.splitlines()
    line_starts = [0]
    for position, char in enumerate(code):
        if char == "\n":
            line_starts.append(position + 1)

    found = {}
    for pattern in IMPORT_PATTERNS:
        for match in pattern.finditer(code):
            position = match.start("spec")
            if position in found:
                continue
            statement_start = match.start()
            keywords = list(STATEMENT_KEYWORD.finditer(code, match.start(), position))
            if keywords:
                statement_start = keywords[-1].start()
            type_only = pattern is STATIC_IMPORT and _type_only_clause(match)
            deferred = pattern is DYNAMIC_IMPORT
            found[position] = (match.group("spec"), statement_start, type_only, deferred)

    for position in sorted(found):
        specifier, statement_start, type_only, deferred = found[position]
        line_number = bisect.bisect_right(line_starts, position)
        statement_line = bisect.bisect_right(line_starts, statement_start)
        raw = " ".join(
            part.strip() for part in lines[statement_line - 1:line_number] if part.strip()
        )
        record["imports"].append(specifier)
        record["import_details"].append({
            "module": specifier,
            "names": [],
            "line": statement_line,
            "level": 1 if specifier.startswith(".") else 0,
            "raw": raw[:200],
            "type_only": type_only,
            "deferred": deferred,
        })

    for line_number, line in enumerate(lines, start=1):
        for pattern, kind in SYMBOL_PATTERNS:
            match = pattern.match(line)
            if match:
                record["symbols"].append({
                    "name": match.group(1),
                    "kind": kind,
                    "line": line_number,
                    "loc": 1,
                    "complexity": 0,
                })
                break

    return record


def _candidate_files(joined):
    candidates = []
    base, ext = os.path.splitext(joined)
    ext = ext.lower()
    if ext in JS_EXTENSIONS:
        candidates.append(joined)
        for ts_ext in JS_TO_TS_EXTENSIONS.get(ext, []):
            candidates.append(base + ts_ext)
    for extension in RESOLVE_EXTENSIONS:
        candidates.append(joined + extension)
    for index_name in INDEX_FILES:
        candidates.append(index_name if joined == "." else joined + "/" + index_name)
    return candidates


def _first_existing(joined, file_index):
    joined = posix_path(os.path.normpath(joined))
    if joined.startswith("../") or joined == "..":
        return None
    for candidate in _candidate_files(joined):
        if candidate in file_index:
            return candidate
    return None


def _match_path_pattern(pattern, specifier):
    if "*" not in pattern:
        return "" if pattern == specifier else None
    prefix, _, suffix = pattern.partition("*")
    if (
        specifier.startswith(prefix)
        and specifier.endswith(suffix)
        and len(specifier) >= len(prefix) + len(suffix)
    ):
        return specifier[len(prefix):len(specifier) - len(suffix)]
    return None


def resolve_javascript_specifier(from_rel_path, specifier, file_index, module_resolution=None):
    if not specifier:
        return None

    if specifier.startswith("."):
        from_dir = os.path.dirname(from_rel_path)
        return _first_existing(os.path.join(from_dir, specifier), file_index)

    if not module_resolution:
        return None

    # tsconfig/jsconfig "paths": the longest matching prefix wins, as in tsc.
    matches = []
    for pattern, targets in module_resolution.get("paths") or []:
        captured = _match_path_pattern(pattern, specifier)
        if captured is None:
            continue
        prefix_length = len(pattern.partition("*")[0])
        matches.append((-prefix_length, pattern, captured, targets))
    for _, _pattern, captured, targets in sorted(matches, key=lambda item: item[0]):
        for target in targets:
            substituted = target.replace("*", captured, 1)
            hit = _first_existing(substituted, file_index)
            if hit:
                return hit

    base_url = module_resolution.get("base_url")
    if base_url is not None:
        return _first_existing(os.path.join(base_url, specifier), file_index)
    return None


# --- tsconfig / jsconfig loading -------------------------------------------


def _load_jsonc(path):
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read(512000)
    text = strip_comments(text)
    text = re.sub(r",(\s*[}\]])", r"\1", text)
    data = json.loads(text)
    return data if isinstance(data, dict) else {}


def _read_compiler_options(config_path, project_root, depth=0):
    """Return (base_url, paths, paths_dir) merged across relative `extends`.

    As in tsc, `paths` targets resolve against `baseUrl` when one is set
    anywhere in the chain, otherwise against the directory of the config
    that declared `paths`.
    """
    try:
        data = _load_jsonc(config_path)
    except (OSError, UnicodeDecodeError, ValueError):
        return None, None, None

    config_dir = os.path.dirname(config_path)
    base_url = None
    paths = None
    paths_dir = None

    extends = data.get("extends")
    parents = extends if isinstance(extends, list) else [extends] if extends else []
    for parent in parents:
        if depth >= MAX_EXTENDS_DEPTH or not isinstance(parent, str) or not parent.startswith("."):
            continue
        parent_path = os.path.realpath(os.path.join(config_dir, parent))
        if not parent_path.endswith(".json"):
            parent_path += ".json"
        if not _inside(parent_path, project_root) or not os.path.isfile(parent_path):
            continue
        parent_base, parent_paths, parent_paths_dir = _read_compiler_options(parent_path, project_root, depth + 1)
        if parent_base is not None:
            base_url = parent_base
        if parent_paths is not None:
            paths, paths_dir = parent_paths, parent_paths_dir

    options = data.get("compilerOptions") or {}
    if isinstance(options, dict):
        if isinstance(options.get("baseUrl"), str):
            base_url = os.path.normpath(os.path.join(config_dir, options["baseUrl"]))
        if isinstance(options.get("paths"), dict):
            paths, paths_dir = options["paths"], config_dir
    return base_url, paths, paths_dir


def _inside(path, root):
    path = os.path.realpath(path)
    root = os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def _to_project_rel(absolute, project_root):
    rel = os.path.relpath(absolute, project_root)
    return "" if rel == "." else posix_path(rel)


def load_module_resolution(config_path, project_root):
    """Normalize a tsconfig/jsconfig into project-relative resolution rules."""
    root = os.path.realpath(project_root)
    base_url, paths, paths_dir = _read_compiler_options(os.path.realpath(config_path), root)
    if base_url is None and not paths:
        return None
    paths_base = base_url if base_url is not None else paths_dir
    resolution = {"config": _to_project_rel(os.path.realpath(config_path), root)}
    if base_url is not None:
        resolution["base_url"] = _to_project_rel(base_url, root)
    rules = []
    for pattern, targets in (paths or {}).items():
        if not isinstance(pattern, str) or not isinstance(targets, list):
            continue
        normalized = [
            _to_project_rel(os.path.normpath(os.path.join(paths_base, target)), root)
            for target in targets
            if isinstance(target, str)
        ]
        if normalized:
            rules.append([pattern, normalized])
    resolution["paths"] = rules
    return resolution


def nearest_config(rel_path, project_root, cache):
    """Resolution rules from the closest tsconfig.json/jsconfig.json above the file.

    Like tsc, the nearest config wins even when it declares no aliases; it
    reaches a parent config only through `extends`. Returns None when no
    config applies or it declares neither `baseUrl` nor `paths`.
    """
    root = os.path.realpath(project_root)
    directory = os.path.dirname(rel_path)
    visited = []
    result = None
    while True:
        if directory in cache:
            result = cache[directory]
            break
        visited.append(directory)
        absolute_dir = os.path.join(root, directory)
        found = False
        for name in CONFIG_FILENAMES:
            candidate = os.path.join(absolute_dir, name)
            if os.path.isfile(candidate) and not os.path.islink(candidate):
                result = load_module_resolution(candidate, root)
                found = True
                break
        if found or not directory:
            break
        directory = os.path.dirname(directory)
    for item in visited:
        cache[item] = result
    return result
