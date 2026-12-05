"""Java and Kotlin import parsing and resolution.

Imports name classes by fully qualified name (`com.acme.service.UserService`),
so resolution maps package + declared type/function names to files.
"""
import os
import re

from adre.parsers.javascript import strip_comments


JVM_EXTENSIONS = {".java", ".kt", ".kts"}

PACKAGE_PATTERN = re.compile(r"^\s*package\s+([\w.`]+)\s*;?", re.M)
IMPORT_PATTERN = re.compile(r"^\s*import\s+(static\s+)?((?:[\w`]+\.)*[\w`]+(?:\.\*)?)(?:\s+as\s+\w+)?\s*;?", re.M)
TYPE_PATTERN = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|abstract|final|sealed|open|data|enum|"
    r"annotation|inner|static|value|strictfp|non-sealed)\s+)*"
    r"(class|interface|enum|record|object|@interface)\s+([A-Za-z_]\w*)",
    re.M,
)
TOP_LEVEL_FUNCTION_PATTERN = re.compile(r"^(?:(?:public|private|internal|inline|suspend)\s+)*fun\s+(?:<[^>]*>\s*)?([A-Za-z_]\w*)\s*\(", re.M)


def language_for_jvm(rel_path):
    return "java" if rel_path.lower().endswith(".java") else "kotlin"


def parse_jvm_file(file_path, rel_path, max_bytes=512000):
    record = {
        "path": rel_path,
        "language": language_for_jvm(rel_path),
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
        record["package"] = package.group(1).replace("`", "")

    for match in IMPORT_PATTERN.finditer(code):
        name = match.group(2).replace("`", "")
        line = code.count("\n", 0, match.start(2)) + 1
        record["imports"].append(name)
        record["import_details"].append({
            "module": name,
            "names": [],
            "line": line,
            "level": 0,
            "kind": "static" if match.group(1) else "import",
            "raw": match.group(0).strip()[:200],
            "type_only": False,
            "deferred": False,
        })

    for match in TYPE_PATTERN.finditer(code):
        record["symbols"].append({
            "name": match.group(2),
            "kind": "class",
            "line": code.count("\n", 0, match.start(2)) + 1,
            "loc": 1,
            "complexity": 0,
        })
    if record["language"] == "kotlin":
        for match in TOP_LEVEL_FUNCTION_PATTERN.finditer(code):
            record["symbols"].append({
                "name": match.group(1),
                "kind": "function",
                "line": code.count("\n", 0, match.start(1)) + 1,
                "loc": 1,
                "complexity": 0,
            })
    return record


def is_jvm_file(path):
    return os.path.splitext(path)[1].lower() in JVM_EXTENSIONS


def build_jvm_index(records):
    """Return (fqn -> file, package -> [files]) for JVM source records."""
    by_name = {}
    by_package = {}
    for path, record in records.items():
        if not is_jvm_file(path):
            continue
        package = record.get("package") or ""
        by_package.setdefault(package, []).append(path)
        stem = os.path.splitext(os.path.basename(path))[0]
        names = [stem] + [symbol.get("name") for symbol in record.get("symbols") or [] if symbol.get("name")]
        for name in names:
            fqn = "{0}.{1}".format(package, name) if package else name
            by_name.setdefault(fqn, path)
    for files in by_package.values():
        files.sort()
    return by_name, by_package


def resolve_jvm_import(detail, by_name, by_package):
    name = (detail.get("module") or "").strip()
    if not name:
        return []
    if name.endswith(".*"):
        owner = name[:-2]
        if owner in by_name:  # import static a.b.Type.*
            return [by_name[owner]]
        return list(by_package.get(owner) or [])
    parts = name.split(".")
    # Exact class, then the enclosing type for static members or nested classes.
    for end in range(len(parts), 1, -1):
        candidate = ".".join(parts[:end])
        if candidate in by_name:
            return [by_name[candidate]]
    return []
