import os

from adre.core.config import MAX_FILE_BYTES, SKIP_DIRS, max_analyzed_files
from adre.parsers.go import GO_EXTENSIONS, parse_go_file
from adre.parsers.javascript import JS_EXTENSIONS, parse_javascript_file
from adre.parsers.jvm import JVM_EXTENSIONS, language_for_jvm, parse_jvm_file
from adre.parsers.python import parse_python_file
from adre.paths import posix_path


PYTHON_EXTENSIONS = {".py"}
SUPPORTED_EXTENSIONS = PYTHON_EXTENSIONS | JS_EXTENSIONS | JVM_EXTENSIONS | GO_EXTENSIONS


def language_for_path(rel_path):
    ext = os.path.splitext(rel_path)[1].lower()
    if ext in PYTHON_EXTENSIONS:
        return "python"
    if ext in {".ts", ".tsx", ".mts", ".cts"}:
        return "typescript"
    if ext in JS_EXTENSIONS:
        return "javascript"
    if ext in JVM_EXTENSIONS:
        return language_for_jvm(rel_path)
    if ext in GO_EXTENSIONS:
        return "go"
    return None


def parse_source_file(file_path, rel_path, max_bytes=MAX_FILE_BYTES):
    language = language_for_path(rel_path)
    if language == "python":
        return parse_python_file(file_path, rel_path, max_bytes=max_bytes)
    if language in {"javascript", "typescript"}:
        return parse_javascript_file(file_path, rel_path, max_bytes=max_bytes)
    if language in {"java", "kotlin"}:
        return parse_jvm_file(file_path, rel_path, max_bytes=max_bytes)
    if language == "go":
        return parse_go_file(file_path, rel_path, max_bytes=max_bytes)
    return None


def is_test_filename(filename):
    name = (filename or "").lower()
    stem, ext = os.path.splitext(name)
    if stem.startswith("test_") or stem.endswith("_test"):
        return True
    if ".test." in name or name.endswith(".test" + ext):
        return True
    if ".spec." in name or name.endswith(".spec" + ext):
        return True
    return False


def is_collectable_path(rel_path):
    """True when collect_source_files would pick up this project-relative path
    (ignoring symlinks and the file limit)."""
    parts = (rel_path or "").replace("\\", "/").split("/")
    if not parts or not parts[-1]:
        return False
    if any(part in SKIP_DIRS or part.startswith(".") for part in parts[:-1]):
        return False
    filename = parts[-1]
    if filename.startswith(".") or is_test_filename(filename):
        return False
    return os.path.splitext(filename)[1].lower() in SUPPORTED_EXTENSIONS


def collect_source_files(project_root, max_files=None, stats=None):
    """Supported source files as (absolute, relative) pairs, in a stable order.

    Returns (files, truncated, unsupported). Past `max_files` (default: the
    configured limit, 0 = none) files are counted but not returned; pass a
    dict as `stats` to receive {"max_files", "total_files", "skipped_files"}.
    """
    if max_files is None:
        max_files = max_analyzed_files()
    files = []
    truncated = False
    unsupported = 0
    skipped = 0

    for root, dirs, filenames in os.walk(project_root):
        dirs[:] = [
            directory for directory in dirs
            if directory not in SKIP_DIRS
            and not directory.startswith(".")
            and not os.path.islink(os.path.join(root, directory))
        ]
        dirs.sort()
        for filename in sorted(filenames):
            if filename.startswith(".") or is_test_filename(filename):
                continue
            ext = os.path.splitext(filename)[1].lower()
            if ext not in SUPPORTED_EXTENSIONS:
                if ext in {
                    ".rs", ".rb", ".php", ".cs", ".swift", ".scala",
                    ".c", ".h", ".cpp", ".hpp",
                }:
                    unsupported += 1
                continue
            file_path = os.path.join(root, filename)
            if os.path.islink(file_path):
                continue
            rel_path = posix_path(os.path.relpath(file_path, project_root))
            if max_files and len(files) >= max_files:
                truncated = True
                skipped += 1
                continue
            files.append((file_path, rel_path))

    if stats is not None:
        stats.update({"max_files": max_files, "total_files": len(files) + skipped, "skipped_files": skipped})
    return files, truncated, unsupported
