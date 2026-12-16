import os

from adre.parsers import collect_source_files, language_for_path
from adre.paths import posix_path


def _is_within_root(project_root, candidate):
    root = os.path.realpath(project_root)
    path = os.path.realpath(candidate)
    return path == root or path.startswith(root + os.sep)


def resolve_selected_paths(project_root, selected_paths, indexed_files):
    if not selected_paths:
        return [], []

    indexed = set(indexed_files)
    selected = []
    missing = []

    for raw in selected_paths:
        if not raw or not str(raw).strip():
            continue
        expanded = os.path.expanduser(str(raw).strip())
        absolute = expanded if os.path.isabs(expanded) else os.path.join(project_root, expanded)
        if not _is_within_root(project_root, absolute):
            missing.append(raw)
            continue
        if os.path.isdir(absolute):
            prefix = posix_path(os.path.relpath(absolute, project_root))
            if prefix == ".":
                selected.extend(sorted(indexed))
                continue
            prefix = prefix.rstrip("/") + "/"
            matched = [path for path in indexed if path == prefix[:-1] or path.startswith(prefix)]
            if matched:
                selected.extend(matched)
            else:
                missing.append(raw)
        elif os.path.isfile(absolute):
            rel_path = posix_path(os.path.relpath(absolute, project_root))
            if rel_path in indexed:
                selected.append(rel_path)
            else:
                missing.append(raw)
        else:
            rel_guess = posix_path(os.path.normpath(expanded))
            if rel_guess in indexed:
                selected.append(rel_guess)
            else:
                missing.append(raw)

    unique = []
    for path in selected:
        if path not in unique:
            unique.append(path)
    return unique, missing


def expand_related_files(selected, resolved_graph, hops=2):
    related = set(selected)
    frontier = set(selected)
    reverse_graph = {}
    for source, targets in resolved_graph.items():
        for target in targets:
            reverse_graph.setdefault(target, set()).add(source)

    for _ in range(max(0, hops)):
        nxt = set()
        for file_path in frontier:
            for dep in resolved_graph.get(file_path, set()):
                if dep not in related:
                    nxt.add(dep)
            for inbound in reverse_graph.get(file_path, set()):
                if inbound not in related:
                    nxt.add(inbound)
        if not nxt:
            break
        related.update(nxt)
        frontier = nxt
    return related


def build_analysis_scope(
    project_root,
    dependency_graph,
    resolved_graph,
    selected_paths=None,
    expand_related=True,
    truncated=False,
    unsupported_files=0,
):
    indexed_files = sorted(dependency_graph.keys())
    selected, missing = resolve_selected_paths(project_root, selected_paths, indexed_files)

    if not selected_paths:
        analyzed = set(indexed_files)
        expanded = set()
        selected = []
    else:
        analyzed = set(selected)
        expanded = set()
        if expand_related and selected:
            related = expand_related_files(selected, resolved_graph)
            expanded = related - analyzed
            analyzed = related

    languages = {}
    parse_errors = 0
    for rel_path in analyzed:
        record = dependency_graph.get(rel_path) or {}
        language = record.get("language") or language_for_path(rel_path) or "unknown"
        languages[language] = languages.get(language, 0) + 1
        if record.get("parse_error"):
            parse_errors += 1

    return {
        "project_root": project_root,
        "selected_paths": list(selected_paths or []),
        "selected_files": sorted(selected),
        "expanded_files": sorted(expanded),
        "analyzed_files": sorted(analyzed),
        "missing_paths": missing,
        "indexed_file_count": len(indexed_files),
        "analyzed_file_count": len(analyzed),
        "expand_related": bool(expand_related),
        "languages": languages,
        "unsupported_files": unsupported_files,
        "parse_errors": parse_errors,
        "truncated": truncated,
        "selection_mode": "subset" if selected_paths else "repository",
        "excluded_directories": sorted(
            {directory for directory in (
                "node_modules", ".git", "dist", "build", "venv", ".venv", "__pycache__", ".adre"
            )}
        ),
    }


def collect_indexed_files(project_root):
    files, truncated, unsupported = collect_source_files(project_root)
    return files, truncated, unsupported


def truncation_info(scope):
    """None, or how many source files the file limit left out."""
    scope = scope or {}
    if not scope.get("truncated"):
        return None
    indexed = scope.get("indexed_file_count", 0)
    skipped = scope.get("skipped_files") or 0
    return {
        "max_files": scope.get("max_files"),
        "indexed_files": indexed,
        "total_files": scope.get("total_source_files") or indexed + skipped,
        "skipped_files": skipped,
    }


def truncation_message(info):
    return (
        "Only the first {indexed} of {total} source files were analyzed (file limit {limit}); "
        "{skipped} file(s) and their imports were not checked. Raise the limit with --max-files N "
        "or the ADRE_MAX_FILES environment variable (0 = no limit)."
    ).format(
        indexed=info["indexed_files"],
        total=info["total_files"],
        limit=info["max_files"],
        skipped=info["skipped_files"],
    )
