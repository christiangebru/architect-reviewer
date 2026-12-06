import hashlib
import json
import os
from collections import defaultdict

from adre.core.config import (
    ANALYZER_VERSION,
    BASELINE_DIRNAME,
    MAX_FILE_BYTES,
    PARSE_CACHE_FILENAME,
    PARSE_CACHE_SCHEMA_VERSION,
)
from adre.core.layers import get_layer, label_file
from adre.parsers import collect_source_files, parse_source_file
from adre.parsers.go import GO_EXTENSIONS, nearest_go_module
from adre.parsers.javascript import JS_EXTENSIONS, nearest_config


def default_parse_cache_path(project_root):
    return os.path.join(os.path.realpath(project_root), BASELINE_DIRNAME, PARSE_CACHE_FILENAME)


def hash_source_file(absolute_path, project_root=None):
    if os.path.islink(absolute_path):
        return None
    real = os.path.realpath(absolute_path)
    if project_root:
        root = os.path.realpath(project_root)
        if real != root and not real.startswith(root + os.sep):
            return None
    digest = hashlib.sha256()
    try:
        with open(real, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def empty_incremental_stats():
    return {
        "discovered": 0,
        "parsed": 0,
        "reused": 0,
        "changed": 0,
        "added": 0,
        "deleted": 0,
        "invalidated": 0,
        "cache_used": False,
        "cache_reason": "no cache",
        "parsed_files": [],
        "reused_files": [],
        "changed_files": [],
        "added_files": [],
        "deleted_files": [],
        "invalidated_files": [],
    }


def _valid_cached_record(record):
    if not isinstance(record, dict):
        return False
    return isinstance(record.get("imports"), list) and "cluster" in record and "role" in record


def load_parse_cache(project_root):
    path = default_parse_cache_path(project_root)
    if not os.path.isfile(path):
        return None, "no cache"
    if os.path.islink(path):
        return None, "cache path is a symlink"
    real = os.path.realpath(path)
    root = os.path.realpath(project_root)
    expected_dir = os.path.join(root, BASELINE_DIRNAME)
    if not real.startswith(expected_dir + os.sep) and os.path.dirname(real) != expected_dir:
        return None, "cache path escaped the project"
    try:
        with open(real, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, json.JSONDecodeError):
        return None, "cache unreadable"
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return None, "cache is not a parse index"
    schema = data.get("schema_version") or 0
    if schema > PARSE_CACHE_SCHEMA_VERSION:
        return None, "cache schema is newer than this analyzer"
    if data.get("analyzer_version") != ANALYZER_VERSION:
        return None, "cache analyzer version mismatch"
    cached_root = data.get("project_root")
    if cached_root and os.path.realpath(cached_root) != root:
        return None, "cache belongs to a different project path"
    return data, "ok"


CACHE_GITIGNORE = "# Written by ADRE: the parse cache is local; baseline.json, accepted.json\n# and architecture.json are meant to be committed.\n{0}\n".format(PARSE_CACHE_FILENAME)


def ensure_cache_ignored(adre_directory):
    """Keep the parse cache out of git without touching the project's own
    .gitignore: add .adre/.gitignore once, never overwrite one."""
    path = os.path.join(adre_directory, ".gitignore")
    if os.path.lexists(path):
        return
    try:
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(CACHE_GITIGNORE)
    except OSError:
        pass


def save_parse_cache(project_root, files, incremental=None):
    root = os.path.realpath(project_root)
    path = default_parse_cache_path(root)
    directory = os.path.dirname(path)
    if directory != os.path.join(root, BASELINE_DIRNAME):
        raise ValueError("Parse cache destination must stay inside the project.")
    os.makedirs(directory, exist_ok=True)
    ensure_cache_ignored(directory)
    payload = {
        "schema_version": PARSE_CACHE_SCHEMA_VERSION,
        "analyzer_version": ANALYZER_VERSION,
        "project_root": root,
        "files": files,
    }
    if incremental:
        payload["incremental"] = {
            "discovered": incremental.get("discovered", 0),
            "parsed": incremental.get("parsed", 0),
            "reused": incremental.get("reused", 0),
        }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
    return path


def _index_record(rel_path, parsed, digest):
    labels = label_file(rel_path)
    parsed = parsed or {}
    return {
        "layer": labels["cluster"],
        "cluster": labels["cluster"],
        "role": labels["role"],
        "language": parsed.get("language"),
        "imports": list(parsed.get("imports") or []),
        "import_details": list(parsed.get("import_details") or []),
        "symbols": list(parsed.get("symbols") or []),
        "parse_error": parsed.get("parse_error"),
        "package": parsed.get("package") or "",
        "hash": digest,
    }


def _cache_payload(record, depends_on=None):
    return {
        "hash": record.get("hash"),
        "record": {
            "layer": record.get("layer"),
            "cluster": record.get("cluster"),
            "role": record.get("role"),
            "language": record.get("language"),
            "imports": list(record.get("imports") or []),
            "import_details": list(record.get("import_details") or []),
            "symbols": list(record.get("symbols") or []),
            "parse_error": record.get("parse_error"),
            "package": record.get("package") or "",
        },
        "depends_on": list(depends_on or []),
    }


def build_incremental_index(project_root, rules=None, persist_cache=True, reuse_cache=True):
    del rules
    file_stats = {}
    files, truncated, unsupported = collect_source_files(project_root, stats=file_stats)
    cache, cache_reason = load_parse_cache(project_root) if reuse_cache else (None, "cache disabled")
    cached_files = (cache or {}).get("files") or {}
    dependency_graph = {}
    parsed_files = []
    reused_files = []
    changed_files = []
    added_files = []
    current_paths = []

    for absolute, rel_path in files:
        digest = hash_source_file(absolute, project_root=project_root)
        current_paths.append(rel_path)
        cached = cached_files.get(rel_path)
        can_reuse = (
            cache is not None
            and digest
            and cached
            and cached.get("hash") == digest
            and _valid_cached_record(cached.get("record"))
        )
        if can_reuse:
            record = dict(cached["record"])
            labels = label_file(rel_path)
            record["cluster"] = labels["cluster"]
            record["role"] = labels["role"]
            record["layer"] = get_layer(rel_path) or labels["cluster"]
            record["hash"] = digest
            record["reused"] = True
            dependency_graph[rel_path] = record
            reused_files.append(rel_path)
            continue

        parsed = parse_source_file(absolute, rel_path, max_bytes=MAX_FILE_BYTES) or {}
        record = _index_record(rel_path, parsed, digest)
        record["layer"] = get_layer(rel_path) or record["cluster"]
        record["reused"] = False
        dependency_graph[rel_path] = record
        parsed_files.append(rel_path)
        if rel_path in cached_files:
            changed_files.append(rel_path)
        else:
            added_files.append(rel_path)

    config_cache = {}
    go_cache = {}
    for rel_path, record in dependency_graph.items():
        extension = os.path.splitext(rel_path)[1].lower()
        if extension in JS_EXTENSIONS:
            resolution = nearest_config(rel_path, project_root, config_cache)
            if resolution:
                record["module_resolution"] = resolution
        elif extension in GO_EXTENSIONS:
            module_info = nearest_go_module(rel_path, project_root, go_cache)
            if module_info:
                record["go_module"] = module_info

    deleted_files = sorted(set(cached_files) - set(current_paths))
    incremental = empty_incremental_stats()
    incremental.update({
        "discovered": len(current_paths),
        "parsed": len(parsed_files),
        "reused": len(reused_files),
        "changed": len(changed_files),
        "added": len(added_files),
        "deleted": len(deleted_files),
        "cache_used": cache is not None,
        "cache_reason": cache_reason,
        "parsed_files": sorted(parsed_files),
        "reused_files": sorted(reused_files),
        "changed_files": sorted(changed_files),
        "added_files": sorted(added_files),
        "deleted_files": deleted_files,
        "previous_depends_on": {
            path: list(entry.get("depends_on") or [])
            for path, entry in cached_files.items()
            if isinstance(entry, dict)
        },
    })
    return dependency_graph, {
        "truncated": truncated,
        "max_files": file_stats.get("max_files"),
        "total_files": file_stats.get("total_files", len(files)),
        "skipped_files": file_stats.get("skipped_files", 0),
        "unsupported_files": unsupported,
        "incremental": incremental,
        "persist_cache": persist_cache,
    }


def _affected_files(changed, added, deleted, resolved_graph, previous_depends):
    reverse_prev = defaultdict(set)
    for source, deps in (previous_depends or {}).items():
        for dep in deps:
            reverse_prev[dep].add(source)
    reverse_cur = defaultdict(set)
    for source, deps in (resolved_graph or {}).items():
        for dep in deps:
            reverse_cur[dep].add(source)

    seeds = set(changed or []) | set(added or []) | set(deleted or [])
    affected = set(seeds)
    for path in list(seeds):
        affected.update(reverse_prev.get(path) or [])
        affected.update(reverse_cur.get(path) or [])
        affected.update((previous_depends or {}).get(path) or [])
        affected.update(resolved_graph.get(path) or [])
    return sorted(affected)


def finalize_incremental_index(project_root, dependency_graph, resolved_graph, incremental, persist_cache=True):
    incremental = dict(incremental or empty_incremental_stats())
    affected = _affected_files(
        incremental.get("changed_files") or [],
        incremental.get("added_files") or [],
        incremental.get("deleted_files") or [],
        resolved_graph,
        incremental.get("previous_depends_on") or {},
    )
    incremental["invalidated_files"] = affected
    incremental["invalidated"] = len(affected)
    incremental.pop("previous_depends_on", None)

    if persist_cache and dependency_graph:
        cache_files = {}
        for rel_path, record in dependency_graph.items():
            cache_files[rel_path] = _cache_payload(
                record,
                depends_on=sorted(resolved_graph.get(rel_path) or []),
            )
        save_parse_cache(project_root, cache_files, incremental=incremental)
    return incremental
