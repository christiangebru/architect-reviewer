"""Legacy folder-name architecture classification.

This module is not the architecture source of truth. ArchitectureBaseline
records observed layers, directions, and patterns. Folder names remain
evidence during baseline inference via core.layers, not a competing model.
"""
import os
from collections import Counter, defaultdict

from adre.core.config import SKIP_DIRS


ARCHITECTURE_TYPES = {
    "fastapi_like",
    "clean_architecture",
    "layered_backend",
    "frontend_react_like",
    "generic_python_project",
}


LAYER_ALIASES = {
    "routes": {"routes", "routers", "api", "endpoints", "views", "controllers"},
    "services": {"services", "service", "business", "use_cases", "usecases"},
    "models": {"models", "model", "schemas", "entities", "domain"},
    "interface": {"interface", "interfaces", "presentation", "presenters", "controllers", "routes", "api", "views"},
    "application": {"application", "app", "use_cases", "usecases", "services", "commands", "queries"},
    "domain": {"domain", "entities", "entity", "value_objects", "models"},
    "infrastructure": {"infrastructure", "infra", "repositories", "repository", "persistence", "database", "db", "external"},
    "components": {"components", "component", "pages", "views", "screens"},
    "hooks": {"hooks", "hook"},
    "frontend_services": {"services", "api", "client", "clients", "lib"},
    "scripts": {"scripts", "tools", "jobs", "tasks", "cli"},
    "core": {"core", "common", "shared", "utils", "helpers", "lib"},
}


def _iter_project_files(project_root):
    for root, dirs, filenames in os.walk(project_root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for filename in filenames:
            path = os.path.join(root, filename)
            rel_path = os.path.relpath(path, project_root)
            yield path, rel_path


def _read_text(path, limit=20000):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read(limit)
    except (OSError, UnicodeDecodeError):
        return ""


def _folder_tokens(rel_path):
    parts = rel_path.split(os.sep)
    return [part.lower().replace("-", "_") for part in parts[:-1]]


def _has_any_folder(folder_counts, names):
    return any(folder_counts.get(name, 0) for name in names)


def detect_project_architecture_type(project_root):
    folder_counts = Counter()
    file_ext_counts = Counter()
    import_hits = Counter()
    detected_layers = set()

    for path, rel_path in _iter_project_files(project_root):
        _, ext = os.path.splitext(rel_path)
        file_ext_counts[ext.lower()] += 1
        for folder in _folder_tokens(rel_path):
            folder_counts[folder] += 1
            for layer, aliases in LAYER_ALIASES.items():
                if folder in aliases:
                    detected_layers.add(layer)

        text = _read_text(path)
        lowered = text.lower()
        if "fastapi" in lowered or "apirouter" in lowered:
            import_hits["fastapi_like"] += 2
        if "pydantic" in lowered:
            import_hits["fastapi_like"] += 1
        if "react" in lowered or "usestate" in lowered or "useeffect" in lowered:
            import_hits["frontend_react_like"] += 2
        if "from domain" in lowered or "import domain" in lowered:
            import_hits["clean_architecture"] += 1
        if "from application" in lowered or "import application" in lowered:
            import_hits["clean_architecture"] += 1

    scores = defaultdict(int)

    if _has_any_folder(folder_counts, {"routes", "routers", "api", "endpoints"}) and _has_any_folder(folder_counts, {"services", "service"}) and _has_any_folder(folder_counts, {"models", "schemas"}):
        scores["fastapi_like"] += 6
    scores["fastapi_like"] += import_hits["fastapi_like"]

    canonical_clean_folders = {"interface", "interfaces", "application", "domain", "infrastructure", "infra"}
    clean_layer_count = sum(1 for folder in canonical_clean_folders if folder_counts.get(folder, 0))
    if clean_layer_count >= 3:
        scores["clean_architecture"] += clean_layer_count * 2
    scores["clean_architecture"] += import_hits["clean_architecture"]

    layered_count = sum(1 for layer in ["routes", "services", "models"] if layer in detected_layers)
    if layered_count >= 2:
        scores["layered_backend"] += layered_count * 2
    if _has_any_folder(folder_counts, {"routes", "routers", "api", "endpoints", "controllers"}) and _has_any_folder(folder_counts, {"services", "service"}) and _has_any_folder(folder_counts, {"models", "schemas", "repositories", "repository"}):
        scores["layered_backend"] += 6

    frontend_exts = file_ext_counts[".tsx"] + file_ext_counts[".jsx"]
    if frontend_exts:
        scores["frontend_react_like"] += min(5, frontend_exts)
    if _has_any_folder(folder_counts, {"components", "hooks", "pages", "screens"}):
        scores["frontend_react_like"] += 4
    scores["frontend_react_like"] += import_hits["frontend_react_like"]

    python_files = file_ext_counts[".py"]
    if python_files:
        scores["generic_python_project"] += 1

    priority = {
        "fastapi_like": 5,
        "clean_architecture": 4,
        "frontend_react_like": 3,
        "layered_backend": 2,
        "generic_python_project": 1,
    }
    architecture_type = max(ARCHITECTURE_TYPES, key=lambda name: (scores[name], priority[name]))
    if architecture_type == "fastapi_like" and import_hits["fastapi_like"] == 0:
        architecture_type = "layered_backend"
    if scores[architecture_type] <= 1:
        architecture_type = "generic_python_project"

    confidence = _confidence_for_type(architecture_type, scores, detected_layers, python_files, frontend_exts)
    return {
        "architecture_type": architecture_type,
        "confidence": confidence,
        "detected_layers": sorted(_layers_for_architecture(architecture_type, detected_layers)),
    }


def _confidence_for_type(architecture_type, scores, detected_layers, python_files, frontend_exts):
    if architecture_type == "generic_python_project":
        return 0.45 if python_files else 0.35

    expected_layers = _expected_layers(architecture_type)
    layer_match = len(set(expected_layers) & detected_layers) / max(1, len(expected_layers))
    score_strength = min(1.0, scores[architecture_type] / 8)
    file_signal = 1.0 if (python_files or frontend_exts or architecture_type == "layered_backend") else 0.4
    return round(max(0.0, min(1.0, (layer_match * 0.55) + (score_strength * 0.35) + (file_signal * 0.10))), 2)


def _expected_layers(architecture_type):
    return {
        "fastapi_like": ["routes", "services", "models"],
        "clean_architecture": ["interface", "application", "domain", "infrastructure"],
        "layered_backend": ["routes", "services", "models"],
        "frontend_react_like": ["components", "hooks", "frontend_services"],
        "generic_python_project": ["scripts", "core"],
    }.get(architecture_type, ["scripts", "core"])


def _layers_for_architecture(architecture_type, detected_layers):
    expected = set(_expected_layers(architecture_type))
    present_expected = expected & detected_layers
    return present_expected or expected


def generate_rules_from_architecture(detected_type):
    if isinstance(detected_type, dict):
        architecture_type = detected_type.get("architecture_type", "generic_python_project")
    else:
        architecture_type = detected_type

    if architecture_type == "fastapi_like":
        layer_rules = {
            "routes": ["services"],
            "services": ["models"],
            "models": [],
            "root": ["routes", "services", "models"],
        }
    elif architecture_type == "clean_architecture":
        layer_rules = {
            "interface": ["application"],
            "application": ["domain"],
            "infrastructure": ["application", "domain"],
            "domain": [],
            "root": ["interface", "application", "domain", "infrastructure"],
        }
    elif architecture_type == "layered_backend":
        layer_rules = {
            "routes": ["services"],
            "services": ["models"],
            "models": [],
            "root": ["routes", "services", "models"],
        }
    elif architecture_type == "frontend_react_like":
        layer_rules = {
            "components": ["hooks"],
            "hooks": ["frontend_services"],
            "frontend_services": [],
            "root": ["components", "hooks", "frontend_services"],
        }
    else:
        layer_rules = {
            "scripts": ["core"],
            "core": [],
            "root": ["scripts", "core"],
        }

    layer_aliases = {
        layer: sorted(LAYER_ALIASES.get(layer, {layer}))
        for layer in layer_rules
        if layer != "root"
    }

    return {
        "architecture_type": architecture_type,
        "layer_rules": layer_rules,
        "layer_aliases": layer_aliases,
    }
