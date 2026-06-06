import os

from rules import RULES
from core.config import SKIP_DIRS


def scan_project_structure(project_root):
    structure = []

    for root, dirs, files in os.walk(project_root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for d in dirs:
            structure.append({
                "type": "dir",
                "path": os.path.relpath(os.path.join(root, d), project_root)
            })

        for f in files:
            structure.append({
                "type": "file",
                "path": os.path.relpath(os.path.join(root, f), project_root)
            })

    return {
        "project_root": project_root,
        "total_items": len(structure),
        "structure": structure
    }


def analyze_project_drift(project_root):
    dirs = set()
    files = []

    for root, dirnames, filenames in os.walk(project_root):
        if "venv" in root:
            continue

        for d in dirnames:
            dirs.add(d)

        for f in filenames:
            files.append(f)

    violations = []

    for required in RULES.get("required_dirs", []):
        if required not in dirs:
            violations.append(f"Missing required directory: {required}")

    for f in files:
        if f in RULES.get("forbidden_files", []):
            violations.append(f"Forbidden file detected: {f}")

    for f in files:
        if f in RULES.get("no_root_logic_files", []):
            violations.append(f"Root-level logic file detected: {f}")

    score = max(0, 100 - len(violations) * 15)

    return {
        "score": score,
        "violations": violations,
        "total_violations": len(violations)
    }
