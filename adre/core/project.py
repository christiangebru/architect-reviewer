import os

from adre.core.config import SKIP_DIRS


def scan_project_structure(project_root):
    structure = []

    for root, dirs, files in os.walk(project_root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]

        for d in dirs:
            structure.append({
                "type": "dir",
                "path": os.path.relpath(os.path.join(root, d), project_root)
            })

        for f in files:
            if f.startswith("."):
                continue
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
    structure = scan_project_structure(project_root)
    return {
        "score": None,
        "violations": [],
        "total_violations": 0,
        "total_items": structure["total_items"],
        "note": "Directory-name drift checks were removed. Use architecture analysis for dependency and layer findings.",
    }
