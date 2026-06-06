import os

PROJECT_ROOT = os.path.join(os.getcwd(), "test_project")
SNAPSHOT_DIR = os.path.join(os.getcwd(), "snapshots")
SKIP_DIRS = {"venv", "__pycache__", ".git", ".idea"}
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

