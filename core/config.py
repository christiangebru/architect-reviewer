import os

PROJECT_ROOT = os.getcwd()
SNAPSHOT_DIR = os.path.join(os.getcwd(), "snapshots")
SKIP_DIRS = {
    "venv",
    ".venv",
    "__pycache__",
    ".git",
    ".idea",
    ".vscode",
    "node_modules",
    "dist",
    "build",
    "coverage",
    ".architect_repositories",
    ".architect",
    "snapshots",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "tests",
    "test",
    "__tests__",
    "spec",
    "specs",
    "examples",
    "example",
    "samples",
    "sample",
    "demo",
    "docs",
    "vendor",
    "generated",
    "migrations",
    "benchmarks",
    "benchmark",
    "htmlcov",
    "site-packages",
    ".next",
    ".nuxt",
}
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}
MAX_FILE_BYTES = 512_000
MAX_ANALYZED_FILES = 5000
MAX_GIT_COMMITS = 20
MAX_INDIRECT_CHAINS = 200
MAX_INDIRECT_GRAPH_SIZE = 300
SOURCE_WALK_LIMIT = 400
BASELINE_SCHEMA_VERSION = 1
BASELINE_DIRNAME = ".architect"
BASELINE_FILENAME = "baseline.json"
PARSE_CACHE_FILENAME = "parse-cache.json"
PARSE_CACHE_SCHEMA_VERSION = 1
ANALYZER_VERSION = "0.8.0"
