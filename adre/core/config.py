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
    ".adre_repositories",
    ".adre",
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
MAX_FILES_ENV = "ADRE_MAX_FILES"
MAX_GIT_COMMITS = 20
MAX_INDIRECT_CHAINS = 200
MAX_INDIRECT_GRAPH_SIZE = 300
SOURCE_WALK_LIMIT = 400
BASELINE_SCHEMA_VERSION = 1
BASELINE_DIRNAME = ".adre"
BASELINE_FILENAME = "baseline.json"
PARSE_CACHE_FILENAME = "parse-cache.json"
PARSE_CACHE_SCHEMA_VERSION = 1
ANALYZER_VERSION = "0.9.0"


def max_analyzed_files():
    """The source-file limit: ADRE_MAX_FILES if set (0 means no limit),
    otherwise MAX_ANALYZED_FILES. Raises ValueError for an invalid value."""
    raw = os.environ.get(MAX_FILES_ENV, "").strip()
    if not raw:
        return MAX_ANALYZED_FILES
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if value < 0:
        raise ValueError("{0} must be a whole number of files (0 for no limit), got {1!r}.".format(MAX_FILES_ENV, raw))
    return value
