import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone

from adre.core.config import SOURCE_WALK_LIMIT
from adre.core.git_intelligence import run_git_command


def adre_state_dir():
    """Per-user folder for the web UI's project list and GitHub clones:
    ADRE_HOME if set, otherwise $XDG_CONFIG_HOME/adre or ~/.config/adre.
    (It used to be the folder `adre web` was started from, so the list
    depended on where you ran it.)"""
    explicit = os.environ.get("ADRE_HOME")
    if explicit:
        return os.path.realpath(os.path.expanduser(explicit))
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.realpath(os.path.join(base, "adre"))


REGISTRY_FILE = os.path.join(adre_state_dir(), "repositories.json")
TEMP_REPOSITORY_ROOT = os.path.join(adre_state_dir(), "clones")
DEFAULT_REGISTRY_FILE = REGISTRY_FILE
LEGACY_REGISTRY_FILE = os.path.realpath(os.path.join(os.getcwd(), ".adre_repositories.json"))
SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs", ".rb", ".php",
    ".cs", ".cpp", ".c", ".h", ".hpp", ".swift", ".kt", ".kts", ".scala",
}
GITHUB_REPOSITORY_PATTERN = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _read_registry(path):
    try:
        with open(path, "r", encoding="utf-8") as registry:
            data = json.load(registry)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("repositories"), list):
        return None
    return data


def load_repository_registry():
    """The project list, without projects whose folder no longer exists."""
    data = _read_registry(REGISTRY_FILE)
    if data is None and REGISTRY_FILE == DEFAULT_REGISTRY_FILE and os.path.isfile(LEGACY_REGISTRY_FILE):
        # One-time move from the old per-folder list.
        data = _read_registry(LEGACY_REGISTRY_FILE)
        if data is not None:
            data["repositories"] = [item for item in data["repositories"] if item.get("source_type") != "github"]
    if data is None:
        data = {"repositories": []}
    data["repositories"] = [
        item for item in data["repositories"]
        if isinstance(item, dict) and item.get("path") and os.path.isdir(item["path"])
    ]
    return data


def save_repository_registry(data):
    os.makedirs(os.path.dirname(REGISTRY_FILE), exist_ok=True)
    with open(REGISTRY_FILE, "w", encoding="utf-8") as registry:
        json.dump(data, registry, indent=2, sort_keys=True)


def repository_name_from_path(path):
    return os.path.basename(os.path.realpath(path)) or os.path.realpath(path)


def repository_name_from_github_url(url):
    match = GITHUB_REPOSITORY_PATTERN.match(url.strip())
    if not match:
        return None
    return f"{match.group(1)}/{match.group(2)}"


def has_source_files(path):
    walked = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [
            directory for directory in dirs
            if directory not in {
                ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
                ".adre_repositories", "coverage",
            } and not directory.startswith(".")
        ]
        for file_name in files:
            walked += 1
            if os.path.splitext(file_name)[1].lower() in SOURCE_EXTENSIONS:
                return True
            if walked >= SOURCE_WALK_LIMIT:
                return False
    return False


def normalize_local_path(path):
    expanded = os.path.expanduser(path.strip())
    if not expanded:
        raise ValueError("Enter a local repository path.")
    if os.path.isabs(expanded):
        candidate = expanded
    else:
        candidate = os.path.join(os.getcwd(), expanded)
    return os.path.realpath(candidate)


def validate_local_repository(path):
    absolute_path = normalize_local_path(path)
    if not os.path.isdir(absolute_path):
        raise ValueError("Local repository directory does not exist.")
    if not os.access(absolute_path, os.R_OK):
        raise ValueError("Local repository directory is not readable.")
    if not has_source_files(absolute_path):
        raise ValueError("Local repository does not contain recognized source files.")
    return absolute_path


def validate_github_url(url):
    normalized_url = url.strip()
    match = GITHUB_REPOSITORY_PATTERN.match(normalized_url)
    if not match:
        raise ValueError("Enter a valid GitHub repository URL such as https://github.com/user/repo.")
    owner, repository = match.groups()
    return f"https://github.com/{owner}/{repository}.git"


def clone_directory_for_url(url):
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    name = repository_name_from_github_url(url.replace(".git", "")) or digest
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "-", name)
    return os.path.join(TEMP_REPOSITORY_ROOT, f"{safe_name}-{digest}")


def cleanup_old_temporary_repositories(active_paths):
    os.makedirs(TEMP_REPOSITORY_ROOT, exist_ok=True)
    active = {os.path.realpath(path) for path in active_paths}
    for entry in os.listdir(TEMP_REPOSITORY_ROOT):
        candidate = os.path.realpath(os.path.join(TEMP_REPOSITORY_ROOT, entry))
        if not candidate.startswith(TEMP_REPOSITORY_ROOT + os.sep):
            continue
        if candidate not in active and os.path.isdir(candidate):
            shutil.rmtree(candidate, ignore_errors=True)


def clone_or_reuse_github_repository(url):
    clone_url = validate_github_url(url)
    clone_path = os.path.realpath(clone_directory_for_url(clone_url))
    if clone_path != TEMP_REPOSITORY_ROOT and not clone_path.startswith(TEMP_REPOSITORY_ROOT + os.sep):
        raise ValueError("Unsafe clone destination was rejected.")

    os.makedirs(TEMP_REPOSITORY_ROOT, exist_ok=True)
    if os.path.isdir(os.path.join(clone_path, ".git")) and has_source_files(clone_path):
        return clone_path, clone_url

    if os.path.isdir(clone_path):
        shutil.rmtree(clone_path)

    try:
        run_git_command(
            None,
            ["clone", "--depth", "1", "--template=", clone_url, clone_path],
            timeout=120,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Git CLI is not available on this machine.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("GitHub clone timed out. Try again or clone the repository locally.") from exc
    except subprocess.CalledProcessError as exc:
        details = (exc.stderr or exc.stdout or "").strip()
        raise RuntimeError(details or "GitHub clone failed.") from exc

    if not has_source_files(clone_path):
        raise ValueError("Cloned GitHub repository does not contain recognized source files.")
    return clone_path, clone_url


def upsert_repository(name, source_type, path, source_url=None):
    registry = load_repository_registry()
    absolute_path = os.path.realpath(path)
    now = utc_now()
    entry = {
        "name": name,
        "source_type": source_type,
        "path": absolute_path,
        "source_url": source_url or "",
        "last_analyzed": now,
    }

    repositories = [
        item for item in registry["repositories"]
        if os.path.realpath(item.get("path", "")) != absolute_path
    ]
    repositories.insert(0, entry)
    registry["repositories"] = repositories[:20]
    save_repository_registry(registry)

    active_github_paths = [
        item["path"] for item in registry["repositories"]
        if item.get("source_type") == "github"
    ]
    cleanup_old_temporary_repositories(active_github_paths)
    return entry


def register_local_repository(path):
    absolute_path = validate_local_repository(path)
    return upsert_repository(repository_name_from_path(absolute_path), "local", absolute_path)


def register_github_repository(url):
    clone_path, clone_url = clone_or_reuse_github_repository(url)
    name = repository_name_from_github_url(clone_url.replace(".git", "")) or repository_name_from_path(clone_path)
    return upsert_repository(name, "github", clone_path, source_url=clone_url)


def get_recent_repositories(limit=8):
    registry = load_repository_registry()
    return registry.get("repositories", [])[:limit]


def get_pinned_repositories():
    return [item for item in load_repository_registry().get("repositories", []) if item.get("pinned")]


def toggle_repository_pin(path):
    absolute_path = os.path.realpath(path)
    registry = load_repository_registry()
    updated = None
    for item in registry.get("repositories", []):
        if os.path.realpath(item.get("path", "")) == absolute_path:
            item["pinned"] = not item.get("pinned", False)
            updated = item
            break
    if updated:
        save_repository_registry(registry)
    return updated


def list_browsable_directories(parent_path=None, limit=80):
    if parent_path in (None, "", "~", "home"):
        shortcuts = [
            os.path.expanduser("~"),
            os.path.join(os.path.expanduser("~"), "Projects"),
            os.path.join(os.path.expanduser("~"), "Developer"),
            os.path.join(os.path.expanduser("~"), "repos"),
            os.getcwd(),
        ]
        seen = set()
        directories = []
        for candidate in shortcuts:
            real_path = os.path.realpath(candidate)
            if real_path in seen or not os.path.isdir(real_path) or not os.access(real_path, os.R_OK):
                continue
            seen.add(real_path)
            directories.append({
                "name": os.path.basename(real_path) or real_path,
                "path": real_path,
                "has_source_files": has_source_files(real_path),
            })
        return {
            "parent": "",
            "parent_up": "",
            "can_go_up": False,
            "directories": directories,
        }

    absolute_path = normalize_local_path(parent_path)
    if not os.path.isdir(absolute_path):
        raise ValueError("Directory does not exist.")
    if not os.access(absolute_path, os.R_OK):
        raise ValueError("Directory is not readable.")

    directories = []
    try:
        for entry_name in sorted(os.listdir(absolute_path))[:limit]:
            if entry_name.startswith("."):
                continue
            entry_path = os.path.realpath(os.path.join(absolute_path, entry_name))
            if os.path.isdir(entry_path) and os.access(entry_path, os.R_OK):
                directories.append({
                    "name": entry_name,
                    "path": entry_path,
                    "has_source_files": has_source_files(entry_path),
                })
    except OSError as exc:
        raise ValueError("Could not list directory contents.") from exc

    parent_up = os.path.dirname(absolute_path)
    can_go_up = parent_up != absolute_path and os.access(parent_up, os.R_OK)
    return {
        "parent": absolute_path,
        "parent_up": parent_up if can_go_up else "",
        "can_go_up": can_go_up,
        "directories": directories,
    }


def ensure_repository_context(path):
    absolute_path = normalize_local_path(path)
    entry = find_repository_for_path(absolute_path)
    if entry:
        return entry
    if os.path.isdir(absolute_path) and has_source_files(absolute_path):
        return upsert_repository(repository_name_from_path(absolute_path), "local", absolute_path)
    return repository_display_context(absolute_path)


def find_repository_for_path(path):
    absolute_path = os.path.realpath(path)
    for item in load_repository_registry().get("repositories", []):
        item_path = os.path.realpath(item.get("path", ""))
        if absolute_path == item_path or absolute_path.startswith(item_path + os.sep):
            return item
    return None


def repository_display_context(path):
    entry = find_repository_for_path(path)
    if entry:
        return entry
    absolute_path = os.path.realpath(path)
    return {
        "name": repository_name_from_path(absolute_path),
        "source_type": "local",
        "path": absolute_path,
        "source_url": "",
        "last_analyzed": "",
    }


def allowed_source_roots():
    roots = {os.path.realpath(os.getcwd())}
    for item in load_repository_registry().get("repositories", []):
        path = item.get("path")
        if path:
            roots.add(os.path.realpath(path))
    return roots


# --- Projects on this computer (web UI home page) -------------------------

DISCOVERY_ROOT_NAMES = (
    "Projects", "projects", "Developer", "dev", "Dev", "code", "Code", "src", "repos", "Repos",
    "workspace", "Workspace", "git", "GitHub", "github", "Documents", "Desktop", "Sites",
)
DISCOVERY_SKIP = {"node_modules", "Library", "Applications", "Pictures", "Music", "Movies", "venv", "__pycache__"}
# On macOS, touching these folders makes the system ask the terminal app for
# permission, so the automatic search leaves them alone; the folder picker
# (which the user drives) can still open projects there.
MACOS_PROTECTED = {"Desktop", "Documents", "Downloads"}
DISCOVERY_MAX_DEPTH = 3
DISCOVERY_MAX_DIRS = 4000
_discovery_cache = {"at": 0.0, "home": None, "projects": []}


def skipped_names():
    import sys

    return DISCOVERY_SKIP | (MACOS_PROTECTED if sys.platform == "darwin" else set())


def discovery_roots(home=None):
    home = os.path.realpath(home or os.path.expanduser("~"))
    roots = []
    seen = set()
    for candidate in [home] + [os.path.join(home, name) for name in DISCOVERY_ROOT_NAMES if name not in skipped_names()]:
        real = os.path.realpath(candidate)
        try:
            info = os.stat(real)
        except OSError:
            continue
        # "code" and "Code" are the same folder on case-insensitive disks.
        key = (info.st_dev, info.st_ino)
        if os.path.isdir(real) and key not in seen:
            seen.add(key)
            roots.append(real)
    return home, roots


def discover_local_projects(home=None, limit=24, cache_seconds=120):
    """Git repositories with recognized source code under the usual project
    folders (home, ~/Projects, ~/code, ~/Documents, ...), most recently
    changed first. Bounded in depth and directories walked, and cached
    briefly, so the home page stays fast."""
    import time

    home, roots = discovery_roots(home)
    now = time.time()
    if _discovery_cache["home"] == home and now - _discovery_cache["at"] < cache_seconds:
        return list(_discovery_cache["projects"][:limit])

    found = {}
    walked = 0
    skip = skipped_names()
    for root in roots:
        # The home folder itself is only searched one level deep.
        max_depth = 1 if root == home else DISCOVERY_MAX_DEPTH
        stack = [(root, 0)]
        while stack and walked < DISCOVERY_MAX_DIRS:
            current, depth = stack.pop()
            walked += 1
            if os.path.isdir(os.path.join(current, ".git")):
                if current not in found and has_source_files(current):
                    try:
                        changed = os.path.getmtime(os.path.join(current, ".git"))
                    except OSError:
                        changed = 0
                    found[current] = changed
                continue  # do not descend into a repository
            if depth >= max_depth:
                continue
            try:
                names = sorted(os.listdir(current))
            except OSError:
                continue
            for name in names:
                if name.startswith(".") or name in skip:
                    continue
                path = os.path.join(current, name)
                if os.path.isdir(path) and not os.path.islink(path):
                    stack.append((path, depth + 1))

    projects = [
        {"name": repository_name_from_path(path), "path": path, "changed": changed}
        for path, changed in sorted(found.items(), key=lambda item: item[1], reverse=True)
    ]
    _discovery_cache.update(at=now, home=home, projects=projects)
    return projects[:limit]
