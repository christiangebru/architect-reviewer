import os
import shutil
import subprocess
import tempfile

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.config import MAX_GIT_COMMITS
from adre.core.rules_shared import classify_architecture_change
from adre.core.snapshots import compare_snapshot_data, snapshot_from_analysis
from adre.paths import posix_path


def git_argv(cwd, args):
    command = ["git"]
    if cwd:
        command.extend(["-C", cwd])
    command.extend(["-c", "core.hooksPath=" + os.devnull])
    command.extend(list(args))
    return command


def git_env():
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def run_git_command(cwd, args, check=True, timeout=None):
    return subprocess.run(
        git_argv(cwd, args),
        capture_output=True,
        text=True,
        encoding="utf-8",  # what Git writes, whatever the system's own encoding is
        errors="replace",
        check=check,
        env=git_env(),
        timeout=timeout,
    )


def run_git(project_path, args):
    result = run_git_command(project_path, args, check=True)
    return result.stdout.strip()


def get_repo_root(project_path):
    return os.path.realpath(run_git(project_path, ["rev-parse", "--show-toplevel"]))


def get_commit_history(project_path, max_commits=None):
    max_commits = MAX_GIT_COMMITS if max_commits is None else max_commits
    args = ["log", "--reverse", "--format=%H|%cI"]
    if max_commits:
        args = ["log", "-n", str(max_commits), "--reverse", "--format=%H|%cI"]
    output = run_git(project_path, args)
    commits = []

    for line in output.splitlines():
        if not line.strip():
            continue

        commit_hash, timestamp = line.split("|", 1)
        commits.append({
            "commit_hash": commit_hash,
            "timestamp": timestamp,
        })

    return commits


def create_git_snapshot(commit, analysis):
    return {
        "commit_hash": commit["commit_hash"],
        "timestamp": commit["timestamp"],
        "architecture_score": analysis["score"],
        "architecture_type": analysis.get("architecture_type"),
        "confidence": analysis.get("architecture_confidence", 0),
        "architecture_confidence": analysis.get("architecture_confidence", 0),
        "issues": analysis.get("issues", []),
        "cycles": analysis.get("cycles", []),
        "hotspots": analysis.get("hotspot_files", []),
        "hotspot_files": analysis.get("hotspot_files", []),
        "dependency_graph": analysis.get("dependency_graph", {}),
    }


def extract_git_snapshots(project_path, max_commits=None):
    project_path = os.path.realpath(os.path.abspath(project_path))
    repo_root = get_repo_root(project_path)
    relative_project_path = os.path.relpath(project_path, repo_root)
    if relative_project_path == ".":
        relative_project_path = ""

    commits = get_commit_history(repo_root, max_commits=max_commits)
    snapshots = []
    temp_root = tempfile.mkdtemp(prefix="adre-git-")

    try:
        clone_path = os.path.join(temp_root, "repo")
        run_git_command(None, ["clone", "--quiet", "--no-checkout", "--template=", repo_root, clone_path])

        for commit in commits:
            run_git_command(
                clone_path,
                ["checkout", "--quiet", "--detach", commit["commit_hash"]],
            )

            analysis_path = os.path.join(clone_path, relative_project_path) if relative_project_path else clone_path
            if not os.path.isdir(analysis_path):
                continue

            analysis = analyze_project_architecture(analysis_path)
            snapshots.append(create_git_snapshot(commit, analysis))
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)

    return snapshots


def calculate_trend(scores):
    if len(scores) < 2:
        return "stable"

    first_score = scores[0]
    last_score = scores[-1]

    if last_score > first_score:
        return "improving"

    if last_score < first_score:
        return "degrading"

    return "stable"


def calculate_volatility_score(scores):
    if len(scores) < 2:
        return 0

    total_delta = 0
    for index in range(1, len(scores)):
        total_delta += abs(scores[index] - scores[index - 1])

    average_delta = total_delta / (len(scores) - 1)
    return min(100, int(round(average_delta * 4)))


def build_architecture_timeline(git_snapshots):
    timeline = []
    regression_points = []
    improvement_points = []

    for index, snapshot in enumerate(git_snapshots):
        score = snapshot.get("architecture_score", 0)
        item = {
            "commit": snapshot.get("commit_hash"),
            "timestamp": snapshot.get("timestamp"),
            "architecture_score": score,
            "architecture_type": snapshot.get("architecture_type"),
            "confidence": snapshot.get("confidence", snapshot.get("architecture_confidence", 0)),
            "cycle_count": len(snapshot.get("cycles", [])),
            "issue_count": len(snapshot.get("issues", [])),
            "hotspot_count": len(snapshot.get("hotspots", snapshot.get("hotspot_files", []))),
        }
        timeline.append(item)

        if index == 0:
            continue

        previous_score = git_snapshots[index - 1].get("architecture_score", 0)
        delta = score - previous_score

        if delta < 0:
            regression_points.append({
                "commit": snapshot.get("commit_hash"),
                "timestamp": snapshot.get("timestamp"),
                "score_delta": delta,
                "architecture_score": score,
            })
        elif delta > 0:
            improvement_points.append({
                "commit": snapshot.get("commit_hash"),
                "timestamp": snapshot.get("timestamp"),
                "score_delta": delta,
                "architecture_score": score,
            })

    scores = [item["architecture_score"] for item in timeline]
    return {
        "timeline": timeline,
        "trend": calculate_trend(scores),
        "volatility_score": calculate_volatility_score(scores),
        "regression_points": regression_points,
        "improvement_points": improvement_points,
        "structural_stability_metric": max(0, 100 - calculate_volatility_score(scores)),
    }


def compare_git_snapshots(before, after):
    before_data = dict(before)
    after_data = dict(after)
    before_data["file"] = before.get("commit_hash")
    after_data["file"] = after.get("commit_hash")
    return compare_snapshot_data(before_data, after_data)


def detect_architecture_drift(git_snapshots):
    drift_points = []
    first_degradation_seen = False

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        comparison = compare_git_snapshots(before, after)
        score_delta = comparison["score_difference"]
        new_cycles = comparison.get("new_cycles", [])
        coupling_growth = len(comparison.get("added_dependencies", [])) - len(comparison.get("removed_dependencies", []))
        new_issues = comparison.get("new_issues_introduced", [])
        fixed_issues = comparison.get("issues_fixed", [])
        layer_violation_delta = len(new_issues) - len(fixed_issues)
        hotspot_growth = sum(
            max(0, growth.get("inbound_dependency_delta", 0))
            for growth in comparison.get("dependency_growth_per_file", [])
        )
        reasons = []

        if score_delta < 0:
            reasons.append(f"architecture score decreased by {abs(score_delta)}")

            if not first_degradation_seen:
                reasons.append("first detected architecture degradation")
                first_degradation_seen = True

        if new_cycles:
            reasons.append(f"{len(new_cycles)} new cycle(s) introduced")

        if coupling_growth >= 4:
            reasons.append(f"coupling increased by {coupling_growth} dependency edge(s)")

        if new_issues:
            reasons.append(f"{len(new_issues)} new architecture issue(s) introduced")

        if hotspot_growth >= 3:
            reasons.append(f"hotspot inbound dependency pressure increased by {hotspot_growth}")

        if not reasons:
            continue

        drift_points.append({
            "commit": after.get("commit_hash"),
            "timestamp": after.get("timestamp"),
            "reason": "; ".join(reasons),
            "severity": classify_architecture_change(
                score_delta=score_delta,
                new_cycle_count=len(new_cycles),
                coupling_growth=coupling_growth,
                layer_violation_delta=layer_violation_delta,
                hotspot_growth=hotspot_growth,
            ),
            "score_delta": score_delta,
        })

    return {
        "drift_points": drift_points
    }


def build_evolution_report(git_snapshots):
    if not git_snapshots:
        return {
            "best_architecture_state": None,
            "worst_architecture_state": None,
            "biggest_regression_commit": None,
            "most_stable_period": None,
            "overall_system_health_score": 0,
        }

    best = max(git_snapshots, key=lambda item: (item.get("architecture_score", 0), item.get("timestamp", "")))
    worst = min(git_snapshots, key=lambda item: (item.get("architecture_score", 0), item.get("timestamp", "")))
    timeline = build_architecture_timeline(git_snapshots)
    regressions = timeline["regression_points"]
    biggest_regression = min(regressions, key=lambda item: item["score_delta"]) if regressions else None
    most_stable_period = find_most_stable_period(git_snapshots)
    average_score = sum(item.get("architecture_score", 0) for item in git_snapshots) / len(git_snapshots)
    health_score = int(round((average_score * 0.7) + (timeline["structural_stability_metric"] * 0.3)))

    return {
        "best_architecture_state": summarize_git_snapshot(best),
        "worst_architecture_state": summarize_git_snapshot(worst),
        "biggest_regression_commit": biggest_regression,
        "most_stable_period": most_stable_period,
        "overall_system_health_score": health_score,
    }


def summarize_git_snapshot(snapshot):
    return {
        "commit": snapshot.get("commit_hash"),
        "timestamp": snapshot.get("timestamp"),
        "architecture_score": snapshot.get("architecture_score"),
        "architecture_type": snapshot.get("architecture_type"),
        "confidence": snapshot.get("confidence", snapshot.get("architecture_confidence", 0)),
        "issue_count": len(snapshot.get("issues", [])),
        "cycle_count": len(snapshot.get("cycles", [])),
    }


def find_most_stable_period(git_snapshots):
    if len(git_snapshots) < 2:
        return None

    best_pair = None
    best_delta = None

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        delta = abs(after.get("architecture_score", 0) - before.get("architecture_score", 0))

        if best_delta is None or delta < best_delta:
            best_delta = delta
            best_pair = {
                "from_commit": before.get("commit_hash"),
                "to_commit": after.get("commit_hash"),
                "from_timestamp": before.get("timestamp"),
                "to_timestamp": after.get("timestamp"),
                "score_delta": after.get("architecture_score", 0) - before.get("architecture_score", 0),
            }

    return best_pair


def normalize_file_path(file_path, repo_root=None):
    if repo_root:
        return posix_path(os.path.relpath(os.path.abspath(file_path), repo_root))
    return file_path


def change_mentions_file(comparison, file_path):
    related = []

    for issue in comparison.get("new_issues_introduced", []):
        if issue.get("file") == file_path or issue.get("imported") == file_path:
            related.append(f"new issue: {issue.get('severity')} {issue.get('file')} -> {issue.get('imported')}")

    for cycle in comparison.get("new_cycles", []):
        if file_path in cycle:
            related.append("new cycle involving file")

    for dependency in comparison.get("added_dependencies", []):
        if dependency.get("source") == file_path or dependency.get("target") == file_path:
            related.append(f"new dependency: {dependency.get('source')} -> {dependency.get('target')}")

    for growth in comparison.get("dependency_growth_per_file", []):
        if growth.get("file") == file_path and growth.get("net_dependency_delta", 0) > 0:
            related.append(f"dependency pressure increased by {growth.get('net_dependency_delta')}")

    return related


def blame_architecture_file(file_path):
    absolute_file = os.path.realpath(os.path.abspath(file_path))
    if os.path.isdir(absolute_file):
        search_root = absolute_file
    elif os.path.isdir(os.path.dirname(absolute_file)):
        search_root = os.path.dirname(absolute_file)
    else:
        search_root = os.getcwd()
    repo_root = get_repo_root(search_root)
    relative_file = normalize_file_path(absolute_file, repo_root)
    git_snapshots = extract_git_snapshots(repo_root)
    degrading_commits = []

    for index in range(1, len(git_snapshots)):
        before = git_snapshots[index - 1]
        after = git_snapshots[index]
        comparison = compare_git_snapshots(before, after)
        related = change_mentions_file(comparison, relative_file)

        if not related:
            continue

        if comparison["score_difference"] < 0 or comparison.get("new_cycles") or comparison.get("new_issues_introduced"):
            degrading_commits.append({
                "commit": after.get("commit_hash"),
                "timestamp": after.get("timestamp"),
                "score_delta": comparison["score_difference"],
                "reasons": sorted(set(related)),
            })

    return {
        "file": relative_file,
        "degrading_commits": degrading_commits,
    }
