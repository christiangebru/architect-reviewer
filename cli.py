import argparse
import json
import os
import sys

from analyzers.architecture import analyze_project_architecture
from core.git_intelligence import (
    blame_architecture_file,
    build_architecture_timeline,
    build_evolution_report,
    detect_architecture_drift,
    extract_git_snapshots,
)
from core.pr_intelligence import (
    analyze_pr_diff,
    detect_pr_architecture_regression,
    generate_pr_architecture_summary,
)
from core.snapshots import compare_snapshot_data, load_snapshot_file, snapshot_from_analysis
from reports.architecture import build_architecture_report


def print_header(title):
    print(title)
    print("=" * len(title))


def print_issue(issue):
    print(f"- [{issue.get('severity', 'unknown')}] {issue.get('file')} -> {issue.get('imported')}")
    explanation = issue.get("explanation")
    fix = issue.get("fix")
    if explanation:
        print(f"  Reason: {explanation}")
    if fix:
        print(f"  Fix: {fix}")


def print_analysis(analysis):
    print_header("Architecture Analysis")
    print(f"Project: {analysis['project_root']}")
    print(f"Architecture Type: {analysis.get('architecture_type', 'unknown')}")
    print(f"Confidence: {analysis.get('architecture_confidence', 0):.2f}")
    if analysis.get("low_confidence"):
        print(f"Confidence Status: low confidence (-{analysis.get('confidence_penalty', 0)} score penalty)")
    print(f"Architecture score: {analysis['score']}/100")
    print(
        "Issues: "
        f"{len(analysis['issues'])} "
        f"(critical {analysis['severity_counts']['critical']}, "
        f"high {analysis['severity_counts']['high']}, "
        f"medium {analysis['severity_counts']['medium']}, "
        f"low {analysis['severity_counts']['low']})"
    )
    print(f"Cycles: {len(analysis['cycles'])}")
    print(f"Indirect dependency chains: {len(analysis['indirect_dependencies'])}")
    print(f"Hotspots: {len(analysis['hotspot_files'])}")

    if analysis["issues"]:
        print("\nTop issues:")
        for issue in analysis["issues"][:10]:
            print_issue(issue)

    if analysis["cycles"]:
        print("\nCycles:")
        for cycle in analysis["cycles"][:10]:
            print("- " + " -> ".join(cycle))

    if analysis["hotspot_files"]:
        print("\nHotspots:")
        for hotspot in analysis["hotspot_files"][:10]:
            print(f"- {hotspot['file']} ({hotspot['dependency_count']} dependents)")


def print_report(report):
    print_header("Architecture Report")
    summary = report["executive_summary"]
    print(f"Rating: {report['overall_architecture_rating']}/100 ({summary['rating_label']})")
    print(summary["status"])
    print(
        f"Issues: {summary['total_issues']} "
        f"(critical {summary['critical_issues']}, high {summary['high_issues']}, "
        f"medium {summary['medium_issues']}, low {summary['low_issues']})"
    )
    print(f"Cycles: {summary['cycle_count']}")
    print(f"Hotspots: {summary['hotspot_count']}")

    if report["prioritized_refactor_plan"]:
        print("\nRefactor plan:")
        for item in report["prioritized_refactor_plan"]:
            print(f"{item['priority']}. {item['title']}")
            print(f"   Reason: {item['reason']}")
            print(f"   Action: {item['action']}")

    if report["top_10_issues"]:
        print("\nTop issues:")
        for issue in report["top_10_issues"]:
            print_issue(issue)


def is_snapshot_file(path):
    if not os.path.isfile(path):
        return False
    if not path.endswith(".json"):
        return False
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return False
    return "architecture_score" in data and "dependency_graph" in data


def load_comparison_target(path):
    if os.path.isdir(path):
        analysis = analyze_project_architecture(path)
        return snapshot_from_analysis(analysis, name=path)

    if is_snapshot_file(path):
        snapshot = load_snapshot_file(path)
        snapshot["file"] = os.path.basename(path)
        return snapshot

    raise ValueError(f"Comparison target is not a directory or architecture snapshot: {path}")


def print_comparison(comparison):
    print_header("Architecture Comparison")
    print(f"From: {comparison.get('file1')}")
    print(f"To: {comparison.get('file2')}")
    print(f"Architecture score: {comparison['previous_score']} -> {comparison['current_score']} ({comparison['score_difference']:+})")
    print(f"Structural drift score: {comparison['structural_drift_score']}/100")

    narrative = comparison.get("architecture_narrative", {})
    if narrative:
        print(f"Trend: {narrative.get('trend_direction')}")
        print(f"Subsystem: {narrative.get('degrading_subsystem')}")
        print(f"Pattern: {narrative.get('structural_pattern')}")
        print(narrative.get("explanation"))

    print(
        "\nChanges: "
        f"+{len(comparison['added_dependencies'])} dependencies, "
        f"-{len(comparison['removed_dependencies'])} dependencies, "
        f"+{len(comparison['new_cycles'])} cycles, "
        f"-{len(comparison['resolved_cycles'])} cycles"
    )

    causes = comparison["root_cause_analysis"]["primary_cause_files"]
    if causes:
        print("\nPrimary cause files:")
        for file in causes:
            print(f"- {file}")

    if comparison["refactor_plan"]:
        print("\nRefactor first:")
        for item in comparison["refactor_plan"][:5]:
            print(f"- [{item['priority_score']}/10] {item['file']}")
            print(f"  Reason: {item['reason']}")
            print(f"  Action: {item['action']}")


def short_commit(commit_hash):
    if not commit_hash:
        return "unknown"
    return commit_hash[:12]


def score_bar(score, width=30):
    filled = max(0, min(width, int(round((score / 100) * width))))
    return "#" * filled + "-" * (width - filled)


def print_git_drift(drift, evolution_report, snapshot_count):
    print_header("Git Architecture Drift")
    print(f"Commits analyzed: {snapshot_count}")
    print(f"Overall health score: {evolution_report['overall_system_health_score']}/100")

    best = evolution_report.get("best_architecture_state")
    worst = evolution_report.get("worst_architecture_state")
    regression = evolution_report.get("biggest_regression_commit")

    if best:
        print(f"Best state: {short_commit(best['commit'])} ({best['architecture_score']}/100)")
    if worst:
        print(f"Worst state: {short_commit(worst['commit'])} ({worst['architecture_score']}/100)")
    if regression:
        print(f"Biggest regression: {short_commit(regression['commit'])} ({regression['score_delta']:+})")

    drift_points = drift.get("drift_points", [])
    if not drift_points:
        print("\nNo architecture drift points detected.")
        return

    print("\nDrift points:")
    for point in drift_points:
        print(f"- [{point['severity']}] {short_commit(point['commit'])} ({point.get('score_delta', 0):+})")
        print(f"  {point['reason']}")


def print_history(timeline_report):
    print_header("Architecture History")
    print(f"Trend: {timeline_report['trend']}")
    print(f"Volatility: {timeline_report['volatility_score']}/100")
    print(f"Structural stability: {timeline_report['structural_stability_metric']}/100")

    timeline = timeline_report.get("timeline", [])
    if not timeline:
        print("\nNo committed architecture snapshots found.")
        return

    print("\nScore trend:")
    for item in timeline:
        score = item["architecture_score"]
        print(
            f"{short_commit(item['commit'])} "
            f"{score:>3}/100 "
            f"{score_bar(score)} "
            f"{item.get('architecture_type') or 'unknown'}"
        )

    if timeline_report.get("regression_points"):
        print("\nRegressions:")
        for item in timeline_report["regression_points"]:
            print(f"- {short_commit(item['commit'])}: {item['score_delta']:+} -> {item['architecture_score']}/100")

    if timeline_report.get("improvement_points"):
        print("\nImprovements:")
        for item in timeline_report["improvement_points"]:
            print(f"- {short_commit(item['commit'])}: {item['score_delta']:+} -> {item['architecture_score']}/100")


def print_architecture_blame(result):
    print_header("Architecture Blame")
    print(f"File: {result['file']}")

    commits = result.get("degrading_commits", [])
    if not commits:
        print("No commits were found that degraded this file/module.")
        return

    for item in commits:
        print(f"- {short_commit(item['commit'])} ({item['score_delta']:+})")
        for reason in item.get("reasons", []):
            print(f"  {reason}")


def print_pr_check(pr_analysis, regression, summary):
    print_header("PR Architecture Check")
    print(f"Base: {pr_analysis['base_branch']}")
    print(f"Head: {pr_analysis['head_branch']}")
    print(f"Changed project files: {len(pr_analysis['changed_project_files'])}")
    print(
        f"Architecture score: {pr_analysis['baseline_score']} -> {pr_analysis['pr_score']} "
        f"({pr_analysis['score_delta']:+})"
    )
    print(f"Risk level: {pr_analysis['risk_level']}")
    print(f"Recommendation: {pr_analysis['recommendation']}")
    print(f"Verdict: {summary['merge_safety_verdict']}")

    if regression["reasons"]:
        print("\nRegression reasons:")
        for reason in regression["reasons"]:
            print(f"- {reason}")

    print("\nDiff impact:")
    print(f"- New cycles: {len(pr_analysis['new_cycles'])}")
    print(f"- Resolved cycles: {len(pr_analysis['resolved_cycles'])}")
    print(f"- New layer violations: {len(pr_analysis['new_layer_violations'])}")
    print(f"- Removed violations: {len(pr_analysis['removed_violations'])}")
    print(f"- Added dependencies: {len(pr_analysis['added_dependencies'])}")
    print(f"- Removed dependencies: {len(pr_analysis['removed_dependencies'])}")

    if summary["files_responsible_for_risk"]:
        print("\nRisk files:")
        for file in summary["files_responsible_for_risk"]:
            print(f"- {file}")

    if summary["suggested_fixes"]:
        print("\nSuggested fixes:")
        for fix in summary["suggested_fixes"]:
            print(f"- {fix}")


def command_analyze(args):
    analysis = analyze_project_architecture(args.path)
    print_analysis(analysis)
    return 0


def command_report(args):
    analysis = analyze_project_architecture(args.path)
    report = build_architecture_report(analysis)
    print_report(report)
    return 0


def command_compare(args):
    before = load_comparison_target(args.path)
    after = load_comparison_target(args.path2)
    comparison = compare_snapshot_data(before, after)
    print_comparison(comparison)
    return 0


def command_git_drift(args):
    snapshots = extract_git_snapshots(args.path)
    drift = detect_architecture_drift(snapshots)
    evolution_report = build_evolution_report(snapshots)
    print_git_drift(drift, evolution_report, len(snapshots))
    return 0


def command_history(args):
    snapshots = extract_git_snapshots(args.path)
    timeline = build_architecture_timeline(snapshots)
    print_history(timeline)
    return 0


def command_blame_architecture(args):
    result = blame_architecture_file(args.file)
    print_architecture_blame(result)
    return 0


def command_pr_check(args):
    pr_analysis = analyze_pr_diff(args.base_branch, args.head_branch, args.path)
    regression = detect_pr_architecture_regression(pr_analysis)
    summary = generate_pr_architecture_summary(pr_analysis)
    print_pr_check(pr_analysis, regression, summary)

    if pr_analysis["recommendation"] == "block":
        return 2
    if pr_analysis["recommendation"] == "warn":
        return 1
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="architect", description="Architect Drift Reviewer CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser("analyze", help="Run full architecture analysis on a project path")
    analyze_parser.add_argument("path")
    analyze_parser.set_defaults(func=command_analyze)

    report_parser = subparsers.add_parser("report", help="Print a terminal architecture report")
    report_parser.add_argument("path")
    report_parser.set_defaults(func=command_report)

    compare_parser = subparsers.add_parser("compare", help="Compare two snapshots or two directories")
    compare_parser.add_argument("path")
    compare_parser.add_argument("path2")
    compare_parser.set_defaults(func=command_compare)

    git_drift_parser = subparsers.add_parser("git-drift", help="Analyze architecture drift across git history")
    git_drift_parser.add_argument("path")
    git_drift_parser.set_defaults(func=command_git_drift)

    history_parser = subparsers.add_parser("history", help="Show architecture score timeline across git history")
    history_parser.add_argument("path")
    history_parser.set_defaults(func=command_history)

    blame_parser = subparsers.add_parser("blame-architecture", help="Show commits that degraded a file/module")
    blame_parser.add_argument("file")
    blame_parser.set_defaults(func=command_blame_architecture)

    pr_check_parser = subparsers.add_parser("pr-check", help="Run CI architecture gate for a pull request diff")
    pr_check_parser.add_argument("base_branch")
    pr_check_parser.add_argument("head_branch")
    pr_check_parser.add_argument(
        "--path",
        default=".",
        help="Project path inside the git repository to analyze (default: current directory)",
    )
    pr_check_parser.set_defaults(func=command_pr_check)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
