import argparse
import json
import os
import sys

from analyzers.architecture import analyze_project_architecture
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
    print(f"Score: {analysis['score']}/100")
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
    print(f"Score: {comparison['previous_score']} -> {comparison['current_score']} ({comparison['score_difference']:+})")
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
