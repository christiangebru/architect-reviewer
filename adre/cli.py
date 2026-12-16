import argparse
import json
import os
import sys
from contextlib import redirect_stdout

from adre.analyzers.architecture import analyze_project_architecture
from adre import __version__
from adre.core.config import ANALYZER_VERSION, MAX_ANALYZED_FILES, MAX_FILES_ENV
from adre.core.scope import truncation_info, truncation_message
from adre.core.severity import DEFAULT_FAIL_ON, FAIL_ON_CHOICES, FAIL_ON_ENV
from adre.core.baseline import (
    save_architecture_baseline,
)
from adre.core.decision_engine import generate_architecture_decisions
from adre.core.evolution_intelligence import analyze_architecture_evolution
from adre.core.explainer import attach_explanation_context_to_decisions, generate_architecture_explanation
from adre.core.git_intelligence import (
    blame_architecture_file,
    build_architecture_timeline,
    build_evolution_report,
    detect_architecture_drift,
    extract_git_snapshots,
)
from adre.core.review import review_working_tree
from adre.core.github_check import format_github_check, write_github_output, write_step_outputs
from adre.core.sarif import write_sarif
from adre.core.setup import git_prefix, git_root, write_workflow
from adre.core.pr_comment import PRCommentError, comment_context, format_pr_comment, publish_pr_comment
from adre.core.pr_review import exit_code_for, review_pull_request
from adre.core.snapshots import compare_snapshot_data, load_snapshot_file, snapshot_from_analysis
from adre.core.stability_intelligence import analyze_architecture_stability
from adre.paths import posix_path
from adre.reports.architecture import build_architecture_report


def print_header(title):
    print(title)
    print("=" * len(title))


def print_issue(issue):
    title = issue.get("title") or "{0} -> {1}".format(issue.get("file"), issue.get("imported"))
    confidence = issue.get("confidence")
    kind = issue.get("kind")
    extras = []
    if kind:
        extras.append(kind)
    if confidence is not None:
        extras.append("{0:.0%} confidence".format(confidence))
    suffix = " ({0})".format(", ".join(extras)) if extras else ""
    print("- [{0}] {1}{2}".format(issue.get("severity", "unknown"), title, suffix))
    problem = issue.get("problem") or issue.get("explanation")
    if problem:
        print("  Problem: {0}".format(problem))
    if issue.get("changed"):
        print("  Changed: {0}".format(issue["changed"]))
    established = issue.get("established") or issue.get("established_pattern")
    if established:
        print("  Established: {0}".format(established))
    if issue.get("reason"):
        print("  Reason: {0}".format(issue["reason"]))
    evidence = issue.get("evidence") or []
    if evidence:
        print("  Evidence: {0}".format("; ".join(evidence)))
    affected = issue.get("affected_files") or []
    if affected:
        print("  Affected files: {0}".format(", ".join(affected[:8])))
    if issue.get("why_it_matters") and issue.get("why_it_matters") != issue.get("reason"):
        print("  Why this matters: {0}".format(issue["why_it_matters"]))
    fix = issue.get("fix")
    if fix:
        print("  Fix: {0}".format(fix))


def print_architecture(baseline):
    if not baseline:
        return
    print("\nArchitecture:")
    print("Classification: {0}".format(baseline.get("classification", "insufficient")))
    print("Confidence: {0:.2f}".format(float(baseline.get("confidence") or 0)))
    if baseline.get("summary_path"):
        print("Dependency direction: {0}".format(baseline["summary_path"]))
    if not baseline.get("enough_structure"):
        for note in baseline.get("notes") or []:
            print("Note: {0}".format(note))
        return

    layers = baseline.get("layers") or []
    known = [layer for layer in layers if layer.get("role") != "unknown"]
    if known:
        print("\nLayers:")
        for layer in known:
            print(
                "- {0} ({1}, {2}, {3:.0%} confidence)".format(
                    layer["name"],
                    layer.get("role"),
                    layer.get("classification"),
                    float(layer.get("confidence") or 0),
                )
            )
            for detail in (layer.get("evidence") or [])[:2]:
                text = detail.get("detail") if isinstance(detail, dict) else detail
                print("    Evidence: {0}".format(text))

    directions = [item for item in baseline.get("directions") or [] if item.get("count")]
    if directions:
        print("\nObserved directions:")
        for item in directions[:12]:
            mark = "established" if item.get("established") else "observed"
            print(
                "- {0} -> {1} ({2}, {3} edge(s))".format(
                    item["source"], item["target"], mark, item.get("count", 0)
                )
            )

    patterns = baseline.get("patterns") or []
    if patterns:
        print("\nPatterns:")
        for pattern in patterns:
            print(
                "- {0} ({1}, {2:.0%} confidence)".format(
                    pattern.get("name"),
                    pattern.get("classification"),
                    float(pattern.get("confidence") or 0),
                )
            )
            for detail in (pattern.get("evidence") or [])[:3]:
                text = detail.get("detail") if isinstance(detail, dict) else detail
                print("    Evidence: {0}".format(text))


def print_review(comparison):
    print_header("Architecture Review")
    if comparison.get("baseline_inferred_from"):
        print("No saved baseline: comparing uncommitted changes with the architecture of the last commit.")
        print("Run `adre baseline .` and commit .adre/baseline.json to pin today's architecture.")
    else:
        print("Comparing current analysis against the saved baseline.")
    print(comparison.get("summary") or "No comparison summary.")
    if (comparison.get("truncation") or {}).get("message"):
        print("Warning: {0}".format(comparison["truncation"]["message"]))
    if comparison.get("analyzer_version_mismatch"):
        print(
            "Note: baseline analyzer {0} differs from current {1}.".format(
                comparison.get("baseline_analyzer_version"),
                comparison.get("current_analyzer_version"),
            )
        )
    if comparison.get("baseline_summary_path"):
        print("Established: {0}".format(comparison["baseline_summary_path"]))
    if comparison.get("current_summary_path"):
        print("Current: {0}".format(comparison["current_summary_path"]))
    print(
        "Changes: +{0} dependencies, -{1} dependencies, +{2} cycles, -{3} cycles".format(
            len(comparison.get("added_dependencies") or []),
            len(comparison.get("removed_dependencies") or []),
            len(comparison.get("new_cycles") or []),
            len(comparison.get("resolved_cycles") or []),
        )
    )
    incremental = comparison.get("incremental") or {}
    if incremental:
        print_incremental(incremental)
    accepted = comparison.get("accepted_drift") or []
    if accepted:
        print("\nAccepted exceptions ({0}):".format(len(accepted)))
        for item in accepted:
            print("- {0} ({1}): {2}".format(
                item.get("changed") or item.get("file"),
                item.get("issue_type"),
                (item.get("accepted_by") or {}).get("reason") or "",
            ))
    stale = comparison.get("stale_accepted") or []
    if stale:
        print("\nStale accepted exceptions ({0}) no longer match any dependency; remove them:".format(len(stale)))
        for rule in stale:
            print("- entry {0}: {1} -> {2} ({3})".format(rule["index"], rule["from"], rule["to"], rule["reason"]))
    drift = comparison.get("drift") or []
    warnings = comparison.get("warnings") or []
    if warnings:
        print("\nWarnings below the fail-on threshold ({0}; {1}):".format(
            comparison.get("fail_on"), comparison.get("fail_on_description") or ""
        ))
        for item in warnings:
            print_issue(item)
    if not drift:
        print("\nNo architectural drift findings." if not warnings else "\nNo findings at or above the fail-on threshold.")
        return
    print("\nDrift findings:")
    for item in drift:
        print_issue(item)
    print("\nTo accept an intentional crossing, add an entry with a reason to .adre/accepted.json.")


def print_incremental(incremental):
    if not incremental:
        return
    print("\nIncremental analysis:")
    print("Discovered: {0}".format(incremental.get("discovered", 0)))
    print("Unchanged: {0}".format(incremental.get("reused", 0)))
    print("Changed: {0}".format(incremental.get("changed", 0)))
    print("Added: {0}".format(incremental.get("added", 0)))
    print("Deleted: {0}".format(incremental.get("deleted", 0)))
    print("Parsed: {0}".format(incremental.get("parsed", 0)))
    print("Reused: {0}".format(incremental.get("reused", 0)))
    if incremental.get("invalidated"):
        print("Reevaluated relationships: {0}".format(incremental.get("invalidated", 0)))
    if incremental.get("cache_used"):
        print("Parse cache: used")
    else:
        print("Parse cache: {0}".format(incremental.get("cache_reason") or "not used"))


def print_scope(scope):
    if not scope:
        return
    print("\nAnalysis scope:")
    print("Mode: {0}".format(scope.get("selection_mode", "repository")))
    print("Indexed files: {0}".format(scope.get("indexed_file_count", 0)))
    print("Analyzed files: {0}".format(scope.get("analyzed_file_count", 0)))
    languages = scope.get("languages") or {}
    if languages:
        print("Languages: {0}".format(", ".join("{0} {1}".format(name, count) for name, count in sorted(languages.items()))))
    if scope.get("selected_files"):
        print("Selected: {0}".format(", ".join(scope["selected_files"][:20])))
    if scope.get("expanded_files"):
        print("Expanded from dependencies: {0}".format(", ".join(scope["expanded_files"][:20])))
    if scope.get("missing_paths"):
        print("Missing selection: {0}".format(", ".join(scope["missing_paths"])))
    truncation = truncation_info(scope)
    if truncation:
        print("Warning: {0}".format(truncation_message(truncation)))
    if scope.get("unsupported_files"):
        print("Unsupported source files skipped: {0}".format(scope["unsupported_files"]))
    if scope.get("parse_errors"):
        print("Parse errors: {0}".format(scope["parse_errors"]))
    excluded = scope.get("excluded_directories") or []
    if excluded:
        print("Excluded: {0}".format(", ".join(excluded[:12])))
    print_incremental(scope.get("incremental"))


def print_analysis(analysis):
    print_header("Architecture Analysis")
    print("Current analysis of the selected code. This command does not update the saved baseline.")
    print(f"Project: {analysis['project_root']}")
    print(f"Architecture Type: {analysis.get('architecture_type', 'unknown')}")
    print(f"Confidence: {analysis.get('architecture_confidence', 0):.2f}")
    if analysis.get("established_pattern"):
        print(f"Detected architecture: {analysis['established_pattern']}")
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
    print_scope(analysis.get("scope"))
    print_architecture(analysis.get("architecture"))

    findings = analysis.get("findings") or analysis.get("issues") or []
    if findings:
        print("\nFindings:")
        for issue in findings[:15]:
            print_issue(issue)

    if analysis["cycles"]:
        print("\nCycles:")
        for cycle in analysis["cycles"][:10]:
            print("- " + " -> ".join(cycle))

    if analysis["hotspot_files"]:
        print("\nHotspots:")
        for hotspot in analysis["hotspot_files"][:10]:
            print(f"- {hotspot['file']} ({hotspot['dependency_count']} dependents)")

    if analysis.get("file_risk_ranking"):
        print("\nTop Architectural Risks:")
        for index, file_risk in enumerate(analysis["file_risk_ranking"][:10], start=1):
            print(f"{index}. {file_risk['file']} ({file_risk['risk_score']})")
            if file_risk.get("reasons"):
                print(f"   Reasons: {', '.join(file_risk['reasons'])}")

    if analysis.get("refactor_recommendations"):
        print("\nRecommended Refactors:")
        for recommendation in analysis["refactor_recommendations"][:5]:
            print(f"- {recommendation['title']}")
            print(f"  Impact: {recommendation.get('impact', 'medium').title()}")
            print(f"  Benefit: {recommendation['expected_benefit']}")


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


def print_pr_review(result):
    print(format_github_check(result).rstrip())
    print("")
    print("Status: {0}".format(result.get("status") or "ERROR"))
    if result.get("base_sha") or result.get("base_ref"):
        print("Base: {0}".format(result.get("base_sha") or result.get("base_ref")))
    if result.get("head_sha") or result.get("head_ref"):
        print("Head: {0}".format(result.get("head_sha") or result.get("head_ref")))
    if result.get("baseline_source"):
        print("Baseline source: {0}".format(result["baseline_source"]))
    if result.get("baseline_location"):
        print("Baseline location: {0}".format(result["baseline_location"]))
    if result.get("comparison_mode") == "base_tree":
        print("Compared against: base tree (only changes introduced by this PR count)")
    elif result.get("comparison_mode") == "baseline_snapshot":
        print("Compared against: saved baseline edges (base tree could not be analyzed)")
        if result.get("base_analysis_error"):
            print("Base analysis error: {0}".format(result["base_analysis_error"]))
    renamed = result.get("renamed_files") or []
    if renamed:
        print("Renamed files: {0}".format(len(renamed)))
    if result.get("working_tree_dirty"):
        print("Note: working tree has uncommitted changes; analysis used the current files.")
    incremental = result.get("incremental") or {}
    if incremental:
        print_incremental(incremental)
    changed = result.get("changed_files") or []
    if changed:
        print("\nChanged files: {0}".format(len(changed)))
        for path in changed[:20]:
            print("- {0}".format(path))
    if result.get("error"):
        print("\nError: {0}".format(result["error"]))


def print_evolution_report(evolution):
    print_header("Architecture Evolution Report")
    print(f"Trend: {evolution['trend']}")
    print(f"Stability Score: {evolution['stability_score']}/100")

    timeline = evolution.get("architecture_timeline", [])
    if timeline:
        first = timeline[0]
        last = timeline[-1]
        print(
            f"Score: {first['architecture_score']} -> {last['architecture_score']} "
            f"({last['architecture_score'] - first['architecture_score']:+})"
        )
        print(f"Commits analyzed: {len(timeline)}")

    if evolution.get("drift_events"):
        print("\nMajor Drift Events:")
        for event in evolution["drift_events"][:10]:
            print(f"- [{event['severity']}] {event['event']} at {short_commit(event['commit'])}")
            if event.get("details"):
                print(f"  {event['details']}")

    if evolution.get("degrading_subsystems"):
        print("\nHighest-Risk Subsystems:")
        for index, subsystem in enumerate(evolution["degrading_subsystems"][:5], start=1):
            print(f"{index}. {subsystem['subsystem']} ({subsystem['trend']}, risk delta {subsystem['risk_delta']:+})")
    elif evolution.get("subsystem_health"):
        print("\nHighest-Risk Subsystems:")
        ranked = sorted(
            evolution["subsystem_health"].items(),
            key=lambda item: (-item[1].get("risk_delta", 0), item[0]),
        )
        for index, (subsystem, data) in enumerate(ranked[:5], start=1):
            print(f"{index}. {subsystem} ({data['trend']}, risk delta {data['risk_delta']:+})")

    if evolution.get("repeat_offenders"):
        print("\nRepeat Offenders:")
        for index, offender in enumerate(evolution["repeat_offenders"][:10], start=1):
            print(f"{index}. {offender['file']} ({offender['offender_score']})")
            if offender.get("reasons"):
                print(f"   Reasons: {', '.join(offender['reasons'])}")

    if evolution.get("root_causes"):
        print("\nRoot Cause Signals:")
        for insight in evolution["root_causes"]:
            print(f"- {insight}")


def print_stability_report(stability):
    print_header("Architecture Stability Report")
    print(f"Stability Score: {stability['stability_score']}/100")
    print(f"Commits analyzed: {stability.get('commit_count', 0)}")

    if stability.get("volatile_files"):
        print("\nMost Volatile Files:")
        for index, item in enumerate(stability["volatile_files"][:10], start=1):
            print(f"{index}. {item['file']} ({item['volatility_score']})")
            if item.get("reasons"):
                print(f"   Reasons: {', '.join(item['reasons'])}")

    if stability.get("fragile_subsystems"):
        print("\nFragile Subsystems:")
        for index, item in enumerate(stability["fragile_subsystems"][:5], start=1):
            print(f"{index}. {item['subsystem']} ({item['fragility_score']}, {item['trend']})")

    if stability.get("blast_radius_ranking"):
        print("\nLargest Blast Radius:")
        for index, item in enumerate(stability["blast_radius_ranking"][:10], start=1):
            print(f"{index}. {item['file']} ({item['blast_radius']}, {item['blast_radius_score']})")

    if stability.get("governance_insights"):
        print("\nGovernance Insights:")
        for insight in stability["governance_insights"]:
            print(f"- {insight}")


def print_decision_report(report):
    print_header("ARCHITECTURE DECISION REPORT")

    decisions = report.get("decisions", [])
    summary = report.get("executive_summary", {})
    impact = report.get("impact_overview", {})

    if decisions:
        print("\nTop Actions:")
        for index, decision in enumerate(decisions[:10], start=1):
            print(f"{index}. {decision['action']} ({decision['priority_score']})")
            print(f"   Impact: {decision['impact_level'].title()} | Effort: {decision['effort_estimate'].title()}")
            if decision.get("affected_files"):
                print(f"   Files: {', '.join(decision['affected_files'][:5])}")
            if decision.get("source_signals"):
                print(f"   Signals: {', '.join(decision['source_signals'])}")
            context = decision.get("explanation_context", {})
            if context.get("why_it_matters"):
                print(f"   Why: {context['why_it_matters']}")

    print("\nImpact Overview:")
    print(f"- High impact: {impact.get('high', 0)}")
    print(f"- Medium impact: {impact.get('medium', 0)}")
    print(f"- Low impact: {impact.get('low', 0)}")

    if report.get("key_risks"):
        print("\nKey Risks:")
        for risk in report["key_risks"]:
            print(f"- {risk}")

    print("\nExecutive Summary:")
    health = summary.get("current_architecture_health", {})
    if health:
        print(f"- Current health: {health.get('score', 0)}/100 architecture, {health.get('stability_score', 0)}/100 stability")
    if summary.get("main_structural_weakness"):
        print(f"- Main structural weakness: {summary['main_structural_weakness']}")
    if summary.get("overall_trajectory"):
        print(f"- Overall trajectory: {summary['overall_trajectory']}")
    for action in summary.get("top_3_recommended_actions", []):
        print(f"- Recommended: {action}")


def print_architecture_explanation(explanation):
    print_header("ARCHITECTURE EXPLANATION")

    print("\nSystem Overview:")
    print(explanation["architecture_summary"])

    if explanation.get("key_subsystems"):
        print("\nSubsystem Breakdown:")
        for subsystem in explanation["key_subsystems"][:8]:
            print(f"- {subsystem['subsystem']}/ ({subsystem['risk_level']} risk)")
            print(f"  {subsystem['story']}")

    if explanation.get("core_patterns"):
        print("\nKey Architectural Issues:")
        for pattern in explanation["core_patterns"]:
            print(f"- {pattern['name']}: {pattern['explanation']}")

    if explanation.get("coupling_explanation"):
        print("\nDependency Narrative:")
        print(explanation.get("dependency_narrative", ""))
        for item in explanation["coupling_explanation"][:8]:
            print(f"- {item['explanation']}")

    if explanation.get("risk_narrative"):
        print("\nRisk Narrative:")
        print(explanation["risk_narrative"])


def command_analyze(args):
    analysis = analyze_project_architecture(
        args.path,
        selected_paths=args.select or None,
        expand_related=not args.no_expand,
    )
    print_analysis(analysis)
    return 0


def command_baseline(args):
    analysis = analyze_project_architecture(
        args.path,
        selected_paths=args.select or None,
        expand_related=not args.no_expand,
    )
    baseline = analysis.get("architecture")
    if not baseline:
        print("Error: analysis did not produce an architecture baseline.", file=sys.stderr)
        return 1
    destination = save_architecture_baseline(baseline, destination=args.output)
    print_header("Architecture Baseline Saved")
    print("File: {0}".format(destination))
    print_scope(analysis.get("scope"))
    print_architecture(baseline)
    return 0


def command_review(args):
    result = review_working_tree(
        args.path,
        baseline_path=args.against,
        selected_paths=args.select or None,
        expand_related=not args.no_expand,
    )
    if result["status"] != "ok":
        print("Error: {0}".format(result["error"]), file=sys.stderr)
        return 1
    print_review(result["comparison"])
    return result["exit_code"]


def command_report(args):
    analysis = analyze_project_architecture(
        args.path,
        selected_paths=getattr(args, "select", None) or None,
        expand_related=not getattr(args, "no_expand", False),
    )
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


def _pr_result_for_json(result):
    payload = dict(result)
    payload.pop("architecture", None)
    return payload


def command_pr_check(args):
    result = review_pull_request(
        getattr(args, "path", ".") or ".",
        args.base_branch,
        args.head_branch,
        baseline_path=getattr(args, "against", None),
    )
    sarif_path = getattr(args, "sarif", None)
    if sarif_path:
        write_sarif(result, sarif_path)
    if getattr(args, "format", "text") == "json":
        print(json.dumps(_pr_result_for_json(result), indent=2, sort_keys=True, default=str))
    else:
        print_pr_review(result)
    if os.environ.get("GITHUB_ACTIONS") or os.environ.get("GITHUB_STEP_SUMMARY"):
        if getattr(args, "format", "text") == "json":
            # Keep stdout pure JSON; annotations still go to the summary file.
            with redirect_stdout(sys.stderr):
                write_github_output(result)
        else:
            write_github_output(result)
        write_step_outputs(result, sarif_path)
    comment_file = getattr(args, "comment_file", None)
    if comment_file:
        with open(comment_file, "w", encoding="utf-8") as handle:
            handle.write(format_pr_comment(result))
    if getattr(args, "comment", False):
        post_pr_comment(result, json_output=getattr(args, "format", "text") == "json")
    return exit_code_for(result)


def post_pr_comment(result, json_output=False):
    """Create or update the sticky PR comment. Problems are warnings: the
    comment never changes the check result."""
    try:
        action, url = publish_pr_comment(result, *comment_context())
    except PRCommentError as exc:
        message = "PR comment not posted: {0}".format(exc)
        if os.environ.get("GITHUB_ACTIONS"):
            # Workflow command; stdout stays pure JSON with --format json.
            print("::warning title=ADRE::{0}".format(message.replace("\n", " ")), file=sys.stderr if json_output else sys.stdout)
        else:
            print("Warning: {0}".format(message), file=sys.stderr)
        return
    if action != "skipped":
        print("PR comment {0}: {1}".format(action, url), file=sys.stderr)


def command_evolution(args):
    snapshots = extract_git_snapshots(args.path)
    evolution = analyze_architecture_evolution(snapshots)
    print_evolution_report(evolution)
    return 0


def command_stability(args):
    stability = analyze_architecture_stability(args.path)
    print_stability_report(stability)
    return 0


def command_decisions(args):
    report = generate_architecture_decisions(args.path)
    explanation = generate_architecture_explanation(args.path)
    report = attach_explanation_context_to_decisions(report, explanation)
    print_decision_report(report)
    return 0


def command_explain(args):
    explanation = generate_architecture_explanation(args.path)
    print_architecture_explanation(explanation)
    return 0


DEFAULT_UI_PORT = 8000


def free_port(host, preferred):
    """`preferred` if it is free on `host`, otherwise any free port."""
    import socket

    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for port in (preferred, 0):
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            try:
                probe.bind((host, port))
            except OSError:
                continue
            return probe.getsockname()[1]
    return preferred


def looks_like_project(path):
    """The current folder is opened directly only when it is (inside) a git
    repository with source code, and not the home folder itself."""
    from adre.core.repositories import has_source_files
    from adre.core.setup import git_root

    real = os.path.realpath(path)
    if real == os.path.realpath(os.path.expanduser("~")):
        return False
    return git_root(real) is not None and has_source_files(real)


def ui_start_url(host, port, project_path, explicit=True):
    """Open straight on the project's dashboard when it has source code;
    otherwise on the home page, which lists the projects on this computer."""
    from urllib.parse import quote

    from adre.core.repositories import has_source_files

    display_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else ("[{0}]".format(host) if ":" in host else host)
    base = "http://{0}:{1}".format(display_host, port)
    if not project_path or not os.path.isdir(project_path):
        return base + "/"
    if (has_source_files(project_path) if explicit else looks_like_project(project_path)):
        return "{0}/dashboard?path={1}".format(base, quote(os.path.realpath(project_path)))
    return base + "/"


def command_ui(args):
    try:
        import uvicorn
        from adre.web import app
    except ImportError as exc:
        print(
            "Error: the web UI could not load ({0}). Reinstall ADRE with: pip install --upgrade adre-cli".format(exc.name or exc),
            file=sys.stderr,
        )
        return 1
    host = (args.host or "127.0.0.1").strip()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "Warning: binding to {0} exposes the web UI beyond this machine. It can save files, "
            "clone repositories and open your editor; only do this on a trusted network.".format(host),
            file=sys.stderr,
        )
        if host not in {"0.0.0.0", "::"}:
            # Let requests addressed to that host name through the Host check.
            existing = os.environ.get("ADRE_WEB_ALLOWED_HOSTS", "")
            os.environ["ADRE_WEB_ALLOWED_HOSTS"] = ",".join(item for item in (existing, host) if item)
    port = args.port if args.port is not None else free_port(host, DEFAULT_UI_PORT)
    path = getattr(args, "path", None)
    url = ui_start_url(host, port, path or ".", explicit=path is not None)
    # Look for projects on this computer while the server starts, so the
    # home page is quick.
    import threading

    from adre.core.repositories import discover_local_projects

    threading.Thread(target=discover_local_projects, daemon=True).start()
    print("ADRE is running at {0}".format(url), flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        import webbrowser

        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    uvicorn.run(app, host=host, port=port, log_level="warning")
    return 0


command_web = command_ui


def command_init(args):
    project_path = os.path.realpath(args.path)
    if not os.path.isdir(project_path):
        print("Error: {0} is not a folder.".format(args.path), file=sys.stderr)
        return 1
    analysis = analyze_project_architecture(project_path)
    architecture = analysis.get("architecture") or {}
    scope = analysis.get("scope") or {}
    print_header("ADRE setup")
    print("Project: {0}".format(project_path))
    languages = scope.get("languages") or {}
    print("Source files: {0}{1}".format(
        scope.get("analyzed_file_count", 0),
        " ({0})".format(", ".join("{0} {1}".format(name, count) for name, count in sorted(languages.items()))) if languages else "",
    ))
    if architecture.get("enough_structure") and architecture.get("summary_path"):
        print("ADRE sees this architecture: {0}".format(architecture["summary_path"]))
    else:
        print("ADRE found no clear layers yet. New import cycles are still checked, and you can declare")
        print("the layers you want with `adre ui` (Rules page) or .adre/architecture.json.")
    if not scope.get("analyzed_file_count"):
        print("\nNo Python, JavaScript/TypeScript, Java, Kotlin or Go files were found here.")
        return 1

    prefix = git_prefix(project_path)
    if prefix is None:
        print("\nThis folder is not a git repository, so there is no pull-request check to add.")
        print("Save a snapshot to compare against later:  adre baseline .")
        print("See it visually:                           adre ui")
        return 0

    to_add = []
    workflow_file, state = write_workflow(project_path, force=args.force)
    repo_root = git_root(project_path) or project_path
    rel_workflow = posix_path(os.path.relpath(workflow_file, repo_root))
    if state == "exists":
        print("\n{0} already exists; left unchanged (use --force to replace it).".format(rel_workflow))
    else:
        print("\n{0} {1}: every pull request gets the ADRE check and one".format(
            "Created" if state == "created" else "Replaced", rel_workflow))
        print("comment explaining any drift. No baseline is needed: ADRE learns the architecture from your main branch.")
        to_add.append(rel_workflow)
    if args.baseline:
        destination = save_architecture_baseline(architecture)
        rel_baseline = posix_path(os.path.relpath(destination, repo_root))
        print("Saved {0} to pin today's architecture.".format(rel_baseline))
        to_add.append(rel_baseline)

    print("\nNext:")
    if to_add:
        print("  git add {0}".format(" ".join(to_add)))
        print('  git commit -m "Add ADRE architecture check"')
        print("  git push")
    print("  adre ui        # see the architecture and review changes in your browser")
    return 0


GETTING_STARTED = """getting started:
  adre                 open ADRE in your browser and pick a project
  adre init            set up the pull-request check in this repository
  adre review          check your uncommitted changes
  adre pr-review main  check this branch the way the pull-request check does

All commands: adre <command> --help"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="adre",
        description="ADRE: catch architecture drift before it is merged.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=GETTING_STARTED,
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s {0} (analyzer {1})".format(__version__, ANALYZER_VERSION),
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>", title="commands")

    analyze_parser = subparsers.add_parser("analyze", help="Analyze current code. Does not update the saved baseline.")
    add_max_files_argument(analyze_parser)
    analyze_parser.add_argument("path", nargs="?", default=".", help="Project folder (default: current folder)")
    analyze_parser.add_argument(
        "--select",
        nargs="+",
        default=None,
        help="Limit analysis to files or directories inside the project. Related imports are expanded unless --no-expand is set.",
    )
    analyze_parser.add_argument(
        "--no-expand",
        action="store_true",
        help="Do not add imported/related files to a --select analysis.",
    )
    analyze_parser.set_defaults(func=command_analyze)

    baseline_parser = subparsers.add_parser("baseline", help="Save the current architecture as the accepted baseline")
    add_max_files_argument(baseline_parser)
    baseline_parser.add_argument("path", nargs="?", default=".", help="Project folder (default: current folder)")
    baseline_parser.add_argument("--select", nargs="+", default=None)
    baseline_parser.add_argument("--no-expand", action="store_true")
    baseline_parser.add_argument("--output", help="Baseline JSON path (default: <project>/.adre/baseline.json)")
    baseline_parser.set_defaults(func=command_baseline)

    review_parser = subparsers.add_parser("review", help="Compare current analysis against a saved architecture baseline")
    add_max_files_argument(review_parser)
    add_fail_on_argument(review_parser)
    review_parser.add_argument("path", nargs="?", default=".", help="Project folder (default: current folder)")
    review_parser.add_argument("--select", nargs="+", default=None)
    review_parser.add_argument("--no-expand", action="store_true")
    review_parser.add_argument("--against", help="Baseline JSON path (default: <project>/.adre/baseline.json)")
    review_parser.set_defaults(func=command_review)

    report_parser = subparsers.add_parser("report", help="Print a terminal architecture report")
    add_max_files_argument(report_parser)
    report_parser.add_argument("path", nargs="?", default=".", help="Project folder (default: current folder)")
    report_parser.add_argument("--select", nargs="+", default=None)
    report_parser.add_argument("--no-expand", action="store_true")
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

    evolution_parser = subparsers.add_parser("evolution", help="Explain architecture evolution across git history")
    evolution_parser.add_argument("path")
    evolution_parser.set_defaults(func=command_evolution)

    stability_parser = subparsers.add_parser("stability", help="Show architecture ownership and stability intelligence")
    stability_parser.add_argument("path")
    stability_parser.set_defaults(func=command_stability)

    decisions_parser = subparsers.add_parser("decisions", help="Show unified architecture decision report")
    decisions_parser.add_argument("path")
    decisions_parser.set_defaults(func=command_decisions)

    explain_parser = subparsers.add_parser("explain", help="Explain how a project architecture is structured")
    explain_parser.add_argument("path")
    explain_parser.set_defaults(func=command_explain)

    blame_parser = subparsers.add_parser("blame-architecture", help="Show commits that degraded a file/module")
    blame_parser.add_argument("file")
    blame_parser.set_defaults(func=command_blame_architecture)

    pr_check_parser = subparsers.add_parser(
        "pr-check",
        help="Review HEAD against the accepted architecture baseline for a pull request",
    )
    add_max_files_argument(pr_check_parser)
    add_fail_on_argument(pr_check_parser)
    pr_check_parser.add_argument("base_branch")
    pr_check_parser.add_argument("head_branch", nargs="?", default="HEAD")
    pr_check_parser.add_argument(
        "--path",
        default=".",
        help="Project path inside the git repository to analyze (default: current directory)",
    )
    pr_check_parser.add_argument("--against", help="Baseline JSON path (default: base ref .adre/baseline.json)")
    pr_check_parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format (default: text)")
    pr_check_parser.add_argument("--sarif", metavar="PATH", help="Also write findings as SARIF 2.1.0 to PATH")
    pr_check_parser.add_argument(
        "--comment",
        action="store_true",
        help="In GitHub Actions, create or update one ADRE comment on the pull request (needs pull-requests: write)",
    )
    pr_check_parser.add_argument("--comment-file", metavar="PATH", help="Also write the PR comment markdown to PATH")
    pr_check_parser.set_defaults(func=command_pr_check)

    pr_review_parser = subparsers.add_parser("pr-review", help="Same as pr-check: compare a PR against the accepted baseline")
    add_max_files_argument(pr_review_parser)
    add_fail_on_argument(pr_review_parser)
    pr_review_parser.add_argument("base_branch")
    pr_review_parser.add_argument("head_branch", nargs="?", default="HEAD")
    pr_review_parser.add_argument("--path", default=".")
    pr_review_parser.add_argument("--against", default=None)
    pr_review_parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format (default: text)")
    pr_review_parser.add_argument("--sarif", metavar="PATH", help="Also write findings as SARIF 2.1.0 to PATH")
    pr_review_parser.add_argument(
        "--comment",
        action="store_true",
        help="In GitHub Actions, create or update one ADRE comment on the pull request (needs pull-requests: write)",
    )
    pr_review_parser.add_argument("--comment-file", metavar="PATH", help="Also write the PR comment markdown to PATH")
    pr_review_parser.set_defaults(func=command_pr_check)

    for name, help_text in (
        ("ui", "Open the web UI in your browser (same as plain adre)"),
        ("web", "Same as ui"),
    ):
        ui_parser = subparsers.add_parser(name, help=help_text)
        ui_parser.add_argument(
            "path", nargs="?", default=None,
            help="Project to open (default: the current folder if it is a project, otherwise the project list)",
        )
        add_max_files_argument(ui_parser)
        add_fail_on_argument(ui_parser)
        ui_parser.add_argument("--host", default="127.0.0.1", help="Interface to bind (default: 127.0.0.1, local only)")
        ui_parser.add_argument("--port", type=int, default=None, help="Port (default: 8000, or a free one if 8000 is taken)")
        ui_parser.add_argument("--no-browser", action="store_true", help="Do not open a browser window")
        ui_parser.set_defaults(func=command_ui)

    init_parser = subparsers.add_parser(
        "init", help="Set up ADRE in a repository: show the architecture and add the pull-request check"
    )
    init_parser.add_argument("path", nargs="?", default=".", help="Project folder (default: current folder)")
    init_parser.add_argument("--force", action="store_true", help="Replace an existing .github/workflows/architecture.yml")
    init_parser.add_argument("--baseline", action="store_true", help="Also save .adre/baseline.json to pin today's architecture")
    add_max_files_argument(init_parser)
    init_parser.set_defaults(func=command_init)

    return parser


def add_max_files_argument(parser):
    parser.add_argument(
        "--max-files",
        type=int,
        metavar="N",
        default=None,
        help="Analyze at most N source files (default {0}, or ADRE_MAX_FILES; 0 = no limit)".format(MAX_ANALYZED_FILES),
    )


def add_fail_on_argument(parser):
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default=None,
        help=(
            "Lowest finding severity that fails the review (default {0}, or ADRE_FAIL_ON). "
            "Lower-severity findings are reported as warnings; 'none' never fails on drift."
        ).format(DEFAULT_FAIL_ON),
    )


def main(argv=None):
    # A Windows terminal or pipe may not know characters such as "→"; print
    # "?" for those instead of stopping with an error.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        # Plain `adre` in a terminal opens the web UI; when output is piped
        # or captured, it prints the command list instead.
        if sys.stdin.isatty() and sys.stdout.isatty():
            return command_ui(argparse.Namespace(path=None, host=None, port=None, no_browser=False))
        parser.print_help()
        return 0
    max_files = getattr(args, "max_files", None)
    if max_files is not None and max_files < 0:
        print("Error: --max-files must be 0 (no limit) or a positive number.", file=sys.stderr)
        return 1
    # Command-line settings apply to this call only, so in-process callers
    # (tests, the web UI) keep their own environment.
    overrides = {}
    if max_files is not None:
        overrides[MAX_FILES_ENV] = str(max_files)
    if getattr(args, "fail_on", None):
        overrides[FAIL_ON_ENV] = args.fail_on
    previous = {name: os.environ.get(name) for name in overrides}
    os.environ.update(overrides)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


if __name__ == "__main__":
    raise SystemExit(main())
