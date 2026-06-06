import os

from fastapi import FastAPI

from analyzers.architecture import (
    analyze_project_architecture,
    count_severities,
)
from core.config import PROJECT_ROOT
from core.project import analyze_project_drift, scan_project_structure
from core.snapshots import (
    build_architecture_history,
    compare_snapshot_data,
    load_snapshot_file,
    save_architecture_snapshot,
)
from graph.dependencies import build_dependency_graph
from reports.architecture import build_architecture_report

app = FastAPI()


@app.get("/")
def root():
    return {
        "status": "ok",
        "message": "Architect Drift Reviewer is running"
    }


@app.get("/scan-structure")
def scan_structure():
    return scan_project_structure(PROJECT_ROOT)


@app.get("/analyze-drift")
def analyze_drift():
    return analyze_project_drift(PROJECT_ROOT)


@app.get("/dependency-graph")
def dependency_graph():
    graph = build_dependency_graph(PROJECT_ROOT)
    return {
        "project_root": PROJECT_ROOT,
        "dependency_graph": graph
    }


@app.get("/analyze-architecture")
def analyze_architecture():
    analysis = analyze_project_architecture(PROJECT_ROOT)
    save_architecture_snapshot(analysis)
    severity_counts = analysis["severity_counts"]

    return {
        "score": analysis["score"],
        "summary": {
            "total_issues": len(analysis["issues"]),
            "critical_severity": severity_counts["critical"],
            "high_severity": severity_counts["high"],
            "medium_severity": severity_counts["medium"],
            "low_severity": severity_counts["low"],
            "cycle_count": len(analysis["cycles"]),
            "indirect_dependency_count": len(analysis["indirect_dependencies"]),
            "hotspot_count": len(analysis["hotspot_files"])
        },
        "issues": analysis["issues"],
        "cycles": analysis["cycles"],
        "indirect_dependencies": analysis["indirect_dependencies"],
        "hotspot_files": analysis["hotspot_files"],
        "architecture_risk_model": analysis["risk_scores"],
        "dependency_graph": analysis["dependency_graph"]
    }


@app.get("/architecture-report")
def architecture_report():
    analysis = analyze_project_architecture(PROJECT_ROOT)
    return build_architecture_report(analysis)


@app.get("/architecture-history")
def architecture_history():
    return build_architecture_history()


@app.get("/compare-snapshots")
def compare_snapshots(file1: str, file2: str):
    before = load_snapshot_file(file1)
    after = load_snapshot_file(file2)
    before["file"] = os.path.basename(file1)
    after["file"] = os.path.basename(file2)
    return compare_snapshot_data(before, after)
