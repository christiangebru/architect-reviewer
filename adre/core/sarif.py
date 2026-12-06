"""SARIF 2.1.0 output for drift findings (GitHub code scanning, IDEs)."""
import hashlib
import json
import os

from adre import __version__
from adre.core.config import ANALYZER_VERSION


SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "ADRE"

RULES = {
    "declared_violation": (
        "Declared architecture violation",
        "A new dependency breaks the layers or forbidden rules declared in .adre/architecture.json.",
    ),
    "indirect_violation": (
        "Indirect layer violation",
        "A new import connects a lower declared layer to a higher one through a chain of other modules.",
    ),
    "layer_skip": (
        "Layer skip",
        "A module bypasses an established intermediate layer, e.g. controller -> repository instead of controller -> service -> repository.",
    ),
    "layer_violation": (
        "Reversed dependency direction",
        "A module depends against the dependency direction recorded in the architecture baseline.",
    ),
    "unexpected_dependency": (
        "Unexpected cross-layer dependency",
        "A new dependency between two established layers that the baseline never recorded.",
    ),
    "repository_bypass": (
        "Repository bypass",
        "Presentation or application code imports a database driver or ORM directly although a repository/persistence boundary is established.",
    ),
    "cycle": (
        "New import cycle",
        "A file joined a group of files that import each other at load time, or two such groups merged.",
    ),
}

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def repo_path(path, project_prefix=""):
    path = (path or "").replace("\\", "/").lstrip("/")
    return (project_prefix or "") + path


def finding_fingerprint(finding):
    """Stable across commits: issue type, file and what it depends on."""
    key = "|".join([
        finding.get("issue_type") or "",
        finding.get("file") or "",
        finding.get("imported") if finding.get("issue_type") != "cycle" else ",".join(finding.get("cycle_group") or []),
    ])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def _message(finding):
    parts = []
    reason = finding.get("reason") or finding.get("problem")
    if reason:
        parts.append(reason.rstrip(".") + ".")
    if finding.get("changed"):
        parts.append("Changed: {0}.".format(finding["changed"]))
    if finding.get("established"):
        parts.append("Established: {0}.".format(finding["established"]))
    return " ".join(parts) or "Architectural drift detected."


def _result(finding, project_prefix):
    issue_type = finding.get("issue_type") or "drift"
    path = finding.get("file") or (finding.get("affected_files") or [""])[0]
    location = {"physicalLocation": {"artifactLocation": {"uri": repo_path(path, project_prefix)}}}
    line = finding.get("line")
    if line is not None and str(line).isdigit() and int(line) > 0:
        location["physicalLocation"]["region"] = {"startLine": int(line)}
    result = {
        "ruleId": issue_type,
        "level": LEVELS.get(finding.get("severity"), "warning"),
        "message": {"text": _message(finding)},
        "locations": [location],
        "partialFingerprints": {"adreFinding/v1": finding_fingerprint(finding)},
        "properties": {
            "confidence": finding.get("confidence"),
            "evidence": list(finding.get("evidence") or [])[:6],
        },
    }
    related = [item for item in finding.get("affected_files") or [] if item and item != path]
    if related:
        result["relatedLocations"] = [
            {"id": index, "physicalLocation": {"artifactLocation": {"uri": repo_path(item, project_prefix)}}}
            for index, item in enumerate(related[:10], start=1)
        ]
    return result


def _invocation(result):
    """Whether the review ran to completion; the file limit is a warning."""
    invocation = {"executionSuccessful": result.get("status") not in {"ERROR", "BASELINE_INVALID"}}
    truncation = result.get("truncation") or {}
    if truncation:
        invocation["toolExecutionNotifications"] = [{
            "level": "error" if result.get("status") == "INCOMPLETE" else "warning",
            "message": {"text": truncation.get("message") or "The analysis hit the file limit."},
        }]
    return invocation


def build_sarif(result):
    project_prefix = result.get("project_prefix") or ""
    drift = result.get("drift") or []
    warnings = result.get("warnings") or []
    used = sorted({item.get("issue_type") or "drift" for item in drift + warnings} | set(RULES))
    rules = []
    for rule_id in used:
        name, description = RULES.get(rule_id, (rule_id, rule_id))
        rules.append({
            "id": rule_id,
            "name": name.title().replace(" ", ""),
            "shortDescription": {"text": name},
            "fullDescription": {"text": description},
            "defaultConfiguration": {"level": "error" if rule_id != "unexpected_dependency" else "warning"},
        })
    run = {
        "tool": {"driver": {
            "name": TOOL_NAME,
            "version": __version__,
            "semanticVersion": __version__,
            "informationUri": "https://github.com/christiangebru/architect-reviewer",
            "rules": rules,
            "properties": {"analyzerVersion": ANALYZER_VERSION},
        }},
        "results": [_result(item, project_prefix) for item in drift] + [
            # Below the fail-on threshold: reported, not failing.
            dict(_result(item, project_prefix), level="note") for item in warnings
        ],
        "invocations": [_invocation(result)],
        "properties": {
            "status": result.get("status"),
            "summary": result.get("summary"),
            "acceptedCount": len(result.get("accepted_drift") or []),
            "warningCount": len(warnings),
            "failOn": result.get("fail_on"),
            "unreviewedChangedFiles": list((result.get("truncation") or {}).get("unreviewed_changed_files") or []),
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def write_sarif(result, destination):
    payload = build_sarif(result)
    directory = os.path.dirname(os.path.abspath(destination))
    os.makedirs(directory, exist_ok=True)
    with open(destination, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    return destination
