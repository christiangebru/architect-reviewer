import os

from core.pr_review import BASELINE_INVALID, BASELINE_REQUIRED, DRIFT, ERROR, PASS


def _accepted_lines(result):
    accepted = result.get("accepted_drift") or []
    lines = []
    if result.get("accepted_file_changed"):
        lines.extend([
            "",
            "> **Note:** this pull request changes `.architect/accepted.json`. "
            "Review the accepted exceptions below.",
        ])
    if not accepted:
        return lines
    lines.extend(["", "## Accepted exceptions ({0})".format(len(accepted)), ""])
    for item in accepted:
        rule = item.get("accepted_by") or {}
        lines.append("- `{0}` ({1}): {2}".format(
            item.get("changed") or item.get("file") or "",
            item.get("issue_type") or "drift",
            rule.get("reason") or "",
        ))
    return lines


def format_github_check(result):
    status = result.get("status") or ERROR
    drift = result.get("drift") or []
    established = result.get("baseline_summary_path") or "not established"
    lines = ["# Architect Drift Review", ""]

    if status == PASS:
        lines.extend([
            "**PASSED**",
            "",
            result.get("summary") or "No new architectural drift detected.",
            "",
            "Established architecture: `{0}`".format(established),
        ])
        lines.extend(_accepted_lines(result))
        return "\n".join(lines).strip() + "\n"

    if status == BASELINE_REQUIRED:
        lines.extend([
            "**BASELINE REQUIRED**",
            "",
            result.get("summary") or "No accepted architecture baseline was found.",
        ])
        return "\n".join(lines).strip() + "\n"

    if status == BASELINE_INVALID:
        lines.extend([
            "**BASELINE INVALID**",
            "",
            result.get("summary") or "The saved baseline could not be loaded.",
        ])
        return "\n".join(lines).strip() + "\n"

    if status == ERROR:
        lines.extend([
            "**ERROR**",
            "",
            result.get("summary") or "The architecture review failed.",
        ])
        return "\n".join(lines).strip() + "\n"

    lines.extend([
        "**FAILED**",
        "",
        "{0} new architectural drift".format(len(drift)),
        "",
        "Established architecture: `{0}`".format(established),
        "",
    ])
    for index, item in enumerate(drift, start=1):
        title = item.get("title") or item.get("issue_type") or "Architectural drift"
        lines.append("## {0}. {1}".format(index, title))
        if item.get("file"):
            lines.append("")
            location = "`{0}`".format(item["file"])
            if item.get("line"):
                location = "`{0}:{1}`".format(item["file"], item["line"])
            lines.append(location)
        if item.get("changed"):
            lines.append("")
            lines.append("**Changed:** `{0}`".format(item["changed"]))
        if item.get("established") or item.get("established_pattern"):
            lines.append("")
            lines.append("**Established:** `{0}`".format(item.get("established") or item.get("established_pattern")))
        if item.get("reason") or item.get("problem"):
            lines.append("")
            lines.append("**Why this is drift:** {0}".format(item.get("reason") or item.get("problem")))
        if item.get("confidence") is not None:
            lines.append("")
            lines.append("**Confidence:** {0:.0%}".format(float(item["confidence"])))
        evidence = item.get("evidence") or []
        if evidence:
            lines.append("")
            lines.append("**Evidence:**")
            for row in evidence[:4]:
                lines.append("- `{0}`".format(row))
        affected = item.get("affected_files") or []
        if affected:
            lines.append("")
            lines.append("**Files:** {0}".format(", ".join("`{0}`".format(name) for name in affected[:8])))
        lines.append("")
    lines.append(
        "To accept an intentional crossing, add an entry with a reason to `.architect/accepted.json`."
    )
    lines.extend(_accepted_lines(result))
    return "\n".join(lines).strip() + "\n"


def _safe_workflow_value(value):
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    return "".join(char for char in text if char.isprintable() or char == " ")


def github_annotations(result):
    annotations = []
    if result.get("status") != DRIFT:
        return annotations
    for item in result.get("drift") or []:
        path = item.get("file") or (item.get("affected_files") or [""])[0]
        if not path:
            continue
        message = item.get("reason") or item.get("problem") or "Architectural drift detected."
        line = item.get("line")
        annotation = {
            "path": _safe_workflow_value(path),
            "message": _safe_workflow_value(message),
        }
        if line is not None and str(line).isdigit() and int(line) > 0:
            annotation["line"] = int(line)
        annotations.append(annotation)
    return annotations


def write_github_output(result, markdown=None):
    markdown = markdown if markdown is not None else format_github_check(result)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path and ".." not in summary_path.split(os.sep):
        directory = os.path.dirname(summary_path)
        try:
            if directory:
                os.makedirs(directory, exist_ok=True)
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(markdown)
                if not markdown.endswith("\n"):
                    handle.write("\n")
        except OSError:
            pass
    for item in github_annotations(result):
        if item.get("line"):
            print("::error file={0},line={1}::{2}".format(item["path"], item["line"], item["message"]))
        else:
            print("::error file={0}::{1}".format(item["path"], item["message"]))
    return markdown
