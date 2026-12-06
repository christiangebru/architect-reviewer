import os

from adre.core.pr_review import BASELINE_INVALID, BASELINE_REQUIRED, DRIFT, ERROR, INCOMPLETE, PASS


def _accepted_lines(result):
    accepted = result.get("accepted_drift") or []
    lines = []
    if result.get("accepted_file_changed"):
        lines.extend([
            "",
            "> **Note:** this pull request changes `.adre/accepted.json`. "
            "Review the accepted exceptions below.",
        ])
    if result.get("declared_file_changed"):
        lines.extend([
            "",
            "> **Note:** this pull request changes `.adre/architecture.json`. "
            "Declared rules are read from the base branch, so the change takes effect after merge.",
        ])
    stale = result.get("stale_accepted") or []
    if stale:
        lines.extend(["", "## Stale accepted exceptions ({0})".format(len(stale)), ""])
        lines.append("These entries in `.adre/accepted.json` no longer match any dependency. Remove them so they cannot hide a future regression:")
        for rule in stale:
            lines.append("- entry {0}: `{1}` -> `{2}` ({3})".format(rule["index"], rule["from"], rule["to"], rule["reason"]))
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


def _warning_lines(result):
    warnings = result.get("warnings") or []
    if not warnings:
        return []
    lines = [
        "",
        "## Warnings ({0})".format(len(warnings)),
        "",
        "Below the fail-on threshold (`{0}`: {1}); they do not fail this check:".format(
            result.get("fail_on"), result.get("fail_on_description") or ""
        ),
    ]
    for item in warnings:
        location = item.get("file") or ""
        if location and item.get("line"):
            location = "{0}:{1}".format(location, item["line"])
        lines.append("- **{0}** `{1}`: {2}".format(
            item.get("severity") or "warning",
            location or item.get("changed") or "",
            item.get("reason") or item.get("problem") or item.get("issue_type") or "",
        ))
    return lines


def _truncation_lines(result):
    truncation = result.get("truncation") or {}
    if not truncation:
        return []
    lines = ["", "> **Warning:** {0}".format(truncation.get("message") or "The analysis hit the file limit.")]
    unreviewed = truncation.get("unreviewed_changed_files") or []
    if unreviewed:
        lines.extend(["", "Changed files that were not reviewed ({0}):".format(len(unreviewed))])
        lines.extend("- `{0}`".format(path) for path in unreviewed[:20])
        if len(unreviewed) > 20:
            lines.append("- and {0} more".format(len(unreviewed) - 20))
    return lines


def baseline_note(result):
    if result.get("baseline_source") == "inferred_from_base":
        return " (learned from the base branch; commit `.adre/baseline.json` with `adre baseline .` to pin it)"
    return ""


def format_github_check(result):
    status = result.get("status") or ERROR
    drift = result.get("drift") or []
    established = result.get("baseline_summary_path") or "not established"
    lines = ["# ADRE", ""]

    if status == PASS:
        lines.extend([
            "**PASSED**",
            "",
            result.get("summary") or "No new architectural drift detected.",
            "",
            "Established architecture: `{0}`{1}".format(established, baseline_note(result)),
        ])
        lines.extend(_warning_lines(result))
        lines.extend(_truncation_lines(result))
        lines.extend(_accepted_lines(result))
        return "\n".join(lines).strip() + "\n"

    if status == INCOMPLETE:
        lines.extend([
            "**INCOMPLETE**",
            "",
            result.get("summary") or "Some changed files were not reviewed.",
            "",
            "In the GitHub Action, set the `max-files` input (for example `max-files: 20000`, or `0` for no limit).",
        ])
        lines.extend(_warning_lines(result))
        lines.extend(_truncation_lines(result))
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
        "{0} new architectural drift".format(len(drift)) if drift else (result.get("summary") or ""),
        "",
        "Established architecture: `{0}`{1}".format(established, baseline_note(result)),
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
        "To accept an intentional crossing, add an entry with a reason to `.adre/accepted.json`."
    )
    lines.extend(_warning_lines(result))
    lines.extend(_truncation_lines(result))
    lines.extend(_accepted_lines(result))
    return "\n".join(lines).strip() + "\n"


def _escape_data(value):
    """Escape a workflow-command message (GitHub Actions rules)."""
    text = str(value or "")
    text = "".join(char for char in text if char.isprintable() or char in "\r\n")
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value):
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def _safe_workflow_value(value):
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    return "".join(char for char in text if char.isprintable() or char == " ")


def github_annotations(result):
    """Annotations with repository-relative paths (findings are project-relative).

    Failing findings are errors; findings below the fail-on threshold are
    warnings.
    """
    annotations = []
    if result.get("status") not in {DRIFT, PASS, INCOMPLETE}:
        return annotations
    prefix = result.get("project_prefix") or ""
    items = [(item, "error") for item in (result.get("drift") or []) if result.get("status") == DRIFT]
    items += [(item, "warning") for item in result.get("warnings") or []]
    for item, level in items:
        path = item.get("file") or (item.get("affected_files") or [""])[0]
        if not path:
            continue
        message = item.get("reason") or item.get("problem") or "Architectural drift detected."
        line = item.get("line")
        annotation = {
            "level": level,
            "path": _safe_workflow_value(prefix + path.replace("\\", "/")),
            "message": _safe_workflow_value(message),
            "title": _safe_workflow_value("ADRE: {0}".format(item.get("issue_type") or "drift")),
        }
        if line is not None and str(line).isdigit() and int(line) > 0:
            annotation["line"] = int(line)
        annotations.append(annotation)
    return annotations


def workflow_command(annotation):
    properties = ["file={0}".format(_escape_property(annotation["path"]))]
    if annotation.get("line"):
        properties.append("line={0}".format(int(annotation["line"])))
    if annotation.get("title"):
        properties.append("title={0}".format(_escape_property(annotation["title"])))
    level = "warning" if annotation.get("level") == "warning" else "error"
    return "::{0} {1}::{2}".format(level, ",".join(properties), _escape_data(annotation["message"]))


def write_step_outputs(result, sarif_path=None):
    """Expose status and counts to later workflow steps via $GITHUB_OUTPUT."""
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    values = {
        "status": result.get("status") or "ERROR",
        "drift-count": len(result.get("drift") or []),
        "accepted-count": len(result.get("accepted_drift") or []),
        "warning-count": len(result.get("warnings") or []),
    }
    if sarif_path:
        values["sarif-file"] = sarif_path
    try:
        with open(output_path, "a", encoding="utf-8") as handle:
            for key, value in values.items():
                handle.write("{0}={1}\n".format(key, _safe_workflow_value(str(value))))
    except OSError:
        pass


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
        print(workflow_command(item))
    truncation = result.get("truncation") or {}
    if truncation:
        level = "error" if result.get("status") == INCOMPLETE else "warning"
        print("::{0} title=ADRE file limit::{1}".format(level, _escape_data(truncation.get("message") or "")))
    return markdown
