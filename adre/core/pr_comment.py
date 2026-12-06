"""One pull-request comment per PR, updated in place on every push.

The comment explains each finding in plain language (what happened, why it
matters, how to fix it, how to accept it) and is found again by a hidden
marker, so later runs edit it instead of adding new comments. A clean PR
that never had findings gets no comment at all.
"""
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from adre import __version__
from adre.core.accepted import accepted_rel_path, suggested_entry
from adre.core.pr_review import BASELINE_INVALID, BASELINE_REQUIRED, DRIFT, ERROR, INCOMPLETE, PASS


MARKER = "<!-- adre-pr-comment -->"
MAX_FINDINGS = 10
MAX_BODY = 60000  # GitHub's limit is 65,536 characters
MAX_COMMENT_PAGES = 20
REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

TITLES = {
    "cycle": "New circular dependency",
    "layer_skip": "Layer skipped",
    "layer_violation": "Dependency points the wrong way",
    "repository_bypass": "Direct database access",
    "unexpected_dependency": "Unexpected dependency",
    "declared_violation": "Breaks a declared rule",
    "indirect_violation": "Indirect path breaks the declared layering",
}

HEADLINES = {
    PASS: "✅ ADRE: no new architectural drift",
    DRIFT: "❌ ADRE: {count} new architectural drift finding(s)",
    INCOMPLETE: "⚠️ ADRE: review incomplete",
    BASELINE_REQUIRED: "ℹ️ ADRE: architecture baseline required",
    BASELINE_INVALID: "⚠️ ADRE: baseline could not be loaded",
    ERROR: "⚠️ ADRE: review failed",
}


class PRCommentError(Exception):
    """The comment could not be posted (missing context, permissions, API)."""


def _code(value):
    text = str(value or "").replace("`", "'")
    return "`{0}`".format(text) if text else ""


def fix_hint(item):
    issue_type = item.get("issue_type")
    imported = _code(item.get("imported"))
    established = _code(item.get("established") or item.get("established_pattern"))
    if issue_type == "layer_skip":
        return "Go through the layer in between (established path {0}) instead of importing {1} directly.".format(
            established or "of this project", imported
        )
    if issue_type == "layer_violation":
        return (
            "Invert the dependency: move the shared code down a layer, or depend on an interface the lower layer "
            "owns, so {0} no longer imports {1}.".format(_code(item.get("file")), imported)
        )
    if issue_type == "repository_bypass":
        return "Move the {0} access into the repository/data layer and call that from here.".format(imported)
    if issue_type == "cycle":
        joined = ", ".join(_code(path) for path in (item.get("joined_files") or [])[:4])
        return (
            "Break the cycle: move the shared code into a module both sides can import, or drop one of the imports "
            "this change added{0}.".format(" (in {0})".format(joined) if joined else "")
        )
    if issue_type == "unexpected_dependency":
        return "If this dependency is intended, accept it; otherwise call through the layers the baseline already uses ({0}).".format(
            established or "see the baseline"
        )
    if issue_type == "declared_violation":
        return (
            "`.adre/architecture.json` does not allow this import. Depend on a lower layer instead, or change the "
            "rules on the base branch if they are wrong."
        )
    if issue_type == "indirect_violation":
        return "Remove the new import {0} -> {1}, or route it so a lower layer can no longer reach a higher one.".format(
            _code(item.get("file")), imported
        )
    return "Restore the established dependency direction, or accept the change with a reason."


def _accept_snippet(item):
    entry = suggested_entry(item)
    if entry is None:
        return ""
    entry = dict(entry, reason="Why this crossing is intended")
    return "<details><summary>Accept it instead</summary>\n\nAdd this entry to the `accepted` list in `{0}`:\n\n```json\n{1}\n```\n</details>".format(
        accepted_rel_path(), json.dumps(entry, indent=2)
    )


def _location(item):
    location = item.get("file") or ""
    if location and item.get("line"):
        location = "{0}:{1}".format(location, item["line"])
    return location


def _finding_block(index, item):
    title = TITLES.get(item.get("issue_type"), "Architectural drift")
    target = item.get("changed") or "{0} -> {1}".format(item.get("file") or "", item.get("imported") or "")
    kind = "proven from code" if (item.get("kind") or "deterministic") == "deterministic" else "inferred"
    lines = [
        "### {0}. {1}".format(index, title),
        "",
        "{0} · {1} · {2}".format(_code(target), item.get("severity") or "high", kind),
        "",
        "**What happened:** {0}".format(item.get("reason") or item.get("problem") or "A new dependency crossed an architectural boundary."),
    ]
    if item.get("why_it_matters"):
        lines.extend(["", "**Why it matters:** {0}".format(item["why_it_matters"])])
    lines.extend(["", "**How to fix:** {0}".format(fix_hint(item))])
    if _location(item):
        lines.extend(["", "<sub>{0}</sub>".format(_code(_location(item)))])
    snippet = _accept_snippet(item)
    if snippet:
        lines.extend(["", snippet])
    return lines


def _details(summary, rows):
    if not rows:
        return []
    return ["", "<details><summary>{0}</summary>".format(summary), ""] + rows + ["", "</details>"]


def format_pr_comment(result):
    """Markdown for the sticky comment (starts with the hidden marker)."""
    status = result.get("status") or ERROR
    drift = result.get("drift") or []
    lines = [MARKER, "## {0}".format(HEADLINES.get(status, HEADLINES[ERROR]).format(count=len(drift))), ""]
    if result.get("summary") and not (status == DRIFT and drift):
        lines.append(result["summary"])  # for DRIFT the headline already says it
    established = result.get("baseline_summary_path")
    if established and status in {PASS, DRIFT, INCOMPLETE}:
        learned = " (learned from the base branch)" if result.get("baseline_source") == "inferred_from_base" else ""
        lines.extend(["", "Established architecture: {0}{1}".format(_code(established), learned)])

    if status == INCOMPLETE:
        lines.extend(["", "Raise the limit with the action's `max-files` input (for example `max-files: 20000`, or `0` for no limit)."])
    truncation = result.get("truncation") or {}
    if truncation:
        lines.extend(["", "> **Note:** {0}".format(truncation.get("message") or "The analysis hit the file limit.")])
        unreviewed = truncation.get("unreviewed_changed_files") or []
        if unreviewed:
            lines.extend(_details(
                "Changed files that were not reviewed ({0})".format(len(unreviewed)),
                ["- {0}".format(_code(path)) for path in unreviewed[:50]],
            ))

    for index, item in enumerate(drift[:MAX_FINDINGS], start=1):
        lines.append("")
        lines.extend(_finding_block(index, item))
    if len(drift) > MAX_FINDINGS:
        lines.extend(["", "…and {0} more; see the check summary for all findings.".format(len(drift) - MAX_FINDINGS)])

    warnings = result.get("warnings") or []
    lines.extend(_details(
        "Warnings below the fail-on threshold `{0}` ({1})".format(result.get("fail_on") or "", len(warnings)),
        ["- {0} {1}: {2}".format(item.get("severity") or "", _code(_location(item) or item.get("changed")),
                                 item.get("reason") or item.get("problem") or "") for item in warnings[:30]],
    ))
    accepted = result.get("accepted_drift") or []
    lines.extend(_details(
        "Accepted exceptions ({0})".format(len(accepted)),
        ["- {0}: {1}".format(_code(item.get("changed") or item.get("file")), (item.get("accepted_by") or {}).get("reason") or "")
         for item in accepted[:30]],
    ))
    stale = result.get("stale_accepted") or []
    lines.extend(_details(
        "Stale accepted exceptions ({0}): remove them".format(len(stale)),
        ["- entry {0}: {1} -> {2}".format(rule.get("index"), _code(rule.get("from")), _code(rule.get("to"))) for rule in stale[:30]],
    ))

    shas = ""
    if result.get("base_sha") and result.get("head_sha"):
        shas = " · compared {0}..{1}".format(result["base_sha"][:7], result["head_sha"][:7])
    lines.extend(["", "---", "<sub>ADRE {0}{1} · this comment is updated on every push</sub>".format(__version__, shas)])
    body = "\n".join(lines).strip() + "\n"
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY] + "\n\n…comment shortened; see the check summary for the full report.\n"
    return body


# --- GitHub API ------------------------------------------------------------

def _send(method, url, token, payload=None):
    """One GitHub REST call; returns (status, parsed JSON or None)."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(url, data=data, method=method, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer {0}".format(token),
        "User-Agent": "adre-cli",
        "X-GitHub-Api-Version": "2022-11-28",
        **({"Content-Type": "application/json"} if data is not None else {}),
    })
    try:
        with urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, (json.loads(raw.decode("utf-8")) if raw else None)
    except HTTPError as exc:
        return exc.code, None
    except (URLError, OSError, ValueError) as exc:
        raise PRCommentError("GitHub API request failed: {0}".format(getattr(exc, "reason", exc)))


def pr_number_from_event(event_path):
    """The pull request number from a GitHub Actions event payload."""
    if not event_path or not os.path.isfile(event_path):
        return None
    try:
        with open(event_path, "r", encoding="utf-8") as handle:
            event = json.load(handle)
    except (OSError, ValueError):
        return None
    for key in ("pull_request", "issue"):
        number = (event.get(key) or {}).get("number") if isinstance(event, dict) else None
        if isinstance(number, int) and number > 0:
            return number
    return None


def comment_context(environ=None, pr_number=None):
    """(api_url, repository, pr_number, token) from the Actions environment."""
    environ = os.environ if environ is None else environ
    token = environ.get("ADRE_GITHUB_TOKEN") or environ.get("GITHUB_TOKEN") or ""
    repository = environ.get("GITHUB_REPOSITORY") or ""
    api_url = (environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
    number = pr_number or pr_number_from_event(environ.get("GITHUB_EVENT_PATH"))
    if not token:
        raise PRCommentError("no GitHub token (set GITHUB_TOKEN; the action passes github.token by default).")
    if not REPOSITORY_PATTERN.match(repository):
        raise PRCommentError("GITHUB_REPOSITORY is not set to owner/name.")
    if not number:
        raise PRCommentError("this run is not for a pull request (no PR number in the event).")
    if urlsplit(api_url).scheme not in {"https", "http"}:
        raise PRCommentError("GITHUB_API_URL is not an http(s) URL.")
    return api_url, repository, int(number), token


def find_existing_comment(api_url, repository, number, token, send=_send):
    for page in range(1, MAX_COMMENT_PAGES + 1):
        status, comments = send(
            "GET", "{0}/repos/{1}/issues/{2}/comments?per_page=100&page={3}".format(api_url, repository, number, page), token
        )
        if status != 200 or not isinstance(comments, list):
            raise PRCommentError("could not list PR comments (HTTP {0}).".format(status))
        for comment in comments:
            if isinstance(comment, dict) and MARKER in (comment.get("body") or ""):
                return comment
        if len(comments) < 100:
            return None
    return None


def publish_pr_comment(result, api_url, repository, number, token, send=_send):
    """Create or update the sticky comment. Returns (action, html_url) where
    action is "created", "updated" or "skipped" (clean PR, nothing to say)."""
    existing = find_existing_comment(api_url, repository, number, token, send=send)
    clean = (
        result.get("status") == PASS
        and not result.get("warnings")
        and not result.get("truncation")
        and not result.get("stale_accepted")
    )
    if clean and existing is None:
        return "skipped", ""
    body = format_pr_comment(result)
    if existing is not None:
        if (existing.get("body") or "") == body:
            return "updated", existing.get("html_url") or ""
        status, payload = send("PATCH", "{0}/repos/{1}/issues/comments/{2}".format(api_url, repository, int(existing["id"])), token, {"body": body})
        action = "updated"
    else:
        status, payload = send("POST", "{0}/repos/{1}/issues/{2}/comments".format(api_url, repository, number), token, {"body": body})
        action = "created"
    if status in {401, 403, 404}:
        raise PRCommentError(
            "GitHub refused to write the comment (HTTP {0}). Give the workflow `permissions: pull-requests: write`; "
            "pull requests from forks get a read-only token.".format(status)
        )
    if status not in {200, 201}:
        raise PRCommentError("GitHub returned HTTP {0} when writing the comment.".format(status))
    return action, (payload or {}).get("html_url") or ""
