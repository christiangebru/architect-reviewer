"""Which findings fail a review: the `fail-on` severity threshold.

Findings at or above the threshold fail the review (DRIFT, exit 2). Findings
below it are still reported, as warnings, but do not fail. `none` reports
everything and fails on nothing (advisory mode, useful while a team adopts
ADRE).

Severities ADRE produces: cycle is critical; layer skips, reversed layer
dependencies, repository bypasses and declared-rule violations are high; an
unexpected (inferred) dependency is medium.
"""
import os


FAIL_ON_ENV = "ADRE_FAIL_ON"
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "none")
DEFAULT_FAIL_ON = "low"


def fail_on_setting():
    """The threshold from ADRE_FAIL_ON, default "low" (every finding fails).

    Raises ValueError for an unknown value.
    """
    raw = os.environ.get(FAIL_ON_ENV, "").strip().lower()
    if not raw:
        return DEFAULT_FAIL_ON
    if raw not in FAIL_ON_CHOICES:
        raise ValueError("{0} must be one of {1}, got {2!r}.".format(FAIL_ON_ENV, ", ".join(FAIL_ON_CHOICES), raw))
    return raw


def fails(finding, fail_on):
    if fail_on == "none":
        return False
    rank = SEVERITY_RANK.get(str(finding.get("severity") or "").lower())
    if rank is None:
        return True  # unknown severity: never let it slip through
    return rank >= SEVERITY_RANK[fail_on]


def split_by_severity(findings, fail_on):
    """(failing, warnings) for the threshold."""
    failing = []
    warnings = []
    for finding in findings or []:
        (failing if fails(finding, fail_on) else warnings).append(finding)
    return failing, warnings


def fail_on_description(fail_on):
    if fail_on == "none":
        return "advisory mode: findings are reported but never fail the review"
    if fail_on == "low":
        return "every finding fails the review"
    return "only {0}-severity findings and above fail the review".format(fail_on)
