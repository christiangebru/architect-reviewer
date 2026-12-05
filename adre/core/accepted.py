"""Accepted architecture exceptions: `.architect/accepted.json`.

Lets a team record an intentional boundary crossing, with a reason, instead
of re-saving the whole baseline. The file lives in the repository, so adding
an entry in a pull request is visible in that PR's diff, and the review
output lists every finding that an entry accepted.

Format:

    {
      "accepted": [
        {
          "from": "controllers/admin_controller.py",
          "to": "repositories/*",
          "type": "layer_skip",
          "reason": "Admin bulk export reads repositories directly (ARCH-12)."
        }
      ]
    }

`from` and `to` are glob patterns (fnmatch, `*` also matches `/`) over
project-relative paths. `to` defaults to `*`. For `repository_bypass`, `to`
matches the database module (e.g. `sqlite3`). For `cycle`, `from` matches a
file that joined the cycle group and `to` matches any file in the group.
`type` is optional: one issue type or a list of them. `reason` is required.
"""
import json
import os
from fnmatch import fnmatchcase

from adre.core.config import BASELINE_DIRNAME


ACCEPTED_FILENAME = "accepted.json"
ISSUE_TYPES = {
    "layer_skip",
    "layer_violation",
    "unexpected_dependency",
    "repository_bypass",
    "cycle",
}


def accepted_path(project_root):
    return os.path.join(os.path.realpath(project_root), BASELINE_DIRNAME, ACCEPTED_FILENAME)


def accepted_rel_path():
    return "{0}/{1}".format(BASELINE_DIRNAME, ACCEPTED_FILENAME)


def parse_accepted(data, source=ACCEPTED_FILENAME):
    if not isinstance(data, dict) or not isinstance(data.get("accepted"), list):
        raise ValueError('{0} must be an object with an "accepted" list.'.format(source))
    rules = []
    for index, entry in enumerate(data["accepted"], start=1):
        where = "{0} entry {1}".format(source, index)
        if not isinstance(entry, dict):
            raise ValueError("{0} must be an object.".format(where))
        source_pattern = entry.get("from")
        if not isinstance(source_pattern, str) or not source_pattern.strip():
            raise ValueError('{0} needs a "from" pattern.'.format(where))
        target_pattern = entry.get("to", "*")
        if not isinstance(target_pattern, str) or not target_pattern.strip():
            raise ValueError('{0} has an invalid "to" pattern.'.format(where))
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError('{0} needs a "reason" explaining why the crossing is accepted.'.format(where))
        types = entry.get("type")
        if types is None:
            types = []
        elif isinstance(types, str):
            types = [types]
        if not isinstance(types, list) or any(item not in ISSUE_TYPES for item in types):
            raise ValueError(
                '{0} has an unknown "type"; use one of: {1}.'.format(where, ", ".join(sorted(ISSUE_TYPES)))
            )
        rules.append({
            "from": source_pattern.strip().replace("\\", "/"),
            "to": target_pattern.strip().replace("\\", "/"),
            "type": list(types),
            "reason": reason.strip(),
            "index": index,
        })
    return rules


def load_accepted(project_root):
    """Return the accepted rules, [] when the file is absent.

    Raises ValueError when the file exists but is invalid, so a typo can
    never silently accept or reject findings.
    """
    path = accepted_path(project_root)
    if not os.path.exists(path):
        return []
    if os.path.islink(path):
        raise ValueError("{0} must not be a symlink.".format(accepted_rel_path()))
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("{0} could not be read: {1}".format(accepted_rel_path(), exc))
    return parse_accepted(data, source=accepted_rel_path())


def _norm(value):
    return (value or "").replace("\\", "/")


def _targets_for(finding):
    issue_type = finding.get("issue_type")
    if issue_type == "cycle":
        return finding.get("cycle_group") or finding.get("affected_files") or []
    return [finding.get("imported")]


def _sources_for(finding):
    if finding.get("issue_type") == "cycle":
        return finding.get("joined_files") or [finding.get("file")]
    return [finding.get("file")]


def rule_matches(rule, finding):
    if rule["type"] and finding.get("issue_type") not in rule["type"]:
        return False
    sources = [_norm(item) for item in _sources_for(finding) if item]
    targets = [_norm(item) for item in _targets_for(finding) if item]
    if not sources:
        return False
    if finding.get("issue_type") == "cycle":
        # Every file that joined the group must be covered.
        if not all(fnmatchcase(item, rule["from"]) for item in sources):
            return False
    elif not any(fnmatchcase(item, rule["from"]) for item in sources):
        return False
    if rule["to"] == "*":
        return True
    return any(fnmatchcase(item, rule["to"]) for item in targets)


def apply_accepted(drift, rules):
    """Split findings into (still_drift, accepted). Accepted items carry the rule."""
    remaining = []
    accepted = []
    for finding in drift or []:
        rule = next((rule for rule in rules or [] if rule_matches(rule, finding)), None)
        if rule is None:
            remaining.append(finding)
            continue
        item = dict(finding)
        item["accepted_by"] = {
            "from": rule["from"],
            "to": rule["to"],
            "type": rule["type"],
            "reason": rule["reason"],
            "entry": rule["index"],
        }
        accepted.append(item)
    return remaining, accepted
