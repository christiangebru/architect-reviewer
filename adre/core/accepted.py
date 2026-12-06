"""Accepted architecture exceptions: `.adre/accepted.json`.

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
    "declared_violation",
    "indirect_violation",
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
    if not isinstance(data.get("fail_on_stale", False), bool):
        raise ValueError('{0}: "fail_on_stale" must be true or false.'.format(source))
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
    if issue_type == "indirect_violation":
        return [finding.get("imported"), finding.get("chain_to")]
    return [finding.get("imported")]


def _sources_for(finding):
    if finding.get("issue_type") == "cycle":
        return finding.get("joined_files") or [finding.get("file")]
    if finding.get("issue_type") == "indirect_violation":
        return [finding.get("file"), finding.get("chain_from")]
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


EDGE_TYPES = {
    "declared_violation", "indirect_violation", "layer_skip", "layer_violation", "unexpected_dependency",
}


def accepted_fail_on_stale(project_root):
    """True when accepted.json sets "fail_on_stale": true."""
    path = accepted_path(project_root)
    if not os.path.isfile(path) or os.path.islink(path):
        return False
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("fail_on_stale") is True


def _rule_still_applies(rule, analysis):
    types = set(rule["type"]) or (EDGE_TYPES | {"repository_bypass", "cycle"})
    if types & EDGE_TYPES:
        for source, targets in (analysis.get("resolved_graph") or {}).items():
            if not fnmatchcase(_norm(source), rule["from"]):
                continue
            if any(rule["to"] == "*" or fnmatchcase(_norm(target), rule["to"]) for target in targets):
                return True
    architecture = analysis.get("architecture") or {}
    if "repository_bypass" in types:
        for item in architecture.get("persistence_access") or []:
            if fnmatchcase(_norm(item.get("file")), rule["from"]) and (
                rule["to"] == "*" or fnmatchcase(item.get("module") or "", rule["to"])
            ):
                return True
    if "cycle" in types:
        for group in architecture.get("cycle_groups") or analysis.get("cycle_groups") or []:
            members = [_norm(item) for item in group]
            if any(fnmatchcase(item, rule["from"]) for item in members) and (
                rule["to"] == "*" or any(fnmatchcase(item, rule["to"]) for item in members)
            ):
                return True
    return False


def stale_accepted_rules(rules, analysis):
    """Accepted entries that match nothing in the current code.

    An entry is stale when no current dependency, database import or cycle
    group it could apply to exists any more, i.e. the crossing it excused was
    removed and the entry only hides a future regression.
    """
    return [
        {key: rule[key] for key in ("index", "from", "to", "type", "reason")}
        for rule in rules or []
        if not _rule_still_applies(rule, analysis)
    ]


MAX_REASON_LENGTH = 500


def glob_escape(path):
    """Escape fnmatch special characters so a path matches only itself."""
    return "".join("[{0}]".format(char) if char in "*?[" else char for char in _norm(path))


def suggested_entry(finding):
    """The narrowest accepted.json entry that covers this finding.

    Returns {"from", "to", "type"} or None when one entry cannot cover it
    exactly (a cycle that several files joined at once).
    """
    issue_type = finding.get("issue_type")
    if issue_type not in ISSUE_TYPES or not finding.get("file"):
        return None
    if issue_type == "cycle":
        joined = [item for item in finding.get("joined_files") or [] if item]
        if len(joined) > 1:
            return None
        source = joined[0] if joined else finding.get("file")
        return {"from": glob_escape(source), "to": "*", "type": issue_type}
    target = finding.get("imported")
    if not target:
        return None
    # For repository_bypass, `to` is the database module name, not a path.
    return {"from": glob_escape(finding["file"]), "to": glob_escape(target), "type": issue_type}


def add_accepted_entry(project_root, source, target, issue_type, reason):
    """Append one entry to .adre/accepted.json, creating the file if needed.

    Returns "added", or "exists" when an entry with the same from/to/type is
    already there. Raises ValueError for invalid input or an invalid existing
    file (it is never overwritten in that case).
    """
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("Give a reason so reviewers know why this crossing is accepted.")
    if len(reason) > MAX_REASON_LENGTH:
        raise ValueError("Keep the reason under {0} characters.".format(MAX_REASON_LENGTH))
    if issue_type not in ISSUE_TYPES:
        raise ValueError("Unknown finding type: {0}".format(issue_type))
    for value in (source, target):
        if not isinstance(value, str) or not value.strip() or len(value) > 1000 or "\n" in value:
            raise ValueError("Invalid accepted.json pattern.")

    path = accepted_path(project_root)
    if os.path.islink(path) or os.path.islink(os.path.dirname(path)):
        raise ValueError("{0} must not be a symlink.".format(accepted_rel_path()))
    data = {"accepted": []}
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("{0} could not be read: {1}".format(accepted_rel_path(), exc))

    for rule in parse_accepted(data, source=accepted_rel_path()):
        if rule["from"] == source and rule["to"] == target and rule["type"] == [issue_type]:
            return "exists"

    data["accepted"].append({"from": source, "to": target, "type": issue_type, "reason": reason})
    parse_accepted(data, source=accepted_rel_path())
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    os.replace(temporary, path)
    return "added"
