"""PR output for the merge review: one Markdown report used for the check run and the PR comment.

The report starts with ``Needs your review`` (risky changes, other environments affected, creates, deletes
and replacements). It then gives one section per environment with the planned resource changes and the gate
checks. Everything comes from the redacted ChangeSet and from gate results. Raw plans never reach this module,
and untrusted text (addresses, attribute values) is rendered inside inline code spans.
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from .changeset import ChangeSet, ResourceChange
from .gate import STATUS_ICON, _code, _message_cell
from .redact import REDACTED, SENSITIVE_KEY_RE, redact_changeset

#: GitHub caps a check run summary at 65,535 characters and a comment at 65,536.
MAX_REPORT_CHARS = 60_000
MAX_ROWS_PER_ENVIRONMENT = 100
MAX_ATTRIBUTES_PER_RESOURCE = 5
MAX_VALUE_CHARS = 80
MAX_REVIEW_LISTED = 40
COMMENT_MARKER = "<!-- ballast-policy-gate -->"
CHECK_NAME = "Ballast Policy Gate"

_ACTION_MARK = {"create": "+", "update": "~", "delete": "-", "replace": "-/+", "import": "<-", "move": "->", "forget": "x"}
_RISKY_KINDS = ("create", "delete", "replace")


def _value(value: Any, *, sensitive: bool, unknown: bool, path: str) -> str:
    if unknown:
        return "(known after apply)"
    leaf = path.rsplit(".", 1)[-1]
    if sensitive or value == REDACTED or SENSITIVE_KEY_RE.search(leaf):
        return REDACTED
    if value is None:
        return "null"
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    text = " ".join(text.split())
    return text if len(text) <= MAX_VALUE_CHARS else text[: MAX_VALUE_CHARS - 1] + "…"


def _as_changeset(changeset: ChangeSet | Mapping[str, Any]) -> ChangeSet:
    cs = changeset if isinstance(changeset, ChangeSet) else ChangeSet.from_dict(dict(changeset))
    # Defence in depth: an unredacted ChangeSet is redacted here, never rendered as is.
    return cs if cs.redacted else redact_changeset(cs)


def _row(change: ResourceChange, introduced: set[str] | None) -> dict[str, Any]:
    attributes = []
    for diff in change.attr_diffs[:MAX_ATTRIBUTES_PER_RESOURCE]:
        attributes.append({
            "path": diff.path,
            "before": _value(diff.before, sensitive=diff.sensitive, unknown=False, path=diff.path),
            "after": _value(diff.after, sensitive=diff.sensitive, unknown=diff.unknown_after, path=diff.path),
            "forces_replacement": diff.causes_replacement,
        })
    return {
        "address": change.address,
        "type": change.resource_type,
        "kind": change.kind,
        "actions": list(change.actions),
        "attributes": attributes,
        "more_attributes": max(0, len(change.attr_diffs) - MAX_ATTRIBUTES_PER_RESOURCE),
        "reasons": list(change.replacement_reasons),
        "origin": None if introduced is None else ("this PR" if change.address in introduced else "already planned at base"),
    }


def change_rows(changeset: ChangeSet | Mapping[str, Any], introduced: set[str] | None = None) -> list[dict[str, Any]]:
    """Value-safe rows for every planned resource operation, from the redacted ChangeSet."""
    cs = _as_changeset(changeset)
    rows = [_row(c, introduced) for c in cs.resource_changes if c.has_effective_operation]
    return sorted(rows, key=lambda r: (r["address"], r["kind"]))


def _label(unit: Mapping[str, Any]) -> str:
    parts = [str(unit.get("workspace") or ""), str(unit.get("account_id") or ""), str(unit.get("path") or "")]
    return " / ".join(p for p in parts if p) or str(unit.get("key") or unit.get("unit_id") or "environment")


def _env(unit: Mapping[str, Any]) -> str:
    return _code(_label(unit), 120)


def _is_target(unit: Mapping[str, Any]) -> bool:
    return unit.get("role") == "approved_target"


def _counts(unit: Mapping[str, Any]) -> str:
    counts = unit.get("counts") or {}
    return ", ".join(f"{n} {a}" for a, n in sorted(counts.items())) or "no change"


def _review_items(unit: Mapping[str, Any], detail: Mapping[str, Any]) -> list[dict[str, Any]]:
    policy = detail.get("policy") or {}
    checks = [c for c in policy.get("checks") or [] if c.get("status") == "review"]
    return checks or [c for c in unit.get("review") or [] if c.get("status") == "review"]


def needs_review(result: Mapping[str, Any], details: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Markdown bullets for the merge review, risky items first."""
    critical: list[str] = []
    risky: list[str] = []
    others = [f"- {STATUS_ICON['review']} {_message_cell(str(item))}" for item in result.get("review") or []]
    changes: list[str] = []
    for unit in result.get("units") or []:
        detail = details.get(str(unit.get("unit_id"))) or {}
        env = f"**{_env(unit)}**"
        for check in _review_items(unit, detail):
            if check.get("id") == "ENVIRONMENT_CHANGES":
                continue  # listed below as an affected environment
            addrs = ", ".join(_code(a) for a in check.get("addresses") or [])
            line = f"- {STATUS_ICON['review']} {env}: {_code(check.get('id'))} {_message_cell(check.get('message'))}" + (f" {addrs}" if addrs else "")
            if check.get("id") in {"PROTECTED_RESOURCES", "NO_SELF_TAMPER"}:
                critical.append(line)
            elif check.get("id") == "HIGH_RISK_CHANGE":
                risky.append(line)
            else:
                others.append(line)
        if not _is_target(unit) and (unit.get("counts") or unit.get("summary")):
            touched = [row.get("address") for row in unit.get("summary") or [] if row.get("address")]
            listed = ", ".join(_code(a) for a in touched[:8]) + (f" and {len(touched) - 8} more" if len(touched) > 8 else "")
            others.insert(0, f"- {STATUS_ICON['review']} **Other environment affected: {_env(unit)}** plans {_counts(unit)}"
                             + (f": {listed}" if listed else "") + ".")
        for row in (detail.get("rows") or []):
            if row["kind"] in _RISKY_KINDS:
                mark = _ACTION_MARK.get(row["kind"], "")
                changes.append(f"- {_code(mark + ' ' + row['kind'], 20)} {_code(row['address'])} in {_env(unit)}")
    items = [*critical, *risky, *others]
    if changes:
        items.append("- **Creates, deletes and replacements:**")
        items.extend(f"  {c}" for c in changes[:MAX_REVIEW_LISTED])
        if len(changes) > MAX_REVIEW_LISTED:
            items.append(f"  - … and {len(changes) - MAX_REVIEW_LISTED} more. See the environment sections.")
    return items


def _rows_table(rows: list[dict[str, Any]], has_origin: bool) -> list[str]:
    header = ["Resource", "Type", "Action", "Changes"] + (["Origin"] if has_origin else [])
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for row in rows[:MAX_ROWS_PER_ENVIRONMENT]:
        mark = _ACTION_MARK.get(row["kind"], "")
        attrs = [
            f"{_code(a['path'], 60)}: {_code(a['before'], 90)} → {_code(a['after'], 90)}" + (" (forces replacement)" if a["forces_replacement"] else "")
            for a in row["attributes"]
        ]
        if row["more_attributes"]:
            attrs.append(f"… {row['more_attributes']} more attribute(s)")
        if row["reasons"]:
            attrs.append("replacement reason: " + ", ".join(_code(r, 60) for r in row["reasons"][:3]))
        cells = [_code(row["address"]), _code(row["type"], 80), _code(f"{mark} {row['kind']}", 20), "<br>".join(attrs) or "-"]
        if has_origin:
            cells.append(row["origin"] or "-")
        lines.append("| " + " | ".join(cells) + " |")
    if len(rows) > MAX_ROWS_PER_ENVIRONMENT:
        lines.append(f"\n… {len(rows) - MAX_ROWS_PER_ENVIRONMENT} more resource change(s) are in the workflow run artifacts.")
    return lines


def _checks_table(checks: list[dict[str, Any]]) -> list[str]:
    order = {"fail": 0, "review": 1, "warn": 2, "pass": 3}
    lines = ["| Check | Result | Detail |", "|---|---|---|"]
    for check in sorted(checks, key=lambda c: order.get(c.get("status"), 4)):
        addrs = ", ".join(_code(a) for a in check.get("addresses") or [])
        status = str(check.get("status"))
        detail = _message_cell(check.get("message")) + (f" {addrs}" if addrs else "")
        lines.append(f"| {_code(check.get('id'))} | {STATUS_ICON.get(status, '')} {status} | {detail} |")
    return lines


def render_unit(unit: Mapping[str, Any], detail: Mapping[str, Any]) -> list[str]:
    scope = "Selected environment" if _is_target(unit) else "Other environment affected by this PR"
    gate = "missing" if unit.get("missing") else str(unit.get("decision"))
    lines = [f"### {scope}: {_env(unit)}", "", f"Gate: **{gate}**. Planned change from this PR: {_counts(unit)}.", ""]
    rows = detail.get("rows")
    if rows is None:
        lines += ["The resource plan for this environment was not available.", ""]
    elif rows:
        lines += _rows_table(rows, has_origin=any(r["origin"] for r in rows)) + [""]
    else:
        lines += ["No resource operations are planned.", ""]
    policy = detail.get("policy") or {}
    checks = list(policy.get("checks") or [*(unit.get("checks") or []), *(unit.get("review") or [])])
    if checks:
        lines += _checks_table(checks) + [""]
    return lines


def render_pr_report(
    result: Mapping[str, Any],
    details: Mapping[str, Mapping[str, Any]],
    *,
    head_sha: str | None = None,
    base_sha: str | None = None,
    run_url: str | None = None,
    limit: int = MAX_REPORT_CHARS,
) -> dict[str, Any]:
    """Build the check-run summary and the PR comment from one aggregate result.

    ``details`` maps ``unit_id`` to ``{"policy": gate result, "rows": change_rows(...)}``. Missing details are
    tolerated: the environment section then shows only the gate result.
    """
    allowed = result.get("decision") == "allow"
    items = needs_review(result, details)
    blocked_lines: list[str] = []
    if not allowed:
        blocked_lines = ["### Blocked by hard-safety checks", ""] + [f"- ❌ {_message_cell(r)}" for r in result.get("reasons") or []] + [""]
    review_lines = ["### Needs your review", ""] + (
        items if items else ["Nothing in this PR needs special attention beyond the plans below."]
    ) + [""]
    head = review_lines + blocked_lines
    sections: list[str] = []
    omitted = 0
    used = sum(len(line) + 1 for line in head)
    for unit in result.get("units") or []:
        lines = render_unit(unit, details.get(str(unit.get("unit_id"))) or {})
        size = sum(len(line) + 1 for line in lines)
        if used + size > limit - 400:
            omitted += 1
            continue
        sections += lines
        used += size
    if omitted:
        sections += [f"… {omitted} more environment section(s) were left out to fit GitHub's size limit. See the workflow run artifacts.", ""]
    summary = "\n".join(head + sections).rstrip() + "\n"
    count = len(items)
    title = ("Passed" if allowed else "Blocked") + f": {result.get('expected_count', 0)} environment(s)" + (
        f", {count} item(s) need your review" if count else "")
    verdict = "ALLOWED" if allowed else "BLOCKED"
    identity = []
    if head_sha:
        identity.append(f"Reviewed head: `{head_sha}`")
    if base_sha:
        identity.append(f"Reviewed base: `{base_sha}`")
    header = [COMMENT_MARKER, f"## Ballast Policy Gate: **{verdict}** across {result.get('expected_count', 0)} environment(s)", ""]
    if identity:
        header += ["\n".join(f"{i}  " for i in identity), ""]
    if run_url:
        header += [f"[Workflow run]({run_url})", ""]
    return {
        "name": CHECK_NAME,
        "conclusion": "success" if allowed else "failure",
        "title": title,
        "summary": summary,
        "markdown": "\n".join(header) + "\n" + summary,
        "review_count": count,
    }
