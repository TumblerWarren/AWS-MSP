"""Explicit adoption targets and an offline check for directly configured literals."""

from __future__ import annotations

import json
import re
from difflib import unified_diff
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

import hcl2
from lark.exceptions import LarkError
from ballast_policy import ChangeSet, redact_changeset
from ballast_policy.adoption import MISSING, at, evidence_equivalent, path_label
from .prompt_budget import bounded_context
from .terraform_inputs import InputResolver


def edit_plan_files(plan: list[dict]) -> set[str]:
    return {edit["file"] for row in plan for edit in row["edits"]}


def edit_plan_markdown(plan: list[dict]) -> str:
    return "### Terraform edit plan\n\n```json\n" + json.dumps(plan, indent=2).replace("`", "\\u0060") + "\n```"


def adoption_targets(approvals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Separate the existing baseline from the live value and authorized destination."""
    return [
        {"address": item["address"], "path": item["path"], "action": "update_terraform",
         "terraform_baseline_value": item["intended"], "live_value": item["live"],
         "approved_target_value": item["live"]}
        for item in approvals
    ]


def adoption_plan_context(approvals: list[dict[str, Any]], plan_json: str) -> str:
    lines = ["## Approved configuration diff (baseline -> approved target)",
             "Generated from reviewed field values, not Terraform CLI output. "
             "Minus is the old baseline; plus is the configuration value to implement."]
    for item in approvals:
        label = path_label(item["address"], tuple(item["path"]))
        diff = unified_diff(
            (json.dumps(item["intended"], indent=2, ensure_ascii=False) + "\n").splitlines(keepends=True),
            (json.dumps(item["live"], indent=2, ensure_ascii=False) + "\n").splitlines(keepends=True),
            fromfile=f"{label}: Terraform baseline", tofile=f"{label}: approved target",
        )
        lines.append("```diff\n" + "".join(diff).rstrip() + "\n```")
    plan = redact_changeset(ChangeSet.from_dict(json.loads(plan_json or "{}"))).to_dict()
    addresses = {item["address"] for item in approvals}
    context = {
        name: [entry for entry in plan.get(name, []) if entry.get("address") in addresses]
        for name in ("drift_entries", "resource_changes")
    }
    context, omitted = bounded_context(context)
    if any(context.values()) or omitted:
        lines.extend([
            "## Reviewed scan plan context (evidence only; not additional permission)",
            "drift_entries.changes: before = saved state, after = refreshed live AWS. "
            "resource_changes: before = live AWS, after = what the reviewed baseline Terraform configuration "
            "would apply BEFORE this patch. This is the approved scan snapshot, not a fresh plan "
            "from the current PR checkout. That baseline plan can revert the changes you were asked "
            "to adopt; do not mistake its after value for the approved target. Only the approved "
            "target list authorizes HCL edits. Preserve every other field, including restore/defer/skip selections.",
            "```json\n" + json.dumps(context, indent=2) + "\n```",
            f"Optional plan entries omitted for size: {omitted}. Approved targets above are complete; full evidence remains in the reviewed scan.",
        ])
    return "\n\n".join(lines)


def _literal(value: Any) -> bool:
    if isinstance(value, str):
        return "${" not in value and "%{" not in value
    if isinstance(value, list):
        return all(_literal(item) for item in value)
    if isinstance(value, dict):
        return all(_literal(key) and _literal(item) for key, item in value.items())
    return value is None or isinstance(value, (bool, int, float))


def _conversion_requires_plan(candidate: Any, target: Any) -> bool:
    """Do not reject a value whose primitive representation Terraform can coerce.

    This defers verification, rather than accepting a conversion as the approved outcome.
    JSON stored inside two string values is still compared strictly by evidence_equivalent.
    """
    primitive = (bool, int, float)
    if isinstance(candidate, str) and isinstance(target, primitive):
        return True
    if isinstance(target, str) and isinstance(candidate, primitive):
        return True
    if type(candidate) in (int, float) and type(target) in (int, float):
        return candidate == target
    if isinstance(candidate, list) and isinstance(target, list) and len(candidate) == len(target):
        return all(evidence_equivalent(a, b, ()) or _conversion_requires_plan(a, b) for a, b in zip(candidate, target))
    if isinstance(candidate, dict) and isinstance(target, dict) and candidate.keys() == target.keys():
        return all(evidence_equivalent(candidate[key], target[key], (key,))
                   or _conversion_requires_plan(candidate[key], target[key]) for key in candidate)
    return False


def _nested_block_matches(
    candidate: Any, target: Any, intended: Any, path: tuple[str, ...],
) -> bool:
    """Allow HCL nested blocks to omit unchanged provider-computed fields (e.g. volume_id, tags_all)."""
    if not (
        isinstance(candidate, list)
        and isinstance(target, list)
        and candidate
        and len(candidate) == len(target)
        and all(isinstance(block, dict) for block in candidate)
        and all(isinstance(block, dict) for block in target)
    ):
        return False
    intended_blocks = (
        intended
        if isinstance(intended, list) and len(intended) == len(target) and all(isinstance(b, dict) for b in intended)
        else [None] * len(target)
    )
    for c_block, t_block, i_block in zip(candidate, target, intended_blocks):
        for key, value in c_block.items():
            if key not in t_block:
                return False
            if value is None:
                continue
            if not evidence_equivalent(value, t_block[key], (*path, key)) and not _conversion_requires_plan(
                value, t_block[key]
            ):
                return False
        if isinstance(i_block, dict):
            for key in t_block.keys() | i_block.keys():
                if not evidence_equivalent(i_block.get(key, MISSING), t_block.get(key, MISSING), (*path, key)):
                    if key not in c_block:
                        return False
    return True


def literal_adoption_errors(
    files: Mapping[str, bytes], root: str, approvals: list[dict[str, Any]],
) -> list[str]:
    """Reject known wrong literals; expressions and modules still require the trusted CI plan.

    This deliberately does not evaluate Terraform expressions, defaults, or module inputs.
    It is an early rejection check, never a replacement for ADOPTION_OUTCOME/ADOPTION_SCOPE.
    """
    direct = {
        item["address"]: re.fullmatch(r'([A-Za-z_][\w-]*)\.([A-Za-z_][\w-]*)(?:\[.*\])?', item["address"])
        for item in approvals
    }
    declarations: dict[tuple[str, str], list[dict]] = {}
    for name, content in files.items():
        path = PurePosixPath(name)
        if path.parent != PurePosixPath(root) or not name.endswith((".tf", ".tf.json", ".tofu", ".tofu.json")):
            continue
        try:
            document = json.loads(content) if name.endswith((".tf.json", ".tofu.json")) else hcl2.loads(content.decode("utf-8-sig").replace("\r\n", "\n"))
            resources = document.get("resource", [])
            if isinstance(resources, dict):
                resources = [resources]
            for resource in resources:
                for resource_type, instances in resource.items():
                    for resource_name, attributes in instances.items():
                        declarations.setdefault((resource_type, resource_name), []).append(attributes)
        except (ValueError, TypeError, AttributeError, LarkError):
            return [f"Cannot parse Terraform configuration: {name}"]

    errors = []
    for item in approvals:
        match = direct[item["address"]]
        if not match:
            continue
        matches = declarations.get(match.groups(), [])
        path = tuple(item["path"])
        label = path_label(item["address"], path)
        if len(matches) > 1:
            errors.append(f"Duplicate Terraform resource declaration for {label}")
            continue
        if not matches:
            continue
        candidate = at(matches[0], path)
        # Omitted/null attributes can inherit provider defaults or inherited tags.
        if candidate is MISSING or candidate is None or not _literal(candidate):
            continue
        if (
            not evidence_equivalent(candidate, item["live"], path)
            and not _conversion_requires_plan(candidate, item["live"])
            and not _nested_block_matches(candidate, item["live"], item.get("intended"), path)
        ):
            errors.append(f"Configured literal does not match approved_target_value: {label}")
    return errors


def effective_adoption_errors(
    before: InputResolver, candidate: InputResolver, approvals: list[dict],
) -> list[str]:
    """Check statically known effective values when the source agrees with scan evidence."""
    errors = []
    for item in approvals:
        path = tuple(item["path"])
        original = before.resolved_value(item)
        if original is MISSING or not evidence_equivalent(original, item["intended"], path):
            continue
        value = candidate.resolved_value(item)
        if value is MISSING or value is None or not _literal(value):
            continue
        if not evidence_equivalent(value, item["live"], path) and not _conversion_requires_plan(value, item["live"]):
            errors.append(f"Effective input does not match approved_target_value: {path_label(item['address'], path)}")
    return errors
