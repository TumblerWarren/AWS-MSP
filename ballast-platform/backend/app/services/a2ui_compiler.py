"""Deterministic Google A2UI 1.0 compiler for extensible engineer reconciliation decisions."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..models import Finding

PROTOCOL_VERSION = "1.0"
CATALOG_ID = "https://ballast-platform.local/catalogs/drift-reconciliation/v1/catalog.json"

SAFE_EXECUTION_LANES = frozenset({"no_action", "restore_aws", "terraform_pr", "defer", "manual_handoff"})
SAFE_INPUT_TYPES = frozenset({"text", "number", "select", "checkbox", "json"})

LANE_LABELS: dict[str, str] = {
    "no_action": "Skip",
    "restore_aws": "Targeted Restore (AWS)",
    "terraform_pr": "Scoped PR (Terraform)",
    "defer": "Defer",
    "manual_handoff": "Manual Handoff",
}


#: Findings of resources that no state manages. A2UI offers neither Restore AWS nor a Terraform PR for them: the
#: ``unmanaged-decision`` endpoint (Adopt or Ignore) handles them, and they stay out of repository decision batches.
UNMANAGED_KINDS = frozenset({"unmanaged", "unmanaged_created", "unmanaged_resource"})


def _change_list(finding: Finding) -> list[dict[str, Any]]:
    """The attribute diff of a finding. An unmanaged-resource finding stores a mapping of evidence there instead."""
    value = json.loads(finding.changes_json or "[]")
    return [c for c in value if isinstance(c, dict)] if isinstance(value, list) else []


def _slug(value: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", (value or "").strip()).strip("_")
    return cleaned or fallback


def _unique_id(raw: str, fallback: str, used: set[str]) -> str:
    base = _slug(raw, fallback)
    candidate = base
    n = 2
    while candidate in used:
        candidate = f"{base}_{n}"
        n += 1
    used.add(candidate)
    return candidate


def _normalize_inputs(raw_inputs: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_inputs, list):
        return []
    used: set[str] = set()
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_inputs):
        if not isinstance(entry, dict):
            continue
        name = _unique_id(str(entry.get("name") or f"param_{idx + 1}"), f"param_{idx + 1}", used)
        raw_type = str(entry.get("input_type") or "text").strip().lower()
        degraded_from: str | None = None
        if raw_type not in SAFE_INPUT_TYPES:
            degraded_from = raw_type
            input_type = "text"
        else:
            input_type = raw_type
        choices = [str(c) for c in (entry.get("choices") or []) if str(c).strip()]
        if input_type == "select" and not choices:
            degraded_from = degraded_from or "select(empty)"
            input_type = "text"
        default_val = entry.get("default_value")
        if input_type == "checkbox":
            default_val = bool(default_val) if default_val is not None else False
        elif input_type == "number" and isinstance(default_val, str):
            try:
                default_val = float(default_val) if "." in default_val else int(default_val)
            except ValueError:
                default_val = None
        out.append(
            {
                "name": name,
                "label": str(entry.get("label") or name),
                "input_type": input_type,
                "required": bool(entry.get("required", False)),
                "placeholder": entry.get("placeholder"),
                "default_value": default_val,
                "choices": choices,
                "help_text": entry.get("help_text"),
                **({"degraded_from": degraded_from} if degraded_from else {}),
            }
        )
    return out


def _normalize_creates(raw_creates: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_creates, list):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_creates:
        if not isinstance(entry, dict):
            continue
        rtype = str(entry.get("resource_type") or "").strip()
        if not rtype:
            continue
        out.append(
            {
                "resource_type": rtype,
                "address": str(entry["address"]).strip() if entry.get("address") else None,
                "purpose": str(entry.get("purpose") or "").strip(),
            }
        )
    return out


def _normalize_options(
    raw_options: Any,
    *,
    scope_kind: str,
    title: str,
    default_import_id: str | None = None,
) -> list[dict[str, Any]]:
    # Canonical "no_action" ID is reserved exclusively for the opt-in skip option.
    used_ids: set[str] = {"no_action"}
    out: list[dict[str, Any]] = []
    if isinstance(raw_options, list):
        for idx, opt in enumerate(raw_options):
            if not isinstance(opt, dict):
                continue
            raw_kind = str(opt.get("execution_kind") or "manual_handoff").strip()
            exec_kind = raw_kind
            if exec_kind == "no_action":
                continue
            downgraded_from: str | None = None
            desc = str(opt.get("description") or "").strip()
            manual_steps = [str(s) for s in (opt.get("manual_steps") or []) if str(s).strip()]

            if raw_kind not in SAFE_EXECUTION_LANES:
                exec_kind = "manual_handoff"
                downgraded_from = raw_kind
                manual_steps.append(
                    f"Action '{raw_kind}' is not an auto-executable platform lane; perform or verify manually."
                )
            elif scope_kind == "unmanaged_component" and raw_kind == "restore_aws":
                exec_kind = "manual_handoff"
                downgraded_from = raw_kind
                manual_steps.append(
                    "Unmanaged AWS components are outside Terraform state; verify and handle manually or choose Terraform PR import."
                )

            if downgraded_from:
                notice = f"Manual handoff only (unrecognized/non-executable lane '{downgraded_from}')."
                desc = f"{desc} [{notice}]".strip() if desc else notice

            risk = str(opt.get("risk") or "low").lower()
            if risk not in ("low", "medium", "high", "critical"):
                risk = "medium"

            oid = _unique_id(str(opt.get("option_id") or f"opt_{idx + 1}"), f"opt_{idx + 1}", used_ids)
            creates_list = _normalize_creates(opt.get("creates"))
            norm_inputs = _normalize_inputs(opt.get("inputs"))
            if (
                scope_kind == "unmanaged_component"
                and exec_kind == "terraform_pr"
                and not creates_list
                and not any(i["name"] == "import_id" for i in norm_inputs)
            ):
                norm_inputs.append(
                    {
                        "name": "import_id",
                        "label": "Exact AWS Import ID",
                        "input_type": "text",
                        "required": not bool(default_import_id),
                        "placeholder": default_import_id or "Enter exact provider-native AWS ID (e.g. vol-..., sg-...)",
                        "default_value": default_import_id,
                        "choices": [],
                        "help_text": "Provider-native Terraform import identifier checked deterministically by CI.",
                    },
                )

            out.append(
                {
                    "option_id": oid,
                    "label": str(opt.get("label") or LANE_LABELS.get(exec_kind, oid)),
                    "description": desc or f"Execute {LANE_LABELS.get(exec_kind, exec_kind)} for {title}.",
                    "execution_kind": exec_kind,
                    "lane_label": LANE_LABELS.get(exec_kind, "Manual Handoff"),
                    "risk": risk,
                    "recommended": bool(opt.get("recommended", False)),
                    "patch_guidance": opt.get("patch_guidance"),
                    "manual_steps": manual_steps,
                    "creates": creates_list,
                    "inputs": norm_inputs,
                    **({"downgraded_from": downgraded_from} if downgraded_from else {}),
                }
            )

    if not any(o["execution_kind"] == "defer" for o in out):
        defer_id = _unique_id("defer", "defer", used_ids)
        out.append(
            {
                "option_id": defer_id,
                "label": "Defer",
                "description": f"Record decision to defer {title} without running AWS or GitHub actions.",
                "execution_kind": "defer",
                "lane_label": LANE_LABELS["defer"],
                "risk": "low",
                "recommended": False,
                "patch_guidance": None,
                "manual_steps": [],
                "creates": [],
                "inputs": [],
            }
        )

    out.insert(
        0,
        {
            "option_id": "no_action",
            "label": "No Action (Skip)",
            "description": f"Leave {title} unselected for this submission (opt-in safety).",
            "execution_kind": "no_action",
            "lane_label": LANE_LABELS["no_action"],
            "risk": "low",
            "recommended": False,
            "patch_guidance": None,
            "manual_steps": [],
            "creates": [],
            "inputs": [],
        },
    )

    actionable_indices = [
        i for i, o in enumerate(out) if o["execution_kind"] not in ("no_action", "defer")
    ]
    rec_indices = [i for i in actionable_indices if out[i]["recommended"]]
    chosen_rec = rec_indices[0] if rec_indices else (actionable_indices[0] if actionable_indices else None)
    for i, o in enumerate(out):
        o["recommended"] = i == chosen_rec
    return out


def _rule_risk(blob: str, fallback: str) -> str:
    if "0.0.0.0/0" in blob or "::/0" in blob:
        return "critical"
    return fallback


def _rule_summary(val: Any) -> str:
    if isinstance(val, dict):
        proto = val.get("protocol")
        fp = val.get("from_port")
        tp = val.get("to_port")
        cidrs = val.get("cidr_blocks") or val.get("ipv6_cidr_blocks") or []
        if proto is not None and fp is not None:
            ports = f"{fp}" if fp == tp else f"{fp}-{tp}"
            return f"{proto}/{ports} ({', '.join(str(c) for c in cidrs) or 'no-cidr'})"
    return json.dumps(val, default=str)[:120]


def _infer_custom_input_spec(attr_label: str, attr_path: str | None, after_val: Any) -> dict[str, Any]:
    if isinstance(after_val, bool):
        return {
            "name": "desired_value",
            "label": f"Desired value for {attr_path or attr_label}",
            "input_type": "select",
            "required": True,
            "placeholder": None,
            "default_value": None,
            "choices": ["true", "false"],
            "help_text": "Choose boolean setting applied cleanly in Terraform HCL.",
        }
    if isinstance(after_val, (int, float)):
        return {
            "name": "desired_value",
            "label": f"Desired numeric value for {attr_path or attr_label}",
            "input_type": "number",
            "required": True,
            "placeholder": f"e.g. {after_val}",
            "default_value": None,
            "choices": [],
            "help_text": "Passed to the Terraform patcher and verified in the resulting plan.",
        }
    if isinstance(after_val, (dict, list)):
        return {
            "name": "desired_value",
            "label": f"Desired JSON/structure for {attr_path or attr_label}",
            "input_type": "json",
            "required": True,
            "placeholder": json.dumps(after_val, default=str)[:100],
            "default_value": None,
            "choices": [],
            "help_text": "Valid JSON value applied by the Terraform patcher in HCL.",
        }
    return {
        "name": "desired_value",
        "label": f"Desired value for {attr_path or attr_label}",
        "input_type": "text",
        "required": True,
        "placeholder": f"e.g. {str(after_val)[:48]}" if after_val is not None else "Enter desired value",
        "default_value": None,
        "choices": [],
        "help_text": "Passed to the Terraform patcher, such as an instance type, tag value, or ECS CPU or memory setting.",
    }


def _default_managed_options(
    finding: Finding,
    target_label: str,
    *,
    is_open_cidr: bool,
    rec_action: str | None,
    attr_path: str | None = None,
    after_val: Any = None,
) -> list[dict[str, Any]]:
    restore_default = rec_action == "restore" or (rec_action not in ("update_terraform", "update_iac") and is_open_cidr)
    adopt_default = not restore_default and rec_action in ("update_terraform", "update_iac") and not is_open_cidr
    if not restore_default and not adopt_default:
        restore_default = True

    opts: list[dict[str, Any]] = [
        {
            "option_id": "restore_aws",
            "label": "Restore AWS to the Terraform value",
            "description": f"Restore {target_label} back to {finding.root_dir}/ Terraform configuration after plan approval.",
            "execution_kind": "restore_aws",
            "risk": "low",
            "recommended": restore_default,
            "patch_guidance": None,
            "manual_steps": [],
            "creates": [],
            "inputs": [],
        },
        {
            "option_id": "keep_in_terraform",
            "label": "Keep live AWS value and update Terraform",
            "description": f"Open a Terraform PR to adopt {target_label} in {finding.root_dir}/.",
            "execution_kind": "terraform_pr",
            "risk": "high" if is_open_cidr else "low",
            "recommended": adopt_default,
            "patch_guidance": f"Adopt live value for {target_label} cleanly in {finding.root_dir}/ while preserving sibling resources.",
            "manual_steps": [],
            "creates": [],
            "inputs": [],
        },
    ]
    if is_open_cidr:
        opts.append(
            {
                "option_id": "narrow_cidr",
                "label": "Narrow CIDR in Terraform (PR)",
                "description": "Adopt the rule in Terraform while tightening the open 0.0.0.0/0 or ::/0 source CIDR to an approved IP/subnet.",
                "execution_kind": "terraform_pr",
                "risk": "low",
                "recommended": False,
                "patch_guidance": (
                    f"Add {target_label} into Terraform in {finding.root_dir}/ using the engineer-supplied allowed_cidr "
                    "instead of 0.0.0.0/0 or ::/0."
                ),
                "manual_steps": [],
                "creates": [],
                "inputs": [
                    {
                        "name": "allowed_cidr",
                        "label": "Allowed CIDR block",
                        "input_type": "text",
                        "required": True,
                        "placeholder": "e.g. 203.0.113.10/32",
                        "default_value": None,
                        "choices": [],
                        "help_text": "Replaces 0.0.0.0/0 in the generated Terraform PR.",
                    }
                ],
            }
        )
    else:
        custom_input = _infer_custom_input_spec(target_label, attr_path, after_val)
        opts.append(
            {
                "option_id": "customize_value",
                "label": "Set Custom Value in Terraform (PR)",
                "description": f"Set {attr_path or target_label} to an engineer-specified target value via Terraform PR.",
                "execution_kind": "terraform_pr",
                "risk": "low",
                "recommended": False,
                "patch_guidance": (
                    f"Set `{attr_path or target_label}` on `{finding.address}` in `{finding.root_dir}/` strictly to "
                    "the engineer-supplied `desired_value` instead of either the old Terraform value or current AWS value."
                ),
                "manual_steps": [],
                "creates": [],
                "inputs": [custom_input],
            }
        )
    opts.append(
        {
            "option_id": "defer",
            "label": "Defer",
            "description": f"Record decision to defer {target_label} with audit rationale.",
            "execution_kind": "defer",
            "risk": "low",
            "recommended": False,
            "patch_guidance": None,
            "manual_steps": [],
            "creates": [],
            "inputs": [],
        }
    )
    return opts


def _rule_access_key(rule: Any) -> str | None:
    """Identify an inline security-group rule by all fields governing access."""
    if not isinstance(rule, dict) or not {"protocol", "from_port", "to_port"} <= rule.keys():
        return None
    fields = {key: value for key, value in rule.items() if key != "description"}
    for key in ("cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "security_groups"):
        if isinstance(fields.get(key), list) and all(isinstance(v, str) for v in fields[key]):
            fields[key] = sorted(fields[key])
    return json.dumps(fields, sort_keys=True)


def synthesize_fallback_items(finding: Finding, report: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Deterministically generate granular DecisionItems from the Terraform diff when AI items are absent."""
    rec_action = (report or {}).get("recommended_action")
    if finding.drift_kind == "unmanaged_resource":
        return []
    changes = json.loads(finding.changes_json or "[]")
    items: list[dict[str, Any]] = []

    if finding.drift_kind == "state_ahead_of_code":
        # The live resource exists and the state tracks it, but the default branch no longer declares it.
        # Restoring AWS to the configuration would delete it, so only a code change or a deferral is offered.
        return [
            {
                "item_id": _slug(finding.address, "resource"),
                "title": finding.address,
                "scope_kind": "managed_resource",
                "category": "State Ahead of Code",
                "terraform_address": finding.address,
                "import_id": None,
                "attribute_path": None,
                "aws_resource_id": finding.resource_id,
                "aws_resource_type": finding.resource_type,
                "summary": (
                    "Terraform state tracks this resource, but the configuration on the default branch does not "
                    "declare it. Someone likely applied it from an unmerged branch."
                ),
                "before_preview": None,
                "after_preview": None,
                "risk": "high",
                "warning_banner": (
                    "Applying the default branch as it is would delete this live resource. "
                    "Restore AWS is not offered for that reason."
                ),
                "options": [
                    {
                        "option_id": "update_iac",
                        "label": "Update IaC to declare this resource",
                        "description": f"Open a Terraform PR that adds the missing resource block for {finding.address}.",
                        "execution_kind": "terraform_pr",
                        "risk": "low",
                        "recommended": True,
                        "patch_guidance": (
                            f"Write the missing resource block for `{finding.address}` in `{finding.root_dir}/` so "
                            "the plan for that address is a no-op."
                        ),
                        "manual_steps": [],
                        "creates": [],
                        "inputs": [],
                    },
                    {
                        "option_id": "defer",
                        "label": "Defer",
                        "description": f"Record decision to defer {finding.address} without running AWS or GitHub actions.",
                        "execution_kind": "defer",
                        "risk": "low",
                        "recommended": False,
                        "patch_guidance": None,
                        "manual_steps": [],
                        "creates": [],
                        "inputs": [],
                    },
                ],
            }
        ]

    if finding.drift_kind == "deleted" or not changes:
        items.append(
            {
                "item_id": _slug(finding.address, "resource"),
                "title": finding.address,
                "scope_kind": "managed_resource",
                "category": "Managed Drift",
                "terraform_address": finding.address,
                "import_id": None,
                "attribute_path": None,
                "aws_resource_id": finding.resource_id,
                "aws_resource_type": finding.resource_type,
                "summary": "Resource deleted out-of-band or drifted from Terraform configuration.",
                "before_preview": None,
                "after_preview": None,
                "risk": finding.severity or "medium",
                "warning_banner": None,
                "options": _default_managed_options(
                    finding,
                    finding.address,
                    is_open_cidr=False,
                    rec_action=rec_action,
                ),
            }
        )
        return items

    for c in changes:
        path = str(c.get("path") or "attribute")
        added = c.get("added") or []
        removed = c.get("removed") or []
        if added or removed:
            paired = {}
            if finding.resource_type == "aws_security_group" and path in {"ingress", "egress"}:
                old_keys = [_rule_access_key(rule) for rule in removed]
                new_keys = [_rule_access_key(rule) for rule in added]
                for idx, key in enumerate(new_keys):
                    if key and old_keys.count(key) == new_keys.count(key) == 1:
                        old_idx = old_keys.index(key)
                        if removed[old_idx].get("description") != added[idx].get("description"):
                            paired[idx] = old_idx
            for idx, entry in enumerate(added):
                blob = json.dumps(entry, default=str)
                is_open = "0.0.0.0/0" in blob or "::/0" in blob
                rule_desc = _rule_summary(entry)
                items.append(
                    {
                        "item_id": _slug(f"{path}_added_{idx + 1}", f"added_{idx + 1}"),
                        "title": f"{path} (added #{idx + 1}): {rule_desc}",
                        "scope_kind": "sub_attribute",
                        "category": "Managed Drift",
                        "terraform_address": finding.address,
                        "import_id": None,
                        "attribute_path": path,
                        "aws_resource_id": finding.resource_id,
                        "aws_resource_type": finding.resource_type,
                        "summary": f"Out-of-band entry added to {finding.address} ({path}).",
                        "before_preview": None,
                        "after_preview": json.dumps(entry, indent=2, default=str),
                        "risk": _rule_risk(blob, finding.severity or "medium"),
                        "warning_banner": "Exposes network access to the public internet (0.0.0.0/0 or ::/0)." if is_open else None,
                        "options": _default_managed_options(
                            finding,
                            f"{finding.address} {path} ({rule_desc})",
                            is_open_cidr=is_open,
                            rec_action=rec_action,
                            attr_path=path,
                            after_val=entry,
                        ),
                    }
                )
                if idx in paired:
                    previous = removed[paired[idx]]
                    items[-1].update(
                        item_id=_slug(f"{path}_description_{idx + 1}", "description"),
                        title=f"{path} description changed: {rule_desc}",
                        summary=f"Only the description changed for {rule_desc}.",
                        before_preview=json.dumps(previous.get("description")),
                        after_preview=json.dumps(entry.get("description")),
                    )
            for idx, entry in enumerate(removed):
                if idx in paired.values():
                    continue
                rule_desc = _rule_summary(entry)
                items.append(
                    {
                        "item_id": _slug(f"{path}_removed_{idx + 1}", f"removed_{idx + 1}"),
                        "title": f"{path} (removed #{idx + 1}): {rule_desc}",
                        "scope_kind": "sub_attribute",
                        "category": "Managed Drift",
                        "terraform_address": finding.address,
                        "import_id": None,
                        "attribute_path": path,
                        "aws_resource_id": finding.resource_id,
                        "aws_resource_type": finding.resource_type,
                        "summary": f"Terraform-configured entry removed in live AWS on {finding.address} ({path}).",
                        "before_preview": json.dumps(entry, indent=2, default=str),
                        "after_preview": None,
                        "risk": finding.severity or "medium",
                        "warning_banner": None,
                        "options": _default_managed_options(
                            finding,
                            f"{finding.address} {path} removal ({rule_desc})",
                            is_open_cidr=False,
                            rec_action=rec_action,
                            attr_path=path,
                            after_val=None,
                        ),
                    }
                )
        else:
            raw_before = c.get("before")
            raw_after = c.get("after")
            before_str = json.dumps(raw_before, indent=2, default=str) if raw_before is not None else "null"
            after_str = json.dumps(raw_after, indent=2, default=str) if raw_after is not None else "null"
            blob = before_str + after_str
            is_open = "0.0.0.0/0" in blob or "::/0" in blob
            scope_kind = "sub_attribute" if len(changes) > 1 else "managed_resource"
            items.append(
                {
                    "item_id": _slug(f"{finding.address}_{path}", "attr"),
                    "title": f"{finding.address} · {path}" if len(changes) > 1 else finding.address,
                    "scope_kind": scope_kind,
                    "category": "Managed Drift",
                    "terraform_address": finding.address,
                    "import_id": None,
                    "attribute_path": path,
                    "aws_resource_id": finding.resource_id,
                    "aws_resource_type": finding.resource_type,
                    "summary": f"Attribute '{path}' differs between Terraform and live AWS.",
                    "before_preview": before_str,
                    "after_preview": after_str,
                    "risk": _rule_risk(blob, finding.severity or "medium"),
                    "warning_banner": None,
                    "options": _default_managed_options(
                        finding,
                        f"{finding.address}.{path}",
                        is_open_cidr=is_open,
                        rec_action=rec_action,
                        attr_path=path,
                        after_val=raw_after,
                    ),
                }
            )
    return items


def compile_decision_surface(finding: Finding, report: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compile AI or deterministic fallback DecisionItems into a schema-compliant A2UI 1.0 surface."""
    ai_items = (report or {}).get("decision_items")
    if finding.drift_kind == "state_ahead_of_code":
        ai_items = None  # the options are fixed by policy: an AI report cannot add Restore AWS
    if finding.drift_kind == "unmanaged_resource":
        # Offer nothing, whatever an investigation proposed.
        source, raw_items = "deterministic_fallback", []
    elif isinstance(ai_items, list) and ai_items:
        source = "ai_investigation"
        raw_items = [it for it in ai_items if isinstance(it, dict)]
    else:
        source = "deterministic_fallback"
        raw_items = synthesize_fallback_items(finding, report)

    if not raw_items:
        source = "deterministic_fallback"
        raw_items = synthesize_fallback_items(finding, None)

    # An attribute is the smallest independently approvable scope unless the
    # evidence provides a more specific path. AI captions and set positions
    # cannot establish independent ownership of pieces of that attribute.
    evidence = {c["path"]: c for c in _change_list(finding) if c.get("path")}
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in raw_items:
        path = item.get("attribute_path")
        if (item.get("scope_kind") != "unmanaged_component"
                and (item.get("terraform_address") or finding.address) == finding.address
                and isinstance(path, str) and path in evidence):
            groups.setdefault(path, []).append(item)
    for path, group in groups.items():
        if len(group) < 2:
            continue
        change = evidence[path]
        canonical = synthesize_fallback_items(
            finding.model_copy(update={"changes_json": json.dumps([change])}), report
        )
        if len(canonical) == 1:
            replacement = canonical[0]
        else:
            # Show the actual collection when available. Otherwise label the
            # evidence as a delta, never as a complete replacement collection.
            before = change.get("before", {"removed": change.get("removed", [])})
            after = change.get("after", {"added": change.get("added", [])})
            replacement = synthesize_fallback_items(finding.model_copy(update={
                "changes_json": json.dumps([{"path": path, "before": before, "after": after}])
            }), report)[0]
            replacement.update(title=path, summary=f"Choose one outcome for the changes to {path} on {finding.address}.")
        first_index = raw_items.index(group[0])
        raw_items = [item for item in raw_items if item not in group]
        raw_items.insert(first_index, replacement)

    used_item_ids: set[str] = set()
    compiled_items: list[dict[str, Any]] = []
    initial_items_state: dict[str, Any] = {}

    for idx, raw in enumerate(raw_items):
        item_id = _unique_id(str(raw.get("item_id") or f"item_{idx + 1}"), f"item_{idx + 1}", used_item_ids)
        scope_kind = str(raw.get("scope_kind") or "managed_resource")
        if scope_kind not in ("managed_resource", "sub_attribute", "unmanaged_component"):
            scope_kind = "managed_resource"
        title = str(raw.get("title") or finding.address)
        category = str(
            raw.get("category")
            or ("New Unmanaged Components" if scope_kind == "unmanaged_component" else "Managed Drift")
        )
        tf_addr = raw.get("terraform_address")
        if not tf_addr and scope_kind != "unmanaged_component":
            tf_addr = finding.address
        import_id = raw.get("import_id")
        if not import_id and scope_kind == "unmanaged_component":
            import_id = raw.get("aws_resource_id")

        risk = str(raw.get("risk") or finding.severity or "medium").lower()
        if risk not in ("low", "medium", "high", "critical"):
            risk = "medium"

        raw_opts = list(raw.get("options") or []) if isinstance(raw.get("options"), list) else []
        attr_path = raw.get("attribute_path")
        target_label = f"{tf_addr or finding.address}.{attr_path}" if attr_path else (tf_addr or finding.address)
        if scope_kind in ("managed_resource", "sub_attribute") and finding.drift_kind not in (*UNMANAGED_KINDS, "state_ahead_of_code"):
            if not any(isinstance(o, dict) and o.get("execution_kind") == "restore_aws" for o in raw_opts):
                raw_opts.insert(
                    0,
                    {
                        "option_id": "restore_aws",
                        "label": "Restore AWS to the Terraform value",
                        "description": f"Restore {target_label} back to {finding.root_dir}/ configuration after plan approval.",
                        "execution_kind": "restore_aws",
                        "risk": "low",
                        "recommended": False,
                        "patch_guidance": None,
                        "manual_steps": [],
                        "creates": [],
                        "inputs": [],
                    },
                )
            if (
                finding.engine not in {"cloudformation", "sam", "cdk", "pulumi"}
                and not any(
                    isinstance(o, dict)
                    and o.get("execution_kind") == "terraform_pr"
                    and not (o.get("inputs") or [])
                    and not (o.get("creates") or [])
                    for o in raw_opts
                )
            ):
                raw_opts.append(
                    {
                        "option_id": "keep_in_terraform",
                        "label": "Keep live AWS value and update Terraform",
                        "description": f"Open a Terraform PR to adopt {target_label} in {finding.root_dir}/.",
                        "execution_kind": "terraform_pr",
                        "risk": "low",
                        "recommended": False,
                        "patch_guidance": f"Adopt live value for {target_label} cleanly in {finding.root_dir}/ while preserving sibling resources.",
                        "manual_steps": [],
                        "creates": [],
                        "inputs": [],
                    },
                )
        has_custom_opt = any(
            isinstance(o, dict)
            and (
                o.get("option_id") in ("customize_value", "narrow_cidr")
                or any(
                    isinstance(inp, dict) and inp.get("name") in ("desired_value", "allowed_cidr")
                    for inp in (o.get("inputs") or [])
                )
            )
            for o in raw_opts
        )
        if scope_kind in ("managed_resource", "sub_attribute") and attr_path and not has_custom_opt:
            custom_spec = _infer_custom_input_spec(title, str(attr_path), raw.get("after_preview"))
            raw_opts.append(
                {
                    "option_id": "customize_value",
                    "label": "Set Custom Value in Terraform (PR)",
                    "description": f"Set {attr_path} on {tf_addr or finding.address} to an engineer-specified target value via Terraform PR.",
                    "execution_kind": "terraform_pr",
                    "risk": "low",
                    "recommended": False,
                    "patch_guidance": (
                        f"Set `{attr_path}` on `{tf_addr or finding.address}` in `{finding.root_dir}/` strictly to "
                        "the engineer-supplied `desired_value`."
                    ),
                    "manual_steps": [],
                    "creates": [],
                    "inputs": [custom_spec],
                }
            )

        options = _normalize_options(
            raw_opts,
            scope_kind=scope_kind,
            title=title,
            default_import_id=str(import_id) if import_id else None,
        )

        if finding.engine in {"cloudformation", "sam", "cdk", "pulumi"}:
            options = [option for option in options if option["execution_kind"] != "terraform_pr"]

        if finding.drift_kind == "state_ahead_of_code":
            options = [option for option in options if option["execution_kind"] != "restore_aws"]

        # Store defaults per option so switching choices never leaks values between options.
        per_opt_inputs: dict[str, dict[str, Any]] = {}
        for opt in options:
            opt_map: dict[str, Any] = {}
            for inp in opt["inputs"]:
                dv = inp.get("default_value")
                if inp["input_type"] == "checkbox":
                    opt_map[inp["name"]] = bool(dv) if dv is not None else False
                elif dv is not None:
                    opt_map[inp["name"]] = dv
            if opt_map:
                per_opt_inputs[opt["option_id"]] = opt_map

        compiled_item = {
            "item_id": item_id,
            "title": title,
            "scope_kind": scope_kind,
            "category": category,
            "terraform_address": tf_addr,
            "import_id": str(import_id) if import_id else None,
            "attribute_path": raw.get("attribute_path"),
            "aws_resource_id": raw.get("aws_resource_id")
            or (None if scope_kind == "unmanaged_component" else finding.resource_id),
            "aws_resource_type": raw.get("aws_resource_type")
            or (None if scope_kind == "unmanaged_component" else finding.resource_type),
            "summary": str(raw.get("summary") or f"Review remediation options for {title}."),
            "before_preview": raw.get("before_preview"),
            "after_preview": raw.get("after_preview"),
            "risk": risk,
            "warning_banner": raw.get("warning_banner"),
            "options": options,
        }
        compiled_items.append(compiled_item)
        initial_items_state[item_id] = {
            "selectedOptionId": "no_action",
            "inputs": per_opt_inputs,
            "note": "",
        }

    version_blob = json.dumps(
        {"finding_id": finding.id, "fingerprint": finding.fingerprint, "items": compiled_items},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    decision_version = hashlib.sha256(version_blob.encode("utf-8")).hexdigest()[:16]

    surface_id = f"reconcile_{finding.id}"
    components: list[dict[str, Any]] = []

    categories: dict[str, list[dict[str, Any]]] = {}
    for item in compiled_items:
        categories.setdefault(item["category"], []).append(item)

    for item in compiled_items:
        iid = item["item_id"]
        card_children: list[str] = []

        badge_id = f"badge_{iid}"
        components.append(
            {
                "id": badge_id,
                "component": "ResourceBadge",
                "title": item["title"],
                "scopeKind": item["scope_kind"],
                "terraformAddress": item["terraform_address"],
                "importId": item["import_id"],
                "attributePath": item["attribute_path"],
                "awsResourceId": item["aws_resource_id"],
                "awsResourceType": item["aws_resource_type"],
                "risk": item["risk"],
                "summary": item["summary"],
            }
        )
        card_children.append(badge_id)

        if item["warning_banner"] or item["risk"] in ("high", "critical"):
            warn_id = f"warn_{iid}"
            components.append(
                {
                    "id": warn_id,
                    "component": "RiskBanner",
                    "severity": item["risk"],
                    "text": item["warning_banner"]
                    or f"{item['risk'].upper()} risk item — inspect blast radius before approving.",
                }
            )
            card_children.append(warn_id)

        if item["before_preview"] is not None or item["after_preview"] is not None:
            diff_id = f"diff_{iid}"
            components.append(
                {
                    "id": diff_id,
                    "component": "DiffBlock",
                    "before": item["before_preview"],
                    "after": item["after_preview"],
                }
            )
            card_children.append(diff_id)

        picker_id = f"picker_{iid}"
        components.append(
            {
                "id": picker_id,
                "component": "ChoicePicker",
                "label": "Choose action",
                "variant": "mutuallyExclusive",
                "value": {"path": f"/items/{iid}/selectedOptionId"},
                "options": [
                    {
                        "value": opt["option_id"],
                        "label": opt["label"],
                        "description": opt["description"],
                        "executionKind": opt["execution_kind"],
                        "laneLabel": opt["lane_label"],
                        "risk": opt["risk"],
                        "recommended": opt["recommended"],
                        "downgradedFrom": opt.get("downgraded_from"),
                        "creates": opt.get("creates") or [],
                    }
                    for opt in item["options"]
                ],
            }
        )
        card_children.append(picker_id)

        inputs_by_option = {opt["option_id"]: opt["inputs"] for opt in item["options"] if opt["inputs"]}
        if inputs_by_option:
            inp_id = f"inputs_{iid}"
            components.append(
                {
                    "id": inp_id,
                    "component": "OptionInputGroup",
                    "selectedOptionPath": {"path": f"/items/{iid}/selectedOptionId"},
                    "inputsBasePath": f"/items/{iid}/inputs",
                    "inputsByOption": inputs_by_option,
                }
            )
            card_children.append(inp_id)

        steps_by_option = {opt["option_id"]: opt["manual_steps"] for opt in item["options"] if opt["manual_steps"]}
        if steps_by_option:
            chk_id = f"manual_{iid}"
            components.append(
                {
                    "id": chk_id,
                    "component": "ManualChecklist",
                    "selectedOptionPath": {"path": f"/items/{iid}/selectedOptionId"},
                    "stepsByOption": steps_by_option,
                }
            )
            card_children.append(chk_id)

        note_id = f"note_{iid}"
        components.append(
            {
                "id": note_id,
                "component": "TextField",
                "label": "Item note (optional)",
                "placeholder": "Optional per-item context passed to Terraform Patcher or audit log...",
                "value": {"path": f"/items/{iid}/note"},
            }
        )
        card_children.append(note_id)

        components.append({"id": f"card_{iid}", "component": "Card", "child": f"col_{iid}"})
        components.append({"id": f"col_{iid}", "component": "Column", "children": card_children})

    if len(categories) > 1:
        tab_items = []
        for idx, (cat_name, cat_items) in enumerate(categories.items()):
            col_id = f"cat_col_{idx}"
            components.append(
                {
                    "id": col_id,
                    "component": "Column",
                    "children": [f"card_{it['item_id']}" for it in cat_items],
                }
            )
            tab_items.append({"title": f"{cat_name} ({len(cat_items)})", "child": col_id})
        body_id = "category_tabs"
        components.append({"id": body_id, "component": "Tabs", "tabs": tab_items})
    else:
        body_id = "items_column"
        components.append(
            {
                "id": body_id,
                "component": "Column",
                "children": [f"card_{it['item_id']}" for it in compiled_items],
            }
        )

    components.extend(
        [
            {
                "id": "surface_header",
                "component": "Text",
                "variant": "caption",
                "text": (
                    f"Dynamic A2UI 1.0 surface · {len(compiled_items)} item(s) · opt-in actions "
                    f"({'AI investigation options' if source == 'ai_investigation' else 'deterministic Terraform diff options'})"
                ),
            },
            {
                "id": "global_rationale",
                "component": "TextField",
                "label": "Audit rationale (optional)",
                "placeholder": "e.g. 'Resize EC2 to t3.small, adopt ECS memory=768, defer CloudWatch log retention'",
                "value": {"path": "/rationale"},
            },
            {"id": "submit_label", "component": "Text", "text": "Execute Selected Plan"},
            {
                "id": "submit_btn",
                "component": "Button",
                "variant": "primary",
                "child": "submit_label",
                "action": {"event": {"name": "execute_reconciliation"}},
            },
            {
                "id": "root",
                "component": "Column",
                "children": ["surface_header", body_id, "global_rationale", "submit_btn"],
            },
        ]
    )

    messages = [
        {"version": PROTOCOL_VERSION, "createSurface": {"surfaceId": surface_id, "catalogId": CATALOG_ID}},
        {"version": PROTOCOL_VERSION, "updateComponents": {"surfaceId": surface_id, "components": components}},
        {
            "version": PROTOCOL_VERSION,
            "updateDataModel": {
                "surfaceId": surface_id,
                "path": "/",
                "value": {"rationale": "", "items": initial_items_state},
            },
        },
    ]

    return {
        "protocolVersion": "1.0",
        "catalogId": CATALOG_ID,
        "surfaceId": surface_id,
        "findingId": finding.id,
        "boundFingerprint": finding.fingerprint,
        "decisionVersion": decision_version,
        "source": source,
        "messages": messages,
        "compiledItems": compiled_items,
    }
