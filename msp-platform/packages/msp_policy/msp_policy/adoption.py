"""Attribute-scoped comparison for adopting live values into Terraform."""

from __future__ import annotations

import json
import re
from typing import Any, Iterator

from .plan import _normalize_empty_tags, canonical_ordered
from .redact import REDACTED

Path = tuple[str, ...]
MISSING = object()
_INSTANCE_INDEX = re.compile(r'\[(?:\d+|"(?:[^"\\]|\\.)*")\]')


def json_collection(value: Any) -> Any:
    """Decode structured JSON while preserving ordinary string values."""
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            return json.loads(value)
        except ValueError:
            pass
    return value


def equivalent(left: Any, right: Any, path: Path = ()) -> bool:
    if left is MISSING or right is MISSING:
        return left is right
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        key = path[-1] if path else ""
        return json.dumps(canonical_ordered(_normalize_empty_tags(left), key), sort_keys=True) == json.dumps(
            canonical_ordered(_normalize_empty_tags(right), key), sort_keys=True
        )
    return type(left) is type(right) and left == right


def evidence_equivalent(left: Any, right: Any, path: Path) -> bool:
    """Compare values across the evidence redactor's JSON-string formatting."""
    if isinstance(left, str) and isinstance(right, str):
        return equivalent(json_collection(left), json_collection(right), path)
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(
            evidence_equivalent(left[key], right[key], (*path, key)) for key in left
        )
    if isinstance(left, list) and isinstance(right, list):
        key = path[-1] if path else ""
        return len(left) == len(right) and all(
            evidence_equivalent(a, b, path)
            for a, b in zip(canonical_ordered(left, key), canonical_ordered(right, key))
        )
    return equivalent(left, right, path)


def leaves(before: Any, after: Any, path: Path = ()) -> Iterator[Path]:
    # Compare map keys literally. Lists are atomic, including provider sets.
    if path in (("tags",), ("tags_all",)):
        before = {} if before is MISSING or before is None else before
        after = {} if after is MISSING or after is None else after
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys()):
            yield from leaves(before.get(key, MISSING), after.get(key, MISSING), (*path, key))
    elif not equivalent(before, after, path):
        yield path


def at(value: Any, path: Path) -> Any:
    for part in path:
        value = value.get(part, MISSING) if isinstance(value, dict) else MISSING
    return value


def evidence_value(value: Any, path: Path) -> Any:
    result = at(value, path)
    return None if result is MISSING else result


def known(value: Any) -> bool:
    value = json_collection(value)
    if isinstance(value, dict):
        return all(known(item) for item in value.values())
    if isinstance(value, list):
        return all(known(item) for item in value)
    return value != REDACTED


def unknown_at(mask: Any, path: Path) -> bool:
    if mask is True:
        return True
    if path:
        return isinstance(mask, dict) and unknown_at(mask.get(path[0]), path[1:])
    if isinstance(mask, (dict, list)):
        return any(unknown_at(item, ()) for item in (mask.values() if isinstance(mask, dict) else mask))
    return False


def marked_paths(mask: Any, path: Path = ()) -> Iterator[Path]:
    if mask is True:
        yield path
    elif isinstance(mask, dict):
        for key, value in mask.items():
            yield from marked_paths(value, (*path, key))
    elif isinstance(mask, list):
        for idx, value in enumerate(mask):
            yield from marked_paths(value, (*path, str(idx)))


def path_label(address: str, path: Path) -> str:
    return address + "".join("[" + json.dumps(part, ensure_ascii=False) + "]" for part in path)


def configured_attributes(plan: dict, address: str) -> dict | None:
    """Return the configured expressions for an instance's resource declaration."""
    parts = _INSTANCE_INDEX.sub("", address).split(".")
    module = (plan.get("configuration") or {}).get("root_module") or {}
    while len(parts) > 2 and parts[0] == "module":
        call = (module.get("module_calls") or {}).get(parts[1]) or {}
        module = call.get("module") or {}
        parts = parts[2:]
    resource = next(
        (entry for entry in module.get("resources") or [] if entry.get("address") == ".".join(parts)),
        None,
    )
    return (resource.get("expressions") or {}) if resource else None


def _is_null_constant_expr(expr: Any) -> bool:
    return isinstance(expr, dict) and "references" not in expr and expr.get("constant_value") is None


def _config_has_path(config: dict | None, path: Path, *, allow_null: bool = True) -> bool:
    if not isinstance(config, dict) or not path or path[0] not in config:
        return False
    expr = config[path[0]]
    if not allow_null and _is_null_constant_expr(expr):
        return False
    if len(path) == 1:
        return True
    if isinstance(expr, dict) and "constant_value" in expr and "references" not in expr:
        if isinstance(expr["constant_value"], dict):
            value = at(expr["constant_value"], path[1:])
            if value is MISSING:
                return False
            return allow_null or value is not None
        return False
    return True


def _literal_non_null_configured(config: dict | None, path: Path) -> bool:
    if not isinstance(config, dict) or not path or path[0] not in config:
        return False
    expr = config[path[0]]
    if not (isinstance(expr, dict) and "constant_value" in expr and "references" not in expr):
        return False
    if len(path) == 1:
        return expr["constant_value"] is not None
    if isinstance(expr["constant_value"], dict):
        value = at(expr["constant_value"], path[1:])
        return value is not MISSING and value is not None
    return False


def _strip_null_constants(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _strip_null_constants(item)
            for key, item in value.items()
            if not _is_null_constant_expr(item)
        }
    if isinstance(value, list):
        return [_strip_null_constants(item) for item in value]
    return value


def _module_chain(address: str) -> list[str]:
    parts = _INSTANCE_INDEX.sub("", address).split(".")
    chain: list[str] = []
    while len(parts) > 2 and parts[0] == "module":
        chain.append(parts[1])
        parts = parts[2:]
    return chain


def _resolve_var_ref(vars_map: dict, ref: str) -> Any:
    parts = ref.split(".")
    if len(parts) < 2 or parts[0] != "var":
        return MISSING
    entry = vars_map.get(parts[1])
    if not isinstance(entry, dict) or "value" not in entry:
        return MISSING
    val = entry["value"]
    for seg in parts[2:]:
        if not isinstance(val, dict) or seg not in val:
            return MISSING
        val = val[seg]
    return val


def _expr_is_provably_non_null(plan: dict, address: str, expr: Any) -> bool:
    """Verify an expression cannot silently evaluate to null and fall back to Optional+Computed state."""
    if _is_null_constant_expr(expr):
        return False
    if not isinstance(expr, dict):
        return False
    if "constant_value" in expr and "references" not in expr:
        return expr["constant_value"] is not None
    refs = [ref for ref in expr.get("references") or () if isinstance(ref, str)]
    if not refs:
        return False
    mod_chain = _module_chain(address)
    head_vars = plan.get("variables") or {}
    if not mod_chain:
        if not all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs):
            return False
        resolved = [_resolve_var_ref(head_vars, ref) for ref in refs]
        return all(val is not MISSING and val is not None for val in resolved)
    head_mod = (plan.get("configuration") or {}).get("root_module") or {}
    call_exprs: dict[str, Any] = {}
    for mod_name in mod_chain:
        call = (head_mod.get("module_calls") or {}).get(mod_name) or {}
        call_exprs = call.get("expressions") or {}
        head_mod = call.get("module") or {}
    if len(mod_chain) == 1 and all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs):
        for ref in refs:
            vname = ref.split(".", 2)[1]
            mod_arg = call_exprs.get(vname)
            if not _expr_is_provably_non_null(plan, ".".join(address.split(".")[2:]), mod_arg):
                return False
        return True
    return False


def _referenced_inputs_changed(
    baseline: dict,
    plan: dict,
    address: str,
    expr: dict,
    *,
    allow_null: bool = False,
) -> bool:
    refs = [ref for ref in expr.get("references") or () if isinstance(ref, str)]
    if not refs:
        return False
    mod_chain = _module_chain(address)
    base_root = (baseline.get("configuration") or {}).get("root_module") or {}
    head_root = (plan.get("configuration") or {}).get("root_module") or {}
    base_vars = baseline.get("variables") or {}
    head_vars = plan.get("variables") or {}

    if not mod_chain and all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs):
        if not allow_null and not _expr_is_provably_non_null(plan, address, expr):
            return False
        for ref in refs:
            name = ref.split(".", 2)[1]
            if base_vars.get(name) != head_vars.get(name):
                return True
        return False

    if len(mod_chain) == 1 and all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs):
        base_call = (base_root.get("module_calls") or {}).get(mod_chain[0]) or {}
        head_call = (head_root.get("module_calls") or {}).get(mod_chain[0]) or {}
        base_exprs = base_call.get("expressions") or {}
        head_exprs = head_call.get("expressions") or {}
        for ref in refs:
            name = ref.split(".", 2)[1]
            b_arg = base_exprs.get(name)
            h_arg = head_exprs.get(name)
            if b_arg != h_arg:
                return allow_null or _expr_is_provably_non_null(plan, address, expr)
            if isinstance(h_arg, dict):
                h_refs = [r for r in h_arg.get("references") or () if isinstance(r, str)]
                if h_refs and all(r.startswith("var.") and len(r.split(".")) >= 2 for r in h_refs):
                    if any(base_vars.get(r.split(".", 2)[1]) != head_vars.get(r.split(".", 2)[1]) for r in h_refs):
                        return allow_null or _expr_is_provably_non_null(plan, address, expr)
        return False

    return False


def _adopted_in_config(
    baseline: dict,
    plan: dict,
    address: str,
    base_config: dict | None,
    head_config: dict | None,
    path: Path,
    approved_live: Any,
    approved_intended: Any = MISSING,
) -> bool:
    allow_null = approved_live is None
    if not _config_has_path(head_config, path, allow_null=allow_null):
        return False
    base_expr = base_config.get(path[0]) if isinstance(base_config, dict) else None
    head_expr = head_config.get(path[0])
    if not _config_has_path(base_config, path, allow_null=allow_null):
        if len(path) == 1 and not allow_null and isinstance(head_expr, dict) and "references" in head_expr:
            return _expr_is_provably_non_null(plan, address, head_expr)
        if isinstance(head_expr, list) and len(head_expr) == 1 and isinstance(head_expr[0], dict):
            return _nested_block_adopted(baseline, plan, address, None, head_expr[0], approved_live, approved_intended)
        return True
    if len(path) > 1 and isinstance(base_expr, dict) and isinstance(head_expr, dict):
        if (
            "constant_value" in base_expr and "references" not in base_expr
            and "constant_value" in head_expr and "references" not in head_expr
            and isinstance(base_expr["constant_value"], dict) and isinstance(head_expr["constant_value"], dict)
        ):
            return at(base_expr["constant_value"], path[1:]) != at(head_expr["constant_value"], path[1:])
    if isinstance(base_expr, list) and isinstance(head_expr, list) and len(head_expr) == 1 and isinstance(head_expr[0], dict):
        base_item = base_expr[0] if len(base_expr) == 1 and isinstance(base_expr[0], dict) else {}
        return _nested_block_adopted(baseline, plan, address, base_item, head_expr[0], approved_live, approved_intended)
    if allow_null:
        if base_expr != head_expr:
            return True
    elif _strip_null_constants(base_expr) != _strip_null_constants(head_expr):
        if isinstance(head_expr, dict) and "references" in head_expr:
            return _expr_is_provably_non_null(plan, address, head_expr)
        return True
    return isinstance(head_expr, dict) and _referenced_inputs_changed(
        baseline, plan, address, head_expr, allow_null=allow_null
    )


def _nested_block_adopted(
    baseline: dict,
    plan: dict,
    address: str,
    base_block: dict | None,
    head_block: dict,
    approved_live: Any,
    approved_intended: Any,
) -> bool:
    live_item = approved_live[0] if isinstance(approved_live, list) and len(approved_live) == 1 and isinstance(approved_live[0], dict) else None
    intended_item = (
        approved_intended[0]
        if isinstance(approved_intended, list) and len(approved_intended) == 1 and isinstance(approved_intended[0], dict)
        else {}
    )
    if live_item is not None:
        drifted_keys = [
            key for key in (live_item.keys() | intended_item.keys())
            if not equivalent(intended_item.get(key, MISSING), live_item.get(key, MISSING))
        ]
        if drifted_keys:
            base_block = base_block or {}
            for key in drifted_keys:
                live_val = live_item.get(key, MISSING)
                allow_null = live_val is None
                if key not in head_block:
                    return False
                h_expr = head_block[key]
                b_expr = base_block.get(key)
                if b_expr == h_expr:
                    if not (isinstance(h_expr, dict) and _referenced_inputs_changed(baseline, plan, address, h_expr, allow_null=allow_null)):
                        return False
                elif not allow_null and isinstance(h_expr, dict):
                    if _is_null_constant_expr(h_expr):
                        return False
                    if "references" in h_expr and not _expr_is_provably_non_null(plan, address, h_expr):
                        return False
            return True
    return _strip_null_constants(base_block or {}) != _strip_null_constants(head_block)


def _expr_is_provably_non_null_prov(
    provenance: dict[str, Any] | None,
    address: str,
    expr: Any,
) -> bool:
    """Verify an expression from config_provenance cannot evaluate to null."""
    if _is_null_constant_expr(expr):
        return False
    if not isinstance(expr, dict):
        return False
    if "constant_value" in expr and "references" not in expr:
        return expr["constant_value"] is not None
    refs = [ref for ref in expr.get("references") or () if isinstance(ref, str)]
    if not refs or not isinstance(provenance, dict):
        return False
    mod_chain = _module_chain(address)
    head_vars = provenance.get("variables") or {}
    if not mod_chain:
        if not all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs):
            return False
        resolved = [_resolve_var_ref(head_vars, ref) for ref in refs]
        return all(val is not MISSING and val is not None for val in resolved)
    mod_calls = provenance.get("module_calls") or []
    if len(mod_chain) == 1 and mod_calls and all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs):
        call_exprs = (mod_calls[0] or {}).get("expressions") or {}
        sub_prov = {"variables": head_vars, "module_calls": []}
        for ref in refs:
            vname = ref.split(".", 2)[1]
            mod_arg = call_exprs.get(vname)
            if not _expr_is_provably_non_null_prov(sub_prov, ".".join(address.split(".")[2:]), mod_arg):
                return False
        return True
    return False


def _referenced_inputs_changed_prov(
    base_prov: dict[str, Any] | None,
    head_prov: dict[str, Any] | None,
    address: str,
    expr: dict,
    *,
    allow_null: bool = False,
) -> bool:
    refs = [ref for ref in expr.get("references") or () if isinstance(ref, str)]
    if not refs or not isinstance(base_prov, dict) or not isinstance(head_prov, dict):
        return False
    mod_chain = _module_chain(address)
    base_vars = base_prov.get("variables") or {}
    head_vars = head_prov.get("variables") or {}

    if not mod_chain and all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs):
        if not allow_null and not _expr_is_provably_non_null_prov(head_prov, address, expr):
            return False
        for ref in refs:
            name = ref.split(".", 2)[1]
            if base_vars.get(name) != head_vars.get(name):
                return True
        return False

    base_calls = base_prov.get("module_calls") or []
    head_calls = head_prov.get("module_calls") or []
    if (
        len(mod_chain) == 1
        and base_calls
        and head_calls
        and all(ref.startswith("var.") and len(ref.split(".")) >= 2 for ref in refs)
    ):
        base_exprs = (base_calls[0] or {}).get("expressions") or {}
        head_exprs = (head_calls[0] or {}).get("expressions") or {}
        for ref in refs:
            name = ref.split(".", 2)[1]
            b_arg = base_exprs.get(name)
            h_arg = head_exprs.get(name)
            if b_arg != h_arg:
                return allow_null or _expr_is_provably_non_null_prov(head_prov, address, expr)
            if isinstance(h_arg, dict):
                h_refs = [r for r in h_arg.get("references") or () if isinstance(r, str)]
                if h_refs and all(r.startswith("var.") and len(r.split(".")) >= 2 for r in h_refs):
                    if any(base_vars.get(r.split(".", 2)[1]) != head_vars.get(r.split(".", 2)[1]) for r in h_refs):
                        return allow_null or _expr_is_provably_non_null_prov(head_prov, address, expr)
        return False

    return False


def _nested_block_adopted_prov(
    base_prov: dict[str, Any] | None,
    head_prov: dict[str, Any] | None,
    address: str,
    base_block: dict | None,
    head_block: dict,
    approved_live: Any,
    approved_intended: Any,
) -> bool:
    live_item = approved_live[0] if isinstance(approved_live, list) and len(approved_live) == 1 and isinstance(approved_live[0], dict) else None
    intended_item = (
        approved_intended[0]
        if isinstance(approved_intended, list) and len(approved_intended) == 1 and isinstance(approved_intended[0], dict)
        else {}
    )
    if live_item is not None:
        drifted_keys = [
            key for key in (live_item.keys() | intended_item.keys())
            if not equivalent(intended_item.get(key, MISSING), live_item.get(key, MISSING))
        ]
        if drifted_keys:
            base_block = base_block or {}
            for key in drifted_keys:
                live_val = live_item.get(key, MISSING)
                allow_null = live_val is None
                if key not in head_block:
                    return False
                h_expr = head_block[key]
                b_expr = base_block.get(key)
                if b_expr == h_expr:
                    if not (
                        isinstance(h_expr, dict)
                        and _referenced_inputs_changed_prov(base_prov, head_prov, address, h_expr, allow_null=allow_null)
                    ):
                        return False
                elif not allow_null and isinstance(h_expr, dict):
                    if _is_null_constant_expr(h_expr):
                        return False
                    if "references" in h_expr and not _expr_is_provably_non_null_prov(head_prov, address, h_expr):
                        return False
            return True
    return _strip_null_constants(base_block or {}) != _strip_null_constants(head_block)


def _adopted_in_config_prov(
    base_prov: dict[str, Any] | None,
    head_prov: dict[str, Any] | None,
    address: str,
    base_config: dict | None,
    head_config: dict | None,
    path: Path,
    approved_live: Any,
    approved_intended: Any = MISSING,
) -> bool:
    allow_null = approved_live is None
    if not _config_has_path(head_config, path, allow_null=allow_null):
        return False
    base_expr = base_config.get(path[0]) if isinstance(base_config, dict) else None
    head_expr = head_config.get(path[0])
    if not _config_has_path(base_config, path, allow_null=allow_null):
        if len(path) == 1 and not allow_null and isinstance(head_expr, dict) and "references" in head_expr:
            return _expr_is_provably_non_null_prov(head_prov, address, head_expr)
        if isinstance(head_expr, list) and len(head_expr) == 1 and isinstance(head_expr[0], dict):
            return _nested_block_adopted_prov(base_prov, head_prov, address, None, head_expr[0], approved_live, approved_intended)
        return True
    if len(path) > 1 and isinstance(base_expr, dict) and isinstance(head_expr, dict):
        if (
            "constant_value" in base_expr and "references" not in base_expr
            and "constant_value" in head_expr and "references" not in head_expr
            and isinstance(base_expr["constant_value"], dict) and isinstance(head_expr["constant_value"], dict)
        ):
            return at(base_expr["constant_value"], path[1:]) != at(head_expr["constant_value"], path[1:])
    if isinstance(base_expr, list) and isinstance(head_expr, list) and len(head_expr) == 1 and isinstance(head_expr[0], dict):
        base_item = base_expr[0] if len(base_expr) == 1 and isinstance(base_expr[0], dict) else {}
        return _nested_block_adopted_prov(base_prov, head_prov, address, base_item, head_expr[0], approved_live, approved_intended)
    if allow_null:
        if base_expr != head_expr:
            return True
    elif _strip_null_constants(base_expr) != _strip_null_constants(head_expr):
        if isinstance(head_expr, dict) and "references" in head_expr:
            return _expr_is_provably_non_null_prov(head_prov, address, head_expr)
        return True
    return isinstance(head_expr, dict) and _referenced_inputs_changed_prov(
        base_prov, head_prov, address, head_expr, allow_null=allow_null
    )


def _cs_path_marked(paths: tuple[tuple[str, ...], ...], target: Path) -> bool:
    for marked in paths:
        if marked == target[: len(marked)] or marked[: len(target)] == target:
            return True
    return False


def _drift_observed_values(drift_entry: Any, path: Path) -> tuple[Any, Any]:
    """Extract (observed_before, observed_after) for path from a DriftEntry."""
    if drift_entry is None:
        return None, None
    changes = getattr(drift_entry, "changes", ()) or ()

    def _lookup(target: Path) -> tuple[bool, Any, Any]:
        for c in changes:
            if c.path_segments == target:
                return True, c.before, c.after
        for c in changes:
            if len(c.path_segments) < len(target) and target[: len(c.path_segments)] == c.path_segments:
                sub = target[len(c.path_segments) :]
                return True, evidence_value(c.before, sub), evidence_value(c.after, sub)
        desc_before: dict[str, Any] = {}
        desc_after: dict[str, Any] = {}
        matched = False
        for c in changes:
            if len(c.path_segments) > len(target) and c.path_segments[: len(target)] == target:
                matched = True
                rel = c.path_segments[len(target) :]
                for root_map, val in ((desc_before, c.before), (desc_after, c.after)):
                    cur = root_map
                    for seg in rel[:-1]:
                        cur = cur.setdefault(seg, {})
                    cur[rel[-1]] = val
        if matched:
            return True, desc_before, desc_after
        return False, None, None

    found, bef, aft = _lookup(path)
    if found:
        return bef, aft
    if len(path) >= 2 and path[0] == "tags_all":
        _, bef, aft = _lookup(("tags", *path[1:]))
        return bef, aft
    return None, None


def adoption_findings_changeset(plan_cs: Any, baseline_cs: Any, intent: list[dict]) -> dict[str, list[str]]:
    """Engine-neutral adoption scope/evidence/outcome check on ChangeSet objects."""
    results: dict[str, list[str]] = {"ADOPTION_EVIDENCE": [], "ADOPTION_OUTCOME": [], "ADOPTION_SCOPE": []}

    base = {rc.instance_key: rc for rc in baseline_cs.resource_changes}
    head = {rc.instance_key: rc for rc in plan_cs.resource_changes}
    drift = {de.address: de for de in baseline_cs.drift_entries}

    base_meta_map = (baseline_cs.engine_metadata or {}).get("rc_meta") or {}
    head_meta_map = (plan_cs.engine_metadata or {}).get("rc_meta") or {}

    approved: dict[tuple[str, str], dict[Path, dict]] = {}
    for item in intent:
        key = (item["address"], "")
        path = tuple(item["path"])
        approved.setdefault(key, {})[path] = item

    for key in sorted(base.keys() | head.keys() | approved.keys()):
        address, deposed = key
        left_rc = base.get(key)
        right_rc = head.get(key)
        selected = approved.get(key, {})
        meta_key = f"{address}\0{deposed}"
        l_meta = base_meta_map.get(meta_key) or {}
        r_meta = head_meta_map.get(meta_key) or {}

        if not selected and left_rc is not None and right_rc is not None:
            if (
                left_rc.actions == right_rc.actions
                and left_rc.resource_type == right_rc.resource_type
                and left_rc.previous_address == right_rc.previous_address
                and left_rc.action_reason == right_rc.action_reason
                and left_rc.replace_paths == right_rc.replace_paths
                and left_rc.importing_id == right_rc.importing_id
                and left_rc.importing_unknown == right_rc.importing_unknown
                and left_rc.before == right_rc.before
                and left_rc.after == right_rc.after
                and set(left_rc.after_unknown_paths) == set(right_rc.after_unknown_paths)
                and set(left_rc.before_sensitive_paths) == set(right_rc.before_sensitive_paths)
                and set(left_rc.after_sensitive_paths) == set(right_rc.after_sensitive_paths)
                and l_meta == r_meta
            ):
                continue

        harmless = {"no-op", "read"}
        if left_rc is None or right_rc is None:
            existing = left_rc or right_rc
            if selected:
                results["ADOPTION_EVIDENCE"].extend(path_label(address, path) for path in selected)
            elif existing is not None and (
                set(existing.actions) - harmless
                or existing.importing_id is not None
                or existing.importing_unknown
                or existing.previous_address
            ):
                results["ADOPTION_SCOPE"].append(address)
            continue

        left_actions = list(left_rc.actions)
        right_actions = list(right_rc.actions)
        operation_changed = left_actions != right_actions
        replace_paths = [tuple(str(part) for part in p) for p in left_rc.replace_paths]
        clears_replacement = (
            left_actions in (["delete", "create"], ["create", "delete"])
            and right_actions == ["no-op"]
            and left_rc.action_reason in (None, "replace_because_cannot_update")
            and not right_rc.action_reason
            and not right_rc.replace_paths
            and bool(replace_paths)
            and all(p and any(p[: len(allowed)] == allowed for allowed in selected) for p in replace_paths)
        )
        clears_update = bool(selected) and left_actions == ["update"] and right_actions == ["no-op"]

        base_prov = left_rc.config_provenance if selected else None
        head_prov = right_rc.config_provenance if selected else None
        base_config = (base_prov or {}).get("expressions") if base_prov is not None else None
        head_config = (head_prov or {}).get("expressions") if head_prov is not None else None

        def retains_live_value(path: Path) -> bool:
            live = at(left_rc.before, path)
            return (
                (clears_update or clears_replacement)
                and bool(path)
                and base_config is not None
                and path[0] not in base_config
                and head_config is not None
                and path[0] not in head_config
                and live is not MISSING
                and _cs_path_marked(left_rc.after_unknown_paths, path)
                and at(left_rc.after, path) in (MISSING, None)
                and not _cs_path_marked(right_rc.after_unknown_paths, path)
                and equivalent(live, at(right_rc.after, path), path)
            )

        def preserved_baseline_kind(path: Path, item: dict) -> str | None:
            if (
                base_config is None
                or _literal_non_null_configured(base_config, path)
                or left_actions not in (["no-op"], ["update"], ["delete", "create"], ["create", "delete"])
            ):
                return None
            live = evidence_value(left_rc.before, path)
            intended = evidence_value(left_rc.after, path)
            if not evidence_equivalent(live, item["live"], path):
                return None
            if not _cs_path_marked(left_rc.after_unknown_paths, path) and equivalent(live, intended, path):
                return "live"
            if (
                left_actions in (["delete", "create"], ["create", "delete"])
                and not clears_replacement
                and _cs_path_marked(left_rc.after_unknown_paths, path)
                and at(left_rc.after, path) in (MISSING, None)
            ):
                return "replace_unknown"
            return None

        preserved_by_path = {path: preserved_baseline_kind(path, item) for path, item in selected.items()}

        def clears_preserved_unknown(path: Path) -> bool:
            return any(
                preserved_by_path.get(sel_path) == "replace_unknown"
                and (path == sel_path or path[: len(sel_path)] == sel_path)
                for sel_path in selected
            ) and not _cs_path_marked(right_rc.after_unknown_paths, path)

        l_extra = dict(l_meta.get("extra_change") or {})
        r_extra = dict(r_meta.get("extra_change") or {})
        if clears_replacement:
            l_extra.pop("replace_paths", None)
            r_extra.pop("replace_paths", None)
        metadata_mismatch = (
            l_extra != r_extra
            or l_meta.get("provider_name") != r_meta.get("provider_name")
            or left_rc.resource_type != right_rc.resource_type
            or left_rc.previous_address != right_rc.previous_address
            or (not clears_replacement and left_rc.action_reason != right_rc.action_reason)
            or (not clears_replacement and left_rc.replace_paths != right_rc.replace_paths)
            or (operation_changed and not (clears_update or clears_replacement))
        )
        if metadata_mismatch:
            results["ADOPTION_SCOPE"].append(address)

        for path in leaves(left_rc.before, right_rc.before):
            results["ADOPTION_EVIDENCE"].append(path_label(address, path))

        for name, l_paths, r_paths in (
            ("after_unknown", left_rc.after_unknown_paths, right_rc.after_unknown_paths),
            ("before_sensitive", left_rc.before_sensitive_paths, right_rc.before_sensitive_paths),
            ("after_sensitive", left_rc.after_sensitive_paths, right_rc.after_sensitive_paths),
        ):
            altered_masks = set(l_paths) ^ set(r_paths)
            results["ADOPTION_SCOPE"].extend(
                path_label(address, path)
                for path in altered_masks
                if name != "after_unknown" or not (retains_live_value(path) or clears_preserved_unknown(path))
            )

        for path in leaves(left_rc.after, right_rc.after):
            allowed = path in selected
            if len(path) == 2 and path[0] == "tags" and not allowed:
                effective_tag = selected.get(("tags_all", path[1]))
                allowed = (
                    effective_tag is not None
                    and equivalent(evidence_value(right_rc.after, path), effective_tag["live"], path)
                    and not _cs_path_marked(right_rc.after_unknown_paths, path)
                )
            if not allowed and not retains_live_value(path):
                results["ADOPTION_SCOPE"].append(path_label(address, path))

        drift_entry = drift.get(address)
        for path, item in selected.items():
            label = path_label(address, path)
            approved_live = item["live"]
            approved_intended = item["intended"]
            live = evidence_value(left_rc.before, path)
            intended = evidence_value(left_rc.after, path)
            observed_before, observed_after = _drift_observed_values(drift_entry, path)
            preserved = preserved_by_path[path]
            if preserved is not None:
                if (
                    not evidence_equivalent(observed_before, approved_intended, path)
                    or not evidence_equivalent(observed_after, approved_live, path)
                    or equivalent(observed_before, observed_after, path)
                    or not evidence_equivalent(live, approved_live, path)
                    or _cs_path_marked(left_rc.after_sensitive_paths, path)
                    or _cs_path_marked(left_rc.before_sensitive_paths, path)
                ):
                    results["ADOPTION_EVIDENCE"].append(label)
            elif (
                (left_actions != ["update"] and not clears_replacement)
                or not evidence_equivalent(observed_before, approved_intended, path)
                or not evidence_equivalent(observed_after, approved_live, path)
                or not evidence_equivalent(live, approved_live, path)
                or not evidence_equivalent(intended, approved_intended, path)
                or equivalent(live, intended, path)
                or _cs_path_marked(left_rc.after_unknown_paths, path)
                or _cs_path_marked(left_rc.after_sensitive_paths, path)
                or _cs_path_marked(left_rc.before_sensitive_paths, path)
            ):
                results["ADOPTION_EVIDENCE"].append(label)
            candidate = evidence_value(right_rc.after, path)
            matches_live = equivalent(candidate, live, path) or (
                right_actions == ["no-op"] and evidence_equivalent(candidate, live, path)
            )
            adopted_in_config = (
                True
                if preserved is None
                else _adopted_in_config_prov(
                    base_prov, head_prov, address, base_config, head_config, path, approved_live, approved_intended
                )
            )
            if not matches_live or _cs_path_marked(right_rc.after_unknown_paths, path) or not adopted_in_config:
                results["ADOPTION_OUTCOME"].append(label)

    base_outs = {o.name: o for o in baseline_cs.output_changes}
    head_outs = {o.name: o for o in plan_cs.output_changes}
    for name in sorted(set(base_outs) | set(head_outs)):
        bo = base_outs.get(name)
        ho = head_outs.get(name)
        if bo is None or ho is None or (
            (bo.actions, bo.before, bo.after, bo.sensitive, bo.unknown_after)
            != (ho.actions, ho.before, ho.after, ho.sensitive, ho.unknown_after)
        ):
            results["ADOPTION_SCOPE"].append(path_label("output", (name,)))

    return results


def adoption_findings(plan: Any, baseline: Any, intent: list[dict]) -> dict[str, list[str]]:
    """Report scope failures without including potentially sensitive plan values."""
    from .changeset import ChangeSet, terraform_plan_to_changeset

    if isinstance(plan, ChangeSet) or isinstance(baseline, ChangeSet):
        plan_cs = plan if isinstance(plan, ChangeSet) else terraform_plan_to_changeset(plan)
        base_cs = baseline if isinstance(baseline, ChangeSet) else terraform_plan_to_changeset(baseline)
        return adoption_findings_changeset(plan_cs, base_cs, intent)
    return adoption_findings_changeset(
        terraform_plan_to_changeset(plan),
        terraform_plan_to_changeset(baseline),
        intent,
    )
