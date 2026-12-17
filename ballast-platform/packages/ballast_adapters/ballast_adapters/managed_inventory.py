"""Managed-resource inventory from a Terraform/OpenTofu state document.

The runner holds the full state during a drift scan. This module reduces it to identifiers only, so Ballast can tell
which live resources an IaC state already claims (see docs/design/out-of-band-changes.md, Feature 3). Nothing but the
``id`` and ``arn`` strings of managed resources leaves the runner: no other attribute, no data source, no value the
state marks as sensitive.

Pure function, no I/O.
"""

from __future__ import annotations

from typing import Any

MAX_ENTRIES = 20000
MAX_VALUE_CHARS = 512
_ATTRIBUTES = ("id", "arn")


def _address_key(key: Any) -> str:
    if isinstance(key, str):
        escaped = key.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
        return '["' + escaped.replace("${", "$${").replace("%{", "%%{") + '"]'
    return f"[{key}]"


def _sensitive_top_level(raw: Any) -> set[str]:
    """Top-level attribute names the instance marks sensitive.

    Terraform 1.x writes ``sensitive_attributes`` as a list of paths, each path a list of ``{"type", "value"}`` steps
    (``[[{"type": "get_attr", "value": "id"}]]``). Older writers emitted one flat list of steps. Both are read, and a
    bare string is taken as an attribute name. A path that starts at an attribute marks that whole attribute sensitive,
    which is the cautious reading when the path goes deeper.
    """
    names: set[str] = set()

    def first_step(step: Any) -> None:
        if isinstance(step, dict) and step.get("type") == "get_attr" and isinstance(step.get("value"), str):
            names.add(step["value"])
        elif isinstance(step, str):
            names.add(step)

    if not isinstance(raw, list):
        return names
    for item in raw:
        if isinstance(item, list):
            if item:
                first_step(item[0])
        else:
            first_step(item)
    return names


def build_managed_inventory(state: Any, *, max_entries: int = MAX_ENTRIES) -> dict[str, Any]:
    """Return ``{"complete", "truncated", "resources": [{"address", "type", "id", "arn"}]}`` for a state document.

    ``id`` and ``arn`` are strings of at most 512 characters, or ``None`` when the instance has none, the state marks
    it sensitive, or it is longer than that. ``complete`` is false when the state could not be read in full: an
    unexpected shape, a malformed resource or instance, or an ``id``/``arn`` that was present but withheld. A consumer
    must not infer "unmanaged" from an incomplete inventory. ``truncated`` is true when more than ``max_entries``
    instances exist; only the first ``max_entries`` are returned.
    """
    result: dict[str, Any] = {"complete": True, "truncated": False, "resources": []}
    resources = state.get("resources") if isinstance(state, dict) else None
    if not isinstance(resources, list):
        result["complete"] = False
        return result
    out: list[dict[str, Any]] = result["resources"]
    for resource in resources:
        if not isinstance(resource, dict):
            result["complete"] = False
            continue
        if resource.get("mode") != "managed":
            continue
        rtype, name, module = resource.get("type"), resource.get("name"), resource.get("module")
        instances = resource.get("instances")
        if (not isinstance(rtype, str) or not isinstance(name, str) or not rtype or not name
                or (module is not None and not isinstance(module, str)) or not isinstance(instances, list)):
            result["complete"] = False
            continue
        base = (f"{module}." if module else "") + f"{rtype}.{name}"
        for instance in instances:
            if not isinstance(instance, dict) or not isinstance(instance.get("attributes", {}), dict):
                result["complete"] = False
                continue
            if len(out) >= max_entries:
                result["truncated"] = True
                return result
            attributes = instance.get("attributes") or {}
            sensitive = _sensitive_top_level(instance.get("sensitive_attributes"))
            entry: dict[str, Any] = {"address": base, "type": rtype, "id": None, "arn": None}
            if "index_key" in instance and instance["index_key"] is not None and not isinstance(instance["index_key"], bool):
                entry["address"] = base + _address_key(instance["index_key"])
            for attribute in _ATTRIBUTES:
                value = attributes.get(attribute)
                if not isinstance(value, str) or not value:
                    continue
                if attribute in sensitive or len(value) > MAX_VALUE_CHARS:
                    result["complete"] = False
                    continue
                entry[attribute] = value
            out.append(entry)
    return result
