"""Dedicated patch tasks: Adopt an unmanaged resource into IaC, and codify state that is ahead of code.

Both tasks have one narrow outcome. An Adopt patch adds one resource block and one import block. A codify-state patch
adds one resource block. This module holds the pure parts: address validation, the live snapshot handed to the
patcher, and the static check that rejects any other change before a PR exists.

The Adopt cleanup is deterministic code, never the patcher: once the adopted resource is in state, it deletes the one
import block that Adopt left behind (``plan_import_removal``) and the same static check holds that edit to its task.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ballast_policy.gate import TASK_ADOPT, TASK_ADOPT_CLEANUP, TASK_CODIFY_STATE
from ballast_policy.static_check import _parse_tf_ast

TASK_KINDS = (TASK_ADOPT, TASK_CODIFY_STATE, TASK_ADOPT_CLEANUP)
HCL_ENGINES = frozenset({"terraform", "opentofu"})
SNAPSHOT_LIMIT = 30_000

_ROOT_ADDRESS = re.compile(r"^([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_-]*)$")
_SECRET_FRAGMENTS = ("password", "secret", "token", "keymaterial", "privatekey")
_MASKED_MAPS = frozenset({"variables", "environmentvariables"})  # Lambda-style maps hold secrets under any name
_TRACKED = ("resource", "data", "module", "import", "moved", "removed", "output")
_BLOCKED_ADDITIONS = ("output", "moved", "removed")


def split_root_address(address: str) -> tuple[str, str] | None:
    """``(type, name)`` of a root-module resource address with no index, or None."""
    match = _ROOT_ADDRESS.fullmatch(address or "")
    return (match.group(1), match.group(2)) if match else None


def looks_secret(key: Any) -> bool:
    squashed = re.sub(r"[^a-z0-9]", "", str(key).lower())
    return any(fragment in squashed for fragment in _SECRET_FRAGMENTS)


def scrub_snapshot(value: Any) -> Any:
    """Drop keys that look secret. Values of Lambda-style variable maps are masked, their names kept."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if looks_secret(key):
                continue
            squashed = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if squashed in _MASKED_MAPS and isinstance(item, Mapping):
                out[key] = {name: "(omitted)" for name in item}
            else:
                out[key] = scrub_snapshot(item)
        return out
    if isinstance(value, list):
        return [scrub_snapshot(item) for item in value]
    return value


def live_snapshot(session: Any, region: str, cfn_type: str, identifier: str) -> dict[str, Any]:
    """The live properties of one resource from Cloud Control, with secret-looking keys removed."""
    client = session.client("cloudcontrol", region_name=region)
    description = client.get_resource(TypeName=cfn_type, Identifier=identifier)["ResourceDescription"]
    properties = description.get("Properties") or "{}"
    document = json.loads(properties) if isinstance(properties, str) else properties
    if not isinstance(document, dict):
        raise ValueError("Cloud Control returned no property document.")
    snapshot = scrub_snapshot(document)
    if len(json.dumps(snapshot, default=str)) > SNAPSHOT_LIMIT:
        raise ValueError("The live configuration is too large to hand to the patcher.")
    return snapshot


def state_values(finding: Any) -> dict[str, Any]:
    """The redacted values state holds for a state-ahead resource, from the finding's stored plan."""
    try:
        plan = json.loads(finding.redacted_plan_json or "{}")
    except ValueError:
        return {}
    for row in plan.get("resource_changes") or []:
        if row.get("address") == finding.address and list(row.get("actions") or []) == ["delete"]:
            before = row.get("before")
            return {
                "values": scrub_snapshot(before) if isinstance(before, dict) else {},
                "masked_paths": [".".join(str(part) for part in path) for path in row.get("before_sensitive_paths") or []],
            }
    return {}


# ---------------------------------------------------------------------------
# Static check of the agent's patch
# ---------------------------------------------------------------------------


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else ([] if value is None else [value])


def _expr(value: Any) -> str:
    text = str(value).strip()
    return text[2:-1].strip() if text.startswith("${") and text.endswith("}") else text


def _body(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def collect_blocks(files: Mapping[str, str]) -> dict[tuple[str, ...], list[str]]:
    """Every tracked block in the given Terraform files: identity -> its bodies. Raises ValueError when unreadable."""
    found: dict[tuple[str, ...], list[str]] = {}

    def add(identity: tuple[str, ...], body: Any) -> None:
        found.setdefault(identity, []).append(_body(body))

    for rel, content in files.items():
        doc = _parse_tf_ast(content.replace("\r\n", "\n"), rel)  # the HCL parser rejects CRLF
        if doc is None:
            raise ValueError(f"HCL parser is unavailable for {rel}")
        for kind in ("resource", "data"):
            for block in _list(doc.get(kind)):
                for resource_type, named in (block.items() if isinstance(block, dict) else ()):
                    for names in _list(named):
                        for name, body in (names.items() if isinstance(names, dict) else ()):
                            add((kind, resource_type, name), body)
        for kind in ("module", "output"):
            for block in _list(doc.get(kind)):
                for name, body in (block.items() if isinstance(block, dict) else ()):
                    add((kind, name), body)
        for block in _list(doc.get("import")):
            if isinstance(block, dict):
                add(("import", _expr(block.get("to", "")), str(block.get("id", ""))), block)
        for block in _list(doc.get("moved")):
            if isinstance(block, dict):
                add(("moved", _expr(block.get("from", "")), _expr(block.get("to", ""))), block)
        for block in _list(doc.get("removed")):
            if isinstance(block, dict):
                add(("removed", _expr(block.get("from", ""))), block)
    return found


def _label(identity: tuple[str, ...]) -> str:
    if identity[0] in ("resource", "data"):
        return f"{identity[0]} {identity[1]}.{identity[2]}"
    return f"{identity[0]} {' '.join(identity[1:])}"


def task_patch_errors(
    task: Mapping[str, Any], base_files: Mapping[str, str], head_files: Mapping[str, str],
) -> list[str]:
    """Reject a patch that does more than its approved task. Both inputs map changed file paths to their content.

    adopt: exactly one added ``import`` block (``to`` and ``id`` equal to the approval), exactly one added ``resource``
    block at the approved address, no other added resource, module, data, output, moved or removed block.
    codify_state: exactly one added ``resource`` block at the approved address and no other added block of those kinds.
    Either way an existing tracked block may not be changed or removed.
    adopt_cleanup: exactly one removed ``import`` block (``to`` and ``id`` equal to the approval) and nothing else added,
    removed or changed.
    """
    kind, address = task.get("kind"), str(task.get("address") or "")
    parts = split_root_address(address)
    if kind not in TASK_KINDS or parts is None:
        return [f"The {kind or 'patch'} task has no valid root resource address."]
    if kind in (TASK_ADOPT, TASK_ADOPT_CLEANUP) and not str(task.get("import_id") or "").strip():
        return [f"The {kind} task has no import id."]
    try:
        base, head = collect_blocks(base_files), collect_blocks(head_files)
    except ValueError as exc:
        return [f"Patch rejected: {exc}"]

    base_count = Counter({key: len(bodies) for key, bodies in base.items() if key[0] in _TRACKED})
    head_count = Counter({key: len(bodies) for key, bodies in head.items() if key[0] in _TRACKED})
    added = head_count - base_count
    removed = base_count - head_count
    changed = [key for key in head if key in base and key[0] in _TRACKED
               and head_count[key] == base_count[key] and sorted(head[key]) != sorted(base[key])]

    if kind == TASK_ADOPT_CLEANUP:
        want_import = ("import", address, str(task["import_id"]))
        removed_blocks = [key for key, n in removed.items() for _ in range(n)]
        errors = []
        if removed_blocks != [want_import]:
            errors.append(
                f'Expected exactly one removed import block with to = {address} and id = "{task["import_id"]}"; '
                f"found {', '.join(_label(k) for k in removed_blocks) or 'none'}."
            )
        errors += [f"A {kind} patch may not add a {_label(key)} block." for key in sorted(added)]
        errors += [f"A {kind} patch may not change the existing {_label(key)} block." for key in sorted(changed)]
        return list(dict.fromkeys(errors))

    want_resource = ("resource", *parts)
    errors: list[str] = []
    added_resources = [key for key, n in added.items() if key[0] == "resource" for _ in range(n)]
    if added_resources != [want_resource]:
        errors.append(
            f"Expected exactly one added resource block at {address}; "
            f"found {', '.join(_label(k) for k in added_resources) or 'none'}."
        )
    added_imports = [key for key, n in added.items() if key[0] == "import" for _ in range(n)]
    if kind == TASK_ADOPT:
        want_import = ("import", address, str(task["import_id"]))
        if added_imports != [want_import]:
            errors.append(
                f'Expected exactly one added import block with to = {address} and id = "{task["import_id"]}"; '
                f"found {', '.join(_label(k) for k in added_imports) or 'none'}."
            )
    elif added_imports:
        errors.append("Declaring state that already exists takes no import block.")
    for key in sorted(added):
        if key[0] in ("data", "module") or key[0] in _BLOCKED_ADDITIONS:
            errors.append(f"A {kind} patch may not add a {_label(key)} block.")
    for key in sorted(set(changed) | set(removed)):
        errors.append(f"A {kind} patch may not change or remove the existing {_label(key)} block.")
    return list(dict.fromkeys(errors))


_CONFIG_SUFFIXES = (".tf", ".tofu", ".tf.json", ".tofu.json")


def config_snapshot(work_dir: Path) -> dict[str, str]:
    """Content of every Terraform/OpenTofu configuration file in a checkout, keyed by relative POSIX path."""
    found: dict[str, str] = {}
    for current, dirs, names in os.walk(work_dir):
        dirs[:] = [d for d in dirs if d not in (".git", ".terraform")]
        for name in names:
            path = Path(current) / name
            if name.endswith(_CONFIG_SUFFIXES) and path.is_file() and not path.is_symlink():
                found[path.relative_to(work_dir).as_posix()] = path.read_text(encoding="utf-8", errors="replace")
    return found


def snapshot_patch_errors(task: Mapping[str, Any], before: Mapping[str, str], after: Mapping[str, str]) -> list[str]:
    """``task_patch_errors`` over what one patch changed, given snapshots of the checkout before and after it."""
    changed = [rel for rel in sorted(before.keys() | after.keys()) if before.get(rel) != after.get(rel)]
    return task_patch_errors(task, {rel: before.get(rel, "") for rel in changed}, {rel: after.get(rel, "") for rel in changed})

# ---------------------------------------------------------------------------
# Adopt cleanup: delete the import block that Adopt left behind
# ---------------------------------------------------------------------------

_HCL_TEXT_SUFFIXES = (".tf", ".tofu")
_COMMENT = r"(?:[ \t]*(?:#|//)[^\r\n]*)?"
_IMPORT_OPEN = re.compile(rf"[ \t]*import[ \t]*\{{{_COMMENT}")
_BLOCK_CLOSE = re.compile(rf"[ \t]*\}}{_COMMENT}")
_IMPORT_TO = re.compile(rf"[ \t]*to[ \t]*=[ \t]*(?P<to>[^\s#/]+){_COMMENT}")
_IMPORT_ID = re.compile(rf'[ \t]*id[ \t]*=[ \t]*"(?P<id>[^"\\$%\r\n]*)"{_COMMENT}')
_IGNORABLE = re.compile(_COMMENT)


class ImportCleanupError(ValueError):
    """The import block cannot be removed with certainty. The message is the audited reason."""


def _simple_import_blocks(lines: list[str]) -> list[tuple[int, int, str, str]]:
    """``(first line, last line, to, id)`` of every import block that holds only ``to``, ``id``, comments and blanks."""
    found = []
    index = 0
    while index < len(lines):
        if not _IMPORT_OPEN.fullmatch(lines[index].rstrip("\r\n")):
            index += 1
            continue
        end, values = index + 1, {}
        while end < len(lines):
            text = lines[end].rstrip("\r\n")
            if _BLOCK_CLOSE.fullmatch(text):
                break
            for name, pattern in (("to", _IMPORT_TO), ("id", _IMPORT_ID)):
                match = pattern.fullmatch(text)
                if match:
                    values.setdefault(name, []).append(match.group(name))
                    break
            else:
                if not _IGNORABLE.fullmatch(text.strip()):
                    values = None  # any other attribute or nested block: not a block this code writes or removes
                    break
            end += 1
        if values is not None and end < len(lines) and {k: len(v) for k, v in values.items()} == {"to": 1, "id": 1}:
            found.append((index, end, values["to"][0], values["id"][0]))
        index = end + 1 if end > index else index + 1
    return found


def remove_import_block(content: str, address: str, import_id: str) -> str:
    """``content`` without its one ``import { to = <address>  id = "<import_id>" }`` block and nothing else.

    Handles the block as the patcher writes it, in any line ending. Comments inside the block go with it, comments
    around it stay, and one blank line next to the block goes too. Raises ``ImportCleanupError`` unless exactly one block
    matches, so a block in any other shape is left alone.
    """
    lines = content.splitlines(keepends=True)
    blocks = [b for b in _simple_import_blocks(lines) if b[2] == address and b[3] == import_id]
    if len(blocks) != 1:
        raise ImportCleanupError(f"Found {len(blocks)} plain import blocks for {address} in the file, expected 1.")
    first, last, _, _ = blocks[0]
    before, after = lines[:first], lines[last + 1:]
    if after and not after[0].strip():
        after = after[1:]
    if not after:
        while before and not before[-1].strip():
            before.pop()
    return "".join(before + after)


def plan_import_removal(files: Mapping[str, str], address: str, import_id: str) -> tuple[str, str] | None:
    """The edit that removes the approved import from a root module: ``(path, new content)``.

    ``files`` maps every configuration file of the root module to its content. Returns None when no file declares the
    import (already removed). Raises ``ImportCleanupError`` when the import is declared more than once, sits in a JSON
    file or in a shape this code does not write, when the resource block at the address is not there exactly once, or
    when a file cannot be read.
    """
    parts = split_root_address(address)
    if parts is None or not import_id.strip():
        raise ImportCleanupError("The approved import has no valid root resource address or id.")
    try:
        found = {rel: collect_blocks({rel: text}) for rel, text in files.items()}
    except ValueError as exc:
        raise ImportCleanupError(f"The configuration cannot be parsed: {exc}") from exc
    want = ("import", address, import_id)
    holders = [rel for rel, blocks in found.items() for _ in blocks.get(want, [])]
    if not holders:
        return None
    if len(holders) != 1:
        raise ImportCleanupError(f"The import for {address} is declared {len(holders)} times, expected once.")
    resources = sum(len(blocks.get(("resource", *parts), [])) for blocks in found.values())
    if resources != 1:
        raise ImportCleanupError(f"Found {resources} resource blocks for {address}, expected exactly 1.")
    path = holders[0]
    if not path.endswith(_HCL_TEXT_SUFFIXES):
        raise ImportCleanupError(f"The import block is in {path}, which is not an HCL text file.")
    updated = remove_import_block(files[path], address, import_id)
    errors = task_patch_errors(
        {"kind": TASK_ADOPT_CLEANUP, "address": address, "import_id": import_id}, {path: files[path]}, {path: updated})
    if errors:
        raise ImportCleanupError("The edit would change more than the import block: " + "; ".join(errors))
    return path, updated
