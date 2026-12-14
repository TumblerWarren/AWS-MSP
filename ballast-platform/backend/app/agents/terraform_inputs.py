"""Source-only provenance for Terraform adoption. No Terraform execution or state access."""

from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath

import hcl2
from lark import Tree
from lark.exceptions import LarkError
from ballast_policy.adoption import MISSING, evidence_equivalent
from ballast_policy.redact import SENSITIVE_KEY_RE


def parse_body(content: bytes) -> Tree:
    # python-hcl2's reconstruction grammar does not accept CRLF. Replacing
    # CR with whitespace keeps every source offset aligned with the checkout.
    return hcl2.parses(content.decode("utf-8-sig").replace("\r\n", " \n")).children[0]


def _nodes(node: Tree) -> list[Tree]:
    return [child for child in node.children if isinstance(child, Tree)]


def _name(node: Tree) -> str:
    if node.data == "identifier":
        return str(node.children[0])
    if node.data == "string" and all(
        not _nodes(part) for part in _nodes(node)
    ):
        return "".join(str(token) for part in _nodes(node) for token in part.children)
    return ""


def _attributes(body: Tree) -> dict[str, Tree]:
    return {_name(_nodes(node)[0]): node for node in _nodes(body) if node.data == "attribute"}


def _blocks(body: Tree):
    for node in _nodes(body):
        if node.data == "block":
            *labels, inner = _nodes(node)
            yield tuple(map(_name, labels)), node, inner


def _expr(node: Tree) -> Tree:
    while node.data in ("attribute", "expr_term", "index", "object_elem_key", "object_elem"):
        node = _nodes(node)[-1]
    return node


def _traversal(node: Tree, instance: str | int | None = None) -> tuple:
    node = _expr(node)
    if node.data == "identifier":
        return (_name(node),)
    if node.data in ("get_attr_expr_term", "index_expr_term"):
        left, right = _nodes(node)
        prefix = _traversal(left, instance)
        if not prefix:
            return ()
        if right.data == "get_attr":
            return (*prefix, _name(_nodes(right)[0]))
        key = _index_key(right, instance)
        return (*prefix, key) if key is not None else ()
    if node.data == "function_call":
        name, *args = _nodes(node)
        if _name(name) == "lookup" and args:
            arguments = _nodes(args[0])
            if len(arguments) in (2, 3):
                prefix = _traversal(arguments[0], instance)
                index = _index_key(arguments[1], instance)
                if prefix and index is not None:
                    return (*prefix, index)
    return ()


def _index_key(node: Tree, instance: str | int | None):
    key = _expr(node)
    if key.data == "string" and _name(key):
        return _name(key)
    if key.data == "int_lit":
        return int(key.children[0])
    selector = ("each", "key") if isinstance(instance, str) else ("count", "index")
    return instance if instance is not None and _traversal(key) == selector else None


def _members(node: Tree) -> dict[str | int, Tree]:
    if node.data == "object":
        return {_name(_nodes(child)[0].children[0]): _nodes(child)[-1]
                for child in _nodes(node) if child.data == "object_elem"}
    if node.data == "tuple":
        return dict(enumerate(child for child in _nodes(node) if child.data == "expr_term"))
    return {}


def _literal(node: Tree, source: str):
    node = _expr(node)
    if node.data in ("tuple", "object"):
        members = _members(node)
        result = {key: _literal(child, source) for key, child in members.items()}
        if MISSING in result.values():
            return MISSING
        return list(result.values()) if node.data == "tuple" else result
    if node.data == "string" and any(_nodes(part) for part in _nodes(node)):
        return MISSING
    if node.data in ("int_lit", "float_lit", "string") or _name(node) in ("true", "false", "null"):
        try:
            return json.loads(source[node.meta.start_pos:node.meta.end_pos])
        except ValueError:
            pass
    return MISSING


def local_module(directory: str, source: str) -> str | None:
    if not source.startswith(("./", "../")) or "\\" in source:
        return None
    path = posixpath.normpath(posixpath.join(directory, source))
    return path if path != ".." and not path.startswith("../") else None


def variable_paths(root: str, bound: tuple[str, ...], names) -> list[str]:
    """Automatic Terraform inputs precede explicit -var-file arguments."""
    root = PurePosixPath(root)
    names = set(names)
    auto = sorted(name for name in names if PurePosixPath(name).parent == root
                  and name.endswith((".auto.tfvars", ".auto.tfvars.json")))
    return [str(root / name) for name in ("terraform.tfvars", "terraform.tfvars.json")
            if str(root / name) in names] + auto + [str(root / name) for name in bound]


@dataclass(frozen=True)
class _Site:
    file: str
    node: Tree
    label: str
    kind: str

    def record(self) -> dict:
        meta = self.node.meta
        is_json = self.file.endswith(".json")
        pointer = None
        if is_json:
            # tfvars JSON has no HCL coordinates. Preserve an exact RFC 6901
            # location, including dots, slashes and tildes inside map keys.
            head, _, tail = self.label.partition("[")
            keys = [head, *(json.loads(key) for key in re.findall(r'\[((?:"(?:[^"\\]|\\.)*"|\d+))\]', "[" + tail))]
            pointer = "/" + "/".join(str(key).replace("~", "~0").replace("/", "~1") for key in keys)
        return {"file": self.file, "label": self.label, "kind": self.kind,
                "json_pointer": pointer,
                "start_offset": None if is_json else meta.start_pos,
                "end_offset": None if is_json else meta.end_pos,
                "line": None if self.file.endswith(".json") else meta.line,
                "column": None if self.file.endswith(".json") else meta.column,
                "end_line": None if self.file.endswith(".json") else meta.end_line,
                "end_column": None if self.file.endswith(".json") else meta.end_column}


@dataclass(frozen=True)
class _Frame:
    directory: str
    instance: str | int | None = None
    caller: _Site | None = None
    arguments: Tree | None = None


@dataclass
class _Trace:
    sites: list[_Site]
    shared: set[str]
    value: object = MISSING
    keyed: bool = False
    caller_override: _Site | None = None


_ADDRESS_PART = re.compile(r'([\w-]+)(?:\[("(?:[^"\\]|\\.)*"|\d+)\])?')


class InputResolver:
    def __init__(
        self, files: dict[str, bytes], root: str, inputs: list[str],
        runtime_names: frozenset[str] = frozenset(),
    ):
        self.root = str(PurePosixPath(root))
        self.runtime_names = set(runtime_names)
        self.sources = {}
        self.blocks = defaultdict(dict)
        self.locals = defaultdict(dict)
        self.references = defaultdict(list)
        self.callers = defaultdict(list)
        self.inputs = {}
        for name, content in sorted(files.items()):
            if not name.endswith((".tf", ".tofu", ".tfvars", ".tfvars.json")):
                continue
            try:
                source = content.decode("utf-8-sig")
                if name.endswith(".json"):
                    # JSON keys locate assignments exactly. Synthetic HCL coordinates are omitted.
                    source = "\n".join(f'{key} = {json.dumps(value)}'
                                       for key, value in json.loads(source).items())
                body = parse_body(source.encode())
            except (ValueError, LarkError, AttributeError):
                continue
            self.sources[name] = source
            if name in inputs:
                self.inputs[name] = _attributes(body)
                continue
            if not name.endswith((".tf", ".tofu")):
                continue
            directory = str(PurePosixPath(name).parent)
            for labels, node, inner in _blocks(body):
                if not labels:
                    continue
                label = ".".join(labels)
                site = _Site(name, node, label, labels[0])
                # Treat duplicate declarations as ambiguous, including override files.
                self.blocks[directory][labels] = None if labels in self.blocks[directory] else (site, inner)
                if labels == ("locals",):
                    for key, attr in _attributes(inner).items():
                        local = self.locals[directory]
                        local[key] = None if key in local else _Site(name, attr, f"local.{key}", "local")
                if labels[0] == "module" and (target := self.module_dir(name, inner)):
                    self.callers[target].append(f"{name} ({label})")
                if directory == self.root and labels in (("provider", "aws"), ("provider", "awscc")):
                    region = _attributes(inner).get("region")
                    ref = _traversal(region) if region is not None else ()
                    if len(ref) == 2 and ref[0] == "var":
                        self.runtime_names.add(ref[1])
                for ref in inner.find_data("get_attr_expr_term"):
                    path = _traversal(ref)
                    if len(path) == 2 and path[0] in ("var", "local"):
                        self.references[(directory, *path)].append(f"{name}:{ref.meta.line} ({label})")
        self.input_order = inputs

    def sensitive_inputs(self, secret_names: frozenset[str]) -> set[str]:
        sensitive = set(secret_names)
        for labels, block in self.blocks[self.root].items():
            if labels[0] == "variable" and (not block or self._sensitive_variable(block)):
                sensitive.add(labels[1])
        return {name for name, fields in self.inputs.items() if sensitive.intersection(fields)}

    def sensitive_defaults(self, secret_names: frozenset[str] = frozenset()) -> set[str]:
        return {block[0].file for variables in self.blocks.values() for labels, block in variables.items()
                if labels[0] == "variable" and block and "default" in _attributes(block[1])
                and (self._sensitive_variable(block) or labels[1] in secret_names
                     or SENSITIVE_KEY_RE.search(labels[1]))}

    def _sensitive_variable(self, block) -> bool:
        attributes = _attributes(block[1])
        return any(flag in attributes and _literal(attributes[flag], self.sources[block[0].file]) is not False
                   for flag in ("sensitive", "ephemeral"))

    def module_dir(self, file: str, body: Tree) -> str | None:
        source = _attributes(body).get("source")
        value = _literal(source, self.sources[file]) if source else MISSING
        return local_module(str(PurePosixPath(file).parent), value) if isinstance(value, str) else None

    def _address(self, address: str):
        parts = []
        offset = 0
        while match := _ADDRESS_PART.match(address, offset):
            name, key = match.groups()
            parts.append((name, json.loads(key) if key is not None else None))
            offset = match.end()
            if offset == len(address):
                break
            if address[offset] != ".":
                return None
            offset += 1
        if offset != len(address):
            return None
        frames = [_Frame(self.root)]
        while len(parts) > 2 and parts[0] == ("module", None):
            name, instance = parts[1]
            block = self.blocks[frames[-1].directory].get(("module", name))
            if not block or not (directory := self.module_dir(block[0].file, block[1])):
                return None
            frames.append(_Frame(directory, instance, *block))
            parts = parts[2:]
        if len(parts) != 2 or parts[0][1] is not None:
            return None
        block = self.blocks[frames[-1].directory].get(("resource", parts[0][0], parts[1][0]))
        return (frames, parts[1][1], *block) if block else None

    def _variable(self, frames, level, key):
        frame = frames[level]
        if level:
            arg = _attributes(frame.arguments).get(key)
            if arg is not None:
                return level - 1, _Site(frame.caller.file, arg, f"{frame.caller.label}.{key}", "module_argument")
        else:
            if key in self.runtime_names:
                return level, None
            for file in reversed(self.input_order):
                if file not in self.inputs:
                    return level, None
                if key in self.inputs[file]:
                    return level, _Site(file, self.inputs[file][key], key, "tfvars")
        block = self.blocks[frame.directory].get(("variable", key))
        default = _attributes(block[1]).get("default") if block else None
        return level, _Site(block[0].file, default, f"var.{key}.default", "variable_default") if default else None

    def _trace(self, site, path, frames, instance):
        trace = _Trace([], set())
        level = len(frames) - 1
        active_instance = instance
        while site is not None:
            node = _expr(site.node)
            while path and path[0] in (members := _members(node)):
                label = f"{site.label}[{json.dumps(path[0])}]"
                node = _expr(members[path[0]])
                site = _Site(site.file, node, label, site.kind)
                path = path[1:]
            if any(old.file == site.file and old.node is site.node for old in trace.sites):
                break
            trace.sites.append(site)
            ref = _traversal(node, active_instance)
            if len(ref) < 2 or ref[0] not in ("var", "local"):
                if not path:
                    trace.value = _literal(node, self.sources[site.file])
                break
            if active_instance is not None and not _traversal(node):
                trace.keyed = True
            namespace, key, *suffix = ref
            path = (*suffix, *path)
            locations = self.references[(frames[level].directory, namespace, key)]
            if len(locations) > 1:
                trace.shared.update(locations)
            if namespace == "var":
                new_level, site = self._variable(frames, level, key)
                if level and (declaration := self.blocks[frames[level].directory].get(("variable", key))):
                    variable = declaration[0]
                    if new_level != level:
                        trace.sites.append(variable)
                    if level == 1 and not trace.shared:
                        caller = frames[level].caller
                        trace.caller_override = site if new_level != level else _Site(
                            caller.file, caller.node, f"{caller.label}.{key}", "set_module_argument",
                        )
                if new_level != level:
                    active_instance = frames[level].instance
                    level = new_level
            else:
                site = self.locals[frames[level].directory].get(key)
        return trace

    def resolved_value(self, item: dict):
        """Return a known literal for one exact path, or MISSING when CI must evaluate it."""
        if not item["path"] or not (located := self._address(item["address"])):
            return MISSING
        frames, instance, resource, body = located
        sites = self._resource_site(resource.file, resource.label, body, tuple(item["path"]),
                                    item["intended"], item["live"])
        if len(sites) == 1:
            site, suffix = sites[0]
            return self._trace(site, suffix, frames, instance).value
        return MISSING

    def _resource_site(self, file, label, body, path, intended, live):
        """Match configured blocks by reviewed before-values; provider sets may reorder."""
        attrs = _attributes(body)
        if path[0] == "tags_all" and "tags_all" not in attrs:
            path = ("tags", *path[1:])
        if path[0] in attrs:
            attr = attrs[path[0]]
            return [(_Site(file, attr, f"{label}.{path[0]}", "resource_attribute"), path[1:])]
        blocks = [(node, inner) for labels, node, inner in _blocks(body) if labels == (path[0],)]
        if not blocks:
            return []
        chosen = []
        for index, (node, inner) in enumerate(blocks):
            values = {key: value for key, attr in _attributes(inner).items()
                      if (value := _literal(attr, self.sources[file])) is not MISSING}
            if len(path) > 1 and str(path[1]).isdigit():
                # Indexed paths identify a list position. Set evidence is normally collection-level.
                if index == int(path[1]):
                    if len(path) > 2:
                        return self._resource_site(file, f"{label}.{path[0]}[{index}]", inner,
                                                   path[2:], intended, live)
                    chosen.append((_Site(file, node, f"{label}.{path[0]}[{index}]", "nested_block"), ()))
                continue
            if len(path) == 1 and isinstance(intended, list) and isinstance(live, list):
                matches = [item for item in intended if isinstance(item, dict) and values and
                           all(key in item and evidence_equivalent(value, item[key], (*path, key))
                               for key, value in values.items())]
                if len(matches) != 1:
                    continue
                old = matches[0]
                if any(evidence_equivalent(old, item, path) for item in live):
                    continue
                chosen.append((_Site(file, node, f"{label}.{path[0]}[{index}]", "nested_block"), ()))
        return chosen

    def plan(self, approvals: list[dict]) -> list[dict]:
        result = []
        for item in approvals:
            address, path = item["address"], tuple(item["path"])
            row = {"address": address, "path": list(path), "strategy": "unresolved",
                   "resolution": "unresolved",
                   "reason": "No matching declaration in the parsed local module closure.",
                   "trace": [], "edits": [], "shared_effects": []}
            result.append(row)
            if not path or not (located := self._address(address)):
                continue
            frames, instance, resource, body = located
            sites = self._resource_site(resource.file, resource.label, body, path, item["intended"], item["live"])
            shared_modules = {caller for frame in frames[1:] for caller in self.callers[frame.directory]
                              if caller != f"{frame.caller.file} ({frame.caller.label})"}
            edits = []
            module_indexed = any(frame.instance is not None for frame in frames[1:])
            caller_overrides = []
            for site, suffix in sites:
                trace = self._trace(site, suffix, frames, instance)
                row["resolution"] = "literal" if trace.value is not MISSING else "computed_or_unresolvable"
                row["trace"].extend(entry.record() for entry in trace.sites)
                row["shared_effects"].extend(sorted(trace.shared))
                end = trace.sites[-1]
                if trace.value is not MISSING and not trace.shared and not module_indexed and (instance is None or trace.keyed) and (
                    end.kind == "tfvars" or str(PurePosixPath(end.file).parent) == self.root
                ):
                    edits.append(end)
                if trace.caller_override:
                    caller_overrides.append(trace.caller_override)
            row["shared_effects"].extend(sorted(shared_modules))
            indexed = instance is not None or module_indexed
            if edits and len(edits) == len(sites):
                row.update(strategy="edit_input", reason="Edit the effective configured value.",
                           edits=[edit.record() for edit in edits])
                if any(edit.kind == "variable_default" for edit in edits):
                    row["shared_effects"].append("Other bindings without an override may inherit this default.")
            elif caller_overrides and len(caller_overrides) == len(sites) and not indexed:
                row.update(strategy="caller_override",
                           reason="Set the existing module input at the bound caller and preserve other consumers.",
                           edits=[edit.record() for edit in caller_overrides])
            elif len(frames) > 1:
                edits = [site for site, _ in sites] or [resource]
                declaration = resource
                for frame in reversed(frames[1:]):
                    edits.extend((_Site(declaration.file, declaration.node,
                                        "Declare a scoped input", "new_variable"), frame.caller))
                    declaration = frame.caller
                reason = "Expose a narrowly scoped module input and set it at the bound caller. Preserve existing callers' behavior."
                if indexed:
                    reason += " Guard the override by each selected module/resource instance key and preserve fallback behavior."
                row.update(strategy="module_input", reason=reason,
                           edits=[edit.record() for edit in edits])
            else:
                edits = [site for site, _ in sites] or [resource]
                strategy = "instance_override" if indexed else "nested_blocks" if sites and sites[0][0].kind == "nested_block" else "consumer_override"
                reason = {
                    "instance_override": "Keep the existing expression as fallback; override only the selected each.key or count.index.",
                    "nested_blocks": "Change the matched block elements only; preserve sibling blocks.",
                    "consumer_override": "Input is omitted, computed or ambiguous; scope any explicit override to this consumer and verify in CI.",
                }[strategy]
                row.update(strategy=strategy, reason=reason, edits=[edit.record() for edit in edits])
            if indexed:
                row["shared_effects"].append("A declaration-wide edit can affect sibling instances.")
            row["shared_effects"] = sorted(set(row["shared_effects"]))
        return result
