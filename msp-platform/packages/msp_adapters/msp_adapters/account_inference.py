"""Static account proposals. Repository role ARNs supply identity, never credentials."""
from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

import hcl2

from .base import RepoTree
from .ci_inference import AWS_ROLE, Hint

ACCOUNT = re.compile(r"[0-9]{12}")


def merge_hints(hints: list[Hint]) -> Hint | None:
    hints = list(hints)
    if not hints:
        return None
    values = {hint.value for hint in hints}
    return Hint(next(iter(values)) if len(values) == 1 else None,
                ", ".join(dict.fromkeys(hint.source for hint in hints)),
                tuple(dict.fromkeys(ref for hint in hints for ref in hint.references)))


def _blocks(value):
    if isinstance(value, dict):
        return [value]
    return [block for block in value if isinstance(block, dict)] if isinstance(value, list) else []


def _providers(doc):
    for block in _blocks(doc.get("provider")):
        for name, configs in block.items():
            if name in {"aws", "awscc"}:
                for config in _blocks(configs):
                    yield name, config


def infer_accounts(tree: RepoTree, root: str, fields: dict[str, Hint]) -> dict[str, Hint]:
    """Resolve only literal values and simple var references, scoped to this environment."""
    docs = []
    variables = {}
    selected = fields.get("var_files")
    selected_files = selected.value if selected and isinstance(selected.value, list) else []
    for path in sorted(tree.files):
        parent = str(PurePosixPath(path).parent)
        if parent != root:
            continue
        name = PurePosixPath(path).name
        try:
            raw = tree.read_text(path)
            if name.endswith((".tf", ".tf.json", ".tofu", ".tofu.json")):
                doc = json.loads(raw) if name.endswith(".json") else hcl2.loads(raw)
                docs.append((path, doc))
                for block in _blocks(doc.get("variable")):
                    for key, config in block.items():
                        if "default" in config:
                            variables.setdefault(key, []).append(Hint(str(config["default"]), f"variable default ({path})"))
            elif name in selected_files or name in {"terraform.tfvars", "terraform.tfvars.json"} or ".auto.tfvars" in name:
                doc = json.loads(raw) if name.endswith(".json") else hcl2.loads(raw)
                for key, value in doc.items():
                    variables.setdefault(key, []).append(Hint(str(value), f"tfvars value ({path})"))
        except Exception:
            continue

    def resolve(value, source):
        match = re.fullmatch(r"\$\{var\.([\w-]+)\}", str(value))
        if match:
            return merge_hints(variables.get(match[1], [])) or Hint(None, source)
        # Resolve simple interpolation inside an ARN as well.
        text = str(value)
        refs = re.findall(r"\$\{var\.([\w-]+)\}", text)
        for ref in refs:
            hint = merge_hints(variables.get(ref, []))
            if not hint or hint.needs_input:
                return Hint(None, source)
            text = text.replace("${var." + ref + "}", hint.value)
        return Hint(text if "${" not in text else None, source)

    def account(value, source):
        hint = resolve(value, source)
        if hint.value is None:
            return hint
        role = AWS_ROLE.fullmatch(hint.value)
        return Hint(role[1] if role else hint.value, hint.source) if role or ACCOUNT.fullmatch(hint.value) else None

    target = []
    ci = fields.get("ci_role_arn")
    if ci:
        hint = account(ci.value, f"CI role ARN ({ci.source})") if ci.value else Hint(None, f"CI role ARN ({ci.source})", ci.references)
        if hint:
            target.append(hint)
    for name, hints in variables.items():
        if name in {"account_id", "aws_account_id", "target_account_id", "deployment_account_id"}:
            target.extend(hint for value in hints if (hint := account(value.value, value.source)))
    providers = {}
    assumed: dict[str, Hint] = {}
    inherited = set()
    for path, doc in docs:
        for name, config in _providers(doc):
            alias = config.get("alias")
            if alias and (not isinstance(alias, str) or "${" in alias):
                continue
            key = name + ("." + alias if alias else "")
            hints = []
            for role in _blocks(config.get("assume_role")):
                if "role_arn" in role:
                    found = resolve(role["role_arn"], f"provider assume_role ARN ({path})")
                    if found.value and AWS_ROLE.fullmatch(found.value):
                        assumed.setdefault(key, found)
                if "role_arn" in role and (hint := account(role["role_arn"], f"provider assume_role ARN ({path})")):
                    hints.append(hint)
            allowed = config.get("allowed_account_ids", [])
            if not isinstance(allowed, list):
                allowed = [allowed]
            hints.extend(hint for value in allowed if (hint := account(value, f"provider allowed_account_ids ({path})")))
            hint = merge_hints(hints)
            if not hints:
                inherited.add(key)
            providers.setdefault(key, []).append(hint or Hint(None, path))
            if hint and not alias:
                target.append(hint)
    result = {}
    if assumed:
        # Roles the repository's own providers assume. They are suggestions for the apply roles, never bindings.
        result["provider_apply_roles"] = Hint({key: hint.value for key, hint in sorted(assumed.items())},
                                              ", ".join(dict.fromkeys(hint.source for hint in assumed.values())))
    provider_values = {key: merge_hints(hints) for key, hints in providers.items()}
    if not target:
        target = [hint for key, hint in provider_values.items() if key not in inherited]
    if target:
        result["account_id"] = merge_hints(target)
    primary = result.get("account_id")
    if primary:
        for key in inherited:
            provider_values[key] = Hint(primary.value, provider_values[key].source)
    accounts = {hint.value for hint in provider_values.values() if hint.value}
    if primary and primary.value:
        accounts.add(primary.value)
    if len(accounts) > 1:
        # Unresolved providers remain visible for engineer input.
        result["provider_roles"] = Hint({key: {"account_id": hint.value or ""} for key, hint in provider_values.items()},
                                         ", ".join(dict.fromkeys(h.source for h in provider_values.values())),
                                         incomplete=any(h.needs_input for h in provider_values.values()))
    bucket = fields.get("state_bucket")
    state_hints = [fields["state_account_id"]] if "state_account_id" in fields else []
    explicit_state = bool(state_hints)
    if bucket and bucket.value:
        state_hints.extend(Hint(value, f"account in bucket name ({bucket.source})")
                           for value in re.findall(r"(?<![0-9])[0-9]{12}(?![0-9])", bucket.value))
    if state_hints:
        hint = merge_hints(state_hints)
        if not explicit_state and (not primary or hint.value != primary.value):
            hint = Hint(hint.value, hint.source, hint.references, incomplete=True)
        result["state_account_id"] = hint
    return result
