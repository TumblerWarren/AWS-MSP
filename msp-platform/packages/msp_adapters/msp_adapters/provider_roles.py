"""MSP-owned provider identities; repository roles are hints, never credentials."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def write_provider_overrides(root: Path, target: dict[str, Any], *, apply: bool = False,
                             scoped: bool = False) -> dict[str, str]:
    roles = target.get("provider_roles") or {}
    if not roles:
        return {}
    # Only ephemeral inputs can change a provider's identity when applying a saved plan.
    from .hcl_base import ephemeral_supported
    if not ephemeral_supported(target):
        raise ValueError("provider_roles requires Terraform >= 1.10 or OpenTofu >= 1.11 (ephemeral provider roles)")
    import hcl2

    def providers(path):
        raw = path.read_text(encoding="utf-8")
        doc = json.loads(raw) if path.name.endswith(".json") else hcl2.loads(raw)
        blocks = doc.get("provider", [])
        if isinstance(blocks, dict):
            blocks = [{name: cfg} for name, values in blocks.items()
                      for cfg in (values if isinstance(values, list) else [values])]
        return blocks

    suffixes = ("*.tf", "*.tf.json", "*.tofu", "*.tofu.json")
    configs = set()
    ambient = {key for key, role in roles.items()
               if role["plan_role_arn"] == target.get("plan_role_arn")
               and role["apply_role_arn"] == target.get("apply_role_arn")}
    for path in sorted(path for suffix in suffixes for path in root.glob(suffix)):
        if path.name.startswith("zzzz_msp_"):
            continue
        blocks = providers(path)
        # The hub's OIDC roles do not trust themselves for another AssumeRole hop.
        # When both phase roles are the runner roles, use its already-selected session.
        # Only the projection is rewritten; the repository and PR diff remain untouched.
        if ambient:
            raw = path.read_text(encoding="utf-8")
            flattened = [(name, cfg) for block in blocks for name, cfg in block.items()]
            if path.name.endswith(".json"):
                doc = json.loads(raw)
                for name, values in doc.get("provider", {}).items():
                    for cfg in values if isinstance(values, list) else [values]:
                        key = name + ("." + cfg["alias"] if cfg.get("alias") else "")
                        if key in ambient:
                            cfg.pop("assume_role", None)
                path.write_text(json.dumps(doc), encoding="utf-8")
            else:
                nodes = [node for node in hcl2.parses(raw).children[0].children
                         if getattr(node, "data", None) == "block"
                         and str(node.children[0].children[0]) == "provider"]
                edits = []
                for node, (name, cfg) in zip(nodes, flattened):
                    key = name + ("." + cfg["alias"] if cfg.get("alias") else "")
                    if key in ambient:
                        for child in node.children[-1].children:
                            if getattr(child, "data", None) in ("block", "attribute") and str(child.children[0].children[0]) == "assume_role":
                                edits.append((child.meta.start_pos, child.meta.end_pos))
                for start, end in sorted(edits, reverse=True):
                    raw = raw[:start] + raw[end:]
                if edits:
                    path.write_text(raw, encoding="utf-8")
        for block in blocks:
            for name, cfg in block.items():
                if name in ("aws", "awscc"):
                    if "assume_role" in cfg and name + ("." + cfg["alias"] if cfg.get("alias") else "") not in ambient:
                        configs.add(name + ("." + cfg["alias"] if cfg.get("alias") else ""))
    # Local and downloaded modules can own credentials. Root overrides cannot override those.
    for path in (path for suffix in suffixes for path in root.rglob(suffix)):
        if path.parent == root or path.name.startswith("zzzz_msp_"):
            continue
        blocks = providers(path)
        if any(name in ("aws", "awscc") and "assume_role" in cfg
               for block in blocks for name, cfg in block.items()):
            raise ValueError(f"Child module owns AWS assume_role ({path.relative_to(root)}). Pass a root provider alias into the module to use provider_roles.")
    if any(":" in key for key in roles):
        raise ValueError("Child-module-owned provider_roles require moving the provider configuration to the root and passing its alias to the module.")
    configs.update(set(roles) - ambient)
    env: dict[str, str] = {}
    blocks = []
    for key in sorted(configs):
        role = roles.get(key) or target
        name, _, alias = key.partition(".")
        variable = "msp_role_" + hashlib.sha256(key.encode()).hexdigest()[:16]
        env[f"TF_VAR_{variable}"] = role["apply_role_arn" if apply else "plan_role_arn"]
        blocks.append(f'variable "{variable}" {{\n type = string\n ephemeral = true\n}}')
        body = [f'alias = {json.dumps(alias)}'] if alias else []
        if role.get("region"):
            body.append(f'region = {json.dumps(role["region"])}')
        policy = '\n policy = var.msp_provider_session_policy' if scoped else ''
        if name == "awscc":
            body.append(f'assume_role = {{ role_arn = var.{variable}{policy}\n}}')
        else:
            body.append(f'assume_role {{ role_arn = var.{variable}{policy}\n}}')
        blocks.append(f'provider "{name}" {{\n' + '\n'.join(body) + '\n}')
    if scoped:
        # Separate from legacy injected variables, whose presence is used by the runner.
        legacy = root / "msp_provider_session.tf"
        if not legacy.exists():
            legacy.write_text('variable "msp_provider_session_policy" {\n type = string\n ephemeral = true\n sensitive = true\n default = null\n}\n', encoding="utf-8")
    path = root / "zzzz_msp_bound_providers_override.tf"
    marker = "# Generated by MSP; not repository configuration.\n"
    if path.exists() and not path.read_text(encoding="utf-8").startswith(marker):
        raise ValueError("Repository collides with MSP generated provider override filename")
    path.write_text(marker + '\n'.join(blocks) + '\n', encoding="utf-8")
    return env
