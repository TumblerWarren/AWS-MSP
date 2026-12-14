"""AWS SAM templates use CloudFormation's Serverless transform without SAM build/deploy."""
from __future__ import annotations

import copy
import re
import shlex
import tomllib
from pathlib import PurePosixPath

from ._cfn_inputs import match, read_file, safe_path, transforms
from .base import BoundUnit, DetectedUnit
from .cloudformation import CloudFormationAdapter


def _config(text, env):
    document = tomllib.loads(text)
    selected = document.get(env, {})
    if not isinstance(selected, dict):
        raise ValueError("Invalid SAM config environment")
    values = {}
    for key in ("global", "deploy"):
        command = selected.get(key, {})
        if not isinstance(command, dict) or not isinstance(command.get("parameters", {}), dict):
            raise ValueError("Invalid SAM configuration parameters")
        values.update(command.get("parameters", {}))
    return values


class SamAdapter(CloudFormationAdapter):
    engine = "sam"
    _extra_fields = CloudFormationAdapter._extra_fields | {"config_env", "samconfig_path"}

    def _detect_template(self, template):
        return "AWS::Serverless-2016-10-31" in transforms(template)

    def detect(self, repo_tree):
        """One unit per samconfig.toml environment, so dev and prod stacks onboard separately."""
        out = []
        for unit in super().detect(repo_tree):
            config_path = unit.prefill.get("samconfig_path")
            try:
                document = tomllib.loads(repo_tree.read_text(config_path)) if config_path else {}
            except (ValueError, OSError):
                document = {}
            envs = sorted(k for k, v in document.items() if isinstance(v, dict))
            if not envs:
                out.append(unit)
                continue
            template_path = unit.prefill["template_path"]
            for env in envs:
                try:
                    config = _config(repo_tree.read_text(config_path), env)
                except ValueError:
                    continue
                prefill = {"template_path": template_path, "samconfig_path": config_path, "config_env": env}
                for key in ("stack_name", "region"):
                    if isinstance(config.get(key), str):
                        prefill[key] = config[key]
                out.append(DetectedUnit(self.engine, unit.path, env, unit.evidence_files, prefill))
        return out

    def _detected_unit(self, tree, path, template):
        base = super()._detected_unit(tree, path, template)
        config_path = str(PurePosixPath(path).with_name("samconfig.toml"))
        if config_path not in tree.files:
            return base
        config = _config(tree.read_text(config_path), "default")
        prefill = {**base.prefill, "samconfig_path": config_path, "config_env": "default"}
        for key in ("stack_name", "region"):
            if isinstance(config.get(key), str):
                prefill[key] = config[key]
        return DetectedUnit(self.engine, base.path, prefill.get("stack_name", base.suggested_workspace),
                            (*base.evidence_files, config_path), prefill)

    def _validate_config(self, cfg, path):
        super()._validate_config(cfg, path)
        cfg["config_env"] = match(cfg.get("config_env", "default"), r"[A-Za-z0-9_-]+", "config_env")
        if cfg.get("samconfig_path") is not None:
            config_path = safe_path(cfg["samconfig_path"])
            if str(PurePosixPath(config_path).parent) != path:
                raise ValueError("SAM config must be directly inside the target path")
        if "CAPABILITY_AUTO_EXPAND" not in cfg["capabilities"]:
            cfg["capabilities"].append("CAPABILITY_AUTO_EXPAND")

    def _input_files(self, unit):
        paths = super()._input_files(unit)
        if unit.engine_config.get("samconfig_path"):
            paths.add(unit.engine_config["samconfig_path"])
        return paths

    def _validate_sam_config(self, unit, values):
        if isinstance(unit, BoundUnit):
            for key, expected in (
                ("stack_name", unit.identity.workspace), ("region", unit.identity.region),
                ("role_arn", unit.engine_config.get("stack_role_arn")),
                ("template_file", PurePosixPath(unit.engine_config["template_path"]).name),
            ):
                if key in values and values[key] != expected:
                    raise ValueError(f"SAM config {key} differs from the approved binding")
            caps = values.get("capabilities", "")
            if not isinstance(caps, str) or set(caps.split()) - set(unit.engine_config["capabilities"]):
                raise ValueError("SAM config capabilities exceed the approved binding")

    def _compatibility_issues(self, unit, tree):
        issues, kinds = super()._compatibility_issues(unit, tree)
        cfg = unit.engine_config if isinstance(unit, BoundUnit) else unit.prefill
        if cfg.get("samconfig_path"):
            values = _config(tree.read_text(cfg["samconfig_path"]), cfg.get("config_env", "default"))
            self._validate_sam_config(unit, values)
        return issues, kinds

    def _template_warnings(self, unit, template):
        notices = super()._template_warnings(unit, template)
        if not self._detect_template(template):
            notices.append("The bound SAM template does not declare the AWS Serverless transform.")
        return notices

    def _normalize_sam_template(self, template):
        normalized = copy.deepcopy(template)
        for logical_id, resource in (normalized.get("Resources") or {}).items():
            if not isinstance(resource, dict):
                continue
            metadata = resource.get("Metadata")
            if isinstance(metadata, dict) and "SamResourceId" in metadata and metadata["SamResourceId"] == logical_id:
                metadata.pop("SamResourceId")
                if not metadata:
                    resource.pop("Metadata", None)
        return normalized

    def _templates_match(self, expected, deployed):
        return self._normalize_sam_template(expected) == self._normalize_sam_template(deployed)

    def _parameters(self, unit, ctx):
        overrides = super()._parameters(unit, ctx)
        cfg = unit.engine_config
        if not cfg.get("samconfig_path"):
            return overrides
        values = _config(read_file(ctx.repo_dir, cfg["samconfig_path"]), cfg["config_env"])
        self._validate_sam_config(unit, values)
        raw = values.get("parameter_overrides", "")
        if not isinstance(raw, str):
            raise ValueError("SAM parameter_overrides must be a string")
        for item in shlex.split(raw):
            match_result = re.fullmatch(r"(?:ParameterKey=)?([A-Za-z0-9]+)(?:,ParameterValue)?=(.*)", item, re.DOTALL)
            if not match_result:
                raise ValueError("Unsupported SAM parameter override")
            key, value = match_result.groups()
            if key in overrides:
                raise ValueError("Duplicate SAM parameter override")
            overrides[key] = value
        return overrides
