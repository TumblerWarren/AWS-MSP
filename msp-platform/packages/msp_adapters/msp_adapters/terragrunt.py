"""Terragrunt EngineAdapter (Phase 7), composed over the shared Terraform/OpenTofu HCL adapter.

Design (docs/design/engine-adapters.md section 3.4; operations in docs/terragrunt-operations.md):

1. ``prepare()`` is zero-credential and has three stages.
   a. AST scan of ``terragrunt.hcl`` and its include / read_terragrunt_config closure (``_tg_static``).
   b. ``terragrunt render --format json`` in a ``--network=none`` container, then ``terragrunt run -- init -backend=false``
      to make Terragrunt download ``terraform.source`` and write ``generate`` files. Both run without AWS credentials.
   c. The materialised Terraform directory is copied out (no links, no .git) and handed to the existing
      ``HclPlanAdapter.prepare()``: projection, provider/module allow-lists, assume_role allow-lists, secret_vars,
      backend match, lockfile and module scans. Nothing is trusted from Terragrunt's own output.
2. Credentialed phases never run Terragrunt for plan/apply. ``drift/preview/apply_reviewed/verify`` call the inner adapter
   with the rendered configuration, so the saved plan is bound exactly like Terraform's. Units with ``dependency``
   blocks additionally re-render once with credentials limited to S3 GetObject on ``dependency_state_keys``
   (``--dependency-fetch-output-from-state``: upstream units are never run).
3. ``rendered_config_sha256`` covers the rendered structure, the resolved inputs and every projected file. It is stored in
   ``StateSnapshot.state_digest`` and in the reviewed artifact, and must match again at apply.

Inner-adapter hooks used (no change to ``hcl_base``): ``dependency_state_keys`` map onto ``remote_state_keys`` (exact S3
GetObject in the session policy), ``secret_var_refs`` map onto ``secret_vars``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import posixpath
import re
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Literal

from msp_policy.changeset import ChangeSet, EngineKind, StateSnapshot, UnitIdentity
from msp_policy.compatibility import CompatibilityReport, CompatibilityRule, RuleLocation, build_compatibility_report
from msp_policy.static_check import agent_file_diff

from . import _tg_exec as ex
from . import _tg_static as st
from .base import (
    AdapterCapabilities,
    ApplyResult,
    BoundUnit,
    ConsumerResolution,
    DetectedUnit,
    ExecutionContext,
    OpaqueDependency,
    PreviewResult,
    RepoTree,
    ReviewedArtifact,
    RevisionSpec,
    StaticCheckResult,
    UnregisteredConsumer,
)
from .hcl_base import HclPlanAdapter, bound_unit_to_target, require, tf_root_in
from .runner_credentials import assume_plan_session
from .session_policy import normalize_remote_state_entries
from ._cfn_inputs import partition_for

ARTIFACT_KIND = "tg_unit_tfplan_binary"
MIN_TERRAGRUNT = (0, 88, 0)  # `terragrunt run` + `render` (CLI redesign, https://docs.terragrunt.com/migrate/cli-redesign/)
_ALL_CAPS = ("drift_scan", "update_iac", "restore_aws", "targeted_restore", "attribute_adoption")
_VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SEMVER = re.compile(r"\d+\.\d+\.\d+")
_ENCRYPTION_PINS = ("encryption_kms_key_arn", "encryption_passphrase_secret_ref")
_COMMON_KEYS = frozenset({
    "engine", "repo", "branch", "revision", "root", "root_dir", "path", "environment", "account_id", "region",
    "plan_role_arn", "apply_role_arn", "target_id", "runner", "engine_config",
    "state_region", "state_account_id", "state_role_arn", "state_apply_role_arn",
})
_CONFIG_KEYS = frozenset({
    "underlying_engine", "underlying_version", "terragrunt_version", "state_bucket", "state_key",
    "dependency_state_keys", "allowed_assume_roles", "secret_var_refs", "stack_generated",
    # Provider identity controls shared with the HCL adapters (needed for cross-account/multi-region providers).
    "allowed_regions", "allowed_assume_role_accounts", "provider_variables",
    *_ENCRYPTION_PINS, "state_region", "state_account_id", "state_role_arn", "state_apply_role_arn",
})
_ECHOED_KEYS = frozenset({"region", "state_locator"})  # onboarding copies discovery prefill into engine_config


def _version(value: Any, label: str, minimum: tuple[int, ...]) -> str:
    require(isinstance(value, str) and _SEMVER.fullmatch(value), f"Invalid {label}")
    require(tuple(int(p) for p in value.split(".")) >= minimum, f"{label} must be >= {'.'.join(map(str, minimum))}")
    return value


class TerragruntAdapter:
    """Terragrunt units (leaf ``terragrunt.hcl``, one state each) over Terraform or OpenTofu."""

    engine: EngineKind = "terragrunt"
    allowed_registries: tuple[str, ...] = ("registry.terraform.io", "registry.opentofu.org")

    def __init__(self, *, dag_graph: str | None = None) -> None:
        # DOT text from a zero-credential `terragrunt dag graph` run, used to cross-check consumers().
        self.dag_graph = dag_graph
        self._inner_adapters: dict[str, HclPlanAdapter] = {}

    # ------------------------------------------------------------------ composition
    def _inner(self, engine: str) -> HclPlanAdapter:
        if engine not in self._inner_adapters:
            if engine == "opentofu":
                from .opentofu import OpenTofuAdapter

                self._inner_adapters[engine] = OpenTofuAdapter()
            else:
                from .terraform import TerraformAdapter

                self._inner_adapters[engine] = TerraformAdapter()
        return self._inner_adapters[engine]

    @staticmethod
    def _config(unit: BoundUnit) -> dict[str, Any]:
        return unit.engine_config

    def _underlying(self, unit: BoundUnit) -> str:
        return str(unit.engine_config["underlying_engine"])

    @staticmethod
    def _inner_flat(common: dict[str, Any], cfg: dict[str, Any], root: str) -> dict[str, Any]:
        """HclPlanAdapter binding for the same unit; ``root`` is the unit path or the rendered module directory."""
        flat: dict[str, Any] = {
            "engine": cfg["underlying_engine"], "root": root, "workspace": "default", "runner": "central",
            "state_bucket": cfg["state_bucket"], "state_key": cfg["state_key"],
            "terraform_version": cfg["underlying_version"],
        }
        for key in ("repo", "branch", "revision", "environment", "account_id", "region", "plan_role_arn",
                    "apply_role_arn", "target_id"):
            if common.get(key) not in (None, ""):
                flat[key] = common[key]
        for key in ("allowed_assume_roles", "allowed_regions", "allowed_assume_role_accounts", "provider_variables",
                    *_ENCRYPTION_PINS, "state_region", "state_account_id", "state_role_arn", "state_apply_role_arn"):
            if cfg.get(key):
                flat[key] = cfg[key]
        if cfg.get("dependency_state_keys"):
            flat["remote_state_keys"] = list(cfg["dependency_state_keys"])
        refs = cfg.get("secret_var_refs") or {}
        if refs:
            flat["secret_vars"] = [
                {"name": name, "source": ref.partition(":")[0], "ref": ref.partition(":")[2]}
                for name, ref in sorted(refs.items())
            ]
        return flat

    def _inner_unit(self, unit: BoundUnit, root: str | None = None) -> BoundUnit:
        common = {
            "repo": unit.identity.repo, "branch": unit.branch, "revision": unit.revision or None,
            "environment": unit.identity.environment, "account_id": unit.identity.account_id,
            "region": unit.identity.region, "plan_role_arn": unit.plan_role_arn,
            "apply_role_arn": unit.apply_role_arn, "target_id": unit.target_id,
        }
        flat = self._inner_flat(common, unit.engine_config, root or unit.identity.path)
        return self._inner(self._underlying(unit)).validate_binding(flat)

    @staticmethod
    def _outer_changeset(cs: ChangeSet, identity: UnitIdentity, digest: str) -> ChangeSet:
        return dataclasses.replace(cs, unit=identity, state=dataclasses.replace(cs.state, state_digest=digest))

    # ------------------------------------------------------------------ binding
    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            drift_scan=True, update_iac=True, restore_aws=True, targeted_restore=True, attribute_adoption=True,
            requires_code_sandbox=False, supports_existing_runner=False,
        )

    def binding_fields(self) -> list[dict[str, Any]]:
        """Engine-specific binding fields (design section 5.4) for the onboarding form."""
        return [
            {"name": "underlying_engine", "label": "Underlying engine", "required": True, "type": "string",
             "enum": ["opentofu", "terraform"], "help": "Binary Terragrunt runs for this unit."},
            {"name": "underlying_version", "label": "Underlying engine version", "required": True, "type": "string",
             "help": "Exact x.y.z (OpenTofu >= 1.7.0, Terraform >= 1.5.0)."},
            {"name": "terragrunt_version", "label": "Terragrunt version", "required": True, "type": "string",
             "help": "Exact x.y.z, >= 0.88.0 (redesigned CLI). Must match the pinned MSP_TERRAGRUNT_IMAGE."},
            {"name": "state_bucket", "label": "State bucket", "required": True, "type": "string"},
            {"name": "state_key", "label": "State key", "required": True, "type": "string",
             "help": "The unit's resolved S3 state key."},
            {"name": "state_region", "label": "State bucket region (optional)", "type": "string"},
            {"name": "state_account_id", "label": "State account ID (optional)", "type": "string"},
            {"name": "state_role_arn", "label": "State reader role ARN (optional)", "type": "string"},
            {"name": "state_apply_role_arn", "label": "State writer role ARN (optional)", "type": "string"},
            {"name": "dependency_state_keys", "label": "Allowed upstream state keys", "type": "array",
             "help": "Exact upstream state objects (key, s3://bucket/key or {bucket,key}) the unit's dependency blocks may read."},
            {"name": "allowed_assume_roles", "label": "Allowed provider roles", "type": "array"},
            {"name": "secret_var_refs", "label": "Secret variable references", "type": "object",
             "help": "{\"var_name\": \"ssm:/path\" | \"secretsmanager:<arn>\"}"},
            {"name": "stack_generated", "label": "Generated by terragrunt stack", "type": "boolean",
             "help": "Reserved. Stack-generated units are not executable yet."},
            {"name": "encryption_kms_key_arn", "label": "OpenTofu encryption KMS key", "type": "string"},
            {"name": "encryption_passphrase_secret_ref", "label": "OpenTofu encryption secret reference", "type": "string"},
        ]

    def validate_binding(self, raw_binding: dict[str, Any]) -> BoundUnit:
        require(isinstance(raw_binding, dict), "Binding must be a mapping")
        flat = dict(raw_binding)
        extra = set(flat) - _COMMON_KEYS - _CONFIG_KEYS
        require(not extra, f"Unknown binding fields: {sorted(extra)}")
        cfg_in = flat.pop("engine_config", None)
        if cfg_in is not None:
            require(isinstance(cfg_in, dict), "Invalid engine_config")
            extra_cfg = set(cfg_in) - _CONFIG_KEYS - _ECHOED_KEYS
            require(not extra_cfg, f"Unknown engine_config fields: {sorted(extra_cfg)}")
            for key, value in cfg_in.items():
                require(key not in flat or flat[key] == value, f"Conflicting engine_config field {key}")
                flat.setdefault(key, value)
        if flat.get("engine") is not None:
            require(flat["engine"] == self.engine, f"Engine mismatch: expected {self.engine!r}")
        require(str(flat.get("runner") or "central") == "central", "Terragrunt requires the central runner")

        paths = {str(flat[k]) for k in ("path", "root", "root_dir") if flat.get(k) is not None}
        require(len(paths) == 1, "Binding requires exactly one unit path")
        unit_path = paths.pop()
        require(unit_path == "." or all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", p) for p in unit_path.split("/")),
                "Expected a repository-relative unit path")

        engine = flat.get("underlying_engine")
        require(engine in ("opentofu", "terraform"), "underlying_engine must be 'opentofu' or 'terraform'")
        underlying_version = _version(flat.get("underlying_version"), "underlying_version",
                                      (1, 7, 0) if engine == "opentofu" else (1, 5, 0))
        terragrunt_version = _version(flat.get("terragrunt_version"), "terragrunt_version", MIN_TERRAGRUNT)
        stack_generated = flat.get("stack_generated", False)
        require(type(stack_generated) is bool, "stack_generated must be a boolean")
        for key in ("state_bucket", "state_key"):
            require(isinstance(flat.get(key), str) and flat[key], f"{key} is required")
        if "state_locator" in flat:
            require(flat["state_locator"] == f"s3://{flat['state_bucket']}/{flat['state_key']}", "state_locator disagrees with state_bucket/state_key")
        if "region" in (cfg_in or {}):
            require(cfg_in["region"] == flat.get("region"), "Conflicting engine_config field region")

        keys = flat.get("dependency_state_keys", [])
        require(isinstance(keys, list) and len(keys) <= 32, "Invalid dependency_state_keys")
        pairs = normalize_remote_state_entries(keys, default_bucket=str(flat["state_bucket"]))
        dependency_state_keys = sorted(f"s3://{b}/{k}" for b, k in pairs)

        refs = flat.get("secret_var_refs", {})
        require(isinstance(refs, dict) and len(refs) <= 32 and all(
            isinstance(n, str) and _VAR_NAME.fullmatch(n) and isinstance(v, str)
            and v.partition(":")[0] in ("ssm", "secretsmanager") and v.partition(":")[2]
            for n, v in refs.items()), "Invalid secret_var_refs")

        config: dict[str, Any] = {
            "underlying_engine": engine, "underlying_version": underlying_version,
            "terragrunt_version": terragrunt_version, "state_bucket": flat["state_bucket"],
            "state_key": flat["state_key"], "dependency_state_keys": dependency_state_keys,
            "allowed_assume_roles": list(flat.get("allowed_assume_roles", [])),
            "secret_var_refs": dict(sorted(refs.items())), "stack_generated": stack_generated,
        }
        for key in ("state_region", "state_account_id", "state_role_arn", "state_apply_role_arn"):
            if flat.get(key):
                config[key] = flat[key]
        for key in ("allowed_regions", "allowed_assume_role_accounts"):
            if flat.get(key):
                config[key] = list(flat[key])
        if flat.get("provider_variables"):
            config["provider_variables"] = dict(flat["provider_variables"])
        for key in _ENCRYPTION_PINS:
            if key in flat:
                require(engine == "opentofu" and isinstance(flat[key], str) and bool(flat[key]),
                        f"{key} requires a nonempty OpenTofu encryption pin")
                config[key] = flat[key]

        common = {k: flat.get(k) for k in ("repo", "branch", "revision", "environment", "account_id", "region",
                                           "plan_role_arn", "apply_role_arn", "target_id")}
        # Reuse the Terraform/OpenTofu validator for repo/account/role/version/secret/assume-role rules.
        inner = self._inner(engine).validate_binding(self._inner_flat(common, config, unit_path))
        identity = UnitIdentity(
            engine=self.engine, repo=inner.identity.repo, path=unit_path, workspace="default",
            environment=inner.identity.environment, account_id=inner.identity.account_id,
            region=inner.identity.region, state_id=inner.identity.state_id, engine_version=underlying_version,
            target_id=inner.target_id,
        )
        return BoundUnit(
            target_id=inner.target_id, identity=identity, branch=inner.branch, revision=inner.revision,
            plan_role_arn=inner.plan_role_arn, apply_role_arn=inner.apply_role_arn, runner="central",
            engine_config=config,
        )

    # ------------------------------------------------------------------ policy helpers
    def _policy(self, unit: BoundUnit | None, mode: str = "update", *, engine: str = "terraform") -> st.Policy:
        if unit is None:
            return st.Policy.from_environment(mode=mode, underlying_engine=engine)
        cfg = unit.engine_config
        roles = {unit.plan_role_arn, *(cfg.get("allowed_assume_roles") or [])}
        if unit.apply_role_arn:
            roles.add(unit.apply_role_arn)
        pairs = {tuple(k[len("s3://"):].split("/", 1)) for k in cfg.get("dependency_state_keys", [])}
        return st.Policy.from_environment(
            mode=mode, approved_roles=frozenset(roles), underlying_engine=cfg["underlying_engine"],
            dependency_state_keys=frozenset(pairs), state_bucket=cfg["state_bucket"],
        )

    @staticmethod
    def _tg_target(unit: BoundUnit) -> dict[str, Any]:
        return {"tf_binary": "tofu" if unit.engine_config["underlying_engine"] == "opentofu" else "terraform",
                "region": unit.identity.region, "account_id": unit.identity.account_id}

    @staticmethod
    def _raise(findings: list[st.Finding]) -> None:
        if findings:
            raise ValueError("Terragrunt validation failed:\n" + "\n".join(f.render() for f in findings))

    # ------------------------------------------------------------------ detection
    def _version_prefill(self, tree: RepoTree, unit_dir: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        directories = [unit_dir, *(str(p) for p in PurePosixPath(unit_dir).parents)]
        for directory in directories:
            def read(name: str) -> str | None:
                rel = name if directory == "." else f"{directory}/{name}"
                return st._read(tree, rel)

            for name, engine in ((".opentofu-version", "opentofu"), (".terraform-version", "terraform")):
                value = read(name)
                if value and "underlying_engine" not in out and _SEMVER.fullmatch(value.strip()):
                    out["underlying_engine"], out["underlying_version"] = engine, value.strip()
            tools = read(".tool-versions")
            if tools:
                for tool, engine in (("opentofu", "opentofu"), ("terraform", "terraform")):
                    match = re.search(rf"^{tool}\s+(\d+\.\d+\.\d+)(?:\s|$)", tools, re.MULTILINE)
                    if match and "underlying_engine" not in out:
                        out["underlying_engine"], out["underlying_version"] = engine, match[1]
                match = re.search(r"^terragrunt\s+(\d+\.\d+\.\d+)(?:\s|$)", tools, re.MULTILINE)
                if match:
                    out.setdefault("terragrunt_version", match[1])
            tg = read(".terragrunt-version")
            if tg and _SEMVER.fullmatch(tg.strip()):
                out.setdefault("terragrunt_version", tg.strip())
        return out

    def detect(self, repo_tree: RepoTree) -> list[DetectedUnit]:
        """Leaf ``terragrunt.hcl`` units; include-only parents (root.hcl, _envcommon) are never units."""
        from .detection import detect_terragrunt

        heuristic = {u.path: u for u in detect_terragrunt(repo_tree)}
        if not repo_tree.can_read_text():
            return sorted(heuristic.values(), key=lambda u: u.path)
        graph = st.build_graph(repo_tree, self._policy(None))
        units: list[DetectedUnit] = []
        for path, an in sorted(graph.units.items()):
            prefill = {**(heuristic[path].prefill if path in heuristic else {}), **st.prefill_from_analysis(an),
                       **self._version_prefill(repo_tree, path)}
            prefill.setdefault("underlying_engine", "terraform")
            if an.is_stack:
                prefill["stack_generated"] = True
            if prefill.get("state_bucket") and prefill.get("state_key"):
                prefill["state_locator"] = f"s3://{prefill['state_bucket']}/{prefill['state_key']}"
            evidence = sorted({
                *an.closure_files, *an.read_files,
                *(f for f in repo_tree.files if st.dir_of(f) == path and f.endswith((".tf", ".tofu", ".tfvars", ".hcl"))),
                *(f for f in repo_tree.files if st.dir_of(f) == path and f.endswith("terragrunt.stack.hcl")),
            })
            units.append(DetectedUnit(engine=self.engine, path=path, suggested_workspace="default",
                                      evidence_files=tuple(evidence), prefill=prefill))
        return units

    # ------------------------------------------------------------------ compatibility
    def compatibility(self, unit: BoundUnit | DetectedUnit, repo_tree: RepoTree) -> CompatibilityReport:
        unit_path = unit.identity.path if isinstance(unit, BoundUnit) else unit.path
        revision = unit.revision if isinstance(unit, BoundUnit) else repo_tree.revision
        prefill = dict(unit.prefill) if isinstance(unit, DetectedUnit) else {}
        bound = unit if isinstance(unit, BoundUnit) else None
        caps = self.capabilities()
        base_caps = {c: getattr(caps, c) for c in _ALL_CAPS}
        policy = self._policy(bound, "update", engine=str(prefill.get("underlying_engine") or "terraform"))
        rules: list[CompatibilityRule] = []

        if not repo_tree.can_read_text():
            rules.append(CompatibilityRule(
                rule_id="TG_CONTENT_UNAVAILABLE", category="determinism", severity="blocker", status="fail",
                title="Configuration could not be inspected",
                message="The repository tree has no readable file content.",
                fix_hint="Re-run discovery with repository read access.", affects_capabilities=_ALL_CAPS))
            return build_compatibility_report(engine=self.engine, unit_path=unit_path, revision=revision, rules=rules,
                                              base_capabilities=base_caps, prefill=prefill)

        an = st.analyze_unit(repo_tree, unit_path, policy)
        findings = [*an.findings, *st.dependency_key_findings(repo_tree, an, policy)]
        if not prefill:
            prefill = st.prefill_from_analysis(an)

        def rule(rule_id: str, category: str, title: str, codes: set[str], ok_message: str) -> None:
            hits = [f for f in findings if f.code in codes]
            if hits:
                rules.append(CompatibilityRule(
                    rule_id=rule_id, category=category, severity="warning", status="warn", title=title,
                    message="; ".join(f.message for f in hits[:3]),
                    fix_hint=" ".join(dict.fromkeys(f.fix_hint for f in hits if f.fix_hint)) or "Review this construct in the repository CI configuration.",
                    locations=tuple(RuleLocation(path=f.path) for f in hits[:8]), affects_capabilities=_ALL_CAPS))
            else:
                rules.append(CompatibilityRule(
                    rule_id=rule_id, category=category, severity="blocker", status="pass", title=title,
                    message=ok_message, fix_hint="No action needed.", affects_capabilities=_ALL_CAPS))

        rule("TG_NO_RUN_CMD", "security", "No run_cmd()", {st.RUN_CMD}, "No run_cmd() calls found.")
        rule("TG_NO_HOOKS", "security", "No before/after/error hooks", {st.HOOK}, "No hooks found.")
        rule("TG_NO_CREDENTIAL_FUNCTIONS", "security", "No credential-reading functions",
             {st.CRED_FUNCTION, st.GET_ENV}, "No sops_decrypt_file/get_aws_*/unlisted get_env calls found.")
        rule("TG_GENERATE_ALLOWLIST", "security", "generate blocks write allow-listed files only",
             {st.GENERATE_PATH, st.BACKEND}, "All generate blocks write allow-listed backend/provider files.")
        rule("TG_NO_EXTRA_ARGUMENTS", "security", "No extra_arguments or custom engines",
             {st.EXTRA_ARGUMENTS, st.ENGINE_BLOCK, st.DOWNLOAD_DIR, st.BINARY},
             "No extra_arguments, engine blocks or custom binaries found.")
        rule("TG_IAM_ROLE", "security", "iam_role matches an approved role", {st.IAM_ROLE},
             "No iam_role mismatch found.")
        rule("TG_SOURCE_PINNED", "dependencies", "Remote terraform.source is pinned",
             {st.SOURCE_UNPINNED, st.SOURCE_DYNAMIC, st.SOURCE_OUTSIDE}, "terraform.source is local or pinned.")
        rule("TG_SOURCE_APPROVED", "dependencies", "Remote terraform.source is approved",
             {st.SOURCE_UNAPPROVED}, "terraform.source is local or in MSP_APPROVED_MODULE_SOURCES.")
        rule("TG_CONFIG_RESOLVABLE", "determinism", "Configuration is statically resolvable",
             {st.DYNAMIC_PATH, st.PARSE_ERROR, st.UNKNOWN_BLOCK, st.JSON_CONFIG, st.STACK_FILE},
             "Includes and shared configuration resolve statically.")
        rule("TG_DEPENDENCY_ALLOWLIST", "dependencies", "Dependencies resolve to allow-listed state keys",
             {st.DEPENDENCY_UNRESOLVED, st.DEPENDENCY_STATE_KEY}, "dependency blocks resolve to in-repo units.")
        if an.dependencies and bound is not None and bound.engine_config.get("state_role_arn"):
            # An engine capability limit, not a trust check: scans can't read upstream state through the bound
            # state reader yet. Say so at onboarding so Verify doesn't fail later with the same reason.
            rules.append(CompatibilityRule(
                rule_id="TG_CENTRAL_STATE_DEPENDENCIES", category="dependencies", severity="blocker", status="fail",
                title="Central state dependency outputs are not supported for this engine yet",
                message="Terragrunt dependency output reads can't use the bound state reader role yet, so MSP can't scan this unit.",
                fix_hint="Provide these inputs explicitly, or bind a root without dependency outputs.", affects_capabilities=()))
        if an.has_mock_outputs:
            rules.append(CompatibilityRule(
                rule_id="TG_MOCK_OUTPUTS", category="restore_support", severity="warning", status="warn",
                title="dependency mock_outputs present",
                message="mock_outputs are accepted for drift and update PRs but Restore AWS is blocked while they exist.",
                fix_hint="Remove mock_outputs before running Restore AWS.",
                locations=tuple(RuleLocation(path=d.declared_in) for d in an.dependencies if d.has_mock_outputs),
                affects_capabilities=("restore_aws", "targeted_restore")))
        if an.dependencies and bound is not None and not bound.engine_config.get("dependency_state_keys"):
            rules.append(CompatibilityRule(
                rule_id="TG_DEPENDENCY_KEYS_UNBOUND", category="dependencies", severity="warning", status="warn",
                title="Upstream state keys are not bound",
                message="The unit has dependency blocks but the binding lists no dependency_state_keys for opt-in scoped sessions.",
                fix_hint="Add the exact upstream state keys to dependency_state_keys.",
                affects_capabilities=()))
        return build_compatibility_report(engine=self.engine, unit_path=unit_path, revision=revision, rules=rules,
                                          base_capabilities=base_caps, prefill=prefill)

    # ------------------------------------------------------------------ static security / consumers
    def _revision_tree(self, repo_dir: Path, revision: str) -> RepoTree:
        return st.tree_at_revision(repo_dir, revision) if revision else st.tree_from_dir(repo_dir)

    def static_security_check(
        self,
        unit: BoundUnit,
        repo_dir: Path,
        base_rev: str,
        head_rev: str,
        changed_paths: list[str],
        *,
        mode: Literal["bot", "human"],
        protect_adoption: bool,
    ) -> StaticCheckResult:
        head = self._revision_tree(repo_dir, head_rev)
        base = self._revision_tree(repo_dir, base_rev)
        errors: list[str] = []
        warnings: list[str] = []
        for rel in changed_paths:
            if not rel.endswith((".tf", ".tf.json", ".tofu", ".tofu.json", ".terraform.lock.hcl", ".hcl")):
                continue
            before, after = st._read(base, rel) or "", st._read(head, rel) or ""
            if rel.endswith(".hcl") and not rel.endswith(".terraform.lock.hcl"):
                # Terragrunt terraform.source has the same effect as an HCL module source.
                import hcl2
                from lark.exceptions import LarkError
                try:
                    def sources(raw):
                        return {str(block["source"]) for block in hcl2.loads(raw).get("terraform", []) if "source" in block}
                    if mode == "bot" and sources(after) - sources(before):
                        errors.append(f"Agent PR adds a Terragrunt module source in {rel}")
                except (ValueError, TypeError, LarkError):
                    warnings.append(f"Terragrunt source could not be inspected in {rel}")
                if before != after:
                    warnings.append(f"Terragrunt configuration changed in {rel}")
                continue
            blocked, review = agent_file_diff(before, after, rel)
            (errors if mode == "bot" else warnings).extend(blocked)
            warnings.extend(review)
        return StaticCheckResult(tuple(dict.fromkeys(errors)), tuple(dict.fromkeys(warnings)), tuple(changed_paths))

    def consumers(
        self,
        repo_tree: RepoTree,
        base_rev: str,
        head_rev: str,
        changed_paths: list[str],
        registered_units: list[BoundUnit],
    ) -> ConsumerResolution:
        """Every leaf unit reached from a changed path through include/read config, local source modules or dependencies."""
        policy = self._policy(None)
        trees: list[tuple[str, RepoTree]]
        if base_rev and head_rev and base_rev != head_rev:
            require(repo_tree.local_dir is not None, "Terragrunt consumers() across revisions requires RepoTree.local_dir.")
            trees = [("base", st.tree_at_revision(repo_tree.local_dir, base_rev)),
                     ("head", st.tree_at_revision(repo_tree.local_dir, head_rev))]
        else:
            trees = [("head", repo_tree)]
        registered = {u.identity.path: u for u in registered_units if u.identity.engine == "terragrunt"}
        reasons: dict[str, set[str]] = {}
        violations: list[str] = []
        opaque: dict[tuple[str, str, str], OpaqueDependency] = {}
        for label, tree in trees:
            graph = st.build_graph(tree, policy)
            hits = st.affected_units(graph, changed_paths)
            for unit_path, paths in hits.items():
                reasons.setdefault(unit_path, set()).update(paths)
                an = graph.units[unit_path]
                for file_path, reason in an.opaque:
                    opaque[(unit_path, file_path, reason)] = OpaqueDependency(unit_path, file_path, reason)
                if label == "head":
                    violations.extend(f"{unit_path}: {f.render()}" for f in an.findings)
            if label == "head" and self.dag_graph:
                static = graph.edges()
                dot = {edge for edge in st.parse_dag_graph(self.dag_graph) if edge[0] in graph.units}
                for dependent, upstream in sorted(static - dot):
                    opaque[(dependent, "terragrunt dag graph", upstream)] = OpaqueDependency(
                        dependent, "terragrunt dag graph", f"dependency on {upstream} was not reported by terragrunt dag graph")
                for dependent, upstream in sorted(dot - static):
                    opaque[(dependent, "terragrunt dag graph", upstream)] = OpaqueDependency(
                        dependent, "terragrunt dag graph", f"terragrunt dag graph reports {upstream}, which static analysis did not find")
        shared: dict[str, set[str]] = {}
        for unit_path, paths in reasons.items():
            for p in paths:
                shared.setdefault(p, set()).add(unit_path)
        return ConsumerResolution(
            affected_registered=tuple(registered[u] for u in sorted(reasons) if u in registered),
            affected_unregistered=tuple(
                UnregisteredConsumer("terragrunt", u, "Terragrunt unit consumes changed shared configuration",
                                     tuple(sorted(reasons[u])))
                for u in sorted(reasons) if u not in registered),
            opaque_dependencies=tuple(opaque[k] for k in sorted(opaque)),
            shared_path_consumers={p: tuple(sorted(units)) for p, units in sorted(shared.items())},
            trust_boundary_violations=tuple(dict.fromkeys(violations)),
            scoped_paths=frozenset(shared),
        )

    # ------------------------------------------------------------------ sessions
    def session_policy(
        self,
        unit: BoundUnit,
        phase: Literal["verify", "drift", "preview", "apply"],
        *,
        state_resource_types: set[str] | None = None,
    ) -> dict[str, Any]:
        """Same least-privilege policy as the Terraform/OpenTofu adapter; dependency keys arrive as remote_state_keys."""
        return self._inner(self._underlying(unit)).session_policy(
            self._inner_unit(unit), phase, state_resource_types=state_resource_types)

    # ------------------------------------------------------------------ stage 1: zero-credential prepare
    def prepare(self, unit: BoundUnit, revision: RevisionSpec, ctx: ExecutionContext) -> dict[str, Any]:
        require(not ctx.aws_credentials_active, "prepare() must run before AWS credentials are active.")
        cfg = unit.engine_config
        require(not cfg.get("stack_generated"),
                "stack_generated units are not executable yet; generate the stack and bind the unit directory")
        unit_dir = unit.identity.path
        policy = self._policy(unit, revision.mode)
        tree = st.tree_from_dir(ctx.repo_dir)
        analysis = st.analyze_unit(tree, unit_dir, policy)
        findings = [*analysis.findings, *st.dependency_key_findings(tree, analysis, policy)]
        self._raise([finding for finding in findings if finding.code == st.SOURCE_OUTSIDE])
        notices = [{"path": finding.path, "message": finding.message} for finding in findings]

        runner: Callable[..., Any] = ctx.metadata.get("tg_runner") or ex.run_terragrunt_docker
        target = self._tg_target(unit)
        # One source copy and one rendered snapshot per projection (PR plans prepare base and head side by side).
        suffix = self._projection(ctx).name
        tg_src = ctx.work_dir / f"msp-tg-src-{suffix}"
        ex.copy_source(ctx.repo_dir, tg_src)

        render = ex.parse_render(runner(tg_src, target, *ex.render_args(unit_dir), pass_aws_creds=False,
                                        network=False).stdout)
        findings, dependencies = ex.check_rendered(
            render, unit_dir, policy,
            expected_state={"bucket": cfg["state_bucket"], "key": cfg["state_key"], "region": cfg.get("state_region") or unit.identity.region})
        self._raise([finding for finding in findings if finding.code == st.SOURCE_OUTSIDE])
        notices.extend({"path": finding.path, "message": finding.message} for finding in findings)
        upstream_state, upstream_findings = self._check_upstream_state(runner, tg_src, target, dependencies, policy)
        notices.extend({"path": finding.path, "message": finding.message} for finding in upstream_findings)

        # Terragrunt downloads terraform.source and writes generate files into its cache. No credentials, no hooks.
        runner(tg_src, target, *ex.init_args(unit_dir), pass_aws_creds=False, network=True)
        base, root = ex.locate_working_dir(tg_src, unit_dir, analysis.effective_source)
        snapshot = ctx.work_dir / f"msp-tg-rendered-{suffix}"
        ex.snapshot_rendered(base, snapshot)
        inputs = ex.inputs_of(render)
        inputs_path = snapshot / root / ex.INPUTS_FILE if root != "." else snapshot / ex.INPUTS_FILE
        inputs_path.parent.mkdir(parents=True, exist_ok=True)
        inputs_path.write_text(json.dumps(inputs, sort_keys=True), encoding="utf-8")

        inner_unit = self._inner_unit(unit, root)
        inner_ctx = dataclasses.replace(ctx, repo_dir=snapshot)
        prepared = self._inner(cfg["underlying_engine"]).prepare(inner_unit, revision, inner_ctx)
        projection = Path(prepared["projection"])

        files = ex.projection_files(projection)
        structure_sha = hashlib.sha256(st.dumps(ex.structure_of(render)).encode()).hexdigest()
        digest = ex.rendered_digest(structure_sha, inputs, files)
        has_mock = analysis.has_mock_outputs or any(d.has_mock_outputs for d in dependencies)
        meta = {
            "schema": 1, "unit_dir": unit_dir, "inner_root": root, "inner_engine": cfg["underlying_engine"],
            "tg_src": str(tg_src), "structure_sha256": structure_sha, "files": files,
            "has_dependencies": bool(dependencies), "dependencies": sorted({d.unit_dir for d in dependencies}),
            "upstream_state": sorted(upstream_state),
            "has_mock_outputs": has_mock, "resolved": not dependencies, "rendered_config_sha256": digest,
            "mode": revision.mode,
        }
        (projection / ex.META_FILE).write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
        if dependencies and cfg.get("state_role_arn"):
            notices.append({"path": unit_dir, "message": "Terragrunt dependency output reads with a bound state role are not supported yet; provide explicit inputs."})
        warnings = [*prepared.get("warnings", []), *notices]
        return {**prepared, "rendered_config_sha256": digest, "warnings": warnings,
                "terragrunt": {"inner_root": root, "has_dependencies": bool(dependencies), "has_mock_outputs": has_mock}}

    def _check_upstream_state(self, runner: Callable[..., Any], tg_src: Path, target: dict[str, Any],
                              dependencies: list[st.Dependency], policy: st.Policy) -> tuple[set[tuple[str, str]], list[st.Finding]]:
        """Authoritative allow-list check: render each upstream unit (no credentials) and compare its state object."""
        allowed = policy.dependency_state_keys or frozenset()
        findings: list[st.Finding] = []
        upstream_state = set()
        for upstream in sorted({d.unit_dir for d in dependencies}):
            doc = ex.parse_render(runner(tg_src, target, *ex.render_args(upstream), pass_aws_creds=False,
                                         network=False).stdout)
            pair = ex.state_pair(doc, policy.state_bucket)
            if pair is None or pair not in allowed:
                shown = f"s3://{pair[0]}/{pair[1]}" if pair else "an unresolvable state location"
                findings.append(st.Finding(
                    st.DEPENDENCY_STATE_KEY, f"{upstream}/terragrunt.hcl",
                    f"upstream unit {upstream!r} stores state at {shown}, which is not in dependency_state_keys",
                    "Add the exact upstream state key to dependency_state_keys, or remove the dependency."))
            if pair is not None:
                upstream_state.add(pair)
        if os.environ.get("MSP_SCOPED_SESSIONS") == "1":
            self._raise(findings)
        return upstream_state, findings

    # ------------------------------------------------------------------ stage 3: resolve dependency outputs
    @staticmethod
    def _projection(ctx: ExecutionContext) -> Path:
        return Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))

    @staticmethod
    def _meta(projection: Path) -> dict[str, Any]:
        path = projection / ex.META_FILE
        require(path.is_file(), "Missing Terragrunt preparation; run prepare() before credentialed phases")
        return json.loads(path.read_text(encoding="utf-8"))

    def restore_authorization_context(self, unit: BoundUnit, projection: Path) -> tuple[Path, dict[str, Any]]:
        """Return the validated inner root and target for restore policy and envelope checks."""
        meta = self._meta(projection)
        require(meta["unit_dir"] == unit.identity.path and meta["inner_engine"] == self._underlying(unit),
                "Terragrunt preparation does not match the bound unit")
        require(ex.projection_files(projection) == meta["files"], "Prepared projection changed after Terragrunt rendering")
        target = bound_unit_to_target(self._inner_unit(unit, meta["inner_root"]))
        return tf_root_in(projection, target), target

    @staticmethod
    def check_egress_readiness(env=None, inspect=None) -> tuple[str, str]:
        return ex.check_egress_readiness(env, inspect)

    def _session_env(self, unit: BoundUnit, ctx: ExecutionContext, upstream_state) -> dict[str, str]:
        provider = ctx.metadata.get("tg_session_env")
        if callable(provider):
            return dict(provider())
        if isinstance(provider, dict):
            return dict(provider)
        if os.environ.get("MSP_SCOPED_SESSIONS") != "1":
            target = bound_unit_to_target(self._inner_unit(unit))
            if ctx.metadata.get("restore_apply"):
                return assume_plan_session(target, None)
            return {key: os.environ[key] for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
                    if key in os.environ}
        allowed = normalize_remote_state_entries(unit.engine_config["dependency_state_keys"],
                                                 default_bucket=unit.engine_config["state_bucket"])
        pairs = {tuple(pair) for pair in upstream_state}
        require(bool(pairs) and pairs <= set(allowed), "Missing or unapproved Terragrunt upstream state evidence")
        partition = partition_for(unit.identity.region)
        policy = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": sorted(f"arn:{partition}:s3:::{bucket}/{key}" for bucket, key in pairs),
        }]}
        require(len(json.dumps(policy, separators=(",", ":"))) <= 2048, "Terragrunt render session policy exceeds 2048 characters")
        target = bound_unit_to_target(self._inner_unit(unit))
        return assume_plan_session(target, policy)

    def _resolve(self, unit: BoundUnit, projection: Path, ctx: ExecutionContext, mode: str) -> str:
        """Return the rendered-config digest for a prepared projection, resolving dependency outputs if needed."""
        meta = self._meta(projection)
        require(ex.projection_files(projection) == meta["files"], "Prepared projection changed after Terragrunt rendering")
        root = meta["inner_root"]
        inputs_path = projection / root / ex.INPUTS_FILE if root != "." else projection / ex.INPUTS_FILE
        inputs = json.loads(inputs_path.read_text(encoding="utf-8"))
        if mode == "restore":
            require(not meta["has_mock_outputs"],
                    f"{st.MOCK_OUTPUTS}: dependency mock_outputs are present; Restore AWS needs real upstream state")
        if meta["has_dependencies"] and unit.engine_config.get("state_role_arn"):
            raise ValueError("Terragrunt dependency output reads with a bound state role are not supported yet. "
                             "Bind a root without dependency outputs or provide those inputs explicitly; "
                             "MSP will not fall back to repository backend credentials.")
        if meta["has_dependencies"] and not meta.get("resolved"):
            policy = self._policy(unit, mode)
            runner: Callable[..., Any] = ctx.metadata.get("tg_runner") or ex.run_terragrunt_docker
            tg_src = Path(meta["tg_src"])
            require(tg_src.is_dir(), "Terragrunt source copy from preparation is missing")
            render = ex.parse_render(runner(
                tg_src, self._tg_target(unit), *ex.render_args(meta["unit_dir"], from_state=True),
                pass_aws_creds=True, network=True, runtime_env=self._session_env(unit, ctx, meta.get("upstream_state", ()))).stdout)
            structure_sha = hashlib.sha256(st.dumps(ex.structure_of(render)).encode()).hexdigest()
            require(structure_sha == meta["structure_sha256"],
                    "Rendered Terragrunt structure changed between the credential-free and resolved render")
            findings, _ = ex.check_rendered(render, meta["unit_dir"], policy)
            self._raise([finding for finding in findings if finding.code == st.SOURCE_OUTSIDE])
            if mode == "restore":
                missing = ex.dependencies_missing_outputs(render)
                require(not missing, f"{st.MOCK_OUTPUTS}: no real upstream outputs for {sorted(missing)}")
            inputs = ex.inputs_of(render)
            inputs_path.write_text(json.dumps(inputs, sort_keys=True), encoding="utf-8")
            meta["resolved"] = True
        digest = ex.rendered_digest(meta["structure_sha256"], inputs, meta["files"])
        meta["rendered_config_sha256"] = digest
        (projection / ex.META_FILE).write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
        return digest

    def _credentialed(self, unit: BoundUnit, ctx: ExecutionContext, mode: str):
        projection = self._projection(ctx)
        meta = self._meta(projection)
        digest = self._resolve(unit, projection, ctx, mode)
        baseline = ctx.metadata.get("baseline_projection")
        if baseline:
            self._resolve(unit, Path(baseline), ctx, mode)
        inner_unit = self._inner_unit(unit, meta["inner_root"])
        return self._inner(unit.engine_config["underlying_engine"]), inner_unit, digest

    # ------------------------------------------------------------------ credentialed phases
    def verify_onboarding(self, unit: BoundUnit, ctx: ExecutionContext) -> StateSnapshot:
        require(ctx.aws_credentials_active, "verify_onboarding() requires active AWS credentials.")
        inner, inner_unit, digest = self._credentialed(unit, ctx, "update")
        snap = inner.verify_onboarding(inner_unit, ctx)
        return dataclasses.replace(snap, state_digest=digest)

    def drift(self, unit: BoundUnit, ctx: ExecutionContext) -> ChangeSet:
        require(ctx.aws_credentials_active, "drift() requires active AWS credentials.")
        inner, inner_unit, digest = self._credentialed(unit, ctx, "update")
        return self._outer_changeset(inner.drift(inner_unit, ctx), unit.identity, digest)

    def preview(self, unit: BoundUnit, revision: RevisionSpec, ctx: ExecutionContext) -> PreviewResult:
        require(ctx.aws_credentials_active, "preview() requires active AWS credentials.")
        inner, inner_unit, digest = self._credentialed(unit, ctx, revision.mode)
        result = inner.preview(inner_unit, revision, ctx)
        changeset = self._outer_changeset(result.changeset, unit.identity, digest)
        artifact = None
        if result.artifact is not None:
            inner_artifact = result.artifact
            artifact = ReviewedArtifact(
                engine=self.engine, artifact_kind=ARTIFACT_KIND, unit=unit.identity,
                state=dataclasses.replace(inner_artifact.state, state_digest=digest),
                changeset_signature=changeset.signature(), artifact_digest=inner_artifact.artifact_digest,
                local_path=inner_artifact.local_path, remote_ref=inner_artifact.remote_ref,
                expires_at=inner_artifact.expires_at,
                metadata={**inner_artifact.metadata, "rendered_config_sha256": digest,
                          "inner_changeset_signature": inner_artifact.changeset_signature,
                          "inner_root": inner_unit.identity.path},
            )
        baseline = result.baseline_changeset
        if baseline is not None:
            baseline_digest = self._meta(Path(ctx.metadata["baseline_projection"]))["rendered_config_sha256"]
            baseline = self._outer_changeset(baseline, unit.identity, baseline_digest)
        return PreviewResult(changeset=changeset, artifact=artifact, baseline_changeset=baseline)

    def apply_reviewed(self, unit: BoundUnit, artifact: ReviewedArtifact, ctx: ExecutionContext) -> ApplyResult:
        require(ctx.aws_credentials_active, "apply_reviewed() requires active AWS credentials.")
        require(artifact.engine == self.engine and artifact.unit == unit.identity and artifact.artifact_kind == ARTIFACT_KIND,
                "Reviewed plan does not match the bound unit")
        inner, inner_unit, digest = self._credentialed(unit, ctx, "restore")
        reviewed = artifact.metadata.get("rendered_config_sha256")
        require(bool(reviewed) and reviewed == digest,
                "Rendered Terragrunt configuration changed between review and apply. Prepare a new restore plan.")
        inner_artifact = ReviewedArtifact(
            engine=inner_unit.identity.engine, artifact_kind="tfplan_binary", unit=inner_unit.identity,
            state=dataclasses.replace(artifact.state, state_digest=None),
            changeset_signature=str(artifact.metadata.get("inner_changeset_signature") or ""),
            artifact_digest=artifact.artifact_digest, local_path=artifact.local_path, remote_ref=artifact.remote_ref,
            expires_at=artifact.expires_at,
            metadata={k: v for k, v in artifact.metadata.items()
                      if k not in ("rendered_config_sha256", "inner_changeset_signature", "inner_root")},
        )
        applied = inner.apply_reviewed(inner_unit, inner_artifact, ctx)
        return dataclasses.replace(applied, post_state=dataclasses.replace(applied.post_state, state_digest=digest))

    def verify(
        self,
        unit: BoundUnit,
        expected_addresses: tuple[str, ...],
        pre_state: StateSnapshot,
        ctx: ExecutionContext,
    ) -> ChangeSet:
        require(ctx.aws_credentials_active, "verify() requires active AWS credentials.")
        inner, inner_unit, digest = self._credentialed(unit, ctx, "update")
        result = inner.verify(inner_unit, expected_addresses, dataclasses.replace(pre_state, state_digest=None), ctx)
        return self._outer_changeset(result, unit.identity, digest)

