"""Pulumi engine adapter: zero-code drift, isolated previews, and review-bound Restore AWS.

Drift and verification never execute the Pulumi program. Previews and ``up`` do, so
dependencies are installed first in a credential-free container and the program then runs
read-only behind an egress proxy. Restore AWS is off unless ``BALLAST_ENABLE_PULUMI_RESTORE=true``.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from uuid import uuid4

from ballast_policy.changeset import ChangeSet, StateSnapshot, UnitIdentity
from ballast_policy.compatibility import CAPABILITY_NAMES, CompatibilityRule, RuleLocation, build_compatibility_report

from . import _pulumi_inputs as inputs
from . import _pulumi_sandbox as sandbox
from ._pulumi_changes import STACK_TYPE, drift_changeset, parse_document, preview_changeset
from .base import (
    AdapterCapabilities,
    ApplyResult,
    BoundUnit,
    ConsumerResolution,
    DetectedUnit,
    OpaqueDependency,
    PreviewResult,
    ReviewedArtifact,
    StaticCheckResult,
    UnregisteredConsumer,
)
from .detection import _is_ignored, detect_pulumi
from .runner_credentials import assume_plan_session

PLAN_NAME = "restore.plan.json"
_TAGGABLE_EC2_TYPES = {
    "aws:ec2/instance:Instance": ("instance", "i"),
    "aws:ec2/securityGroup:SecurityGroup": ("security-group", "sg"),
}
_ADDED_RISK = (
    (re.compile(r"\bignoreChanges\b"), "adds ignoreChanges, which hides drift"),
    (re.compile(r"\bretainOnDelete\b"), "adds retainOnDelete, which orphans resources"),
    (re.compile(r"\bprotect\s*:\s*false\b"), "removes resource protection"),
    (re.compile(r"child_process|\bdgram\b|\bnet\.(connect|createConnection)\b"), "spawns processes or opens raw sockets"),
    (re.compile(r"\bfetch\s*\(|\bhttps?\.(request|get)\b|@aws-sdk/|require\(\s*['\"]aws-sdk"), "makes direct SDK or network calls"),
    (re.compile(r"process\.env|\beval\s*\(|new Function\s*\("), "reads the process environment or evaluates dynamic code"),
    (re.compile(r"pulumi\.dynamic\b"), "adds a dynamic provider"),
)
_FORBIDDEN_NAMES = {".npmrc", ".netrc", ".gitmodules"}
_COMMON = {"engine", "repo", "branch", "revision", "root", "path", "workspace", "environment", "account_id", "region",
           "plan_role_arn", "apply_role_arn", "runner", "engine_config", "target_id", "state_id"}
_FIELDS = {"project_path", "project_name", "stack_name", "backend_type", "backend_url", "secrets_provider",
           "pulumi_version", "runtime", "pulumi_token_secret_ref", "passphrase_secret_ref", "kms_key_arn",
           "allow_refresh_run_program", "resource_types"}
_ENV_CREDENTIALS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
                    "AWS_WEB_IDENTITY_TOKEN_FILE", "PULUMI_ACCESS_TOKEN")


def restore_enabled(env=None) -> bool:
    return (env if env is not None else os.environ).get("BALLAST_ENABLE_PULUMI_RESTORE", "").lower() == "true"


def _now():
    return datetime.now(timezone.utc)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def drift_args(stack: str) -> list[str]:
    """``--run-program`` is deliberately absent: refresh queries providers from checkpointed state only."""
    return ["refresh", "--preview-only", "--json", "--non-interactive", "--color=never", "--stack", stack]


def verify_args(stack: str) -> list[str]:
    return [*drift_args(stack), "--expect-no-changes"]


def preview_args(stack: str, *, plan: str | None = None, targets=(), refresh=True) -> list[str]:
    args = ["preview", "--refresh" if refresh else "--refresh=false", "--json", "--diff", "--non-interactive",
            "--color=never", "--stack", stack]
    if plan:
        args += ["--save-plan", plan]
    for urn in targets:
        args += ["--target", urn]
    return args


def up_args(stack: str, plan: str, targets=()) -> list[str]:
    # The refresh runs inside this one engine session. A separate ``refresh --yes`` would commit the
    # checkpoint before the saved plan is applied. The non-writing preview comparison that precedes
    # this call has already proven that the refresh produces exactly the reviewed drift.
    args = ["up", "--plan", plan, "--refresh", "--skip-preview", "--yes", "--non-interactive",
            "--color=never", "--stack", stack]
    for urn in targets:
        args += ["--target", urn]
    return args


def check_egress_readiness(env=None, inspect=None) -> tuple[str, str]:
    """Verify the program network and proxy before any credentialed container starts.

    The configured Docker network must be internal and the egress proxy URL must be set. The check fails
    closed on any inspection error. ``BALLAST_SANDBOX_OFFLINE_ONLY=true`` with no egress network configured
    selects ``--network=none``, so the program has no network at all. If an egress network is configured,
    it is verified even in offline mode.
    """
    env = os.environ if env is None else env
    if sandbox.offline_only(env) and not (env.get("BALLAST_PULUMI_EGRESS_NETWORK") or env.get("BALLAST_PULUMI_EGRESS_PROXY")):
        return "none", ""
    try:
        return sandbox.egress_settings(env, inspect)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("The Pulumi egress network could not be inspected, so the readiness check failed") from exc


def _tag_operations(changeset):
    operations = {}
    for change in changeset.resource_changes:
        if not change.has_effective_operation:
            continue
        if (change.actions != ("update",) or change.resource_type not in _TAGGABLE_EC2_TYPES or
                not change.attr_diffs or any(
                    not diff.path_segments or diff.path_segments[0] not in {"tags", "tagsAll"} or
                    diff.sensitive or diff.unknown_after for diff in change.attr_diffs
                )):
            paths = sorted({".".join(map(str, d.path_segments)) for d in change.attr_diffs})[:6]
            raise ValueError(f"Pulumi Restore AWS is not supported for this engine yet for {change.address} "
                             f"(actions={list(change.actions)}, changed={paths}); "
                             "only tag-only updates of security groups and instances are restorable")
        before, after = change.before or {}, change.after or {}
        before_tags = before.get("tags") or {}
        after_tags = after.get("tags") or {}
        if not isinstance(before_tags, dict) or not isinstance(after_tags, dict):
            raise ValueError(f"Malformed Pulumi tags for {change.address}")
        sets = {key: value for key, value in after_tags.items() if before_tags.get(key) != value}
        removes = sorted(before_tags.keys() - after_tags.keys())
        # tagsAll can include provider default tags, which must agree with the explicit tag transition.
        if "tagsAll" in before or "tagsAll" in after:
            old_all = before.get("tagsAll") or {}
            new_all = after.get("tagsAll") or {}
            if (not isinstance(old_all, dict) or not isinstance(new_all, dict) or
                    {key: value for key, value in new_all.items() if old_all.get(key) != value} != sets or
                    sorted(old_all.keys() - new_all.keys()) != removes):
                raise ValueError(f"Pulumi default tag changes cannot be isolated for {change.address}")
        operations[change.address] = {
            "type": change.resource_type, "id": change.provider_native_id,
            "arn": before.get("arn"), "set_tags": sets, "delete_tags": removes,
        }
    return operations


def _apply_policy(unit, plan: bytes, operations: dict):
    cfg = unit.engine_config
    partition = inputs.partition_for(unit.identity.region)
    bucket, base = inputs.state_prefix(cfg)
    project, stack = cfg["project_name"], unit.identity.workspace
    # Same state objects as the preview policy, with writes limited to this stack's checkpoint, locks,
    # backups and history. ``.json*`` also covers the ``.bak`` copy and compressed checkpoints.
    stack_objects = f"{base}/stacks/{project}/{stack}.json*"
    locks = f"{base}/locks/*/{project}/{stack}/"
    backups = f"{base}/backups/{project}/{stack}/*"
    history = f"{base}/history/{project}/{stack}/*"
    read_keys = [stack_objects, f"{base}/meta.yaml", f"{locks}*"]
    write_keys = [stack_objects, f"{locks}*", backups, history]

    def objects(keys):
        return [f"arn:{partition}:s3:::{bucket}/{key}" for key in keys]

    listing = [f"{base}/stacks/{project}/", f"{base}/stacks/{project}/*", locks, f"{locks}*"]
    statements = [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": objects(read_keys)},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": objects(write_keys)},
        {"Effect": "Allow", "Action": "s3:DeleteObject", "Resource": objects([f"{locks}*"])},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}",
         "Condition": {"StringLike": {"s3:prefix": listing}}},
    ]
    if cfg.get("kms_key_arn"):
        statements.append({"Effect": "Allow", "Action": ["kms:Decrypt", "kms:DescribeKey", "kms:Encrypt",
                                                         "kms:GenerateDataKey"], "Resource": cfg["kms_key_arn"]})

    document = json.loads(plan)
    resource_plans = document.get("resourcePlans") if isinstance(document, dict) else None
    if not isinstance(resource_plans, dict) or not isinstance(operations, dict):
        raise ValueError("Malformed reviewed Pulumi resource plans")
    updated = set()
    refreshed_types = set()
    prefix = f"urn:pulumi:{stack}::{project}::"
    for urn, resource_plan in resource_plans.items():
        steps = resource_plan.get("steps") if isinstance(resource_plan, dict) else None
        if not urn.startswith(prefix) or not isinstance(steps, list):
            raise ValueError("Malformed reviewed Pulumi plan step")
        if all(step in ("same", "read") for step in steps):
            # ``up --refresh`` still reads every resource in the stack, so the session needs their read actions.
            refreshed_types.add(urn.split("::")[2].rsplit("$", 1)[-1])
            continue
        if steps != ["update"]:
            raise ValueError(f"Pulumi Restore AWS is not supported for this engine yet for planned steps on {urn}")
        goal = resource_plan.get("goal")
        if not isinstance(goal, dict):
            raise ValueError(f"Missing reviewed Pulumi plan goal for {urn}")
        token = urn.split("::")[2].rsplit("$", 1)[-1]
        if token == STACK_TYPE and goal.get("type") == STACK_TYPE and goal.get("custom") is False:
            continue  # The stack component updates checkpointed outputs, with no provider write.
        operation = operations.get(urn)
        if (not isinstance(operation, dict) or token not in _TAGGABLE_EC2_TYPES or
                goal.get("type") != token or goal.get("custom") is not True or operation.get("type") != token):
            raise ValueError(f"Pulumi Restore AWS is not supported for this engine yet for {urn}")
        diff = goal.get("inputDiff")
        if not isinstance(diff, dict):
            raise ValueError(f"Missing reviewed Pulumi input diff for {urn}")
        adds, deletes, updates = diff.get("adds", {}), diff.get("deletes", []), diff.get("updates", {})
        if (not isinstance(adds, dict) or not isinstance(deletes, list) or not isinstance(updates, dict) or
                not (adds or deletes or updates) or
                any(key not in ("tags", "tagsAll") for key in [*adds, *deletes, *updates])):
            raise ValueError(f"Saved Pulumi plan input diff is outside the reviewed tag scope for {urn}")
        resource, id_prefix = _TAGGABLE_EC2_TYPES[token]
        resource_id = operation.get("id")
        if not isinstance(resource_id, str) or not re.fullmatch(rf"{id_prefix}-[a-f0-9]{{8,17}}", resource_id):
            raise ValueError(f"Missing or invalid reviewed AWS resource ID for {urn}")
        if goal.get("id") not in (None, "", resource_id):
            raise ValueError(f"Saved Pulumi goal has a different AWS resource ID for {urn}")
        arn = f"arn:{partition}:ec2:{unit.identity.region}:{unit.identity.account_id}:{resource}/{resource_id}"
        if operation.get("arn") not in (None, arn):
            raise ValueError(f"Reviewed Pulumi ARN does not match the bound AWS resource for {urn}")
        sets, removes = operation.get("set_tags"), operation.get("delete_tags")
        if (not isinstance(sets, dict) or not isinstance(removes, list) or not (sets or removes) or
                any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.:/+=@-]{1,128}", key) or
                    key.lower().startswith("aws:") for key in [*sets, *removes]) or
                set(sets) & set(removes) or
                any(not isinstance(value, str) or "${" in value for value in sets.values())):
            raise ValueError(f"Unscopable reviewed Pulumi tag transition for {urn}")
        # IAM condition key names are case insensitive, while EC2 tag keys are case sensitive.
        if len({key.lower() for key in [*sets, *removes]}) != len(sets) + len(removes):
            raise ValueError(f"Ambiguous reviewed Pulumi tag keys for {urn}")
        for action, keys in (("ec2:CreateTags", sorted(sets)), ("ec2:DeleteTags", sorted(removes))):
            if not keys:
                continue
            condition = {"ForAllValues:StringEquals": {"aws:TagKeys": keys}, "Null": {"aws:TagKeys": "false"}}
            if action == "ec2:CreateTags":
                condition["StringEqualsIfExists"] = {f"aws:RequestTag/{key}": sets[key] for key in keys}
            statements.append({"Effect": "Allow", "Action": action, "Resource": arn, "Condition": condition})
        updated.add(urn)
    if updated != operations.keys():
        raise ValueError("Reviewed Pulumi operations do not match the saved plan steps")
    reads = inputs.read_actions({operation["type"] for operation in operations.values()} | refreshed_types)
    if reads:
        statements.append({"Effect": "Allow", "Action": reads, "Resource": "*",
                           "Condition": {"StringEquals": {"aws:RequestedRegion": unit.identity.region}}})
    policy = {"Version": "2012-10-17", "Statement": statements}
    size = len(json.dumps(policy, separators=(",", ":")))
    if size > inputs.STS_POLICY_LIMIT:
        raise ValueError(f"The Pulumi apply session policy is {size} characters, above the "
                         f"{inputs.STS_POLICY_LIMIT}-character packed limit. Restore fewer resources or tags at once.")
    return policy


class PulumiAdapter:
    engine = "pulumi"

    # ------------------------------------------------------------------ static
    def capabilities(self):
        enabled = restore_enabled()
        return AdapterCapabilities(True, True, enabled, enabled, False, True, False)

    def binding_fields(self):
        return [
            {"name": "project_path", "label": "Project path", "required": True, "type": "string",
             "help": "Directory containing Pulumi.yaml. Must equal the target path."},
            {"name": "project_name", "label": "Project name", "required": True, "type": "string",
             "help": "The name field in Pulumi.yaml."},
            {"name": "stack_name", "label": "Stack name", "required": True, "type": "string"},
            {"name": "backend_type", "label": "State backend", "required": True, "type": "enum", "enum": ["s3", "pulumi_cloud"],
             "help": "Only s3 is supported. pulumi_cloud is rejected until it is."},
            {"name": "backend_url", "label": "Backend URL", "required": True, "type": "string",
             "help": "s3://<bucket>[/<prefix>]?region=<bucket-region>"},
            {"name": "secrets_provider", "label": "Secrets provider", "required": True, "type": "string",
             "help": "awskms://<key-arn or alias>?region=<region>, or passphrase with passphrase_secret_ref."},
            {"name": "kms_key_arn", "label": "KMS key ARN", "required": False, "type": "string",
             "help": "Required when the awskms key is an alias or key ID. Decrypt is scoped to this key only."},
            {"name": "passphrase_secret_ref", "label": "Passphrase secret", "required": False, "type": "string",
             "help": "Secrets Manager ARN or SSM parameter path under BALLAST_APPROVED_SECRET_PREFIXES."},
            {"name": "pulumi_version", "label": "Pulumi CLI version", "required": True, "type": "string",
             "help": "Exact version, for example 3.150.0."},
            {"name": "runtime", "label": "Runtime", "required": True, "type": "enum", "enum": list(inputs.KNOWN_RUNTIMES),
             "help": "Only nodejs can be previewed."},
            {"name": "resource_types", "label": "Resource types", "required": False, "type": "string_list",
             "help": "Pulumi resource tokens read by the plan role, for example aws:ec2/instance:Instance."},
        ]

    def detect(self, repo_tree):
        units = []
        for unit in detect_pulumi(repo_tree):
            prefill = dict(unit.prefill)
            try:
                project = inputs.load_yaml(repo_tree.read_text(unit.evidence_files[0]))
            except (ValueError, OSError, RuntimeError):
                project = {}
            if isinstance(project.get("name"), str):
                prefill["project_name"] = project["name"]
            url = prefill.get("backend_url")
            if isinstance(url, str):
                prefill["backend_type"] = "s3" if url.startswith("s3://") else "pulumi_cloud" if any(
                    host in url for host in inputs.PULUMI_CLOUD_HOSTS) else "other"
            provider = prefill.get("secrets_provider")
            if provider == "default":
                prefill["secrets_provider"] = "passphrase"
            types = self._scan_types(repo_tree, prefill.get("project_path", unit.path))
            if types:
                prefill["resource_types"] = types
            units.append(replace(unit, prefill=prefill))
        return units

    @staticmethod
    def _scan_types(tree, root, limit=200):
        pattern = re.compile(r"\baws\.([a-z0-9]+)\.([A-Z][A-Za-z0-9]*)\b")
        tokens = set()
        prefix = "" if root == "." else root + "/"
        scanned = 0
        for path in sorted(tree.files):
            if (not path.startswith(prefix) or not path.endswith((".ts", ".js")) or scanned >= limit
                    or _is_ignored(path)):
                continue
            scanned += 1
            try:
                for module, name in pattern.findall(tree.read_text(path)):
                    tokens.add(f"aws:{module}/{name[0].lower() + name[1:]}:{name}")
            except (ValueError, OSError):
                continue
        return sorted(tokens)

    def validate_binding(self, raw):
        if raw.get("engine", self.engine) != self.engine or raw.get("runner", "central") != "central":
            raise ValueError("Pulumi targets require the registered central adapter")
        cfg = raw.get("engine_config")
        if not isinstance(cfg, dict):
            raise ValueError("Pulumi binding requires engine_config")
        unknown = (raw.keys() - _COMMON) | (cfg.keys() - _FIELDS)
        if unknown:
            raise ValueError(f"Unknown binding fields: {sorted(unknown)}")
        cfg = {k: v for k, v in cfg.items() if v is not None}
        match = inputs.match
        account = match(raw.get("account_id"), r"[0-9]{12}", "account_id")
        region = match(raw.get("region"), r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", "region")
        partition = inputs.partition_for(region)
        path = inputs.safe_path(raw.get("path", raw.get("root", ".")), directory=True)
        if "root" in raw and raw["root"] != path:
            raise ValueError("Pulumi root disagrees with path")
        if inputs.safe_path(cfg.get("project_path"), directory=True) != path:
            raise ValueError("Invalid Pulumi binding project_path: it must equal the bound path")
        cfg["project_name"] = match(cfg.get("project_name"), r"[A-Za-z0-9_.-]{1,100}", "project_name")
        stack = match(cfg.get("stack_name"), r"[A-Za-z0-9_.-]{1,100}", "stack_name")
        if raw.get("workspace") not in (None, stack):
            raise ValueError("Workspace must equal the bound Pulumi stack name")
        backend_type = cfg.get("backend_type")
        if backend_type == "pulumi_cloud":
            raise ValueError("Invalid Pulumi binding backend_type: Pulumi Cloud is not supported yet. Migrate the stack "
                             "state to an S3 backend (pulumi login s3://<bucket>/<prefix>) and set backend_type to s3.")
        if backend_type != "s3":
            raise ValueError("Invalid Pulumi binding backend_type: use s3")
        if cfg.get("pulumi_token_secret_ref"):
            raise ValueError("Invalid Pulumi binding pulumi_token_secret_ref: tokens apply only to the unsupported Pulumi Cloud backend")
        if cfg.get("allow_refresh_run_program") not in (None, False):
            raise ValueError("Invalid Pulumi binding allow_refresh_run_program: running the program during refresh is not supported")
        cfg.pop("allow_refresh_run_program", None)
        cfg["backend_url"] = inputs.parse_backend(cfg.get("backend_url"), region=None)[2]
        inputs.parse_version(cfg.get("pulumi_version"))
        runtime = cfg.get("runtime")
        if runtime not in inputs.KNOWN_RUNTIMES:
            raise ValueError("Invalid Pulumi binding runtime")
        if runtime != inputs.SUPPORTED_RUNTIME:
            raise ValueError(f"Invalid Pulumi binding runtime: {runtime} is not supported yet. Only {inputs.SUPPORTED_RUNTIME} can be previewed.")
        kind, provider, derived = inputs.parse_secrets(cfg.get("secrets_provider"), account=account, partition=partition)
        cfg["secrets_provider"] = provider
        key = cfg.get("kms_key_arn") or derived
        ref = cfg.get("passphrase_secret_ref")
        if kind == "passphrase":
            if not ref:
                raise ValueError("Invalid Pulumi binding passphrase_secret_ref: a runner-managed secret reference is required "
                                 "for passphrase secrets. Register the passphrase in AWS Secrets Manager or SSM and bind its reference.")
            from .session_policy import secret_resource_arn, validate_passphrase_ref

            source = "secretsmanager" if str(ref).startswith("arn:aws:secretsmanager:") else "ssm"
            secret_resource_arn(source, ref, {"region": region, "account_id": account})
            if source == "ssm":
                try:
                    validate_passphrase_ref(ref, raw.get("repo", ""))
                except ValueError as exc:
                    raise ValueError(f"Invalid Pulumi binding passphrase_secret_ref: {exc}") from exc
            if key:
                raise ValueError("Invalid Pulumi binding kms_key_arn: it applies only to awskms secrets providers")
        else:
            if ref:
                raise ValueError("Invalid Pulumi binding passphrase_secret_ref: it applies only to passphrase secrets")
            match(key, rf"arn:{partition}:kms:[a-z0-9-]+:{account}:key/[A-Za-z0-9-]+", "kms_key_arn (a key ARN in the target account)")
        if key:
            cfg["kms_key_arn"] = key
        types = cfg.get("resource_types", [])
        if not isinstance(types, list) or any(not isinstance(t, str) for t in types):
            raise ValueError("Invalid Pulumi binding resource_types")
        for token in types:
            match(token, r"(?:aws|aws-native):[A-Za-z0-9_/.-]+:[A-Za-z0-9_]+|AWS::[A-Za-z0-9]+::[A-Za-z0-9]+", "resource_types")
        cfg["resource_types"] = sorted(dict.fromkeys(types))

        role_pattern = rf"arn:{partition}:iam::{account}:role/[A-Za-z0-9+=,.@_/-]+"
        plan = match(raw.get("plan_role_arn"), role_pattern, "plan_role_arn")
        apply = raw.get("apply_role_arn") or None
        if apply:
            match(apply, role_pattern, "apply_role_arn")
            if apply == plan:
                raise ValueError("Pulumi plan and apply roles must be distinct")
        repo = match(raw.get("repo"), r"[\w.-]+/[\w.-]+", "repo").lower()
        branch = match(raw.get("branch", "main"), r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}", "branch")
        if ".." in branch or any(not p or p.startswith(".") or p.endswith(".lock") for p in branch.split("/")):
            raise ValueError("Invalid Pulumi target branch")
        rev = raw.get("revision") or ""
        if rev:
            match(rev, r"[0-9a-f]{40}", "revision")
        target_id = raw.get("target_id")
        if target_id is not None:
            match(target_id, r"[A-Za-z0-9_-]{1,128}", "target_id")
        env = match(raw.get("environment") or stack, r"[A-Za-z0-9_.-]{1,128}", "environment")
        state_id = f"{cfg['backend_url'].partition('?')[0]}#organization/{cfg['project_name']}/{stack}"
        if raw.get("state_id") not in (None, state_id):
            raise ValueError("Pulumi state_id disagrees with the backend, project and stack")
        identity = UnitIdentity(self.engine, repo, path, stack, env, account, region, state_id, cfg["pulumi_version"], target_id)
        return BoundUnit(target_id, identity, branch, rev, plan, apply, "central", cfg)

    # ------------------------------------------------------------- compatibility
    def compatibility(self, unit, repo_tree):
        bound = isinstance(unit, BoundUnit)
        path = unit.identity.path if bound else unit.path
        cfg = dict(unit.engine_config if bound else unit.prefill)
        cfg.setdefault("project_path", path)
        if not bound:
            cfg.setdefault("stack_name", unit.suggested_workspace if unit.suggested_workspace != "default" else None)
        files = repo_tree.files
        rules = []
        locations = (RuleLocation(path),)

        def add(rule_id, category, severity, status, title, message, hint, caps=CAPABILITY_NAMES):
            rules.append(CompatibilityRule(rule_id, category, severity, status, title, message, hint, locations,
                                           affects_capabilities=caps))

        try:
            issues = inputs.inspect_project(repo_tree.read_text, files, cfg)
        except (ValueError, OSError, RuntimeError) as exc:
            issues = [("PULUMI_PROJECT", str(exc))]
        hints = {
            "PULUMI_PROJECT": "Fix Pulumi.yaml so it parses and matches the binding.",
            "PULUMI_RUNTIME_SUPPORTED": "Use a nodejs runtime with npm, or leave this project for a later release.",
            "PULUMI_BACKEND_SUPPORTED": "Migrate stack state to an S3 backend (pulumi login s3://<bucket>/<prefix>), then re-run discovery.",
            "PULUMI_LOCKFILE_PRESENT": "Commit an npm package-lock.json (lockfileVersion 2 or 3) with registry.npmjs.org URLs and SHA-512 integrity.",
            "PULUMI_NPMRC": "Review package registry settings for the npm install sandbox.",
            "PULUMI_DEPENDENCY_SOURCES": "Check that dependencies are available through the proxy or the runner cache.",
            "PULUMI_SECRETS_PROVIDER": "Use awskms:// or a passphrase with a runner-managed secret reference.",
            "PULUMI_STACK_CONFIG": "Remove credential and endpoint overrides from the stack config.",
        }
        categories = {"PULUMI_BACKEND_SUPPORTED": "backend", "PULUMI_LOCKFILE_PRESENT": "dependencies",
                      "PULUMI_SECRETS_PROVIDER": "security", "PULUMI_NPMRC": "security", "PULUMI_STACK_CONFIG": "security"}
        for rule_id, message in issues:
            advisory = rule_id in inputs.ADVISORY_ISSUES or rule_id == "PULUMI_LOCKFILE_PRESENT"
            add(rule_id, categories.get(rule_id, "determinism"), "warning" if advisory else "blocker",
                "warn" if advisory else "fail", "Pulumi input", message,
                hints.get(rule_id, "Review the configuration and binding."))
        if not cfg.get("backend_url") and not any(i[0] == "PULUMI_BACKEND_SUPPORTED" for i in issues):
            add("PULUMI_BACKEND_SUPPORTED", "backend", "warning", "warn", "Backend not declared",
                "Pulumi.yaml does not declare a backend. Ballast supports S3 backends only; Pulumi Cloud is rejected.",
                hints["PULUMI_BACKEND_SUPPORTED"], ())
        provider = cfg.get("secrets_provider")
        if provider and not (provider.startswith("awskms://") or provider in {"passphrase", "default"}):
            add("PULUMI_SECRETS_PROVIDER", "security", "blocker", "fail", "Unsupported secrets provider",
                "Only awskms:// and passphrase secrets providers are supported.", hints["PULUMI_SECRETS_PROVIDER"])
        elif provider in {"passphrase", "default"} and bound and not unit.engine_config.get("passphrase_secret_ref"):
            add("PULUMI_SECRETS_PROVIDER", "security", "blocker", "fail", "Passphrase without a secret reference",
                "Passphrase secrets need a runner-managed passphrase_secret_ref.", hints["PULUMI_SECRETS_PROVIDER"])
        if not cfg.get("stack_name") and not bound:
            add("PULUMI_STACK_NAME", "determinism", "warning", "warn", "Stack name required",
                "No Pulumi.<stack>.yaml was found. Enter the stack name when binding.", "Commit Pulumi.<stack>.yaml or enter the stack name.", ())
        add("PULUMI_RESTORE_OPERATIONS", "restore_support", "warning", "warn", "Limited Restore AWS support",
            "Restore AWS currently supports tag-only updates to existing EC2 instances and security groups. "
            "Other restore operations are not supported for this engine yet.",
            "Use Update IaC or your deployment workflow for unsupported restore operations.",
            ("restore_aws", "targeted_restore"))
        if not restore_enabled():
            add("PULUMI_RESTORE_DISABLED", "restore_support", "info", "skip", "Restore AWS is disabled",
                "Pulumi Restore AWS ships disabled. Drift scans and Update IaC gates still work.",
                "Set BALLAST_ENABLE_PULUMI_RESTORE=true on the central runner after reviewing docs/pulumi-operations.md.",
                ("restore_aws", "targeted_restore"))
        elif bound and not unit.apply_role_arn:
            add("PULUMI_APPLY_ROLE", "restore_support", "info", "skip", "No apply role",
                "Restore AWS needs an apply role.", "Bind an apply role.", ("restore_aws", "targeted_restore"))
        can_restore = restore_enabled() and (not bound or bool(unit.apply_role_arn))
        return build_compatibility_report(
            engine=self.engine, unit_path=path, revision=repo_tree.revision, rules=rules,
            base_capabilities={"drift_scan": True, "update_iac": True, "restore_aws": can_restore,
                               "targeted_restore": can_restore},
            prefill={} if bound else unit.prefill,
        )

    # ----------------------------------------------------- repository checks
    @staticmethod
    def _git_tree(repo_dir, revision):
        rows = subprocess.check_output(["git", "-C", str(repo_dir), "ls-tree", "-r", "-z", revision]).decode("utf-8")
        entries = {}
        for row in rows.split("\0"):
            if row:
                mode, path = row.split("\t", 1)
                entries[path] = mode.split()[0]

        def reader(path):
            if entries.get(path) not in {"100644", "100755"}:
                raise ValueError("Repository input is a symlink or submodule")
            return subprocess.check_output(["git", "-C", str(repo_dir), "show", f"{revision}:{path}"]).decode("utf-8-sig")

        from .base import RepoTree

        return RepoTree("", "", revision, frozenset(entries), reader=reader), entries

    def static_security_check(self, unit, repo_dir, base_rev, head_rev, changed_paths, *, mode, protect_adoption):
        tree, entries = self._git_tree(repo_dir, head_rev)
        root = unit.identity.path
        errors = [f"Unsafe git mode on {p}" for p in changed_paths if entries.get(p) not in {None, "100644"}]
        errors += [f"{PurePosixPath(p).name} can redirect installs or fetches and cannot change in a PR: {p}"
                   for p in changed_paths if PurePosixPath(p).name in _FORBIDDEN_NAMES]
        if protect_adoption:
            errors.append("Pulumi attribute adoption is unsupported")
        if mode == "bot":
            locked = {inputs.join(root, n) for n in ("Pulumi.yaml", "Pulumi.yml", "package.json", "package-lock.json")}
            errors += [f"Bot PRs cannot change project, runtime, backend or dependency files: {p}" for p in changed_paths if p in locked]
            errors += self._stack_tampering(unit, repo_dir, base_rev, head_rev, changed_paths)
            errors += self._added_risks(repo_dir, base_rev, head_rev, changed_paths)
        errors += [rule.message for rule in self.compatibility(unit, tree).rules if rule.status == "fail"]
        forbidden = self._added_risks(repo_dir, base_rev, head_rev, changed_paths) if mode == "bot" else []
        blocked = [message for message in forbidden if "adds a dynamic provider" in message]
        return StaticCheckResult(tuple(dict.fromkeys(blocked)),
                                 tuple(dict.fromkeys(message for message in errors if message not in blocked)),
                                 tuple(changed_paths))

    def _stack_tampering(self, unit, repo_dir, base_rev, head_rev, changed_paths):
        stack_file = inputs.join(unit.identity.path, f"Pulumi.{unit.identity.workspace}.yaml")
        if stack_file not in changed_paths:
            return []

        def load(rev):
            try:
                text = subprocess.check_output(["git", "-C", str(repo_dir), "show", f"{rev}:{stack_file}"]).decode("utf-8")
                return inputs.load_yaml(text)
            except (subprocess.CalledProcessError, ValueError):
                return {}

        old, new = load(base_rev), load(head_rev)
        return [f"Bot PRs cannot change {key} in {stack_file}" for key in ("secretsprovider", "encryptionsalt")
                if old.get(key) != new.get(key)]

    @staticmethod
    def _added_risks(repo_dir, base_rev, head_rev, changed_paths):
        errors = []
        for path in changed_paths:
            if not path.endswith((".ts", ".tsx", ".js", ".mjs", ".cjs")):
                continue
            diff = subprocess.run(["git", "-C", str(repo_dir), "diff", "--no-color", "-U0", base_rev, head_rev, "--", path],
                                  capture_output=True, text=True, check=False).stdout
            added = "\n".join(line[1:] for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++"))
            errors += [f"{path} {message}" for pattern, message in _ADDED_RISK if pattern.search(added)]
        return errors

    def consumers(self, repo_tree, base_rev, head_rev, changed_paths, registered_units):
        """Per-(project, stack) blast radius from the static relative-import closure of each Node program.

        Only the supplied tree is inspected, so a dynamic import is reported as opaque rather than guessed.
        """
        changed = frozenset(changed_paths)
        bound = {(u.identity.path, u.identity.workspace): u for u in registered_units if u.identity.engine == self.engine}
        detected = {(u.path, u.prefill.get("stack_name", u.suggested_workspace)) for u in self.detect(repo_tree)}
        keys = sorted({*bound, *detected})
        closures = {root: inputs.program_closure(repo_tree.read_text, repo_tree.files, root) for root in {k[0] for k in keys}}
        affected, unregistered, opaque, shared = [], [], [], {}
        scoped: set[str] = set()
        for root, stack in keys:
            closure, dynamic = closures[root]
            prefix = "" if root == "." else root + "/"

            def foreign_stack_file(path):
                found = inputs.STACK_FILE.fullmatch(PurePosixPath(path).name)
                return bool(found) and str(PurePosixPath(path).parent) == (root if root != "." else ".") and found.group(1) != stack

            own = {p for p in changed if (p.startswith(prefix) or p in closure) and not foreign_stack_file(p)}
            if not own:
                continue
            for path in own:
                if not path.startswith(prefix):
                    shared.setdefault(path, set()).add(root)
            scoped |= own
            opaque += [OpaqueDependency(root, d, "Dynamic import or require cannot be resolved statically") for d in dynamic]
            if (root, stack) in bound:
                affected.append(bound[root, stack])
            else:
                unregistered.append(UnregisteredConsumer(self.engine, root, f"Unbound Pulumi stack {stack}", tuple(sorted(own))))
        violations = tuple(sorted(p for p in changed if PurePosixPath(p).name in _FORBIDDEN_NAMES))
        return ConsumerResolution(tuple(affected), tuple(unregistered), tuple(opaque),
                                  {p: tuple(sorted(v)) for p, v in shared.items()}, violations, frozenset(scoped))
    # ----------------------------------------------------------------- policy
    def session_policy(self, unit, phase, *, state_resource_types=None):
        if phase == "apply":
            raise ValueError("A receipt-bound reviewed Pulumi plan is required for apply authorization")
        if phase not in {"verify", "drift", "preview"}:
            raise ValueError(f"Unknown Pulumi session phase {phase!r}")
        return inputs.build_policy(unit, phase, state_resource_types)

    def apply_session_policy_from_receipt(self, unit, data: bytes, expected_digest: str):
        """Authorize only after the runner has verified the engineer receipt for these bytes."""
        self._require_restore(unit)
        if _sha256(data) != expected_digest:
            raise ValueError("Pulumi review receipt hash mismatch")
        try:
            receipt = json.loads(data)
            if (receipt.get("engine") != self.engine or receipt.get("artifact_kind") != "pulumi_update_plan_json" or
                    UnitIdentity.from_dict(receipt["unit"]).signature_dict() != unit.identity.signature_dict() or
                    not receipt.get("expires_at") or datetime.fromisoformat(receipt["expires_at"]) <= _now()):
                raise ValueError("Invalid or expired reviewed Pulumi receipt")
            plan = base64.b64decode(receipt["plan_b64"], validate=True)
            operations = receipt["metadata"].get("apply_operations")
        except (KeyError, TypeError, AttributeError, binascii.Error, json.JSONDecodeError) as exc:
            raise ValueError("Malformed reviewed Pulumi receipt") from exc
        if _sha256(plan) != receipt.get("artifact_digest"):
            raise ValueError("The saved Pulumi plan changed after review")
        return _apply_policy(unit, plan, operations)

    @staticmethod
    def check_egress_readiness(env=None, inspect=None) -> tuple[str, str]:
        """Runner hook. Call it before any credentialed Pulumi phase to verify the network and proxy."""
        return check_egress_readiness(env, inspect)

    def passphrase_session_policy(self, unit):
        """Runner-only policy for reading the passphrase secret. It is never given to program containers."""
        ref = unit.engine_config.get("passphrase_secret_ref")
        if not ref:
            raise ValueError("This Pulumi binding has no passphrase secret")
        from .session_policy import own_repository_ssm_deny, secret_resource_arn, validate_passphrase_ref

        source = "secretsmanager" if ref.startswith("arn:aws:secretsmanager:") else "ssm"
        arn = secret_resource_arn(source, ref, {"region": unit.identity.region, "account_id": unit.identity.account_id})
        action = "secretsmanager:GetSecretValue" if source == "secretsmanager" else "ssm:GetParameter"
        stmts = [{"Effect": "Allow", "Action": action, "Resource": arn}]
        if source == "ssm":
            validate_passphrase_ref(ref, unit.identity.repo)
            partition = inputs.partition_for(unit.identity.region)
            stmts.append({
                "Effect": "Allow",
                "Action": "kms:Decrypt",
                "Resource": f"arn:{partition}:kms:{unit.identity.region}:{unit.identity.account_id}:key/*",
                "Condition": {"StringEquals": {"kms:ViaService": f"ssm.{unit.identity.region}.amazonaws.com"}},
            })
            stmts.append(own_repository_ssm_deny({"repo": unit.identity.repo, "region": unit.identity.region,
                                                  "account_id": unit.identity.account_id}))
        return {"Version": "2012-10-17", "Statement": stmts}

    def egress_allowlist(self, unit):
        cfg = unit.engine_config
        bucket, _, _, bucket_region = inputs.parse_backend(cfg["backend_url"], region=unit.identity.region)
        return sandbox.egress_allowlist(unit.identity.region, bucket, bucket_region or unit.identity.region, inputs.kms_region(cfg))

    # ---------------------------------------------------------------- prepare
    def prepare(self, unit, revision, ctx):
        if ctx.aws_credentials_active:
            raise ValueError("Pulumi preparation must run before AWS credentials are active")
        cfg = unit.engine_config
        executes = bool(ctx.metadata.get("execute_program"))
        projection = Path(ctx.metadata.get("projection", ctx.work_dir / "ballast-projection"))
        projection.mkdir(parents=True, exist_ok=False)
        root = cfg["project_path"]
        stack = unit.identity.workspace
        source = projection / "source"
        wanted = {n: inputs.join(root, n) for n in ("Pulumi.yaml", "Pulumi.yml", f"Pulumi.{stack}.yaml", f"Pulumi.{stack}.yml")}
        if executes:
            files = self._tracked_files(ctx.repo_dir)
        else:
            files = {p: ctx.repo_dir / p for p in wanted.values() if (ctx.repo_dir / p).is_file()}
            for extra in ("package.json", "package-lock.json", ".npmrc"):
                if (ctx.repo_dir / inputs.join(root, extra)).is_file():
                    files[inputs.join(root, extra)] = ctx.repo_dir / inputs.join(root, extra)
        issues = inputs.inspect_project(lambda p: inputs.read_text(ctx.repo_dir, p), frozenset(files), cfg | {"stack_name": stack})
        blocking = [message for code, message in issues
                    if code not in inputs.ADVISORY_ISSUES and (executes or code != "PULUMI_LOCKFILE_PRESENT")]
        if blocking:
            raise ValueError("; ".join(blocking))
        notices = [message for _, message in issues]
        if not any(inputs.join(root, f"Pulumi.{stack}.{ext}") in files for ext in ("yaml", "yml")):
            raise ValueError(f"Pulumi.{stack}.yaml is missing for the bound stack")
        for relative, original in files.items():
            if relative not in set(wanted.values()) and not executes:
                continue
            destination = source / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, destination)
        install = {}
        if executes:
            install = self._install(unit, ctx, source, files)
        record = {"project_name": cfg["project_name"], "stack": stack, "backend_url": cfg["backend_url"],
                  "executes_program": executes, "install": install, "commit_sha": revision.commit_sha, "warnings": notices}
        (projection / "pulumi-input.json").write_text(json.dumps(record), encoding="utf-8")
        return {"projection": str(projection), "resource_types": list(cfg.get("resource_types", ())),
                "executes_program": executes, "region_vars": [], "warnings": notices}

    @staticmethod
    def _tracked_files(repo_dir):
        rows = subprocess.check_output(["git", "-C", str(repo_dir), "ls-files", "--stage", "-z"]).decode("utf-8")
        files, total = {}, 0
        for row in filter(None, rows.split("\0")):
            metadata, path = row.split("\t", 1)
            mode, _, stage = metadata.split()
            parts = PurePosixPath(path)
            if inputs.IGNORED.intersection(parts.parts):
                continue
            inputs.safe_path(path)
            if mode not in {"100644", "100755"} or stage != "0":
                raise ValueError("Pulumi sandbox input contains a prohibited git mode or configuration")
            original = repo_dir / path
            if any(p.is_symlink() for p in (original, *original.parents) if p != repo_dir):
                raise ValueError("Pulumi sandbox does not accept symlinks")
            total += original.stat().st_size
            if len(files) >= 20_000 or total > 200_000_000:
                raise ValueError("Pulumi sandbox input is too large")
            files[path] = original
        return files

    def _install(self, unit, ctx, source, files):
        present = [name for name in _ENV_CREDENTIALS if os.environ.get(name)]
        if present:
            raise ValueError("Pulumi dependency installation refuses to run while credentials are present: " + ", ".join(present))
        root = unit.engine_config["project_path"]
        network, proxy, cache = sandbox.install_settings()
        lock_path = source / inputs.join(root, "package-lock.json")
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        digest = _sha256(json.dumps(lock, sort_keys=True).encode())
        if network != "none":
            for entry, tarball in inputs.lock_entries(lock):
                entry["resolved"] = proxy + tarball
            lock.pop("dependencies", None)
            lock["lockfileVersion"] = 3
            lock_path.write_text(json.dumps(lock), encoding="utf-8")
        cwd = "/source" if root == "." else f"/source/{root}"
        command = sandbox.install_command(sandbox.image(), source, cwd, network, proxy, cache)
        runner = ctx.metadata.get("pulumi_install_runner")
        timeout = min(300, ctx.timeout_seconds)
        result = runner(command, timeout=timeout) if runner else sandbox.run(command, timeout=timeout, env=sandbox.docker_env())
        if result.returncode:
            raise ValueError("Pulumi dependency install failed. Check the lockfile and registry proxy.")
        return {"lock_sha256": digest, "network": network, "scripts": "ignored"}

    def _prepared(self, ctx, *, baseline=False, program=False):
        projection = Path(ctx.metadata["baseline_projection"] if baseline else
                          ctx.metadata.get("projection", ctx.work_dir / "ballast-projection"))
        try:
            record = json.loads((projection / "pulumi-input.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("Pulumi projection is missing. Run prepare before credentials are active") from exc
        if program and not record.get("executes_program"):
            raise ValueError("Pulumi previews need a projection with dependencies installed by prepare")
        return projection, record

    # --------------------------------------------------------------- execution
    @staticmethod
    def _require_credentials(ctx):
        if not ctx.aws_credentials_active:
            raise ValueError("Pulumi execution requires active AWS credentials")

    def _invoke(self, unit, ctx, args, *, program=False, aws=True, plan_dir=None, writable=False, allow_nonzero=False,
                baseline=False):
        needs_secret = unit.engine_config["secrets_provider"] == "passphrase"
        if needs_secret and "PULUMI_CONFIG_PASSPHRASE" not in ctx.metadata.get("secret_env", {}):
            raise ValueError("The runner did not supply the Pulumi passphrase secret")
        runner = ctx.metadata.get("pulumi_runner") or self._docker_runner
        result = runner(list(args), unit=unit, ctx=ctx, program=program, aws=aws, plan_dir=plan_dir,
                        writable=writable, baseline=baseline)
        if result.returncode and not allow_nonzero:
            stderr = result.stderr.decode("utf-8", "replace").strip()
            if not stderr and isinstance(result.stdout, bytes):
                # ``--non-interactive`` runs print diagnostics on stdout, so show the tail when stderr is empty.
                stderr = "\n".join(result.stdout.decode("utf-8", "replace").strip().splitlines()[-12:])
            for secret in ctx.metadata.get("secret_env", {}).values():
                if isinstance(secret, str) and secret:
                    stderr = stderr.replace(secret, "[REDACTED]")
            detail = (": " + stderr[-400:]) if stderr else ""
            raise RuntimeError(f"Pulumi {args[0]} failed (exit {result.returncode}){detail}")
        return result

    def _docker_runner(self, args, *, unit, ctx, program, aws, plan_dir, writable, baseline):
        cfg = unit.engine_config
        projection, _ = self._prepared(ctx, baseline=baseline, program=program)
        network, proxy = check_egress_readiness()
        root = cfg["project_path"]
        env = {"PULUMI_BACKEND_URL": cfg["backend_url"], "AWS_REGION": unit.identity.region}
        if program or args[0] in {"preview", "up"}:
            env["PULUMI_EXPERIMENTAL"] = "true"
        secrets = ctx.metadata.get("secret_env", {})
        names = tuple(secrets)
        if aws and not os.environ.get("AWS_ACCESS_KEY_ID") and not ctx.metadata.get("aws_env"):
            raise ValueError("Pulumi execution requires active AWS credentials")
        command = sandbox.pulumi_command(
            sandbox.image(), projection / "source", "/source" if root == "." else f"/source/{root}", network, proxy,
            sandbox.plugin_dir(), args, env=env, pass_aws=aws, secret_names=names, out_dir=plan_dir,
            out_writable=writable, allowlist=self.egress_allowlist(unit),
        )
        if ctx.metadata.get("pulumi_live_preview"):
            # Obtain a distinct read-only session. The apply session is never exposed to a preflight program.
            policy = self.session_policy(unit, "preview") if os.environ.get("BALLAST_SCOPED_SESSIONS") == "1" else None
            aws_env = assume_plan_session({"region": unit.identity.region, "plan_role_arn": unit.plan_role_arn}, policy)
        else:
            aws_env = {**os.environ, **ctx.metadata.get("aws_env", {})}
        credentials = {k: v for k, v in aws_env.items()
                       if aws and k in {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}}
        process_env = {**sandbox.docker_env(), **credentials, **secrets}
        return sandbox.run(command, timeout=ctx.timeout_seconds, env=process_env)

    def _ensure_version(self, unit, ctx):
        if ctx.metadata.get("_pulumi_version_ok"):
            return
        out = self._invoke(unit, ctx, ["version"], aws=False).stdout.decode().strip()
        wanted = unit.engine_config["pulumi_version"]
        approved = [v.strip() for v in os.environ.get("BALLAST_PULUMI_APPROVED_VERSIONS", "").split(",") if v.strip()]
        if out.removeprefix("v") != wanted or (approved and wanted not in approved):
            raise ValueError(f"Pulumi CLI version {out!r} does not match the bound version {wanted}")
        ctx.metadata["_pulumi_version_ok"] = True

    def _export(self, unit, ctx):
        out = self._invoke(unit, ctx, ["stack", "export", "--stack", unit.identity.workspace, "--non-interactive"]).stdout
        try:
            document = json.loads(out)
        except ValueError as exc:
            raise ValueError("Pulumi returned an unreadable state checkpoint") from exc
        deployment = document.get("deployment") if isinstance(document, dict) else None
        if not isinstance(document, dict) or document.get("version") != 3 or not isinstance(deployment, dict):
            raise ValueError("Pulumi returned an unsupported state checkpoint")
        project, stack = unit.engine_config["project_name"], unit.identity.workspace
        resources = deployment.get("resources") or []
        for resource in resources:
            if not isinstance(resource, dict) or not str(resource.get("urn", "")).startswith(f"urn:pulumi:{stack}::{project}::"):
                raise ValueError("The state checkpoint belongs to a different Pulumi project or stack")
        providers = deployment.get("secrets_providers")
        kind = providers.get("type") if isinstance(providers, dict) else None
        wanted = "passphrase" if unit.engine_config["secrets_provider"] == "passphrase" else "awskms"
        if kind is not None and kind != wanted:
            raise ValueError("The state checkpoint uses a different secrets provider than the binding")
        return document, resources

    def _snapshot(self, unit, ctx, commit):
        document, resources = self._export(unit, ctx)
        manifest = (document["deployment"].get("manifest") or {})
        digest = _sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode())
        return StateSnapshot(commit, unit.identity.state_id, str(manifest.get("time", "")), digest), document, resources

    @staticmethod
    def state_resource_types(resources):
        return {r["type"] for r in resources if isinstance(r.get("type"), str) and not r["type"].startswith("pulumi:")}

    def verify_onboarding(self, unit, ctx):
        self._require_credentials(ctx)
        self._prepared(ctx)
        self._ensure_version(unit, ctx)
        snapshot, _, resources = self._snapshot(unit, ctx, unit.revision)
        if not self.state_resource_types(resources):
            raise ValueError("Expected existing managed resources in the Pulumi stack state")
        doc = parse_document(self._invoke(unit, ctx, drift_args(unit.identity.workspace)).stdout)
        cs = drift_changeset(doc, unit=unit.identity, state=snapshot)
        if cs.completeness.errored:
            raise ValueError("Pulumi refresh preview failed under the plan role")
        self._same_state(unit, ctx, snapshot)
        return snapshot

    def _same_state(self, unit, ctx, expected, message="Pulumi state checkpoint changed"):
        current, _, _ = self._snapshot(unit, ctx, expected.commit_sha)
        if current != expected:
            raise ValueError(message)
        return current

    def drift(self, unit, ctx):
        self._require_credentials(ctx)
        self._ensure_version(unit, ctx)
        snapshot, _, _ = self._snapshot(unit, ctx, ctx.metadata.get("commit_sha", unit.revision))
        doc = parse_document(self._invoke(unit, ctx, drift_args(unit.identity.workspace)).stdout)
        self._same_state(unit, ctx, snapshot, "Pulumi state changed during the drift scan")
        return drift_changeset(doc, unit=unit.identity, state=snapshot, version=unit.engine_config["pulumi_version"])

    def _markers(self, unit):
        return tuple(m for role in (unit.plan_role_arn, unit.apply_role_arn) if role
                     for m in (role, role.rsplit("/", 1)[-1]))

    def _targets(self, unit, addresses):
        prefix = f"urn:pulumi:{unit.identity.workspace}::{unit.engine_config['project_name']}::"
        for urn in addresses:
            if not isinstance(urn, str) or not urn.startswith(prefix) or not re.fullmatch(r"urn:pulumi:[^\s\"'`;|&<>$]+", urn):
                raise ValueError(f"Invalid Pulumi target URN: {urn!r}")
        return tuple(addresses)

    def _require_restore(self, unit):
        if not restore_enabled():
            raise ValueError("Pulumi Restore AWS is disabled. Set BALLAST_ENABLE_PULUMI_RESTORE=true on the central runner "
                             "to enable it, or use Update IaC instead.")
        if not unit.apply_role_arn:
            raise ValueError("Pulumi restore requires an apply role binding")

    def preview(self, unit, revision, ctx):
        self._require_credentials(ctx)
        restore = revision.mode == "restore"
        if restore:
            self._require_restore(unit)
        targets = self._targets(unit, revision.target_addresses) if restore else ()
        stack = unit.identity.workspace
        self._prepared(ctx, program=True)
        self._ensure_version(unit, ctx)
        snapshot, _, _ = self._snapshot(unit, ctx, revision.commit_sha)
        for field in ("lineage", "serial"):
            expected = ctx.metadata.get(f"expected_{field}")
            if expected is not None and str(getattr(snapshot, field)) != str(expected):
                raise ValueError(f"Reviewed Pulumi state {field} changed. Sync a fresh scan.")
        baseline = None
        if revision.baseline_commit_sha:
            self._prepared(ctx, baseline=True, program=True)
            doc = parse_document(self._invoke(unit, ctx, preview_args(stack), program=True, baseline=True).stdout)
            baseline = preview_changeset(doc, unit=unit.identity, state=replace(snapshot, commit_sha=revision.baseline_commit_sha),
                                         mode="preview", markers=self._markers(unit), version=unit.engine_config["pulumi_version"])
            self._same_state(unit, ctx, snapshot, "Pulumi state changed while previewing the baseline")
        plan_dir = None
        if restore:
            plan_dir = Path(ctx.work_dir) / f"pulumi-plan-{uuid4().hex}"
            plan_dir.mkdir(parents=True, mode=0o700)
        artifact = None
        try:
            args = preview_args(stack, plan=f"/out/{PLAN_NAME}" if restore else None, targets=targets)
            result = self._invoke(unit, ctx, args, program=True, plan_dir=plan_dir, writable=True)
            doc = parse_document(result.stdout)
            changeset = preview_changeset(
                doc, unit=unit.identity, state=snapshot, mode="restore_plan" if restore else "preview",
                markers=self._markers(unit), targeted=bool(targets), version=unit.engine_config["pulumi_version"])
            self._same_state(unit, ctx, snapshot, "Pulumi state changed while previewing")
            if restore:
                changeset = self._with_refresh_drift(unit, ctx, changeset, snapshot, targets)
                artifact = self._artifact(unit, changeset, snapshot, plan_dir, targets)
        finally:
            if plan_dir is not None and artifact is None:
                shutil.rmtree(plan_dir)
        return PreviewResult(changeset, artifact, baseline)

    def _with_refresh_drift(self, unit, ctx, changeset, snapshot, targets):
        """Attach the refresh drift of the targeted resources.

        ``pulumi preview --refresh --json`` does not list the refresh steps, so the drift that the reviewer approved
        comes from the same read-only refresh preview the scan uses, limited to the reviewed target resources.
        """
        doc = parse_document(self._invoke(unit, ctx, drift_args(unit.identity.workspace)).stdout)
        drift = drift_changeset(doc, unit=unit.identity, state=snapshot, version=unit.engine_config["pulumi_version"])
        if drift.completeness.errored:
            raise ValueError("Pulumi refresh preview failed under the plan role")
        wanted = set(targets)
        by_urn = {c.address: c for c in changeset.resource_changes}
        entries = tuple(replace(e, restore_actions=by_urn[e.address].actions if e.address in by_urn else None)
                        for e in drift.drift_entries if not wanted or e.address in wanted)
        return replace(changeset, drift_entries=entries)

    def _artifact(self, unit, changeset, snapshot, plan_dir, targets):
        plan_path = plan_dir / PLAN_NAME
        if changeset.completeness.errored or not changeset.completeness.applyable:
            return None
        if not plan_path.is_file() or plan_path.is_symlink() or plan_path.stat().st_size > 64_000_000:
            raise ValueError("Pulumi did not write a usable saved plan")
        data = plan_path.read_bytes()
        operations = _tag_operations(changeset)
        _apply_policy(unit, data, operations)
        return ReviewedArtifact(
            self.engine, "pulumi_update_plan_json", changeset.unit, snapshot, changeset.signature(), _sha256(data),
            local_path=plan_path, expires_at=(_now() + timedelta(hours=24)).isoformat(),
            metadata={"targets": list(targets), "apply_operations": operations,
                      "plan_name": PLAN_NAME, "applied_urns": sorted(c.address for c in changeset.resource_changes
                                                                     if c.has_effective_operation)},
        )

    def discard_review(self, unit, artifact, ctx):
        if artifact.local_path and artifact.local_path.parent.name.startswith("pulumi-plan-"):
            shutil.rmtree(artifact.local_path.parent, ignore_errors=True)

    def apply_reviewed(self, unit, artifact, ctx):
        self._require_credentials(ctx)
        self._require_restore(unit)
        if (artifact.engine != self.engine or artifact.artifact_kind != "pulumi_update_plan_json" or
                artifact.unit.signature_dict() != unit.identity.signature_dict() or not artifact.local_path or
                not artifact.expires_at or datetime.fromisoformat(artifact.expires_at) <= _now() or
                not artifact.state.commit_sha or ctx.metadata.get("commit_sha") != artifact.state.commit_sha):
            raise ValueError("Invalid or expired Pulumi reviewed artifact")
        path = Path(artifact.local_path)
        if not path.is_file() or path.is_symlink():
            raise ValueError("The reviewed Pulumi plan is missing")
        data = path.read_bytes()
        if _sha256(data) != artifact.artifact_digest:
            raise ValueError("The saved Pulumi plan changed after review")
        operations = artifact.metadata.get("apply_operations")
        _apply_policy(unit, data, operations)
        stack = unit.identity.workspace
        targets = self._targets(unit, tuple(artifact.metadata.get("targets", ())))
        self._prepared(ctx, program=True)
        self._ensure_version(unit, ctx)
        self._same_state(unit, ctx, artifact.state, "The Pulumi state checkpoint changed since review")
        # Preflight. This preview refreshes in memory only, under a read-only plan session, so no checkpoint
        # is written. Its signature covers every operation and every refresh drift entry, so a match proves
        # the refresh inside ``up`` records exactly the drift that was reviewed.
        preview_ctx = replace(ctx, metadata={**ctx.metadata, "pulumi_live_preview": True})
        doc = parse_document(self._invoke(unit, preview_ctx, preview_args(stack, targets=targets), program=True).stdout)
        current = preview_changeset(
            doc, unit=unit.identity, state=artifact.state, mode="restore_plan",
            markers=self._markers(unit), targeted=bool(targets), version=unit.engine_config["pulumi_version"],
        )
        current = self._with_refresh_drift(unit, preview_ctx, current, artifact.state, targets)
        if not current.completeness.applyable or current.signature() != artifact.changeset_signature:
            raise ValueError("The live Pulumi preview no longer matches the reviewed operations")
        if _tag_operations(current) != operations:
            raise ValueError("The live Pulumi preview no longer matches the reviewed apply permissions")
        self._same_state(unit, ctx, artifact.state, "The Pulumi state checkpoint changed during apply preflight")
        # Only the verified bytes are mounted, in a private per-attempt directory that is always removed.
        # Nothing from the checkpoint is written to disk.
        with TemporaryDirectory(prefix="pulumi-apply-", dir=ctx.work_dir) as temp:
            apply_dir = Path(temp)
            (apply_dir / PLAN_NAME).write_bytes(data)
            try:
                self._invoke(unit, ctx, up_args(stack, f"/out/{PLAN_NAME}", targets), program=True, plan_dir=apply_dir)
            except Exception as exc:
                raise RuntimeError(f"{exc}. {self._partial_outcome(unit, ctx, artifact.state)}") from exc
        post, _, _ = self._snapshot(unit, ctx, artifact.state.commit_sha)
        return ApplyResult(True, post, tuple(artifact.metadata.get("applied_urns", targets)))

    def _partial_outcome(self, unit, ctx, reviewed):
        """Say whether a failed update left a written checkpoint, so nobody retries blindly."""
        try:
            current, _, _ = self._snapshot(unit, ctx, reviewed.commit_sha)
        except Exception:
            return "The Pulumi checkpoint could not be read afterwards, so a partial update cannot be ruled out."
        if current == reviewed:
            return "The Pulumi checkpoint is unchanged."
        return ("The Pulumi checkpoint changed before the failure, so the update may be partial. "
                "Run a fresh drift scan before retrying.")

    def verify(self, unit, expected_addresses, pre_state, ctx):
        self._require_credentials(ctx)
        self._ensure_version(unit, ctx)
        snapshot, _, resources = self._snapshot(unit, ctx, pre_state.commit_sha)
        if snapshot.lineage != pre_state.lineage:
            raise ValueError("Pulumi verification found a different stack")
        result = self._invoke(unit, ctx, verify_args(unit.identity.workspace), allow_nonzero=True)
        doc = parse_document(result.stdout)
        cs = drift_changeset(doc, unit=unit.identity, state=snapshot, mode="verify")
        if result.returncode and not cs.completeness.errored and not cs.drift_entries:
            cs = replace(cs, completeness=replace(cs.completeness, complete=False, errored=True,
                                                  error_messages=(f"Pulumi exited with status {result.returncode}",)))
        self._same_state(unit, ctx, snapshot, "Pulumi state changed during verification")
        missing = sorted(set(expected_addresses) - {r["urn"] for r in resources})
        if missing:
            cs = replace(cs, completeness=replace(cs.completeness, complete=False, unchecked_resources=tuple(missing)))
        return cs
