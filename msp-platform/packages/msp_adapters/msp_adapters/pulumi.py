"""Pulumi engine adapter: zero-code drift, isolated previews, and review-bound Restore AWS.

Drift and verification never execute the Pulumi program. Previews and ``up`` do, so
dependencies are installed first in a credential-free container and the program then runs
read-only behind an egress proxy. Restore AWS is off unless ``MSP_ENABLE_PULUMI_RESTORE=true``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from uuid import uuid4

from msp_policy.changeset import ChangeSet, StateSnapshot, UnitIdentity
from msp_policy.compatibility import CAPABILITY_NAMES, CompatibilityRule, RuleLocation, build_compatibility_report

from . import _pulumi_inputs as inputs
from . import _pulumi_sandbox as sandbox
from ._pulumi_changes import drift_changeset, parse_document, preview_changeset, properties, properties_digest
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

PLAN_NAME = "restore.plan.json"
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
    return (env if env is not None else os.environ).get("MSP_ENABLE_PULUMI_RESTORE", "").lower() == "true"


def _now():
    return datetime.now(timezone.utc)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def drift_args(stack: str) -> list[str]:
    """``--run-program`` is deliberately absent: refresh queries providers from checkpointed state only."""
    return ["refresh", "--preview-only", "--json", "--non-interactive", "--color=never", "--stack", stack]


def verify_args(stack: str) -> list[str]:
    return [*drift_args(stack), "--expect-no-changes"]


def preview_args(stack: str, *, plan: str | None = None, targets=()) -> list[str]:
    args = ["preview", "--refresh", "--json", "--diff", "--non-interactive", "--color=never", "--stack", stack]
    if plan:
        args += ["--save-plan", plan]
    for urn in targets:
        args += ["--target", urn]
    return args


def refresh_apply_args(stack: str, targets=()) -> list[str]:
    args = ["refresh", "--yes", "--skip-preview", "--non-interactive", "--color=never", "--stack", stack]
    for urn in targets:
        args += ["--target", urn]
    return args


def up_args(stack: str, plan: str, targets=()) -> list[str]:
    args = ["up", "--plan", plan, "--yes", "--non-interactive", "--color=never", "--stack", stack]
    for urn in targets:
        args += ["--target", urn]
    return args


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
             "help": "Secrets Manager ARN or SSM parameter path under MSP_APPROVED_SECRET_PREFIXES."},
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
            from .session_policy import secret_resource_arn

            source = "secretsmanager" if str(ref).startswith("arn:aws:secretsmanager:") else "ssm"
            secret_resource_arn(source, ref, {"region": region, "account_id": account})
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
            "PULUMI_NPMRC": "Remove .npmrc. MSP installs from its own allow-listed registry proxy.",
            "PULUMI_SECRETS_PROVIDER": "Use awskms:// or a passphrase with a runner-managed secret reference.",
            "PULUMI_STACK_CONFIG": "Remove credential and endpoint overrides from the stack config.",
        }
        categories = {"PULUMI_BACKEND_SUPPORTED": "backend", "PULUMI_LOCKFILE_PRESENT": "dependencies",
                      "PULUMI_SECRETS_PROVIDER": "security", "PULUMI_NPMRC": "security", "PULUMI_STACK_CONFIG": "security"}
        for rule_id, message in issues:
            add(rule_id, categories.get(rule_id, "determinism"), "blocker", "fail", "Unsupported Pulumi input", message,
                hints.get(rule_id, "Remove the unsupported feature."))
        if not cfg.get("backend_url") and not any(i[0] == "PULUMI_BACKEND_SUPPORTED" for i in issues):
            add("PULUMI_BACKEND_SUPPORTED", "backend", "warning", "warn", "Backend not declared",
                "Pulumi.yaml does not declare a backend. MSP supports S3 backends only; Pulumi Cloud is rejected.",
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
        if not restore_enabled():
            add("PULUMI_RESTORE_DISABLED", "restore_support", "info", "skip", "Restore AWS is disabled",
                "Pulumi Restore AWS ships disabled. Drift scans and Update IaC gates still work.",
                "Set MSP_ENABLE_PULUMI_RESTORE=true on the central runner after reviewing docs/pulumi-operations.md.",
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
        return StaticCheckResult(tuple(dict.fromkeys(errors)), (), tuple(changed_paths))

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
        if phase not in {"verify", "drift", "preview", "apply"}:
            raise ValueError(f"Unknown Pulumi session phase {phase!r}")
        return inputs.build_policy(unit, phase, state_resource_types)

    def passphrase_session_policy(self, unit):
        """Runner-only policy for reading the passphrase secret. It is never given to program containers."""
        ref = unit.engine_config.get("passphrase_secret_ref")
        if not ref:
            raise ValueError("This Pulumi binding has no passphrase secret")
        from .session_policy import secret_resource_arn

        source = "secretsmanager" if ref.startswith("arn:aws:secretsmanager:") else "ssm"
        arn = secret_resource_arn(source, ref, {"region": unit.identity.region, "account_id": unit.identity.account_id})
        action = "secretsmanager:GetSecretValue" if source == "secretsmanager" else "ssm:GetParameter"
        return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": arn}]}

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
        projection = Path(ctx.metadata.get("projection", ctx.work_dir / "msp-projection"))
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
        if issues:
            raise ValueError("; ".join(message for _, message in issues))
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
                  "executes_program": executes, "install": install, "commit_sha": revision.commit_sha}
        (projection / "pulumi-input.json").write_text(json.dumps(record), encoding="utf-8")
        return {"projection": str(projection), "resource_types": list(cfg.get("resource_types", ())),
                "executes_program": executes, "region_vars": []}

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
            if mode != "100644" or stage != "0" or parts.name in _FORBIDDEN_NAMES:
                raise ValueError("Pulumi sandbox input contains a prohibited git mode or configuration")
            if parts.name == ".env" or parts.name.startswith(".env."):
                raise ValueError("Pulumi sandbox input cannot contain environment files")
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
                          ctx.metadata.get("projection", ctx.work_dir / "msp-projection"))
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
            detail = "" if needs_secret else ": " + result.stderr.decode("utf-8", "replace").strip()[-300:]
            raise RuntimeError(f"Pulumi {args[0]} failed (exit {result.returncode}){detail}")
        return result

    def _docker_runner(self, args, *, unit, ctx, program, aws, plan_dir, writable, baseline):
        cfg = unit.engine_config
        projection, _ = self._prepared(ctx, baseline=baseline, program=program)
        network, proxy = sandbox.egress_settings()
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
        credentials = {k: v for k, v in {**os.environ, **ctx.metadata.get("aws_env", {})}.items()
                       if aws and k in {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}}
        process_env = {**sandbox.docker_env(), **credentials, **secrets}
        return sandbox.run(command, timeout=ctx.timeout_seconds, env=process_env)

    def _ensure_version(self, unit, ctx):
        if ctx.metadata.get("_pulumi_version_ok"):
            return
        out = self._invoke(unit, ctx, ["version"], aws=False).stdout.decode().strip()
        wanted = unit.engine_config["pulumi_version"]
        approved = [v.strip() for v in os.environ.get("MSP_PULUMI_APPROVED_VERSIONS", "").split(",") if v.strip()]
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
            raise ValueError("Pulumi Restore AWS is disabled. Set MSP_ENABLE_PULUMI_RESTORE=true on the central runner "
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
            plan_dir.mkdir(parents=True)
        args = preview_args(stack, plan=f"/out/{PLAN_NAME}" if restore else None, targets=targets)
        result = self._invoke(unit, ctx, args, program=True, plan_dir=plan_dir, writable=True)
        doc = parse_document(result.stdout)
        changeset = preview_changeset(
            doc, unit=unit.identity, state=snapshot, mode="restore_plan" if restore else "preview",
            markers=self._markers(unit), targeted=bool(targets), version=unit.engine_config["pulumi_version"])
        self._same_state(unit, ctx, snapshot, "Pulumi state changed while previewing")
        artifact = None
        if restore:
            artifact = self._artifact(unit, ctx, changeset, snapshot, plan_dir, targets)
        return PreviewResult(changeset, artifact, baseline)

    def _artifact(self, unit, ctx, changeset, snapshot, plan_dir, targets):
        from ._pulumi_changes import before_digests

        plan_path = plan_dir / PLAN_NAME
        if changeset.completeness.errored or not changeset.completeness.applyable:
            return None
        if not plan_path.is_file() or plan_path.is_symlink() or plan_path.stat().st_size > 64_000_000:
            raise ValueError("Pulumi did not write a usable saved plan")
        data = plan_path.read_bytes()
        try:
            json.loads(data)
        except ValueError as exc:
            raise ValueError("Pulumi wrote an unreadable saved plan") from exc
        return ReviewedArtifact(
            self.engine, "pulumi_update_plan_json", changeset.unit, snapshot, changeset.signature(), _sha256(data),
            local_path=plan_path, expires_at=(_now() + timedelta(hours=24)).isoformat(),
            metadata={"targets": list(targets), "before_digests": before_digests(changeset),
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
        stack = unit.identity.workspace
        targets = self._targets(unit, tuple(artifact.metadata.get("targets", ())))
        self._prepared(ctx, program=True)
        self._ensure_version(unit, ctx)
        # Work from a private copy so the verified bytes are the executed bytes.
        apply_dir = Path(ctx.work_dir) / f"pulumi-apply-{uuid4().hex}"
        apply_dir.mkdir(parents=True)
        (apply_dir / PLAN_NAME).write_bytes(data)
        snapshot, backup, _ = self._snapshot(unit, ctx, artifact.state.commit_sha)
        if snapshot != artifact.state:
            raise ValueError("The Pulumi state checkpoint changed since review")
        fresh = parse_document(self._invoke(unit, ctx, preview_args(stack, targets=targets), program=True).stdout)
        current = preview_changeset(fresh, unit=unit.identity, state=artifact.state, mode="restore_plan",
                                    markers=self._markers(unit), targeted=bool(targets),
                                    version=unit.engine_config["pulumi_version"])
        if not current.completeness.applyable or current.signature() != artifact.changeset_signature:
            raise ValueError("The live Pulumi preview no longer matches the reviewed operations")
        out = Path(ctx.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "pre-apply-checkpoint.json").write_text(json.dumps(backup), encoding="utf-8")
        self._invoke(unit, ctx, refresh_apply_args(stack, targets))
        _, refreshed = self._export(unit, ctx)
        live = {r["urn"]: properties_digest(properties(r, prefer="outputs")) for r in refreshed}
        for urn, expected in artifact.metadata["before_digests"].items():
            if live.get(urn) != expected:
                raise ValueError(f"Refreshed Pulumi state differs from the reviewed state: {urn}")
        if _sha256((apply_dir / PLAN_NAME).read_bytes()) != artifact.artifact_digest:
            raise ValueError("The saved Pulumi plan changed after review")
        self._invoke(unit, ctx, up_args(stack, f"/out/{PLAN_NAME}", targets), program=True, plan_dir=apply_dir)
        post, _, _ = self._snapshot(unit, ctx, artifact.state.commit_sha)
        return ApplyResult(True, post, tuple(artifact.metadata.get("applied_urns", targets)), warnings=(
            "Pulumi refreshed state before applying the saved plan; a pre-apply checkpoint was written.",))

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
