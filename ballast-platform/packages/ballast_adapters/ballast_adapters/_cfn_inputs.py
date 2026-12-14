"""Static inspection and binding validation for the CloudFormation family."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import PurePosixPath

import yaml

from ballast_policy.changeset import UnitIdentity
from ballast_policy.compatibility import CAPABILITY_NAMES, CompatibilityRule, RuleLocation, build_compatibility_report

from .base import AdapterCapabilities, BoundUnit, ConsumerResolution, DetectedUnit, RepoTree, StaticCheckResult, UnregisteredConsumer

CFN_ENGINES = {"cloudformation", "sam", "cdk"}
TRANSFORMS = {"AWS::Serverless-2016-10-31", "AWS::LanguageExtensions"}
RESOURCE_TYPE = r"AWS::[A-Za-z0-9]+::[A-Za-z0-9]+"
IGNORED = {".git", ".github", ".terraform", "node_modules", "cdk.out", ".aws-sam", ".venv", ".aws", ".ssh"}
UNCHECKED = {"AWS::CloudFormation::Stack", "AWS::CDK::Metadata", "AWS::IAM::Policy", "AWS::IAM::UserToGroupAddition"}
READ_ACTIONS = {
    "AWS::EC2::Instance": ("ec2:DescribeInstances", "ec2:DescribeInstanceAttribute", "ec2:DescribeTags"),
    "AWS::EC2::SecurityGroup": ("ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules"),
    "AWS::EC2::SecurityGroupIngress": ("ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules"),
    "AWS::EC2::SecurityGroupEgress": ("ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules"),
    "AWS::EC2::Subnet": ("ec2:DescribeSubnets", "ec2:DescribeTags"),
    "AWS::EC2::VPC": ("ec2:DescribeVpcs", "ec2:DescribeVpcAttribute", "ec2:DescribeTags"),
    "AWS::RDS::DBInstance": ("rds:DescribeDBInstances", "rds:ListTagsForResource"),
    "AWS::RDS::DBCluster": ("rds:DescribeDBClusters", "rds:ListTagsForResource"),
    "AWS::DynamoDB::Table": ("dynamodb:DescribeTable", "dynamodb:DescribeTimeToLive", "dynamodb:ListTagsOfResource"),
    "AWS::IAM::Role": ("iam:GetRole", "iam:ListRoleTags", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies"),
    "AWS::IAM::ManagedPolicy": ("iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListEntitiesForPolicy"),
    "AWS::Lambda::Function": ("lambda:GetFunction", "lambda:GetFunctionConcurrency", "lambda:ListTags"),
    "AWS::Lambda::Permission": ("lambda:GetPolicy",),
    "AWS::Logs::LogGroup": ("logs:DescribeLogGroups", "logs:ListTagsForResource"),
    "AWS::S3::Bucket": (
        "s3:GetBucketTagging", "s3:GetBucketVersioning", "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration", "s3:GetBucketAcl", "s3:GetBucketCORS",
        "s3:GetBucketLogging", "s3:GetBucketNotification", "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketOwnershipControls", "s3:GetBucketPolicy", "s3:GetBucketWebsite",
        "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration",
    ),
    "AWS::S3::BucketPolicy": ("s3:GetBucketPolicy",),
    "AWS::SNS::Topic": ("sns:GetTopicAttributes", "sns:ListTagsForResource"),
    "AWS::SQS::Queue": ("sqs:GetQueueAttributes", "sqs:ListQueueTags"),
}


def match(value, pattern, field):
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.ASCII):
        raise ValueError(f"Invalid CloudFormation binding {field}")
    return value


def safe_path(value, *, directory=False):
    if directory and value == ".":
        return value
    match(value, r"[A-Za-z0-9_.@+/-]{1,512}", "path")
    if any(p in {"", ".", ".."} for p in value.split("/")):
        raise ValueError("CloudFormation paths must be repository-relative")
    return value


def partition_for(region):
    for prefix, partition in (("cn-", "aws-cn"), ("us-gov-", "aws-us-gov"), ("us-iso-", "aws-iso"),
                              ("us-isob-", "aws-iso-b"), ("eu-isoe-", "aws-iso-e"), ("us-isof-", "aws-iso-f")):
        if region.startswith(prefix):
            return partition
    return "aws"


def read_file(root, relative, limit=524_288):
    path = root
    for part in safe_path(relative).split("/"):
        path /= part
        if path.is_symlink():
            raise ValueError("Symlinks are prohibited in CloudFormation inputs")
    if not path.is_file():
        raise ValueError(f"CloudFormation input missing: {relative}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"CloudFormation input exceeds size limit: {relative}")
    return data.decode("utf-8-sig")


class _TemplateLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are unsupported in CloudFormation templates")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value) or any(not isinstance(k, str) for k in mapping):
            raise ValueError("CloudFormation templates require unique string keys")
        return mapping


_TemplateLoader.yaml_implicit_resolvers = {
    start: [(tag, regex) for tag, regex in entries if tag not in
            {"tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:bool"}]
    for start, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_TemplateLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false|True|False|TRUE|FALSE)$"), list("tTfF")
)


def _intrinsic(loader, tag, node):
    if tag not in {"Ref", "Condition", "Base64", "Cidr", "FindInMap", "GetAtt", "GetAZs",
                   "ImportValue", "Join", "Select", "Split", "Sub", "Transform", "And", "Equals",
                   "If", "Not", "Or", "Length", "ToJsonString"}:
        raise ValueError("Unsupported CloudFormation YAML tag")
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node)
    else:
        value = loader.construct_mapping(node)
    if tag == "GetAtt" and isinstance(value, str):
        value = value.split(".", 1)
    return {tag if tag in {"Ref", "Condition"} else f"Fn::{tag}": value}


_TemplateLoader.add_multi_constructor("!", _intrinsic)


def load_template(body):
    try:
        template = body if isinstance(body, dict) else yaml.load(body, Loader=_TemplateLoader)
        if not isinstance(template, dict):
            raise ValueError("Expected a CloudFormation template mapping")
        json.dumps(template, allow_nan=False)
    except (yaml.YAMLError, RecursionError, TypeError) as exc:
        raise ValueError("Invalid CloudFormation YAML or JSON template") from exc
    return template


def transforms(template):
    value = template.get("Transform", [])
    return value if isinstance(value, list) else [value]


def resources(template):
    result = template.get("Resources", {})
    if not isinstance(result, dict) or any(not isinstance(r, dict) for r in result.values()):
        raise ValueError("Invalid CloudFormation Resources")
    return result


def _walk(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key, child
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def template_errors(template, nested):
    errors = []
    if any(not isinstance(t, str) or t not in TRANSFORMS for t in transforms(template)):
        errors.append(("CFN_MACRO", "This template uses a custom CloudFormation transform."))
    for key, value in _walk(template):
        if key == "Fn::Transform" and (not isinstance(value, dict) or not isinstance(value.get("Name"), str)
                                      or value["Name"] not in TRANSFORMS):
            errors.append(("CFN_MACRO", "This template uses an inline custom macro or AWS::Include."))
        if key.startswith("Fn::ForEach::"):
            errors.append(("CFN_DYNAMIC_TEMPLATE", "Fn::ForEach expands resources during CloudFormation processing."))
        if isinstance(value, str) and "{{resolve:" in value:
            errors.append(("CFN_DYNAMIC_SECRET", "CloudFormation dynamic references require manual review."))
    for address, resource in resources(template).items():
        kind = resource.get("Type")
        if not isinstance(kind, str) or not re.fullmatch(RESOURCE_TYPE, kind) or kind in {
            "AWS::CloudFormation::Macro", "AWS::CloudFormation::CustomResource", "AWS::CloudFormation::StackSet",
        }:
            errors.append(("CFN_CUSTOM_RESOURCE", "Custom resource providers, macros and StackSets may have limited drift coverage."))
        if kind in ("AWS::CloudFormation::Stack", "AWS::Serverless::Application") and address not in nested:
            errors.append(("CFN_NESTED_BINDING", "This nested stack has no child stack binding."))
    return list(dict.fromkeys(errors))


def asset_inputs(template):
    assets = {}
    for address, resource in resources(template).items():
        props = resource.get("Properties", {})
        kind = resource.get("Type", "")
        if kind.startswith("AWS::Serverless::"):
            for key in ("CodeUri", "ContentUri", "DefinitionUri", "ImageUri"):
                if key not in props:
                    continue
                value = props[key]
                if isinstance(value, str) and key != "ImageUri" and not value.startswith("s3://"):
                    raise ValueError("SAM local assets require packaging outside Ballast")
                assets[address, key] = value
        if kind in {"AWS::Lambda::Function", "AWS::Lambda::LayerVersion"}:
            for key in ("Code", "Content"):
                value = props.get(key)
                if isinstance(value, dict) and "ZipFile" not in value:
                    assets[address, key] = value
        metadata = resource.get("Metadata", {})
        if isinstance(metadata, dict) and "aws:asset:path" in metadata:
            assets[address, "Metadata"] = metadata
    return assets


def git_tree(repo, revision):
    rows = subprocess.check_output(["git", "-C", str(repo), "ls-tree", "-r", "-z", revision])
    entries = {}
    for row in rows.decode("utf-8").split("\0"):
        if row:
            mode, path = row.split("\t", 1)
            entries[path] = mode.split()[0]

    def reader(path):
        if entries.get(path) not in {"100644", "100755"}:
            raise ValueError("Repository input is a symlink or submodule")
        return subprocess.check_output(["git", "-C", str(repo), "show", f"{revision}:{path}"]).decode("utf-8-sig")

    return RepoTree("", "", revision, frozenset(entries), reader=reader), entries


def _unique_unit_names(units: list[DetectedUnit]) -> list[DetectedUnit]:
    """Give templates that share a directory and file stem distinct unit names (stack.yaml vs stack.json)."""
    from dataclasses import replace

    counts: dict[tuple[str, str], int] = {}
    for unit in units:
        key = (unit.path, unit.suggested_workspace)
        counts[key] = counts.get(key, 0) + 1
    out = []
    for unit in units:
        if counts[(unit.path, unit.suggested_workspace)] > 1 and unit.evidence_files:
            name = PurePosixPath(unit.evidence_files[0]).name.replace(".", "-")
            unit = replace(unit, suggested_workspace=name)
        out.append(unit)
    return out


class StackInputs:
    engine = "cloudformation"
    _extra_fields = {"template_path"}

    def capabilities(self):
        return AdapterCapabilities(True, True, True, False, False, self.engine == "cdk", False)

    def _detect_template(self, template):
        return ("AWS::Serverless-2016-10-31" not in transforms(template) and
                ("AWSTemplateFormatVersion" in template or any(
                    str(r.get("Type", "")).startswith("AWS::") for r in resources(template).values())))

    def detect(self, repo_tree):
        if not repo_tree.can_read_text():
            return []
        units = []
        for path in sorted(repo_tree.files):
            file = PurePosixPath(path)
            if file.suffix.lower() not in {".yaml", ".yml", ".json", ".template"} or IGNORED.intersection(file.parts):
                continue
            try:
                template = load_template(repo_tree.read_text(path))
                if self._detect_template(template):
                    units.append(self._detected_unit(repo_tree, path, template))
            except (ValueError, OSError, RuntimeError, RecursionError):
                continue
        return _unique_unit_names(units)

    def _detected_unit(self, tree, path, template):
        file = PurePosixPath(path)
        return DetectedUnit(self.engine, str(file.parent), file.stem, (path,), {"template_path": path})

    def validate_binding(self, raw):
        common = {
            "engine", "repo", "branch", "revision", "root", "path", "workspace", "environment",
            "account_id", "region", "plan_role_arn", "apply_role_arn", "runner", "engine_config",
            "target_id", "state_id",
        }
        specific = {"stack_name", "stack_arn", "stack_role_arn", "capabilities", "parameter_files",
                    "resource_types", "nested_stacks", "drift_revert_enabled"} | self._extra_fields
        if raw.get("engine", self.engine) != self.engine or raw.get("runner", "central") != "central":
            raise ValueError("CloudFormation-family targets require their registered central adapter")
        cfg = raw.get("engine_config")
        if not isinstance(cfg, dict):
            raise ValueError("CloudFormation binding requires engine_config")
        unknown = (raw.keys() - common) | (cfg.keys() - specific)
        if unknown:
            raise ValueError(f"Unknown binding fields: {sorted(unknown)}")
        cfg = dict(cfg)
        account = match(raw.get("account_id"), r"[0-9]{12}", "account_id")
        region = match(raw.get("region"), r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", "region")
        partition = partition_for(region)
        name = match(cfg.get("stack_name"), r"[A-Za-z][A-Za-z0-9-]{0,127}", "stack_name")
        arn_base = f"arn:{partition}:cloudformation:{region}:{account}:stack/"
        stack_prefix = arn_base + name + "/"
        stack_arn = cfg.get("stack_arn") or raw.get("state_id")
        if stack_arn:
            match(stack_arn, re.escape(stack_prefix) + r"[A-Za-z0-9-]+", "stack_arn")
        if raw.get("state_id") and raw["state_id"] != stack_arn:
            raise ValueError("CloudFormation state_id disagrees with stack ARN")
        cfg["stack_arn"] = stack_arn
        if raw.get("workspace") not in (None, name):
            raise ValueError("Workspace must equal the bound CloudFormation stack name")

        role_pattern = rf"arn:{partition}:iam::{account}:role/[A-Za-z0-9+=,.@_/-]+"
        plan = match(raw.get("plan_role_arn"), role_pattern, "plan_role_arn")
        apply = raw.get("apply_role_arn") or None
        if apply:
            match(apply, role_pattern, "apply_role_arn")
            if apply == plan:
                raise ValueError("CloudFormation plan and apply roles must be distinct")
        if cfg.get("stack_role_arn"):
            match(cfg["stack_role_arn"], role_pattern, "stack_role_arn")
            if cfg["stack_role_arn"] in {plan, apply}:
                raise ValueError("CloudFormation service role must be distinct from Ballast runner roles")
        if "drift_revert_enabled" in cfg and type(cfg["drift_revert_enabled"]) is not bool:
            raise ValueError("drift_revert_enabled must be boolean")
        for key in ("capabilities", "parameter_files", "resource_types"):
            value = cfg.get(key, [])
            if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
                raise ValueError(f"{key} must be an array of strings")
            cfg[key] = list(dict.fromkeys(value))
        if set(cfg["capabilities"]) - {"CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"}:
            raise ValueError("Unrecognized CloudFormation capability")
        for path in cfg["parameter_files"]:
            safe_path(path)
        for kind in cfg["resource_types"]:
            match(kind, RESOURCE_TYPE, "resource_types")

        nested = cfg.get("nested_stacks", {})
        if not isinstance(nested, dict):
            raise ValueError("nested_stacks must map logical IDs to deployed child stack ARNs")
        for address, arn in nested.items():
            match(address, r"[A-Za-z][A-Za-z0-9]*", "nested logical ID")
            match(arn, re.escape(arn_base) + r"[A-Za-z][A-Za-z0-9-]{0,127}/[A-Za-z0-9-]+", "nested ARN")
        if len(set(nested.values())) != len(nested) or any(arn.startswith(stack_prefix) for arn in nested.values()):
            raise ValueError("Nested stack ARNs must be distinct child stacks")
        cfg["nested_stacks"] = dict(nested)

        path = safe_path(raw.get("path", raw.get("root", ".")), directory=True)
        if "root" in raw and raw["root"] != path:
            raise ValueError("CloudFormation root disagrees with path")
        self._validate_config(cfg, path)
        repo = match(raw.get("repo"), r"[\w.-]+/[\w.-]+", "repo").lower()
        branch = match(raw.get("branch", "main"), r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}", "branch")
        if ".." in branch or any(not p or p.startswith(".") or p.endswith(".lock") for p in branch.split("/")):
            raise ValueError("Invalid CloudFormation target branch")
        rev = raw.get("revision") or ""
        if rev:
            match(rev, r"[0-9a-f]{40}", "revision")
        target_id = raw.get("target_id")
        if target_id is not None:
            match(target_id, r"[A-Za-z0-9_-]{1,128}", "target_id")
        env = match(raw.get("environment") or name, r"[A-Za-z0-9_.-]{1,128}", "environment")
        identity = UnitIdentity(self.engine, repo, path, name, env, account, region,
                                stack_arn or stack_prefix + "*", cfg.get("cdk_version"), target_id)
        return BoundUnit(target_id, identity, branch, rev, plan, apply, "central", cfg)

    def _validate_config(self, cfg, path):
        template = safe_path(cfg.get("template_path"))
        if str(PurePosixPath(template).parent) != path:
            raise ValueError("CloudFormation template must be directly inside target path")

    def _input_files(self, unit):
        cfg = unit.engine_config
        return {cfg["template_path"], *cfg["parameter_files"]}

    def _compatibility_issues(self, unit, tree):
        cfg = unit.engine_config if isinstance(unit, BoundUnit) else unit.prefill
        template = load_template(tree.read_text(cfg["template_path"]))
        errors = template_errors(template, cfg.get("nested_stacks", {}))
        asset_inputs(template)
        return errors, {r["Type"] for r in resources(template).values() if isinstance(r.get("Type"), str)}

    def compatibility(self, unit, repo_tree):
        bound = isinstance(unit, BoundUnit)
        path = unit.identity.path if bound else unit.path
        try:
            issues, kinds = self._compatibility_issues(unit, repo_tree)
        except (ValueError, RuntimeError, OSError, RecursionError) as exc:
            issues, kinds = [("CFN_INPUT", str(exc))], set()
        rules = [
            CompatibilityRule(code, "security", "blocker" if code == "CFN_INPUT" else "warning",
                              "fail" if code == "CFN_INPUT" else "warn", "Stack input", message,
                              "Review template input and drift coverage for this feature.",
                              (RuleLocation(path),), affects_capabilities=CAPABILITY_NAMES)
            for code, message in issues
        ]
        unchecked = (kinds & UNCHECKED) | (kinds - READ_ACTIONS.keys())
        if unchecked:
            rules.append(CompatibilityRule(
                "CFN_DRIFT_COVERAGE", "drift_coverage", "warning", "warn", "Potential NOT_CHECKED coverage",
                "Confirm drift coverage and read permissions for " + ", ".join(sorted(unchecked)),
                "Run a stack drift scan to verify coverage before requesting restore.",
                (RuleLocation(path),), affects_capabilities=("restore_aws",),
            ))
        return build_compatibility_report(
            engine=self.engine, unit_path=path, revision=repo_tree.revision, rules=rules,
            base_capabilities={
                "drift_scan": True, "update_iac": True, "restore_aws": not (kinds & UNCHECKED) and
                    (not bound or bool(unit.apply_role_arn) and unit.engine_config.get("drift_revert_enabled", True)),
            }, prefill={} if bound else unit.prefill,
        )

    def consumers(self, repo_tree, base_rev, head_rev, changed_paths, registered_units):
        changed = frozenset(changed_paths)
        affected = tuple(u for u in registered_units if u.identity.engine == self.engine and
                         changed & self._input_files(u))
        bound = {p for u in affected for p in self._input_files(u)}
        unregistered = tuple(UnregisteredConsumer(self.engine, u.path, "Unbound changed template", u.evidence_files)
                             for u in self.detect(repo_tree) if (changed - bound).intersection(u.evidence_files))
        return ConsumerResolution(affected, unregistered, (), {}, (), changed & bound)

    def static_security_check(self, unit, repo_dir, base_rev, head_rev, changed_paths, *, mode, protect_adoption):
        tree, entries = git_tree(repo_dir, head_rev)
        errors = [f"Unsafe git mode on {p}" for p in changed_paths if entries.get(p) not in {None, "100644"}]
        errors.extend(f"Changed file is outside the bound stack inputs: {p}"
                      for p in changed_paths if p not in self._input_files(unit))
        if protect_adoption:
            errors.append("CloudFormation attribute adoption is unsupported")
        errors.extend(rule.message for rule in self.compatibility(unit, tree).rules if rule.status == "fail")
        return StaticCheckResult((), tuple(errors), tuple(changed_paths))
