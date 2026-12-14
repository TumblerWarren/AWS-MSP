"""Least-privilege STS session policy derivation from state, config, and bindings."""

from __future__ import annotations

import json
import os
import re
import warnings
from pathlib import Path
from typing import Any, Iterable

from .provider_roles import chained_role_arns

STS_INLINE_POLICY_MAX_CHARS = 2048

_SSM_ARN_RE = re.compile(r"^arn:aws:ssm:([a-z0-9-]+):([0-9]{12}):parameter/(.+)$")
_SM_ARN_RE = re.compile(r"^arn:aws:secretsmanager:([a-z0-9-]+):([0-9]{12}):secret:(.+)$")

#: The plan role may read SSM parameters under this prefix. Each run's session policy narrows it to its own repository.
IAC_SECRET_ROOT = "/ballast/iac-secrets"


def iac_secret_prefix(repo: str) -> str:
    """The SSM path prefix a repository's passphrases must live under: /ballast/iac-secrets/<owner>/<repo>/."""
    owner, _, name = str(repo or "").strip().lower().partition("/")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]*", owner) or not re.fullmatch(r"[a-z0-9_.-]+", name)
            or name in {".", ".."} or "/" in name):
        raise ValueError("A repository in owner/name form is required to scope its secret parameters.")
    return f"{IAC_SECRET_ROOT}/{owner}/{name}/"


def _ssm_path(ref: str) -> str:
    match = _SSM_ARN_RE.fullmatch(ref)
    return "/" + match.group(3).lstrip("/") if match else ref


def validate_passphrase_ref(ref: str, repo: str) -> None:
    """An SSM passphrase must be the parameter /ballast/iac-secrets/<owner>/<repo>/<name> of its own repository."""
    if str(ref).startswith("arn:aws:secretsmanager:"):
        return
    prefix = iac_secret_prefix(repo)
    name = _ssm_path(str(ref))[len(prefix):] if _ssm_path(str(ref)).startswith(prefix) else ""
    if not name or "/" in name or name in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError(f"The passphrase must be an SSM parameter named {prefix}<name>, one level below your repository path.")


def own_repository_ssm_deny(target: dict[str, Any], other_arns: Iterable[str] = ()) -> dict[str, Any]:
    """Session-policy statement: read no SSM parameter outside this repository's own secret path."""
    prefix = iac_secret_prefix(target.get("repo", ""))
    allowed = [f"arn:aws:ssm:{target['region']}:{target['account_id']}:parameter{prefix}*", *other_arns]
    return {"Effect": "Deny", "Action": "ssm:GetParameter", "NotResource": allowed[0] if len(allowed) == 1 else allowed}
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_KMS_ARN_RE = re.compile(r"^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:(?:key|alias)/[A-Za-z0-9/_-]+$")

FLOOR_REGIONAL_READ_ACTIONS: tuple[str, ...] = (
    "ec2:Describe*",
    "ec2:Get*",
    "rds:Describe*",
    "rds:ListTagsForResource",
    "elasticloadbalancing:Describe*",
    "ecs:Describe*",
    "ecs:List*",
    "autoscaling:Describe*",
    "cloudwatch:Describe*",
    "cloudwatch:List*",
    "logs:Describe*",
    "logs:ListTags*",
    "dynamodb:Describe*",
    "dynamodb:List*",
    "events:Describe*",
    "events:List*",
    "cloudcontrol:GetResource",
    "cloudcontrol:ListResources",
    "sns:Get*",
    "sns:List*",
    "sqs:Get*",
    "sqs:List*",
    "kms:Decrypt",
    "kms:Describe*",
    "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus",
    "kms:List*",
    "lambda:Get*",
    "lambda:List*",
)

FLOOR_GLOBAL_READ_ACTIONS: tuple[str, ...] = (
    "iam:Get*",
    "iam:List*",
    "route53:Get*",
    "route53:List*",
    "s3:GetBucket*",
    "s3:GetEncryptionConfiguration",
    "s3:GetLifecycleConfiguration",
    "s3:GetAccelerateConfiguration",
    "s3:GetReplicationConfiguration",
    "s3:ListBucket",
    "s3:ListAllMyBuckets",
    "sts:GetCallerIdentity",
)

# Exact Terraform/AWSCC resource type -> (IAM read actions, is_global)
RESOURCE_TYPE_READ_ACTIONS: dict[str, tuple[tuple[str, ...], bool]] = {
    "aws_s3_account_public_access_block": (("s3:GetAccountPublicAccessBlock",), True),
    "aws_cloudfront_distribution": (("cloudfront:Get*", "cloudfront:List*"), True),
    "aws_cloudfront_origin_access_control": (("cloudfront:Get*", "cloudfront:List*"), True),
    "aws_cloudfront_origin_access_identity": (("cloudfront:Get*", "cloudfront:List*"), True),
    "aws_cloudfront_cache_policy": (("cloudfront:Get*", "cloudfront:List*"), True),
    "aws_cloudfront_function": (("cloudfront:Describe*", "cloudfront:Get*", "cloudfront:List*"), True),
    "aws_wafv2_web_acl": (("wafv2:Get*", "wafv2:List*"), False),
    "aws_wafv2_ip_set": (("wafv2:Get*", "wafv2:List*"), False),
    "aws_wafv2_rule_group": (("wafv2:Get*", "wafv2:List*"), False),
    "aws_ssm_parameter": (("ssm:DescribeParameters", "ssm:ListTagsForResource"), False),
    "aws_secretsmanager_secret": (("secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy", "secretsmanager:ListSecrets"), False),
    "aws_secretsmanager_secret_rotation": (("secretsmanager:DescribeSecret",), False),
    "aws_caller_identity": (("sts:GetCallerIdentity",), True),
    "aws_region": ((), False),
    "aws_availability_zones": (("ec2:DescribeAvailabilityZones",), False),
    "aws_partition": ((), True),
    "aws_organizations_organization": (("organizations:Describe*", "organizations:List*"), True),
    "aws_organizations_account": (("organizations:Describe*", "organizations:List*"), True),
    "aws_organizations_organizational_unit": (("organizations:Describe*", "organizations:List*"), True),
    "aws_organizations_policy": (("organizations:Describe*", "organizations:List*"), True),
    "aws_networkmanager_global_network": (("networkmanager:Describe*", "networkmanager:Get*", "networkmanager:List*"), True),
}

# Service prefix (after aws_ / awscc_) -> (IAM read actions, is_global)
SERVICE_PREFIX_READ_ACTIONS: dict[str, tuple[tuple[str, ...], bool]] = {
    "acm": (("acm:Describe*", "acm:Get*", "acm:List*"), False),
    "acmpca": (("acm-pca:Describe*", "acm-pca:Get*", "acm-pca:List*"), False),
    "alb": (("elasticloadbalancing:Describe*",), False),
    "ami": (("ec2:Describe*",), False),
    "api_gateway": (("apigateway:GET",), False),
    "apigateway": (("apigateway:GET",), False),
    "apigatewayv2": (("apigateway:GET",), False),
    "appautoscaling": (("application-autoscaling:Describe*",), False),
    "athena": (("athena:Get*", "athena:List*"), False),
    "autoscaling": (("autoscaling:Describe*",), False),
    "backup": (("backup:Describe*", "backup:Get*", "backup:List*"), False),
    "batch": (("batch:Describe*", "batch:List*"), False),
    "bedrock": (("bedrock:Get*", "bedrock:List*"), False),
    "budgets": (("budgets:View*", "budgets:Describe*"), True),
    "ce": (("ce:Get*", "ce:Describe*", "ce:List*"), True),
    "cloudformation": (("cloudformation:Describe*", "cloudformation:Get*", "cloudformation:List*"), False),
    "cloudfront": (("cloudfront:Get*", "cloudfront:List*"), True),
    "cloudtrail": (("cloudtrail:Describe*", "cloudtrail:Get*", "cloudtrail:List*"), False),
    "cloudwatch": (("cloudwatch:Describe*", "cloudwatch:List*", "logs:Describe*", "logs:ListTags*"), False),
    "codeartifact": (("codeartifact:Describe*", "codeartifact:Get*", "codeartifact:List*"), False),
    "codebuild": (("codebuild:BatchGet*", "codebuild:List*"), False),
    "codedeploy": (("codedeploy:BatchGet*", "codedeploy:Get*", "codedeploy:List*"), False),
    "codepipeline": (("codepipeline:Get*", "codepipeline:List*"), False),
    "cognito": (("cognito-idp:Describe*", "cognito-idp:Get*", "cognito-idp:List*", "cognito-identity:Describe*"), False),
    "cognito_identity": (("cognito-identity:Describe*", "cognito-identity:Get*", "cognito-identity:List*"), False),
    "config": (("config:Describe*", "config:Get*", "config:List*"), False),
    "datasync": (("datasync:Describe*", "datasync:List*"), False),
    "db": (("rds:Describe*", "rds:ListTagsForResource"), False),
    "default_vpc": (("ec2:Describe*",), False),
    "default_subnet": (("ec2:Describe*",), False),
    "default_security_group": (("ec2:Describe*",), False),
    "dms": (("dms:Describe*", "dms:List*"), False),
    "docdb": (("rds:Describe*", "rds:ListTagsForResource"), False),
    "dx": (("directconnect:Describe*",), False),
    "dynamodb": (("dynamodb:Describe*", "dynamodb:List*"), False),
    "ebs": (("ec2:Describe*",), False),
    "ec2": (("ec2:Describe*", "ec2:Get*"), False),
    "ecr": (("ecr:Describe*", "ecr:Get*", "ecr:List*"), False),
    "ecs": (("ecs:Describe*", "ecs:List*"), False),
    "efs": (("elasticfilesystem:Describe*", "elasticfilesystem:ListTagsForResource"), False),
    "eip": (("ec2:Describe*",), False),
    "eks": (("eks:Describe*", "eks:List*"), False),
    "elasticache": (("elasticache:Describe*", "elasticache:ListTagsForResource"), False),
    "elasticsearch": (("es:Describe*", "es:List*"), False),
    "elb": (("elasticloadbalancing:Describe*",), False),
    "emr": (("elasticmapreduce:Describe*", "elasticmapreduce:List*"), False),
    "events": (("events:Describe*", "events:List*"), False),
    "firehose": (("firehose:Describe*", "firehose:List*"), False),
    "flow_log": (("ec2:Describe*",), False),
    "fsx": (("fsx:Describe*", "fsx:ListTagsForResource"), False),
    "glacier": (("glacier:Describe*", "glacier:Get*", "glacier:List*"), False),
    "glue": (("glue:Get*", "glue:List*"), False),
    "guardduty": (("guardduty:Get*", "guardduty:List*"), False),
    "iam": (("iam:Get*", "iam:List*"), True),
    "instance": (("ec2:Describe*",), False),
    "internet_gateway": (("ec2:Describe*",), False),
    "iot": (("iot:Describe*", "iot:Get*", "iot:List*"), False),
    "key_pair": (("ec2:Describe*",), False),
    "kinesis": (("kinesis:Describe*", "kinesis:List*"), False),
    "kms": (("kms:Decrypt", "kms:Describe*", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:List*"), False),
    "lakeformation": (("lakeformation:Get*", "lakeformation:List*"), False),
    "lambda": (("lambda:Get*", "lambda:List*"), False),
    "launch_template": (("ec2:Describe*",), False),
    "lb": (("elasticloadbalancing:Describe*",), False),
    "logs": (("logs:Describe*", "logs:ListTags*"), False),
    "memorydb": (("memorydb:Describe*", "memorydb:List*"), False),
    "mq": (("mq:Describe*", "mq:List*"), False),
    "msk": (("kafka:Describe*", "kafka:Get*", "kafka:List*"), False),
    "nat_gateway": (("ec2:Describe*",), False),
    "neptune": (("rds:Describe*", "rds:ListTagsForResource"), False),
    "network_acl": (("ec2:Describe*",), False),
    "network_interface": (("ec2:Describe*",), False),
    "networkfirewall": (("network-firewall:Describe*", "network-firewall:List*"), False),
    "networkmanager": (("networkmanager:Describe*", "networkmanager:Get*", "networkmanager:List*"), True),
    "opensearch": (("es:Describe*", "es:List*"), False),
    "opensearchservice": (("es:Describe*", "es:List*"), False),
    "opensearchserverless": (("aoss:BatchGet*", "aoss:Get*", "aoss:List*"), False),
    "organizations": (("organizations:Describe*", "organizations:List*"), True),
    "pipes": (("pipes:Describe*", "pipes:List*"), False),
    "placement_group": (("ec2:Describe*",), False),
    "qldb": (("qldb:Describe*", "qldb:List*"), False),
    "ram": (("ram:Get*", "ram:List*"), False),
    "rds": (("rds:Describe*", "rds:ListTagsForResource"), False),
    "redshift": (("redshift:Describe*",), False),
    "redshiftserverless": (("redshift-serverless:Get*", "redshift-serverless:List*"), False),
    "route": (("ec2:Describe*",), False),
    "route53": (("route53:Get*", "route53:List*"), True),
    "route53resolver": (("route53resolver:Get*", "route53resolver:List*"), False),
    "s3": (("s3:GetBucket*", "s3:ListBucket", "s3:ListAllMyBuckets"), True),
    "s3express": (("s3express:Get*", "s3express:List*"), False),
    "scheduler": (("scheduler:Get*", "scheduler:List*"), False),
    "schemas": (("schemas:Describe*", "schemas:List*"), False),
    "secretsmanager": (("secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy", "secretsmanager:ListSecrets"), False),
    "security_group": (("ec2:Describe*",), False),
    "securityhub": (("securityhub:Describe*", "securityhub:Get*", "securityhub:List*"), False),
    "service_discovery": (("servicediscovery:Get*", "servicediscovery:List*"), False),
    "servicecatalog": (("servicecatalog:Describe*", "servicecatalog:List*"), False),
    "ses": (("ses:Get*", "ses:List*"), False),
    "sesv2": (("ses:Get*", "ses:List*"), False),
    "sfn": (("states:Describe*", "states:List*"), False),
    "signer": (("signer:Get*", "signer:List*"), False),
    "sns": (("sns:Get*", "sns:List*"), False),
    "sqs": (("sqs:Get*", "sqs:List*"), False),
    "ssm": (("ssm:DescribeParameters", "ssm:ListTagsForResource"), False),
    "stepfunctions": (("states:Describe*", "states:List*"), False),
    "subnet": (("ec2:Describe*",), False),
    "synthetics": (("synthetics:Describe*", "synthetics:Get*"), False),
    "timestreamwrite": (("timestream:Describe*", "timestream:List*"), False),
    "transfer": (("transfer:Describe*", "transfer:List*"), False),
    "vpc": (("ec2:Describe*", "ec2:Get*"), False),
    "waf": (("waf:Get*", "waf:List*"), True),
    "wafv2": (("wafv2:Get*", "wafv2:List*"), False),
    "workspaces": (("workspaces:Describe*",), False),
    "xray": (("xray:Get*", "xray:BatchGet*"), False),
}


def actions_for_resource_type(resource_type: str) -> tuple[tuple[str, ...], bool]:
    """Map an AWS/AWSCC Terraform resource type to (read_actions, is_global)."""
    rt = str(resource_type or "").strip()
    if not rt:
        return (), False
    if rt in RESOURCE_TYPE_READ_ACTIONS:
        return RESOURCE_TYPE_READ_ACTIONS[rt]
    if rt.startswith("awscc_"):
        svc = rt[len("awscc_") :].split("_", 1)[0]
        base = SERVICE_PREFIX_READ_ACTIONS.get(svc)
        if base:
            return base
        return ("cloudcontrol:GetResource", "cloudcontrol:ListResources"), False
    if rt.startswith("aws_"):
        rest = rt[len("aws_") :]
        # Longest prefix match first (e.g. kinesis_firehose / api_gateway / cognito_identity)
        for prefix in sorted(SERVICE_PREFIX_READ_ACTIONS, key=len, reverse=True):
            if rest == prefix or rest.startswith(prefix + "_"):
                return SERVICE_PREFIX_READ_ACTIONS[prefix]
    return (), False


def derive_read_actions(resource_types: Iterable[str]) -> tuple[list[str], list[str]]:
    """Derive sorted extra (regional_actions, global_actions) beyond the floor."""
    floor_reg = set(FLOOR_REGIONAL_READ_ACTIONS)
    floor_glb = set(FLOOR_GLOBAL_READ_ACTIONS)
    extra_reg: set[str] = set()
    extra_glb: set[str] = set()

    def _covered(act: str, existing: set[str]) -> bool:
        if act in existing:
            return True
        svc, _, op = act.partition(":")
        return any(
            ex.startswith(svc + ":") and ex.endswith("*") and op.startswith(ex.split(":", 1)[1][:-1])
            for ex in existing
        )

    for rt in resource_types:
        acts, is_global = actions_for_resource_type(rt)
        for act in acts:
            if is_global:
                if not _covered(act, floor_glb):
                    extra_glb.add(act)
            else:
                if not _covered(act, floor_reg):
                    extra_reg.add(act)
    return sorted(extra_reg), sorted(extra_glb)


def extract_state_resource_types(state_doc: dict[str, Any] | None) -> set[str]:
    """Collect managed and data resource types from a Terraform/OpenTofu state JSON."""
    if not isinstance(state_doc, dict):
        return set()
    types: set[str] = set()
    for res in state_doc.get("resources") or []:
        if isinstance(res, dict) and isinstance(res.get("type"), str) and res["type"].strip():
            types.add(res["type"].strip())
    return types


def extract_config_resource_types(root_dir: Path, *, file_suffixes: tuple[str, ...] = (".tf", ".tofu")) -> set[str]:
    """Collect managed and data resource types from local HCL files in root_dir and local modules."""
    try:
        import hcl2
    except ImportError:
        return set()

    types: set[str] = set()
    seen: set[Path] = set()
    todo: list[Path] = [root_dir]
    while todo:
        mod_dir = todo.pop()
        try:
            resolved = mod_dir.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_dir():
            continue
        seen.add(resolved)
        for path in sorted(resolved.iterdir()):
            if not path.is_file() or not path.name.endswith(file_suffixes):
                continue
            try:
                doc = hcl2.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue
            for kind in ("resource", "data"):
                for blk in doc.get(kind) or []:
                    if isinstance(blk, dict):
                        for rtype in blk:
                            if isinstance(rtype, str) and rtype.strip():
                                types.add(rtype.strip())
            for mblk in doc.get("module") or []:
                if isinstance(mblk, dict):
                    for conf in mblk.values():
                        if isinstance(conf, dict):
                            src = conf.get("source")
                            if isinstance(src, str) and src.startswith(("./", "../")):
                                todo.append(resolved / src)
    return types


def approved_secret_prefixes(override: Iterable[str] | None = None) -> tuple[str, ...] | None:
    """Parse BALLAST_APPROVED_SECRET_PREFIXES; never allows bare '/' or '*'."""
    if override is not None:
        raw_items = [str(x).strip() for x in override if str(x).strip()]
    else:
        raw = os.environ.get("BALLAST_APPROVED_SECRET_PREFIXES", "").strip()
        if not raw:
            return None
        if raw.startswith("["):
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("BALLAST_APPROVED_SECRET_PREFIXES JSON must be a list")
            raw_items = [str(x).strip() for x in parsed if str(x).strip()]
        else:
            raw_items = [p.strip() for p in raw.split(",") if p.strip()]
    cleaned: list[str] = []
    for item in raw_items:
        stripped = item.removeprefix("ssm:").removeprefix("secretsmanager:").strip()
        if not stripped or stripped in ("*", "/", "/*", "arn:*"):
            raise ValueError(f"Unsafe BALLAST_APPROVED_SECRET_PREFIXES entry: {item!r}")
        cleaned.append(item)
    return tuple(cleaned) if cleaned else None


def _matches_secret_prefix(source: str, ref: str, prefix: str, target: dict[str, Any]) -> bool:
    if prefix.startswith("ssm:"):
        if source != "ssm":
            return False
        prefix_body = prefix[len("ssm:") :]
    elif prefix.startswith("secretsmanager:"):
        if source != "secretsmanager":
            return False
        prefix_body = prefix[len("secretsmanager:") :]
    else:
        prefix_body = prefix

    candidate = ref
    if source == "ssm":
        m = _SSM_ARN_RE.fullmatch(ref)
        if m:
            reg, acct, path = m.groups()
            if reg != target["region"] or acct != target["account_id"]:
                return False
            if not prefix_body.startswith("arn:"):
                candidate = "/" + path.lstrip("/")
        elif prefix_body.startswith("arn:"):
            norm_path = ref.lstrip("/")
            candidate = f"arn:aws:ssm:{target['region']}:{target['account_id']}:parameter/{norm_path}"
    elif source == "secretsmanager":
        m = _SM_ARN_RE.fullmatch(ref)
        if m:
            reg, acct, name = m.groups()
            if reg != target["region"] or acct != target["account_id"]:
                return False
            if not prefix_body.startswith("arn:"):
                candidate = name
        elif prefix_body.startswith("arn:"):
            candidate = f"arn:aws:secretsmanager:{target['region']}:{target['account_id']}:secret:{ref}"

    if prefix_body.endswith(("/", ":", "-")):
        return candidate.startswith(prefix_body)
    return candidate == prefix_body or candidate.startswith(prefix_body + "/")


def validate_secret_var_allowed(
    source: str,
    ref: str,
    target: dict[str, Any],
    *,
    prefixes_override: Iterable[str] | None = None,
) -> None:
    prefixes = approved_secret_prefixes(prefixes_override)
    if not prefixes:
        raise ValueError(
            "Configure BALLAST_APPROVED_SECRET_PREFIXES before binding secret_vars or passphrase secrets."
        )
    if not any(_matches_secret_prefix(source, ref, p, target) for p in prefixes):
        raise ValueError(
            f"Secret ref {ref!r} ({source}) is not under BALLAST_APPROVED_SECRET_PREFIXES."
        )


def secret_resource_arn(source: str, ref: str, target: dict[str, Any]) -> str:
    if source == "ssm":
        if not re.fullmatch(r"(?:arn:aws:ssm:[a-z0-9-]+:[0-9]{12}:parameter/|/)[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", ref):
            raise ValueError("secret_vars SSM ref must be a literal absolute parameter path or exact ARN")
        if ref.startswith("arn:aws:ssm:"):
            m = _SSM_ARN_RE.fullmatch(ref)
            if not m or m.group(1) != target["region"] or m.group(2) != target["account_id"]:
                raise ValueError(f"SSM secret ARN must match target account/region: {ref!r}")
            return ref
        return f"arn:aws:ssm:{target['region']}:{target['account_id']}:parameter/{ref.lstrip('/')}"
    if source == "secretsmanager":
        match = _SM_ARN_RE.fullmatch(ref)
        if (not match or match.group(1) != target["region"] or match.group(2) != target["account_id"]
                or not re.fullmatch(r"[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}", match.group(3))):
            raise ValueError("secret_vars requires a full Secrets Manager ARN in the target account and region")
        return ref
    raise ValueError(f"Unsupported secret source: {source!r}")


def normalize_remote_state_entries(
    raw: Any,
    *,
    default_bucket: str,
) -> list[tuple[str, str]]:
    """Normalize remote_state_keys into validated exact (bucket, key) tuples."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("Invalid target remote_state_keys")
    entries: list[tuple[str, str]] = []
    for item in raw:
        if isinstance(item, dict):
            if set(item) != {"bucket", "key"} or not all(isinstance(value, str) for value in item.values()):
                raise ValueError("remote_state_keys entries require literal bucket and key")
            bucket = str(item.get("bucket") or default_bucket).strip()
            key = str(item.get("key") or "").strip()
        elif isinstance(item, str):
            text = item.strip()
            if text.startswith("s3://"):
                bucket, _, key = text[len("s3://") :].partition("/")
            else:
                bucket, key = default_bucket, text
        else:
            raise ValueError("Invalid remote_state_keys entry")
        if not _BUCKET_RE.fullmatch(bucket):
            raise ValueError(f"Invalid remote_state_keys bucket: {bucket!r}")
        if (
            not key
            or ".." in key
            or key.startswith("/")
            or "*" in key
            or "?" in key
            or not re.fullmatch(r"[A-Za-z0-9_./:-]+", key, re.ASCII)
        ):
            raise ValueError(f"Invalid remote_state_keys key: {key!r}")
        pair = (bucket, key)
        if pair not in entries:
            entries.append(pair)
    return entries


def _effective_state_key(target: dict[str, Any]) -> str:
    key = target["state_key"]
    if target["workspace"] != "default":
        prefix = (str(target.get("workspace_key_prefix") or "env:").strip() or "env:").rstrip("/")
        key = f"{prefix}/{target['workspace']}/{key}"
    return key


def secret_entries(target: dict[str, Any]) -> list[dict[str, str]]:
    items = list(target.get("secret_vars", []))
    ref = target.get("encryption_passphrase_secret_ref")
    if ref:
        source = "secretsmanager" if ref.startswith("arn:aws:secretsmanager:") else "ssm"
        items.append({"name": "TF_ENCRYPTION", "source": source, "ref": ref})
    return items


def build_session_policy_bundle(
    target: dict[str, Any],
    *,
    state_resource_types: Iterable[str] | None = None,
    config_resource_types: Iterable[str] | None = None,
    prefixes_override: Iterable[str] | None = None,
    include_secrets: bool = True,
    chained: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Build least-privilege inline session policy + optional managed policy ARNs within 2048 chars."""
    bucket_arn = f"arn:aws:s3:::{target['state_bucket']}"
    state_arn = f"{bucket_arn}/{_effective_state_key(target)}"
    remote_pairs = normalize_remote_state_entries(
        target.get("remote_state_keys"),
        default_bucket=target["state_bucket"],
    )
    allowed_s3_arns: list[str] = [state_arn]
    for b, k in remote_pairs:
        arn = f"arn:aws:s3:::{b}/{k}"
        if arn not in allowed_s3_arns:
            allowed_s3_arns.append(arn)
    s3_resource: str | list[str] = allowed_s3_arns[0] if len(allowed_s3_arns) == 1 else allowed_s3_arns

    regions = list(dict.fromkeys([target["region"], target.get("state_region") or target["region"]]))
    for r in [*(target.get("allowed_regions") or []), *(v["region"] for v in (target.get("provider_roles") or {}).values() if v.get("region"))]:
        if r not in regions:
            regions.append(r)
    region_cond: str | list[str] = regions[0] if len(regions) == 1 else sorted(regions)

    all_types = set(state_resource_types or ()) | set(config_resource_types or ())
    extra_reg, extra_glb = derive_read_actions(all_types)

    def _assemble(include_extra: bool) -> dict[str, Any]:
        reg_actions = list(FLOOR_REGIONAL_READ_ACTIONS) + (extra_reg if include_extra else [])
        glb_actions = list(FLOOR_GLOBAL_READ_ACTIONS) + (extra_glb if include_extra else [])
        stmts: list[dict[str, Any]] = [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": s3_resource,
            },
            {
                "Effect": "Allow",
                "Action": reg_actions,
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:RequestedRegion": region_cond}},
            },
            {
                "Effect": "Allow",
                "Action": glb_actions,
                "Resource": "*",
            },
        ]

        assume_roles = sorted(set(chained_role_arns(target, "plan")) if target.get("provider_roles") else {str(r).strip() for r in (target.get("allowed_assume_roles") or []) if str(r).strip()})
        if assume_roles and not chained:
            stmts.append(
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": assume_roles[0] if len(assume_roles) == 1 else assume_roles,
                }
            )

        if target.get("state_role_arn") and not chained:
            stmts.append({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": target["state_role_arn"]})

        ssm_arns: list[str] = []
        elsewhere: list[str] = []
        sm_arns: list[str] = []
        secret_items = secret_entries(target) if include_secrets and not chained else []

        for item in secret_items:
            src = item["source"]
            ref = item["ref"]
            validate_secret_var_allowed(src, ref, target, prefixes_override=prefixes_override)
            arn = secret_resource_arn(src, ref, target)
            if src == "ssm":
                if item["name"] == "TF_ENCRYPTION":
                    validate_passphrase_ref(ref, target.get("repo", ""))
                elif _ssm_path(ref).startswith(IAC_SECRET_ROOT + "/"):
                    if not _ssm_path(ref).startswith(iac_secret_prefix(target.get("repo", ""))):
                        raise ValueError("SSM parameter under /ballast/iac-secrets belongs to another repository.")
                else:
                    elsewhere.append(arn)
            if src == "ssm" and arn not in ssm_arns:
                ssm_arns.append(arn)
            elif src == "secretsmanager" and arn not in sm_arns:
                sm_arns.append(arn)
        if ssm_arns:
            stmts.append(
                {
                    "Effect": "Allow",
                    "Action": "ssm:GetParameter",
                    "Resource": ssm_arns[0] if len(ssm_arns) == 1 else ssm_arns,
                }
            )
        if ssm_arns:
            # The plan role reads /ballast/iac-secrets/*. A run may read only its own repository's path.
            stmts.append(own_repository_ssm_deny(target, elsewhere))
        if sm_arns:
            stmts.append(
                {
                    "Effect": "Allow",
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": sm_arns[0] if len(sm_arns) == 1 else sm_arns,
                }
            )

        kms_arn = str(target.get("encryption_kms_key_arn") or "").strip()
        if kms_arn:
            if not _KMS_ARN_RE.fullmatch(kms_arn):
                raise ValueError(f"Invalid encryption_kms_key_arn: {kms_arn!r}")
            stmts.append(
                {
                    "Effect": "Allow",
                    "Action": ["kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKey"],
                    "Resource": kms_arn,
                }
            )

        stmts.append(
            {
                "Effect": "Deny",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "NotResource": s3_resource,
            }
        )
        return {"Version": "2012-10-17", "Statement": stmts}

    pol = _assemble(include_extra=True)
    packed = json.dumps(pol, separators=(",", ":"))
    if len(packed) <= STS_INLINE_POLICY_MAX_CHARS:
        return pol, []

    raise ValueError(
        f"Session policy exceeds the AWS STS {STS_INLINE_POLICY_MAX_CHARS}-character inline limit "
        f"({len(packed)} chars); reduce per-target rules."
    )


# Explicit restore writes for supported AWS provider types. Unsupported writes
# require a reviewed mapping before the runner can obtain apply credentials.
_RESTORE_WRITES = {
    "aws_instance": {
        "update": "ec2:ModifyInstanceAttribute ec2:ModifyInstanceMetadataOptions ec2:StartInstances ec2:StopInstances ec2:CreateTags ec2:DeleteTags",
        "create": "ec2:RunInstances ec2:CreateTags",
    },
    "aws_security_group": {
        "update": "ec2:AuthorizeSecurityGroupIngress ec2:RevokeSecurityGroupIngress ec2:AuthorizeSecurityGroupEgress ec2:RevokeSecurityGroupEgress ec2:CreateTags ec2:DeleteTags",
        "create": "ec2:CreateSecurityGroup ec2:AuthorizeSecurityGroupIngress ec2:AuthorizeSecurityGroupEgress ec2:RevokeSecurityGroupEgress ec2:CreateTags",
    },
    "aws_security_group_rule": {
        "create": "ec2:AuthorizeSecurityGroupIngress ec2:AuthorizeSecurityGroupEgress",
    },
    "aws_vpc_security_group_ingress_rule": {
        "update": "ec2:ModifySecurityGroupRules ec2:CreateTags ec2:DeleteTags",
        "create": "ec2:AuthorizeSecurityGroupIngress ec2:CreateTags",
    },
    "aws_vpc_security_group_egress_rule": {
        "update": "ec2:ModifySecurityGroupRules ec2:CreateTags ec2:DeleteTags",
        "create": "ec2:AuthorizeSecurityGroupEgress ec2:CreateTags",
    },
    "aws_db_instance": {"update": "rds:ModifyDBInstance rds:AddTagsToResource rds:RemoveTagsFromResource"},
    "aws_s3_bucket": {"update": "s3:PutBucketTagging"},
    "aws_s3_bucket_versioning": {"update": "s3:PutBucketVersioning"},
    "aws_s3_bucket_public_access_block": {
        "create": "s3:PutBucketPublicAccessBlock", "update": "s3:PutBucketPublicAccessBlock",
    },
    "aws_lambda_function": {
        "update": "lambda:UpdateFunctionCode lambda:UpdateFunctionConfiguration lambda:TagResource lambda:UntagResource",
    },
}


def reviewed_operations(changes: Iterable[Any]) -> dict[str, list[str]]:
    operations: dict[str, set[str]] = {}
    for change in changes:
        if not change.is_noop:
            operations.setdefault(change.resource_type, set()).update(change.actions)
    return {kind: sorted(actions) for kind, actions in sorted(operations.items())}


def build_apply_session_policy(
    target: dict[str, Any],
    operations: dict[str, list[str]],
    *,
    state_resource_types: Iterable[str] = (),
    backend: dict[str, Any] | None = None,
    chained: bool = False,
) -> dict[str, Any] | None:
    actions = set()
    for kind, operations_for_type in operations.items():
        for operation in operations_for_type:
            mapped = _RESTORE_WRITES.get(kind, {}).get(operation)
            if not mapped:
                warnings.warn(
                    f"No scoped restore write policy for {operation} on {kind}. Using the reviewed apply role permissions.",
                    stacklevel=2,
                )
                return None
            actions.update(mapped.split())

    def allow(action, resource="*", condition=None):
        statement = {"Effect": "Allow", "Action": action, "Resource": resource}
        if condition:
            statement["Condition"] = condition
        return statement

    regions = sorted({target["region"], *(target.get("allowed_regions") or []), *(v["region"] for v in (target.get("provider_roles") or {}).values() if v.get("region"))})
    region = {"aws:RequestedRegion": regions[0] if len(regions) == 1 else regions}
    account = "${aws:PrincipalAccount}" if chained else target["account_id"]
    regional_reads, global_reads = set(), set()
    for kind in set(state_resource_types) | set(operations):
        reads, is_global = actions_for_resource_type(kind)
        (global_reads if is_global else regional_reads).update(reads)
    read_reg, read_global = sorted(regional_reads), sorted(global_reads)
    statements = []
    if read_reg:
        statements.append(allow(read_reg, condition={"StringEquals": region}))
    if read_global:
        # Object bytes must only come from exact workspace/remote-state keys.
        statements.append(allow(read_global))
    if actions:
        statements.append(allow(sorted(actions), condition={"StringEquals": {**region, "aws:ResourceAccount": account}}))

    if not chained:
        backend = backend or {}
        bucket = target['state_bucket']
        key = _effective_state_key(target)
        state = f"arn:aws:s3:::{bucket}/{key}"
        statements.append(allow(["s3:GetObject", "s3:PutObject"], state))
        prefix = target.get("workspace_key_prefix") or "env:"
        statements.append(allow("s3:ListBucket", f"arn:aws:s3:::{bucket}", {"StringEquals": {"s3:prefix": [key, f"{prefix}/"]}}))
        if backend.get("use_lockfile"):
            statements.append(allow(["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], f"{state}.tflock"))
        table = backend.get("dynamodb_table")
        if table:
            arn = f"arn:aws:dynamodb:{target.get('state_region') or target['region']}:{account}:table/{table}"
            statements.extend([
                allow("dynamodb:DescribeTable", arn),
                allow(["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"], arn,
                      {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": [f"{bucket}/{key}", f"{bucket}/{key}-md5"]}}),
            ])
        kms = {target.get("encryption_kms_key_arn"), backend.get("kms_key_id")} - {"", None}
        if kms:
            if any(not _KMS_ARN_RE.fullmatch(arn) or arn.split(":")[4] != account for arn in kms):
                raise ValueError("Restore requires a pinned KMS key ARN in the target account.")
            statements.append(allow(["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey"], sorted(kms)))
    roles = chained_role_arns(target, "apply") if target.get("provider_roles") else sorted(set(target.get("allowed_assume_roles") or []))
    if not chained and roles:
        statements.append(allow("sts:AssumeRole", roles))


    if chained:
        statements.append({"Effect": "Deny", "Action": ["sts:AssumeRole", "s3:GetObject", "s3:GetObjectVersion"], "Resource": "*"})
    policy = {"Version": "2012-10-17", "Statement": statements}
    length = len(json.dumps(policy, separators=(",", ":")))
    if length > STS_INLINE_POLICY_MAX_CHARS:
        raise ValueError(f"Apply session policy exceeds the AWS STS {STS_INLINE_POLICY_MAX_CHARS}-character inline limit ({length} chars).")
    return policy
