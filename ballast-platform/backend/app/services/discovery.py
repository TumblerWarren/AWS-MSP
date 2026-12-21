"""Unmanaged-resource discovery: live AWS inventory minus what the targets' state files claim.

Deterministic, no AI. Per account and region of the active targets, the live inventory comes from Cloud Control
(``settings.discovery_source`` = ``cloud-control``, the default) or from Resource Explorer when a local index exists
(``resource-explorer``, ``auto``). Resource Explorer indexes in the background, so every candidate it lists is checked with
a Cloud Control GetResource before it becomes or stays a finding. A live resource that no ``ManagedResource`` row claims,
that no exclusion covers, becomes a ``drift_kind = "unmanaged_resource"`` finding. An account is scanned only while
every target deploying into it has a fresh, complete managed inventory (the coverage rule), so a missing inventory
never produces false findings. See docs/design/out-of-band-changes.md, Feature 3.

Reads go through ``readonly_session`` (``<prefix>member-investigator``); nothing here changes AWS.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from ballast_policy import fingerprint

from ..config import Settings
from ..models import DiscoveryIgnore, Finding
from ..store import Store, ignore_is_active
from . import change_source, repo_variables
from .aws_session import readonly_session
from .onboarding import _ACTIVE_TARGET_STATUSES

logger = logging.getLogger(__name__)

DRIFT_KIND = "unmanaged_resource"
#: Attribution (a CloudTrail lookup per finding) runs for at most this many findings per run: new ones first, then retries.
MAX_ATTRIBUTIONS_PER_RUN = 25
#: Resource Explorer candidates are verified with one Cloud Control GetResource each, at most this many per region run.
MAX_EXISTENCE_CHECKS = 200
_MAX_EXISTENCE_ERRORS_LISTED = 10
_NOT_FOUND_CODES = frozenset({"ResourceNotFoundException", "NotFound", "ResourceNotFound"})
#: Engines whose scans report a managed inventory (``ManagedResource`` rows).
HCL_ENGINES = frozenset({"terraform", "opentofu", "terragrunt"})
#: Engines whose resources carry the ``aws:cloudformation:stack-id`` tag, so the tag exclusion covers them.
CLOUDFORMATION_ENGINES = frozenset({"cloudformation", "sam", "cdk"})

_SESSION_FACTORY = Callable[[str, str, Any], Any]
_CLIENT_CONFIG = Config(retries={"total_max_attempts": 1}, connect_timeout=5, read_timeout=30)
_MAX_PAGES = 1000
_CREATING_EVENT = re.compile(r"^(Create|Run|Put)")
_ID_LIKE = re.compile(r"^(?:i|sg|vpc|subnet|vol|rtb|acl|igw|eni|ami|snap)-[0-9a-f]+$")
_SERVICE_LINKED_NAMES = ("AWSServiceRoleFor", "AWSReservedSSO_", "stacksets-exec-")
_RESERVED_ROLE_NAMES = ("OrganizationAccountAccessRole", "AWSCloudFormationStackSetExecutionRole")
_RESERVED_ROLE_PATHS = ("/aws-service-role/", "/aws-reserved/")
# The five roles ``cdk bootstrap`` creates: cdk-<qualifier>-<kind>-role-<account>-<region>. Never a workload resource.
_CDK_BOOTSTRAP_ROLE = re.compile(r"^cdk-[a-z0-9]{1,10}-(?:cfn-exec|deploy|file-publishing|image-publishing|lookup)-role-\d{12}-[a-z0-9-]+$")
_ARN_KEYS = ("Arn", "TopicArn", "DBInstanceArn", "FunctionArn")
_TAG_PROJECT_KEYS = frozenset({"project", "environment", "stack"})


# ---------------------------------------------------------------------------
# Supported resource types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ResourceKind:
    """One discoverable type. ``identifier`` documents the rule; it equals the Terraform ``id`` and import id."""

    cfn_type: str
    terraform_type: str
    resource_explorer_type: str
    identifier: str
    is_global: bool = False
    severity: str = "medium"


KINDS: tuple[ResourceKind, ...] = (
    ResourceKind("AWS::EC2::Instance", "aws_instance", "ec2:instance", "instance id, i-..."),
    ResourceKind("AWS::EC2::SecurityGroup", "aws_security_group", "ec2:security-group", "group id, sg-...", severity="high"),
    ResourceKind("AWS::EC2::VPC", "aws_vpc", "ec2:vpc", "vpc id, vpc-..."),
    ResourceKind("AWS::EC2::Subnet", "aws_subnet", "ec2:subnet", "subnet id, subnet-..."),
    ResourceKind("AWS::EC2::Volume", "aws_ebs_volume", "ec2:volume", "volume id, vol-..."),
    ResourceKind("AWS::S3::Bucket", "aws_s3_bucket", "s3:bucket", "bucket name", severity="high"),
    ResourceKind("AWS::SQS::Queue", "aws_sqs_queue", "sqs:queue", "queue URL"),
    ResourceKind("AWS::SNS::Topic", "aws_sns_topic", "sns:topic", "topic ARN"),
    ResourceKind("AWS::Lambda::Function", "aws_lambda_function", "lambda:function", "function name"),
    ResourceKind("AWS::DynamoDB::Table", "aws_dynamodb_table", "dynamodb:table", "table name"),
    ResourceKind("AWS::RDS::DBInstance", "aws_db_instance", "rds:db", "DB instance identifier"),
    ResourceKind("AWS::Logs::LogGroup", "aws_cloudwatch_log_group", "logs:log-group", "log group name"),
    ResourceKind("AWS::IAM::Role", "aws_iam_role", "iam:role", "role name", is_global=True, severity="high"),
)
KIND_BY_CFN = {kind.cfn_type: kind for kind in KINDS}
_KIND_BY_RE = {kind.resource_explorer_type: kind for kind in KINDS}
_DEFAULT_VPC_KINDS = frozenset({"AWS::EC2::VPC", "AWS::EC2::SecurityGroup", "AWS::EC2::Subnet"})


def _partition(region: str) -> str:
    return "aws-cn" if region.startswith("cn-") else "aws-us-gov" if region.startswith("us-gov-") else "aws"


def _arn_fields(arn: str) -> list[str] | None:
    parts = (arn or "").split(":", 5)
    return parts if len(parts) == 6 and parts[0] == "arn" else None


def _norm_arn(arn: str | None) -> str:
    arn = arn or ""
    return arn[:-2] if arn.endswith(":*") else arn


def identifier_from_arn(kind: ResourceKind, arn: str) -> str:
    """The Terraform id of a resource from its ARN (Resource Explorer returns ARNs). "" when the ARN does not fit the type."""
    parts = _arn_fields(arn)
    if not parts:
        return ""
    partition, region, account, resource = parts[1], parts[3], parts[4], parts[5]
    cfn = kind.cfn_type
    if cfn.startswith("AWS::EC2::"):
        return resource.split("/", 1)[1] if "/" in resource else ""
    if cfn == "AWS::S3::Bucket":
        return resource
    if cfn == "AWS::SQS::Queue":
        domain = "amazonaws.com.cn" if partition == "aws-cn" else "amazonaws.com"
        return f"https://sqs.{region}.{domain}/{account}/{resource}" if resource else ""
    if cfn == "AWS::SNS::Topic":
        return _norm_arn(arn)
    if cfn == "AWS::Lambda::Function":
        bits = resource.split(":")
        return bits[1] if len(bits) >= 2 and bits[0] == "function" else ""
    if cfn == "AWS::DynamoDB::Table":
        return resource.split("/")[1] if resource.startswith("table/") else ""
    if cfn == "AWS::RDS::DBInstance":
        return resource.split(":", 1)[1] if resource.startswith("db:") else ""
    if cfn == "AWS::Logs::LogGroup":
        return _norm_arn(resource.split(":", 1)[1]) if resource.startswith("log-group:") else ""
    if cfn == "AWS::IAM::Role":
        return resource.rsplit("/", 1)[1] if resource.startswith("role/") else ""
    return ""


def arn_for(kind: ResourceKind, identifier: str, account: str, region: str) -> str:
    """The ARN of a resource from its Cloud Control identifier, when the properties did not carry one."""
    p = _partition(region)
    cfn = kind.cfn_type
    if cfn.startswith("AWS::EC2::"):
        noun = {"Instance": "instance", "SecurityGroup": "security-group", "VPC": "vpc", "Subnet": "subnet", "Volume": "volume"}[cfn.split("::")[2]]
        return f"arn:{p}:ec2:{region}:{account}:{noun}/{identifier}"
    if cfn == "AWS::S3::Bucket":
        return f"arn:{p}:s3:::{identifier}"
    if cfn == "AWS::SQS::Queue":
        return f"arn:{p}:sqs:{region}:{account}:{identifier.rstrip('/').rsplit('/', 1)[-1]}"
    if cfn == "AWS::SNS::Topic":
        return identifier if identifier.startswith("arn:") else f"arn:{p}:sns:{region}:{account}:{identifier}"
    if cfn == "AWS::Lambda::Function":
        return f"arn:{p}:lambda:{region}:{account}:function:{identifier}"
    if cfn == "AWS::DynamoDB::Table":
        return f"arn:{p}:dynamodb:{region}:{account}:table/{identifier}"
    if cfn == "AWS::RDS::DBInstance":
        return f"arn:{p}:rds:{region}:{account}:db:{identifier}"
    if cfn == "AWS::Logs::LogGroup":
        return f"arn:{p}:logs:{region}:{account}:log-group:{identifier}"
    return f"arn:{p}:iam::{account}:role/{identifier}"


def _derived_name(kind: ResourceKind, identifier: str) -> str:
    """A human name from the identifier, or "" for ids that carry none (i-..., sg-..., vpc-...)."""
    if kind.cfn_type.startswith("AWS::EC2::"):
        return ""
    if kind.cfn_type in ("AWS::SQS::Queue", "AWS::SNS::Topic"):
        return identifier.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return identifier


def _tags_from(value: Any) -> dict[str, str]:
    """Tags from the shapes AWS returns: ``[{"Key", "Value"}]``, ``[{"key", "value"}]`` or a plain mapping."""
    out: dict[str, str] = {}
    if isinstance(value, dict):
        out = {str(k): "" if v is None else str(v) for k, v in value.items() if not isinstance(v, (dict, list))}
    elif isinstance(value, list):
        for entry in value:
            if isinstance(entry, dict):
                key = entry.get("Key", entry.get("key"))
                if key is not None:
                    out[str(key)] = str(entry.get("Value", entry.get("value", "")) or "")
    return out


def _string_leaves(value: Any, into: set[str]) -> None:
    if isinstance(value, str):
        into.add(value)
    elif isinstance(value, dict):
        for item in value.values():
            _string_leaves(item, into)
    elif isinstance(value, list):
        for item in value:
            _string_leaves(item, into)


@dataclass
class LiveResource:
    kind: ResourceKind
    identifier: str
    arn: str
    account_id: str
    region: str
    tags: dict[str, str]
    source: str
    properties: dict[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.tags.get("Name") or _derived_name(self.kind, self.identifier)

    @property
    def key(self) -> tuple[str, str]:
        return (self.kind.cfn_type, self.identifier)

    @property
    def address(self) -> str:
        return f"unmanaged:{self.kind.cfn_type}:{self.identifier}"

    def names(self) -> set[str]:
        names = {self.name, _derived_name(self.kind, self.identifier), str(self.properties.get("GroupName") or "")}
        return {n for n in names if n}


# ---------------------------------------------------------------------------
# Targets: accounts, regions, coverage
# ---------------------------------------------------------------------------


def active_targets(store: Store) -> list[dict[str, Any]]:
    return [t for t in store.list_targets() if t.get("status") in _ACTIVE_TARGET_STATUSES]


def target_scopes(target: dict[str, Any], default_region: str) -> set[tuple[str, str]]:
    """The ``(account, region)`` pairs a target deploys into: its own and every provider role's."""
    region = str(target.get("region") or default_region or "")
    pairs = {(target.get("account_id"), region)}
    for role in repo_variables.provider_roles(target).values():
        pairs.add((role.get("account_id"), str(role.get("region") or region)))
    return {(a, r) for a, r in pairs if isinstance(a, str) and re.fullmatch(r"\d{12}", a) and r}


def resolve_scopes(
    settings: Settings, targets: list[dict[str, Any]], account_id: str | None = None, region: str | None = None
) -> dict[str, dict[str, Any]]:
    """``{account: {"regions": [...], "targets": [...]}}`` for the active targets, narrowed by the optional filters.

    ``targets`` of an account are every active target that deploys into it in any region; the coverage rule needs all of them.
    """
    accounts: dict[str, dict[str, Any]] = {}
    for target in targets:
        for account, target_region in sorted(target_scopes(target, settings.aws_region)):
            entry = accounts.setdefault(account, {"regions": set(), "targets": []})
            entry["regions"].add(target_region)
            if target not in entry["targets"]:
                entry["targets"].append(target)
    result = {}
    for account in sorted(accounts):
        if account_id and account != account_id:
            continue
        regions = sorted(accounts[account]["regions"])
        selected = [r for r in regions if not region or r == region]
        if selected:
            result[account] = {"regions": selected, "all_regions": regions, "targets": accounts[account]["targets"]}
    return result


def _target_ref(target: dict[str, Any]) -> dict[str, Any]:
    return {
        "target_id": target.get("id"), "repo": target.get("repo"), "root_dir": target.get("root_dir"),
        "workspace": target.get("workspace") or "default", "engine": target.get("engine") or "terraform",
    }


def coverage_problems(
    settings: Settings, targets: list[dict[str, Any]], snapshots: dict[str, dict[str, Any]], now: datetime
) -> list[dict[str, Any]]:
    """Targets of an account whose managed inventory does not allow a safe scan. Empty means the account is covered.

    Every target needs a snapshot from a trusted scan that is complete, not truncated and no older than
    ``discovery_max_inventory_age_hours``. CloudFormation-family targets report no inventory; the stack-id tag
    exclusion covers their resources. Any other engine without an inventory blocks the account.
    """
    limit = timedelta(hours=settings.discovery_max_inventory_age_hours)
    problems = []
    for target in sorted(targets, key=lambda t: str(t.get("id"))):
        engine = str(target.get("engine") or "terraform").lower()
        if engine in CLOUDFORMATION_ENGINES:
            continue
        snapshot = snapshots.get(str(target.get("id")))
        if engine not in HCL_ENGINES:
            reason = f"the {engine} engine reports no managed inventory"
        elif snapshot is None:
            reason = "no managed inventory from a trusted scan"
        elif not snapshot["complete"]:
            reason = "the managed inventory is incomplete"
        elif snapshot["truncated"]:
            reason = "the managed inventory is truncated"
        elif now - snapshot["observed_at"] > limit:
            hours = int((now - snapshot["observed_at"]).total_seconds() // 3600)
            reason = f"the managed inventory is {hours} hours old (limit {settings.discovery_max_inventory_age_hours})"
        else:
            continue
        problems.append({**_target_ref(target), "reason": reason})
    return problems


# ---------------------------------------------------------------------------
# Live inventory
# ---------------------------------------------------------------------------


class InventoryError(Exception):
    """A listing could not be completed. The result would be partial, so nothing is concluded from it."""


def _describe_error(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        error = exc.response.get("Error", {})
        return f"{error.get('Code', 'ClientError')}: {error.get('Message', '')}".strip(": ")[:300]
    return str(exc)[:300] or exc.__class__.__name__


def _pages(call: Callable[..., dict[str, Any]], token_in: str = "NextToken", token_out: str = "NextToken", **kwargs: Any) -> Iterator[dict[str, Any]]:
    """Every page of a paginated call, retrying throttling. A listing that never ends raises InventoryError."""
    token: str | None = None
    for _ in range(_MAX_PAGES):
        page = change_source._call_with_retry(call, **kwargs, **({token_in: token} if token else {}))
        yield page
        token = page.get(token_out)
        if not token:
            return
    raise InventoryError(f"Listing did not finish after {_MAX_PAGES} pages.")


@dataclass
class RegionInventory:
    source: str = ""
    resources: list[LiveResource] = field(default_factory=list)
    #: CloudFormation types whose listing failed here: nothing is concluded about them.
    failed_types: set[str] = field(default_factory=set)
    #: A failure that makes the whole region unusable (tags unreadable): nothing is concluded at all.
    unusable: bool = False
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    default_vpc_ids: set[str] = field(default_factory=set)
    #: EBS volumes attached to an instance: they are part of that instance (root or block devices), not resources of their own.
    attached_volume_ids: set[str] = field(default_factory=set)
    #: The ``default`` security group AWS creates in every VPC. It is never a resource of its own.
    default_security_group_ids: set[str] = field(default_factory=set)


def _scoped_kinds(home: bool) -> list[ResourceKind]:
    return [kind for kind in KINDS if home or not kind.is_global]


def _has_local_index(session: Any, region: str) -> bool:
    client = session.client("resource-explorer-2", config=_CLIENT_CONFIG)
    for page in _pages(client.list_indexes, Regions=[region]):
        if any(i.get("Type") == "LOCAL" and (not i.get("Region") or i["Region"] == region) for i in page.get("Indexes") or []):
            return True
    return False


def _search_resource_explorer(session: Any, account: str, region: str, home: bool) -> list[LiveResource]:
    client = session.client("resource-explorer-2", config=_CLIENT_CONFIG)
    wanted = {kind.resource_explorer_type: kind for kind in _scoped_kinds(home)}
    found: dict[tuple[str, str], LiveResource] = {}
    for page in _pages(client.search, QueryString="*", MaxResults=1000):
        for item in page.get("Resources") or []:
            kind = wanted.get(str(item.get("ResourceType") or "").lower())
            arn = _norm_arn(item.get("Arn"))
            if not kind or not arn:
                continue
            fields = _arn_fields(arn)
            item_region = str(item.get("Region") or (fields[3] if fields else ""))
            if str(item.get("OwningAccountId") or account) != account:
                continue
            if item_region not in (("", "global", region) if kind.is_global else (region,)):
                continue
            identifier = identifier_from_arn(kind, arn)
            if not identifier:
                continue
            tags: dict[str, str] = {}
            for prop in item.get("Properties") or []:
                if isinstance(prop, dict) and str(prop.get("Name") or "").lower() == "tags":
                    tags = _tags_from(prop.get("Data"))
            found.setdefault((kind.cfn_type, identifier), LiveResource(
                kind, identifier, arn, account, region, tags, "resource-explorer"))
    return list(found.values())


def _list_cloud_control(session: Any, account: str, region: str, home: bool, inventory: RegionInventory) -> None:
    client = session.client("cloudcontrol", config=_CLIENT_CONFIG)
    for kind in _scoped_kinds(home):
        try:
            found: dict[str, LiveResource] = {}
            for page in _pages(client.list_resources, TypeName=kind.cfn_type, MaxResults=100):
                for description in page.get("ResourceDescriptions") or []:
                    identifier = str(description.get("Identifier") or "")
                    if not identifier:
                        continue
                    try:
                        props = json.loads(description.get("Properties") or "{}")
                    except ValueError:
                        props = {}
                    props = props if isinstance(props, dict) else {}
                    arn = next((_norm_arn(props[k]) for k in _ARN_KEYS if isinstance(props.get(k), str) and props[k].startswith("arn:")), "")
                    found[identifier] = LiveResource(
                        kind, identifier, arn or arn_for(kind, identifier, account, region), account, region,
                        _tags_from(props.get("Tags", props.get("tags"))), "cloud-control", props)
            inventory.resources.extend(found.values())
        except (ClientError, BotoCoreError, InventoryError) as exc:
            inventory.failed_types.add(kind.cfn_type)
            inventory.errors.append(f"{kind.cfn_type}: {_describe_error(exc)}")


def _merge_tagging_api_tags(session: Any, region: str, home: bool, inventory: RegionInventory) -> None:
    """Tags from the Resource Groups Tagging API, by ARN. Without them a tagged resource could look unmanaged."""
    client = session.client("resourcegroupstaggingapi", config=_CLIENT_CONFIG)
    by_arn = {_norm_arn(res.arn): res for res in inventory.resources}
    filters = [kind.resource_explorer_type for kind in _scoped_kinds(home)]
    for page in _pages(client.get_resources, "PaginationToken", "PaginationToken", ResourceTypeFilters=filters, ResourcesPerPage=100):
        for mapping in page.get("ResourceTagMappingList") or []:
            res = by_arn.get(_norm_arn(mapping.get("ResourceARN")))
            if res:
                res.tags = {**_tags_from(mapping.get("Tags")), **res.tags}


def _default_vpc_ids(session: Any) -> set[str]:
    """The default VPC and its default security group, subnets, main route table, default network ACL and internet gateway."""
    client = session.client("ec2", config=_CLIENT_CONFIG)
    ids: set[str] = set()

    def rows(call: Callable[..., dict[str, Any]], key: str, **kwargs: Any) -> Iterator[dict[str, Any]]:
        for page in _pages(call, **kwargs):
            yield from page.get(key) or []

    for vpc in rows(client.describe_vpcs, "Vpcs", Filters=[{"Name": "isDefault", "Values": ["true"]}]):
        if vpc.get("IsDefault") is False or not vpc.get("VpcId"):
            continue
        vpc_id = vpc["VpcId"]
        ids.add(vpc_id)
        in_vpc = [{"Name": "vpc-id", "Values": [vpc_id]}]
        ids |= {g["GroupId"] for g in rows(client.describe_security_groups, "SecurityGroups", Filters=in_vpc + [{"Name": "group-name", "Values": ["default"]}])
                if g.get("GroupName", "default") == "default" and g.get("GroupId")}
        ids |= {s["SubnetId"] for s in rows(client.describe_subnets, "Subnets", Filters=in_vpc + [{"Name": "default-for-az", "Values": ["true"]}])
                if s.get("DefaultForAz", True) and s.get("SubnetId")}
        ids |= {t["RouteTableId"] for t in rows(client.describe_route_tables, "RouteTables", Filters=in_vpc + [{"Name": "association.main", "Values": ["true"]}])
                if t.get("RouteTableId") and any(a.get("Main") for a in t.get("Associations") or [{"Main": True}])}
        ids |= {n["NetworkAclId"] for n in rows(client.describe_network_acls, "NetworkAcls", Filters=in_vpc + [{"Name": "default", "Values": ["true"]}])
                if n.get("IsDefault", True) and n.get("NetworkAclId")}
        ids |= {g["InternetGatewayId"] for g in rows(
            client.describe_internet_gateways, "InternetGateways", Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}])
                if g.get("InternetGatewayId")}
    return ids


def _attached_volume_ids(session: Any) -> set[str]:
    """Ids of the EBS volumes attached to an instance in this region."""
    client = session.client("ec2", config=_CLIENT_CONFIG)
    ids: set[str] = set()
    for page in _pages(client.describe_volumes, Filters=[{"Name": "attachment.status", "Values": ["attached", "attaching"]}]):
        ids |= {v["VolumeId"] for v in page.get("Volumes") or [] if v.get("VolumeId") and v.get("Attachments")}
    return ids


def _default_security_group_ids(session: Any) -> set[str]:
    """Ids of the ``default`` security group of every VPC in this region."""
    client = session.client("ec2", config=_CLIENT_CONFIG)
    ids: set[str] = set()
    for page in _pages(client.describe_security_groups, Filters=[{"Name": "group-name", "Values": ["default"]}]):
        ids |= {g["GroupId"] for g in page.get("SecurityGroups") or [] if g.get("GroupId") and g.get("GroupName", "default") == "default"}
    return ids


def scan_region(session: Any, account: str, region: str, home: bool, source: str = "cloud-control") -> RegionInventory:
    """Live inventory of one account and region.

    ``source`` is ``discovery_source``. ``cloud-control`` never touches Resource Explorer: it lists the supported types
    live through Cloud Control and reads tags from the Resource Groups Tagging API. ``resource-explorer`` and ``auto``
    search Resource Explorer when it has a local index here and fall back to Cloud Control otherwise. The inventory
    reports the source actually used.

    ``home`` is True for the one region per account that also lists global types (IAM roles).
    """
    inventory = RegionInventory()
    if source != "cloud-control":
        try:
            if _has_local_index(session, region):
                inventory.resources = _search_resource_explorer(session, account, region, home)
                inventory.source = "resource-explorer"
            elif source == "resource-explorer":
                inventory.notes.append("No local Resource Explorer index in this region; used Cloud Control instead.")
        except (ClientError, BotoCoreError, InventoryError) as exc:
            inventory.notes.append(f"Resource Explorer search failed ({_describe_error(exc)}); used Cloud Control instead.")
            inventory.resources = []
    if not inventory.source:
        inventory.source = "cloud-control"
        _list_cloud_control(session, account, region, home, inventory)
        try:
            _merge_tagging_api_tags(session, region, home, inventory)
        except (ClientError, BotoCoreError, InventoryError) as exc:
            inventory.unusable = True
            inventory.errors.append(f"tag lookup: {_describe_error(exc)}")
            return inventory
    try:
        inventory.default_vpc_ids = _default_vpc_ids(session)
    except (ClientError, BotoCoreError, InventoryError) as exc:
        # Without the default VPC's ids its resources would look unmanaged: conclude nothing about those types.
        inventory.failed_types |= _DEFAULT_VPC_KINDS
        inventory.errors.append(f"default VPC lookup: {_describe_error(exc)}")
    try:
        inventory.attached_volume_ids = _attached_volume_ids(session)
    except (ClientError, BotoCoreError, InventoryError) as exc:
        inventory.failed_types.add("AWS::EC2::Volume")
        inventory.errors.append(f"attached volume lookup: {_describe_error(exc)}")
    try:
        inventory.default_security_group_ids = _default_security_group_ids(session)
    except (ClientError, BotoCoreError, InventoryError) as exc:
        inventory.failed_types.add("AWS::EC2::SecurityGroup")
        inventory.errors.append(f"default security group lookup: {_describe_error(exc)}")
    return inventory


@dataclass
class Verification:
    """Result of the existence check of Resource Explorer candidates."""

    exists: set[tuple[str, str]] = field(default_factory=set)
    gone: set[tuple[str, str]] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)
    #: Candidates beyond the call cap: nothing is concluded about them.
    unchecked: int = 0


def verify_existence(session: Any, resources: list[LiveResource], limit: int | None = None) -> Verification:
    """Ask Cloud Control GetResource whether each resource still exists, at most ``limit`` calls.

    ``ResourceNotFoundException`` or ``NotFound`` means the resource is gone. Any other failure (throttling after the
    retries, access denied, a network error) means nothing is concluded about that resource.
    """
    limit = MAX_EXISTENCE_CHECKS if limit is None else limit
    result = Verification()
    failures: list[str] = []
    try:
        client = session.client("cloudcontrol", config=_CLIENT_CONFIG)
    except (ClientError, BotoCoreError) as exc:
        result.errors.append(f"existence check: {_describe_error(exc)}")
        result.unchecked = len(resources)
        return result
    for res in resources[:limit]:
        try:
            change_source._call_with_retry(client.get_resource, TypeName=res.kind.cfn_type, Identifier=res.identifier)
            result.exists.add(res.key)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in _NOT_FOUND_CODES:
                result.gone.add(res.key)
            else:
                failures.append(f"existence check {res.kind.cfn_type} {res.identifier}: {_describe_error(exc)}")
        except BotoCoreError as exc:
            failures.append(f"existence check {res.kind.cfn_type} {res.identifier}: {_describe_error(exc)}")
    result.errors += failures[:_MAX_EXISTENCE_ERRORS_LISTED]
    if len(failures) > _MAX_EXISTENCE_ERRORS_LISTED:
        result.errors.append(f"existence check: {len(failures) - _MAX_EXISTENCE_ERRORS_LISTED} more resources could not be verified.")
    result.unchecked = max(len(resources) - limit, 0)
    return result


# ---------------------------------------------------------------------------
# Matching and exclusions
# ---------------------------------------------------------------------------


class ManagedIndex:
    """``ManagedResource`` rows by account, for matching a live resource by ARN or identifier.

    A row's account comes from its ARN. When the ARN names none (S3, or no ARN) the account came from the target, so
    the row counts for every account its target deploys into. For regional types an identifier match also needs the
    same region when the row's ARN names one.
    """

    def __init__(self, rows: list[Any], targets: list[dict[str, Any]], default_region: str) -> None:
        by_target = {str(t.get("id")): t for t in targets}
        self._by_arn: dict[str, list[Any]] = {}
        self._by_id: dict[tuple[str, str], list[Any]] = {}
        self.rows_by_target: dict[str, list[Any]] = {}
        for row in rows:
            self.rows_by_target.setdefault(row.target_id, []).append(row)
            fields = _arn_fields(row.arn or "")
            accounts = {row.account_id}
            if not (fields and re.fullmatch(r"\d{12}", fields[4])) and row.target_id in by_target:
                accounts |= {a for a, _ in target_scopes(by_target[row.target_id], default_region)}
            for account in accounts:
                if row.arn:
                    self._by_arn.setdefault(f"{account}|{_norm_arn(row.arn)}", []).append(row)
                if row.resource_id:
                    self._by_id.setdefault((account, row.resource_id), []).append(row)

    def matches(self, res: LiveResource) -> list[Any]:
        found = list(self._by_arn.get(f"{res.account_id}|{_norm_arn(res.arn)}", []))
        for row in self._by_id.get((res.account_id, res.identifier), []):
            fields = _arn_fields(row.arn or "")
            row_region = fields[3] if fields else ""
            if res.kind.is_global or not row_region or row_region == res.region:
                found.append(row)
        return list({row.id: row for row in found}.values())


def _is_reserved_role(res: LiveResource) -> bool:
    if res.kind.cfn_type != "AWS::IAM::Role":
        return False
    path = str(res.properties.get("Path") or "")
    name = res.identifier
    return (
        any(p in res.arn or path.startswith(p) for p in _RESERVED_ROLE_PATHS)
        or any(name.startswith(prefix) for prefix in _SERVICE_LINKED_NAMES)
        or name in _RESERVED_ROLE_NAMES
    )


def _is_cdk_bootstrap_role(res: LiveResource) -> bool:
    """A role of the CDK bootstrap stack, by its generated name or its ``aws-cdk:bootstrap-role`` tag."""
    if res.kind.cfn_type != "AWS::IAM::Role":
        return False
    return bool(_CDK_BOOTSTRAP_ROLE.match(res.identifier)) or "aws-cdk:bootstrap-role" in res.tags


class Exclusions:
    """The reasons a live resource is never a finding. ``reason`` returns the first that applies, or None."""

    def __init__(
        self, settings: Settings, ignores: list[DiscoveryIgnore], now: datetime, state_buckets: frozenset[str] = frozenset(),
    ) -> None:
        self.prefix = settings.role_prefix or "ballast-"
        self.state_buckets = state_buckets
        self.patterns = [p for p in settings.discovery_exclude_patterns if p]
        self.ignores = [i for i in ignores if ignore_is_active(i, now)]

    def ignored(self, res: LiveResource) -> DiscoveryIgnore | None:
        for ignore in self.ignores:
            if ignore.account_id != res.account_id:
                continue
            if ignore.resource_type and ignore.resource_type != res.kind.terraform_type:
                continue
            if ignore.region and not res.kind.is_global and ignore.region != res.region:
                continue
            if (ignore.arn and _norm_arn(ignore.arn) == _norm_arn(res.arn)) or (ignore.identifier and ignore.identifier == res.identifier):
                return ignore
        return None

    def reason(
        self, res: LiveResource, default_vpc_ids: set[str], attached_volume_ids: set[str] | frozenset[str] = frozenset(),
        default_security_group_ids: set[str] | frozenset[str] = frozenset(),
    ) -> str | None:
        if res.kind.cfn_type in _DEFAULT_VPC_KINDS and res.identifier in default_vpc_ids:
            return "default_vpc"
        if res.kind.cfn_type == "AWS::EC2::SecurityGroup" and res.identifier in default_security_group_ids:
            return "default_security_group"
        if res.kind.cfn_type == "AWS::EC2::Volume" and res.identifier in attached_volume_ids:
            return "attached_volume"
        if res.kind.cfn_type == "AWS::S3::Bucket" and res.identifier in self.state_buckets:
            return "state_bucket"
        if _is_reserved_role(res):
            return "service_linked_role"
        if _is_cdk_bootstrap_role(res):
            return "cdk_bootstrap_role"
        if (any(n.startswith(self.prefix) or f"/{self.prefix}" in n for n in res.names()) or "ballast:managed" in res.tags
                or str(res.tags.get("Project") or "").startswith(self.prefix)):
            return "ballast"
        if "aws:cloudformation:stack-id" in res.tags:
            return "cloudformation"
        if "ballast:ignore" in res.tags:
            return "ballast_ignore"
        if self.ignored(res):
            return "discovery_ignore"
        if any(fnmatch.fnmatchcase(res.arn, pattern) for pattern in self.patterns):
            return "exclude_pattern"
        return None


# ---------------------------------------------------------------------------
# Candidate ranking
# ---------------------------------------------------------------------------


def _shared_prefix(a: str, b: str) -> str:
    n = 0
    while n < min(len(a), len(b)) and a[n].lower() == b[n].lower():
        n += 1
    cut = max(a[:n].rfind(c) for c in "-_./")
    return a[: cut + 1] if cut >= 2 else ""


def _row_name(row: Any) -> str:
    for value in (row.resource_id, row.arn):
        if value:
            name = value.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
            if name and not _ID_LIKE.match(name):
                return name
    return ""


def _target_names(target: dict[str, Any]) -> set[str]:
    repo = str(target.get("repo") or "").lower()
    root = str(target.get("root_dir") or "").strip("/").lower()
    names = {repo, repo.rsplit("/", 1)[-1], root, root.rsplit("/", 1)[-1]}
    return {n for n in names if n and n != "."}


def rank_candidates(
    res: LiveResource, targets: list[dict[str, Any]], index: ManagedIndex, references: dict[str, set[str]], default_region: str
) -> list[dict[str, Any]]:
    """Targets that deploy into the resource's account and region, best first. Score: tag match +3, shared name prefix +2, referenced +2."""
    ranked = []
    for target in targets:
        if (res.account_id, res.region) not in target_scopes(target, default_region) and not (
            res.kind.is_global and any(a == res.account_id for a, _ in target_scopes(target, default_region))
        ):
            continue
        score, reasons = 0, []
        names = _target_names(target)
        environment = str(target.get("environment") or "").lower()
        workspace = str(target.get("workspace") or "default").lower()
        project_values = names | {v for v in (environment, workspace) if v and v != "default"}
        if any(k.lower() in _TAG_PROJECT_KEYS and v.lower() in project_values for k, v in res.tags.items()) or any(
            v.lower() in names for v in res.tags.values()
        ):
            score, reasons = score + 3, reasons + ["a tag names this target"]
        rows = index.rows_by_target.get(str(target.get("id")), [])
        shared = next(
            (p for name in sorted(res.names()) for row in rows if (p := _shared_prefix(name, _row_name(row)))), "")
        if shared:
            score, reasons = score + 2, reasons + [f"name prefix {shared!r} is shared with its managed resources"]
        leaves = references.get(str(target.get("id")), set())
        if res.identifier in leaves or res.arn in leaves:
            score, reasons = score + 2, reasons + ["a managed resource of this target references it"]
        ranked.append({**_target_ref(target), "score": score, "reasons": reasons})
    return sorted(ranked, key=lambda c: (-c["score"], str(c["repo"]), str(c["root_dir"]), c["workspace"], str(c["target_id"])))


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _evidence(res: LiveResource, candidates: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "arn": res.arn, "cfn_type": res.kind.cfn_type, "tags": res.tags, "name": res.name,
        "candidates": candidates, "source": res.source,
    }


def _drift_hash(res: LiveResource) -> str:
    blob = json.dumps({"kind": DRIFT_KIND, "cfn_type": res.kind.cfn_type, "identifier": res.identifier, "arn": res.arn},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _finding_values(res: LiveResource, candidates: list[dict[str, Any]]) -> dict[str, Any]:
    top = candidates[0] if candidates and candidates[0]["score"] > 0 else None
    return {
        "resource_type": res.kind.terraform_type, "resource_name": res.name or res.identifier, "resource_id": res.identifier,
        "aws_identity_key": f"{res.account_id}:{res.region}:{res.identifier}", "severity": res.kind.severity,
        "account_id": res.account_id, "region": res.region,
        "repo": str(top["repo"] or "").lower() if top else "", "root_dir": str(top["root_dir"] or "") if top else "",
        "workspace": top["workspace"] if top else "", "target_id": top["target_id"] if top else None,
        "engine": top["engine"] if top else "terraform",
        "changes_json": json.dumps(_evidence(res, candidates), default=str, sort_keys=True),
    }


def _kind_of(address: str) -> ResourceKind | None:
    """The resource type of an ``unmanaged:<cfn type>:<identifier>`` address."""
    return next((k for k in KINDS if address.startswith(f"unmanaged:{k.cfn_type}:")), None)


def unmanaged_findings(store: Store, *, include_resolved: bool = False) -> list[Finding]:
    return [f for f in store.list_findings() if f.drift_kind == DRIFT_KIND and (include_resolved or f.status != "resolved")]


def _resolve(store: Store, finding: Finding, event: str, summary: str, *, actor: str = "discovery", details: dict[str, Any] | None = None) -> None:
    finding.status = "resolved"
    store.save_finding(finding)
    store.record_audit(finding.id, event, summary, actor=actor, details=details)


def _upsert(store: Store, res: LiveResource, candidates: list[dict[str, Any]], existing: Finding | None) -> tuple[Finding, str]:
    """Create or refresh the open finding of one unmanaged resource. Returns it and ``created``, ``updated`` or ``unchanged``."""
    values = _finding_values(res, candidates)
    if existing is None:
        d_hash = _drift_hash(res)
        fp = fingerprint(commit_sha=None, state_serial=None, state_lineage=None, address=res.address, drift_digest=d_hash,
                         engine=values["engine"])
        finding = store.save_finding(Finding(
            address=res.address, drift_kind=DRIFT_KIND, status="open", drift_hash=d_hash, fingerprint=fp, **values))
        store.record_audit(
            finding.id, "unmanaged_detected",
            f"Found {res.kind.cfn_type} {res.identifier} in {res.account_id}/{res.region}, which no target's state manages.",
            actor="discovery",
            details={"arn": res.arn, "source": res.source, "candidate": candidates[0]["target_id"] if candidates and candidates[0]["score"] else None},
        )
        return finding, "created"
    if all(getattr(existing, key) == value for key, value in values.items()):
        return existing, "unchanged"
    for key, value in values.items():
        setattr(existing, key, value)
    finding = store.save_finding(existing)
    store.record_audit(finding.id, "unmanaged_updated", f"Refreshed the discovery evidence for {res.identifier}.", actor="discovery",
                       details={"arn": res.arn, "source": res.source})
    return finding, "updated"


def attribute_creation(
    session: Any, res: LiveResource, finding: Finding, targets: list[dict[str, Any]], settings: Settings, now: datetime
) -> dict[str, Any]:
    """Who created the resource, from the oldest ``Create*``, ``Run*`` or ``Put*`` CloudTrail write event. Never raises."""
    lookback = int(getattr(settings, "change_source_lookback_hours", 168) or 168)
    start, end = now - timedelta(hours=lookback), now
    result: dict[str, Any] = {
        "status": "unavailable", "window_start": start.isoformat(), "window_end": end.isoformat(), "events": [], "latest": None,
        "out_of_band": False, "summary": "Change source could not be determined.", "error": None, "computed_at": now.isoformat(),
    }
    try:
        if not getattr(settings, "change_source_enabled", True):
            raise RuntimeError("Change-source attribution is disabled.")
        pipeline_roles = repo_variables.apply_roles(targets) | repo_variables.plan_roles(targets, repo_variables.hub_plan_role(settings, targets))
        raw = change_source.lookup_write_events(session, [res.identifier, res.arn], start, end)
        creating = [e for e in raw if _CREATING_EVENT.match(str(e.get("eventName") or ""))]
        events = [change_source.classify_event(e, pipeline_roles, settings.role_prefix or "ballast-") for e in creating]
    except Exception as exc:  # attribution is evidence, never a reason to fail a run
        logger.warning("Creation attribution unavailable for %s: %s", finding.id, exc)
        result["error"] = str(exc)[:500] or exc.__class__.__name__
        return result
    result["events"] = events
    if not events:
        result.update(status="none", summary="No CloudTrail creation event for this resource in the lookup window.")
        return result
    created = events[-1]  # events are newest first; the creation is the oldest
    result.update(status="found", latest=created, out_of_band=created["category"] in change_source.OUT_OF_BAND,
                  summary=change_source._summary(created).replace("Changed by", "Created by", 1))
    return result


def _store_attribution(store: Store, finding: Finding, attribution: dict[str, Any], *, audit: bool = True) -> None:
    finding.change_attribution_json = json.dumps(attribution, default=str)
    store.save_finding(finding)
    if not audit:
        return
    latest = attribution.get("latest") or {}
    store.record_audit(
        finding.id, "change_attributed",
        f"Change source for {finding.address}: {latest.get('category') or attribution['status']}. {attribution.get('summary', '')}".strip(),
        actor="ballast",
        details={
            "status": attribution["status"], "category": latest.get("category"), "principal": latest.get("principal_arn"),
            "tool": latest.get("tool"), "event_name": latest.get("event_name"), "event_time": latest.get("event_time"),
            "out_of_band": attribution.get("out_of_band"), "error": attribution.get("error"),
        },
    )


# ---------------------------------------------------------------------------
# Ignore
# ---------------------------------------------------------------------------


def _evidence_of(finding: Finding) -> dict[str, Any]:
    try:
        value = json.loads(finding.changes_json or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def prior_ignore(store: Store, finding: Finding, request_id: str) -> DiscoveryIgnore | None:
    """The ignore a repeated request id already created for this finding, so a retried request is not an error."""
    for event in store.list_audit(finding.id):
        if event.event_type != "unmanaged_ignored":
            continue
        details = json.loads(event.details_json or "{}")
        if details.get("request_id") == request_id and details.get("ignore_id"):
            return store.get_discovery_ignore(details["ignore_id"])
    return None


def ignore_finding(
    store: Store, finding: Finding, *, actor: str, reason: str, expires_at: datetime | None, request_id: str, now: datetime | None = None
) -> DiscoveryIgnore:
    """Resolve an unmanaged-resource finding as ignored; discovery then skips the resource until ``expires_at``.

    Raises ValueError when ``expires_at`` is not in the future.
    """
    now = now or _utcnow()
    if expires_at is not None:
        expires_at = _as_utc(expires_at)
        if expires_at <= now:
            raise ValueError("expires_at must be in the future.")
    evidence = _evidence_of(finding)
    ignore = store.add_discovery_ignore(DiscoveryIgnore(
        account_id=finding.account_id, region=finding.region, arn=evidence.get("arn") or None, identifier=finding.resource_id,
        resource_type=finding.resource_type, reason=reason, actor=actor, created_at=now, expires_at=expires_at,
    ))
    _resolve(
        store, finding, "unmanaged_ignored",
        f"{actor} ignored {finding.resource_id} until {expires_at.isoformat() if expires_at else 'further notice'}."
        + (f" Reason: {reason}" if reason else ""),
        actor=actor, details={"request_id": request_id, "ignore_id": ignore.id, "reason": reason,
                              "expires_at": expires_at.isoformat() if expires_at else None},
    )
    return ignore


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------


def _home_region(settings: Settings, regions: list[str]) -> str:
    return settings.aws_region if settings.aws_region in regions else sorted(regions)[0]


def _reference_leaves(live: list[LiveResource], index: ManagedIndex) -> dict[str, set[str]]:
    """String values found in the live properties of managed resources, per target (Cloud Control path only)."""
    leaves: dict[str, set[str]] = {}
    for res in live:
        if not res.properties:
            continue
        for row in index.matches(res):
            _string_leaves(res.properties, leaves.setdefault(row.target_id, set()))
    return leaves


def _process_region(
    store: Store, settings: Settings, session: Any, account: str, region: str, home_region: str, inventory: RegionInventory,
    context: dict[str, Any], budget: list[int], now: datetime,
) -> dict[str, Any]:
    """Classify one region's live resources, write findings, resolve the ones that no longer apply. Returns its summary row."""
    index: ManagedIndex = context["index"]
    exclusions: Exclusions = context["exclusions"]
    targets: list[dict[str, Any]] = context["targets"]
    row: dict[str, Any] = {
        "account_id": account, "region": region, "status": "scanned", "source": inventory.source, "listed": 0, "managed": 0,
        "excluded": {}, "unmanaged": 0, "created": 0, "updated": 0, "resolved": {"adopted": 0, "resource_gone": 0, "ignored": 0, "excluded": 0},
        "failed_types": sorted(inventory.failed_types), "errors": list(inventory.errors), "notes": list(inventory.notes),
    }
    if inventory.unusable:
        row["status"] = "error"
        return row

    live = [r for r in inventory.resources if r.kind.cfn_type not in inventory.failed_types]
    live_by_key = {r.key: r for r in live}
    row["listed"] = len(live)
    unmanaged: list[LiveResource] = []
    verdict: dict[tuple[str, str], tuple[str, Any]] = {}
    for res in live:
        matched = index.matches(res)
        if matched:
            row["managed"] += 1
            verdict[res.key] = ("adopted", matched)
            continue
        reason = exclusions.reason(res, inventory.default_vpc_ids, inventory.attached_volume_ids, inventory.default_security_group_ids)
        if reason:
            row["excluded"][reason] = row["excluded"].get(reason, 0) + 1
            verdict[res.key] = ("excluded", reason)
            continue
        unmanaged.append(res)

    # A global type is listed in the account's home region only, and the home region can move when targets change.
    open_findings: dict[str, Finding] = {}
    for finding in unmanaged_findings(store):
        kind = _kind_of(finding.address)
        if finding.account_id == account and kind and (region == home_region if kind.is_global else finding.region == region):
            open_findings[finding.address] = finding

    # Resource Explorer lags behind AWS (a deleted resource can stay listed for about an hour): confirm each of its
    # candidates directly before a finding is created or kept open. Candidates without a finding come first, so a long
    # list cannot keep new resources waiting behind the ones already reported.
    from_index = sorted((r for r in unmanaged if r.source == "resource-explorer"), key=lambda r: r.address in open_findings)
    if from_index:
        check = verify_existence(session, from_index)
        row["errors"] += check.errors
        if check.unchecked:
            row["notes"].append(
                f"Existence check cap reached: {check.unchecked} Resource Explorer resources were not verified this run "
                "and their findings were left unchanged.")
        if check.gone:
            row["excluded"]["not_found"] = len(check.gone)
        unmanaged = [r for r in unmanaged if r.source != "resource-explorer" or r.key in check.exists]
        for key in check.gone:
            live_by_key.pop(key, None)  # the open finding of a resource that is gone resolves as resource_gone below
    row["unmanaged"] = len(unmanaged)

    references = _reference_leaves(live, index)
    new: list[tuple[Finding, LiveResource]] = []
    for res in unmanaged:
        candidates = rank_candidates(res, targets, index, references, settings.aws_region)
        finding, outcome = _upsert(store, res, candidates, open_findings.pop(res.address, None))
        if outcome == "created":
            row["created"] += 1
            new.append((finding, res))
        elif outcome == "updated":
            row["updated"] += 1

    for address, finding in open_findings.items():
        kind = _kind_of(address)
        if kind is None or kind.cfn_type in inventory.failed_types:
            continue  # this type could not be listed: say nothing about it
        res_key = (kind.cfn_type, finding.resource_id or "")
        if res_key not in live_by_key:
            _resolve(store, finding, "resource_gone", f"{finding.resource_id} no longer exists in {account}/{region}.")
            row["resolved"]["resource_gone"] += 1
            continue
        what, detail = verdict.get(res_key, ("unmanaged", None))
        if what == "adopted":
            _resolve(store, finding, "adopted", f"{finding.resource_id} is now managed by a target's state.",
                     details={"targets": sorted({m.target_id for m in detail}), "addresses": sorted({m.address for m in detail})})
            row["resolved"]["adopted"] += 1
            context["adopted"].append(finding)
        elif what == "excluded":
            ignored = detail == "discovery_ignore"
            _resolve(store, finding, "unmanaged_ignored" if ignored else "unmanaged_excluded",
                     f"{finding.resource_id} is now excluded from discovery ({detail}).", details={"reason": detail})
            row["resolved"]["ignored" if ignored else "excluded"] += 1

    for finding, res in new:
        if budget[0] <= 0:
            break
        budget[0] -= 1
        context["attributed"].add(finding.id)
        _store_attribution(store, finding, attribute_creation(session, res, finding, context["all_targets"], settings, now))
    return row


def _stored_attribution(finding: Finding) -> dict[str, Any] | None:
    try:
        value = json.loads(finding.change_attribution_json or "null")
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _parse_time(value: Any) -> datetime | None:
    try:
        return _as_utc(datetime.fromisoformat(str(value)))
    except ValueError:
        return None


def pending_attribution(findings: list[Finding], settings: Settings, now: datetime, scope: dict[str, Any] | None = None) -> list[Finding]:
    """Open findings younger than ``attribution_retry_hours`` whose stored attribution is ``none`` or ``unavailable``.

    CloudTrail delivers events 5 to 15 minutes late, so an attribution computed right after a finding appears often
    comes back empty. Least recently attempted first, so a long list cannot starve its newest entries.
    """
    scope = scope or {}
    window = timedelta(hours=settings.attribution_retry_hours)
    pending: list[tuple[datetime, str, Finding]] = []
    for finding in findings:
        if finding.status == "resolved" or now - _as_utc(finding.created_at) >= window:
            continue
        if (scope.get("account_id") and finding.account_id != scope["account_id"]) or (scope.get("region") and finding.region != scope["region"]):
            continue
        stored = _stored_attribution(finding)
        if stored is None or stored.get("status") not in ("none", "unavailable"):
            continue
        attempted = _parse_time(stored.get("computed_at")) or _as_utc(finding.created_at)
        pending.append((attempted, finding.id, finding))
    return [f for _, _, f in sorted(pending, key=lambda item: item[:2])]


def _live_from_finding(finding: Finding) -> LiveResource | None:
    """The identifiers attribution needs, rebuilt from the finding's own evidence."""
    kind = _kind_of(finding.address)
    if kind is None or not finding.resource_id:
        return None
    evidence = _evidence_of(finding)
    arn = str(evidence.get("arn") or "") or arn_for(kind, finding.resource_id, finding.account_id, finding.region)
    return LiveResource(kind, finding.resource_id, arn, finding.account_id, finding.region, _tags_from(evidence.get("tags")), str(evidence.get("source") or ""))


def retry_attributions(
    store: Store, settings: Settings, factory: _SESSION_FACTORY, targets: list[dict[str, Any]], budget: list[int], now: datetime,
    scope: dict[str, Any] | None = None, skip: frozenset[str] | set[str] = frozenset(),
) -> dict[str, int]:
    """Attribute again the open unmanaged findings that have none yet, within the run's shared ``budget``. Never raises.

    The result is always stored; the ``change_attributed`` audit event is written only once a change source is found.
    ``skip`` holds findings already attributed in this run.
    """
    outcome = {"attempted": 0, "found": 0}
    if not getattr(settings, "change_source_enabled", True):
        return outcome
    try:
        pending = [f for f in pending_attribution(unmanaged_findings(store), settings, now, scope) if f.id not in skip]
        sessions: dict[tuple[str, str], Any] = {}
        for finding in pending:
            if budget[0] <= 0:
                break
            try:
                res = _live_from_finding(finding)
                if res is None:
                    continue
                key = (finding.account_id, finding.region)
                if key not in sessions:
                    try:
                        sessions[key] = factory(finding.account_id, finding.region, settings)
                    except Exception as exc:
                        logger.warning("No session to retry attribution in %s/%s: %s", key[0], key[1], exc)
                        sessions[key] = None
                if sessions[key] is None:
                    continue
                budget[0] -= 1
                outcome["attempted"] += 1
                attribution = attribute_creation(sessions[key], res, finding, targets, settings, now)
                found = attribution["status"] == "found"
                _store_attribution(store, finding, attribution, audit=found)
                outcome["found"] += int(found)
            except Exception:
                logger.exception("Attribution retry failed for %s", finding.id)
    except Exception:
        logger.exception("Attribution retry failed")
    return outcome


def _notify_adopted(store: Store, on_adopted: Callable[[Finding], Any], finding: Finding) -> None:
    """Tell the caller that a finding resolved as adopted. A failure is logged and audited, never raised."""
    try:
        on_adopted(finding)
    except Exception as exc:
        logger.exception("Follow-up for the adopted finding %s failed", finding.id)
        try:
            store.record_audit(finding.id, "adopt_cleanup_skipped", f"Adopt cleanup skipped: unexpected {type(exc).__name__}.",
                               actor="discovery", details={"reason": f"Unexpected {type(exc).__name__}."})
        except Exception:
            logger.exception("Could not audit the failed follow-up for %s", finding.id)


def discover(
    store: Store, settings: Settings, scope: dict[str, Any] | None = None, *, session_factory: _SESSION_FACTORY | None = None,
    now: datetime | None = None, on_adopted: Callable[[Finding], Any] | None = None,
) -> dict[str, Any]:
    """Run discovery over the active targets' accounts and regions and return the run summary. See the module docstring.

    ``on_adopted`` is called once for every finding this run resolved as ``adopted``, after all regions are done. The
    run never fails because of it."""
    scope = scope or {}
    now = _as_utc(now or _utcnow())
    factory = session_factory or readonly_session
    targets = active_targets(store)
    scopes = resolve_scopes(settings, targets, scope.get("account_id"), scope.get("region"))
    snapshots = store.list_managed_inventory_snapshots()
    index = ManagedIndex(store.list_managed_resources(), targets, settings.aws_region)
    state_buckets = frozenset(
        m.group(1) for t in targets if (m := re.match(r"s3://([^/]+)/", str(t.get("state_locator") or "")))
    )
    exclusions = Exclusions(settings, store.list_discovery_ignores(include_expired=True), now, state_buckets)
    summary: dict[str, Any] = {"scope": {"account_id": scope.get("account_id"), "region": scope.get("region")},
                               "regions": [], "skipped_accounts": [], "errors": [], "totals": {}}
    budget = [MAX_ATTRIBUTIONS_PER_RUN]
    adopted: list[Finding] = []
    attributed: set[str] = set()
    for account, entry in scopes.items():
        problems = coverage_problems(settings, entry["targets"], snapshots, now)
        if problems:
            summary["skipped_accounts"].append({
                "account_id": account, "reason": "skipped: inventory incomplete",
                "rescan_targets": problems,
            })
            continue
        home = _home_region(settings, entry["all_regions"])
        context = {
            "index": index, "exclusions": exclusions, "all_targets": targets,
            "targets": [t for t in entry["targets"]], "adopted": adopted, "attributed": attributed,
        }
        for region in entry["regions"]:
            try:
                session = factory(account, region, settings)
                inventory = scan_region(session, account, region, home == region, settings.discovery_source)
                row = _process_region(store, settings, session, account, region, home, inventory, context, budget, now)
            except Exception as exc:  # one account or region failing must not stop the others
                logger.warning("Discovery failed for %s/%s: %s", account, region, exc)
                row = {"account_id": account, "region": region, "status": "error", "errors": [_describe_error(exc)]}
            summary["regions"].append(row)
            summary["errors"] += [{"account_id": account, "region": region, "message": m} for m in row.get("errors", [])]
    summary["attribution_retries"] = retry_attributions(store, settings, factory, targets, budget, now, scope, attributed)
    for finding in adopted if on_adopted else ():
        _notify_adopted(store, on_adopted, finding)
    regions = summary["regions"]
    summary["totals"] = {
        "accounts_scanned": len({r["account_id"] for r in regions if r["status"] == "scanned"}),
        "accounts_skipped": len(summary["skipped_accounts"]),
        "unmanaged": sum(r.get("unmanaged", 0) for r in regions),
        "created": sum(r.get("created", 0) for r in regions),
        "updated": sum(r.get("updated", 0) for r in regions),
        "resolved": sum(sum(r.get("resolved", {}).values()) for r in regions),
    }
    return summary


def start_run(store: Store, scope: dict[str, Any] | None = None) -> Any:
    """Record a running ``DiscoveryRun``. Returns it, or None when another run is already active."""
    return store.start_discovery_run({"account_id": (scope or {}).get("account_id"), "region": (scope or {}).get("region")})


def execute_run(
    store: Store, settings: Settings, run_id: str, scope: dict[str, Any] | None = None, *,
    session_factory: _SESSION_FACTORY | None = None, now: datetime | None = None,
    on_adopted: Callable[[Finding], Any] | None = None,
) -> dict[str, Any]:
    """Do the work of a run that ``start_run`` created and close its record. Never raises."""
    try:
        summary = discover(store, settings, scope, session_factory=session_factory, now=now, on_adopted=on_adopted)
    except Exception as exc:
        logger.exception("Discovery run %s failed", run_id)
        store.finish_discovery_run(run_id, "failed", {"scope": scope or {}}, error=_describe_error(exc))
        return {"scope": scope or {}, "error": _describe_error(exc)}
    store.finish_discovery_run(run_id, "completed", summary)
    return summary


def serialize_run(run: Any) -> dict[str, Any]:
    return {
        "id": run.id, "status": run.status, "started_at": _as_utc(run.started_at).isoformat(),
        "finished_at": _as_utc(run.finished_at).isoformat() if run.finished_at else None,
        "summary": json.loads(run.summary_json or "{}"), "error": run.error,
    }


def serialize_ignore(ignore: DiscoveryIgnore, now: datetime | None = None) -> dict[str, Any]:
    return {
        "id": ignore.id, "account_id": ignore.account_id, "region": ignore.region, "arn": ignore.arn,
        "identifier": ignore.identifier, "resource_type": ignore.resource_type, "reason": ignore.reason, "actor": ignore.actor,
        "created_at": _as_utc(ignore.created_at).isoformat(),
        "expires_at": _as_utc(ignore.expires_at).isoformat() if ignore.expires_at else None,
        "active": ignore_is_active(ignore, now or _utcnow()),
    }
