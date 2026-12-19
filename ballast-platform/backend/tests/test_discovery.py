"""Unmanaged-resource discovery: live inventory, matching, exclusions, coverage, findings, ignore, API. No live AWS."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.config import Settings
from app.main import create_app
from app.models import DiscoveryIgnore, DiscoveryRun, Finding, RepositoryDecisionRequest
from app.services import change_source, discovery
from app.services.a2ui_compiler import compile_decision_surface
from app.services.orchestrator import Orchestrator, _infer_severity
from app.services.repository_decisions import RepositoryDecisions
from app.store import Store

ACCOUNT = "111122223333"
OTHER_ACCOUNT = "222222222222"
REGION = "us-east-1"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
AUTH = {"Authorization": "Bearer engineer-test"}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(change_source, "_sleep", lambda seconds: None)


# ---------------------------------------------------------------------------
# Stub AWS
# ---------------------------------------------------------------------------


class Pages:
    """A paginated AWS call. One canned response per page; an Exception in the list is raised when its page is asked for."""

    def __init__(self, *pages, token="NextToken"):
        self.pages, self.token, self.calls = pages, token, []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        index = int(kwargs.get(self.token) or 0)
        page = self.pages[index]
        if isinstance(page, Exception):
            raise page
        return {**page, self.token: str(index + 1)} if index + 1 < len(self.pages) else dict(page)


def client_error(code="AccessDeniedException", operation="Call"):
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def cc_resource(identifier, **props):
    return {"Identifier": identifier, "Properties": json.dumps(props)}


class FakeSession:
    """What ``readonly_session`` returns: ``client(name)`` gives the canned API of that service."""

    def __init__(self, *, indexes=(), search=None, cloud_control=None, tags=(), ec2=None, cloudtrail=None, gone=(), get_errors=None):
        self.requested: list[str] = []
        # GetResource: identifiers in ``gone`` are not found; ``get_errors`` maps an identifier to an error code. Others exist.
        self.gone, self.get_errors, self.get_calls = set(gone), dict(get_errors or {}), []
        self.list_indexes = Pages({"Indexes": list(indexes)})
        self.search = search or Pages({"Resources": []})
        # cloud_control: {cfn type: [page, ...]} where a page is a list of descriptions or an Exception
        self.cc_pages = {
            t: Pages(*[p if isinstance(p, Exception) else {"ResourceDescriptions": p} for p in pages])
            for t, pages in (cloud_control or {}).items()
        }
        self.tags = tags if isinstance(tags, Pages) else Pages(*[{"ResourceTagMappingList": list(p)} for p in (tags or ([],))],
                                                                token="PaginationToken")
        self.ec2 = ec2 or default_ec2()
        self.cloudtrail = cloudtrail or Pages({"Events": []})

    def list_resources(self, **kwargs):
        pages = self.cc_pages.get(kwargs["TypeName"])
        return pages(**kwargs) if pages else {"ResourceDescriptions": []}

    def get_resource(self, **kwargs):
        self.get_calls.append(kwargs)
        identifier = kwargs["Identifier"]
        if identifier in self.gone:
            raise client_error("ResourceNotFoundException", "GetResource")
        if identifier in self.get_errors:
            raise client_error(self.get_errors[identifier], "GetResource")
        return {"TypeName": kwargs["TypeName"], "ResourceDescription": {"Identifier": identifier, "Properties": "{}"}}

    def client(self, name, **kwargs):
        self.requested.append(name)
        return {
            "resource-explorer-2": SimpleNamespace(list_indexes=self.list_indexes, search=self.search),
            "cloudcontrol": SimpleNamespace(list_resources=self.list_resources, get_resource=self.get_resource),
            "resourcegroupstaggingapi": SimpleNamespace(get_resources=self.tags),
            "ec2": self.ec2,
            "cloudtrail": SimpleNamespace(lookup_events=self.cloudtrail),
        }[name]


def default_ec2(vpcs=None, volumes=None):
    return SimpleNamespace(
        describe_volumes=volumes or Pages({"Volumes": []}),
        describe_vpcs=vpcs or Pages({"Vpcs": [{"VpcId": "vpc-default", "IsDefault": True}]}),
        describe_security_groups=Pages({"SecurityGroups": [{"GroupId": "sg-default", "GroupName": "default"}]}),
        describe_subnets=Pages({"Subnets": [{"SubnetId": "subnet-d1", "DefaultForAz": True}]}),
        describe_route_tables=Pages({"RouteTables": [{"RouteTableId": "rtb-main", "Associations": [{"Main": True}]}]}),
        describe_network_acls=Pages({"NetworkAcls": [{"NetworkAclId": "acl-default", "IsDefault": True}]}),
        describe_internet_gateways=Pages({"InternetGateways": [{"InternetGatewayId": "igw-1"}]}),
    )


class World:
    """Sessions per (account, region) and the factory discovery receives. Records which sessions were opened."""

    def __init__(self, sessions=None):
        self.sessions = sessions or {}
        self.opened: list[tuple[str, str]] = []

    def __call__(self, account, region, settings):
        self.opened.append((account, region))
        session = self.sessions[(account, region)]
        if isinstance(session, Exception):
            raise session
        return session


# ---------------------------------------------------------------------------
# Fixtures and builders
# ---------------------------------------------------------------------------


def make_settings(tmp_path, **overrides):
    values = dict(_env_file=None, database_url=f"sqlite:///{tmp_path / 'discovery.db'}", aws_region=REGION, api_token="engineer-test",
                  agent_token="agent-test", dry_run_github=True)
    values.update(overrides)
    return Settings(**values)


def explorer(env, source="resource-explorer"):
    """Make the test's settings read the live inventory from Resource Explorer (the default is Cloud Control)."""
    env.settings = env.settings.model_copy(update={"discovery_source": source})


def make_store(settings):
    store = Store(settings.database_url)
    store.init_db()
    return store


def target(target_id="t1", **overrides):
    return {"id": target_id, "repo": "acme/infra", "root_dir": "network", "workspace": "default", "account_id": ACCOUNT,
            "region": REGION, "engine": "terraform", "status": "verified", **overrides}


def row(rtype, rid, arn=None, *, account=ACCOUNT, region=REGION, address=None):
    return {"account_id": account, "region": region, "address": address or f"{rtype}.{rid.replace('-', '_')}",
            "resource_type": rtype, "resource_id": rid, "arn": arn}


def seed(store, *targets, inventory=None, observed=NOW - timedelta(hours=1), complete=True, truncated=False):
    """Insert targets and give each a managed inventory (``inventory``: {target id: [rows]}; default: empty and complete)."""
    store.insert_targets(list(targets))
    for t in targets:
        rows = (inventory or {}).get(t["id"], [])
        store.replace_managed_inventory(t["id"], rows, scan_run_id="run-1", observed_at=observed, complete=complete, truncated=truncated)


def discover(store, settings, world, *, now=NOW, **scope):
    return discovery.discover(store, settings, scope, session_factory=world, now=now)


def unmanaged(store, *, status=None):
    return [f for f in store.list_findings() if f.drift_kind == "unmanaged_resource" and (status is None or f.status == status)]


def region_row(summary, region=REGION, account=ACCOUNT):
    return next(r for r in summary["regions"] if r["region"] == region and r["account_id"] == account)


def one_bucket(name="acme-orphan", **props):
    return {"AWS::S3::Bucket": [[cc_resource(name, **props)]]}


@pytest.fixture
def env(tmp_path):
    settings = make_settings(tmp_path)
    return SimpleNamespace(settings=settings, store=make_store(settings), tmp_path=tmp_path)


# ---------------------------------------------------------------------------
# Inventory: Cloud Control and Resource Explorer
# ---------------------------------------------------------------------------


def test_cloud_control_path_lists_every_type_and_follows_pagination(env):
    seed(env.store, target())
    session = FakeSession(cloud_control={
        "AWS::S3::Bucket": [[cc_resource("orphan-a")], [cc_resource("orphan-b")]],
        "AWS::SQS::Queue": [[cc_resource("https://sqs.us-east-1.amazonaws.com/111122223333/jobs", Arn="arn:aws:sqs:us-east-1:111122223333:jobs")]],
        "AWS::EC2::SecurityGroup": [[cc_resource("sg-0abc")]],
        "AWS::DynamoDB::Table": [[cc_resource("orders")]],
    })

    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    found = {f.address: f for f in unmanaged(env.store)}
    assert set(found) == {
        "unmanaged:AWS::S3::Bucket:orphan-a", "unmanaged:AWS::S3::Bucket:orphan-b",
        "unmanaged:AWS::SQS::Queue:https://sqs.us-east-1.amazonaws.com/111122223333/jobs",
        "unmanaged:AWS::EC2::SecurityGroup:sg-0abc", "unmanaged:AWS::DynamoDB::Table:orders",
    }
    bucket = found["unmanaged:AWS::S3::Bucket:orphan-b"]
    assert (bucket.drift_kind, bucket.resource_type, bucket.resource_id, bucket.status) == ("unmanaged_resource", "aws_s3_bucket", "orphan-b", "open")
    assert bucket.aws_identity_key == f"{ACCOUNT}:{REGION}:orphan-b"
    assert (bucket.account_id, bucket.region, bucket.severity) == (ACCOUNT, REGION, "high")
    assert found["unmanaged:AWS::DynamoDB::Table:orders"].severity == "medium"
    assert found["unmanaged:AWS::EC2::SecurityGroup:sg-0abc"].severity == "high"
    assert bucket.drift_hash and bucket.fingerprint
    # The second S3 page was requested with the first page's token.
    assert [c.get("NextToken") for c in session.cc_pages["AWS::S3::Bucket"].calls] == [None, "1"]
    assert region_row(summary)["source"] == "cloud-control" and region_row(summary)["unmanaged"] == 5
    assert summary["totals"]["created"] == 5 and summary["errors"] == []
    assert "resource-explorer-2" not in session.requested and session.get_calls == []


def test_cloud_control_derives_arns_and_reads_tags_from_properties_and_the_tagging_api(env):
    seed(env.store, target())
    arn = "arn:aws:lambda:us-east-1:111122223333:function:fn-tagged"
    session = FakeSession(
        cloud_control={"AWS::Lambda::Function": [[cc_resource("fn-tagged"), cc_resource("fn-plain")]],
                       "AWS::SNS::Topic": [[cc_resource("arn:aws:sns:us-east-1:111122223333:alerts", Tags=[{"Key": "team", "Value": "ops"}])]]},
        tags=[[{"ResourceARN": arn, "Tags": [{"Key": "owner", "Value": "web"}]}], []],
    )
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    evidence = {f.resource_id: json.loads(f.changes_json) for f in unmanaged(env.store)}
    assert evidence["fn-tagged"]["arn"] == arn and evidence["fn-tagged"]["tags"] == {"owner": "web"}
    assert evidence["fn-plain"]["tags"] == {}
    assert evidence["arn:aws:sns:us-east-1:111122223333:alerts"]["tags"] == {"team": "ops"}
    assert evidence["fn-tagged"]["source"] == "cloud-control" and evidence["fn-tagged"]["cfn_type"] == "AWS::Lambda::Function"
    assert [c.get("PaginationToken") for c in session.tags.calls] == [None, "1"]


def re_item(arn, rtype, *, region=REGION, owner=ACCOUNT, tags=None):
    props = [{"Name": "tags", "LastReportedAt": "2026-06-01T00:00:00Z", "Data": [{"Key": k, "Value": v} for k, v in (tags or {}).items()]}]
    return {"Arn": arn, "ResourceType": rtype, "Region": region, "OwningAccountId": owner, "Service": rtype.split(":")[0], "Properties": props}


def test_resource_explorer_path_searches_and_filters(env):
    seed(env.store, target())
    explorer(env)
    search = Pages(
        {"Resources": [
            re_item("arn:aws:ec2:us-east-1:111122223333:security-group/sg-live", "ec2:security-group", tags={"Name": "web"}),
            re_item("arn:aws:s3:::bucket-a", "s3:bucket"),
            re_item("arn:aws:sqs:us-east-1:111122223333:q1", "sqs:queue"),
            re_item("arn:aws:ec2:us-west-2:111122223333:instance/i-west", "ec2:instance", region="us-west-2"),
            re_item("arn:aws:ec2:us-east-1:111122223333:internet-gateway/igw-x", "ec2:internet-gateway"),
            re_item("arn:aws:ec2:us-east-1:999999999999:instance/i-foreign", "ec2:instance", owner="999999999999"),
        ]},
        {"Resources": [
            re_item("arn:aws:iam::111122223333:role/team/app-role", "iam:role", region="global"),
            re_item("arn:aws:rds:us-east-1:111122223333:db:orders-db", "rds:db"),
            re_item("arn:aws:logs:us-east-1:111122223333:log-group:/app/x:*", "logs:log-group"),
            re_item("arn:aws:lambda:us-east-1:111122223333:function:fn", "lambda:function"),
            re_item("arn:aws:sns:us-east-1:111122223333:alerts", "sns:topic"),
            re_item("arn:aws:dynamodb:us-east-1:111122223333:table/orders", "dynamodb:table"),
            re_item("arn:aws:ec2:us-east-1:111122223333:vpc/vpc-live", "ec2:vpc"),
            re_item("arn:aws:ec2:us-east-1:111122223333:subnet/subnet-live", "ec2:subnet"),
            re_item("arn:aws:ec2:us-east-1:111122223333:volume/vol-live", "ec2:volume"),
            re_item("arn:aws:ec2:us-east-1:111122223333:instance/i-live", "ec2:instance"),
        ]},
    )
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL", "Arn": "arn:aws:resource-explorer-2:us-east-1:111122223333:index/x"}], search=search)

    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    assert {f.resource_id for f in unmanaged(env.store)} == {
        "sg-live", "bucket-a", "https://sqs.us-east-1.amazonaws.com/111122223333/q1", "app-role", "orders-db", "/app/x",
        "fn", "arn:aws:sns:us-east-1:111122223333:alerts", "orders", "vpc-live", "subnet-live", "vol-live", "i-live",
    }
    sg = next(f for f in unmanaged(env.store) if f.resource_id == "sg-live")
    assert json.loads(sg.changes_json)["source"] == "resource-explorer" and json.loads(sg.changes_json)["tags"] == {"Name": "web"}
    assert region_row(summary)["source"] == "resource-explorer"
    assert "resourcegroupstaggingapi" not in session.requested  # nothing is listed through Cloud Control or the tagging API
    # Every candidate is confirmed with one GetResource call, by Cloud Control type and identifier.
    assert len(session.get_calls) == 13 and {"TypeName": "AWS::S3::Bucket", "Identifier": "bucket-a"} in session.get_calls
    assert {"TypeName": "AWS::EC2::SecurityGroup", "Identifier": "sg-live"} in session.get_calls
    assert [c.get("NextToken") for c in search.calls] == [None, "1"] and search.calls[0]["QueryString"] == "*"


def test_volumes_attached_to_an_instance_are_not_findings(env):
    seed(env.store, target())
    explorer(env)
    volumes = Pages({"Volumes": [{"VolumeId": "vol-root", "Attachments": [{"InstanceId": "i-1", "Device": "/dev/xvda"}]},
                                 {"VolumeId": "vol-free", "Attachments": []}]})
    search = Pages({"Resources": [re_item("arn:aws:ec2:us-east-1:111122223333:volume/vol-root", "ec2:volume"),
                                  re_item("arn:aws:ec2:us-east-1:111122223333:volume/vol-free", "ec2:volume")]})
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], search=search, ec2=default_ec2(volumes=volumes))
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["vol-free"]
    assert region_row(summary)["excluded"] == {"attached_volume": 1}


def test_a_failing_volume_lookup_concludes_nothing_about_volumes(env):
    seed(env.store, target())
    explorer(env)
    search = Pages({"Resources": [re_item("arn:aws:ec2:us-east-1:111122223333:volume/vol-x", "ec2:volume"),
                                  re_item("arn:aws:s3:::bucket-a", "s3:bucket")]})
    ec2 = default_ec2(volumes=Pages(client_error("UnauthorizedOperation", "DescribeVolumes")))
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], search=search, ec2=ec2)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["bucket-a"]
    assert any("attached volume lookup" in e for e in region_row(summary)["errors"])


def test_the_default_security_group_of_any_vpc_is_never_a_finding(env):
    seed(env.store, target())
    explorer(env)
    search = Pages({"Resources": [re_item("arn:aws:ec2:us-east-1:111122223333:security-group/sg-vpcdefault", "ec2:security-group"),
                                  re_item("arn:aws:ec2:us-east-1:111122223333:security-group/sg-app", "ec2:security-group")]})
    ec2 = default_ec2()
    # Only the lookup that is not scoped to the default VPC returns it: it is the default group of some other VPC.
    ec2.describe_security_groups = lambda **kw: {"SecurityGroups": [] if any(f["Name"] == "vpc-id" for f in kw.get("Filters") or [])
                                                  else [{"GroupId": "sg-vpcdefault", "GroupName": "default"}]}
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], search=search, ec2=ec2)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["sg-app"]
    assert region_row(summary)["excluded"] == {"default_security_group": 1}


def test_a_failing_default_security_group_lookup_concludes_nothing_about_security_groups(env):
    seed(env.store, target())
    explorer(env)
    search = Pages({"Resources": [re_item("arn:aws:ec2:us-east-1:111122223333:security-group/sg-x", "ec2:security-group"),
                                  re_item("arn:aws:s3:::bucket-a", "s3:bucket")]})
    calls = []

    def describe(**kwargs):
        calls.append(kwargs)
        if {"Name": "vpc-id", "Values": ["vpc-default"]} in (kwargs.get("Filters") or []):
            return {"SecurityGroups": []}
        raise client_error("UnauthorizedOperation", "DescribeSecurityGroups")

    ec2 = default_ec2()
    ec2.describe_security_groups = describe
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], search=search, ec2=ec2)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["bucket-a"]
    assert any("default security group lookup" in e for e in region_row(summary)["errors"])


def test_platform_resources_are_recognized_by_project_tag_and_log_group_path(env):
    seed(env.store, target())
    explorer(env)
    search = Pages({"Resources": [
        re_item("arn:aws:ec2:us-east-1:111122223333:security-group/sg-platform", "ec2:security-group", tags={"Project": "ballast-platform"}),
        re_item("arn:aws:logs:us-east-1:111122223333:log-group:/ecs/ballast-platform:*", "logs:log-group"),
        re_item("arn:aws:logs:us-east-1:111122223333:log-group:/ecs/other:*", "logs:log-group"),
    ]})
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], search=search)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["/ecs/other"]
    assert region_row(summary)["excluded"] == {"ballast": 2}


def test_the_state_bucket_of_an_onboarded_target_is_not_a_finding(env):
    seed(env.store, target(state_locator="s3://acme-tfstate/infra/terraform.tfstate"))
    explorer(env)
    search = Pages({"Resources": [re_item("arn:aws:s3:::acme-tfstate", "s3:bucket"), re_item("arn:aws:s3:::acme-orphan", "s3:bucket")]})
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], search=search)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["acme-orphan"]
    assert region_row(summary)["excluded"] == {"state_bucket": 1}


def test_resource_explorer_is_used_only_with_a_local_index_in_the_region(env):
    seed(env.store, target())
    explorer(env)
    aggregator_only = FakeSession(indexes=[{"Region": REGION, "Type": "AGGREGATOR"}, {"Region": "eu-west-1", "Type": "LOCAL"}],
                                  cloud_control=one_bucket())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): aggregator_only}))
    assert aggregator_only.search.calls == [] and "cloudcontrol" in aggregator_only.requested
    assert aggregator_only.list_indexes.calls[0]["Regions"] == [REGION]


def test_a_failing_resource_explorer_search_falls_back_to_cloud_control(env):
    seed(env.store, target())
    explorer(env)
    session = FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], search=Pages(client_error("UnauthorizedException", "Search")),
                          cloud_control=one_bucket())
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["acme-orphan"]
    assert region_row(summary)["source"] == "cloud-control"
    assert "Resource Explorer search failed" in region_row(summary)["notes"][0]


def test_throttled_listing_is_retried(env):
    seed(env.store, target())
    throttle = client_error("ThrottlingException", "ListResources")
    session = FakeSession()
    calls = []

    class Flaky(Pages):
        def __call__(self, **kwargs):
            calls.append(1)
            if len(calls) < 3:
                raise throttle
            return {"ResourceDescriptions": [cc_resource("acme-orphan")]}

    session.cc_pages["AWS::S3::Bucket"] = Flaky({})
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["acme-orphan"] and len(calls) == 3


def test_global_types_are_listed_only_in_the_home_region(env):
    other = "eu-west-1"
    seed(env.store, target(), target("t2", region=other, root_dir="eu"))
    home = FakeSession(cloud_control={"AWS::IAM::Role": [[cc_resource("app-role")]]})
    away = FakeSession(cloud_control={"AWS::IAM::Role": [[cc_resource("app-role")]]})
    discover(env.store, env.settings, World({(ACCOUNT, REGION): home, (ACCOUNT, other): away}))
    assert [c["TypeName"] for p in (home.cc_pages, away.cc_pages) for c in p.get("AWS::IAM::Role", Pages()).calls] == ["AWS::IAM::Role"]
    assert [f.region for f in unmanaged(env.store)] == [REGION]


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def test_managed_resources_match_by_arn_or_identifier(env):
    seed(env.store, target(), inventory={"t1": [
        row("aws_s3_bucket", "managed-by-id", None),
        row("aws_sqs_queue", "https://sqs.us-east-1.amazonaws.com/111122223333/q", "arn:aws:sqs:us-east-1:111122223333:q"),
        row("aws_security_group", "sg-by-arn", "arn:aws:ec2:us-east-1:111122223333:security-group/sg-by-arn"),
        row("aws_instance", "i-managed", None),
        row("aws_cloudwatch_log_group", "/app/x", "arn:aws:logs:us-east-1:111122223333:log-group:/app/x"),
    ]})
    session = FakeSession(cloud_control={
        "AWS::S3::Bucket": [[cc_resource("managed-by-id"), cc_resource("not-managed")]],
        # Cloud Control identifies a queue by URL; the state row has the same URL and ARN.
        "AWS::SQS::Queue": [[cc_resource("https://sqs.us-east-1.amazonaws.com/111122223333/q"), cc_resource("https://sqs.us-east-1.amazonaws.com/111122223333/other")]],
        "AWS::EC2::SecurityGroup": [[cc_resource("sg-by-arn"), cc_resource("sg-unclaimed")]],
        "AWS::EC2::Instance": [[cc_resource("i-managed")]],
        "AWS::Logs::LogGroup": [[cc_resource("/app/x"), cc_resource("/app/y")]],
    })
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert sorted(f.resource_id for f in unmanaged(env.store)) == sorted([
        "not-managed", "https://sqs.us-east-1.amazonaws.com/111122223333/other", "sg-unclaimed", "/app/y"])
    assert region_row(summary)["managed"] == 5


def test_matching_is_per_account_and_regional_ids_need_the_arn_region(env):
    seed(env.store, target(), inventory={"t1": [
        row("aws_instance", "i-1", "arn:aws:ec2:us-west-2:111122223333:instance/i-1", region="us-west-2"),
        row("aws_s3_bucket", "shared-name", "arn:aws:s3:::shared-name"),
        row("aws_sqs_queue", "queue-elsewhere", "arn:aws:sqs:us-east-1:222222222222:queue-elsewhere", account=OTHER_ACCOUNT),
    ]})
    session = FakeSession(cloud_control={
        "AWS::EC2::Instance": [[cc_resource("i-1")]],  # same id, but the state's ARN says us-west-2
        "AWS::S3::Bucket": [[cc_resource("shared-name")]],  # global namespace: region-agnostic
        "AWS::SQS::Queue": [[cc_resource("queue-elsewhere", Arn="arn:aws:sqs:us-east-1:111122223333:queue-elsewhere")]],
    })
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert sorted(f.resource_id for f in unmanaged(env.store)) == ["i-1", "queue-elsewhere"]


def test_resources_without_an_arn_account_match_every_account_the_target_deploys_into(env):
    provider = {"member": {"account_id": OTHER_ACCOUNT, "region": REGION}}
    seed(env.store, target(provider_roles=provider), inventory={"t1": [row("aws_s3_bucket", "bucket-in-b", "arn:aws:s3:::bucket-in-b")]})
    world = World({(ACCOUNT, REGION): FakeSession(), (OTHER_ACCOUNT, REGION): FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource("bucket-in-b")]]})})
    summary = discover(env.store, env.settings, world)
    assert unmanaged(env.store) == [] and region_row(summary, account=OTHER_ACCOUNT)["managed"] == 1


# ---------------------------------------------------------------------------
# Exclusions
# ---------------------------------------------------------------------------

DEFAULT_VPC_ENV = {
    "AWS::EC2::VPC": [[cc_resource("vpc-default")]],
    "AWS::EC2::SecurityGroup": [[cc_resource("sg-default")]],
    "AWS::EC2::Subnet": [[cc_resource("subnet-d1")]],
}

EXCLUDED = {
    "default_vpc": dict(cloud_control=DEFAULT_VPC_ENV),
    "service_linked_role_name": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("AWSServiceRoleForECS")]]}, reason="service_linked_role"),
    "service_linked_role_path": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("ecs-slr", Path="/aws-service-role/ecs.amazonaws.com/")]]}, reason="service_linked_role"),
    "reserved_sso_role": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("AWSReservedSSO_Admin_0abc")]]}, reason="service_linked_role"),
    "reserved_sso_arn": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("sso-admin", Arn="arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/sso-admin")]]}, reason="service_linked_role"),
    "organization_role": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("OrganizationAccountAccessRole")]]}, reason="service_linked_role"),
    "cdk_deploy_role": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("cdk-hnb659fds-deploy-role-111122223333-us-east-1")]]}, reason="cdk_bootstrap_role"),
    "cdk_lookup_role_custom_qualifier": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("cdk-myqual01-lookup-role-111122223333-eu-west-1")]]}, reason="cdk_bootstrap_role"),
    "cdk_tagged_role": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("renamed-bootstrap-role", Tags=[{"Key": "aws-cdk:bootstrap-role", "Value": "deploy"}])]]}, reason="cdk_bootstrap_role"),
    "stackset_exec": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("stacksets-exec-0123456789abcdef")]]}, reason="service_linked_role"),
    "stackset_execution_role": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("AWSCloudFormationStackSetExecutionRole")]]}, reason="service_linked_role"),
    "ballast_role_name": dict(cloud_control={"AWS::IAM::Role": [[cc_resource("ballast-member-plan")]]}, reason="ballast"),
    "ballast_bucket_name": dict(cloud_control={"AWS::S3::Bucket": [[cc_resource("ballast-state-bucket")]]}, reason="ballast"),
    "ballast_name_tag": dict(cloud_control={"AWS::EC2::Instance": [[cc_resource("i-1", Tags=[{"Key": "Name", "Value": "ballast-runner"}])]]}, reason="ballast"),
    "ballast_managed_tag": dict(cloud_control={"AWS::SQS::Queue": [[cc_resource("https://sqs.us-east-1.amazonaws.com/111122223333/q", Tags=[{"Key": "ballast:managed", "Value": "true"}])]]}, reason="ballast"),
    "cloudformation_tag": dict(cloud_control={"AWS::SNS::Topic": [[cc_resource("arn:aws:sns:us-east-1:111122223333:t", Tags=[{"Key": "aws:cloudformation:stack-id", "Value": "arn:aws:cloudformation:us-east-1:111122223333:stack/s/1"}])]]}, reason="cloudformation"),
    "cloudformation_tag_from_tagging_api": dict(
        cloud_control={"AWS::Lambda::Function": [[cc_resource("cfn-fn")]]},
        tags=[[{"ResourceARN": "arn:aws:lambda:us-east-1:111122223333:function:cfn-fn", "Tags": [{"Key": "aws:cloudformation:stack-id", "Value": "x"}]}]],
        reason="cloudformation"),
    "ballast_ignore_tag": dict(cloud_control={"AWS::DynamoDB::Table": [[cc_resource("t", Tags=[{"Key": "ballast:ignore", "Value": "true"}])]]}, reason="ballast_ignore"),
}


@pytest.mark.parametrize("name", [
    "cdk-hnb659fds-deploy-role",                                    # no account or region
    "cdk-hnb659fds-admin-role-111122223333-us-east-1",              # not one of the five bootstrap kinds
    "my-cdk-hnb659fds-deploy-role-111122223333-us-east-1",          # prefix before cdk-
    "cdk-hnb659fds-deploy-role-1111-us-east-1",                     # account is not 12 digits
    "cdk-app-role",
])
def test_roles_that_only_resemble_cdk_bootstrap_roles_are_still_findings(env, name):
    seed(env.store, target())
    session = FakeSession(cloud_control={"AWS::IAM::Role": [[cc_resource(name)]]})
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == [name]


@pytest.mark.parametrize("case", sorted(EXCLUDED))
def test_exclusions_are_never_findings(env, case):
    spec = dict(EXCLUDED[case])
    reason = spec.pop("reason", case)
    seed(env.store, target())
    spec["cloud_control"] = {**spec["cloud_control"], "AWS::RDS::DBInstance": [[cc_resource("real-orphan")]]}
    session = FakeSession(**spec)

    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    assert [f.resource_id for f in unmanaged(env.store)] == ["real-orphan"]
    assert region_row(summary)["excluded"].get(reason, 0) >= 1 and sum(region_row(summary)["excluded"].values()) >= 1


def test_default_vpc_lookup_uses_describe_calls_for_the_default_vpc(env):
    seed(env.store, target())
    ec2 = default_ec2()
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(ec2=ec2)}))
    assert ec2.describe_vpcs.calls[0]["Filters"] == [{"Name": "isDefault", "Values": ["true"]}]
    for call in (ec2.describe_security_groups, ec2.describe_subnets, ec2.describe_route_tables, ec2.describe_network_acls):
        assert {"Name": "vpc-id", "Values": ["vpc-default"]} in call.calls[0]["Filters"]
    assert ec2.describe_internet_gateways.calls[0]["Filters"] == [{"Name": "attachment.vpc-id", "Values": ["vpc-default"]}]


def test_failed_default_vpc_lookup_concludes_nothing_about_vpc_types(env):
    seed(env.store, target())
    ec2 = default_ec2(vpcs=Pages(client_error("UnauthorizedOperation", "DescribeVpcs")))
    session = FakeSession(ec2=ec2, cloud_control={**DEFAULT_VPC_ENV, "AWS::S3::Bucket": [[cc_resource("acme-orphan")]]})
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["acme-orphan"]
    assert set(region_row(summary)["failed_types"]) == {"AWS::EC2::VPC", "AWS::EC2::SecurityGroup", "AWS::EC2::Subnet"}
    assert any("default VPC lookup" in e["message"] for e in summary["errors"])


def test_discovery_ignore_by_arn_identifier_and_expiry(env):
    seed(env.store, target())
    far, past = NOW + timedelta(days=30), NOW - timedelta(days=1)
    for ignore in (
        DiscoveryIgnore(account_id=ACCOUNT, region=REGION, arn="arn:aws:s3:::by-arn", expires_at=far),
        DiscoveryIgnore(account_id=ACCOUNT, region=REGION, identifier="by-identifier", expires_at=None),
        DiscoveryIgnore(account_id=ACCOUNT, region=REGION, identifier="expired", expires_at=past),
        DiscoveryIgnore(account_id=OTHER_ACCOUNT, region=REGION, identifier="other-account", expires_at=None),
    ):
        env.store.add_discovery_ignore(ignore)
    names = ["by-arn", "by-identifier", "expired", "other-account"]
    session = FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource(n) for n in names]]})
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert sorted(f.resource_id for f in unmanaged(env.store)) == ["expired", "other-account"]
    assert region_row(summary)["excluded"] == {"discovery_ignore": 2}


def test_exclude_patterns_match_the_arn(tmp_path):
    settings = make_settings(tmp_path, discovery_exclude_patterns=["arn:aws:s3:::scratch-*", "arn:aws:sqs:*:*:tmp-*"])
    store = make_store(settings)
    seed(store, target())
    session = FakeSession(cloud_control={
        "AWS::S3::Bucket": [[cc_resource("scratch-1"), cc_resource("keep-me")]],
        "AWS::SQS::Queue": [[cc_resource("https://sqs.us-east-1.amazonaws.com/111122223333/tmp-q"), cc_resource("https://sqs.us-east-1.amazonaws.com/111122223333/real-q")]],
    })
    summary = discover(store, settings, World({(ACCOUNT, REGION): session}))
    assert sorted(f.resource_id for f in unmanaged(store)) == ["https://sqs.us-east-1.amazonaws.com/111122223333/real-q", "keep-me"]
    assert region_row(summary)["excluded"] == {"exclude_pattern": 2}


def test_exclude_patterns_setting_reads_a_json_env_list(monkeypatch):
    monkeypatch.setenv("BALLAST_DISCOVERY_EXCLUDE_PATTERNS", '["arn:aws:s3:::x-*"]')
    monkeypatch.setenv("BALLAST_DISCOVERY_MAX_INVENTORY_AGE_HOURS", "12")
    cfg = Settings(_env_file=None)
    assert cfg.discovery_exclude_patterns == ["arn:aws:s3:::x-*"] and cfg.discovery_max_inventory_age_hours == 12
    monkeypatch.delenv("BALLAST_DISCOVERY_MAX_INVENTORY_AGE_HOURS")
    assert Settings(_env_file=None).discovery_max_inventory_age_hours == 48


# ---------------------------------------------------------------------------
# Coverage rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case, kwargs, reason", [
    ("missing", dict(inventory_for=[]), "no managed inventory"),
    ("stale", dict(observed=NOW - timedelta(hours=49)), "49 hours old (limit 48)"),
    ("incomplete", dict(complete=False), "incomplete"),
    ("truncated", dict(truncated=True), "truncated"),
])
def test_an_account_without_a_usable_inventory_is_skipped(env, case, kwargs, reason):
    t = target()
    env.store.insert_targets([t])
    if case != "missing":
        env.store.replace_managed_inventory("t1", [], scan_run_id="r", observed_at=kwargs.get("observed", NOW - timedelta(hours=1)),
                                            complete=kwargs.get("complete", True), truncated=kwargs.get("truncated", False))
    stale_finding = env.store.save_finding(Finding(
        address="unmanaged:AWS::S3::Bucket:old", resource_type="aws_s3_bucket", resource_id="old", drift_kind="unmanaged_resource",
        account_id=ACCOUNT, region=REGION, drift_hash="d", fingerprint="f"))
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())})

    summary = discover(env.store, env.settings, world)

    assert world.opened == [] and summary["regions"] == []
    [skipped] = summary["skipped_accounts"]
    assert skipped["account_id"] == ACCOUNT and skipped["reason"] == "skipped: inventory incomplete"
    [rescan] = skipped["rescan_targets"]
    assert rescan["target_id"] == "t1" and rescan["repo"] == "acme/infra" and rescan["root_dir"] == "network" and reason in rescan["reason"]
    assert unmanaged(env.store, status="open") == [env.store.get_finding(stale_finding.id)]  # nothing created, nothing resolved
    assert summary["totals"]["accounts_skipped"] == 1


def test_one_stale_target_skips_the_whole_account_and_lists_only_that_target(env):
    seed(env.store, target(), target("t2", root_dir="app"))
    env.store.replace_managed_inventory("t2", [], scan_run_id="r", observed_at=NOW - timedelta(days=5), complete=True, truncated=False)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession()}))
    assert [t["target_id"] for t in summary["skipped_accounts"][0]["rescan_targets"]] == ["t2"]


def test_the_inventory_age_limit_is_a_setting(tmp_path):
    settings = make_settings(tmp_path, discovery_max_inventory_age_hours=2)
    store = make_store(settings)
    seed(store, target(), observed=NOW - timedelta(hours=3))
    summary = discover(store, settings, World({(ACCOUNT, REGION): FakeSession()}))
    assert "3 hours old (limit 2)" in summary["skipped_accounts"][0]["rescan_targets"][0]["reason"]


def test_a_skipped_account_does_not_stop_the_others(env):
    other = target("t2", account_id=OTHER_ACCOUNT, root_dir="other")
    env.store.insert_targets([target(), other])
    env.store.replace_managed_inventory("t2", [], scan_run_id="r", observed_at=NOW, complete=True, truncated=False)
    world = World({(OTHER_ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())})
    summary = discover(env.store, env.settings, world)
    assert [s["account_id"] for s in summary["skipped_accounts"]] == [ACCOUNT]
    assert world.opened == [(OTHER_ACCOUNT, REGION)] and len(unmanaged(env.store)) == 1


def test_engines_without_an_inventory(env):
    cfn = target("cfn", engine="cloudformation", root_dir="stacks")
    seed(env.store, target(), cfn)
    covered = discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession()}))
    assert covered["skipped_accounts"] == [], "CloudFormation targets report no inventory; the stack-id tag exclusion covers them"
    env.store.insert_targets([target("pulumi", engine="pulumi", root_dir="p")])
    blocked = discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession()}))
    assert "pulumi engine reports no managed inventory" in blocked["skipped_accounts"][0]["rescan_targets"][0]["reason"]


def test_only_active_targets_count(env):
    seed(env.store, target(), target("gone", status="archived", root_dir="old"), target("pending", status="verifying", root_dir="new"))
    # An archived or still-verifying target without an inventory neither blocks the account nor adds a region.
    world = World({(ACCOUNT, REGION): FakeSession()})
    summary = discover(env.store, env.settings, world)
    assert summary["skipped_accounts"] == [] and world.opened == [(ACCOUNT, REGION)]


def test_accounts_and_regions_come_from_targets_and_provider_roles(env):
    provider = {"shared": {"account_id": OTHER_ACCOUNT, "region": "eu-west-1"}, "engine_cfg": {"account_id": "not-an-account"}}
    seed(env.store, target(provider_roles=provider, state_account_id="999999999999"))
    env.store.replace_managed_inventory("t1", [], scan_run_id="r", observed_at=NOW, complete=True, truncated=False)
    world = World({(ACCOUNT, REGION): FakeSession(), (OTHER_ACCOUNT, "eu-west-1"): FakeSession()})
    discover(env.store, env.settings, world)
    assert sorted(world.opened) == [(ACCOUNT, REGION), (OTHER_ACCOUNT, "eu-west-1")]


def test_scope_filters_narrow_the_run(env):
    seed(env.store, target(), target("t2", region="eu-west-1", root_dir="eu"))
    world = World({(ACCOUNT, REGION): FakeSession(), (ACCOUNT, "eu-west-1"): FakeSession()})
    discover(env.store, env.settings, world, account_id=ACCOUNT, region="eu-west-1")
    assert world.opened == [(ACCOUNT, "eu-west-1")]
    assert discovery.resolve_scopes(env.settings, discovery.active_targets(env.store), "000000000000") == {}


def test_a_region_that_cannot_be_opened_is_an_error_and_others_continue(env):
    seed(env.store, target(), target("t2", region="eu-west-1", root_dir="eu"))
    world = World({(ACCOUNT, REGION): RuntimeError("cannot assume the role"), (ACCOUNT, "eu-west-1"): FakeSession(cloud_control=one_bucket())})
    summary = discover(env.store, env.settings, world)
    assert region_row(summary)["status"] == "error" and "cannot assume the role" in region_row(summary)["errors"][0]
    assert region_row(summary, "eu-west-1")["status"] == "scanned" and len(unmanaged(env.store)) == 1
    assert summary["errors"] == [{"account_id": ACCOUNT, "region": REGION, "message": "cannot assume the role"}]


# ---------------------------------------------------------------------------
# Candidate ranking
# ---------------------------------------------------------------------------


def ranked(env, cloud_control, *, tags=(), inventory=None, extra_targets=()):
    seed(env.store, target("t-net", root_dir="network"), target("t-app", repo="acme/app", root_dir="app"), *extra_targets, inventory=inventory)
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=cloud_control, tags=tags)}))
    finding = next(f for f in unmanaged(env.store) if f.resource_id == "sg-orphan" or f.resource_id.startswith("acme"))
    return finding, json.loads(finding.changes_json)["candidates"]


def test_tag_matching_the_root_scores_three_and_sets_the_finding_target(env):
    finding, candidates = ranked(env, {"AWS::EC2::SecurityGroup": [[cc_resource("sg-orphan", Tags=[{"Key": "Project", "Value": "Network"}])]]})
    assert [(c["target_id"], c["score"]) for c in candidates] == [("t-net", 3), ("t-app", 0)]
    assert candidates[0]["reasons"] == ["a tag names this target"] and candidates[0]["repo"] == "acme/infra"
    assert (finding.target_id, finding.repo, finding.root_dir, finding.workspace) == ("t-net", "acme/infra", "network", "default")


def test_any_tag_value_equal_to_the_repo_name_scores(env):
    finding, candidates = ranked(env, {"AWS::EC2::SecurityGroup": [[cc_resource("sg-orphan", Tags=[{"Key": "Owner", "Value": "app"}])]]})
    assert candidates[0]["target_id"] == "t-app" and candidates[0]["score"] == 3 and finding.target_id == "t-app"


def test_environment_tag_matches_the_target_environment(env):
    finding, candidates = ranked(env, {"AWS::EC2::SecurityGroup": [[cc_resource("sg-orphan", Tags=[{"Key": "Environment", "Value": "prod"}])]]},
                                 extra_targets=[target("t-prod", root_dir="zzz", environment="prod")])
    assert candidates[0]["target_id"] == "t-prod" and candidates[0]["score"] == 3


def test_shared_name_prefix_with_a_managed_resource_scores_two(env):
    inventory = {"t-app": [row("aws_s3_bucket", "acme-app-assets", "arn:aws:s3:::acme-app-assets")]}
    finding, candidates = ranked(env, {"AWS::S3::Bucket": [[cc_resource("acme-app-uploads")]]}, inventory=inventory)
    assert [(c["target_id"], c["score"]) for c in candidates] == [("t-app", 2), ("t-net", 0)]
    assert "acme-app-" in candidates[0]["reasons"][0] and finding.target_id == "t-app"


def test_a_prefix_without_a_word_boundary_does_not_score(env):
    inventory = {"t-app": [row("aws_s3_bucket", "acmeassets", "arn:aws:s3:::acmeassets")]}
    _, candidates = ranked(env, {"AWS::S3::Bucket": [[cc_resource("acmeuploads")]]}, inventory=inventory)
    assert all(c["score"] == 0 for c in candidates)


def test_reference_from_a_managed_resource_scores_two(env):
    inventory = {"t-app": [row("aws_instance", "i-managed", "arn:aws:ec2:us-east-1:111122223333:instance/i-managed")]}
    cloud_control = {
        "AWS::EC2::Instance": [[cc_resource("i-managed", SecurityGroupIds=["sg-orphan"])]],
        "AWS::EC2::SecurityGroup": [[cc_resource("sg-orphan")]],
    }
    finding, candidates = ranked(env, cloud_control, inventory=inventory)
    assert [(c["target_id"], c["score"]) for c in candidates] == [("t-app", 2), ("t-net", 0)]
    assert candidates[0]["reasons"] == ["a managed resource of this target references it"] and finding.target_id == "t-app"


def test_signals_add_up_and_order_the_candidates(env):
    inventory = {
        "t-net": [row("aws_security_group", "sg-net-managed", "arn:aws:ec2:us-east-1:111122223333:security-group/sg-net-managed")],
        "t-app": [row("aws_s3_bucket", "acme-orders-a", "arn:aws:s3:::acme-orders-a")],
    }
    cloud_control = {"AWS::S3::Bucket": [[cc_resource("acme-orders-b", Tags=[{"Key": "Stack", "Value": "app"}])]]}
    finding, candidates = ranked(env, cloud_control, inventory=inventory)
    assert [(c["target_id"], c["score"]) for c in candidates] == [("t-app", 5), ("t-net", 0)]
    assert finding.target_id == "t-app"


def test_no_signal_leaves_the_finding_unassigned_but_lists_the_eligible_targets(env):
    finding, candidates = ranked(env, {"AWS::EC2::SecurityGroup": [[cc_resource("sg-orphan")]]})
    assert [(c["target_id"], c["score"]) for c in candidates] == [("t-app", 0), ("t-net", 0)]  # ties order by repo, then root
    assert (finding.target_id, finding.repo, finding.root_dir, finding.workspace) == (None, "", "", "")


def test_targets_in_another_region_or_account_are_not_candidates(env):
    extras = [target("t-west", region="us-west-2", root_dir="west"), target("t-other", account_id=OTHER_ACCOUNT, root_dir="o")]
    seed(env.store, target("t-net"), *extras)
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource("x-bucket")]]}),
                   (ACCOUNT, "us-west-2"): FakeSession(), (OTHER_ACCOUNT, REGION): FakeSession()})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    assert [c["target_id"] for c in json.loads(finding.changes_json)["candidates"]] == ["t-net"]


def test_a_provider_role_target_is_a_candidate_for_the_provider_account(env):
    seed(env.store, target("t-net", provider_roles={"shared": {"account_id": OTHER_ACCOUNT, "region": REGION}}), target("t-b", account_id=OTHER_ACCOUNT, root_dir="b"))
    world = World({(ACCOUNT, REGION): FakeSession(), (OTHER_ACCOUNT, REGION): FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource("x-bucket")]]})})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    assert [c["target_id"] for c in json.loads(finding.changes_json)["candidates"]] == ["t-b", "t-net"]


# ---------------------------------------------------------------------------
# Findings: create, update, resolve
# ---------------------------------------------------------------------------


def test_findings_follow_the_finding_conventions(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    [finding] = unmanaged(env.store)
    assert finding.address == "unmanaged:AWS::S3::Bucket:acme-orphan" and finding.resource_name == "acme-orphan"
    assert finding.engine == "terraform" and finding.redacted_plan_json == "{}" and finding.restore_actions_json == "[]"
    assert (finding.commit_sha, finding.state_serial, finding.state_lineage) == (None, None, None)
    evidence = json.loads(finding.changes_json)
    assert set(evidence) == {"arn", "cfn_type", "tags", "name", "candidates", "source"} and evidence["arn"] == "arn:aws:s3:::acme-orphan"
    [event] = [e for e in env.store.list_audit(finding.id) if e.event_type == "unmanaged_detected"]
    assert "acme-orphan" in event.summary and event.actor == "discovery"


def test_a_second_run_reuses_the_open_finding(env):
    seed(env.store, target())
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())})
    first = discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    second = discover(env.store, env.settings, world)
    [again] = unmanaged(env.store)
    assert again.id == finding.id and again.fingerprint == finding.fingerprint and again.status == "open"
    assert (first["totals"]["created"], second["totals"]["created"], second["totals"]["updated"]) == (1, 0, 0)
    assert [e.event_type for e in env.store.list_audit(finding.id) if e.event_type.startswith("unmanaged")] == ["unmanaged_detected"]


def test_changed_tags_update_the_finding_and_keep_its_status(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    [finding] = unmanaged(env.store)
    finding.status = "investigating"
    env.store.save_finding(finding)
    tagged = FakeSession(cloud_control=one_bucket(Tags=[{"Key": "Project", "Value": "network"}]))
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): tagged}))
    updated = env.store.get_finding(finding.id)
    assert summary["totals"]["updated"] == 1 and updated.status == "investigating"
    assert json.loads(updated.changes_json)["tags"] == {"Project": "network"} and updated.target_id == "t1"
    assert any(e.event_type == "unmanaged_updated" for e in env.store.list_audit(finding.id))
    assert updated.fingerprint == finding.fingerprint


def test_a_finding_resolves_as_adopted_once_a_target_manages_the_resource(env):
    seed(env.store, target())
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    env.store.replace_managed_inventory("t1", [row("aws_s3_bucket", "acme-orphan", "arn:aws:s3:::acme-orphan", address="aws_s3_bucket.orphan")],
                                        scan_run_id="run-2", observed_at=NOW, complete=True, truncated=False)

    summary = discover(env.store, env.settings, world)

    assert env.store.get_finding(finding.id).status == "resolved" and summary["totals"]["resolved"] == 1
    assert region_row(summary)["resolved"]["adopted"] == 1
    [event] = [e for e in env.store.list_audit(finding.id) if e.event_type == "adopted"]
    assert json.loads(event.details_json)["addresses"] == ["aws_s3_bucket.orphan"]
    assert unmanaged(env.store, status="open") == []


# --- Adopt cleanup hook: called once per finding that resolves as adopted ------------------------------------

def adopted_by_target(env, name="acme-orphan"):
    """An open finding for ``name`` that the target's state manages from the next run on."""
    seed(env.store, target())
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket(name))})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    env.store.replace_managed_inventory("t1", [row("aws_s3_bucket", name, f"arn:aws:s3:::{name}", address="aws_s3_bucket.orphan")],
                                        scan_run_id="run-2", observed_at=NOW, complete=True, truncated=False)
    return finding, world


def test_resolving_as_adopted_calls_the_follow_up_once_with_the_resolved_finding(env):
    finding, world = adopted_by_target(env)
    seen = []

    def on_adopted(item):
        seen.append((item.id, item.status, [e.event_type for e in env.store.list_audit(item.id)]))

    summary = discovery.discover(env.store, env.settings, {}, session_factory=world, now=NOW, on_adopted=on_adopted)

    assert len(seen) == 1 and seen[0][:2] == (finding.id, "resolved") and "adopted" in seen[0][2]
    assert summary["totals"]["resolved"] == 1
    # The finding is resolved now, so a later run never offers it again.
    discovery.discover(env.store, env.settings, {}, session_factory=world, now=NOW, on_adopted=on_adopted)
    assert len(seen) == 1


def test_a_follow_up_that_raises_does_not_break_discovery(env):
    finding, world = adopted_by_target(env)

    def boom(item):
        raise RuntimeError("secret detail that must not be copied around")

    summary = discovery.discover(env.store, env.settings, {}, session_factory=world, now=NOW, on_adopted=boom)

    assert summary["totals"]["resolved"] == 1 and summary["errors"] == []
    assert env.store.get_finding(finding.id).status == "resolved"
    [event] = [e for e in env.store.list_audit(finding.id) if e.event_type == "adopt_cleanup_skipped"]
    assert json.loads(event.details_json) == {"reason": "Unexpected RuntimeError."} and "secret" not in event.summary


def test_a_run_whose_follow_up_fails_still_completes(env):
    adopted_by_target(env)
    calls = []

    def on_adopted(item):
        calls.append(item.id)
        raise ValueError("boom")

    started = discovery.start_run(env.store)
    result = discovery.execute_run(env.store, env.settings, started.id, {}, session_factory=World({(ACCOUNT, REGION): FakeSession(
        cloud_control=one_bucket())}), now=NOW, on_adopted=on_adopted)
    assert result["totals"]["resolved"] == 1 and len(calls) == 1
    assert env.store.get_discovery_run(started.id).status == "completed"


def test_a_finding_that_resolves_as_resource_gone_is_not_a_follow_up(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    seen = []
    summary = discovery.discover(env.store, env.settings, {}, now=NOW, on_adopted=seen.append,
                                 session_factory=World({(ACCOUNT, REGION): FakeSession()}))
    assert summary["totals"]["resolved"] == 1 and seen == []


def test_the_run_endpoint_hands_adopted_findings_to_the_orchestrator(api, monkeypatch):
    from unittest.mock import AsyncMock

    cleanup = AsyncMock(return_value={"outcome": "ignored"})
    monkeypatch.setattr(Orchestrator, "cleanup_adopted_import", cleanup)
    seed(api.store, target(), observed=fresh())
    api.world.sessions[(ACCOUNT, REGION)] = FakeSession(cloud_control=one_bucket())
    api.client.post("/api/discovery/run", json={}, headers=AUTH)
    [finding] = unmanaged(api.store)
    api.store.replace_managed_inventory("t1", [row("aws_s3_bucket", "acme-orphan", "arn:aws:s3:::acme-orphan", address="aws_s3_bucket.orphan")],
                                        scan_run_id="run-2", observed_at=fresh(), complete=True, truncated=False)
    cleanup.assert_not_awaited()

    response = api.client.post("/api/discovery/run", json={}, headers=AUTH)

    run = api.client.get(f"/api/discovery/runs/{response.json()['run_id']}", headers=AUTH).json()
    assert run["status"] == "completed" and run["summary"]["totals"]["resolved"] == 1
    cleanup.assert_awaited_once_with(finding.id)


def test_a_finding_resolves_as_resource_gone_when_the_resource_disappears(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    [finding] = unmanaged(env.store)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession()}))
    assert env.store.get_finding(finding.id).status == "resolved" and region_row(summary)["resolved"]["resource_gone"] == 1
    assert [e.event_type for e in env.store.list_audit(finding.id)].count("resource_gone") == 1
    # The same resource coming back is a new finding, not a reopened one.
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    assert len(unmanaged(env.store)) == 2 and len(unmanaged(env.store, status="open")) == 1


def test_nothing_is_resolved_for_a_type_that_could_not_be_listed(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    failing = FakeSession(cloud_control={"AWS::S3::Bucket": [client_error("AccessDeniedException", "ListResources")]})
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): failing}))
    assert len(unmanaged(env.store, status="open")) == 1
    assert region_row(summary)["failed_types"] == ["AWS::S3::Bucket"] and "AWS::S3::Bucket: AccessDeniedException" in summary["errors"][0]["message"]


def test_a_truncated_listing_is_a_failure_not_a_complete_inventory(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    endless = FakeSession()
    endless.cc_pages["AWS::S3::Bucket"] = lambda **kw: {"ResourceDescriptions": [cc_resource("other")], "NextToken": "again"}
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): endless}))
    assert "AWS::S3::Bucket" in region_row(summary)["failed_types"] and len(unmanaged(env.store, status="open")) == 1


def test_an_unreadable_tag_api_makes_the_region_unusable_and_resolves_nothing(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    broken = FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource("brand-new")]]}, tags=Pages(client_error("AccessDeniedException", "GetResources"), token="PaginationToken"))
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): broken}))
    assert region_row(summary)["status"] == "error" and "tag lookup" in summary["errors"][0]["message"]
    assert [f.resource_id for f in unmanaged(env.store, status="open")] == ["acme-orphan"]


def test_a_resource_that_becomes_excluded_resolves_its_open_finding(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    [finding] = unmanaged(env.store)
    tagged = FakeSession(cloud_control=one_bucket(Tags=[{"Key": "ballast:ignore", "Value": "1"}]))
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): tagged}))
    assert env.store.get_finding(finding.id).status == "resolved" and region_row(summary)["resolved"]["excluded"] == 1
    assert any(e.event_type == "unmanaged_excluded" for e in env.store.list_audit(finding.id))


def test_findings_of_unscanned_regions_are_left_alone(env):
    seed(env.store, target(), target("t2", region="eu-west-1", root_dir="eu"))
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket()), (ACCOUNT, "eu-west-1"): FakeSession()})
    discover(env.store, env.settings, world)
    discover(env.store, env.settings, World({(ACCOUNT, "eu-west-1"): FakeSession()}), region="eu-west-1")
    assert len(unmanaged(env.store, status="open")) == 1


def test_a_global_finding_follows_the_home_region(env):
    seed(env.store, target(), target("t2", region="eu-west-1", root_dir="eu"))
    role = {"AWS::IAM::Role": [[cc_resource("app-role")]]}
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=role), (ACCOUNT, "eu-west-1"): FakeSession()})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    assert finding.region == REGION
    # Home moves to eu-west-1 (aws_region changes): the same finding moves with it and is not resolved as gone.
    moved = Settings(**{**env.settings.model_dump(), "aws_region": "eu-west-1"})
    discover(env.store, moved, World({(ACCOUNT, REGION): FakeSession(), (ACCOUNT, "eu-west-1"): FakeSession(cloud_control=role)}))
    [same] = unmanaged(env.store)
    assert same.id == finding.id and same.status == "open" and same.region == "eu-west-1"


# ---------------------------------------------------------------------------
# Ignore
# ---------------------------------------------------------------------------


def test_ignoring_a_finding_resolves_it_and_discovery_skips_the_resource(env):
    seed(env.store, target())
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    ignore = discovery.ignore_finding(env.store, finding, actor="sam", reason="scratch bucket", expires_at=NOW + timedelta(days=7),
                                      request_id="req-1", now=NOW)

    assert (ignore.account_id, ignore.region, ignore.arn, ignore.identifier, ignore.resource_type) == (
        ACCOUNT, REGION, "arn:aws:s3:::acme-orphan", "acme-orphan", "aws_s3_bucket")
    assert (ignore.reason, ignore.actor) == ("scratch bucket", "sam")
    assert env.store.get_finding(finding.id).status == "resolved"
    [event] = [e for e in env.store.list_audit(finding.id) if e.event_type == "unmanaged_ignored"]
    assert event.actor == "sam" and json.loads(event.details_json)["request_id"] == "req-1"

    summary = discover(env.store, env.settings, world, now=NOW + timedelta(days=1))
    assert len(unmanaged(env.store)) == 1 and region_row(summary)["excluded"] == {"discovery_ignore": 1}


def test_an_expired_ignore_lets_discovery_report_the_resource_again(env):
    seed(env.store, target(), observed=NOW + timedelta(days=30))
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    discovery.ignore_finding(env.store, finding, actor="sam", reason="", expires_at=NOW + timedelta(days=7), request_id="r", now=NOW)

    discover(env.store, env.settings, world, now=NOW + timedelta(days=8))

    assert [f.status for f in sorted(unmanaged(env.store), key=lambda f: f.created_at)] == ["resolved", "open"]
    assert env.store.list_discovery_ignores(now=NOW + timedelta(days=8)) == []
    assert len(env.store.list_discovery_ignores(include_expired=True, now=NOW + timedelta(days=8))) == 1


def test_an_ignore_without_expiry_never_expires_and_the_past_is_refused(env):
    seed(env.store, target())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}))
    [finding] = unmanaged(env.store)
    with pytest.raises(ValueError, match="future"):
        discovery.ignore_finding(env.store, finding, actor="sam", reason="", expires_at=NOW - timedelta(seconds=1), request_id="r", now=NOW)
    assert env.store.get_finding(finding.id).status == "open" and env.store.list_discovery_ignores(include_expired=True) == []
    ignore = discovery.ignore_finding(env.store, finding, actor="sam", reason="", expires_at=None, request_id="r2", now=NOW)
    assert ignore.expires_at is None
    assert len(env.store.list_discovery_ignores(now=NOW + timedelta(days=3650))) == 1


def test_a_new_ignore_resolves_other_open_findings_it_matches_on_the_next_run(env):
    seed(env.store, target())
    world = World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    env.store.add_discovery_ignore(DiscoveryIgnore(account_id=ACCOUNT, region="", identifier="acme-orphan", resource_type="aws_s3_bucket"))
    summary = discover(env.store, env.settings, world)
    assert env.store.get_finding(finding.id).status == "resolved" and region_row(summary)["resolved"]["ignored"] == 1
    assert any(e.event_type == "unmanaged_ignored" for e in env.store.list_audit(finding.id))


# ---------------------------------------------------------------------------
# Attribution of new findings
# ---------------------------------------------------------------------------


def trail_event(event_id, name, *, when, role="human-admin", agent="aws-cli/2.17.0 Python/3.12 Linux", read_only=False):
    body = {
        "eventID": event_id, "eventName": name, "eventTime": when, "readOnly": read_only, "userAgent": agent, "awsRegion": REGION,
        "eventSource": "s3.amazonaws.com", "sourceIPAddress": "203.0.113.9",
        "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/jo",
                         "sessionContext": {"sessionIssuer": {"arn": f"arn:aws:iam::{ACCOUNT}:role/{role}"}}},
    }
    return {"EventId": event_id, "CloudTrailEvent": json.dumps(body)}


def test_new_findings_are_attributed_to_their_creating_event(env):
    seed(env.store, target(apply_role_arn=f"arn:aws:iam::{ACCOUNT}:role/repo-apply"))
    trail = Pages({"Events": [
        trail_event("e3", "PutBucketTagging", when="2026-05-30T12:00:00Z"),
        trail_event("e2", "DeleteBucketPolicy", when="2026-05-30T11:00:00Z"),
        trail_event("e1", "CreateBucket", when="2026-05-30T10:00:00Z"),
        trail_event("e0", "GetBucketAcl", when="2026-05-30T09:00:00Z", read_only=True),
    ]})
    session = FakeSession(cloud_control=one_bucket(), cloudtrail=trail)
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    [finding] = unmanaged(env.store)

    attribution = json.loads(finding.change_attribution_json)
    assert attribution["status"] == "found" and attribution["out_of_band"] is True
    assert attribution["latest"]["event_name"] == "CreateBucket" and attribution["latest"]["category"] == "sdk_cli"
    assert [e["event_name"] for e in attribution["events"]] == ["PutBucketTagging", "CreateBucket"]
    assert attribution["summary"].startswith("Created by arn:aws:sts::111122223333:assumed-role/human-admin/jo")
    assert {c["LookupAttributes"][0]["AttributeValue"] for c in trail.calls} == {"acme-orphan", "arn:aws:s3:::acme-orphan"}
    [event] = [e for e in env.store.list_audit(finding.id) if e.event_type == "change_attributed"]
    assert json.loads(event.details_json)["category"] == "sdk_cli"


def test_a_pipeline_role_is_classified_as_the_repository_pipeline(env):
    seed(env.store, target(apply_role_arn=f"arn:aws:iam::{ACCOUNT}:role/repo-apply"))
    trail = Pages({"Events": [trail_event("e1", "CreateBucket", when="2026-05-30T10:00:00Z", role="repo-apply", agent="Terraform/1.10.5")]})
    discover(env.store, env.settings, World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket(), cloudtrail=trail)}))
    attribution = json.loads(unmanaged(env.store)[0].change_attribution_json)
    assert attribution["latest"]["category"] == "repo_pipeline" and attribution["out_of_band"] is False


def test_attribution_has_a_result_when_there_is_no_creation_event_or_cloudtrail_fails(env):
    seed(env.store, target())
    none = FakeSession(cloud_control=one_bucket(), cloudtrail=Pages({"Events": [trail_event("e", "PutBucketPolicy", when="2026-05-30T10:00:00Z", agent="x"), trail_event("d", "DeleteBucketTagging", when="2026-05-30T09:00:00Z")]}))
    broken = FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource("second")]]}, cloudtrail=Pages(client_error("AccessDeniedException", "LookupEvents")))
    discover(env.store, env.settings, World({(ACCOUNT, REGION): none}))
    discover(env.store, env.settings, World({(ACCOUNT, REGION): broken}))
    by_id = {f.resource_id: json.loads(f.change_attribution_json) for f in unmanaged(env.store)}
    assert by_id["acme-orphan"]["status"] == "found" and by_id["acme-orphan"]["latest"]["event_name"] == "PutBucketPolicy"
    assert by_id["second"]["status"] == "unavailable" and "AccessDeniedException" in by_id["second"]["error"]


def test_attribution_can_be_switched_off(tmp_path):
    settings = make_settings(tmp_path, change_source_enabled=False)
    store = make_store(settings)
    seed(store, target())
    session = FakeSession(cloud_control=one_bucket())
    discover(store, settings, World({(ACCOUNT, REGION): session}))
    attribution = json.loads(unmanaged(store)[0].change_attribution_json)
    assert attribution["status"] == "unavailable" and "disabled" in attribution["error"] and session.cloudtrail.calls == []


def test_only_the_first_25_new_findings_of_a_run_are_attributed(env):
    seed(env.store, target())
    buckets = [[cc_resource(f"bucket-{i:02d}") for i in range(30)]]
    trail = Pages({"Events": [trail_event("e1", "CreateBucket", when="2026-05-30T10:00:00Z")]})
    session = FakeSession(cloud_control={"AWS::S3::Bucket": buckets}, cloudtrail=trail)
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    findings = unmanaged(env.store)
    assert len(findings) == 30 and summary["totals"]["created"] == 30
    assert sum(1 for f in findings if f.change_attribution_json) == discovery.MAX_ATTRIBUTIONS_PER_RUN == 25
    # Findings with a change source are not attributed again on later runs, and the 5 without one are not retried
    # (a retry only covers findings whose attribution came back empty).
    calls = len(session.cloudtrail.calls)
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert len(session.cloudtrail.calls) == calls


# ---------------------------------------------------------------------------
# Discovery source and the existence check of Resource Explorer candidates
# ---------------------------------------------------------------------------


def indexed(**kwargs):
    """A session whose region has a local Resource Explorer index."""
    return FakeSession(indexes=[{"Region": REGION, "Type": "LOCAL"}], **kwargs)


def explorer_buckets(*names):
    return Pages({"Resources": [re_item(f"arn:aws:s3:::{name}", "s3:bucket") for name in names]})


def get_calls_for(session, identifier):
    return [c for c in session.get_calls if c["Identifier"] == identifier]


def test_the_default_source_is_cloud_control_and_never_calls_resource_explorer(env):
    assert env.settings.discovery_source == "cloud-control"
    seed(env.store, target())
    session = indexed(search=explorer_buckets("from-the-index"), cloud_control=one_bucket("live-bucket"))

    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    assert [f.resource_id for f in unmanaged(env.store)] == ["live-bucket"]
    assert region_row(summary)["source"] == "cloud-control"
    assert "resource-explorer-2" not in session.requested and session.list_indexes.calls == [] and session.search.calls == []
    assert "resourcegroupstaggingapi" in session.requested  # tags come from the Resource Groups Tagging API
    assert session.get_calls == []  # what Cloud Control lists is not verified again


def test_the_discovery_source_setting_accepts_only_known_values(tmp_path):
    assert make_settings(tmp_path, discovery_source="auto").discovery_source == "auto"
    with pytest.raises(ValueError):
        make_settings(tmp_path, discovery_source="elasticsearch")
    assert make_settings(tmp_path).attribution_retry_hours == 24


@pytest.mark.parametrize("source", ["resource-explorer", "auto"])
def test_resource_explorer_and_auto_use_the_local_index_and_otherwise_cloud_control(env, source):
    explorer(env, source)
    seed(env.store, target())
    with_index = indexed(search=explorer_buckets("indexed-bucket"))
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): with_index}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["indexed-bucket"]
    assert region_row(summary)["source"] == "resource-explorer" and with_index.search.calls

    without_index = FakeSession(cloud_control=one_bucket("live-bucket"))
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): without_index}))
    assert [f.resource_id for f in unmanaged(env.store, status="open")] == ["live-bucket"]
    assert region_row(summary)["source"] == "cloud-control" and without_index.get_calls == []


def test_a_resource_explorer_search_that_fails_falls_back_to_cloud_control_without_verifying(env):
    explorer(env)
    seed(env.store, target())
    session = indexed(search=Pages(client_error("UnauthorizedException", "Search")), cloud_control=one_bucket())
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [f.resource_id for f in unmanaged(env.store)] == ["acme-orphan"] and session.get_calls == []


def test_a_listed_resource_that_get_resource_reports_gone_creates_no_finding(env):
    explorer(env)
    seed(env.store, target())
    session = indexed(search=explorer_buckets("deleted-bucket", "live-bucket"), gone={"deleted-bucket"})

    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    assert [f.resource_id for f in unmanaged(env.store)] == ["live-bucket"]
    result = region_row(summary)
    assert result["excluded"] == {"not_found": 1} and result["unmanaged"] == 1 and result["errors"] == [] and summary["errors"] == []
    assert sorted(c["Identifier"] for c in session.get_calls) == ["deleted-bucket", "live-bucket"]
    assert {c["TypeName"] for c in session.get_calls} == {"AWS::S3::Bucket"}


def test_a_gone_resource_resolves_its_open_finding_as_resource_gone(env):
    explorer(env)
    seed(env.store, target())
    session = indexed(search=explorer_buckets("deleted-bucket", "live-bucket"))
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert {f.resource_id for f in unmanaged(env.store, status="open")} == {"deleted-bucket", "live-bucket"}

    session.gone.add("deleted-bucket")  # Resource Explorer still lists it, AWS says it is gone
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    assert [f.resource_id for f in unmanaged(env.store, status="open")] == ["live-bucket"]
    [gone] = [f for f in unmanaged(env.store, status="resolved")]
    assert gone.resource_id == "deleted-bucket"
    assert env.store.list_audit(gone.id)[0].event_type == "resource_gone"  # newest first
    result = region_row(summary)
    assert result["resolved"]["resource_gone"] == 1 and result["excluded"] == {"not_found": 1}


@pytest.mark.parametrize("code", ["AccessDeniedException", "ThrottlingException", "GeneralServiceException"])
def test_a_failed_existence_check_creates_no_finding_and_is_an_error(env, code):
    explorer(env)
    seed(env.store, target())
    session = indexed(search=explorer_buckets("flaky-bucket", "live-bucket"), get_errors={"flaky-bucket": code})

    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    assert [f.resource_id for f in unmanaged(env.store)] == ["live-bucket"]
    result = region_row(summary)
    assert any(f"existence check AWS::S3::Bucket flaky-bucket: {code}" in e for e in result["errors"])
    assert "not_found" not in result["excluded"] and summary["errors"] and result["status"] == "scanned"
    if code == "ThrottlingException":
        assert len(get_calls_for(session, "flaky-bucket")) == 5  # retried with backoff before giving up


def test_a_failed_existence_check_leaves_an_open_finding_as_it_is(env):
    explorer(env)
    seed(env.store, target())
    session = indexed(search=explorer_buckets("acme-orphan"))
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    [finding] = unmanaged(env.store)

    session.get_errors["acme-orphan"] = "AccessDeniedException"
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))

    kept = env.store.get_finding(finding.id)
    assert kept.status == "open" and kept.address == finding.address
    assert not any(e.event_type == "resource_gone" for e in env.store.list_audit(finding.id))
    assert region_row(summary)["resolved"]["resource_gone"] == 0 and region_row(summary)["errors"]


def test_existence_checks_are_capped_per_region_and_the_cap_is_noted(env, monkeypatch):
    monkeypatch.setattr(discovery, "MAX_EXISTENCE_CHECKS", 3)
    explorer(env)
    seed(env.store, target())
    session = indexed(search=explorer_buckets("b1", "b2", "b3", "b4", "b5"))

    first = region_row(discover(env.store, env.settings, World({(ACCOUNT, REGION): session})))

    assert len(session.get_calls) == 3 and {f.resource_id for f in unmanaged(env.store)} == {"b1", "b2", "b3"}
    assert any("cap" in note and "2 Resource Explorer resources" in note for note in first["notes"])
    assert first["unmanaged"] == 3 and first["errors"] == []

    # The next run checks the resources that have no finding first, so a long list cannot starve the new ones.
    second = region_row(discover(env.store, env.settings, World({(ACCOUNT, REGION): session})))
    assert len(session.get_calls) == 6 and {c["Identifier"] for c in session.get_calls[3:]} >= {"b4", "b5"}
    assert {f.resource_id for f in unmanaged(env.store, status="open")} == {"b1", "b2", "b3", "b4", "b5"}
    assert any("2 Resource Explorer resources" in note for note in second["notes"])


def test_no_note_when_every_candidate_fits_in_the_cap(env):
    explorer(env)
    seed(env.store, target())
    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): indexed(search=explorer_buckets("b1", "b2"))}))
    assert region_row(summary)["notes"] == []


def test_a_resource_that_is_managed_or_excluded_is_not_verified(env):
    explorer(env)
    seed(env.store, target(), inventory={"t1": [row("aws_s3_bucket", "managed-bucket", "arn:aws:s3:::managed-bucket")]})
    session = indexed(search=explorer_buckets("managed-bucket", "ballast-internal", "other"))
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    assert [c["Identifier"] for c in session.get_calls] == ["other"]


# ---------------------------------------------------------------------------
# Attribution retries
# ---------------------------------------------------------------------------

NO_EVENTS = {"Events": []}
CREATED = {"Events": [trail_event("e1", "CreateBucket", when="2026-05-30T10:00:00Z")]}


def set_created(store, created, *findings):
    with Session(store.engine) as session:
        for finding in findings:
            record = session.get(Finding, finding.id)
            record.created_at = created
            session.add(record)
        session.commit()


def attribution_of(store, finding):
    return json.loads(store.get_finding(finding.id).change_attribution_json)


def change_events(store, finding):
    return [e for e in store.list_audit(finding.id) if e.event_type == "change_attributed"]


def lookups(session):
    return [c["LookupAttributes"][0]["AttributeValue"] for c in session.cloudtrail.calls]


def test_an_empty_attribution_is_retried_and_audited_only_once_it_is_found(env):
    seed(env.store, target())
    session = FakeSession(cloud_control=one_bucket(), cloudtrail=Pages(NO_EVENTS))
    world = World({(ACCOUNT, REGION): session})
    first = discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    set_created(env.store, NOW, finding)
    assert attribution_of(env.store, finding)["status"] == "none" and len(change_events(env.store, finding)) == 1
    assert first["attribution_retries"] == {"attempted": 0, "found": 0}

    later = NOW + timedelta(minutes=10)
    second = discover(env.store, env.settings, world, now=later)  # CloudTrail has nothing yet
    stored = attribution_of(env.store, finding)
    assert stored["status"] == "none" and stored["computed_at"] == later.isoformat()
    assert len(change_events(env.store, finding)) == 1 and second["attribution_retries"] == {"attempted": 1, "found": 0}

    session.cloudtrail = Pages(CREATED)  # the event has been delivered
    third = discover(env.store, env.settings, world, now=NOW + timedelta(minutes=20))
    stored = attribution_of(env.store, finding)
    assert stored["status"] == "found" and stored["latest"]["event_name"] == "CreateBucket"
    assert third["attribution_retries"] == {"attempted": 1, "found": 1}
    event = change_events(env.store, finding)[0]  # newest first
    assert len(change_events(env.store, finding)) == 2
    assert json.loads(event.details_json)["status"] == "found" and json.loads(event.details_json)["category"] == "sdk_cli"

    calls = len(session.cloudtrail.calls)  # a found attribution is final
    fourth = discover(env.store, env.settings, world, now=NOW + timedelta(minutes=30))
    assert len(session.cloudtrail.calls) == calls and fourth["attribution_retries"] == {"attempted": 0, "found": 0}


def test_an_unavailable_attribution_is_retried(env):
    seed(env.store, target())
    session = FakeSession(cloud_control=one_bucket(), cloudtrail=Pages(client_error("AccessDeniedException", "LookupEvents")))
    world = World({(ACCOUNT, REGION): session})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    set_created(env.store, NOW, finding)
    assert attribution_of(env.store, finding)["status"] == "unavailable"

    session.cloudtrail = Pages(CREATED)
    discover(env.store, env.settings, world, now=NOW + timedelta(minutes=10))

    assert attribution_of(env.store, finding)["status"] == "found" and len(change_events(env.store, finding)) == 2


def test_the_retry_skips_old_findings_and_findings_that_already_have_a_change_source(env):
    seed(env.store, target())
    session = FakeSession(
        cloud_control={"AWS::S3::Bucket": [[cc_resource("young"), cc_resource("old"), cc_resource("done")]]}, cloudtrail=Pages(NO_EVENTS))
    world = World({(ACCOUNT, REGION): session})
    discover(env.store, env.settings, world)
    young, old, done = (next(f for f in unmanaged(env.store) if f.resource_id == name) for name in ("young", "old", "done"))
    set_created(env.store, NOW - timedelta(hours=1), young)
    set_created(env.store, NOW - timedelta(hours=25), old)
    set_created(env.store, NOW - timedelta(hours=1), done)
    found = {**attribution_of(env.store, done), "status": "found", "summary": "Created by someone"}
    stored = env.store.get_finding(done.id)
    stored.change_attribution_json = json.dumps(found)
    env.store.save_finding(stored)
    before = {f.resource_id: env.store.get_finding(f.id).change_attribution_json for f in (old, done)}

    session.cloudtrail = Pages(CREATED)
    summary = discover(env.store, env.settings, world, now=NOW)

    assert attribution_of(env.store, young)["status"] == "found" and summary["attribution_retries"] == {"attempted": 1, "found": 1}
    assert {f.resource_id: env.store.get_finding(f.id).change_attribution_json for f in (old, done)} == before
    assert set(lookups(session)) == {"young", "arn:aws:s3:::young"}


@pytest.mark.parametrize("hours, retried", [(1, False), (3, True)])
def test_the_retry_window_is_a_setting(tmp_path, hours, retried):
    settings = make_settings(tmp_path, attribution_retry_hours=hours)
    store = make_store(settings)
    seed(store, target())
    session = FakeSession(cloud_control=one_bucket(), cloudtrail=Pages(NO_EVENTS))
    world = World({(ACCOUNT, REGION): session})
    discover(store, settings, world)
    [finding] = unmanaged(store)
    set_created(store, NOW - timedelta(hours=2), finding)
    calls = len(session.cloudtrail.calls)

    summary = discover(store, settings, world, now=NOW)

    assert (len(session.cloudtrail.calls) > calls) is retried and summary["attribution_retries"]["attempted"] == int(retried)


def test_new_findings_and_retries_share_one_attribution_budget(env, monkeypatch):
    seed(env.store, target())
    session = FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource(f"old-{i}") for i in range(3)]]}, cloudtrail=Pages(NO_EVENTS))
    world = World({(ACCOUNT, REGION): session})
    discover(env.store, env.settings, world)
    set_created(env.store, NOW, *unmanaged(env.store))
    session.cc_pages["AWS::S3::Bucket"] = Pages({"ResourceDescriptions": [cc_resource(n) for n in ("old-0", "old-1", "old-2", "new-0", "new-1")]})
    monkeypatch.setattr(discovery, "MAX_ATTRIBUTIONS_PER_RUN", 3)
    calls = len(session.cloudtrail.calls)

    summary = discover(env.store, env.settings, world, now=NOW + timedelta(hours=1))

    # The two new findings are attributed first; the third unit of budget goes to one retry.
    assert summary["totals"]["created"] == 2 and summary["attribution_retries"]["attempted"] == 1
    assert len(session.cloudtrail.calls) - calls == 3 * 2  # three attributions, one lookup per identifier (id and ARN)
    assert {f.resource_id for f in unmanaged(env.store) if f.change_attribution_json} == {"old-0", "old-1", "old-2", "new-0", "new-1"}


def test_retries_start_with_the_least_recently_attempted_so_none_starve(env, monkeypatch):
    seed(env.store, target())
    names = [f"b{i}" for i in range(5)]
    session = FakeSession(cloud_control={"AWS::S3::Bucket": [[cc_resource(n) for n in names]]}, cloudtrail=Pages(NO_EVENTS))
    world = World({(ACCOUNT, REGION): session})
    discover(env.store, env.settings, world)
    findings = unmanaged(env.store)
    set_created(env.store, NOW, *findings)
    monkeypatch.setattr(discovery, "MAX_ATTRIBUTIONS_PER_RUN", 3)

    one = discover(env.store, env.settings, world, now=NOW + timedelta(hours=1))
    two = discover(env.store, env.settings, world, now=NOW + timedelta(hours=2))

    assert one["attribution_retries"]["attempted"] == two["attribution_retries"]["attempted"] == 3
    attempted = {f.resource_id: attribution_of(env.store, f)["computed_at"] for f in findings}
    assert all(value >= (NOW + timedelta(hours=1)).isoformat() for value in attempted.values())  # every finding was retried
    assert sorted(attempted.values()).count((NOW + timedelta(hours=2)).isoformat()) == 3


def test_a_failing_retry_never_breaks_discovery(env, monkeypatch):
    seed(env.store, target())
    session = FakeSession(cloud_control=one_bucket(), cloudtrail=Pages(NO_EVENTS))
    world = World({(ACCOUNT, REGION): session})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    set_created(env.store, NOW, finding)
    before = env.store.get_finding(finding.id).change_attribution_json

    def boom(*args, **kwargs):
        raise RuntimeError("cloudtrail exploded")

    monkeypatch.setattr(discovery, "attribute_creation", boom)
    summary = discover(env.store, env.settings, world, now=NOW + timedelta(hours=1))

    assert region_row(summary)["status"] == "scanned" and summary["totals"]["unmanaged"] == 1
    assert env.store.get_finding(finding.id).change_attribution_json == before and env.store.get_finding(finding.id).status == "open"
    assert len(change_events(env.store, finding)) == 1


def test_a_retry_that_cannot_open_a_session_is_skipped(env):
    seed(env.store, target())
    session = FakeSession(cloud_control=one_bucket(), cloudtrail=Pages(NO_EVENTS))
    discover(env.store, env.settings, World({(ACCOUNT, REGION): session}))
    [finding] = unmanaged(env.store)
    set_created(env.store, NOW, finding)
    before = env.store.get_finding(finding.id).change_attribution_json

    summary = discover(env.store, env.settings, World({(ACCOUNT, REGION): RuntimeError("no credentials")}), now=NOW + timedelta(hours=1))

    assert region_row(summary)["status"] == "error" and summary["attribution_retries"] == {"attempted": 0, "found": 0}
    assert env.store.get_finding(finding.id).change_attribution_json == before


def test_a_resolved_finding_is_not_retried(env):
    seed(env.store, target())
    session = FakeSession(cloud_control=one_bucket(), cloudtrail=Pages(NO_EVENTS))
    world = World({(ACCOUNT, REGION): session})
    discover(env.store, env.settings, world)
    [finding] = unmanaged(env.store)
    set_created(env.store, NOW, finding)
    session.cc_pages["AWS::S3::Bucket"] = Pages({"ResourceDescriptions": []})  # the bucket is gone: the finding resolves in this run
    calls = len(session.cloudtrail.calls)

    summary = discover(env.store, env.settings, world, now=NOW + timedelta(hours=1))

    assert env.store.get_finding(finding.id).status == "resolved" and len(session.cloudtrail.calls) == calls
    assert summary["attribution_retries"]["attempted"] == 0


def test_the_retry_does_nothing_when_attribution_is_switched_off(tmp_path):
    settings = make_settings(tmp_path, change_source_enabled=False)
    store = make_store(settings)
    seed(store, target())
    session = FakeSession(cloud_control=one_bucket())
    world = World({(ACCOUNT, REGION): session})
    discover(store, settings, world)
    [finding] = unmanaged(store)
    set_created(store, NOW, finding)
    before = store.get_finding(finding.id).change_attribution_json

    summary = discover(store, settings, world, now=NOW + timedelta(hours=1))

    assert summary["attribution_retries"] == {"attempted": 0, "found": 0} and store.get_finding(finding.id).change_attribution_json == before
    assert session.cloudtrail.calls == []

# ---------------------------------------------------------------------------
# One active run, run records
# ---------------------------------------------------------------------------


def test_only_one_run_is_active_at_a_time(env):
    first = discovery.start_run(env.store, {"account_id": None, "region": None})
    assert first is not None and first.status == "running"
    assert discovery.start_run(env.store) is None
    assert env.store.get_active_discovery_run().id == first.id
    discovery.execute_run(env.store, env.settings, first.id, {}, session_factory=World(), now=NOW)
    done = env.store.get_discovery_run(first.id)
    assert done.status == "completed" and done.finished_at is not None and done.error is None
    second = discovery.start_run(env.store)
    assert second is not None and second.id != first.id and env.store.get_active_discovery_run().id == second.id


def test_a_run_abandoned_by_a_dead_process_does_not_block_new_runs(env):
    stuck = discovery.start_run(env.store)
    with Session(env.store.engine) as session:
        record = session.get(DiscoveryRun, stuck.id)
        record.started_at = datetime.now(timezone.utc) - timedelta(hours=3)
        session.add(record)
        session.commit()
    fresh = discovery.start_run(env.store)
    assert fresh is not None
    old = env.store.get_discovery_run(stuck.id)
    assert old.status == "failed" and "did not finish" in old.error and old.finished_at is not None


def test_a_failing_run_is_recorded_as_failed_and_releases_the_lock(env, monkeypatch):
    run = discovery.start_run(env.store)

    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(discovery, "discover", explode)
    discovery.execute_run(env.store, env.settings, run.id, {})
    failed = env.store.get_discovery_run(run.id)
    assert failed.status == "failed" and failed.error == "boom" and discovery.start_run(env.store) is not None


def test_run_summary_shape(env):
    seed(env.store, target())
    run = discovery.start_run(env.store, {"account_id": ACCOUNT, "region": REGION})
    discovery.execute_run(env.store, env.settings, run.id, {"account_id": ACCOUNT, "region": REGION},
                          session_factory=World({(ACCOUNT, REGION): FakeSession(cloud_control=one_bucket())}), now=NOW)
    payload = discovery.serialize_run(env.store.get_discovery_run(run.id))
    assert payload["status"] == "completed" and payload["started_at"] and payload["finished_at"]
    summary = payload["summary"]
    assert summary["scope"] == {"account_id": ACCOUNT, "region": REGION}
    assert set(summary) == {"scope", "regions", "skipped_accounts", "errors", "totals", "attribution_retries"}
    assert set(region_row(summary)) >= {"account_id", "region", "status", "source", "listed", "managed", "excluded", "unmanaged",
                                        "created", "updated", "resolved", "failed_types", "errors", "notes"}
    assert summary["totals"] == {"accounts_scanned": 1, "accounts_skipped": 0, "unmanaged": 1, "created": 1, "updated": 0, "resolved": 0}


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


@pytest.fixture
def api(tmp_path):
    settings = make_settings(tmp_path)
    make_store(settings)
    app = create_app(settings)
    world = World()
    app.state.discovery_session_factory = world
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, store=Store(settings.database_url), world=world, settings=settings)


def fresh():
    """An inventory timestamp for tests that run discovery at the real current time."""
    return datetime.now(timezone.utc) - timedelta(hours=1)


def test_discovery_endpoints_require_the_engineer_token(api):
    calls = [("post", "/api/discovery/run"), ("get", "/api/discovery/runs"), ("get", "/api/discovery/runs/x"),
             ("get", "/api/discovery/ignores"), ("delete", "/api/discovery/ignores/x"), ("post", "/api/findings/x/unmanaged-decision")]
    for method, path in calls:
        assert getattr(api.client, method)(path).status_code == 401, path
        assert getattr(api.client, method)(path, headers={"Authorization": "Bearer agent-test"}).status_code == 401, path


def test_run_endpoint_runs_in_the_background_and_lists_the_run(api):
    seed(api.store, target(), observed=fresh())
    api.world.sessions[(ACCOUNT, REGION)] = FakeSession(cloud_control=one_bucket())

    response = api.client.post("/api/discovery/run", json={}, headers=AUTH)

    assert response.status_code == 200 and list(response.json()) == ["run_id"]
    run_id = response.json()["run_id"]
    run = api.client.get(f"/api/discovery/runs/{run_id}", headers=AUTH).json()
    assert run["id"] == run_id and run["status"] == "completed" and run["summary"]["totals"]["created"] == 1
    assert [r["id"] for r in api.client.get("/api/discovery/runs", headers=AUTH).json()] == [run_id]
    [finding] = api.client.get("/api/findings", headers=AUTH).json()
    assert finding["drift_kind"] == "unmanaged_resource" and finding["address"] == "unmanaged:AWS::S3::Bucket:acme-orphan"
    assert finding["unmanaged"]["arn"] == "arn:aws:s3:::acme-orphan"


def test_run_endpoint_accepts_a_body_and_scopes_the_run(api):
    seed(api.store, target(), observed=fresh())
    api.world.sessions[(ACCOUNT, REGION)] = FakeSession()
    assert api.client.post("/api/discovery/run", headers=AUTH).status_code == 200  # no body at all
    assert api.client.post("/api/discovery/run", json={"account_id": ACCOUNT, "region": REGION}, headers=AUTH).status_code == 200
    assert api.world.opened == [(ACCOUNT, REGION), (ACCOUNT, REGION)]
    runs = api.client.get("/api/discovery/runs", headers=AUTH).json()
    assert runs[0]["summary"]["scope"] == {"account_id": ACCOUNT, "region": REGION}


def test_run_endpoint_rejects_bad_scope(api):
    seed(api.store, target(), observed=fresh())
    assert api.client.post("/api/discovery/run", json={"account_id": "123"}, headers=AUTH).status_code == 422
    assert api.client.post("/api/discovery/run", json={"region": "mars"}, headers=AUTH).status_code == 422
    unknown = api.client.post("/api/discovery/run", json={"account_id": "999999999999"}, headers=AUTH)
    assert unknown.status_code == 422 and "No active target" in unknown.json()["detail"]
    assert api.store.list_discovery_runs() == []


def test_a_second_run_while_one_is_active_is_a_409(api):
    seed(api.store, target(), observed=fresh())
    active = discovery.start_run(api.store)
    response = api.client.post("/api/discovery/run", json={}, headers=AUTH)
    assert response.status_code == 409 and response.json()["detail"] == {"message": "A discovery run is already active", "run_id": active.id}
    assert len(api.store.list_discovery_runs()) == 1


def test_run_not_found(api):
    assert api.client.get("/api/discovery/runs/nope", headers=AUTH).status_code == 404


def test_a_run_whose_accounts_are_skipped_reports_why(api):
    api.store.insert_targets([target()])
    run_id = api.client.post("/api/discovery/run", json={}, headers=AUTH).json()["run_id"]
    summary = api.client.get(f"/api/discovery/runs/{run_id}", headers=AUTH).json()["summary"]
    assert summary["skipped_accounts"][0]["reason"] == "skipped: inventory incomplete"
    assert summary["skipped_accounts"][0]["rescan_targets"][0]["target_id"] == "t1"


def finding_through_api(api, **cloud):
    seed(api.store, target(), observed=fresh())
    api.world.sessions[(ACCOUNT, REGION)] = FakeSession(cloud_control=cloud or one_bucket())
    api.client.post("/api/discovery/run", json={}, headers=AUTH)
    [finding] = [f for f in api.store.list_findings() if f.drift_kind == "unmanaged_resource"]
    return finding


def decide(api, finding_id, **body):
    return api.client.post(f"/api/findings/{finding_id}/unmanaged-decision", json={"request_id": "req-1", **body}, headers=AUTH)


def test_ignore_decision_resolves_the_finding_and_lists_the_ignore(api):
    finding = finding_through_api(api)
    expires = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat()

    response = decide(api, finding.id, decision="ignore", reason="scratch", expires_at=expires)

    assert response.status_code == 200
    body = response.json()
    assert body["finding"]["status"] == "resolved" and body["finding"]["id"] == finding.id
    ignore = body["ignore"]
    assert (ignore["account_id"], ignore["region"], ignore["identifier"], ignore["arn"], ignore["reason"], ignore["actor"], ignore["active"]) == (
        ACCOUNT, REGION, "acme-orphan", "arn:aws:s3:::acme-orphan", "scratch", "api-token", True)
    assert ignore["expires_at"] and ignore["id"].startswith("ign_")
    assert [e["event_type"] for e in body["finding"]["audit_events"]].count("unmanaged_ignored") == 1
    assert api.client.get("/api/discovery/ignores", headers=AUTH).json() == [ignore]


def test_ignore_decision_is_idempotent_per_request_id(api):
    finding = finding_through_api(api)
    first = decide(api, finding.id, decision="ignore")
    again = decide(api, finding.id, decision="ignore")
    other = decide(api, finding.id, decision="ignore", request_id="req-2")
    assert first.status_code == again.status_code == 200 and again.json()["ignore"]["id"] == first.json()["ignore"]["id"]
    assert other.status_code == 409 and len(api.store.list_discovery_ignores(include_expired=True)) == 1


def test_ignore_decision_validation(api):
    finding = finding_through_api(api)
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    assert decide(api, finding.id, decision="ignore", expires_at=past).status_code == 422
    assert decide(api, finding.id, decision="maybe").status_code == 422
    assert api.client.post(f"/api/findings/{finding.id}/unmanaged-decision", json={"decision": "ignore"}, headers=AUTH).status_code == 422
    assert decide(api, "missing", decision="ignore").status_code == 404
    assert api.store.get_finding(finding.id).status == "open"


def test_other_findings_are_not_taken_by_the_unmanaged_decision(api):
    plain = api.store.save_finding(Finding(address="aws_instance.app", resource_type="aws_instance", drift_hash="d", fingerprint="f"))
    assert decide(api, plain.id, decision="ignore").status_code == 409
    assert decide(api, plain.id, decision="adopt").status_code == 409


def test_adopt_requires_target_and_address(api):
    finding = finding_through_api(api)
    response = decide(api, finding.id, decision="adopt")
    assert response.status_code == 422
    assert api.store.get_finding(finding.id).status == "open"


def test_adopt_calls_the_orchestrator(api, monkeypatch):
    finding = finding_through_api(api)
    calls = []

    async def fake_adopt(self, finding_id, *, target_id, address, request_id, actor):
        calls.append((finding_id, target_id, address, request_id))
        return {"finding_id": finding_id, "status": "remediating", "task_kind": "adopt", "pr_url": None}

    monkeypatch.setattr(Orchestrator, "adopt_unmanaged", fake_adopt)
    response = decide(api, finding.id, decision="adopt", target_id="t1", address="aws_s3_bucket.orphan")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["task_kind"] == "adopt" and body["finding"]["id"] == finding.id
    assert calls and calls[0][:3] == (finding.id, "t1", "aws_s3_bucket.orphan")


def test_delete_ignore_makes_discovery_report_the_resource_again(api):
    finding = finding_through_api(api)
    ignore = decide(api, finding.id, decision="ignore").json()["ignore"]
    assert api.client.delete(f"/api/discovery/ignores/{ignore['id']}", headers=AUTH).json() == {"deleted": ignore["id"]}
    assert api.client.delete(f"/api/discovery/ignores/{ignore['id']}", headers=AUTH).status_code == 404
    assert api.client.get("/api/discovery/ignores", headers=AUTH).json() == []
    api.client.post("/api/discovery/run", json={}, headers=AUTH)
    assert [f.status for f in sorted(unmanaged(api.store), key=lambda f: f.created_at)] == ["resolved", "open"]


def test_ignore_list_hides_expired_unless_asked(api):
    api.store.add_discovery_ignore(DiscoveryIgnore(account_id=ACCOUNT, identifier="live", expires_at=datetime.now(timezone.utc) + timedelta(days=1)))
    api.store.add_discovery_ignore(DiscoveryIgnore(account_id=ACCOUNT, identifier="dead", expires_at=datetime.now(timezone.utc) - timedelta(days=1)))
    assert [i["identifier"] for i in api.client.get("/api/discovery/ignores", headers=AUTH).json()] == ["live"]
    everything = api.client.get("/api/discovery/ignores?include_expired=true", headers=AUTH).json()
    assert {i["identifier"]: i["active"] for i in everything} == {"live": True, "dead": False}


def test_finding_detail_for_an_unmanaged_resource_offers_no_decision_items(api):
    finding = finding_through_api(api)
    detail = api.client.get(f"/api/findings/{finding.id}", headers=AUTH)
    assert detail.status_code == 200
    body = detail.json()
    assert body["decision_surface"]["compiledItems"] == [] and body["unmanaged"]["cfn_type"] == "AWS::S3::Bucket"
    assert body["change_attribution"]["status"] in {"none", "unavailable", "found"}


def test_restore_update_and_reconcile_refuse_an_unmanaged_finding(api):
    finding = finding_through_api(api)
    body = {"expected_fingerprint": finding.fingerprint}
    responses = [api.client.post(f"/api/findings/{finding.id}/remediate/{lane}", json=body, headers=AUTH)
                 for lane in ("restore", "update-iac", "update-terraform")]
    responses.append(api.client.post(f"/api/findings/{finding.id}/reconcile", headers=AUTH, json={
        **body, "decision_version": "x", "selections": [{"item_id": "a", "option_id": "restore_aws"}]}))
    assert [r.status_code for r in responses] == [409, 409, 409, 409]
    assert api.store.get_finding(finding.id).status == "open" and api.store.list_remediations(finding.id) == []


# ---------------------------------------------------------------------------
# Repository decision batches and decision surfaces
# ---------------------------------------------------------------------------


def batch_setup(tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'batch.db'}")
    store.init_db()
    orch = Orchestrator(store, Settings(_env_file=None))
    managed = store.save_finding(Finding(
        id="managed", repo="acme/infra", address="aws_instance.app", resource_type="aws_instance", drift_hash="d", fingerprint="fp",
        changes_json=json.dumps([{"path": "instance_type", "before": "t3.micro", "after": "t3.small"}])))
    orphan = store.save_finding(Finding(
        id="orphan", repo="acme/infra", root_dir="network", target_id="t1", address="unmanaged:AWS::S3::Bucket:b",
        resource_type="aws_s3_bucket", resource_id="b", drift_kind="unmanaged_resource", drift_hash="d2", fingerprint="fp2",
        changes_json=json.dumps({"arn": "arn:aws:s3:::b", "cfn_type": "AWS::S3::Bucket", "tags": {}, "name": "b", "candidates": [], "source": "cloud-control"})))
    return store, RepositoryDecisions(orch), managed, orphan


def test_unmanaged_findings_are_not_part_of_repository_decisions(tmp_path):
    _, service, managed, orphan = batch_setup(tmp_path)
    view = service.view("acme/infra")
    assert [f["finding_id"] for f in view["findings"]] == [managed.id]
    assert {u["finding_id"] for u in view["summary"]["undecided"]} == {managed.id}
    assert [f.id for f in service.findings("acme/infra")] == [managed.id]


def test_submit_does_not_require_a_decision_for_unmanaged_findings(tmp_path):
    store, service, managed, orphan = batch_setup(tmp_path)
    surface = service.surface(managed)
    defer = next(o for o in surface["compiledItems"][0]["options"] if o["execution_kind"] == "defer")
    entry = {"finding_id": managed.id, "decision": {"expected_fingerprint": managed.fingerprint, "decision_version": surface["decisionVersion"],
                                                    "selections": [{"item_id": surface["compiledItems"][0]["item_id"], "option_id": defer["option_id"]}]}}
    result = asyncio.run(service.submit("acme/infra", RepositoryDecisionRequest(request_id="r1", findings=[entry]), "engineer", None))
    assert result["status"] == "completed"
    assert store.get_finding(managed.id).status == "deferred" and store.get_finding(orphan.id).status == "open"


def test_submit_rejects_a_decision_that_names_an_unmanaged_finding(tmp_path):
    _, service, managed, orphan = batch_setup(tmp_path)
    entry = {"finding_id": orphan.id, "decision": {"expected_fingerprint": orphan.fingerprint, "decision_version": "x", "selections": [{"item_id": "a", "option_id": "defer"}]}}
    with pytest.raises(HTTPException) as exc:
        asyncio.run(service.submit("acme/infra", RepositoryDecisionRequest(request_id="r2", findings=[entry]), "engineer", None))
    assert exc.value.status_code == 422


def unmanaged_finding(kind="unmanaged_resource", **overrides):
    return Finding(id="u1", address="unmanaged:AWS::S3::Bucket:b", resource_type="aws_s3_bucket", resource_id="b", drift_kind=kind,
                   drift_hash="d", fingerprint="f", changes_json=json.dumps({"arn": "arn:aws:s3:::b", "tags": {}}), **overrides)


def test_the_decision_surface_of_an_unmanaged_resource_has_no_items_even_when_the_ai_proposes_some():
    report = {"decision_items": [{"item_id": "x", "title": "bucket", "scope_kind": "managed_resource", "terraform_address": "aws_s3_bucket.b",
                                  "options": [{"option_id": "r", "label": "Restore", "execution_kind": "restore_aws"},
                                              {"option_id": "p", "label": "PR", "execution_kind": "terraform_pr"}]}]}
    for rep in (None, report):
        surface = compile_decision_surface(unmanaged_finding(), rep)
        assert surface["compiledItems"] == []
        assert "restore_aws" not in json.dumps(surface) and "terraform_pr" not in json.dumps(surface)


def test_unmanaged_kinds_never_get_the_default_restore_or_pr_options():
    # drift_kind "unmanaged_created" exists in the ChangeSet kinds; the old comparison with "unmanaged" never matched it.
    item = {"item_id": "x", "title": "t", "scope_kind": "managed_resource", "terraform_address": "aws_s3_bucket.b", "summary": "s"}
    for kind in ("unmanaged_created", "unmanaged"):
        options = compile_decision_surface(unmanaged_finding(kind), {"decision_items": [item]})["compiledItems"][0]["options"]
        assert {o["execution_kind"] for o in options} == {"no_action", "defer"}
    managed = compile_decision_surface(unmanaged_finding("modified"), {"decision_items": [item]})["compiledItems"][0]["options"]
    assert {"restore_aws", "terraform_pr"} <= {o["execution_kind"] for o in managed}


def test_severity_inference_accepts_the_evidence_mapping():
    evidence = {"arn": "arn:aws:s3:::b", "tags": {}}
    assert _infer_severity("aws_s3_bucket", evidence, "unmanaged_resource") == "high"
    assert _infer_severity("aws_iam_role", evidence, "unmanaged_resource") == "high"
    assert _infer_severity("aws_security_group", evidence, "unmanaged_resource") == "high"
    assert _infer_severity("aws_instance", evidence, "unmanaged_resource") == "medium"
    assert {k.terraform_type: k.severity for k in discovery.KINDS if k.severity == "high"} == {
        "aws_security_group": "high", "aws_s3_bucket": "high", "aws_iam_role": "high"}


def test_supported_type_table():
    assert [k.cfn_type for k in discovery.KINDS] == [
        "AWS::EC2::Instance", "AWS::EC2::SecurityGroup", "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::Volume", "AWS::S3::Bucket",
        "AWS::SQS::Queue", "AWS::SNS::Topic", "AWS::Lambda::Function", "AWS::DynamoDB::Table", "AWS::RDS::DBInstance",
        "AWS::Logs::LogGroup", "AWS::IAM::Role"]
    assert [k.cfn_type for k in discovery.KINDS if k.is_global] == ["AWS::IAM::Role"]
    assert discovery.KIND_BY_CFN["AWS::EC2::SecurityGroup"].terraform_type == "aws_security_group"
    for kind in discovery.KINDS:
        identifier = {"AWS::SQS::Queue": "q", "AWS::SNS::Topic": "arn:aws:sns:us-east-1:111122223333:t"}.get(kind.cfn_type, "x-1")
        arn = discovery.arn_for(kind, identifier, ACCOUNT, REGION)
        assert discovery.identifier_from_arn(kind, arn) == {"AWS::SQS::Queue": "https://sqs.us-east-1.amazonaws.com/111122223333/q"}.get(kind.cfn_type, identifier), kind.cfn_type
