"""Managed inventory built from a Terraform state document (identifiers only)."""

from __future__ import annotations

import json

from ballast_adapters.managed_inventory import MAX_ENTRIES, MAX_VALUE_CHARS, build_managed_inventory

ARN = "arn:aws:s3:::acme-logs"


def resource(rtype="aws_s3_bucket", name="logs", *, module=None, mode="managed", instances=None):
    row = {"mode": mode, "type": rtype, "name": name, "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
           "instances": instances if instances is not None else [{"schema_version": 0, "attributes": {"id": "acme-logs", "arn": ARN}}]}
    if module:
        row["module"] = module
    return row


def state(*resources):
    return {"version": 4, "terraform_version": "1.10.5", "serial": 3, "lineage": "abc", "resources": list(resources)}


def test_managed_resource_yields_id_and_arn_only():
    secret = {"id": "acme-logs", "arn": ARN, "bucket": "acme-logs", "policy": "{...}", "tags": {"k": "v"}, "password": "hunter2"}
    inventory = build_managed_inventory(state(resource(instances=[{"attributes": secret}])))
    assert inventory == {"complete": True, "truncated": False, "resources": [
        {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket", "id": "acme-logs", "arn": ARN}]}
    assert "hunter2" not in json.dumps(inventory) and "policy" not in json.dumps(inventory)


def test_data_sources_are_excluded():
    inventory = build_managed_inventory(state(resource(mode="data", rtype="aws_caller_identity", name="me"), resource()))
    assert [row["address"] for row in inventory["resources"]] == ["aws_s3_bucket.logs"]
    assert inventory["complete"] is True


def test_addresses_match_terraform_for_modules_and_index_keys():
    inventory = build_managed_inventory(state(
        resource("aws_instance", "web", module="module.app", instances=[
            {"index_key": 0, "attributes": {"id": "i-0"}}, {"index_key": 1, "attributes": {"id": "i-1"}}]),
        resource("aws_sqs_queue", "q", module='module.a["east"].module.b[2]', instances=[
            {"index_key": "my-queue", "attributes": {"id": "https://q"}}]),
        resource("aws_sns_topic", "t", instances=[{"index_key": 'we"ird\\key', "attributes": {"id": "t"}}]),
        resource("aws_vpc", "main", instances=[{"attributes": {"id": "vpc-1"}}]),
    ))
    assert [row["address"] for row in inventory["resources"]] == [
        "module.app.aws_instance.web[0]", "module.app.aws_instance.web[1]",
        'module.a["east"].module.b[2].aws_sqs_queue.q["my-queue"]', 'aws_sns_topic.t["we\\"ird\\\\key"]', "aws_vpc.main",
    ]


def test_sensitive_attributes_are_skipped_in_both_state_formats():
    nested = {"attributes": {"id": "res-1", "arn": "arn:aws:x:us-east-1:123456789012:res/1"},
              "sensitive_attributes": [[{"type": "get_attr", "value": "arn"}], [{"type": "get_attr", "value": "password"}]]}
    flat = {"attributes": {"id": "res-2", "arn": "arn:aws:x:us-east-1:123456789012:res/2"},
            "sensitive_attributes": [{"type": "get_attr", "value": "id"}]}
    deeper = {"attributes": {"id": "res-3", "arn": "arn:aws:x:us-east-1:123456789012:res/3"},
              "sensitive_attributes": [[{"type": "get_attr", "value": "id"}, {"type": "index", "value": {"value": "k", "type": "string"}}]]}
    unrelated = {"attributes": {"id": "res-4", "arn": "arn:aws:x:us-east-1:123456789012:res/4"},
                 "sensitive_attributes": [[{"type": "get_attr", "value": "tags"}, {"type": "index", "value": "id"}]]}
    inventory = build_managed_inventory(state(resource(instances=[nested, flat, deeper, unrelated])))
    rows = inventory["resources"]
    assert [(r["id"], r["arn"]) for r in rows] == [
        ("res-1", None), (None, "arn:aws:x:us-east-1:123456789012:res/2"), (None, "arn:aws:x:us-east-1:123456789012:res/3"),
        ("res-4", "arn:aws:x:us-east-1:123456789012:res/4")]
    # A withheld identifier means a consumer cannot rely on the inventory to prove a resource unmanaged.
    assert inventory["complete"] is False


def test_values_are_strings_of_at_most_512_characters():
    long_value = "x" * (MAX_VALUE_CHARS + 1)
    exact = "y" * MAX_VALUE_CHARS
    inventory = build_managed_inventory(state(resource(instances=[
        {"attributes": {"id": exact, "arn": long_value}}, {"attributes": {"id": 17, "arn": ["a"]}}])))
    assert [(r["id"], r["arn"]) for r in inventory["resources"]] == [(exact, None), (None, None)]
    assert inventory["complete"] is False
    assert all(len(v) <= MAX_VALUE_CHARS for r in inventory["resources"] for v in (r["id"], r["arn"]) if v)


def test_entries_are_capped_with_truncated_flag():
    instances = [{"index_key": i, "attributes": {"id": f"id-{i}"}} for i in range(MAX_ENTRIES + 5)]
    inventory = build_managed_inventory(state(resource(instances=instances)))
    assert len(inventory["resources"]) == MAX_ENTRIES and inventory["truncated"] is True
    assert inventory["resources"][-1]["address"] == f"aws_s3_bucket.logs[{MAX_ENTRIES - 1}]"
    exact = build_managed_inventory(state(resource(instances=instances[:MAX_ENTRIES])))
    assert len(exact["resources"]) == MAX_ENTRIES and exact["truncated"] is False and exact["complete"] is True


def test_unreadable_state_is_incomplete_and_empty_state_is_complete():
    for bad in (None, [], {}, {"resources": "x"}):
        assert build_managed_inventory(bad) == {"complete": False, "truncated": False, "resources": []}
    assert build_managed_inventory(state()) == {"complete": True, "truncated": False, "resources": []}
    broken = build_managed_inventory(state(resource(), {"mode": "managed", "type": "aws_x"}, "junk"))
    assert broken["complete"] is False and [r["address"] for r in broken["resources"]] == ["aws_s3_bucket.logs"]
