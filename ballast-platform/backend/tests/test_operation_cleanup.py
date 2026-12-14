import copy
import time
from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from botocore.exceptions import ClientError

from app.models import Remediation
from app.services.operation_cleanup import RETENTION_SECONDS, collect, eligible
from app.services.platform_teardown import prepare
from test_operations import registry


class ArtifactBucket:
    def __init__(self, objects=(), *, versioned=False):
        self.objects = list(objects)
        self.versioned = versioned
        self.deleted = []
        self.fail = False

    def get_bucket_versioning(self, **kwargs):
        return {"Status": "Enabled"} if self.versioned else {}

    def get_paginator(self, method):
        assert method == ("list_object_versions" if self.versioned else "list_objects_v2")
        def pages(**kwargs):
            matches = [item for item in self.objects if item["Key"].startswith(kwargs["Prefix"])]
            for start in range(0, len(matches), 2):
                yield {"Versions" if self.versioned else "Contents": matches[start:start + 2]}
        return Mock(paginate=pages)

    def delete_objects(self, **kwargs):
        if self.fail:
            return {"Errors": [{"Code": "AccessDenied"}]}
        for item in kwargs["Delete"]["Objects"]:
            self.objects.remove(item)
            self.deleted.append(item)
        return {}


def terminal(registry, phase="failed", **values):
    _, finding, _, operations = registry
    key, op, _ = operations.claim(finding, "first", Remediation(finding_id=finding.id, direction="update_terraform"), request_id="first")
    blob = operations.put_artifact(b"receipt", op["id"])
    operations.save(key, op, phase=phase, request_context=blob, **values)
    ended = time.time() - RETENTION_SECONDS - 10
    operations.mutate(key, lambda doc: doc["operation"].update(terminal_at=ended))
    return key, operations.read(key)[1]["operation"], blob


@pytest.mark.parametrize("phase,extra,allowed", [
    ("failed", {}, True), ("stale", {}, True), ("pr_closed", {"publication": "journal"}, True),
    ("pr_merged", {}, True), ("stale", {"publication": "journal"}, False),
    ("failed", {"receipt": {"number": 7}}, False), ("failed", {"head_sha": "head"}, False),
    ("generating", {}, False), ("publishing", {}, False), ("revising", {}, False),
    ("pr_open", {}, False), ("publication_review_required", {}, False),
    ("revision_review_required", {}, False),
])
def test_only_definitive_terminal_operations_qualify(phase, extra, allowed):
    op = {"id": "rem_0123456789", "phase": phase, "terminal_at": 1, "lease": 0, **extra}
    assert eligible(op, RETENTION_SECONDS + 2) is allowed
    assert not eligible(op, RETENTION_SECONDS)  # Retention starts at completion, not creation.


@pytest.mark.parametrize("ended", [None, "old", float("nan"), float("inf"), -1, 0])
def test_missing_or_invalid_terminal_timestamp_is_preserved(ended):
    assert not eligible({"id": "rem_0123456789", "phase": "failed", "terminal_at": ended}, time.time())


@pytest.mark.parametrize("versioned", [False, True])
def test_cleanup_retries_failures_and_preserves_other_attempts(registry, versioned):
    key, op, blob = terminal(registry)
    operations = registry[-1]
    owned = [{"Key": blob + str(n), **({"VersionId": str(n)} if versioned else {})} for n in range(5)]
    unrelated = [{"Key": "operations/rem_aaaaaaaaaa/live"}, {"Key": "operations/legacy-ungrouped"}, {"Key": "approvals/live"}]
    bucket = ArtifactBucket(owned + unrelated, versioned=versioned)
    bucket.fail = True
    with pytest.raises(RuntimeError):
        collect(operations, bucket, "reports", [(key, operations.read(key)[1])])
    assert operations.read("cleanup:" + op["id"])[0] == 1
    bucket.fail = False
    assert collect(operations, bucket, "reports", [(key, operations.read(key)[1])]) == 5
    assert bucket.objects == unrelated
    assert collect(operations, bucket, "reports", [(key, operations.read(key)[1])]) == 0


def test_replaced_terminal_operation_is_collected_without_touching_new_attempt(registry):
    key, old, blob = terminal(registry)
    _, finding, _, operations = registry
    _, new, acquired = operations.claim(finding, "second", Remediation(finding_id=finding.id, direction="update_terraform"), request_id="second")
    assert acquired and new["id"] != old["id"]
    active_blob = operations.put_artifact(b"active", new["id"])
    history = "retired:" + old["id"]
    bucket = ArtifactBucket([{"Key": blob}, {"Key": active_blob}])
    assert collect(operations, bucket, "reports", [(key, operations.read(key)[1]), (history, operations.read(history)[1])]) == 1
    assert bucket.objects == [{"Key": active_blob}]
    operations.check(key, new)
    with pytest.raises(HTTPException):
        operations.claim(finding, "first", Remediation(finding_id=finding.id, direction="update_terraform"), request_id="first")


def test_stale_scan_candidate_is_rechecked_and_terminal_owner_cannot_resume(registry):
    key, old, blob = terminal(registry)
    _, finding, _, operations = registry
    snapshot = copy.deepcopy(operations.read(key)[1])
    with pytest.raises(HTTPException):
        operations.save(key, old, phase="generating")
    operations.claim(finding, "second", Remediation(finding_id=finding.id, direction="update_terraform"), request_id="second")
    bucket = ArtifactBucket([{"Key": blob}])
    assert collect(operations, bucket, "reports", [(key, snapshot)]) == 0
    assert not operations.read("cleanup:" + old["id"])[0]


def test_collected_remediation_returns_compact_terminal_receipt(registry, monkeypatch):
    key, op, _ = terminal(registry)
    operations = registry[-1]
    collect(operations, ArtifactBucket(), "reports", [(key, operations.read(key)[1])])
    op["remediation_artifact"] = "operations/missing"
    monkeypatch.setattr(operations, "get_artifact", Mock(side_effect=AssertionError("deleted blob read")))
    assert operations.remediation(op) == op["remediation"]


def test_verified_closure_of_archived_stale_pr_enables_retention(registry):
    _, finding, _, operations = registry
    rem = Remediation(finding_id=finding.id, direction="update_terraform")
    key, old, _ = operations.claim(finding, "first", rem)
    operations.save(key, old, phase="stale", publication="journal")
    _, new, _ = operations.claim(finding, "second", Remediation(finding_id=finding.id, direction="update_terraform"), request_id="second")
    history = "retired:" + old["id"]
    assert not eligible(operations.read(history)[1]["operation"], time.time() + 2 * RETENTION_SECONDS)
    operations.closed(finding, rem, "pr_closed")
    archived = operations.read(history)[1]["operation"]
    assert archived["phase"] == "pr_closed"
    assert not eligible(archived, time.time())
    assert eligible(archived, time.time() + RETENTION_SECONDS + 1)
    operations.check(key, new)


def test_authoritative_closed_status_overrides_older_blob(registry):
    _, finding, _, operations = registry
    rem = Remediation(finding_id=finding.id, direction="update_terraform")
    key, op, _ = operations.claim(finding, "first", rem)
    operations.save(key, op, phase="pr_open", remediation={**rem.model_dump(mode="json"), "status": "pr_open", "patch_diff": "diff"})
    operations.closed(finding, rem, "pr_merged")
    receipt = operations.remediation(operations.read(key)[1]["operation"])
    assert receipt["status"] == "pr_merged" and receipt["patch_diff"] == "diff"


def teardown_fixture():
    account, region = "123456789012", "ap-south-1"
    cluster = f"arn:aws:ecs:{region}:{account}:cluster/ballast-platform-cluster"
    table = f"arn:aws:dynamodb:{region}:{account}:table/ballast-platform-operations"
    state = {"values": {"root_module": {"resources": [
        {"address": "aws_ecs_cluster.main", "values": {"arn": cluster}},
        {"address": "aws_ecs_service.platform[0]", "values": {"name": "ballast-platform-service", "cluster": cluster}},
        {"address": "aws_dynamodb_table.operations", "values": {"name": "ballast-platform-operations", "arn": table}},
    ]}}}
    sts = Mock()
    sts.get_caller_identity.return_value = {"Account": account, "Arn": f"arn:aws:iam::{account}:role/ci"}
    ecs, dynamodb = Mock(), Mock()
    ecs.describe_services.return_value = {"services": [{"status": "ACTIVE"}]}
    ecs.get_paginator.return_value.paginate.return_value = [{"taskArns": ["probe"]}]
    dynamodb.describe_table.side_effect = [{"Table": {"TableArn": table, "DeletionProtectionEnabled": True}},
                                          {"Table": {"TableArn": table, "DeletionProtectionEnabled": False}}]
    return state, sts, ecs, dynamodb, region


def test_teardown_stops_writers_before_unlocking_table():
    state, sts, ecs, dynamodb, region = teardown_fixture()
    order = Mock()
    order.attach_mock(ecs, "ecs")
    order.attach_mock(dynamodb, "ddb")
    prepare(state, sts, ecs, dynamodb, region)
    ecs.update_service.assert_called_once()
    ecs.stop_task.assert_called_once()
    dynamodb.update_table.assert_called_once_with(TableName=state["values"]["root_module"]["resources"][2]["values"]["arn"], DeletionProtectionEnabled=False)
    calls = [item[0] for item in order.mock_calls]
    assert calls.index("ecs.get_waiter().wait") < calls.index("ddb.update_table")


@pytest.mark.parametrize("index,field,value", [(0, "arn", "other-cluster"), (1, "cluster", "other-cluster"),
                                               (2, "arn", "other-account"), (2, "name", "other-table")])
def test_teardown_rejects_wrong_resources_before_mutation(index, field, value):
    state, sts, ecs, dynamodb, region = teardown_fixture()
    state["values"]["root_module"]["resources"][index]["values"][field] = value
    with pytest.raises(ValueError):
        prepare(state, sts, ecs, dynamodb, region)
    ecs.update_service.assert_not_called()
    ecs.stop_task.assert_not_called()
    dynamodb.update_table.assert_not_called()


def test_failed_teardown_restores_protection_without_stopping_services():
    state, sts, ecs, dynamodb, region = teardown_fixture()
    table = state["values"]["root_module"]["resources"][2]["values"]["arn"]
    dynamodb.describe_table.side_effect = [{"Table": {"TableArn": table, "DeletionProtectionEnabled": False}},
                                          {"Table": {"TableArn": table, "DeletionProtectionEnabled": True}}]
    prepare(state, sts, ecs, dynamodb, region, restore=True)
    assert not ecs.mock_calls
    dynamodb.update_table.assert_called_once_with(TableName=table, DeletionProtectionEnabled=True)


def test_writer_shutdown_failure_preserves_table_protection():
    state, sts, ecs, dynamodb, region = teardown_fixture()
    ecs.update_service.side_effect = RuntimeError("shutdown failed")
    with pytest.raises(RuntimeError):
        prepare(state, sts, ecs, dynamodb, region)
    dynamodb.update_table.assert_not_called()


def test_untracked_service_blocks_destructive_preparation():
    state, sts, ecs, dynamodb, region = teardown_fixture()
    ecs.get_paginator.return_value.paginate.return_value = [{"serviceArns": ["arn:aws:ecs:other-service"]}]
    with pytest.raises(RuntimeError):
        prepare(state, sts, ecs, dynamodb, region)
    dynamodb.update_table.assert_not_called()
    ecs.update_service.assert_not_called()


def test_teardown_can_resume_after_cluster_was_already_deleted():
    state, sts, ecs, dynamodb, region = teardown_fixture()
    ecs.get_paginator.return_value.paginate.side_effect = ClientError(
        {"Error": {"Code": "ClusterNotFoundException"}}, "ListServices")
    prepare(state, sts, ecs, dynamodb, region)
    dynamodb.update_table.assert_called_once()
