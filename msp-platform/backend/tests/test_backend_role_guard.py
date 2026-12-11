"""The backend can write MSP records, never customer infrastructure."""
from pathlib import Path

import hcl2
import pytest


def assert_backend_permissions(statements):
    for statement in statements:
        if statement.get("effect", "Allow") != "Allow":
            continue
        actions = statement["actions"]
        resources = statement["resources"]
        assert actions and resources
        for action in actions:
            if action in {"dynamodb:GetItem", "dynamodb:PutItem"}:
                assert resources == ["${aws_dynamodb_table.operations.arn}"]
            elif action in {"s3:GetObject", "s3:PutObject"}:
                assert all(any(r == "${aws_s3_bucket.drift_reports.arn}/" + prefix + "/*"
                               for prefix in ("operations", "drift-reports", "drift-reports/bootstrap", "approvals", "restore-authorizations"))
                           for r in resources)
            elif action == "s3:ListBucket":
                assert resources == ["${aws_s3_bucket.drift_reports.arn}"]
            elif action in {"bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"}:
                assert resources == ["*"]
            elif action == "sts:AssumeRole":
                assert resources == ["arn:aws:iam::*:role/${var.role_prefix}member-investigator"]
            elif action in {"logs:CreateLogStream", "logs:PutLogEvents"}:
                assert all("aws_cloudwatch_log_group" in r for r in resources)
            else:
                raise AssertionError(f"Backend action outside storage/investigation contract: {action}")


def test_platform_task_permissions_are_storage_and_investigation_only():
    doc = hcl2.loads((Path(__file__).resolve().parents[2] / "infra/main.tf").read_text())
    policy = next(d["aws_iam_policy_document"]["platform_task_permissions"] for d in doc["data"]
                  if "platform_task_permissions" in d.get("aws_iam_policy_document", {}))
    statements = list(policy["statement"])
    for dynamic in policy.get("dynamic", []):
        statements.extend(dynamic["statement"]["content"])
    assert_backend_permissions(statements)


@pytest.mark.parametrize("action,resource", [
    ("ec2:RunInstances", "*"), ("iam:CreateRole", "*"), ("rds:ModifyDBInstance", "*"),
    ("s3:DeleteObject", "arn:aws:s3:::customer/*"), ("sts:AssumeRole", "arn:aws:iam::*:role/admin"),
    ("*", "*"), ("s3:*", "${aws_s3_bucket.drift_reports.arn}/*"),
    ("dynamodb:PutItem", "arn:aws:dynamodb:*:*:table/customer"),
])
def test_guard_rejects_customer_writes(action, resource):
    with pytest.raises(AssertionError):
        assert_backend_permissions([{"actions": [action], "resources": [resource]}])
