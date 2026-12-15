"""The backend can write Ballast records, never customer infrastructure."""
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


def test_org_template_has_exactly_three_read_only_roles():
    import json
    doc = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    roles = {k: v for k, v in doc["Resources"].items() if "Condition" not in v}
    assert set(roles) == {"MemberPlan", "StateReader", "MemberInvestigator"}
    assert set(doc["Parameters"]) == {"HubAccountId", "OrganizationId", "RolePrefix", "HubBackendRoleName", "StateKmsKeyArns", "StateBucketPrefix", "PlatformRepository", "PlatformBranch", "Region", "CreateGitHubOidcProvider", "CreatePlatformStateBucket", "PlatformStateBucketName", "PlanRoleRepositories"}
    for name, role in roles.items():
        props = role["Properties"]
        assert all(p["Fn::Sub"].rsplit("/", 1)[-1] in {"ReadOnlyAccess", "AWSCloudTrail_ReadOnlyAccess"} for p in props.get("ManagedPolicyArns", []))
        for policy in props.get("Policies", []):
            for raw in policy["PolicyDocument"]["Statement"]:
                statement = raw["Fn::If"][1] if "Fn::If" in raw else raw
                if statement["Effect"] != "Allow":
                    continue
                actions = statement["Action"]
                if name == "MemberPlan":
                    assert actions == ["sts:AssumeRole"]
                    assert statement["Resource"]["Fn::Sub"].endswith("${RolePrefix}state-reader")
                else:
                    assert name == "StateReader"
                    if actions[0].startswith("s3:"):
                        assert set(actions) <= {"s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"}
                        assert statement["Condition"] == {"StringEquals": {"aws:ResourceAccount": {"Ref": "AWS::AccountId"}}}
                        assert statement["Resource"]["Fn::Sub"] in {"arn:aws:s3:::${StateBucketPrefix}*/*.tfstate", "arn:aws:s3:::${StateBucketPrefix}*"}
                    else:
                        assert actions == ["kms:Decrypt", "kms:DescribeKey"]
                        assert raw["Fn::If"][0] == "HasStateKmsKeys"
                        assert statement["Resource"] == {"Ref": "StateKmsKeyArns"}
                        assert statement["Condition"] == {"StringLike": {"kms:ViaService": "s3.*.amazonaws.com"}}


@pytest.mark.parametrize("prefix, expected", [("", "arn:aws:s3:::*/*.tfstate"), ("tf-state", "arn:aws:s3:::tf-state*/*.tfstate")])
def test_state_bucket_prefix_renders_the_object_scope(prefix, expected):
    import json
    doc = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    assert doc["Parameters"]["StateBucketPrefix"]["Default"] == ""
    statements = doc["Resources"]["StateReader"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    assert statements[0]["Resource"]["Fn::Sub"].replace("${StateBucketPrefix}", prefix) == expected


def test_repository_read_jobs_chain_from_hub_but_apply_signs_in_directly():
    import yaml
    workflows = Path(__file__).resolve().parents[3] / ".github/workflows"
    count = 0
    for path in workflows.glob("ballast-*.yml"):
        doc = yaml.safe_load(path.read_text())
        for job in doc["jobs"].values():
            steps = job.get("steps", [])
            for i, step in enumerate(steps):
                role = step.get("with", {}).get("role-to-assume", "")
                if ".outputs.plan_role_arn" in role:
                    count += 1
                    assert "member-plan" in step["with"]["role-chaining"]
                    hub = steps[i - 1]
                    assert "AWS_CI_PLAN_ROLE_ARN" in hub["with"]["role-to-assume"]
                    assert hub["if"] == step["with"]["role-chaining"]
                if ".outputs.apply_role_arn" in role:
                    assert not step["with"].get("role-chaining")
    assert count == 5
