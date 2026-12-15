"""The administrator owns customer-read trust; platform CI cannot modify that identity."""
import fnmatch
import json
from pathlib import Path

import pytest

from stackset_helpers import plan_statements, resolve, template

ROOT = Path(__file__).resolve().parents[3]


def test_plan_role_is_hub_only_admin_owned_and_has_full_managed_read_policy():
    role = template()["Resources"]["HubPlanRole"]
    assert role["Condition"] == "IsHub"
    props = role["Properties"]
    assert "PermissionsBoundary" not in props
    assert resolve(props["RoleName"]) == "ballast-ci-plan-readonly"
    assert resolve(props["ManagedPolicyArns"]) == ["arn:aws:iam::aws:policy/ReadOnlyAccess"]
    assert sum(len(json.dumps(p["PolicyDocument"], separators=(",", ":"))) for p in props["Policies"]) <= 10240
    assert not (ROOT / "ballast-platform/infra/ci_plan_role.tf").exists()
    workflow = (ROOT / ".github/workflows/deploy-platform-infra.yml").read_text()
    assert "TF_VAR_ci_github_repository" not in workflow and "-target=aws_iam_role.ci_plan" not in workflow
    # Application registration remains independent from the administrator's OIDC allow-list.
    assert "BALLAST_TERRAFORM_REPOSITORIES" in (ROOT / "ballast-platform/infra/main.tf").read_text()
    source = json.loads((ROOT / "ballast-platform/bootstrap/org/ci-permissions.yaml").read_text())
    protected = next(s for s in source["ci_statements"] if s["Sid"] == "ProtectBootstrapIdentities")
    assert {"Fn::GetAtt": ["HubPlanRole", "Arn"]} in protected["Resource"]
    assert protected["Effect"] == "Deny" and protected["NotAction"] == ["iam:Get*", "iam:List*", "iam:SimulatePrincipalPolicy"]
    attachments = next(s for s in source["ci_statements"] if s["Sid"] == "AttachBoundedRuntimePolicies")
    assert "arn:aws:iam::aws:policy/ReadOnlyAccess" not in attachments["Condition"]["ArnEquals"]["iam:PolicyARN"]


@pytest.mark.parametrize("repos", [[], [""], ["Acme/app"], ["Acme/infra-*", "Other/platform"]])
def test_repository_allow_list_generates_both_subject_forms_without_transforms(repos):
    document = template()
    assert document["Parameters"]["PlanRoleRepositories"]["Default"] == ""
    assert "Transform" not in document
    statements = resolve(document["Resources"]["HubPlanRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"],
                         {"PlanRoleRepositories": repos})
    patterns = [p for s in statements for p in s["Condition"]["StringLike"]["token.actions.githubusercontent.com:sub"]]
    for statement in statements:
        assert statement["Action"] == ["sts:AssumeRoleWithWebIdentity"]
        assert statement["Condition"]["StringEquals"] == {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}
        assert statement["Principal"]["Federated"] == "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    if not any(repos):
        assert all(not fnmatch.fnmatchcase("repo:Acme/app:ref:refs/heads/main", p) for p in patterns)
    else:
        assert set(patterns) == {p for repo in repos for p in [f"repo:{repo}:*", f"repo:{repo.replace('/', '@*/')}@*:*"]}
        selected = repos[0].replace("*", "orders")
        for subject in [f"repo:{selected}:ref:refs/heads/main", f"repo:{selected}:pull_request",
                        f"repo:{selected.replace('/', '@123/')}@456:environment:ballast-onboarding"]:
            assert any(fnmatch.fnmatchcase(subject, p) for p in patterns)
    assert all(not fnmatch.fnmatchcase("repo:Attacker/app:ref:refs/heads/main", p) for p in patterns)


def test_plan_secret_and_object_scopes_survive_removal_of_runtime_boundary():
    statements = {s["sid"]: s for s in plan_statements()}
    assert statements["DenySecretsDecryption"]["effect"] == "Deny"
    assert set(statements["DenySecretsDecryption"]["actions"]) == {
        "secretsmanager:GetSecretValue", "ssm:GetParameters", "ssm:GetParametersByPath"}
    ssm = statements["DenySsmParameterOutsideIacSecrets"]
    assert ssm["effect"] == "Deny" and ssm["not_resources"] == [
        "arn:aws:ssm:us-east-1:123456789012:parameter/ballast/iac-secrets/*"]
    objects = statements["DenyObjectReadsOutsideStateAndReports"]
    assert objects["effect"] == "Deny" and objects["actions"] == ["s3:GetObject*"]
    for arn, allowed in [("arn:aws:s3:::state.example/app.tfstate", True),
                         ("arn:aws:s3:::ballast-drift-reports-123456789012-us-east-1/restore-plans/plan", True),
                         ("arn:aws:s3:::customer-data/secret", False),
                         ("arn:aws:s3:::ballast-drift-reports-123456789012-us-east-1/unrelated/secret", False)]:
        assert any(fnmatch.fnmatchcase(arn, p) for p in objects["not_resources"]) == allowed
    # kms:Decrypt only through SSM (passphrases) and DynamoDB (the encrypted operations table); denied otherwise.
    kms = statements["AllowDecryptPassphrasesAndOperationsTable"]
    assert kms["condition"]["StringEquals"]["kms:ViaService"] == ["ssm.us-east-1.amazonaws.com", "dynamodb.us-east-1.amazonaws.com"]
    deny = statements["DenyDecryptOutsideSsmAndDynamodb"]
    assert deny["effect"] == "Deny" and deny["actions"] == ["kms:Decrypt"]
    assert deny["condition"]["StringNotEquals"]["kms:ViaService"] == ["ssm.us-east-1.amazonaws.com", "dynamodb.us-east-1.amazonaws.com"]
    lock = statements["TerraformStateLockfileOnly"]
    assert set(lock["actions"]) == {"s3:PutObject", "s3:DeleteObject"}
    assert lock["resources"] == ["arn:aws:s3:::state.example/*.tflock"]


def test_plan_chains_only_to_member_read_roles_with_organization_condition():
    role = template()["Resources"]["HubPlanRole"]["Properties"]
    statement = next(s for p in role["Policies"] for s in p["PolicyDocument"]["Statement"] if s.get("Sid") == "AssumeReadOnlyMembers")
    evaluated = resolve(statement, {"OrganizationId": "o-abcdefghij", "RolePrefix": "team-"})
    assert evaluated["Action"] == ["sts:AssumeRole"]
    assert evaluated["Condition"] == {"StringEquals": {"aws:ResourceOrgID": "o-abcdefghij"}}
    assert evaluated["Resource"] == ["arn:aws:iam::*:role/team-member-plan", "arn:aws:iam::*:role/team-state-reader"]
