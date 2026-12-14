import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.config import Settings
from app.services.account_setup import account_checks, quick_create_url
from app.services.onboarding_prerequisites import router
from ballast_adapters.account_setup import role_setup_error
from ballast_adapters.runner_credentials import _aws_json

HUB = "111111111111"
MEMBER = "222222222222"


def test_quick_create_private_template():
    s3 = Mock()
    s3.generate_presigned_url.return_value = "https://private/template?signature=a&expires=3600"
    url = quick_create_url(Settings(hub_account_id=HUB, drift_report_bucket="reports"), MEMBER, "us-east-1", s3=s3)
    query = parse_qs(urlsplit(url).fragment.split("?", 1)[1])
    assert query["param_HubAccountId"] == [HUB]
    assert "param_IsStateAccount" not in query
    assert query["templateURL"] == [s3.generate_presigned_url.return_value]
    assert s3.put_object.call_args.kwargs["ServerSideEncryption"] == "AES256"
    assert s3.generate_presigned_url.call_args.kwargs["ExpiresIn"] == 3600


def test_endpoint(monkeypatch):
    monkeypatch.setattr("app.services.onboarding_prerequisites.quick_create_url", lambda *a: "https://example.com/setup")
    app = FastAPI()
    unauthenticated = FastAPI()
    unauthenticated.include_router(router(Settings(_env_file=None, api_token=""), Mock()))
    assert TestClient(unauthenticated).get(f"/api/onboarding/account-setup?account_id={MEMBER}&region=us-east-1").status_code == 403
    app.include_router(router(Settings(_env_file=None, api_token="engineer-test"), Mock()))
    client = TestClient(app)
    response = client.get(f"/api/onboarding/account-setup?account_id={MEMBER}&region=us-east-1")
    assert response.json()["url"] == "https://example.com/setup"
    assert client.get(f"/api/onboarding/account-setup?account_id={MEMBER}&region=us-east-1&redirect=true", follow_redirects=False).status_code == 303


def test_account_evidence_defensive_and_read_only():
    targets = [{"account_id": MEMBER, "plan_role_arn": f"arn:aws:iam::{MEMBER}:role/ballast-member-plan", "state_account_id": "333333333333", "state_role_arn": "arn:aws:iam::333333333333:role/ballast-state-reader", "provider_roles": {"aws.other": {"account_id": "444444444444", "plan_role_arn": "arn:aws:iam::444444444444:role/ballast-member-plan"}}, "status": "verified"}]
    checks = account_checks(Settings(), targets)
    assert len(checks) == 9
    assert all(c["status"] == "warn" for c in checks if c["id"].startswith("investigator-role:"))
    assert sum(c["status"] == "pass" for c in checks) == 3
    targets[0]["status"] = "verification_failed"
    targets[0]["verification_error_category"] = "aws_auth"
    checks = account_checks(Settings(), targets)
    assert next(c for c in checks if c["id"] == f"account-role:{MEMBER}:member-plan")["status"] == "fail"
    assert all(c["status"] == "warn" for c in checks if MEMBER not in c["id"])
    assert account_checks(Settings(), [{"provider_roles": None}]) == []


@pytest.mark.parametrize("suffix", ["member-plan", "member-investigator"])
def test_assume_denied_is_safe(monkeypatch, suffix):
    monkeypatch.setattr("ballast_adapters.runner_credentials.subprocess.run", lambda *a, **k: Mock(returncode=1, stderr=b"An error occurred (AccessDenied) SECRET TOKEN", stdout=b""))
    with pytest.raises(ValueError) as error:
        _aws_json("sts", "assume-role", env={}, document={"RoleArn": f"arn:aws:iam::{MEMBER}:role/ballast-{suffix}"})
    assert f"Account {MEMBER} has no ballast-{suffix} role Ballast can assume" in str(error.value)
    assert "AccessDenied" in str(error.value) and "SECRET" not in str(error.value)
    assert "/api/onboarding/account-setup?" in str(error.value)
    assert role_setup_error("Throttling", f"arn:aws:iam::{MEMBER}:role/ballast-{suffix}") is None


def test_template_contract():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    roles = {k: v for k, v in template["Resources"].items() if "Condition" not in v}
    assert set(roles) == {"MemberPlan", "MemberInvestigator", "StateReader"}
    for name, resource in roles.items():
        props = resource["Properties"]
        trust = props["AssumeRolePolicyDocument"]["Statement"][0]
        org, explicit = trust["Condition"]["Fn::If"][1:]
        assert "aws:PrincipalOrgID" in org["StringEquals"]
        assert "aws:PrincipalArn" in org["ArnLike"]
        assert "HubAccountId" in json.dumps(explicit)
        assert bool(props.get("ManagedPolicyArns")) == (name in ("MemberPlan", "MemberInvestigator"))
        for policy in props.get("Policies", []):
            for statement in policy["PolicyDocument"]["Statement"]:
                statement = statement["Fn::If"][1] if "Fn::If" in statement else statement
                assert "*" not in statement["Action"]


def test_custom_roles_do_not_prove_standard_roles():
    checks = account_checks(Settings(), [{"account_id": MEMBER, "status": "verified", "plan_role_arn": f"arn:aws:iam::{MEMBER}:role/custom-plan"}])
    assert all(c["status"] == "warn" for c in checks)


def test_container_denied_mapping_precedes_secret_diagnostics(monkeypatch, tmp_path):
    from ballast_adapters.docker_exec import run_container
    diagnostics = f"AccessDenied: not authorized sts:AssumeRole on arn:aws:iam::{MEMBER}:role/ballast-member-plan SECRET"
    monkeypatch.setattr("ballast_adapters.docker_exec.subprocess.run", lambda *a, **k: Mock(returncode=1, stderr=diagnostics.encode(), stdout=b""))
    with pytest.raises(RuntimeError) as error:
        run_container("engine", "/source", tmp_path, "init", secret_env_vars={"TOKEN": "SECRET"})
    assert "ballast-member-plan role Ballast can assume" in str(error.value)
    assert "SECRET" not in str(error.value)


def test_invalid_setup_input_does_not_contact_aws():
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        quick_create_url(Settings(), "invalid", "us-east-1")
    assert error.value.status_code == 422


def test_setup_falls_back_to_backend_account():
    sts, s3 = Mock(), Mock()
    sts.get_caller_identity.return_value = {"Account": HUB}
    s3.generate_presigned_url.return_value = "https://template"
    url = quick_create_url(Settings(drift_report_bucket="reports", role_prefix="custom-"), MEMBER, "us-east-1", s3, sts)
    query = parse_qs(urlsplit(url).fragment.split("?", 1)[1])
    assert query["param_HubAccountId"] == [HUB]
    assert query["param_RolePrefix"] == ["custom-"]
    assert "param_IsStateAccount" not in query




def test_latest_role_evidence_wins():
    base = {"account_id": MEMBER, "plan_role_arn": f"arn:aws:iam::{MEMBER}:role/ballast-member-plan"}
    checks = account_checks(Settings(), [
        {**base, "status": "verification_failed", "verification_error_category": "aws_auth", "verification_started": 1},
        {**base, "status": "verified", "verification_started": 2},
    ])
    assert next(c for c in checks if c["id"].endswith("member-plan"))["status"] == "pass"









def test_member_investigator_has_the_hub_investigator_guardrails():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    props = template["Resources"]["MemberInvestigator"]["Properties"]
    trust = json.dumps(props["AssumeRolePolicyDocument"])
    assert "HubBackendRoleName" in trust and "ballast-ci-" not in trust
    denies = {a for p in props["Policies"] for s in p["PolicyDocument"]["Statement"] if s["Effect"] == "Deny" for a in s["Action"]}
    assert {"secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt", "s3:GetObject"} <= denies
    assert not [s for p in props["Policies"] for s in p["PolicyDocument"]["Statement"] if s["Effect"] == "Allow"]


def test_stackset_hub_bootstrap_conditions_and_retention():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    conditions = template["Conditions"]
    assert conditions["IsHub"] == {"Fn::Equals": [{"Ref": "AWS::AccountId"}, {"Ref": "HubAccountId"}]}
    resources = template["Resources"]
    role = resources["CiTerraformRole"]
    assert role["Condition"] == "IsHub"
    assert "AdministratorAccess" not in json.dumps(role)
    assert resources["PlatformPermissionsBoundary"]["Condition"] == "IsHub"
    for name, parameter in [("GitHubOidcProvider", "CreateGitHubOidcProvider"), ("PlatformStateBucket", "CreatePlatformStateBucket")]:
        assert template["Parameters"][parameter]["Default"] == "true"
        assert conditions[resources[name]["Condition"]] == {"Fn::And": [
            {"Condition": "IsHub"}, {"Fn::Equals": [{"Ref": parameter}, "true"]}]}
    trust = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"]["Federated"]
    assert trust["Fn::If"] == ["CreateHubGitHubOidcProvider", {"Ref": "GitHubOidcProvider"},
        {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:oidc-provider/token.actions.githubusercontent.com"}]
    bucket = resources["PlatformStateBucket"]
    assert bucket["DeletionPolicy"] == bucket["UpdateReplacePolicy"] == "Retain"
    props = bucket["Properties"]
    assert props["VersioningConfiguration"] == {"Status": "Enabled"}
    assert all(props["PublicAccessBlockConfiguration"].values())
    assert props["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]["ServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256"
    for output in ["CiRoleArn", "StateBucketName"]:
        assert template["Outputs"][output]["Condition"] == "IsHub"
    assert template["Outputs"]["StateBucketName"]["Value"] == props["BucketName"]
    assert props["BucketName"]["Fn::If"] == ["HasPlatformStateBucketName", {"Ref": "PlatformStateBucketName"},
        {"Fn::Sub": "ballast-tfstate-${AWS::AccountId}"}]
