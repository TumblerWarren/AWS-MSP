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
from msp_adapters.account_setup import role_setup_error
from msp_adapters.runner_credentials import _aws_json

HUB = "111111111111"
MEMBER = "222222222222"


def test_quick_create_private_template():
    s3 = Mock()
    s3.generate_presigned_url.return_value = "https://private/template?signature=a&expires=3600"
    url = quick_create_url(Settings(hub_account_id=HUB, drift_report_bucket="reports"), MEMBER, "us-east-1", True, s3=s3)
    query = parse_qs(urlsplit(url).fragment.split("?", 1)[1])
    assert query["param_HubAccountId"] == [HUB]
    assert query["param_IsStateAccount"] == ["true"]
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
    targets = [{"account_id": MEMBER, "plan_role_arn": f"arn:aws:iam::{MEMBER}:role/msp-member-plan", "state_account_id": "333333333333", "state_role_arn": "arn:aws:iam::333333333333:role/msp-state-reader", "provider_roles": {"aws.other": {"account_id": "444444444444", "plan_role_arn": "arn:aws:iam::444444444444:role/msp-member-plan"}}, "status": "verified"}]
    checks = account_checks(Settings(), targets)
    assert len(checks) == 9
    assert all(c["status"] == "warn" for c in checks if c["id"].startswith("investigator-role:"))
    assert all(c["status"] == ("warn" if c["id"].endswith(("apply", "writer")) else "pass") for c in checks if c["id"].startswith("account-role:"))
    targets[0]["status"] = "verification_failed"
    targets[0]["verification_error_category"] = "aws_auth"
    checks = account_checks(Settings(), targets)
    assert next(c for c in checks if c["id"] == f"account-role:{MEMBER}:member-plan")["status"] == "fail"
    assert all(c["status"] == "warn" for c in checks if MEMBER not in c["id"])
    assert account_checks(Settings(), [{"provider_roles": None}]) == []


@pytest.mark.parametrize("suffix", ["member-plan", "member-apply", "state-reader", "state-writer"])
def test_assume_denied_is_safe(monkeypatch, suffix):
    monkeypatch.setattr("msp_adapters.runner_credentials.subprocess.run", lambda *a, **k: Mock(returncode=1, stderr=b"An error occurred (AccessDenied) SECRET TOKEN", stdout=b""))
    with pytest.raises(ValueError) as error:
        _aws_json("sts", "assume-role", env={}, document={"RoleArn": f"arn:aws:iam::{MEMBER}:role/msp-{suffix}"})
    assert f"Account {MEMBER} has no msp-{suffix} role MSP can assume" in str(error.value)
    assert "AccessDenied" in str(error.value) and "SECRET" not in str(error.value)
    assert "/api/onboarding/account-setup?" in str(error.value)
    assert role_setup_error("Throttling", f"arn:aws:iam::{MEMBER}:role/msp-{suffix}") is None


def test_template_contract():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    roles = template["Resources"]
    assert set(roles) == {"MemberPlan", "MemberApply", "MemberInvestigator", "StateReader", "StateWriter"}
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
    from msp_adapters.docker_exec import run_container
    diagnostics = f"AccessDenied: not authorized sts:AssumeRole on arn:aws:iam::{MEMBER}:role/msp-state-reader SECRET"
    monkeypatch.setattr("msp_adapters.docker_exec.subprocess.run", lambda *a, **k: Mock(returncode=1, stderr=diagnostics.encode(), stdout=b""))
    with pytest.raises(RuntimeError) as error:
        run_container("engine", "/source", tmp_path, "init", secret_env_vars={"TOKEN": "SECRET"})
    assert "msp-state-reader role MSP can assume" in str(error.value)
    assert "SECRET" not in str(error.value)


def test_invalid_setup_input_does_not_contact_aws():
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        quick_create_url(Settings(), "invalid", "us-east-1", False)
    assert error.value.status_code == 422


def test_setup_falls_back_to_backend_account():
    sts, s3 = Mock(), Mock()
    sts.get_caller_identity.return_value = {"Account": HUB}
    s3.generate_presigned_url.return_value = "https://template"
    url = quick_create_url(Settings(drift_report_bucket="reports", role_prefix="custom-"), MEMBER, "us-east-1", False, s3, sts)
    query = parse_qs(urlsplit(url).fragment.split("?", 1)[1])
    assert query["param_HubAccountId"] == [HUB]
    assert query["param_RolePrefix"] == ["custom-"]
    assert query["param_IsStateAccount"] == ["false"]


def test_state_permissions_stay_in_account():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    for name in ["StateReader", "StateWriter"]:
        statements = template["Resources"][name]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        for statement in statements:
            actions = statement["Action"]
            if actions[0].startswith("s3:"):
                assert statement["Condition"]["StringEquals"]["aws:ResourceAccount"] == {"Ref": "AWS::AccountId"}
                if "s3:DeleteObject" in actions:
                    assert "*.tflock" in json.dumps(statement["Resource"])
            if actions[0].startswith("kms:"):
                assert "kms:ViaService" in statement["Condition"]["StringEquals"]
        if name == "StateReader":
            assert all(not any(action.endswith(("PutObject", "DeleteObject", "PutItem", "DeleteItem", "Encrypt", "GenerateDataKey")) for action in stmt["Action"]) for stmt in statements)


def test_latest_role_evidence_wins():
    base = {"account_id": MEMBER, "plan_role_arn": f"arn:aws:iam::{MEMBER}:role/msp-member-plan"}
    checks = account_checks(Settings(), [
        {**base, "status": "verification_failed", "verification_error_category": "aws_auth", "verification_started": 1},
        {**base, "status": "verified", "verification_started": 2},
    ])
    assert next(c for c in checks if c["id"].endswith("member-plan"))["status"] == "pass"


def test_member_apply_can_write_same_account_state():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    statements = _member_apply_statements(template)
    writes = [s for s in statements if "s3:PutObject" in s["Action"]]
    assert writes
    assert all(s["Condition"]["StringEquals"]["aws:ResourceAccount"] == {"Ref": "AWS::AccountId"} for s in writes)


def _member_apply_statements(template, *, with_boundary=True):
    raw = template["Resources"]["MemberApply"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    out = []
    for item in raw:
        if "Fn::If" in item:
            condition, when_true, _ = item["Fn::If"]
            assert condition in {"HasBoundary", "HasStateBuckets"}
            # State bucket statements exist only when bucket names are given; the boundary ones follow the flag.
            if condition == "HasStateBuckets" or with_boundary:
                out.append(when_true)
        else:
            out.append(item)
    return out


def test_member_apply_iam_writes_need_a_boundary_and_spare_msp_roles():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    def actions(statements):
        return {a for s in statements if s["Effect"] == "Allow" for a in s["Action"]}
    without = actions(_member_apply_statements(template, with_boundary=False))
    assert not {a for a in without if a.startswith("iam:") and not a.startswith(("iam:Get", "iam:List"))}
    bounded = _member_apply_statements(template)
    create = next(s for s in bounded if s.get("Sid") == "CreateRolesOnlyWithBoundary")
    assert {"iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy"} <= set(create["Action"])
    assert create["Condition"]["StringEquals"]["iam:PermissionsBoundary"] == {"Ref": "PermissionsBoundaryArn"}
    passing = next(s for s in bounded if s.get("Sid") == "PassRolesToWorkloadServices")
    assert "iam:PassedToService" in passing["Condition"]["StringEquals"]
    deny = next(s for s in bounded if s.get("Sid") == "NeverChangeMspRolesOrBoundaries")
    assert deny["Effect"] == "Deny" and "iam:AttachRolePolicy" in deny["Action"]


def test_state_buckets_must_be_explicit():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    assert template["Parameters"]["StateBucketNames"]["Default"] == ""
    assert {"StateBucketsAreExplicit", "StateAccountNamesBuckets"} <= set(template["Rules"])
    module = (Path(__file__).resolve().parents[2] / "bootstrap/org/main.tf").read_text()
    assert 'default = ["*"]' not in module and '!contains(var.state_bucket_names, "*")' in module

def test_member_investigator_has_the_hub_investigator_guardrails():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    props = template["Resources"]["MemberInvestigator"]["Properties"]
    trust = json.dumps(props["AssumeRolePolicyDocument"])
    assert "HubBackendRoleName" in trust and "msp-ci-" not in trust
    denies = {a for p in props["Policies"] for s in p["PolicyDocument"]["Statement"] if s["Effect"] == "Deny" for a in s["Action"]}
    assert {"secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt", "s3:GetObject"} <= denies
    assert not [s for p in props["Policies"] for s in p["PolicyDocument"]["Statement"] if s["Effect"] == "Allow"]

def test_member_apply_has_no_state_bucket_statements_without_bucket_names():
    """An empty StateBucketNames (non-state accounts) must not produce the invalid resource 'arn:aws:s3:::'."""
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    assert template["Conditions"]["HasStateBuckets"]["Fn::Not"][0]["Fn::Equals"][1] == ""
    for item in template["Resources"]["MemberApply"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]:
        statement = item["Fn::If"][1] if "Fn::If" in item and item["Fn::If"][0] != "HasBoundary" else item
        if "StateBucketNames" in json.dumps(statement):
            assert "Fn::If" in item and item["Fn::If"][0] == "HasStateBuckets"


def test_standalone_readonly_template_stays_in_sync_with_the_stackset_template():
    org = Path(__file__).resolve().parents[2] / "bootstrap/org"
    full = json.loads((org / "roles.json").read_text())
    only = json.loads((org / "readonly-role.json").read_text())
    assert set(only["Resources"]) == {"MemberInvestigator"}
    assert only["Resources"]["MemberInvestigator"] == full["Resources"]["MemberInvestigator"]
    assert only["Outputs"]["MemberInvestigatorArn"] == full["Outputs"]["MemberInvestigatorArn"]
    for name, parameter in only["Parameters"].items():
        assert {k: v for k, v in parameter.items() if k != "Description"} == {k: v for k, v in full["Parameters"][name].items() if k != "Description"}
    for name, condition in only["Conditions"].items():
        assert condition == full["Conditions"][name]
    # The only allowed access is the read-only managed policies; every inline statement is a Deny.
    inline = only["Resources"]["MemberInvestigator"]["Properties"]["Policies"]
    assert all(s["Effect"] == "Deny" for p in inline for s in p["PolicyDocument"]["Statement"])


def test_readonly_role_set_deploys_only_the_investigator():
    template = json.loads((Path(__file__).resolve().parents[2] / "bootstrap/org/roles.json").read_text())
    assert template["Parameters"]["RoleSet"]["Default"] == "all"
    assert template["Parameters"]["RoleSet"]["AllowedValues"] == ["all", "readonly"]
    conditions = template["Conditions"]
    assert conditions["FullRoleSet"] == {"Fn::Equals": [{"Ref": "RoleSet"}, "all"]}
    by_name = {name: res.get("Condition") for name, res in template["Resources"].items()}
    assert by_name == {"MemberPlan": "FullRoleSet", "MemberApply": "FullRoleSet", "StateReader": "DeployStateRoles",
                       "StateWriter": "DeployStateRoles", "MemberInvestigator": None}
    # The state roles are skipped in readonly mode even in a state account, and so are their outputs.
    assert conditions["DeployStateRoles"] == {"Fn::And": [{"Condition": "StateAccount"}, {"Condition": "FullRoleSet"}]}
    outputs = {name: out.get("Condition") for name, out in template["Outputs"].items()}
    assert outputs["MemberInvestigatorArn"] is None and outputs["MemberPlanArn"] == "FullRoleSet"
    # State bucket names are only required when the state roles are deployed.
    assert "RoleSet" in json.dumps(template["Rules"]["StateAccountNamesBuckets"]["RuleCondition"])
    module = (Path(__file__).resolve().parents[2] / "bootstrap/org/main.tf").read_text()
    assert 'RoleSet                = var.read_only_only ? "readonly" : "all"' in module


def test_readonly_role_set_reports_only_the_investigator_and_links_it():
    settings = Settings(_env_file=None, role_set="readonly", hub_account_id="111111111111")
    targets = [{"account_id": MEMBER, "plan_role_arn": f"arn:aws:iam::{MEMBER}:role/their-own-pipeline-role",
                "state_account_id": "333333333333", "status": "verified"}]
    ids = [c["id"] for c in account_checks(settings, targets)]
    assert ids == [f"investigator-role:{MEMBER}", "investigator-role:333333333333"]
    s3, sts = Mock(), Mock()
    s3.generate_presigned_url.return_value = "https://bucket.example/template"
    url = quick_create_url(Settings(_env_file=None, role_set="readonly", drift_report_bucket="b", hub_account_id="111111111111"),
                           MEMBER, "us-east-1", True, s3=s3, sts=sts)
    query = parse_qs(url.split("quickcreate?", 1)[1])
    assert query["param_RoleSet"] == ["readonly"] and query["param_IsStateAccount"] == ["false"]