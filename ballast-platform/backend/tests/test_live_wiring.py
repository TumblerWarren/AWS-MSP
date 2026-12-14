"""Offline contracts across deploy, Terraform and reusable workflow boundaries."""
import re
from pathlib import Path

import hcl2
import yaml

ROOT = Path(__file__).resolve().parents[3]


def test_deploy_targets_and_variables_exist():
    infra = "\n".join(p.read_text() for p in (ROOT / "ballast-platform/infra").glob("*.tf"))
    resources = {f"{kind}.{name}" for kind, name in re.findall(r'resource "([^"]+)" "([^"]+)"', infra)}
    variables = set(re.findall(r'variable "([^"]+)"', infra))
    deploy = (ROOT / ".github/workflows/deploy-platform-infra.yml").read_text()
    assert set(re.findall(r'-target=([\w.]+)', deploy)) <= resources
    assert set(re.findall(r'TF_VAR_(\w+)', deploy)) <= variables
    assert set(re.findall(r'-var="(\w+)=', deploy)) <= variables


def test_ecs_role_selection_and_agent_credential_are_wired():
    main = (ROOT / "ballast-platform/infra/main.tf").read_text()
    for name, value in {
        "BALLAST_HUB_ACCOUNT_ID": "data.aws_caller_identity.current.account_id",
        "BALLAST_ROLE_PREFIX": "var.role_prefix", "BALLAST_ORGANIZATION_ID": "var.organization_id",
        "BALLAST_WORKFLOWS_REF": "var.workflows_ref", "BALLAST_CENTRAL_RUNNER_REPO": "var.central_runner_repo",
    }.items():
        assert f'{{ name = "{name}", value = {value} }}' in main
    assert '{ name = "BALLAST_AGENT_TOKEN", valueFrom = aws_secretsmanager_secret.agent_token[0].arn }' in main
    assert "aws_secretsmanager_secret.agent_token[0].arn," in main
    deploy = (ROOT / ".github/workflows/deploy-platform-infra.yml").read_text()
    assert "TF_VAR_agent_token: ${{ secrets.BALLAST_AGENT_TOKEN }}" in deploy


def test_bootstrap_script_only_reads_existing_outputs():
    bootstrap = (ROOT / "ballast-platform/bootstrap/main.tf").read_text()
    script = (ROOT / "ballast-platform/scripts/deploy_aws.ps1").read_text()
    assert set(re.findall(r'"output", "-raw", "([^"]+)"', script)) <= set(re.findall(r'output "([^"]+)"', bootstrap))


def test_workflows_parse_and_member_chaining_needs_no_tag_session_permission():
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        doc = yaml.safe_load(path.read_text())
        assert doc["jobs"]
        if not path.name.startswith("ballast-"):
            continue
        assert "secrets.AWS_CI_PLAN_ROLE_ARN" not in path.read_text()
        for job in doc["jobs"].values():
            for step in job.get("steps", []):
                options = step.get("with", {})
                if "role-chaining" in options:
                    assert options["role-skip-session-tagging"] is True


def test_infra_hcl_parses():
    for path in (ROOT / "ballast-platform/infra").glob("*.tf"):
        hcl2.loads(path.read_text())


def test_adapter_member_session_chains_through_hub(monkeypatch):
    from ballast_adapters import runner_credentials as rc
    hub = "arn:aws:iam::111111111111:role/ballast-ci-plan-readonly"
    member = "arn:aws:iam::222222222222:role/ballast-member-plan"
    monkeypatch.setenv("BALLAST_HUB_PLAN_ROLE_ARN", hub)
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.invalid/token")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
    monkeypatch.setattr(rc, "_ambient_plan_session", lambda target: None)
    import io
    monkeypatch.setattr(rc, "urlopen", lambda *a, **k: io.BytesIO(b'{"value":"oidc"}'))
    calls = []
    def aws(*args, **kwargs):
        calls.append((args, kwargs))
        return {"Credentials": {"AccessKeyId": str(len(calls)), "SecretAccessKey": "s", "SessionToken": "t"}}
    monkeypatch.setattr(rc, "_aws_json", aws)
    policy = {"Version": "2012-10-17", "Statement": []}
    creds = rc.assume_plan_session({"plan_role_arn": member, "region": "ap-south-1"}, policy)
    assert calls[0][0][:2] == ("sts", "assume-role-with-web-identity")
    assert calls[0][1]["document"]["RoleArn"] == hub
    assert "Policy" not in calls[0][1]["document"]
    assert calls[1][0][:2] == ("sts", "assume-role")
    assert calls[1][1]["document"]["RoleArn"] == member
    assert calls[1][1]["env"]["AWS_ACCESS_KEY_ID"] == "1"
    import json
    assert json.loads(calls[1][1]["document"]["Policy"]) == policy
    assert creds["AWS_ACCESS_KEY_ID"] == "2"
