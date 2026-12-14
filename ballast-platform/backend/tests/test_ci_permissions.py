"""Release contract for generated CI grants, runtime boundaries and permission preflight."""
import importlib.util
import json
import re
from pathlib import Path

import hcl2
import pytest

ROOT = Path(__file__).resolve().parents[3]
ORG = ROOT / "ballast-platform/bootstrap/org"


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"ballast-platform/scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_rendered_permissions_are_current_and_fit_iam_limits():
    template = json.loads((ORG / "roles.json").read_text())
    source = json.loads((ORG / "ci-permissions.yaml").read_text())
    assert (ORG / "roles.json").stat().st_size <= 51200
    assert load_script("render_ci_permissions").render(template, source) == template
    role = template["Resources"]["CiTerraformRole"]["Properties"]
    assert "AdministratorAccess" not in json.dumps(role)
    assert sum(len(json.dumps(p["PolicyDocument"], separators=(",", ":"))) for p in role["Policies"]) <= 10240
    assert len(role["ManagedPolicyArns"]) <= 10
    for resource in template["Resources"].values():
        if resource["Type"] == "AWS::IAM::ManagedPolicy":
            assert resource["Condition"] == "IsHub"
            assert len(json.dumps(resource["Properties"]["PolicyDocument"], separators=(",", ":"))) <= 6144
    assert template["Outputs"]["TemplateVersion"]["Value"] == source["template_version"]


def test_every_terraform_resource_type_has_a_permission_mapping_and_roles_have_boundaries():
    source = json.loads((ORG / "ci-permissions.yaml").read_text())
    sids = {s["Sid"] for s in source["ci_statements"]}
    seen = set()
    roles = []
    for path in (ROOT / "ballast-platform/infra").glob("*.tf"):
        document = hcl2.loads(path.read_text())
        for resource in document.get("resource", []):
            for kind, instances in resource.items():
                seen.add(kind)
                assert kind in source["resource_types"], f"Map new component {kind} and bump template_version"
                assert source["resource_types"][kind] and set(source["resource_types"][kind]) <= sids
                if kind == "aws_iam_role":
                    for name, body in instances.items():
                        roles.append(name)
                        assert body["permissions_boundary"] == "${var.platform_permissions_boundary_arn}"
    assert set(source["resource_types"]) == seen
    assert set(roles) == {"ecs_execution", "platform_task", "worker", "ci_plan_readonly"}
    workflow = (ROOT / ".github/workflows/deploy-platform-infra.yml").read_text()
    assert workflow.index("ci_permissions_preflight.py") < workflow.index("Resume managed worker")
    assert "TF_VAR_platform_permissions_boundary_arn=" in workflow


def test_iam_privilege_escalation_controls():
    source = json.loads((ORG / "ci-permissions.yaml").read_text())
    statements = {s["Sid"]: s for s in source["ci_statements"]}
    for sid in ["ManageBoundedRoles", "AttachBoundedRuntimePolicies"]:
        assert statements[sid]["Condition"]["ArnEquals"]["iam:PermissionsBoundary"] == {
            "Fn::Sub": "arn:aws:iam::${AWS::AccountId}:policy/ballast-platform-boundary"}
    assert statements["DenyBoundaryRemoval"]["Effect"] == "Deny"
    assert statements["DenyOtherBoundaries"]["Effect"] == "Deny"
    assert statements["PassRuntimeRoles"]["Condition"]["StringEquals"]["iam:PassedToService"] == [
        "ecs-tasks.amazonaws.com", "ec2.amazonaws.com"]
    protected = statements["ProtectBootstrapIdentities"]
    assert protected["Effect"] == "Deny"
    assert {tuple(r["Fn::GetAtt"]) for r in protected["Resource"] if "Fn::GetAtt" in r} == {
        (r, "Arn") for r in ["MemberPlan", "MemberInvestigator", "StateReader"]}
    assert statements["SimulateOwnPermissions"]["Resource"] == [
        {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/ballast-ci-terraform"}]
    for s in source["boundary_statements"]:
        assert not any(a.startswith("iam:") and not a.startswith(("iam:Get", "iam:List")) for a in s["Action"])


@pytest.mark.parametrize("decision", ["allowed", "implicitDeny", "explicitDeny"])
def test_preflight_fails_closed_and_identifies_required_template(monkeypatch, decision):
    script = load_script("ci_permissions_preflight")
    monkeypatch.setenv("TF_VAR_state_bucket_name", "msp-sandbox-tfstate-135443845882")
    calls = []
    def aws(*args):
        calls.append(args)
        if args[:2] == ("sts", "get-caller-identity"):
            return {"Account": "135443845882"}
        assert args[:2] == ("iam", "simulate-principal-policy")
        assert args[3] == "arn:aws:iam::135443845882:role/ballast-ci-terraform"
        actions = args[args.index("--action-names") + 1:args.index("--resource-arns")]
        return {"EvaluationResults": [{"EvalActionName": a, "EvalDecision": decision} for a in actions]}
    monkeypatch.setattr(script, "aws", aws)
    if decision == "allowed":
        script.main()
    else:
        with pytest.raises(SystemExit, match="This release needs new permissions: update the ballast-organization-roles StackSet to template"):
            script.main()
    assert len(calls) > 10
