"""Resolve the standard StackSet intrinsics for offline trust and policy assertions."""
import json
from pathlib import Path

ORG = Path(__file__).resolve().parents[2] / "bootstrap" / "org"


def template():
    return json.loads((ORG / "roles.json").read_text(encoding="utf-8"))


def resolve(value, parameters=None):
    params = {"AWS::AccountId": "123456789012", "AWS::Partition": "aws", "Region": "us-east-1",
              "RolePrefix": "ballast-", "PlatformStateBucketName": "state.example", "OrganizationId": "",
              "PlanRoleRepositories": [], **(parameters or {})}
    if isinstance(value, str):
        for key, replacement in params.items():
            value = value.replace("${" + key + "}", str(replacement))
        return value
    if isinstance(value, list):
        return [resolve(item, params) for item in value]
    if not isinstance(value, dict):
        return value
    if "Ref" in value:
        return params.get(value["Ref"], value["Ref"])
    if "Fn::If" in value:
        condition, yes, no = value["Fn::If"]
        conditions = {"HasPlanRoleRepositories": any(params["PlanRoleRepositories"]),
                      "HasPlatformStateBucketName": bool(params["PlatformStateBucketName"]),
                      "HasOrganization": bool(params["OrganizationId"]), "CreateHubGitHubOidcProvider": False}
        return resolve(yes if conditions[condition] else no, params)
    if "Fn::Join" in value:
        separator, items = value["Fn::Join"]
        return separator.join(resolve(items, params))
    if "Fn::Split" in value:
        separator, text = value["Fn::Split"]
        return resolve(text, params).split(separator)
    if "Fn::Sub" in value:
        expression = value["Fn::Sub"]
        if isinstance(expression, list):
            text, bindings = expression
            return resolve(text, {**params, **{k: resolve(v, params) for k, v in bindings.items()}})
        return resolve(expression, params)
    return {key: resolve(item, params) for key, item in value.items()}


def plan_statements():
    role = template()["Resources"]["HubPlanRole"]["Properties"]
    return [{"effect": s["Effect"], "actions": s["Action"], "sid": s.get("Sid"),
             "resources": resolve(s.get("Resource", [])), "not_resources": resolve(s.get("NotResource", [])),
             "condition": resolve(s.get("Condition", {}))}
            for policy in role["Policies"] for s in policy["PolicyDocument"]["Statement"]]
