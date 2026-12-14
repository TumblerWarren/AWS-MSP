"""Render StackSet IAM policies from ci-permissions.yaml (JSON-compatible YAML).

Run with --check in CI, or without arguments after editing the permission source.
No dependencies and no AWS access required.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

ORG = Path(__file__).resolve().parents[1] / "bootstrap" / "org"


def render(template, source):
    template = copy.deepcopy(template)
    statements = copy.deepcopy(source["ci_statements"])
    for statement in statements:
        statement["Sid"] = statement["Sid"].replace("_", "")
    role = template["Resources"]["CiTerraformRole"]["Properties"]
    # Inline role policies total at most 10,240 characters; managed policies at most 6,144.
    # Preserve the artifact safety contract inline, and shard infrastructure permissions.
    inline = [s for s in statements if any(a.startswith(("s3:", "dynamodb:")) for a in s.get("Action", []))]
    managed = [s for s in statements if s not in inline]
    role["Policies"] = [{"PolicyName": "ballast-ci-terraform-policy", "PolicyDocument": {
        "Version": "2012-10-17", "Statement": inline}}]
    for key in list(template["Resources"]):
        if key.startswith("CiPermissions"):
            del template["Resources"][key]
    role["ManagedPolicyArns"] = []
    chunks = [[]]
    for statement in managed:
        candidate = {"Version": "2012-10-17", "Statement": chunks[-1] + [statement]}
        if len(json.dumps(candidate, separators=(",", ":"))) > 5800:
            chunks.append([])
        chunks[-1].append(statement)
    for index, chunk in enumerate(chunks, 1):
        key = f"CiPermissions{index}"
        template["Resources"][key] = {"Type": "AWS::IAM::ManagedPolicy", "Condition": "IsHub", "Properties": {
            "ManagedPolicyName": f"ballast-ci-permissions-{index}",
            "PolicyDocument": {"Version": "2012-10-17", "Statement": chunk}}}
        role["ManagedPolicyArns"].append({"Ref": key})
    template["Resources"]["PlatformPermissionsBoundary"] = {
        "Type": "AWS::IAM::ManagedPolicy", "Condition": "IsHub", "Properties": {
            "ManagedPolicyName": "ballast-platform-boundary",
            "Description": "Runtime ceiling for platform task, execution, worker and read-only plan roles",
            "PolicyDocument": {"Version": "2012-10-17", "Statement": source["boundary_statements"]}}}
    template["Outputs"]["TemplateVersion"] = {"Value": source["template_version"]}
    template["Outputs"]["PermissionsBoundaryArn"] = {
        "Condition": "IsHub", "Value": {"Ref": "PlatformPermissionsBoundary"}}
    return template


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = ORG / "roles.json"
    actual = json.loads(path.read_text(encoding="utf-8"))
    source = json.loads((ORG / "ci-permissions.yaml").read_text(encoding="utf-8"))
    expected = render(actual, source)
    if args.check:
        if actual != expected:
            raise SystemExit("roles.json is stale; run python ballast-platform/scripts/render_ci_permissions.py")
    else:
        path.write_text(json.dumps(expected, indent=0) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
