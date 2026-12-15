"""Fail before deployment if the installed StackSet lacks this release's CI permissions.

Uses the AWS CLI already available on GitHub runners, with no Python dependencies.
Simulation checks identity policy grants; SCPs, resource policies and live service
constraints still apply during deployment. Does not mutate AWS resources.
"""
from __future__ import annotations

import fnmatch
import json
import os
import subprocess
from pathlib import Path

ORG = Path(__file__).resolve().parents[1] / "bootstrap" / "org"


def aws(*args):
    return json.loads(subprocess.check_output(["aws", *args, "--output", "json"], text=True))


def resolve(value, parameters):
    if isinstance(value, str):
        for key, replacement in parameters.items():
            value = value.replace("${" + key + "}", replacement)
        return value
    if isinstance(value, list):
        return [resolve(v, parameters) for v in value]
    if "Ref" in value:
        return parameters[value["Ref"]]
    if "Fn::GetAtt" in value:
        return "arn:aws:iam::" + parameters["AWS::AccountId"] + ":role/" + {
            "MemberPlan": "member-plan", "MemberInvestigator": "member-investigator", "StateReader": "state-reader"
        }[value["Fn::GetAtt"][0]]
    if "Fn::If" in value:
        _, yes, no = value["Fn::If"]
        return resolve(yes if parameters["PlatformStateBucketName"] else no, parameters)
    expression = value["Fn::Sub"]
    if isinstance(expression, list):
        text, bindings = expression
        return resolve(text, {**parameters, **{k: resolve(v, parameters) for k, v in bindings.items()}})
    return resolve(expression, parameters)


def simulations(source, parameters):
    for statement in source["ci_statements"]:
        if statement["Effect"] != "Allow":
            continue
        actions = sorted({a for pattern in statement["Action"] for a in (
            [pattern] if "*" not in pattern else [
                candidate for candidate in source["required_read_actions"] if fnmatch.fnmatchcase(candidate, pattern)])})
        if not actions:
            continue
        context = []
        for operator, entries in statement.get("Condition", {}).items():
            for name, value in entries.items():
                values = value if isinstance(value, list) else [value]
                # One valid context is enough to establish the conditional grant. Negated
                # operators (StringNotEquals, ArnNotEquals, ...) need a value outside the list.
                sample = "preflight-value" if "Not" in operator else resolve(values[0], parameters)
                context.append({"ContextKeyName": name, "ContextKeyValues": [sample],
                                "ContextKeyType": "boolean" if operator == "Bool" else "string"})
        resources = [resolve(r, parameters) for r in statement["Resource"]]
        # Simulate concrete hypothetical resources, not ARN patterns (which can overlap protected roles).
        resources = [r if r == "*" else r.replace("*", "preflight") for r in resources]
        yield statement["Sid"], actions, resources, context


def main():
    source = json.loads((ORG / "ci-permissions.yaml").read_text(encoding="utf-8"))
    version = source["template_version"]
    message = f"This release needs new permissions: update the ballast-organization-roles StackSet to template {version}"
    try:
        account = aws("sts", "get-caller-identity")["Account"]
        role = f"arn:aws:iam::{account}:role/ballast-ci-terraform"
        parameters = {"AWS::AccountId": account, "Region": os.environ.get("AWS_REGION", "ap-south-1"),
                      "PlatformStateBucketName": os.environ["TF_VAR_state_bucket_name"]}
        denied = []
        for sid, actions, resources, context in simulations(source, parameters):
            args = ["iam", "simulate-principal-policy", "--policy-source-arn", role,
                    "--action-names", *actions, "--resource-arns", *resources]
            if context:
                args += ["--context-entries", json.dumps(context)]
            results = aws(*args)["EvaluationResults"]
            if not results or {r["EvalActionName"] for r in results} != set(actions):
                raise RuntimeError("Incomplete IAM simulation response")
            denied.extend(f"{sid}: {r['EvalActionName']} ({r['EvalDecision']})"
                          for r in results if r["EvalDecision"] != "allowed")
        if denied:
            print("\n".join(denied))
            raise RuntimeError("Required permission simulation failed")
    except (subprocess.CalledProcessError, KeyError, RuntimeError) as error:
        raise SystemExit(message) from error
    print(f"CI permission preflight passed for template {version}")


if __name__ == "__main__":
    main()
