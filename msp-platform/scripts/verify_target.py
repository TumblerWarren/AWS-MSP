"""Trusted entry point for central onboarding verification (never executed from a target checkout)."""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from central_runner import (
    _init_and_check_state,
    check_approved_role,
    copy_config,
    parse_target,
    plan_session_policy,
    require,
    run_tf_docker,
)


def inputs():
    target = parse_target(os.environ["MSP_TARGET"], require_revision=True)
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,96}", os.environ["MSP_VERIFICATION_ID"]), "Invalid verification ID")
    check_approved_role(target["plan_role_arn"], kind="plan")
    return target


def verify(target, projection, result_dir):
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match the approved account")
    args_file = projection.parent / "region-vars.json"
    var_args = [f"-var-file={name}" for name in target["var_files"]]
    var_args.extend(f"-var={v}={target['region']}" for v in json.loads(args_file.read_text()))

    def tf(*args):
        return run_tf_docker(projection, target, *args).stdout

    lineage, _ = _init_and_check_state(projection, target)
    state = json.loads(tf("state", "pull"))
    require(isinstance(lineage, str) and re.fullmatch(r"[a-zA-Z0-9-]+", lineage)
            and any(x.get("mode") == "managed" and x.get("instances") for x in state.get("resources", [])),
            "Expected existing managed resources in target state")
    tf("plan", "-input=false", "-lock=false", "-no-color", *var_args, "-out=.msp-verify.tfplan")
    planned = json.loads(tf("show", "-json", ".msp-verify.tfplan"))
    actions = [x["change"]["actions"] for x in planned.get("resource_changes", []) if x.get("mode") == "managed"]
    require(any(a != ["create"] for a in actions), "Plan contains no existing managed resource; review the target identity")
    raw_target = json.loads(os.environ["MSP_TARGET"])
    result_dir.mkdir(parents=True, exist_ok=True)
    (result_dir / "verification.json").write_text(json.dumps({
        "target": raw_target,
        "verification_id": os.environ["MSP_VERIFICATION_ID"],
        "actual_account_id": account,
        "state_lineage": lineage,
    }))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["inputs", "prepare", "verify"])
    args = parser.parse_args()
    target = inputs()
    projection = Path(os.environ["RUNNER_TEMP"]) / "msp-projection"
    if args.phase == "inputs":
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
            for key in ("repo", "revision", "region", "account_id", "plan_role_arn"):
                print(f"{key}={target[key]}", file=stream)
            print("policy=" + json.dumps(plan_session_policy(target), separators=(",", ":")), file=stream)
    elif args.phase == "prepare":
        source = Path("candidate").resolve()
        require(subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip() == target["revision"],
                "Target checkout revision mismatch")
        region_vars = copy_config(source, projection, target)
        (projection.parent / "region-vars.json").write_text(json.dumps(region_vars))
    else:
        verify(target, projection, Path(os.environ["RUNNER_TEMP"]) / "msp-verification-result")


if __name__ == "__main__":
    main()
