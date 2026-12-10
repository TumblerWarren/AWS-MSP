"""Trusted entry point for central onboarding verification (never executed from a target checkout)."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
_CANDIDATE_PACKAGE_DIRS = (
    _SCRIPTS_DIR.parent / "packages" / "msp_policy",
    _SCRIPTS_DIR.parent / "packages" / "msp_adapters",
)
for _p in (str(_SCRIPTS_DIR), *(str(d) for d in _CANDIDATE_PACKAGE_DIRS if d.is_dir())):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from central_runner import (  # noqa: E402
    _resolve_engine,
    check_approved_role,
    parse_target,
    require,
    run_tf_docker,
    target_to_bound_unit,
)
from msp_adapters import ExecutionContext, RevisionSpec, get_adapter  # noqa: E402


def inputs():
    raw = json.loads(os.environ["MSP_TARGET"])
    raw["engine"] = _resolve_engine(raw)
    target = parse_target(raw, require_revision=True)
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,96}", os.environ["MSP_VERIFICATION_ID"]), "Invalid verification ID")
    check_approved_role(target["plan_role_arn"], kind="plan")
    return target


def verify(target, projection, result_dir):
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match the approved account")
    args_file = projection.parent / "region-vars.json"
    region_vars = json.loads(args_file.read_text()) if args_file.is_file() else []
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)
    ctx = ExecutionContext(
        repo_dir=Path("candidate").resolve() if Path("candidate").exists() else projection.parent,
        work_dir=projection.parent,
        out_dir=result_dir,
        aws_credentials_active=True,
        metadata={
            "projection": str(projection),
            "region_vars": region_vars,
            "tf_runner": run_tf_docker,
        },
    )
    snap = adapter.verify_onboarding(unit, ctx)
    raw_target = json.loads(os.environ["MSP_TARGET"])
    result_dir.mkdir(parents=True, exist_ok=True)
    receipt_payload = {
        "target": raw_target,
        "verification_id": os.environ["MSP_VERIFICATION_ID"],
        "actual_account_id": account,
        "state_lineage": snap.lineage,
    }
    if snap.state_digest is not None:
        receipt_payload["state_digest"] = snap.state_digest
    (result_dir / "verification.json").write_text(json.dumps(receipt_payload))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["inputs", "prepare", "verify"])
    args = parser.parse_args()
    target = inputs()
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)
    projection = Path(os.environ["RUNNER_TEMP"]) / "msp-projection"
    if args.phase == "inputs":
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
            for key in ("repo", "revision", "region", "account_id", "plan_role_arn"):
                print(f"{key}={target[key]}", file=stream)
            print("policy=" + json.dumps(adapter.session_policy(unit, "verify"), separators=(",", ":")), file=stream)
    elif args.phase == "prepare":
        source = Path("candidate").resolve()
        require(
            subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip() == target["revision"],
            "Target checkout revision mismatch",
        )
        ctx = ExecutionContext(
            repo_dir=source,
            work_dir=projection.parent,
            out_dir=projection.parent,
            aws_credentials_active=False,
        )
        prep = adapter.prepare(unit, RevisionSpec(commit_sha=target["revision"], mode="update"), ctx)
        proj_path = Path(prep["projection"])
        if proj_path != projection:
            if projection.exists():
                import shutil
                shutil.rmtree(projection)
            proj_path.rename(projection)
        (projection.parent / "region-vars.json").write_text(json.dumps(prep.get("region_vars") or []))
    else:
        verify(target, projection, Path(os.environ["RUNNER_TEMP"]) / "msp-verification-result")


if __name__ == "__main__":
    main()
