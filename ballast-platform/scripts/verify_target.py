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
    _SCRIPTS_DIR.parent / "packages" / "ballast_policy",
    _SCRIPTS_DIR.parent / "packages" / "ballast_adapters",
)
for _p in (str(_SCRIPTS_DIR), *(str(d) for d in _CANDIDATE_PACKAGE_DIRS if d.is_dir())):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from central_runner import (  # noqa: E402
    _plan_policy,
    _resolve_engine,
    check_approved_role,
    require,
    run_tf_docker,
)
from ballast_adapters import ExecutionContext, RevisionSpec, get_adapter  # noqa: E402


class VerificationError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def inputs():
    target = json.loads(os.environ["BALLAST_TARGET"])
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,96}", os.environ["BALLAST_VERIFICATION_ID"]), "Invalid verification ID")
    require(re.fullmatch(r"[a-f0-9]{40}", target.get("revision", "")), "Invalid target revision")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = adapter.validate_binding({**target, "engine": engine, "runner": "central"})
    try:
        check_approved_role(unit.plan_role_arn, kind="plan")
    except ValueError as exc:
        raise VerificationError("plan_role") from exc
    return adapter, unit


def run_verification_command(projection, target, command, *args, **kwargs):
    try:
        return run_tf_docker(projection, target, command, *args, **kwargs)
    except (RuntimeError, subprocess.SubprocessError) as exc:
        code = {"init": "backend_init", "workspace": "workspace", "state": "state_read"}.get(command, "plan")
        if command == "init" and "-backend=false" in args:
            code = "dependencies"
        raise VerificationError(code) from exc


def verify(adapter, unit, projection, result_dir):
    try:
        account = subprocess.check_output(
            ["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True,
        ).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise VerificationError("aws_identity") from exc
    if account != unit.identity.account_id:
        raise VerificationError("aws_identity")
    args_file = projection.parent / "region-vars.json"
    region_vars = json.loads(args_file.read_text()) if args_file.is_file() else []
    ctx = ExecutionContext(
        repo_dir=Path("candidate").resolve() if Path("candidate").exists() else projection.parent,
        work_dir=projection.parent,
        out_dir=result_dir,
        aws_credentials_active=True,
        metadata={
            "projection": str(projection),
            "region_vars": region_vars,
            **({"tf_runner": run_verification_command} if unit.identity.engine == "terraform" else {}),
        },
    )
    prepared = projection.parent / "adapter-preparation.json"
    if unit.identity.engine not in {"terraform", "opentofu"} and prepared.is_file():
        ctx.metadata.update(json.loads(prepared.read_text()))
    if unit.identity.engine == "pulumi":
        from central_runner import _pulumi_runtime

        ctx.metadata.update(_pulumi_runtime(adapter, unit, json.loads(os.environ["BALLAST_TARGET"])))
    snap = adapter.verify_onboarding(unit, ctx)
    raw_target = json.loads(os.environ["BALLAST_TARGET"])
    result_dir.mkdir(parents=True, exist_ok=True)
    receipt_payload = {
        "target": raw_target,
        "verification_id": os.environ["BALLAST_VERIFICATION_ID"],
        "actual_account_id": account,
        "state_lineage": snap.lineage,
    }
    pinned = projection.parent / "managed-lockfile.json"
    if pinned.is_file():
        # Created by the credential-free prepare step for a root with no committed lockfile.
        receipt_payload["managed_lockfile"] = json.loads(pinned.read_text(encoding="utf-8"))
    if snap.state_digest is not None:
        receipt_payload["state_digest"] = snap.state_digest
    (result_dir / "verification.json").write_text(json.dumps(receipt_payload))


def _write_failure(result_dir: Path, code: str, exc: Exception | None = None):
    result_dir.mkdir(parents=True, exist_ok=True)
    with (result_dir / "failure.json").open("w", encoding="utf-8") as stream:
        failure = {"verification_id": os.environ["BALLAST_VERIFICATION_ID"], "code": code}
        # Publish only a validated role ARN and fixed AWS code, never arbitrary runner output.
        seen = set()
        while exc is not None and id(exc) not in seen:
            seen.add(id(exc))
            text = str(exc)
            match = re.search(r"Account (\d{12}) has no ([A-Za-z0-9+=,.@_-]+) role Ballast can assume", text)
            aws_code = re.search(r"\((AccessDenied(?:Exception)?)\)", text)
            if match and aws_code:
                failure.update(aws_error_code=aws_code[1], role_arn=f"arn:aws:iam::{match[1]}:role/{match[2]}")
                break
            exc = exc.__cause__ or exc.__context__
        json.dump(failure, stream)


def _failure_code(phase: str, exc: Exception) -> str:
    if isinstance(exc, VerificationError):
        return exc.code
    reason = str(exc)
    for prefix, code in (
        ("Registered backend", "backend_mismatch"),
        ("Expected one S3 backend", "backend_mismatch"),
        ("Expected existing managed resources", "empty_state"),
        ("Terraform state metadata", "state_metadata"),
        ("Wrong Terraform workspace", "workspace"),
        ("Plan contains no existing managed resource", "target_identity"),
        ("Target checkout revision mismatch", "revision"),
        ("Unsupported provider binary in lockfile", "lockfile"),
        ("Pinned providers no longer satisfy", "pin_stale"),
        ("Provider pinning failed", "dependencies"),
        ("Provisioner requires review", "provisioner"),
        ("Missing referenced file", "referenced_file"),
    ):
        if reason.startswith(prefix):
            return code
    return {"inputs": "binding", "prepare": "prepare", "verify": "plan"}[phase]


def _run(phase: str, work_dir: Path, result_dir: Path):
    adapter, unit = inputs()
    projection = work_dir / "ballast-projection"
    if phase == "inputs":
        fields = {
            "repo": unit.identity.repo, "revision": unit.revision,
            "region": unit.identity.region, "account_id": unit.identity.account_id,
            "plan_role_arn": unit.plan_role_arn,
        }
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            for key, value in fields.items():
                print(f"{key}={value}", file=stream)
            print("policy=" + _plan_policy(adapter, unit, "verify"), file=stream)
    elif phase == "prepare":
        source = Path("candidate").resolve()
        require(
            subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip() == unit.revision,
            "Target checkout revision mismatch",
        )
        ctx = ExecutionContext(
            repo_dir=source, work_dir=work_dir, out_dir=work_dir, aws_credentials_active=False,
            metadata={"pin_managed_lock": True} if unit.identity.engine in {"terraform", "opentofu"} else {},
        )
        prep = adapter.prepare(unit, RevisionSpec(commit_sha=unit.revision, mode="update"), ctx)
        if unit.identity.engine not in {"terraform", "opentofu"}:
            (work_dir / "adapter-preparation.json").write_text(json.dumps(prep, default=str))
            return
        proj_path = Path(prep["projection"])
        if proj_path != projection:
            if projection.exists():
                import shutil
                shutil.rmtree(projection)
            proj_path.rename(projection)
        (work_dir / "region-vars.json").write_text(json.dumps(prep.get("region_vars") or []))
        managed_lock = work_dir / "managed-lockfile.json"
        managed_lock.unlink(missing_ok=True)
        if prep.get("managed_lockfile"):
            managed_lock.write_text(json.dumps(prep["managed_lockfile"]), encoding="utf-8")
    else:
        verify(adapter, unit, projection, result_dir)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["inputs", "prepare", "verify", "record-workflow-failure"])
    phase = parser.parse_args().phase
    work_dir = Path(os.environ["RUNNER_TEMP"])
    result_dir = work_dir / "ballast-verification-result"
    if phase == "record-workflow-failure":
        if not (result_dir / "failure.json").exists():
            code = next(
                (code for step, code in (("CHECKOUT", "checkout"), ("AWS_AUTH", "aws_auth"))
                 if os.environ.get(f"BALLAST_{step}_OUTCOME") == "failure"),
                "workflow",
            )
            _write_failure(result_dir, code)
        return
    try:
        _run(phase, work_dir, result_dir)
    except Exception as exc:
        _write_failure(result_dir, _failure_code(phase, exc), exc)
        raise


if __name__ == "__main__":
    main()
