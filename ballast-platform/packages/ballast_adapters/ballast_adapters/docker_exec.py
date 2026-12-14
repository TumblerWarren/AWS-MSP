"""Hardened Docker container execution helper shared across engine adapters."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .account_setup import role_setup_error

_DEFAULT_TF_TIMEOUT_SECONDS = 1800


def tf_timeout_seconds() -> float:
    raw = os.environ.get("BALLAST_TF_TIMEOUT_SECONDS", "").strip()
    if not raw:
        return _DEFAULT_TF_TIMEOUT_SECONDS
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid BALLAST_TF_TIMEOUT_SECONDS: {raw!r}") from exc
    if val <= 0:
        raise ValueError(f"BALLAST_TF_TIMEOUT_SECONDS must be positive: {raw!r}")
    return val


def run_container(
    image: str,
    workdir: str,
    projection: Path,
    *args: str,
    env_vars: dict[str, str] | None = None,
    secret_env_vars: dict[str, str] | None = None,
    pass_aws_creds: bool = True,
    aws_region: str | None = None,
    timeout_seconds: float | None = None,
    check: bool = True,
    network_none: bool = False,
    error_prefix: str = "Terraform",
    entrypoint: str | None = None,
    state_access: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run an engine CLI command inside a hardened, read-only-rootfs Docker container."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "--log-driver=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp",
    ]
    if network_none:
        cmd.append("--network=none")
    elif "-minimal" in image and Path("/etc/ssl/certs/ca-certificates.crt").is_file():
        # Minimal OpenTofu images are FROM scratch and omit /etc/ssl/certs.
        cmd.extend([
            "-v",
            "/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro",
            "-e",
            "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
        ])
    if entrypoint:
        # Additive hook for Phase 7: the Terragrunt image is pinned by digest and invoked with an explicit entrypoint.
        cmd.extend(["--entrypoint", entrypoint])
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"])
    cmd.extend([
        "-v",
        f"{projection.resolve()}:/source",
        "-w",
        workdir,
    ])
    if pass_aws_creds:
        aws_keys = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
        supplied = set(aws_keys).intersection(secret_env_vars or {})
        if supplied and supplied != set(aws_keys):
            raise ValueError("Container AWS credentials must be a complete temporary session.")
        if not supplied:
            for key in aws_keys:
                cmd.extend(["-e", key])
        if aws_region:
            cmd.extend(["-e", f"AWS_REGION={aws_region}"])
    cmd.extend(["-e", "AWS_EC2_METADATA_DISABLED=true"])
    for k, v in (env_vars or {}).items():
        cmd.extend(["-e", f"{k}={v}"])

    proc_env: dict[str, str] | None = None
    if secret_env_vars:
        proc_env = dict(os.environ)
        for k, v in secret_env_vars.items():
            # Pass only the env key on argv so secret values never appear in process arguments.
            cmd.extend(["-e", k])
            proc_env[k] = v

    cmd.extend([image, *args])

    timeout_s = timeout_seconds if timeout_seconds is not None else tf_timeout_seconds()
    action_label = args[0] if args else "command"
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=timeout_s, env=proc_env)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{error_prefix} {action_label} timed out after {timeout_s}s") from exc
    if check and state_access and res.returncode != 0 and b"accessdenied" in res.stderr.lower().replace(b" ", b""):
        error = res.stderr.lower()
        role_failure = b"assumerole" in error or b"assume role" in error or b"cannot assume" in error
        backend_command = action_label in ("init", "state", "workspace")
        if role_failure and state_access.get("account") and (backend_command or
                state_access.get("role") and state_access["role"].lower().encode() in error):
            role = "ballast-state-reader"
            raise RuntimeError(f"Account {state_access['account']} has no {role} role Ballast can assume. Deploy the Ballast StackSet to the state account.")
        if backend_command or b"s3" in error or b"kms" in error:
            raise RuntimeError(f"Access denied to state s3://{state_access['bucket']}/{state_access['key']}. A bucket or key policy may deny the role.")
    if res.returncode != 0:
        diagnostics = (res.stderr or b"").decode("utf-8", errors="replace")
        if "AccessDenied" in diagnostics and re.search(r"sts:AssumeRole|STS: AssumeRole|operation: AssumeRole", diagnostics, re.I):
            for arn in re.findall(r"arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+", diagnostics):
                guidance = role_setup_error("AccessDenied", arn, aws_region or "us-east-1")
                if guidance and check:
                    raise RuntimeError(guidance)
    if secret_env_vars and res.returncode != 0:
        # Diagnostics can contain escaped, transformed, or split secret values.
        res.stderr = b"Container diagnostics omitted for a credential-bearing command."
    if check and res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"{error_prefix} {action_label} failed: {err[:1500]}")
    return res
