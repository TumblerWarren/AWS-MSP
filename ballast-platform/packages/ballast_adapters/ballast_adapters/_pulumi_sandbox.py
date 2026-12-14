"""Docker command construction and execution for Pulumi.

Two container shapes exist and they never share credentials:

* ``install_command``: dependency install from the committed lockfile. No AWS or Pulumi
  credentials, ``--ignore-scripts``, and only an internal network that reaches an
  allow-listed registry proxy (or ``--network=none`` with ``BALLAST_SANDBOX_OFFLINE_ONLY=true``).
* ``pulumi_command``: the Pulumi CLI, optionally executing the program. It receives only
  the credentials the caller names, a read-only source mount, and an internal network whose
  single exit is an egress proxy that allows AWS regional APIs, KMS and the state bucket.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence
from uuid import uuid4

IMAGE_RE = r"[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}"
_NETWORK_RE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
_PROXY_RE = r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9_-]+)*"
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
_AWS_PASS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
PLUGIN_MOUNT = "/tmp/pulumi-home/plugins"
LIMITS = ("--cpus=2", "--pids-limit=256")


def _check(value: str | None, pattern: str, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.ASCII):
        raise ValueError(f"Invalid or missing {label}")
    return value


def offline_only(env: Mapping[str, str] | None = None) -> bool:
    return (env if env is not None else os.environ).get("BALLAST_SANDBOX_OFFLINE_ONLY", "").lower() == "true"


def network_is_internal(name: str) -> bool:
    out = subprocess.check_output(["docker", "network", "inspect", "--format", "{{.Internal}}", name],
                                  text=True, timeout=15)
    return out.strip() == "true"


def image(env: Mapping[str, str] | None = None) -> str:
    return _check((env if env is not None else os.environ).get("BALLAST_PULUMI_IMAGE"), IMAGE_RE,
                  "BALLAST_PULUMI_IMAGE (a digest-pinned image reference)")


def install_settings(env: Mapping[str, str] | None = None, inspect=None) -> tuple[str, str, list[str]]:
    """Return (docker network, registry URL, npm cache arguments) for the credential-free install."""
    env = env if env is not None else os.environ
    if offline_only(env):
        return "none", "https://registry.npmjs.org", ["/opt/ballast/npm-cache", "--offline"]
    network = _check(env.get("BALLAST_PULUMI_REGISTRY_NETWORK"), _NETWORK_RE, "BALLAST_PULUMI_REGISTRY_NETWORK")
    proxy = _check((env.get("BALLAST_PULUMI_REGISTRY_PROXY") or "").rstrip("/"), _PROXY_RE,
                   "BALLAST_PULUMI_REGISTRY_PROXY (an allow-listed npm registry proxy)")
    if not (inspect or network_is_internal)(network):
        raise ValueError("Pulumi dependency installs require an internal Docker network connected only to the registry proxy")
    return network, proxy, ["/tmp/npm-cache"]


def egress_settings(env: Mapping[str, str] | None = None, inspect=None) -> tuple[str, str]:
    """Return the internal network and proxy that credentialed Pulumi containers must use."""
    env = env if env is not None else os.environ
    network = _check(env.get("BALLAST_PULUMI_EGRESS_NETWORK"), _NETWORK_RE, "BALLAST_PULUMI_EGRESS_NETWORK")
    proxy = _check((env.get("BALLAST_PULUMI_EGRESS_PROXY") or "").rstrip("/"), _PROXY_RE, "BALLAST_PULUMI_EGRESS_PROXY")
    if not (inspect or network_is_internal)(network):
        raise ValueError("Pulumi program execution requires an internal Docker network whose only exit is the egress proxy")
    return network, proxy


def plugin_dir(env: Mapping[str, str] | None = None) -> Path:
    raw = (env if env is not None else os.environ).get("BALLAST_PULUMI_PLUGIN_DIR")
    path = Path(raw) if raw else None
    if path is None or not path.is_absolute() or not path.is_dir():
        raise ValueError("Set BALLAST_PULUMI_PLUGIN_DIR to an absolute directory of pre-installed Pulumi provider plugins")
    return path


def egress_allowlist(region: str, state_bucket: str, state_region: str, kms_region: str | None) -> list[str]:
    hosts = {
        f"*.{region}.amazonaws.com", f"sts.{region}.amazonaws.com",
        f"s3.{state_region}.amazonaws.com", f"{state_bucket}.s3.{state_region}.amazonaws.com",
        "iam.amazonaws.com", "route53.amazonaws.com",
    }
    if kms_region:
        hosts.add(f"kms.{kms_region}.amazonaws.com")
    return sorted(hosts)


def _base(name: str, network: str, *, tmpfs_size: str, memory: str) -> list[str]:
    command = [
        "docker", "run", "--rm", "--pull=never", "--name", name, "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--read-only", "--log-driver=none", "--tmpfs", f"/tmp:rw,nosuid,nodev,size={tmpfs_size}",
        *LIMITS, f"--memory={memory}", f"--network={network}",
    ]
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        command.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
    return command


def _bind(source: Path, target: str, *, readonly: bool) -> list[str]:
    return ["--mount", f"type=bind,src={source.resolve()},dst={target}" + (",readonly" if readonly else "")]


def install_command(img: str, source: Path, cwd: str, network: str, proxy: str, cache: Sequence[str],
                    name: str | None = None) -> list[str]:
    """Credential-free ``npm ci --ignore-scripts``. The environment is rebuilt from scratch with ``env -i``."""
    name = name or f"ballast-pulumi-install-{uuid4().hex}"
    command = _base(name, network, tmpfs_size="512m", memory="2g")
    command.extend(["--entrypoint=/usr/bin/env", "--workdir", cwd, *_bind(source, "/source", readonly=False)])
    command.extend([
        img, "-i", "HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin", "CI=true",
        "npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", f"--registry={proxy}", "--cache", *cache,
    ])
    return command


def pulumi_command(
    img: str, source: Path, cwd: str, network: str, proxy: str, plugins: Path, args: Sequence[str], *,
    env: Mapping[str, str], pass_aws: bool, secret_names: Sequence[str] = (), out_dir: Path | None = None,
    out_writable: bool = False, allowlist: Sequence[str] = (), name: str | None = None,
) -> list[str]:
    """Hardened Pulumi CLI container. Secret values are passed by name so they never reach argv."""
    name = name or f"ballast-pulumi-{uuid4().hex}"
    command = _base(name, network, tmpfs_size="1g", memory="4g")
    home_opts = "rw,nosuid,nodev,size=256m"
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        home_opts += f",uid={os.getuid()},gid={os.getgid()}"
    command.extend(["--tmpfs", f"/tmp/pulumi-home:{home_opts}"])
    if cwd != "/source" and not cwd.startswith("/source/"):
        raise ValueError("Pulumi working directory must be inside /source")
    # The CLI saves stack configuration even for read-only refresh previews.
    # Keep the reviewed host projection immutable; writes live only in container tmpfs.
    command.extend(["--entrypoint=/bin/sh", "--workdir", "/tmp"])
    command.extend(_bind(source, "/source", readonly=True))
    command.extend(_bind(plugins, PLUGIN_MOUNT, readonly=True))
    if out_dir is not None:
        command.extend(_bind(out_dir, "/out", readonly=not out_writable))
    if allowlist:
        command.extend(["--label", "ballast.egress-allow=" + ",".join(allowlist)])
    if pass_aws:
        for key in _AWS_PASS:
            command.extend(["-e", key])
    fixed = {
        "AWS_EC2_METADATA_DISABLED": "true", "HOME": "/tmp", "PULUMI_HOME": "/tmp/pulumi-home",
        "USER": "pulumi", "LOGNAME": "pulumi",  # pulumi up records the user, and the container uid has no passwd entry
        "PULUMI_SKIP_UPDATE_CHECK": "true", "PULUMI_DISABLE_CI_DETECTION": "true",
        "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "NO_PROXY": "", **env,
    }
    for key, value in sorted(fixed.items()):
        aws_allowed = key in {"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_EC2_METADATA_DISABLED"}
        if not _ENV_NAME.fullmatch(key) or (key.startswith("AWS_") and not aws_allowed) or "\n" in value:
            raise ValueError(f"Refusing to pass environment variable {key}")
        command.extend(["-e", f"{key}={value}"])
    for key in secret_names:
        if not _ENV_NAME.fullmatch(key) or key.startswith("AWS_"):
            raise ValueError(f"Refusing to pass secret variable {key}")
        command.extend(["-e", key])
    command.extend([img, "-ec", 'mkdir -p /tmp/work; cp -a /source/. /tmp/work/; cd "$1"; shift; exec pulumi "$@"',
                    "ballast-pulumi", "/tmp/work" + cwd[len("/source"):], *args])
    return command


def docker_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """The minimum environment the docker CLI needs. Host credentials and tokens are not inherited."""
    env = env if env is not None else os.environ
    keep = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "SYSTEMROOT", "USERPROFILE")
    return {key: env[key] for key in keep if key in env}


def run(command: Sequence[str], *, timeout: float, env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess:
    name = command[command.index("--name") + 1] if "--name" in command else None
    try:
        return subprocess.run(list(command), capture_output=True, timeout=timeout, env=dict(env) if env else None)
    except subprocess.TimeoutExpired as exc:
        if name:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15, check=False)
        raise TimeoutError("Pulumi sandbox operation timed out") from exc
