"""Runner-only AWS and dependency credentials. Values remain in process memory."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

from ballast_policy.coverage import approved_module_sources
from .account_setup import role_setup_error
from .session_policy import secret_entries, secret_resource_arn


def module_fetch_env() -> dict[str, str]:
    patterns = approved_module_sources() or ()
    env = {"GIT_TERMINAL_PROMPT": "0"}
    git_config = {"protocol.file.allow": "never", "http.followRedirects": "false"}

    registry_tokens = json.loads(os.environ.get("BALLAST_MODULE_REGISTRY_TOKENS") or "{}")
    git_tokens = json.loads(os.environ.get("BALLAST_MODULE_GIT_TOKENS") or "{}")
    if not isinstance(registry_tokens, dict) or not isinstance(git_tokens, dict):
        raise ValueError("Module fetch tokens must be JSON mappings")
    for host, token in registry_tokens.items():
        if (not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", host)
                or not any(pattern.split("/")[0] == host for pattern in patterns)
                or not isinstance(token, str) or not token or any(ord(c) < 33 for c in token)):
            raise ValueError("Registry fetch token host must appear in BALLAST_APPROVED_MODULE_SOURCES")
        env["TF_TOKEN_" + host.replace("-", "__").replace(".", "_")] = token
    for scope, token in git_tokens.items():
        if (not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}/[A-Za-z0-9_.-]+", scope)
                or not any(pattern == scope or pattern.startswith(scope + "/") for pattern in patterns)
                or not isinstance(token, str) or not token or any(ord(c) < 33 for c in token)):
            raise ValueError("Git fetch token host/org must appear in BALLAST_APPROVED_MODULE_SOURCES")
        encoded = base64.b64encode(("x-access-token:" + token).encode()).decode()
        git_config[f"http.https://{scope}/.extraHeader"] = "Authorization: Basic " + encoded
    env["GIT_CONFIG_COUNT"] = str(len(git_config))
    for i, (key, value) in enumerate(git_config.items()):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    return env


def _aws_json(*args: str, env: dict[str, str], document: dict[str, Any] | None = None) -> Any:
    # Supply protected JSON parameters in a private 0600 file rather than on argv or
    # /dev/stdin (which AWS CLI v2 cannot reliably consume from a subprocess pipe).
    # Never put an OIDC token on argv or include command output in an exception.
    argv = ["aws", *args, "--output", "json", "--no-cli-pager"]
    code = "no response"
    try:
        with tempfile.TemporaryDirectory(prefix="ballast-aws-") as tmpdir:
            if document is not None:
                os.chmod(tmpdir, 0o700)
                doc_path = Path(tmpdir) / "input.json"
                fd = os.open(doc_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(document, handle)
                argv.extend(["--cli-input-json", "file://" + str(doc_path)])
            result = subprocess.run(argv, env=env, capture_output=True, timeout=60, check=False)
        if result.returncode == 0:
            return json.loads(result.stdout)
        # Only the AWS error code is surfaced (for example AccessDenied); never the message or other output.
        match = re.search(rb"An error occurred \(([A-Za-z0-9]+)\)", result.stderr or b"")
        code = match.group(1).decode() if match else f"exit {result.returncode}"
    except subprocess.TimeoutExpired:
        code = "timeout"
    except (OSError, ValueError):
        code = "client error"
    if args[:2] == ("sts", "assume-role"):
        arn = str((document or {}).get("RoleArn") or "")
        if "--role-arn" in args:
            arn = args[args.index("--role-arn") + 1]
        region = args[args.index("--region") + 1] if "--region" in args else env.get("AWS_REGION", "us-east-1")
        guidance = role_setup_error(code, arn, region, env.get("BALLAST_ROLE_PREFIX", "ballast-"))
        if guidance:
            raise ValueError(guidance)
    raise ValueError(f"Runner AWS operation failed ({args[0]} {args[1]}: {code})")


def _ambient_plan_session(target: dict[str, Any]) -> dict[str, str] | None:
    """Reuse the plan-role session the workflow already assumed (configure-aws-credentials).

    The workflow obtains that session with the same plan role and an inline session policy, so a second web-identity
    exchange adds nothing under the repository trust model. Only an exact match on the plan role is reused.
    """
    keys = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
    if not all(os.environ.get(key) for key in keys):
        return None
    role_name = str(target.get("plan_role_arn") or "").rsplit("/", 1)[-1]
    account = str(target.get("account_id") or "")
    try:
        identity = _aws_json("sts", "get-caller-identity", "--region", target["region"], env=dict(os.environ))
    except ValueError:
        return None
    arn = str(identity.get("Arn") or "")
    match = re.fullmatch(r"arn:aws[a-z-]*:sts::(\d{12}):assumed-role/([^/]+)/[^/]+", arn)
    if not match or match.group(1) != account or match.group(2) != role_name:
        return None
    return {key: os.environ[key] for key in keys}


def assume_plan_session(target: dict[str, Any], policy: dict[str, Any] | None) -> dict[str, str]:
    use_ambient = policy is None or os.environ.get("BALLAST_SCOPED_SESSIONS") != "1"
    ambient = _ambient_plan_session(target) if use_ambient else None
    if ambient is not None:
        return ambient
    hub_role = os.environ.get("BALLAST_HUB_PLAN_ROLE_ARN", "")
    role = target["plan_role_arn"]
    if hub_role and role != hub_role and role.rsplit("/", 1)[-1].endswith("member-plan"):
        # Member roles trust the hub IAM role, never GitHub's OIDC provider. This
        # also covers secondary provider sessions and restore preflight sessions.
        hub = assume_plan_session({**target, "account_id": hub_role.split(":")[4],
                                   "plan_role_arn": hub_role}, None)
        credentials = _aws_json(
            "sts", "assume-role", "--region", target["region"], env={**os.environ, **hub},
            document={"RoleArn": role, "RoleSessionName": "ballast-member-" + os.environ.get("GITHUB_RUN_ID", "runner"),
                      **({"Policy": json.dumps(policy, separators=(",", ":"))} if policy is not None else {})},
        )["Credentials"]
        return {f"AWS_{name}": credentials[field] for name, field in [
            ("ACCESS_KEY_ID", "AccessKeyId"), ("SECRET_ACCESS_KEY", "SecretAccessKey"),
            ("SESSION_TOKEN", "SessionToken"),
        ]}
    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not token:
        raise ValueError("Scoped plan sessions require GitHub Actions OIDC")
    separator = "&" if "?" in url else "?"
    try:
        request = Request(url + separator + "audience=sts.amazonaws.com", headers={"Authorization": "Bearer " + token})
        with urlopen(request, timeout=20) as stream:
            oidc = json.load(stream)["value"]
    except (OSError, ValueError, KeyError):
        raise ValueError("Could not obtain GitHub Actions OIDC token") from None
    credentials = _aws_json(
        "sts", "assume-role-with-web-identity", "--region", target["region"],
        env={key: value for key, value in os.environ.items() if key != "ACTIONS_ID_TOKEN_REQUEST_TOKEN"},
        document={
            "RoleArn": target["plan_role_arn"],
            "RoleSessionName": "ballast-hcl-" + os.environ.get("GITHUB_RUN_ID", "runner"),
            "WebIdentityToken": oidc,
            **({"Policy": json.dumps(policy, separators=(",", ":"))} if policy is not None else {}),
        },
    )["Credentials"]
    return {f"AWS_{name}": credentials[field] for name, field in [
        ("ACCESS_KEY_ID", "AccessKeyId"), ("SECRET_ACCESS_KEY", "SecretAccessKey"),
        ("SESSION_TOKEN", "SessionToken"),
    ]}


def fetch_secret_env(target: dict[str, Any], policy: dict[str, Any] | None) -> tuple[dict[str, str], dict[str, Any]]:
    entries = secret_entries(target)
    if not entries:
        return {}, {}
    env = {**os.environ, **assume_plan_session(target, policy)}
    result = {}
    versions = {}
    for item in entries:
        source, ref = item["source"], item["ref"]
        arn = secret_resource_arn(source, ref, target)
        if source == "ssm":
            parameter = _aws_json("ssm", "get-parameter", "--name", arn, "--with-decryption", "--region",
                                  target["region"], env=env)["Parameter"]
            value = parameter["Value"]
            version = [parameter["Version"], parameter["LastModifiedDate"]]
        else:
            secret = _aws_json("secretsmanager", "get-secret-value", "--secret-id", arn, "--region",
                               target["region"], env=env)
            value = secret.get("SecretString")
            version = secret["VersionId"]
        if not isinstance(value, str) or not value or "\x00" in value:
            raise ValueError("Bound secret must contain a non-empty text value")
        key = "TF_VAR_" + item["name"]
        if item["name"] == "TF_ENCRYPTION" and "encryption_passphrase_secret_ref" in target:
            key = "TF_ENCRYPTION"
        result[key] = value
        versions[key] = [arn, version]
    return result, versions
