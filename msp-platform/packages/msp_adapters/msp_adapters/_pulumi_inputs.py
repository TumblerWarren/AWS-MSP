"""Static inspection, binding validation and session policies for Pulumi (no cloud access, no code execution)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, urlsplit

from msp_policy.resource_types import to_canonical_type

from .session_policy import SERVICE_PREFIX_READ_ACTIONS

SUPPORTED_RUNTIME = "nodejs"
KNOWN_RUNTIMES = ("nodejs", "python", "go", "dotnet", "java", "yaml")
MIN_PULUMI = (3, 100, 0)
IGNORED = {".git", ".github", ".terraform", "node_modules", "cdk.out", ".aws-sam", ".venv", ".aws", ".ssh"}
STACK_FILE = re.compile(r"Pulumi\.([A-Za-z0-9_.-]+)\.ya?ml")
PULUMI_CLOUD_HOSTS = {"api.pulumi.com", "app.pulumi.com"}
# Stack configuration that would redirect or replace the credentials MSP supplies to the AWS provider.
BLOCKED_CONFIG = re.compile(
    r"aws:(accessKey|secretKey|token|profile|assumeRole.*|endpoints|shared(Config|Credentials)Files|"
    r"skipCredentialsValidation|insecure|httpProxy|httpsProxy|noProxy)$"
)
STS_POLICY_LIMIT = 2048
STATE_ONLY_STACK = "pulumi:pulumi:Stack"

# Services whose canonical namespace differs from the IAM action prefix.
_IAM_PREFIX = {
    "elasticloadbalancingv2": "elasticloadbalancing", "efs": "elasticfilesystem", "opensearchservice": "es",
    "msk": "kafka", "docdb": "rds", "neptune": "rds", "logs": "logs", "events": "events",
}
_READ_LOOKUP = {"elasticloadbalancingv2": "lb", "docdb": "docdb", "neptune": "neptune", "opensearchservice": "opensearch"}
_NEVER = {"kms:Decrypt", "kms:Encrypt", "s3:GetObject", "secretsmanager:GetSecretValue"}


def match(value, pattern, field):
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.ASCII):
        raise ValueError(f"Invalid Pulumi binding {field}")
    return value


def safe_path(value, *, directory=False):
    if directory and value == ".":
        return value
    match(value, r"[A-Za-z0-9_.@+/-]{1,512}", "path")
    if any(p in {"", ".", ".."} for p in value.split("/")):
        raise ValueError("Pulumi paths must be repository-relative")
    return value


def partition_for(region):
    for prefix, partition in (("cn-", "aws-cn"), ("us-gov-", "aws-us-gov")):
        if region.startswith(prefix):
            return partition
    return "aws"


def join(directory: str, name: str) -> str:
    return name if directory == "." else f"{directory}/{name}"


def parse_version(value) -> tuple[int, int, int]:
    match(value, r"3\.[0-9]{1,3}\.[0-9]{1,3}", "pulumi_version")
    parsed = tuple(int(part) for part in value.split("."))
    if parsed < MIN_PULUMI:
        raise ValueError("Invalid Pulumi binding pulumi_version: pin version 3.100.0 or newer")
    return parsed  # type: ignore[return-value]


def parse_backend(url, *, region=None):
    """Validate an ``s3://bucket[/prefix][?region=r]`` backend and return (bucket, prefix, canonical_url, region)."""
    if not isinstance(url, str):
        raise ValueError("Invalid Pulumi binding backend_url")
    parsed = urlsplit(url)
    if parsed.scheme != "s3":
        if parsed.hostname in PULUMI_CLOUD_HOSTS:
            raise ValueError("Invalid Pulumi binding backend_url: Pulumi Cloud is not supported yet. "
                             "Use an S3 backend (pulumi login s3://<bucket>/<prefix>).")
        raise ValueError("Invalid Pulumi binding backend_url: only s3:// backends are supported "
                         "(file://, azblob:// and gs:// are not)")
    bucket = match(parsed.netloc, r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", "backend_url bucket")
    prefix = parsed.path.strip("/")
    if prefix and (not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", prefix) or ".." in prefix.split("/")):
        raise ValueError("Invalid Pulumi binding backend_url prefix")
    query = parse_qs(parsed.query, keep_blank_values=True)
    if parsed.fragment or parsed.username or parsed.password or set(query) - {"region", "awssdk"}:
        raise ValueError("Invalid Pulumi binding backend_url: credentials, endpoints and profiles are not allowed")
    if query.get("awssdk", ["v2"]) != ["v2"] and query.get("awssdk"):
        raise ValueError("Invalid Pulumi binding backend_url awssdk option")
    chosen = (query.get("region") or [region])[0]
    if chosen is not None:
        match(chosen, r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", "backend_url region")
    canonical = f"s3://{bucket}" + (f"/{prefix}" if prefix else "") + (f"?region={chosen}" if chosen else "")
    return bucket, prefix, canonical, chosen


def parse_secrets(value, *, account, partition):
    """Return (kind, canonical provider, derivable key ARN or None)."""
    if value in {"passphrase", "default"}:
        return "passphrase", "passphrase", None
    parsed = urlsplit(value) if isinstance(value, str) else None
    if not parsed or parsed.scheme != "awskms":
        raise ValueError("Invalid Pulumi binding secrets_provider: use awskms://<key> or passphrase")
    reference = parsed.netloc + parsed.path
    query = parse_qs(parsed.query)
    if set(query) - {"region"} or parsed.fragment:
        raise ValueError("Invalid Pulumi binding secrets_provider options")
    arn = re.fullmatch(rf"arn:{partition}:kms:[a-z0-9-]+:{account}:(key|alias)/[A-Za-z0-9/_-]+", reference)
    plain = re.fullmatch(r"alias/[A-Za-z0-9/_-]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", reference)
    if not (arn or plain):
        raise ValueError("Invalid Pulumi binding secrets_provider key reference")
    region = (query.get("region") or [None])[0]
    if region is not None:
        match(region, r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", "secrets_provider region")
    canonical = "awskms://" + reference + (f"?region={region}" if region else "")
    return "awskms", canonical, reference if arn and arn.group(1) == "key" else None


def bound_secrets(cfg):
    """Return (kind, key ARN or None) for an already validated engine_config."""
    return ("passphrase", None) if cfg["secrets_provider"] == "passphrase" else ("awskms", cfg["kms_key_arn"])


def kms_region(cfg) -> str | None:
    arn = cfg.get("kms_key_arn")
    return arn.split(":")[3] if arn else None


def state_prefix(cfg) -> tuple[str, str]:
    bucket, prefix, _, _ = parse_backend(cfg["backend_url"])
    return bucket, (prefix + "/" if prefix else "") + ".pulumi"


def lock_entries(lock, warnings=None):
    entries = lock.get("packages")
    if lock.get("lockfileVersion") not in {2, 3} or not isinstance(entries, dict) or "" not in entries:
        raise ValueError("Pulumi requires a committed npm v2 or v3 package-lock.json")
    for path, entry in entries.items():
        if not path:
            continue
        if not isinstance(entry, dict):
            raise ValueError("Invalid Pulumi npm lockfile entry")
        if warnings is not None and (entry.get("link") or entry.get("inBundle") or entry.get("hasInstallScript")):
            warnings.append("The npm lockfile includes linked or bundled dependencies, or dependencies with install scripts.")
        if entry.get("link") or entry.get("inBundle"):
            continue
        parsed = urlsplit(entry.get("resolved") if isinstance(entry.get("resolved"), str) else "")
        if (parsed.scheme != "https" or parsed.netloc != "registry.npmjs.org" or parsed.query or parsed.fragment or
                not re.fullmatch(r"/[A-Za-z0-9@_.%/-]+\.tgz", parsed.path) or
                any(p in {".", ".."} for p in parsed.path.split("/"))):
            if warnings is not None:
                warnings.append("Some dependencies are outside the registry proxy's npm registry mapping.")
            continue
        if not re.fullmatch(r"sha512-[A-Za-z0-9+/]+={0,2}", str(entry.get("integrity", ""))):
            raise ValueError("Pulumi npm dependencies require SHA-512 integrity pins")
        yield entry, parsed.path


def load_yaml(text: str) -> dict:
    import yaml

    class Loader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise ValueError("YAML aliases are unsupported in Pulumi files")
            return super().compose_node(parent, index)

    try:
        document = yaml.load(text, Loader=Loader) or {}
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError("Invalid Pulumi YAML") from exc
    if not isinstance(document, dict):
        raise ValueError("Expected a Pulumi YAML mapping")
    return document


def read_text(root: Path, relative: str, limit: int = 524_288) -> str:
    path = root
    for part in safe_path(relative).split("/"):
        path /= part
        if path.is_symlink():
            raise ValueError("Symlinks are prohibited in Pulumi inputs")
    if not path.is_file():
        raise ValueError(f"Pulumi input missing: {relative}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Pulumi input exceeds size limit: {relative}")
    return data.decode("utf-8-sig")


ADVISORY_ISSUES = {"PULUMI_NPMRC", "PULUMI_STACK_CONFIG", "PULUMI_DEPENDENCY_SOURCES"}


def inspect_project(read, files, cfg) -> list[tuple[str, str]]:
    """Return (rule id, message) issues for the project and stack files. ``read`` is bound to the repo root."""
    issues: list[tuple[str, str]] = []
    root = cfg["project_path"]
    project_file = next((join(root, n) for n in ("Pulumi.yaml", "Pulumi.yml") if join(root, n) in files), None)
    if project_file is None:
        return [("PULUMI_PROJECT", "Pulumi.yaml is missing for this project.")]
    try:
        project = load_yaml(read(project_file))
    except ValueError as exc:
        return [("PULUMI_PROJECT", str(exc))]
    runtime = project.get("runtime")
    options = runtime.get("options", {}) if isinstance(runtime, dict) else {}
    runtime_name = runtime.get("name") if isinstance(runtime, dict) else runtime
    if cfg.get("project_name") and project.get("name") != cfg["project_name"]:
        issues.append(("PULUMI_PROJECT", "Pulumi.yaml project name differs from the approved binding."))
    if runtime_name != SUPPORTED_RUNTIME or (cfg.get("runtime") and cfg["runtime"] != runtime_name):
        issues.append(("PULUMI_RUNTIME_SUPPORTED",
                       f"Pulumi runtime {runtime_name!r} is not supported. Only {SUPPORTED_RUNTIME} projects can be previewed."))
    if isinstance(options, dict) and options.get("packagemanager") not in (None, "npm"):
        issues.append(("PULUMI_RUNTIME_SUPPORTED", "Only the npm package manager is supported."))
    backend = project.get("backend")
    declared = backend.get("url") if isinstance(backend, dict) else None
    bound = cfg.get("backend_url")
    if declared and bound:
        try:
            if parse_backend(declared)[:2] != parse_backend(bound)[:2]:
                issues.append(("PULUMI_BACKEND_SUPPORTED", "Pulumi.yaml backend differs from the approved binding."))
        except ValueError as exc:
            issues.append(("PULUMI_BACKEND_SUPPORTED", str(exc)))
    elif declared:
        try:
            parse_backend(declared)
        except ValueError as exc:
            issues.append(("PULUMI_BACKEND_SUPPORTED", str(exc)))
    if join(root, ".npmrc") in files:
        issues.append(("PULUMI_NPMRC", ".npmrc may affect package installation."))
    lock_path = join(root, "package-lock.json")
    if runtime_name == SUPPORTED_RUNTIME:
        if lock_path not in files:
            issues.append(("PULUMI_LOCKFILE_PRESENT", "Commit package-lock.json so dependencies install deterministically."))
        else:
            try:
                lock = json.loads(read(lock_path))
                dependency_warnings = []
                list(lock_entries(lock, dependency_warnings))
                package = json.loads(read(join(root, "package.json")))
                if "workspaces" in package:
                    dependency_warnings.append("The Pulumi project uses npm workspaces.")
                issues.extend(("PULUMI_DEPENDENCY_SOURCES", notice) for notice in dict.fromkeys(dependency_warnings))
            except (ValueError, TypeError) as exc:
                issues.append(("PULUMI_LOCKFILE_PRESENT", str(exc)))
    stack = cfg.get("stack_name")
    stack_file = next((join(root, n) for n in (f"Pulumi.{stack}.yaml", f"Pulumi.{stack}.yml") if join(root, n) in files), None)
    if stack and stack_file:
        try:
            document = load_yaml(read(stack_file))
        except ValueError as exc:
            return issues + [("PULUMI_STACK_CONFIG", str(exc))]
        provider = document.get("secretsprovider")
        wanted = cfg.get("secrets_provider")
        if isinstance(provider, str) and wanted and provider.partition("?")[0] != wanted.partition("?")[0] and not (
                wanted == "passphrase" and provider in {"passphrase", "default"}):
            issues.append(("PULUMI_SECRETS_PROVIDER", "Pulumi stack secrets provider differs from the approved binding."))
        config = document.get("config")
        for key in (config if isinstance(config, dict) else {}):
            if BLOCKED_CONFIG.fullmatch(str(key)):
                issues.append(("PULUMI_STACK_CONFIG", f"Stack config {key} overrides AWS credential or endpoint configuration."))
    return list(dict.fromkeys(issues))


_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"]+)['"]""")
_DYNAMIC = re.compile(r"""\b(?:require|import)\s*\(\s*[^'"\s)]""")
_EXTENSIONS = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", "/index.ts", "/index.js")


def program_closure(read, files, root: str):
    """Static relative-import closure of a Node program. Returns (files, dynamic import locations)."""
    entries = []
    try:
        package = json.loads(read(join(root, "package.json")))
        if isinstance(package.get("main"), str):
            entries.append(join(root, package["main"]))
    except (ValueError, TypeError):
        pass
    entries += [join(root, "index.ts"), join(root, "index.js")]
    queue = [e for e in entries if e in files]
    closure: set[str] = set()
    dynamic: list[str] = []
    while queue:
        current = queue.pop()
        if current in closure:
            continue
        closure.add(current)
        if not current.endswith((".ts", ".tsx", ".js", ".mjs", ".cjs")):
            continue
        try:
            source = read(current)
        except ValueError:
            continue
        if _DYNAMIC.search(source):
            dynamic.append(current)
        for spec in _IMPORT.findall(source):
            if not spec.startswith("."):
                continue
            base = str(PurePosixPath(current).parent / spec)
            target = os.path.normpath(base).replace("\\", "/")
            for candidate in (target, *(target + ext for ext in _EXTENSIONS)):
                if candidate in files:
                    queue.append(candidate)
                    break
    return closure, dynamic


def _canonical_of(token: str) -> str:
    return token if token.startswith("AWS::") else to_canonical_type(token, "pulumi")


def read_actions(types) -> list[str]:
    """Exact read-only actions for the given Pulumi tokens or canonical types. Secret values are never readable."""
    from ._cfn_inputs import READ_ACTIONS

    actions: set[str] = set()
    for token in types:
        canonical = _canonical_of(token)
        parts = canonical.split("::")
        if len(parts) != 3 or parts[0] != "AWS":
            continue
        found = READ_ACTIONS.get(canonical)
        if found is None:
            service = parts[1].lower()
            found = SERVICE_PREFIX_READ_ACTIONS.get(_READ_LOOKUP.get(service, service), ((), False))[0]
        actions.update(a for a in found if a not in _NEVER)
    return sorted(actions)


def write_services(types) -> list[str]:
    services = set()
    for token in types:
        parts = _canonical_of(token).split("::")
        if len(parts) == 3 and parts[0] == "AWS":
            services.add(_IAM_PREFIX.get(parts[1].lower(), parts[1].lower()))
    return sorted(f"{service}:*" for service in services)


def _cap(policy):
    size = len(json.dumps(policy, separators=(",", ":")))
    if size > STS_POLICY_LIMIT:
        raise ValueError(f"Pulumi session policy is {size} characters (limit {STS_POLICY_LIMIT}). "
                         "Reduce resource_types or split the stack.")
    return policy


def build_policy(unit, phase, state_types=None):
    cfg = unit.engine_config
    partition = partition_for(unit.identity.region)
    bucket, base = state_prefix(cfg)
    project, stack = cfg["project_name"], unit.identity.workspace
    stack_key = f"{base}/stacks/{project}/{stack}.json"
    arn = lambda key: f"arn:{partition}:s3:::{bucket}/{key}"  # noqa: E731
    read_keys = [stack_key, f"{base}/meta.yaml"]
    write_keys = [f"{stack_key}*", f"{base}/backups/{project}/{stack}/*",
                  f"{base}/history/{project}/{stack}/*", f"{base}/locks/*/{project}/{stack}/*"]
    listing = [f"{base}/stacks/{project}/", f"{base}/stacks/{project}/*", f"{base}/locks/*/{project}/{stack}/"]
    applying = phase == "apply"
    keys = write_keys if applying else read_keys
    stmts = [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"] if applying else "s3:GetObject",
         "Resource": [arn(k) for k in keys]},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}",
         "Condition": {"StringLike": {"s3:prefix": listing + ([f"{base}/*"] if applying else [])}}},
    ]
    key_arn = cfg.get("kms_key_arn")
    if key_arn:
        stmts.append({"Effect": "Allow", "Action": ["kms:Decrypt", "kms:DescribeKey"] + (
            ["kms:Encrypt", "kms:GenerateDataKey"] if applying else []), "Resource": key_arn})
    types = set(cfg.get("resource_types", ())) | set(state_types or ())
    reads = read_actions(types)
    if reads:
        stmts.append({"Effect": "Allow", "Action": reads, "Resource": "*"})
    if applying and types:
        stmts.append({"Effect": "Allow", "Action": write_services(types), "Resource": "*"})
    stmts.append({"Effect": "Deny", "Action": "s3:GetObject", "NotResource": [arn(k) for k in keys]})
    if applying:
        stmts.append({"Effect": "Deny", "Action": "iam:*", "Resource": f"arn:{partition}:iam::*:role/msp-*"})
    else:
        stmts.append({"Effect": "Deny", "Action": ["s3:PutObject", "s3:DeleteObject", "kms:Encrypt",
                                                    "kms:GenerateDataKey*", "iam:PassRole"], "Resource": "*"})
    return _cap({"Version": "2012-10-17", "Statement": stmts})
