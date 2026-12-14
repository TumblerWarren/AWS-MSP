"""Zero-credential static analysis of Terragrunt configuration (Phase 7, stage 1).

Everything here parses repository text only. Nothing executes Terragrunt, OpenTofu or Terraform and no AWS credential is
read. The functions are shared by detect(), compatibility(), static_security_check(), consumers() and prepare().

Terragrunt behaviour relied on (checked against the current docs, which moved from terragrunt.gruntwork.io to
docs.terragrunt.com):
  * HCL reference (blocks, functions): https://docs.terragrunt.com/reference/hcl/blocks
    https://docs.terragrunt.com/reference/hcl/functions
  * ``include``, ``read_terragrunt_config`` and ``find_in_parent_folders`` form the shared-config graph.
  * ``dependency`` blocks with ``config_path`` / ``mock_outputs``; ``dependencies { paths }`` only orders units.
  * ``terraform.source`` local path, ``git::https://...//sub?ref=`` and ``tfr://`` forms:
    https://docs.terragrunt.com/features/units/
  * ``dag graph`` DOT output is an alias of ``list --format=dot``:
    https://docs.terragrunt.com/reference/cli/commands/dag/graph
"""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable

from ballast_policy.coverage import extract_git_module_target, is_exact_version_pin

from .base import RepoTree

IGNORED_DIRS = frozenset({
    ".git", ".terraform", ".terragrunt-cache", ".terragrunt-stack", "cdk.out", ".aws-sam",
    "node_modules", ".venv", "vendor", "dist", "build",
})
MAX_INCLUDE_DEPTH = 12
MAX_CONFIG_BYTES = 524_288

# Finding codes. Each maps to one hard-block (or restore-only block) in the design (section 3.4).
RUN_CMD = "TG_RUN_CMD"
HOOK = "TG_HOOK"
CRED_FUNCTION = "TG_CREDENTIAL_FUNCTION"
GET_ENV = "TG_GET_ENV"
GENERATE_PATH = "TG_GENERATE_PATH"
SOURCE_UNPINNED = "TG_SOURCE_UNPINNED"
SOURCE_UNAPPROVED = "TG_SOURCE_UNAPPROVED"
SOURCE_DYNAMIC = "TG_SOURCE_DYNAMIC"
SOURCE_OUTSIDE = "TG_SOURCE_OUTSIDE_REPO"
EXTRA_ARGUMENTS = "TG_EXTRA_ARGUMENTS"
IAM_ROLE = "TG_IAM_ROLE_MISMATCH"
DEPENDENCY_UNRESOLVED = "TG_DEPENDENCY_UNRESOLVED"
DEPENDENCY_STATE_KEY = "TG_DEPENDENCY_STATE_KEY"
MOCK_OUTPUTS = "TG_MOCK_OUTPUTS_IN_RESTORE"
DYNAMIC_PATH = "TG_DYNAMIC_PATH"
UNKNOWN_BLOCK = "TG_UNKNOWN_BLOCK"
PARSE_ERROR = "TG_PARSE_ERROR"
JSON_CONFIG = "TG_JSON_CONFIG"
STACK_FILE = "TG_STACK_NOT_EXPANDED"
BINARY = "TG_BINARY"
BACKEND = "TG_BACKEND_UNSUPPORTED"
DOWNLOAD_DIR = "TG_DOWNLOAD_DIR"
ENGINE_BLOCK = "TG_ENGINE_BLOCK"

_TOP_LEVEL_ALLOWED = frozenset({
    "include", "locals", "terraform", "remote_state", "generate", "dependency", "dependencies", "inputs",
    "iam_role", "iam_assume_role_duration", "iam_assume_role_session_name", "terraform_binary",
    "terraform_version_constraint", "terragrunt_version_constraint", "prevent_destroy", "skip",
    "retryable_errors", "retry_max_attempts", "retry_sleep_interval_sec", "feature", "errors", "exclude",
})
_TERRAFORM_BLOCK_ALLOWED = frozenset({"source", "include_in_copy", "exclude_from_copy", "copy_terraform_lock_file"})
_HOOK_KEYS = ("before_hook", "after_hook", "error_hook")
_DEFAULT_GENERATE_PATTERNS = ("backend.tf", "provider.tf", "providers.tf", "versions.tf", "terraform.tf")
_FORBIDDEN_FUNCTION_RE = re.compile(r"\b(run_cmd|sops_decrypt_file|get_aws_[A-Za-z0-9_]*)\s*\(")
_GET_ENV_RE = re.compile(r"\bget_env\(\s*(\"[^\"]*\"|[^,)]*)")
_CALL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", re.S)
_SEMVER = re.compile(r"\d+\.\d+\.\d+")


@dataclass(frozen=True)
class Finding:
    code: str
    path: str
    message: str
    fix_hint: str = ""

    def render(self) -> str:
        return f"{self.code}: {self.path}: {self.message}"


@dataclass(frozen=True)
class Policy:
    """Per-unit inputs to the static rules. ``None`` means "not known yet" (discovery) and weakens only role checks."""

    mode: str = "update"  # update | restore
    approved_roles: frozenset[str] | None = None
    underlying_engine: str = "terraform"
    allowed_env: frozenset[str] = frozenset()
    generate_patterns: tuple[str, ...] = ()
    dependency_state_keys: frozenset[tuple[str, str]] | None = None
    state_bucket: str = ""

    @classmethod
    def from_environment(cls, **kwargs: Any) -> "Policy":
        env_names = os.environ.get("BALLAST_TERRAGRUNT_ALLOWED_ENV", "")
        patterns = os.environ.get("BALLAST_TERRAGRUNT_GENERATE_PATTERNS", "")
        return cls(
            allowed_env=frozenset(n.strip() for n in env_names.split(",") if n.strip()),
            generate_patterns=tuple(p.strip() for p in patterns.split(",") if p.strip()),
            **kwargs,
        )

    def generate_allowed(self, rel: str) -> bool:
        return generate_path_allowed(rel, (*_DEFAULT_GENERATE_PATTERNS, *self.generate_patterns))


def generate_path_allowed(rel: Any, patterns: Iterable[str]) -> bool:
    """A generate block may only write a plain, non-override ``*.tf`` file whose name is allow-listed."""
    if not isinstance(rel, str) or not rel or "/" in rel or "\\" in rel or rel.startswith("."):
        return False
    if not rel.endswith(".tf") or rel.endswith("_override.tf") or rel == "override.tf":
        return False
    return any(fnmatch.fnmatchcase(rel, pattern) for pattern in patterns)


@dataclass(frozen=True)
class Dependency:
    name: str
    unit_dir: str
    declared_in: str
    has_mock_outputs: bool = False


@dataclass
class UnitAnalysis:
    unit: str
    findings: list[Finding] = field(default_factory=list)
    closure_files: set[str] = field(default_factory=set)
    read_files: set[str] = field(default_factory=set)
    local_source_dirs: set[str] = field(default_factory=set)
    copy_roots: set[str] = field(default_factory=set)
    remote_sources: list[str] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    order_dependencies: set[str] = field(default_factory=set)
    opaque: list[tuple[str, str]] = field(default_factory=list)
    has_mock_outputs: bool = False
    generate_paths: list[str] = field(default_factory=list)
    remote_state: dict[str, Any] | None = None
    terraform_binary: str | None = None
    iam_roles: list[str] = field(default_factory=list)
    effective_source: str | None = None
    is_unit: bool = False
    is_stack: bool = False

    def codes(self) -> set[str]:
        return {f.code for f in self.findings}

    def add(self, code: str, path: str, message: str, fix_hint: str = "") -> None:
        finding = Finding(code, path, message, fix_hint)
        if finding not in self.findings:
            self.findings.append(finding)


# ---------------------------------------------------------------------------------------------------------------------
# Repository access
# ---------------------------------------------------------------------------------------------------------------------

def is_ignored(rel: str) -> bool:
    return any(part in IGNORED_DIRS for part in PurePosixPath(rel).parts)


def dir_of(rel: str) -> str:
    parent = posixpath.dirname(rel)
    return parent or "."


def join(*parts: str) -> str:
    return posixpath.normpath(posixpath.join(*parts))


def tree_from_dir(root: Path, *, revision: str = "") -> RepoTree:
    """Read-only RepoTree over a checkout. Symlinks are never followed; RepoTree.read_text rejects them."""
    files: set[str] = set()
    base = root.resolve()
    for current, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        for name in names:
            rel = Path(current, name).relative_to(base).as_posix()
            files.add(rel)
    return RepoTree("", "", revision, frozenset(files), local_dir=base)


def tree_at_revision(repo_dir: Path, revision: str) -> RepoTree:
    """RepoTree for a git revision using ``git ls-tree``/``git cat-file`` (no checkout, no hooks, no network)."""
    listing = subprocess.run(
        ["git", "-C", str(repo_dir), "ls-tree", "-r", "-z", "--name-only", "--full-tree", revision],
        capture_output=True, check=True,
    ).stdout.decode("utf-8", errors="replace")
    files = frozenset(p for p in listing.split("\0") if p and not is_ignored(p))

    def reader(rel: str) -> str:
        blob = subprocess.run(
            ["git", "-C", str(repo_dir), "cat-file", "blob", f"{revision}:{rel}"], capture_output=True, check=True,
        ).stdout
        return blob.decode("utf-8")

    return RepoTree("", "", revision, files, reader=reader)


def _read(tree: RepoTree, rel: str) -> str | None:
    if rel not in tree.files:
        return None
    try:
        return tree.read_text(rel, max_bytes=MAX_CONFIG_BYTES)
    except (OSError, ValueError, UnicodeDecodeError, subprocess.CalledProcessError):
        return None


# ---------------------------------------------------------------------------------------------------------------------
# Static path-expression evaluation
# ---------------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class _Ctx:
    files: frozenset[str]
    leaf_dir: str
    file_dir: str
    parent_dir: str | None


def _split_args(text: str) -> list[str]:
    args: list[str] = []
    depth = 0
    quote = False
    current: list[str] = []
    for ch in text:
        if ch == '"':
            quote = not quote
        if not quote:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                args.append("".join(current).strip())
                current = []
                continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail or args:
        args.append(tail)
    return args


def _eval_template(text: str, ctx: _Ctx) -> str | None:
    out: list[str] = []
    pos = 0
    while True:
        start = text.find("${", pos)
        if start < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        depth, quote, end = 0, False, -1
        for i in range(start + 2, len(text)):
            ch = text[i]
            if ch == '"':
                quote = not quote
            elif not quote and ch == "{":
                depth += 1
            elif not quote and ch == "}":
                if depth == 0:
                    end = i
                    break
                depth -= 1
        if end < 0:
            return None
        value = _eval_expr(text[start + 2:end], ctx)
        if value is None:
            return None
        out.append(value)
        pos = end + 1
    result = "".join(out)
    return None if "${" in result or "%{" in result else result


def _eval_expr(expr: str, ctx: _Ctx) -> str | None:
    e = expr.strip()
    if len(e) >= 2 and e[0] == '"' and e[-1] == '"':
        return _eval_template(e[1:-1], ctx)
    match = _CALL_RE.match(e)
    if not match:
        return None
    name, raw_args = match.group(1), match.group(2).strip()
    args = _split_args(raw_args) if raw_args else []
    if name in ("get_terragrunt_dir", "get_original_terragrunt_dir") and not args:
        return ctx.leaf_dir
    if name == "get_parent_terragrunt_dir" and not args:
        return ctx.parent_dir
    if name == "get_repo_root" and not args:
        return "."
    if name == "get_path_to_repo_root" and not args:
        return posixpath.relpath(".", ctx.leaf_dir)
    if name == "path_relative_to_include" and not args:
        return posixpath.relpath(ctx.leaf_dir, ctx.parent_dir) if ctx.parent_dir else "."
    if name == "path_relative_from_include" and not args:
        return posixpath.relpath(ctx.parent_dir, ctx.leaf_dir) if ctx.parent_dir else "."
    if name == "find_in_parent_folders" and len(args) <= 2:
        wanted = _eval_expr(args[0], ctx) if args else "terragrunt.hcl"
        if wanted is None or "/" in wanted:
            return None
        for parent in PurePosixPath(ctx.leaf_dir).parents:
            candidate = join(str(parent), wanted)
            if candidate in ctx.files:
                return candidate
        if len(args) == 2:
            return _eval_expr(args[1], ctx)
        return None
    if name in ("dirname", "basename") and len(args) == 1:
        inner = _eval_expr(args[0], ctx)
        if inner is None:
            return None
        return (posixpath.dirname(inner) or ".") if name == "dirname" else posixpath.basename(inner)
    return None


def resolve_path(expr: Any, ctx: _Ctx, base_dir: str) -> str | None:
    """Repo-relative normalised path for a literal or statically resolvable expression, else None."""
    if not isinstance(expr, str) or not expr.strip():
        return None
    value = _eval_template(expr, ctx)
    if value is None:
        return None
    absolute = expr.lstrip().startswith("${")
    path = join(value if absolute else posixpath.join(base_dir, value))
    if path == ".." or path.startswith("../") or posixpath.isabs(path):
        return None
    return path


def resolve_arg(expr: str, ctx: _Ctx, base_dir: str) -> str | None:
    """Like resolve_path, but for a raw function-argument expression (a quoted string or a bare function call)."""
    text = expr.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return resolve_path(text[1:-1], ctx, base_dir)
    value = _eval_expr(text, ctx)
    if value is None:
        return None
    path = join(value)
    return None if path == ".." or path.startswith("../") or posixpath.isabs(path) else path


# ---------------------------------------------------------------------------------------------------------------------
# Terraform source classification
# ---------------------------------------------------------------------------------------------------------------------

def source_subdir(source: str) -> str | None:
    """Sub-directory after the double slash (``<prefix>//<sub>``), ignoring the ``://`` of a URL scheme."""
    body = source.split("?", 1)[0]
    match = re.search(r"(?<!:)//(?!/)", body)
    if not match:
        return None
    return body[match.end():].strip("/") or None


def classify_source(source: str) -> tuple[str, str | None, str | None]:
    """Return (kind, module_source, version) with kind in local|git|registry|unsupported.

    Terragrunt forms: local path, ``git::https://host/org/repo.git//sub?ref=<ref>``, ``tfr://host/ns/name/provider?version=``
    and ``tfr:///ns/name/provider?version=`` (public registry). Everything else is unsupported.
    """
    src = source.strip()
    if src.startswith("git::"):
        return "git", src, None
    if src.startswith("tfr://"):
        body = src[len("tfr://"):]
        address, _, query = body.partition("?")
        version = None
        for pair in query.split("&"):
            key, _, value = pair.partition("=")
            if key == "version":
                version = value
        host, _, rest = address.partition("/")
        module = rest if not host else f"{host}/{rest}"
        return "registry", module.strip("/"), version
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*::", src) or re.match(r"^(https?|ssh|git|s3|gcs|hg)://", src) \
            or src.startswith("git@") or re.match(r"^[a-z0-9.-]+\.[a-z]{2,}/", src):
        return "unsupported", src, None
    return "local", src, None


def _check_remote_source(an: UnitAnalysis, path: str, source: str, policy: Policy) -> None:
    from .hcl_base import module_source_allowed

    kind, module, version = classify_source(source)
    an.remote_sources.append(source)
    target = {"engine": policy.underlying_engine}
    if kind == "unsupported":
        an.add(SOURCE_UNAPPROVED, path, f"Unsupported remote terraform.source form: {source!r}",
               "Use git::https://<host>/<org>/<repo>.git//<subdir>?ref=<40-char commit> from BALLAST_APPROVED_MODULE_SOURCES.")
    elif kind == "git":
        git = extract_git_module_target(module or "")
        if not (module or "").startswith("git::https://"):
            an.add(SOURCE_UNAPPROVED, path, f"Only git::https:// sources can be approved: {source!r}",
                   "Use git::https://<host>/<org>/<repo>.git//<subdir>?ref=<40-char commit>.")
        elif git is None:
            an.add(SOURCE_UNPINNED, path, f"Remote source is not pinned to a 40-character commit: {source!r}",
                   "Pin the git source with ?ref=<full commit SHA>; tags and branches can move.")
        elif not module_source_allowed(module, None, target):
            an.add(SOURCE_UNAPPROVED, path, f"Remote source {git[0]} is not in BALLAST_APPROVED_MODULE_SOURCES",
                   "Ask a platform admin to add the host/org to BALLAST_APPROVED_MODULE_SOURCES, or vendor the module into the repo.")
    elif kind == "registry":
        if not is_exact_version_pin(version):
            an.add(SOURCE_UNPINNED, path, f"Registry source has no exact version: {source!r}",
                   "Add ?version=<exact x.y.z> to the tfr:// source.")
        elif not module_source_allowed(module, version, target):
            an.add(SOURCE_UNAPPROVED, path, f"Registry source {module} is not approved",
                   "Use an approved registry namespace or BALLAST_APPROVED_MODULE_SOURCES entry.")


# ---------------------------------------------------------------------------------------------------------------------
# AST scan
# ---------------------------------------------------------------------------------------------------------------------

def _blocks(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        out: list[dict[str, Any]] = []
        for item in value:
            out.extend(_blocks(item))
        return out
    return []


def _labelled(value: Any) -> list[tuple[str | None, dict[str, Any]]]:
    """Normalise hcl2 output for ``block "label" { ... }`` and unlabeled ``block { ... }`` entries."""
    result: list[tuple[str | None, dict[str, Any]]] = []
    for item in _blocks(value):
        if item and all(isinstance(v, dict) for v in item.values()) and not _looks_like_body(item):
            for label, body in item.items():
                result.append((label, body))
        else:
            result.append((None, item))
    return result


_BODY_KEYS = frozenset({
    "path", "expose", "merge_strategy", "config_path", "source", "backend", "config", "generate", "contents",
    "if_exists", "commands", "execute", "arguments", "paths", "mock_outputs", "skip_outputs",
})


def _looks_like_body(item: dict[str, Any]) -> bool:
    return bool(set(item) & _BODY_KEYS)


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _function_names(raw: str) -> set[str]:
    import hcl2

    names: set[str] = set()
    for call in hcl2.parses(raw).find_data("function_call"):
        names.add(str(call.children[0].children[0]))
    return names


def _call_args(text: str, name: str) -> list[str]:
    """First-argument text for every ``name(`` call in ``text`` (balanced parentheses, quote aware)."""
    found: list[str] = []
    for match in re.finditer(r"\b" + re.escape(name) + r"\s*\(", text):
        depth, quote, start = 1, False, match.end()
        for i in range(start, len(text)):
            ch = text[i]
            if ch == '"':
                quote = not quote
            elif not quote and ch == "(":
                depth += 1
            elif not quote and ch == ")":
                depth -= 1
                if depth == 0:
                    parts = _split_args(text[start:i])
                    found.append(parts[0] if parts else "")
                    break
    return found


def _scan_functions(an: UnitAnalysis, path: str, raw: str, doc: dict[str, Any], policy: Policy) -> None:
    try:
        names = _function_names(raw)
    except Exception:
        an.add(PARSE_ERROR, path, "Terragrunt configuration could not be parsed for function calls", "Fix HCL syntax errors.")
        names = set()
    strings = list(_strings(doc))
    text = "\n".join(strings)
    forbidden = {n for n in names if n in ("run_cmd", "sops_decrypt_file") or n.startswith("get_aws_")}
    forbidden |= {m.group(1) for m in _FORBIDDEN_FUNCTION_RE.finditer(text)}
    for name in sorted(forbidden):
        if name == "run_cmd":
            an.add(RUN_CMD, path, "run_cmd() executes arbitrary commands during parsing",
                   "Replace run_cmd with a literal value or a pinned input.")
        else:
            an.add(CRED_FUNCTION, path, f"{name}() reads credentials or needs AWS credentials while rendering",
                   "Pass the value as a literal input; render runs without AWS credentials.")
    if "get_env" in names or "get_env(" in text:
        literal = [m.group(1).strip() for m in _GET_ENV_RE.finditer(text)]
        for name in literal:
            if not (name.startswith('"') and name.endswith('"')):
                an.add(GET_ENV, path, "get_env() with a dynamic variable name", "Use a literal, allow-listed variable name.")
            elif name.strip('"') not in policy.allowed_env:
                an.add(GET_ENV, path, f"get_env({name}) is not in BALLAST_TERRAGRUNT_ALLOWED_ENV",
                       "Add the variable to BALLAST_TERRAGRUNT_ALLOWED_ENV or use a literal value.")
        if not literal:
            an.add(GET_ENV, path, "get_env() call could not be inspected", "Use get_env(\"LITERAL_NAME\") with an allow-listed name.")


def _scan_blocks(an: UnitAnalysis, path: str, doc: dict[str, Any], ctx: _Ctx, policy: Policy, *, is_leaf: bool) -> None:
    for key in doc:
        if key not in _TOP_LEVEL_ALLOWED:
            if key in ("unit", "stack", "values"):
                an.add(STACK_FILE, path, f"Stack construct {key!r} is not supported in a unit configuration",
                       "Run terragrunt stack generate and onboard the generated unit.")
            elif key == "engine":
                an.add(ENGINE_BLOCK, path, "The Terragrunt engine block runs an external binary",
                       "Remove the engine block; Ballast runs a pinned OpenTofu/Terraform binary only.")
            elif key == "download_dir":
                an.add(DOWNLOAD_DIR, path, "download_dir may escape the workspace", "Remove download_dir.")
            else:
                an.add(UNKNOWN_BLOCK, path, f"Unsupported top-level Terragrunt attribute or block {key!r}",
                       "Remove it or ask the platform team to review it.")
    if "download_dir" in doc:
        an.add(DOWNLOAD_DIR, path, "download_dir may escape the workspace", "Remove download_dir.")

    binary = doc.get("terraform_binary")
    if binary is not None:
        an.terraform_binary = str(binary)
        if binary not in ("tofu", "terraform") or binary != ("tofu" if policy.underlying_engine == "opentofu" else "terraform"):
            an.add(BINARY, path, f"terraform_binary {binary!r} is not the bound {policy.underlying_engine} binary",
                   "Remove terraform_binary or set it to the bound underlying engine.")

    for attr in ("iam_role", "iam_web_identity_token"):
        if attr not in doc:
            continue
        value = doc[attr]
        if attr == "iam_web_identity_token":
            an.add(IAM_ROLE, path, "iam_web_identity_token is not supported", "Remove it; Ballast supplies scoped credentials.")
            continue
        an.iam_roles.append(str(value))
        if not isinstance(value, str) or "${" in value:
            an.add(IAM_ROLE, path, "iam_role must be a literal approved role ARN", "Use the bound plan/apply role ARN or remove iam_role.")
        elif policy.approved_roles is not None and value not in policy.approved_roles:
            an.add(IAM_ROLE, path, f"iam_role {value} does not match an approved role for this unit",
                   "Use the unit's plan/apply role or list the role in allowed_assume_roles.")

    for body in _blocks(doc.get("terraform")):
        for key in body:
            if key in _HOOK_KEYS:
                an.add(HOOK, path, f"terraform.{key} runs commands around Terraform",
                       "Remove the hook; Ballast does not execute Terragrunt hooks.")
            elif key == "extra_arguments":
                an.add(EXTRA_ARGUMENTS, path, "terraform.extra_arguments changes CLI arguments and environment",
                       "Remove extra_arguments; pass values through inputs.")
            elif key not in _TERRAFORM_BLOCK_ALLOWED:
                an.add(UNKNOWN_BLOCK, path, f"Unsupported terraform block setting {key!r}", "Remove it.")
        source = body.get("source")
        if isinstance(source, str):
            _scan_source(an, path, source, ctx, policy)
        elif source is not None:
            an.add(SOURCE_DYNAMIC, path, "terraform.source must be a string", "Use a literal source.")

    for label, body in _labelled(doc.get("generate")):
        gpath = body.get("path")
        an.generate_paths.append(str(gpath))
        if not isinstance(gpath, str) or "${" in gpath or not policy.generate_allowed(gpath):
            an.add(GENERATE_PATH, path, f"generate block {label or ''} writes {gpath!r}, which is not an allow-listed provider/backend file".replace("  ", " "),
                   "Generate only backend.tf/provider.tf/providers.tf/versions.tf/terraform.tf, or extend BALLAST_TERRAGRUNT_GENERATE_PATTERNS.")

    for state in _blocks(doc.get("remote_state")):
        backend = state.get("backend")
        if backend != "s3":
            an.add(BACKEND, path, f"remote_state backend {backend!r} is not supported", "Use the S3 backend.")
        config = state.get("config") if isinstance(state.get("config"), dict) else {}
        values = {k: (_eval_template(v, ctx) if isinstance(v, str) else None) for k, v in config.items()
                  if k in ("bucket", "key", "region", "role_arn")}
        an.remote_state = {**(an.remote_state or {}), **{k: v for k, v in values.items() if v is not None}}
        generate = state.get("generate")
        if isinstance(generate, dict):
            gpath = generate.get("path")
            an.generate_paths.append(str(gpath))
            if not isinstance(gpath, str) or "${" in gpath or not policy.generate_allowed(gpath):
                an.add(GENERATE_PATH, path, f"remote_state generate writes {gpath!r}, which is not allow-listed",
                       "Generate backend.tf or extend BALLAST_TERRAGRUNT_GENERATE_PATTERNS.")

    for label, body in _labelled(doc.get("dependency")):
        name = label or "dependency"
        if "expansion" in body or "for_each" in body or "count" in body:
            an.add(DEPENDENCY_UNRESOLVED, path, f"dependency {name!r} uses expansion, which is not statically resolvable",
                   "Declare each dependency explicitly.")
            continue
        has_mock = "mock_outputs" in body
        resolved = resolve_path(body.get("config_path"), ctx, ctx.leaf_dir)
        if resolved is None:
            an.add(DYNAMIC_PATH, path, f"dependency {name!r} config_path is not a static in-repo path",
                   "Use a literal relative config_path inside the repository.")
            an.opaque.append((path, f"dependency {name} config_path"))
            continue
        unit_dir = posixpath.dirname(resolved) if resolved.endswith(".hcl") else resolved
        if join(unit_dir, "terragrunt.hcl") not in ctx.files:
            an.add(DEPENDENCY_UNRESOLVED, path, f"dependency {name!r} points at {unit_dir!r}, which has no terragrunt.hcl",
                   "Fix config_path to a unit that exists in this repository.")
            continue
        if has_mock:
            an.has_mock_outputs = True
            if policy.mode == "restore":
                an.add(MOCK_OUTPUTS, path, f"dependency {name!r} declares mock_outputs; restore must read real upstream state",
                       "Remove mock_outputs before running Restore AWS, or restore after upstream state exists.")
        an.dependencies.append(Dependency(name, unit_dir, path, has_mock))

    for body in _blocks(doc.get("dependencies")):
        for item in body.get("paths", []) if isinstance(body.get("paths"), list) else []:
            resolved = resolve_path(item, ctx, ctx.leaf_dir)
            if resolved is None:
                an.add(DYNAMIC_PATH, path, "dependencies.paths entry is not a static in-repo path", "Use literal relative paths.")
                an.opaque.append((path, "dependencies.paths"))
            else:
                an.order_dependencies.add(resolved)


def _scan_source(an: UnitAnalysis, path: str, source: str, ctx: _Ctx, policy: Policy) -> None:
    kind, _module, _version = classify_source(source)
    if kind != "local":
        if "${" in source:
            an.add(SOURCE_DYNAMIC, path, "terraform.source for a remote module must be a literal", "Use a literal pinned source.")
            an.opaque.append((path, "dynamic remote terraform.source"))
            return
        _check_remote_source(an, path, source, policy)
        an.effective_source = an.effective_source or source
        return
    sub = source_subdir(source)
    prefix_expr = re.split(r"(?<!:)//(?!/)", source, maxsplit=1)[0]
    resolved = resolve_path(prefix_expr, ctx, ctx.leaf_dir)
    if resolved is None:
        an.add(SOURCE_OUTSIDE if "${" not in source else SOURCE_DYNAMIC, path,
               f"Local terraform.source {source!r} is outside the repository or not statically resolvable",
               "Keep modules inside the repository and reference them with get_repo_root() or a relative path.")
        an.opaque.append((path, "unresolvable terraform.source"))
        return
    module_root = resolved
    if sub:
        # Terragrunt copies the whole prefix directory into its cache and runs in the sub-directory
        # (https://docs.terragrunt.com/features/units/ "double-slash"); only the sub-directory is the module.
        an.copy_roots.add(resolved)
        module_root = join(resolved, sub)
        if module_root == ".." or module_root.startswith("../"):
            an.add(SOURCE_OUTSIDE, path, f"terraform.source sub-directory escapes the repository: {source!r}", "Use a sub-directory inside the module root.")
            return
    an.local_source_dirs.add(module_root)
    an.effective_source = an.effective_source or source


def _scan_file(an: UnitAnalysis, tree: RepoTree, rel: str, leaf_dir: str, parent_dir: str | None,
               policy: Policy, depth: int, *, is_leaf: bool, seen: set[str]) -> None:
    if rel in seen:
        return
    seen.add(rel)
    an.closure_files.add(rel)
    if depth > MAX_INCLUDE_DEPTH:
        an.add(DYNAMIC_PATH, rel, "include chain is too deep or cyclic", "Flatten the include chain.")
        return
    raw = _read(tree, rel)
    if raw is None:
        an.add(PARSE_ERROR, rel, "Configuration file could not be read within the size limit", "Check the file exists and is a regular file under 512 KB.")
        return
    import hcl2

    try:
        doc = hcl2.loads(raw)
    except Exception:
        an.add(PARSE_ERROR, rel, "Configuration is not valid HCL", "Fix HCL syntax errors.")
        return
    file_dir = dir_of(rel)
    ctx = _Ctx(tree.files, leaf_dir, file_dir, parent_dir)
    _scan_functions(an, rel, raw, doc, policy)
    _scan_blocks(an, rel, doc, ctx, policy, is_leaf=is_leaf)

    includes = _labelled(doc.get("include"))
    first_parent = parent_dir
    resolved_includes: list[str] = []
    for _label, body in includes:
        target = resolve_path(body.get("path"), ctx, file_dir)
        if target is None or target not in tree.files:
            an.add(DYNAMIC_PATH, rel, f"include path {body.get('path')!r} is not statically resolvable to a file in the repository",
                   "Use find_in_parent_folders(\"<literal>\") or a literal relative path to an existing file.")
            an.opaque.append((rel, f"include {body.get('path')!r}"))
            continue
        resolved_includes.append(target)
    if resolved_includes and first_parent is None:
        first_parent = dir_of(resolved_includes[0])
    for target in resolved_includes:
        _scan_file(an, tree, target, leaf_dir, dir_of(target), policy, depth + 1, is_leaf=False, seen=seen)

    scan_ctx = _Ctx(tree.files, leaf_dir, file_dir, first_parent)
    text = "\n".join(_strings(doc))
    for arg in _call_args(text, "read_terragrunt_config"):
        target = resolve_arg(arg, scan_ctx, leaf_dir)
        if target is None or target not in tree.files:
            alt = resolve_arg(arg, scan_ctx, file_dir)
            target = alt if alt in tree.files else None
        if target is None:
            an.add(DYNAMIC_PATH, rel, f"read_terragrunt_config({arg}) is not statically resolvable to a file in the repository",
                   "Use find_in_parent_folders(\"<literal>\") or a literal in-repo path.")
            an.opaque.append((rel, f"read_terragrunt_config({arg})"))
            continue
        _scan_file(an, tree, target, leaf_dir, first_parent, policy, depth + 1, is_leaf=False, seen=seen)
    for name in ("read_tfvars_file", "file", "templatefile"):
        for arg in _call_args(text, name):
            target = resolve_arg(arg, scan_ctx, leaf_dir)
            if target is not None and target in tree.files:
                an.read_files.add(target)


def unit_has_terraform_files(tree: RepoTree, unit_dir: str) -> bool:
    return any(dir_of(f) == unit_dir and f.endswith((".tf", ".tofu")) for f in tree.files)


def analyze_unit(tree: RepoTree, unit_dir: str, policy: Policy | None = None) -> UnitAnalysis:
    """Static analysis of one leaf unit and every file in its include/read_terragrunt_config closure."""
    policy = policy or Policy.from_environment()
    unit_dir = join(unit_dir)
    an = UnitAnalysis(unit=unit_dir)
    leaf = join(unit_dir, "terragrunt.hcl")
    if join(unit_dir, "terragrunt.hcl.json") in tree.files:
        an.add(JSON_CONFIG, join(unit_dir, "terragrunt.hcl.json"), "JSON Terragrunt configuration is not supported",
               "Convert to terragrunt.hcl.")
    an.is_stack = join(unit_dir, "terragrunt.stack.hcl") in tree.files
    if an.is_stack and leaf not in tree.files:
        an.add(STACK_FILE, join(unit_dir, "terragrunt.stack.hcl"),
               "terragrunt.stack.hcl must be expanded with terragrunt stack generate before onboarding",
               "Commit or generate the stack's units and onboard each unit directory.")
        return an
    if leaf not in tree.files:
        an.add(PARSE_ERROR, leaf, "terragrunt.hcl not found", "Bind a directory that contains terragrunt.hcl.")
        return an
    _scan_file(an, tree, leaf, unit_dir, None, policy, 0, is_leaf=True, seen=set())
    an.is_unit = bool(an.effective_source) or unit_has_terraform_files(tree, unit_dir) or an.is_stack
    return an


def module_dirs(tree: RepoTree, roots: Iterable[str], *, limit: int = 64) -> set[str]:
    """Transitive closure of local ``module`` sources under the given directories (HCL parsed, never executed)."""
    import hcl2

    seen: set[str] = set()
    todo = list(roots)
    while todo and len(seen) < limit:
        current = join(todo.pop())
        if current in seen:
            continue
        seen.add(current)
        for rel in sorted(tree.files):
            if dir_of(rel) != current or not rel.endswith(".tf"):
                continue
            raw = _read(tree, rel)
            try:
                doc = hcl2.loads(raw) if raw is not None else {}
            except Exception:
                continue
            for block in doc.get("module", []):
                for conf in block.values() if isinstance(block, dict) else ():
                    src = conf.get("source") if isinstance(conf, dict) else None
                    if isinstance(src, str) and src.startswith(("./", "../")):
                        target = join(current, src)
                        if not target.startswith(".."):
                            todo.append(target)
    return seen


# ---------------------------------------------------------------------------------------------------------------------
# Graph, consumers and `dag graph`
# ---------------------------------------------------------------------------------------------------------------------

@dataclass
class UnitGraph:
    units: dict[str, UnitAnalysis]
    module_closure: dict[str, set[str]]

    def edges(self) -> set[tuple[str, str]]:
        """(unit, upstream) edges from dependency blocks and dependencies.paths."""
        pairs: set[tuple[str, str]] = set()
        for unit, an in self.units.items():
            pairs.update((unit, dep.unit_dir) for dep in an.dependencies)
            pairs.update((unit, dep) for dep in an.order_dependencies)
        return pairs


def build_graph(tree: RepoTree, policy: Policy | None = None) -> UnitGraph:
    policy = policy or Policy.from_environment()
    candidate_dirs = sorted({dir_of(f) for f in tree.files
                             if not is_ignored(f) and PurePosixPath(f).name in ("terragrunt.hcl", "terragrunt.stack.hcl")})
    units: dict[str, UnitAnalysis] = {}
    closures: dict[str, set[str]] = {}
    for directory in candidate_dirs:
        an = analyze_unit(tree, directory, policy)
        if not an.is_unit:
            continue
        units[directory] = an
        closures[directory] = module_dirs(tree, an.local_source_dirs)
    return UnitGraph(units, closures)


def parse_dag_graph(dot: str, *, base: str = ".") -> set[tuple[str, str]]:
    """Edges ``(dependent, dependency)`` from ``terragrunt dag graph`` DOT text (paths normalised to repo-relative)."""
    def norm(name: str) -> str:
        value = name.replace("\\", "/")
        if posixpath.isabs(value):
            value = posixpath.relpath(value, base if posixpath.isabs(base) else "/" + base.lstrip("/"))
        return join(value)

    return {(norm(a), norm(b)) for a, b in re.findall(r'"([^"]+)"\s*->\s*"([^"]+)"', dot)}


def affected_units(graph: UnitGraph, changed_paths: Iterable[str]) -> dict[str, set[str]]:
    """Map every affected unit to the changed paths that reach it (directly, via modules, or via dependencies)."""
    changed = sorted({p for p in changed_paths if p and not is_ignored(p)})
    reasons: dict[str, set[str]] = {}
    for unit, an in graph.units.items():
        files = an.closure_files | an.read_files
        modules = graph.module_closure.get(unit, set())
        for path in changed:
            directory = dir_of(path)
            hit = path in files or directory == unit or directory in modules
            if hit:
                reasons.setdefault(unit, set()).add(path)
    dependents: dict[str, set[str]] = {}
    for unit, upstream in graph.edges():
        dependents.setdefault(upstream, set()).add(unit)
    queue = list(reasons)
    while queue:
        current = queue.pop()
        for downstream in sorted(dependents.get(current, ())):
            if downstream not in graph.units:
                continue
            new = reasons.get(current, set()) - reasons.get(downstream, set())
            if downstream not in reasons or new:
                reasons.setdefault(downstream, set()).update(reasons[current])
                queue.append(downstream)
    return reasons


def dependency_key_findings(
    tree: RepoTree, an: UnitAnalysis, policy: Policy, *, analyses: dict[str, UnitAnalysis] | None = None,
) -> list[Finding]:
    """Static allow-list check of upstream state keys; unknown (non-literal) keys are deferred to the rendered check."""
    if policy.dependency_state_keys is None:
        return []
    findings: list[Finding] = []
    for dep in an.dependencies:
        upstream = (analyses or {}).get(dep.unit_dir) or analyze_unit(tree, dep.unit_dir, policy)
        state = upstream.remote_state or {}
        key = state.get("key")
        if not key:
            continue
        bucket = state.get("bucket") or policy.state_bucket
        if (bucket, key) not in policy.dependency_state_keys:
            findings.append(Finding(
                DEPENDENCY_STATE_KEY, dep.declared_in,
                f"dependency {dep.name!r} reads state s3://{bucket}/{key}, which is not in dependency_state_keys",
                "Add the exact upstream state key to dependency_state_keys in the binding, or remove the dependency."))
    return findings


def prefill_from_analysis(an: UnitAnalysis) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if an.remote_state:
        for key, field_name in (("bucket", "state_bucket"), ("key", "state_key"), ("region", "region")):
            if an.remote_state.get(key):
                out[field_name] = an.remote_state[key]
        if out.get("region"):
            out["state_region"] = out["region"]
        role = an.remote_state.get("role_arn") or ""
        match = re.fullmatch(r"arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9_+=,.@/-]+", role)
        if match:
            out["state_account_id"] = match[1]
    if an.terraform_binary in ("tofu", "terraform"):
        out["underlying_engine"] = "opentofu" if an.terraform_binary == "tofu" else "terraform"
    return out


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))
