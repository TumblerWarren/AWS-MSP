"""Multi-engine repository detection heuristics and compatibility fallbacks.

Follows design doc Section 5.1 precedence:
  1. Terragrunt
  2. OpenTofu vs Terraform
  3. AWS CDK
  4. AWS SAM
  5. CloudFormation
  6. Pulumi

When a concrete EngineAdapter is registered in ``ballast_adapters.registry``,
its ``detect()`` and ``compatibility()`` methods always take precedence over
the detection-only heuristics in this module.
"""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath
from typing import Any, Callable
from urllib.parse import urlsplit

from ballast_policy.changeset import EngineKind
from ballast_policy.compatibility import (
    CAPABILITY_NAMES,
    CompatibilityReport,
    CompatibilityRule,
    RuleLocation,
    build_compatibility_report,
)

from .base import DetectedUnit, RepoTree
from .ci_inference import (
    EnvironmentHints, Hint, infer_atlantis, infer_root_metadata, infer_workflows,
)

IGNORED_DISCOVERY_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".terraform",
        ".terragrunt-cache",
        ".terragrunt-stack",
        "cdk.out",
        ".aws-sam",
        "node_modules",
        ".venv",
        "vendor",
        "dist",
        "build",
    }
)

DETECTION_PRECEDENCE: tuple[EngineKind, ...] = (
    "terragrunt",
    "opentofu",
    "terraform",
    "cdk",
    "sam",
    "cloudformation",
    "pulumi",
)

ENGINE_LABELS: dict[str, str] = {
    "terraform": "Terraform",
    "opentofu": "OpenTofu",
    "terragrunt": "Terragrunt",
    "cloudformation": "AWS CloudFormation",
    "sam": "AWS SAM",
    "cdk": "AWS CDK",
    "pulumi": "Pulumi",
}

_AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_CDK_STACK_RE = re.compile(r"\bnew\s+([A-Z][A-Za-z0-9_]*Stack)\s*\(\s*[^,]+,\s*['\"]([A-Za-z0-9_-]+)['\"]")
_CDK_STACK_NAME_RE = re.compile(r"""\bstackName\s*[:=]\s*['"]([A-Za-z][A-Za-z0-9-]*)['"]""")
_CDK_CONTEXT_STACK_RE = re.compile(r"\bstackName=([A-Za-z][A-Za-z0-9-]*)")
_PULUMI_STACK_RE = re.compile(r"^Pulumi\.([A-Za-z0-9_.-]+)\.ya?ml$")


@dataclass(frozen=True)
class DiscoveredUnit:
    """One discovered IaC unit with engine support status and compatibility report."""

    unit: DetectedUnit
    supported: bool
    compatibility: CompatibilityReport
    provenance: dict[str, Hint] = field(default_factory=dict)
    tf_vars: dict[str, Hint] = field(default_factory=dict)
    inferred_environment: bool = False


def _is_ignored(rel_path: str) -> bool:
    parts = PurePosixPath(rel_path).parts
    return any(part in IGNORED_DISCOVERY_DIRS for part in parts)


def _safe_read(repo_tree: RepoTree, rel_path: str) -> str | None:
    if not repo_tree.can_read_text():
        return None
    try:
        return repo_tree.read_text(rel_path)
    except (OSError, ValueError):
        return None


def _dir_of(rel_path: str) -> str:
    parent = str(PurePosixPath(rel_path).parent)
    return "." if parent in ("", ".") else parent


def _join_dir(dir_path: str, filename: str) -> str:
    return filename if dir_path == "." else f"{dir_path}/{filename}"


def _parse_structured(raw: str) -> dict[str, Any]:
    """Read YAML or JSON without evaluating CloudFormation intrinsics."""
    import yaml

    class DiscoveryLoader(yaml.SafeLoader):
        pass

    def ignore_intrinsic(loader, tag, node):
        return None

    DiscoveryLoader.add_multi_constructor("!", ignore_intrinsic)
    try:
        parsed = yaml.load(raw, Loader=DiscoveryLoader)
    except (yaml.YAMLError, RecursionError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _hcl_blocks(value: Any) -> list[dict]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _read_hcl(raw: str, path: str) -> dict[str, Any]:
    if not path.endswith(".tf.json"):
        return _parse_hcl_safe(raw)
    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _parse_hcl_safe(raw: str) -> dict[str, Any]:
    try:
        import hcl2

        doc = hcl2.loads(raw)
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _is_literal_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip()) and "${" not in val


def _extract_hcl_prefill(
    dir_path: str, files: list[str], repo_tree: RepoTree, origins: dict[str, Hint] | None = None,
) -> dict[str, Any]:
    """Extract backend and region hints; execution roles are never copied."""
    prefill: dict[str, Any] = {}
    provider_region: str | None = None
    if origins is None:
        origins = {}

    if repo_tree.can_read_text():
        for rel in files:
            raw = _safe_read(repo_tree, rel)
            if raw is None:
                continue
            doc = _read_hcl(raw, rel)
            for blk in _hcl_blocks(doc.get("terraform")):
                for backend in _hcl_blocks(blk.get("backend")):
                    s3 = backend.get("s3")
                    if not isinstance(s3, dict):
                        continue
                    for key, field in (
                        ("bucket", "state_bucket"), ("key", "state_key"),
                        ("region", "backend_region"), ("workspace_key_prefix", "workspace_key_prefix"),
                    ):
                        value = s3.get(key)
                        if _is_literal_str(value):
                            prefill[field] = value.strip()
                            origins[field] = Hint(value.strip(), rel)
                    role = s3.get("role_arn")
                    assumed = s3.get("assume_role")
                    if isinstance(assumed, list):
                        assumed = next(iter(assumed), {})
                    if isinstance(assumed, dict):
                        role = assumed.get("role_arn", role)
                    match = re.fullmatch(r"arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9_+=,.@/-]+", str(role or ""))
                    if match:
                        prefill["state_account_id"] = match[1]
                        origins["state_account_id"] = Hint(match[1], rel)
                req_ver = blk.get("required_version")
                if _is_literal_str(req_ver):
                    prefill.setdefault("required_version", req_ver.strip())

            for pblk in _hcl_blocks(doc.get("provider")):
                for pname in ("aws", "awscc"):
                    raw_cfg = pblk.get(pname)
                    if raw_cfg is None:
                        continue
                    cfgs = raw_cfg if isinstance(raw_cfg, list) else [raw_cfg]
                    for cfg in cfgs:
                        if not isinstance(cfg, dict) or cfg.get("alias"):
                            continue
                        reg = cfg.get("region")
                        if _is_literal_str(reg) and _AWS_REGION_RE.fullmatch(reg.strip()):
                            provider_region = provider_region or reg.strip()
                            origins.setdefault("provider_region", Hint(provider_region, rel))

        for version_file in (".opentofu-version", ".terraform-version"):
            vf_path = _join_dir(dir_path, version_file)
            if vf_path in repo_tree.files:
                raw_v = _safe_read(repo_tree, vf_path)
                if raw_v and _SEMVER_RE.fullmatch(raw_v.strip()):
                    prefill.setdefault("engine_version", raw_v.strip())
                    origins.setdefault("engine_version", Hint(raw_v.strip(), vf_path))

    if provider_region:
        prefill["provider_region"] = provider_region
    if prefill.get("backend_region") or provider_region:
        prefill["region"] = prefill.get("backend_region") or provider_region
    if prefill.get("state_bucket") and prefill.get("state_key"):
        prefill["state_locator"] = f"s3://{prefill['state_bucket']}/{prefill['state_key']}"

    var_files = [
        PurePosixPath(f).name
        for f in sorted(repo_tree.files)
        if not _is_ignored(f) and _dir_of(f) == dir_path and f.endswith((".tfvars", ".tfvars.json"))
    ]
    if var_files:
        prefill.setdefault("var_files", var_files)
        origins["var_files"] = Hint(var_files, ", ".join(_join_dir(dir_path, name) for name in var_files))

    return prefill


def enrich_hcl_unit(
    unit: DetectedUnit, repo_tree: RepoTree, origins: dict[str, Hint] | None = None,
) -> DetectedUnit:
    """Supplement an HCL adapter DetectedUnit's prefill with provider region and state_locator."""
    if unit.engine not in ("terraform", "opentofu"):
        return unit
    extra = _extract_hcl_prefill(unit.path, list(unit.evidence_files), repo_tree, origins)
    merged = {**extra, **unit.prefill}
    if merged.get("state_bucket") and merged.get("state_key") and "state_locator" not in merged:
        merged["state_locator"] = f"s3://{merged['state_bucket']}/{merged['state_key']}"
    if merged == unit.prefill:
        return unit
    return replace(unit, prefill=merged)


def _terragrunt_sources(repo_tree: RepoTree, path: str, visited: frozenset[str]) -> list[tuple[str, dict]]:
    if path in visited or len(visited) >= 12:
        return []
    raw = _safe_read(repo_tree, path)
    if raw is None:
        return []
    doc = _parse_hcl_safe(raw)
    result = [(path, doc)]
    directory = _dir_of(path)
    for include in _hcl_blocks(doc.get("include")):
        configs = [include] if "path" in include else _hcl_blocks(list(include.values()))
        for cfg in configs:
            expression = cfg.get("path")
            if not isinstance(expression, str):
                continue
            parent_search = re.fullmatch(r'\$\{find_in_parent_folders\((?:"([^"/]+)")?\)\}', expression)
            if parent_search:
                name = parent_search[1] or "terragrunt.hcl"
                candidates = (str(parent / name) for parent in PurePosixPath(directory).parents)
                included = next((candidate for candidate in candidates if candidate in repo_tree.files), "")
            else:
                literal_path = expression
                relative_path = re.fullmatch(r'\$\{get_terragrunt_dir\(\)\}/([^$`]+)', expression)
                if relative_path:
                    literal_path = relative_path[1]
                if not _is_literal_str(literal_path) or literal_path.startswith("/"):
                    continue
                included = posixpath.normpath(posixpath.join(directory, literal_path))
            if included in repo_tree.files and not _is_ignored(included):
                result.extend(_terragrunt_sources(repo_tree, included, visited | {path}))
    return result


def detect_terragrunt(repo_tree: RepoTree) -> list[DetectedUnit]:
    """Precedence 1: Detect Terragrunt leaf units and stacks."""
    by_dir: dict[str, list[str]] = {}
    tf_dirs: set[str] = set()
    for rel in sorted(repo_tree.files):
        if _is_ignored(rel):
            continue
        name = PurePosixPath(rel).name
        d = _dir_of(rel)
        if name in ("terragrunt.hcl", "terragrunt.stack.hcl"):
            by_dir.setdefault(d, []).append(rel)
        elif rel.endswith((".tf", ".tf.json", ".tofu")):
            tf_dirs.add(d)

    units: list[DetectedUnit] = []
    for d, marker_files in sorted(by_dir.items()):
        parts = PurePosixPath(d).parts if d != "." else ()
        if any(p.startswith("_envcommon") or p == "_envcommon" for p in parts):
            continue

        is_stack = any(f.endswith("terragrunt.stack.hcl") for f in marker_files)
        tg_hcl = _join_dir(d, "terragrunt.hcl")
        prefill: dict[str, Any] = {}
        is_unit = is_stack or (d in tf_dirs)

        inherited = _terragrunt_sources(repo_tree, tg_hcl, frozenset())
        for _, doc in inherited:
            if any(isinstance(config.get("source"), str) and config["source"].strip()
                   for config in _hcl_blocks(doc.get("terraform"))):
                is_unit = True
            for remote_state in _hcl_blocks(doc.get("remote_state")):
                if remote_state.get("backend") != "s3":
                    continue
                for config in _hcl_blocks(remote_state.get("config")):
                    for key, field in (("bucket", "state_bucket"), ("key", "state_key"), ("region", "region")):
                        value = config.get(key)
                        if _is_literal_str(value):
                            prefill.setdefault(field, value.strip())
            if doc.get("terraform_binary") in ("tofu", "terraform"):
                prefill.setdefault("underlying_engine", "opentofu" if doc["terraform_binary"] == "tofu" else "terraform")
        if not is_unit:
            continue

        tg_ver = _safe_read(repo_tree, _join_dir(d, ".terragrunt-version")) or _safe_read(repo_tree, ".terragrunt-version")
        if tg_ver and _SEMVER_RE.fullmatch(tg_ver.strip()):
            prefill["terragrunt_version"] = tg_ver.strip()
        elif tool_versions := _safe_read(repo_tree, _join_dir(d, ".tool-versions")) or _safe_read(repo_tree, ".tool-versions"):
            version = re.search(r"^terragrunt\s+(\d+\.\d+\.\d+)(?:\s|$)", tool_versions, re.MULTILINE)
            if version:
                prefill["terragrunt_version"] = version[1]
        prefill.setdefault("underlying_engine", "terraform")
        if is_stack:
            prefill["stack_generated"] = True

        evidence = sorted(
            {
                *marker_files,
                *(path for path, _ in inherited),
                *(f for f in repo_tree.files if not _is_ignored(f) and _dir_of(f) == d and f.endswith((".tf", ".tofu"))),
            }
        )
        units.append(
            DetectedUnit(
                engine="terragrunt",
                path=d,
                suggested_workspace="default",
                evidence_files=tuple(evidence),
                prefill=prefill,
            )
        )
    return units


def detect_opentofu(repo_tree: RepoTree, *, ci_roots: frozenset[str] = frozenset()) -> list[DetectedUnit]:
    """Precedence 2a: Detect OpenTofu roots via .tofu, .opentofu-version, encryption block, or registry.opentofu.org."""
    by_dir: dict[str, list[str]] = {}
    has_tofu_ext: set[str] = set()
    has_ot_ver: set[str] = set()
    lockfiles: dict[str, str] = {}

    for rel in sorted(repo_tree.files):
        if _is_ignored(rel):
            continue
        d = _dir_of(rel)
        name = PurePosixPath(rel).name
        if rel.endswith((".tf", ".tf.json", ".tofu")):
            by_dir.setdefault(d, []).append(rel)
            if rel.endswith(".tofu"):
                has_tofu_ext.add(d)
        elif name == ".opentofu-version":
            has_ot_ver.add(d)
        elif name == ".terraform.lock.hcl":
            lockfiles[d] = rel

    if not by_dir:
        return []

    referenced_modules: set[str] = set()
    has_backend: dict[str, bool] = {}
    is_opentofu_dir = has_tofu_ext | ((has_ot_ver | ci_roots) & by_dir.keys())

    for d, lock_rel in lockfiles.items():
        if d in by_dir:
            raw_lock = _safe_read(repo_tree, lock_rel)
            if raw_lock and "registry.opentofu.org/" in raw_lock:
                is_opentofu_dir.add(d)

    if repo_tree.can_read_text():
        for d, files in by_dir.items():
            for rel in files:
                raw = _safe_read(repo_tree, rel)
                if raw is None:
                    continue
                doc = _read_hcl(raw, rel)
                for blk in _hcl_blocks(doc.get("terraform")):
                    if isinstance(blk, dict):
                        if "backend" in blk or "cloud" in blk:
                            has_backend[d] = True
                        if "encryption" in blk:
                            is_opentofu_dir.add(d)
                for mblk in _hcl_blocks(doc.get("module")):
                    if not isinstance(mblk, dict):
                        continue
                    for conf in mblk.values():
                        if isinstance(conf, dict) and isinstance(conf.get("source"), str):
                            src = conf["source"]
                            if src.startswith(("./", "../")):
                                target_dir = posixpath.normpath(posixpath.join(d, src))
                                if target_dir != ".." and not target_dir.startswith("../"):
                                    referenced_modules.add(target_dir)

    units: list[DetectedUnit] = []
    for d in sorted(is_opentofu_dir):
        if d in referenced_modules and not has_backend.get(d, False):
            continue
        evidence = list(sorted(by_dir[d]))
        ot_ver_file = _join_dir(d, ".opentofu-version")
        if ot_ver_file in repo_tree.files and ot_ver_file not in evidence:
            evidence.append(ot_ver_file)
        prefill = _extract_hcl_prefill(d, by_dir[d], repo_tree)
        units.append(
            DetectedUnit(
                engine="opentofu",
                path=d,
                suggested_workspace="default",
                evidence_files=tuple(evidence),
                prefill=prefill,
            )
        )
    return units


def detect_cdk(repo_tree: RepoTree) -> list[DetectedUnit]:
    """Precedence 3: Detect AWS CDK v2 applications via cdk.json."""
    cdk_files = [
        rel
        for rel in sorted(repo_tree.files)
        if not _is_ignored(rel) and PurePosixPath(rel).name == "cdk.json"
    ]
    app_dirs = {_dir_of(path) for path in cdk_files}
    units: list[DetectedUnit] = []
    for cdk_rel in cdk_files:
        d = _dir_of(cdk_rel)
        raw_cdk = _safe_read(repo_tree, cdk_rel)
        if raw_cdk is None:
            continue
        try:
            cdk_doc = json.loads(raw_cdk)
        except (ValueError, RecursionError):
            continue
        if not isinstance(cdk_doc, dict) or not isinstance(cdk_doc.get("app"), str) or not cdk_doc["app"].strip():
            continue

        prefill: dict[str, Any] = {"cdk_app_dir": d}
        ctx = cdk_doc.get("context")
        if isinstance(ctx, dict) and isinstance(ctx.get("@aws-cdk/core:bootstrapQualifier"), str):
            prefill["bootstrap_qualifier"] = ctx["@aws-cdk/core:bootstrapQualifier"]

        evidence = [cdk_rel]
        if _join_dir(d, "package.json") in repo_tree.files:
            prefill["runtime"] = "node20"
            pkg_raw = _safe_read(repo_tree, _join_dir(d, "package.json"))
            if pkg_raw:
                try:
                    pkg = json.loads(pkg_raw)
                    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
                    if isinstance(deps.get("aws-cdk-lib"), str):
                        prefill["cdk_version"] = deps["aws-cdk-lib"]
                except Exception:
                    pass
        elif _join_dir(d, "pyproject.toml") in repo_tree.files or _join_dir(d, "requirements.txt") in repo_tree.files:
            prefill["runtime"] = "python312"
        elif _join_dir(d, "go.mod") in repo_tree.files:
            prefill["runtime"] = "go122"

        ctx_file = _join_dir(d, "cdk.context.json")
        stack_hints: list[str] = []
        if ctx_file in repo_tree.files:
            evidence.append(ctx_file)
            raw_ctx = _safe_read(repo_tree, ctx_file)
            if raw_ctx:
                try:
                    ctx_json = json.loads(raw_ctx)
                    if isinstance(ctx_json, dict):
                        for key in ctx_json:
                            # Context keys often contain region hints like region=us-east-1
                            m_reg = re.search(r"region=([a-z]{2}(?:-[a-z]+)+-[0-9]+)", str(key))
                            if m_reg and "region" not in prefill:
                                prefill["region"] = m_reg.group(1)
                            stack_hints.extend(_CDK_CONTEXT_STACK_RE.findall(key))
                except Exception:
                    pass

        # Static scan of bin/*.ts / app.py for stack IDs (advisory only)
        if repo_tree.can_read_text():
            prefix = "" if d == "." else f"{d}/"
            for rel in sorted(repo_tree.files):
                if _is_ignored(rel) or not rel.startswith(prefix):
                    continue
                if any(str(parent) in app_dirs - {d, "."} for parent in PurePosixPath(rel).parents
                       if str(parent).startswith(prefix)):
                    continue
                if rel.endswith((".ts", ".js", ".py")) and ("/bin/" in f"/{rel}" or PurePosixPath(rel).name in ("app.py", "app.ts")):
                    src = _safe_read(repo_tree, rel)
                    if src:
                        explicit = _CDK_STACK_NAME_RE.findall(src)
                        stack_hints.extend(explicit or [stack for _, stack in _CDK_STACK_RE.findall(src)])

        distinct_stacks = list(dict.fromkeys(stack_hints))
        for stack in distinct_stacks or [None]:
            units.append(DetectedUnit(
                engine="cdk",
                path=d,
                suggested_workspace=stack or "default",
                evidence_files=tuple(sorted(evidence)),
                prefill={**prefill, **({"stack_name": stack, "stack_name_advisory": True} if stack else {})},
            ))
    return units


def _parse_samconfig_envs(raw: str) -> dict[str, dict[str, Any]]:
    try:
        config = tomllib.loads(raw)
    except (ValueError, RecursionError):
        return {}
    return {
        env: params
        for env, entry in config.items()
        if isinstance(entry, dict)
        and isinstance(deploy := entry.get("deploy"), dict)
        and isinstance(params := deploy.get("parameters"), dict)
    }


def _looks_like_sam_template(raw: str) -> bool:
    if "AWS::Serverless-2016-10-31" not in raw:
        return False
    return _is_sam_document(_parse_structured(raw))


def _is_sam_document(doc: dict[str, Any]) -> bool:
    transform = doc.get("Transform")
    transforms = transform if isinstance(transform, list) else [transform]
    return "AWS::Serverless-2016-10-31" in transforms


def detect_sam(repo_tree: RepoTree) -> list[DetectedUnit]:
    """Precedence 4: Detect AWS SAM templates and samconfig.toml environments."""
    samconfigs_by_dir: dict[str, str] = {}
    candidate_templates_by_dir: dict[str, list[str]] = {}

    for rel in sorted(repo_tree.files):
        if _is_ignored(rel) or rel.startswith(".github/"):
            continue
        name = PurePosixPath(rel).name
        d = _dir_of(rel)
        if name == "samconfig.toml":
            samconfigs_by_dir[d] = rel
        elif name in ("template.yaml", "template.yml", "template.json") or rel.endswith((".yaml", ".yml", ".json", ".template")):
            candidate_templates_by_dir.setdefault(d, []).append(rel)

    sam_dirs: dict[str, tuple[str | None, str | None]] = {}
    for d, sc_rel in samconfigs_by_dir.items():
        tpl = next(
            (f for f in candidate_templates_by_dir.get(d, []) if PurePosixPath(f).name in ("template.yaml", "template.yml", "template.json")),
            None,
        )
        sam_dirs[d] = (tpl, sc_rel)

    if repo_tree.can_read_text():
        for d, files in candidate_templates_by_dir.items():
            if d in sam_dirs and sam_dirs[d][0] is not None:
                continue
            for rel in files:
                raw = _safe_read(repo_tree, rel)
                if raw and _looks_like_sam_template(raw):
                    sam_dirs[d] = (rel, samconfigs_by_dir.get(d))
                    break

    units: list[DetectedUnit] = []
    for d, (tpl_rel, sc_rel) in sorted(sam_dirs.items()):
        evidence = [x for x in (tpl_rel, sc_rel) if x]
        envs: dict[str, dict[str, Any]] = {}
        if sc_rel:
            raw_sc = _safe_read(repo_tree, sc_rel)
            if raw_sc:
                envs = _parse_samconfig_envs(raw_sc)

        if not envs:
            envs = {"default": {}}

        for env_name, params in sorted(envs.items()):
            prefill: dict[str, Any] = {"config_env": env_name}
            if tpl_rel:
                prefill["template_path"] = tpl_rel
            if sc_rel:
                prefill["samconfig_path"] = sc_rel
            for key in ("stack_name", "region", "capabilities"):
                value = params.get(key)
                if isinstance(value, str) and value.strip():
                    if key != "region" or _AWS_REGION_RE.fullmatch(value):
                        prefill[key] = value
                elif key == "capabilities" and isinstance(value, list) and all(isinstance(item, str) for item in value):
                    prefill[key] = value
            units.append(
                DetectedUnit(
                    engine="sam",
                    path=d,
                    suggested_workspace=env_name,
                    evidence_files=tuple(sorted(evidence)),
                    prefill=prefill,
                )
            )
    return units


def _cfn_resources(doc: dict[str, Any]) -> list[str]:
    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        return []
    return [
        resource["Type"] for resource in resources.values()
        if isinstance(resource, dict) and isinstance(resource.get("Type"), str)
        and resource["Type"].startswith("AWS::")
    ]


def detect_cloudformation(repo_tree: RepoTree) -> list[DetectedUnit]:
    """Precedence 5: Detect raw CloudFormation YAML/JSON/.template stacks."""
    if not repo_tree.can_read_text():
        # Without file reading we can only safely detect explicit *.template files outside .github/
        units: list[DetectedUnit] = []
        for rel in sorted(repo_tree.files):
            if _is_ignored(rel) or rel.startswith(".github/"):
                continue
            if rel.endswith(".template"):
                units.append(
                    DetectedUnit(
                        engine="cloudformation",
                        path=rel,
                        suggested_workspace="default",
                        evidence_files=(rel,),
                        prefill={"template_path": rel},
                    )
                )
        return units

    units = []
    for rel in sorted(repo_tree.files):
        if _is_ignored(rel) or rel.startswith(".github/"):
            continue
        if not rel.endswith((".yaml", ".yml", ".json", ".template")):
            continue
        name_lower = PurePosixPath(rel).name.lower()
        if name_lower in ("package.json", "package-lock.json", "tsconfig.json", "cdk.json", "cdk.context.json", "docker-compose.yml", "docker-compose.yaml"):
            continue
        raw = _safe_read(repo_tree, rel)
        if not raw or ("AWSTemplateFormatVersion" not in raw and ("Resources" not in raw or "AWS::" not in raw)):
            continue
        doc = _parse_structured(raw)
        if {"apiVersion", "kind"} <= doc.keys() or any(key in doc for key in ("openapi", "swagger", "services")):
            continue
        if _is_sam_document(doc):
            continue
        resources = _cfn_resources(doc)
        if str(doc.get("AWSTemplateFormatVersion")) != "2010-09-09" and not resources:
            continue

        prefill: dict[str, Any] = {"template_path": rel}
        if any(resource.startswith("AWS::IAM::") for resource in resources):
            prefill["capabilities"] = ["CAPABILITY_NAMED_IAM"]
        if isinstance(doc.get("Parameters"), dict):
            prefill["parameters"] = sorted(str(key) for key in doc["Parameters"])
        units.append(
            DetectedUnit(
                engine="cloudformation",
                path=rel,
                suggested_workspace="default",
                evidence_files=(rel,),
                prefill=prefill,
            )
        )
    return units


def detect_pulumi(repo_tree: RepoTree) -> list[DetectedUnit]:
    """Precedence 6: Detect Pulumi projects and stacks."""
    projects: dict[str, str] = {}
    stacks_by_dir: dict[str, list[tuple[str, str]]] = {}

    for rel in sorted(repo_tree.files):
        if _is_ignored(rel):
            continue
        name = PurePosixPath(rel).name
        d = _dir_of(rel)
        if name in ("Pulumi.yaml", "Pulumi.yml"):
            projects[d] = rel
        else:
            m = _PULUMI_STACK_RE.fullmatch(name)
            if m:
                stacks_by_dir.setdefault(d, []).append((m.group(1), rel))

    units: list[DetectedUnit] = []
    for d, proj_rel in sorted(projects.items()):
        base_prefill: dict[str, Any] = {"project_path": d}
        raw_proj = _safe_read(repo_tree, proj_rel)
        if raw_proj:
            proj_doc = _parse_structured(raw_proj)
            runtime = proj_doc.get("runtime")
            if isinstance(runtime, dict):
                runtime = runtime.get("name")
            if isinstance(runtime, str):
                base_prefill["runtime"] = runtime
            backend = proj_doc.get("backend")
            if isinstance(backend, dict) and isinstance(backend.get("url"), str):
                try:
                    url = urlsplit(backend["url"])
                    if url.scheme and not url.username and not url.password:
                        base_prefill["backend_url"] = url._replace(query="", fragment="").geturl()
                except ValueError:
                    pass

        stack_entries = sorted(stacks_by_dir.get(d, []))
        if not stack_entries:
            units.append(
                DetectedUnit(
                    engine="pulumi",
                    path=d,
                    suggested_workspace="default",
                    evidence_files=(proj_rel,),
                    prefill=base_prefill,
                )
            )
            continue

        for stack_name, stack_rel in stack_entries:
            prefill = {**base_prefill, "stack_name": stack_name}
            raw_stack = _safe_read(repo_tree, stack_rel)
            if raw_stack:
                doc = _parse_structured(raw_stack)
                provider = doc.get("secretsprovider")
                if isinstance(provider, str):
                    prefill["secrets_provider"] = provider.partition("?")[0]
                config = doc.get("config")
                if isinstance(config, dict):
                    region = config.get("aws:region")
                    if isinstance(region, str) and _AWS_REGION_RE.fullmatch(region.strip()):
                        prefill["region"] = region.strip()
            units.append(
                DetectedUnit(
                    engine="pulumi",
                    path=d,
                    suggested_workspace=stack_name,
                    evidence_files=(proj_rel, stack_rel),
                    prefill=prefill,
                )
            )
    return units


_FALLBACK_DETECTORS: dict[str, Callable[[RepoTree], list[DetectedUnit]]] = {
    "terragrunt": detect_terragrunt,
    "opentofu": detect_opentofu,
    "cdk": detect_cdk,
    "sam": detect_sam,
    "cloudformation": detect_cloudformation,
    "pulumi": detect_pulumi,
}


def unsupported_engine_compatibility(unit: DetectedUnit, repo_tree: RepoTree) -> CompatibilityReport:
    """Build a valid CompatibilityReport for an engine detected by heuristics but not yet enabled."""
    label = ENGINE_LABELS.get(unit.engine, unit.engine)
    locations = tuple(RuleLocation(path=p) for p in unit.evidence_files[:8])
    rule = CompatibilityRule(
        rule_id="ENGINE_NOT_ENABLED",
        category="restore_support",
        severity="blocker",
        status="fail",
        title=f"{label} engine is not yet enabled",
        message=(
            f"Ballast detected {label} configuration at '{unit.path}', "
            f"but the {label} adapter is planned on the roadmap and not yet enabled in this deployment."
        ),
        locations=locations,
        fix_hint=(
            f"Re-discover this repository after Ballast enables the {label} adapter."
        ),
        affects_capabilities=CAPABILITY_NAMES,
    )
    return build_compatibility_report(
        engine=unit.engine,
        unit_path=unit.path,
        revision=repo_tree.revision,
        rules=[rule],
        base_capabilities={cap: False for cap in CAPABILITY_NAMES},
        prefill=dict(unit.prefill),
    )


def _group_environments(
    ci: list[EnvironmentHints], atlantis: list[EnvironmentHints], fallback_files: list[str],
) -> list[tuple[dict[str, Hint], dict[str, Hint]]]:
    groups: dict[tuple, tuple[dict[str, Hint], dict[str, Hint]]] = {}
    ci_workspaces = {candidate.fields["workspace"].value for candidate in ci}
    for candidate in [*ci, *(project for project in atlantis if project.fields["workspace"].value not in ci_workspaces)]:
        fields = candidate.fields.copy()
        ws = fields["workspace"]
        var_files = fields.get("var_files")
        identity = (
            ws.value, ws.references, ws.source if ws.needs_input and not ws.references else "",
            tuple(var_files.value if var_files and var_files.value is not None else fallback_files),
            var_files.references if var_files else (),
            bool(var_files and var_files.needs_input),
        )
        current, tf_vars = groups.setdefault(identity, ({}, {}))
        for name, hint in fields.items():
            previous = current.get(name)
            if previous and previous.value != hint.value:
                # Different jobs can encode different parameters for the same tuple.
                # Keep the sources visible so the engineer can resolve the conflict.
                origins = sorted(set(previous.source.split(", ")) | {hint.source})
                current[name] = Hint(None, ", ".join(origins), tuple(sorted(set(previous.references + hint.references))))
            else:
                current.setdefault(name, hint)
        for name, hint in candidate.tf_vars.items():
            previous = tf_vars.get(name)
            if previous:
                hint = Hint(None, ", ".join(sorted({previous.source, hint.source})),
                            tuple(sorted(set(previous.references + hint.references))),
                            previous.incomplete or hint.incomplete)
            tf_vars[name] = hint
    for fields, _ in groups.values():
        for project in atlantis:
            if project.fields["workspace"].value == fields["workspace"].value and "engine_version" in project.fields:
                fields.setdefault("engine_version", project.fields["engine_version"])
    return list(groups.values())


def _hcl_environments(
    unit: DetectedUnit, report: CompatibilityReport, supported: bool, repo_tree: RepoTree,
    origins: dict[str, Hint], ci: list[EnvironmentHints], atlantis: list[EnvironmentHints],
) -> list[DiscoveredUnit]:
    metadata_engine = unit.prefill.get("underlying_engine", "terraform") if unit.engine == "terragrunt" else unit.engine
    metadata = infer_root_metadata(repo_tree, unit.path, metadata_engine)
    if unit.engine == "terragrunt":
        # The Terragrunt adapter already reads include chains and version files.
        # Preserve those hints while adding CI origins and backend overrides.
        origins = {name: Hint(value, ", ".join(unit.evidence_files))
                   for name, value in unit.prefill.items()
                   if name in {"state_bucket", "state_key", "region", "state_region", "state_account_id", "underlying_version", "terragrunt_version"}}
        if "region" in origins:
            origins["backend_region"] = origins["region"]
        metadata = {("underlying_version" if name == "engine_version" else name): hint
                    for name, hint in metadata.items()}
    # Backend input files override the backend block, just as init does. Exact
    # root version pins still win over inherited metadata.
    base = {**origins, **metadata}
    groups = _group_environments(ci, atlantis, unit.prefill.get("var_files", []))
    results = []
    for fields, tf_vars in groups or [({}, {})]:
        provenance = {**base, **fields}
        from .account_inference import infer_accounts
        provenance.update(infer_accounts(repo_tree, unit.path, provenance))
        for name in ("engine_version", "underlying_version", "terragrunt_version"):
            version = provenance.get(name)
            if version and version.value and not _SEMVER_RE.fullmatch(version.value):
                provenance[name] = Hint(None, version.source, version.references)
        region = next((provenance[key] for key in ("backend_region", "ci_region", "provider_region")
                       if key in provenance), Hint(None, ""))
        if region.value and not _AWS_REGION_RE.fullmatch(region.value):
            region = Hint(None, region.source)
        if "backend_region" in provenance:
            state_region = provenance["backend_region"]
            provenance["state_region"] = (state_region if not state_region.value or _AWS_REGION_RE.fullmatch(state_region.value)
                                           else Hint(None, state_region.source))
        provenance["region"] = region
        prefill = dict(unit.prefill)
        for name, hint in provenance.items():
            if hint.value is None:
                prefill.pop(name, None)
            else:
                prefill[name] = hint.value
        prefill.pop("state_locator", None)
        bucket = provenance.setdefault("state_bucket", Hint(None, ""))
        key = provenance.setdefault("state_key", Hint(None, ""))
        source = ", ".join(dict.fromkeys(hint.source for hint in (bucket, key) if hint.source))
        locator = f"s3://{bucket.value}/{key.value}" if bucket.value and key.value else None
        provenance["state_locator"] = Hint(locator, source, (*bucket.references, *key.references))
        if locator:
            prefill["state_locator"] = locator
        workspace = fields.get("workspace")
        workspace_name = (workspace.value or "") if workspace else unit.suggested_workspace
        expanded = replace(unit, suggested_workspace=workspace_name, prefill=prefill)
        report_prefill = {**report.prefill, **prefill}
        for name in provenance:
            if name not in prefill:
                report_prefill.pop(name, None)
        results.append(DiscoveredUnit(
            expanded, supported, replace(report, prefill=report_prefill), provenance, tf_vars, bool(groups),
        ))
    return results


def discover_repo(repo_tree: RepoTree) -> list[DiscoveredUnit]:
    """Run registered adapters first, then fallback heuristics in Section 5.1 precedence order.

    Registered adapters ALWAYS take precedence over detection.py heuristics for their engine.
    Cross-engine suppression follows Section 5.1:
      - Terragrunt suppresses OpenTofu and Terraform in the same directory.
      - OpenTofu suppresses Terraform in the same directory.
      - SAM suppresses raw CloudFormation on the same template file.
    """
    from .registry import get_adapter, registered_engines

    repo_tree = replace(repo_tree, files=frozenset(path for path in repo_tree.files if not _is_ignored(path)))
    ci_by_root: dict[tuple[str, str], list[EnvironmentHints]] = {}
    for hint in infer_workflows(repo_tree):
        ci_by_root.setdefault((hint.engine, hint.root), []).append(hint)
    atlantis_by_root: dict[str, list[EnvironmentHints]] = {}
    for hint in infer_atlantis(repo_tree):
        atlantis_by_root.setdefault(hint.root, []).append(hint)
    registered = set(registered_engines())
    results: list[DiscoveredUnit] = []
    terragrunt_dirs: set[str] = set()
    opentofu_dirs: set[str] = set()
    sam_claimed_files: set[str] = set()

    for engine in DETECTION_PRECEDENCE:
        is_supported = engine in registered
        if is_supported:
            adapter = get_adapter(engine)
            raw_units = adapter.detect(repo_tree)
            if engine == "opentofu":
                ci_roots = frozenset(path for kind, path in ci_by_root
                                     if kind == "opentofu" and ("terraform", path) not in ci_by_root)
                if ci_roots:
                    known = {unit.path for unit in raw_units}
                    raw_units.extend(unit for unit in detect_opentofu(repo_tree, ci_roots=ci_roots)
                                     if unit.path in ci_roots and unit.path not in known)
        else:
            detector = _FALLBACK_DETECTORS.get(engine)
            raw_units = detector(repo_tree) if detector is not None else []
            adapter = None

        filtered: list[tuple[DetectedUnit, dict[str, Hint]]] = []
        for unit in raw_units:
            if engine == "opentofu" and unit.path in terragrunt_dirs:
                continue
            if engine == "terraform" and (unit.path in terragrunt_dirs or unit.path in opentofu_dirs):
                continue
            if engine == "cloudformation":
                tpl = str(unit.prefill.get("template_path") or unit.path)
                if tpl in sam_claimed_files or any(f in sam_claimed_files for f in unit.evidence_files):
                    continue
            origins: dict[str, Hint] = {}
            if engine in ("terraform", "opentofu"):
                unit = enrich_hcl_unit(unit, repo_tree, origins)
            filtered.append((unit, origins))

        for unit, origins in filtered:
            if engine == "terragrunt":
                terragrunt_dirs.add(unit.path)
            elif engine == "opentofu":
                opentofu_dirs.add(unit.path)
            elif engine == "sam":
                sam_claimed_files.update(
                    file for file in unit.evidence_files if file.endswith((".yaml", ".yml", ".json", ".template"))
                )
                if isinstance(unit.prefill.get("template_path"), str):
                    sam_claimed_files.add(unit.prefill["template_path"])

            if is_supported and adapter is not None:
                report = adapter.compatibility(unit, repo_tree)
                unread = [path for path in unit.evidence_files if _safe_read(repo_tree, path) is None]
                if unread:
                    rule = CompatibilityRule(
                        rule_id="DISCOVERY_CONTENT_UNAVAILABLE", category="determinism",
                        severity="blocker", status="fail", title="Configuration could not be inspected",
                        message="Discovery could not read all deployment unit evidence within its bounded inventory.",
                        fix_hint="Check repository read access and file sizes, then re-discover before approval.",
                        locations=tuple(RuleLocation(path=path) for path in unread),
                        affects_capabilities=CAPABILITY_NAMES,
                    )
                    report = build_compatibility_report(
                        engine=report.engine, unit_path=report.unit_path, revision=report.revision,
                        rules=[*report.rules, rule], base_capabilities=report.capabilities,
                        prefill=report.prefill,
                    )
                # Ensure enriched prefill is reflected in report.prefill as well
                if unit.prefill and report.prefill != unit.prefill:
                    merged_prefill = {**unit.prefill, **report.prefill}
                    report = replace(report, prefill=merged_prefill)
            else:
                report = unsupported_engine_compatibility(unit, repo_tree)

            if engine in ("terraform", "opentofu", "terragrunt"):
                results.extend(_hcl_environments(
                    unit, report, is_supported, repo_tree, origins,
                    ci_by_root.get((engine, unit.path), []), atlantis_by_root.get(unit.path, []),
                ))
            else:
                results.append(DiscoveredUnit(unit=unit, supported=is_supported, compatibility=report))

    return results
