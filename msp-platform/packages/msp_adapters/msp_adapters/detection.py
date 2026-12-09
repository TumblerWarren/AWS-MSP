"""Multi-engine repository detection heuristics and compatibility fallbacks.

Follows design doc Section 5.1 precedence:
  1. Terragrunt
  2. OpenTofu vs Terraform
  3. AWS CDK
  4. AWS SAM
  5. CloudFormation
  6. Pulumi

When a concrete EngineAdapter is registered in ``msp_adapters.registry``,
its ``detect()`` and ``compatibility()`` methods always take precedence over
the detection-only heuristics in this module.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Callable

from msp_policy.changeset import EngineKind
from msp_policy.compatibility import (
    CAPABILITY_NAMES,
    CompatibilityReport,
    CompatibilityRule,
    RuleLocation,
    build_compatibility_report,
)

from .base import DetectedUnit, RepoTree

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
_SAMCONFIG_ENV_RE = re.compile(r"^\[([A-Za-z0-9_.-]+)\.deploy\.parameters\]\s*$", re.MULTILINE)
_PULUMI_STACK_RE = re.compile(r"^Pulumi\.([A-Za-z0-9_.-]+)\.ya?ml$")


@dataclass(frozen=True)
class DiscoveredUnit:
    """One discovered IaC unit with engine support status and compatibility report."""

    unit: DetectedUnit
    supported: bool
    compatibility: CompatibilityReport


def _is_ignored(rel_path: str) -> bool:
    parts = PurePosixPath(rel_path).parts
    return any(part in IGNORED_DISCOVERY_DIRS for part in parts)


def _safe_read(repo_tree: RepoTree, rel_path: str) -> str | None:
    if not repo_tree.can_read_text():
        return None
    try:
        return repo_tree.read_text(rel_path)
    except Exception:
        return None


def _dir_of(rel_path: str) -> str:
    parent = str(PurePosixPath(rel_path).parent)
    return "." if parent in ("", ".") else parent


def _join_dir(dir_path: str, filename: str) -> str:
    return filename if dir_path == "." else f"{dir_path}/{filename}"


def _parse_hcl_safe(raw: str) -> dict[str, Any]:
    try:
        import hcl2

        doc = hcl2.loads(raw)
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _is_literal_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip()) and "${" not in val


def _extract_hcl_prefill(dir_path: str, files: list[str], repo_tree: RepoTree) -> dict[str, Any]:
    """Extract non-auth prefill hints from HCL/Terraform/OpenTofu files.

    Never extracts account_id, plan_role_arn, or apply_role_arn.
    """
    prefill: dict[str, Any] = {}
    provider_region: str | None = None

    if repo_tree.can_read_text():
        for rel in files:
            raw = _safe_read(repo_tree, rel)
            if raw is None:
                continue
            doc: dict[str, Any]
            if rel.endswith(".tf.json"):
                try:
                    parsed = json.loads(raw)
                    doc = parsed if isinstance(parsed, dict) else {}
                except Exception:
                    doc = {}
            else:
                doc = _parse_hcl_safe(raw)

            for blk in doc.get("terraform") or []:
                if not isinstance(blk, dict):
                    continue
                for be in blk.get("backend") or []:
                    if isinstance(be, dict) and isinstance(be.get("s3"), dict):
                        s3 = be["s3"]
                        for src_k, dst_k in (
                            ("bucket", "state_bucket"),
                            ("key", "state_key"),
                            ("region", "region"),
                            ("workspace_key_prefix", "workspace_key_prefix"),
                        ):
                            val = s3.get(src_k)
                            if _is_literal_str(val):
                                prefill[dst_k] = val.strip()
                req_ver = blk.get("required_version")
                if _is_literal_str(req_ver):
                    prefill.setdefault("required_version", req_ver.strip())

            for pblk in doc.get("provider") or []:
                if not isinstance(pblk, dict):
                    continue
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

        for version_file in (".opentofu-version", ".terraform-version"):
            vf_path = _join_dir(dir_path, version_file)
            if vf_path in repo_tree.files:
                raw_v = _safe_read(repo_tree, vf_path)
                if raw_v and _SEMVER_RE.fullmatch(raw_v.strip()):
                    prefill.setdefault("engine_version", raw_v.strip())

    if "region" not in prefill and provider_region:
        prefill["region"] = provider_region
    if prefill.get("state_bucket") and prefill.get("state_key"):
        prefill["state_locator"] = f"s3://{prefill['state_bucket']}/{prefill['state_key']}"

    var_files = [
        PurePosixPath(f).name
        for f in sorted(repo_tree.files)
        if not _is_ignored(f) and _dir_of(f) == dir_path and f.endswith((".tfvars", ".tfvars.json"))
    ]
    if var_files:
        prefill.setdefault("var_files", var_files)

    return prefill


def enrich_hcl_unit(unit: DetectedUnit, repo_tree: RepoTree) -> DetectedUnit:
    """Supplement an HCL adapter DetectedUnit's prefill with provider region and state_locator."""
    if unit.engine not in ("terraform", "opentofu"):
        return unit
    extra = _extract_hcl_prefill(unit.path, list(unit.evidence_files), repo_tree)
    merged = {**extra, **unit.prefill}
    if merged.get("state_bucket") and merged.get("state_key") and "state_locator" not in merged:
        merged["state_locator"] = f"s3://{merged['state_bucket']}/{merged['state_key']}"
    if merged == unit.prefill:
        return unit
    return DetectedUnit(
        engine=unit.engine,
        path=unit.path,
        suggested_workspace=unit.suggested_workspace,
        evidence_files=unit.evidence_files,
        prefill=merged,
        parent_unit_path=unit.parent_unit_path,
    )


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

        if tg_hcl in repo_tree.files:
            raw = _safe_read(repo_tree, tg_hcl)
            if raw is None:
                # Without readable content, treat root-level terragrunt.hcl without .tf as shared config
                # if child terragrunt.hcl directories exist; otherwise treat as unit.
                has_child_tg = any(
                    other != d and (d == "." or other.startswith(f"{d}/"))
                    for other in by_dir
                )
                is_unit = is_unit or not has_child_tg
            else:
                has_tf_source = bool(re.search(r"\bterraform\s*\{[^}]*\bsource\s*=", raw, re.DOTALL))
                has_include = bool(re.search(r"\binclude\b", raw))
                has_only_parent = (
                    not has_tf_source
                    and not has_include
                    and d not in tf_dirs
                    and bool(re.search(r"\b(?:remote_state|generate)\b", raw))
                )
                if has_tf_source or has_include or d in tf_dirs:
                    is_unit = True
                elif has_only_parent:
                    is_unit = False

                doc = _parse_hcl_safe(raw)
                for rs in doc.get("remote_state") or []:
                    if isinstance(rs, dict) and str(rs.get("backend") or "").lower() == "s3":
                        cfg = rs.get("config")
                        if isinstance(cfg, list) and cfg and isinstance(cfg[0], dict):
                            cfg = cfg[0]
                        if isinstance(cfg, dict):
                            for src_k, dst_k in (("bucket", "state_bucket"), ("key", "state_key"), ("region", "region")):
                                if _is_literal_str(cfg.get(src_k)):
                                    prefill[dst_k] = cfg[src_k].strip()
                if "tofu" in raw.lower():
                    prefill["underlying_engine"] = "opentofu"
                else:
                    prefill["underlying_engine"] = "terraform"

        if not is_unit:
            continue

        tg_ver = _safe_read(repo_tree, _join_dir(d, ".terragrunt-version")) or _safe_read(repo_tree, ".terragrunt-version")
        if tg_ver and _SEMVER_RE.fullmatch(tg_ver.strip()):
            prefill["terragrunt_version"] = tg_ver.strip()
        if is_stack:
            prefill["stack_generated"] = True

        evidence = sorted(
            {
                *marker_files,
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


def detect_opentofu(repo_tree: RepoTree) -> list[DetectedUnit]:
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
    is_opentofu_dir: set[str] = set(has_tofu_ext) | (has_ot_ver & set(by_dir))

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
                if re.search(r"\bencryption\s*\{", raw):
                    is_opentofu_dir.add(d)
                doc = _parse_hcl_safe(raw) if not rel.endswith(".tf.json") else {}
                for blk in doc.get("terraform") or []:
                    if isinstance(blk, dict):
                        if "backend" in blk or "cloud" in blk:
                            has_backend[d] = True
                        if "encryption" in blk:
                            is_opentofu_dir.add(d)
                for mblk in doc.get("module") or []:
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
    units: list[DetectedUnit] = []
    for cdk_rel in cdk_files:
        d = _dir_of(cdk_rel)
        raw_cdk = _safe_read(repo_tree, cdk_rel)
        cdk_doc: dict[str, Any] = {}
        if raw_cdk is not None:
            try:
                parsed = json.loads(raw_cdk)
                if not isinstance(parsed, dict) or "app" not in parsed:
                    continue
                cdk_doc = parsed
            except Exception:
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
                except Exception:
                    pass

        # Static scan of bin/*.ts / app.py for stack IDs (advisory only)
        if repo_tree.can_read_text():
            prefix = "" if d == "." else f"{d}/"
            for rel in sorted(repo_tree.files):
                if _is_ignored(rel) or not rel.startswith(prefix):
                    continue
                if rel.endswith((".ts", ".js", ".py")) and ("/bin/" in f"/{rel}" or PurePosixPath(rel).name in ("app.py", "app.ts")):
                    src = _safe_read(repo_tree, rel)
                    if src:
                        for _, sid in _CDK_STACK_RE.findall(src):
                            if sid not in stack_hints:
                                stack_hints.append(sid)

        if stack_hints:
            prefill["stack_hints"] = stack_hints
            prefill["stack_name"] = stack_hints[0]

        units.append(
            DetectedUnit(
                engine="cdk",
                path=d,
                suggested_workspace=stack_hints[0] if stack_hints else "default",
                evidence_files=tuple(sorted(evidence)),
                prefill=prefill,
            )
        )
    return units


def _parse_samconfig_envs(raw: str) -> dict[str, dict[str, Any]]:
    """Lightweight parser for samconfig.toml [<env>.deploy.parameters] sections."""
    envs: dict[str, dict[str, Any]] = {}
    matches = list(_SAMCONFIG_ENV_RE.finditer(raw))
    for idx, m in enumerate(matches):
        env_name = m.group(1)
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
        section = raw[start:end]
        params: dict[str, Any] = {}
        for line in section.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            k, _, v = stripped.partition("=")
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key in ("stack_name", "region", "capabilities", "parameter_overrides", "template_file"):
                params[key] = val
        envs[env_name] = params
    return envs


def _looks_like_sam_template(raw: str) -> bool:
    return "AWS::Serverless-2016-10-31" in raw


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
            for key in ("stack_name", "region", "capabilities", "parameter_overrides"):
                if params.get(key):
                    if key == "region" and not _AWS_REGION_RE.fullmatch(str(params[key])):
                        continue
                    prefill[key] = params[key]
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


def _is_non_cfn_manifest(raw: str) -> bool:
    """Exclude K8s manifests, Docker Compose, OpenAPI/Swagger."""
    if re.search(r"^\s*apiVersion\s*:", raw, re.MULTILINE) and re.search(r"^\s*kind\s*:", raw, re.MULTILINE):
        return True
    if re.search(r"^\s*(?:openapi|swagger)\s*:", raw, re.MULTILINE):
        return True
    if re.search(r"^\s*services\s*:", raw, re.MULTILINE) and not re.search(r"AWSTemplateFormatVersion|AWS::", raw):
        return True
    return False


def _looks_like_cfn_template(raw: str) -> bool:
    if _looks_like_sam_template(raw) or _is_non_cfn_manifest(raw):
        return False
    if "AWSTemplateFormatVersion" in raw and "2010-09-09" in raw:
        return True
    has_resources = bool(re.search(r'(?:^|\n)\s*"?Resources"?\s*:', raw))
    has_aws_type = bool(re.search(r'"?Type"?\s*:\s*"?AWS::[A-Za-z0-9]+::[A-Za-z0-9]+', raw))
    return has_resources and has_aws_type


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
        if not raw or not _looks_like_cfn_template(raw):
            continue

        prefill: dict[str, Any] = {"template_path": rel}
        if "AWS::IAM::" in raw:
            prefill["capabilities"] = ["CAPABILITY_NAMED_IAM"]
        # Extract parameter names if parseable as JSON or simple YAML
        try:
            import yaml

            class _CfnSafeLoader(yaml.SafeLoader):
                pass

            def _unknown_tag(loader: yaml.Loader, tag_suffix: str, node: yaml.Node) -> Any:
                if isinstance(node, yaml.ScalarNode):
                    return loader.construct_scalar(node)
                if isinstance(node, yaml.SequenceNode):
                    return loader.construct_sequence(node)
                if isinstance(node, yaml.MappingNode):
                    return loader.construct_mapping(node)
                return None

            _CfnSafeLoader.add_multi_constructor("!", _unknown_tag)
            doc = yaml.load(raw, Loader=_CfnSafeLoader)
            if isinstance(doc, dict) and isinstance(doc.get("Parameters"), dict):
                prefill["parameters"] = sorted(str(k) for k in doc["Parameters"])
        except Exception:
            pass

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
            try:
                import yaml

                proj_doc = yaml.safe_load(raw_proj)
                if isinstance(proj_doc, dict):
                    rt = proj_doc.get("runtime")
                    if isinstance(rt, str):
                        base_prefill["runtime"] = rt
                    elif isinstance(rt, dict) and isinstance(rt.get("name"), str):
                        base_prefill["runtime"] = rt["name"]
                    be = proj_doc.get("backend")
                    if isinstance(be, dict) and isinstance(be.get("url"), str):
                        base_prefill["backend_url"] = be["url"]
            except Exception:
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
                try:
                    import yaml

                    sdoc = yaml.safe_load(raw_stack)
                    if isinstance(sdoc, dict):
                        if isinstance(sdoc.get("secretsprovider"), str):
                            prefill["secrets_provider"] = sdoc["secretsprovider"]
                        cfg = sdoc.get("config")
                        if isinstance(cfg, dict):
                            reg = cfg.get("aws:region")
                            if isinstance(reg, str) and _AWS_REGION_RE.fullmatch(reg.strip()):
                                prefill["region"] = reg.strip()
                except Exception:
                    pass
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
            f"MSP detected {label} configuration at '{unit.path}', "
            f"but the {label} adapter is planned on the roadmap and not yet enabled in this deployment."
        ),
        locations=locations,
        fix_hint=(
            f"No changes are required in your repository right now. "
            f"Once the {label} adapter is enabled in MSP, re-discover this repository to onboard this unit."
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


def discover_repo(repo_tree: RepoTree) -> list[DiscoveredUnit]:
    """Run registered adapters first, then fallback heuristics in Section 5.1 precedence order.

    Registered adapters ALWAYS take precedence over detection.py heuristics for their engine.
    Cross-engine suppression follows Section 5.1:
      - Terragrunt suppresses OpenTofu and Terraform in the same directory.
      - OpenTofu suppresses Terraform in the same directory.
      - SAM suppresses raw CloudFormation on the same template file.
    """
    from .registry import get_adapter, registered_engines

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
        else:
            detector = _FALLBACK_DETECTORS.get(engine)
            raw_units = detector(repo_tree) if detector is not None else []
            adapter = None

        filtered: list[DetectedUnit] = []
        for unit in raw_units:
            if engine == "opentofu" and unit.path in terragrunt_dirs:
                continue
            if engine == "terraform" and (unit.path in terragrunt_dirs or unit.path in opentofu_dirs):
                continue
            if engine == "cloudformation":
                tpl = str(unit.prefill.get("template_path") or unit.path)
                if tpl in sam_claimed_files or any(f in sam_claimed_files for f in unit.evidence_files):
                    continue
            if engine in ("terraform", "opentofu"):
                unit = enrich_hcl_unit(unit, repo_tree)
            filtered.append(unit)

        for unit in filtered:
            if engine == "terragrunt":
                terragrunt_dirs.add(unit.path)
            elif engine == "opentofu":
                opentofu_dirs.add(unit.path)
            elif engine == "sam":
                sam_claimed_files.update(unit.evidence_files)
                if isinstance(unit.prefill.get("template_path"), str):
                    sam_claimed_files.add(unit.prefill["template_path"])

            if is_supported and adapter is not None:
                report = adapter.compatibility(unit, repo_tree)
                # Ensure enriched prefill is reflected in report.prefill as well
                if unit.prefill and report.prefill != unit.prefill:
                    merged_prefill = {**unit.prefill, **report.prefill}
                    report = CompatibilityReport(
                        schema_version=report.schema_version,
                        engine=report.engine,
                        unit_path=report.unit_path,
                        revision=report.revision,
                        evaluated_at=report.evaluated_at,
                        overall_status=report.overall_status,
                        capabilities=dict(report.capabilities),
                        prefill=merged_prefill,
                        rules=report.rules,
                    )
            else:
                report = unsupported_engine_compatibility(unit, repo_tree)

            results.append(DiscoveredUnit(unit=unit, supported=is_supported, compatibility=report))

    return results
