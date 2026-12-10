"""Trusted central runner dispatcher for onboarded AWS IaC repositories.

Never executed from a target checkout. Resolves the configured EngineAdapter
(defaulting to ``engine="terraform"``) from ``msp_adapters`` and enforces
two-phase prepare/execution boundaries, least-privilege IAM session policies,
and deterministic ``msp_policy`` gates.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
from contextlib import redirect_stdout
from dataclasses import asdict
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
_CANDIDATE_PACKAGE_DIRS = (
    _SCRIPTS_DIR.parent / "packages" / "msp_policy",
    _SCRIPTS_DIR.parent / "packages" / "msp_adapters",
)
for _p in (str(_SCRIPTS_DIR), *(str(d) for d in _CANDIDATE_PACKAGE_DIRS if d.is_dir())):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from msp_adapters import (  # noqa: E402
    BoundUnit,
    ExecutionContext,
    RepoTree,
    ReviewedArtifact,
    RevisionSpec,
    get_adapter,
)
from msp_adapters.hcl_base import (  # noqa: E402
    _ARN_RE,
    _SAFE_BACKEND_KEYS,
    _SAFE_EXACT_RESOURCES,
    _SAFE_PROVIDERS,
    _SAFE_RESOURCE_PREFIXES,
    _SAFE_TOP_BLOCKS,
    approved_module_namespaces as _approved_module_namespaces,
    bound_unit_to_target,
    check_approved_role,
    check_state as _check_state,
    checked_path,
    copy_config,
    dependency_digest,
    dependency_evidence,
    prepare_dependencies,
    effective_state_key,
    has_remote_modules as _has_remote_modules,
    init_and_check_state as _init_and_check_state,
    inspect_tf_doc as _inspect_tf_doc,
    is_allowed_provider_source as _is_allowed_provider_source,
    is_allowed_tf_type as _is_allowed_tf_type,
    is_git_ancestor as _is_git_ancestor,
    module_namespace as _module_namespace,
    parse_target as _parse_hcl_target,
    plan_session_policy,
    require,
    run_tf_docker,
    scan_downloaded_modules as _scan_downloaded_modules,
    scan_module_file as _scan_module_file,
    target_to_bound_unit as _hcl_target_to_bound_unit,
    tf_root_in as _tf_root_in,
    validate_lockfile as _validate_lockfile,
    var_args as _var_args,
    verify_checkout_revision as _verify_checkout_revision,
    workspace_key_prefix as _workspace_key_prefix,
)
from msp_policy import (  # noqa: E402
    StateSnapshot,
    UnitIdentity,
    drift_entries,
    evaluate,
    redact_changeset,
    redact_plan,
    resolve_approved_adoptions,
    to_markdown,
)
from msp_policy.coverage import adoption_coverage, is_pinned_registry_module  # noqa: E402
from msp_policy.operation import validate_current_operation  # noqa: E402
from msp_policy.plan import resource_changes  # noqa: E402
from msp_policy.static_check import run_git_static_check  # noqa: E402
from msp_policy.workspace import (  # noqa: E402
    _check_workspace as _ws_check_unused,  # noqa: F401
    _compare,
    compare_plan_revisions,
    _review,
    _target_args,
    _verify,
)

# Re-export symbols expected by verify_target.py and test_central_runner.py
__all__ = [
    "adoption_coverage",
    "bound_unit_to_target",
    "check_approved_role",
    "checked_path",
    "copy_config",
    "drift_entries",
    "effective_state_key",
    "evaluate",
    "is_pinned_registry_module",
    "parse_target",
    "plan_session_policy",
    "redact_changeset",
    "redact_plan",
    "require",
    "resolve_approved_adoptions",
    "run_tf_docker",
    "target_to_bound_unit",
    "to_markdown",
]


_CFN_ENGINES = {"cloudformation", "sam", "cdk"}
_PULUMI = "pulumi"
# Engines that cannot adopt attributes and require a complete reviewed baseline.
_NON_HCL_GATED = _CFN_ENGINES | {_PULUMI}


def parse_target(raw, *, require_revision=False, require_apply_role=False):
    target = json.loads(raw) if isinstance(raw, str) else dict(raw)
    engine = _resolve_engine(target)
    if engine == _PULUMI:
        unit = get_adapter(engine).validate_binding({k: v for k, v in target.items() if k != "terraform_version"})
        require(not require_revision or bool(unit.revision), "Pulumi target revision is required")
        require(not require_apply_role or bool(unit.apply_role_arn), "Pulumi apply role is required")
        return {
            **target, "root": unit.identity.path, "workspace": unit.identity.workspace, "branch": unit.branch,
            "repo": unit.identity.repo, "revision": unit.revision, "terraform_version": "",
        }
    if engine not in _CFN_ENGINES:
        return _parse_hcl_target(raw, require_revision=require_revision, require_apply_role=require_apply_role)
    unit = get_adapter(engine).validate_binding(target)
    require(not require_revision or bool(unit.revision), "CloudFormation target revision is required")
    require(not require_apply_role or bool(unit.apply_role_arn), "CloudFormation apply role is required")
    return {
        **target, "root": unit.identity.path, "workspace": unit.identity.workspace, "branch": unit.branch,
        "repo": unit.identity.repo, "revision": unit.revision, "terraform_version": "",
    }


def target_to_bound_unit(target, *, engine="terraform"):
    if engine == _PULUMI:
        return get_adapter(engine).validate_binding({k: v for k, v in target.items() if k != "terraform_version"})
    if engine in _CFN_ENGINES:
        binding = {key: value for key, value in target.items() if key != "terraform_version"}
        return get_adapter(engine).validate_binding(binding)
    return _hcl_target_to_bound_unit(target, engine=engine)


def _resolve_engine(target: dict[str, Any]) -> str:
    env_engine = os.environ.get("MSP_ENGINE", "").strip().lower()
    tgt_engine = str(target.get("engine") or "").strip().lower()
    if env_engine and tgt_engine and env_engine != tgt_engine:
        raise ValueError(f"Workflow engine {env_engine!r} disagrees with target engine {tgt_engine!r}.")
    return env_engine or tgt_engine or "terraform"


def _write_github_outputs(pairs: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as stream:
        for k, v in pairs.items():
            stream.write(f"{k}={v}\n")


def _restore_target_addresses() -> tuple[str, ...]:
    if os.environ.get("TARGETED_RESTORE", "").lower() != "true":
        return ()
    buf = io.StringIO()
    with redirect_stdout(buf):
        _target_args()
    return tuple(line.removeprefix("-target=").strip() for line in buf.getvalue().splitlines() if line.strip())


def _restore_target_flags() -> list[str]:
    if os.environ.get("TARGETED_RESTORE", "").lower() != "true":
        return []
    buf = io.StringIO()
    with redirect_stdout(buf):
        _target_args()
    return [line for line in buf.getvalue().splitlines() if line.strip()]


def cmd_drift_inputs(target: dict[str, Any]) -> None:
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    check_approved_role(unit.plan_role_arn, kind="plan")
    _write_github_outputs(
        {
            "repo": target["repo"],
            "branch": target.get("branch") or "main",
            "region": target["region"],
            "account_id": target["account_id"],
            "plan_role_arn": target["plan_role_arn"],
            "terraform_version": target.get("terraform_version", ""),
            "policy": json.dumps(adapter.session_policy(unit, "drift"), separators=(",", ":")),
        }
    )


def cmd_drift_prepare(target: dict[str, Any]) -> None:
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    source = Path("candidate").resolve()
    commit_sha = _verify_checkout_revision(source, target)
    temp = Path(os.environ["RUNNER_TEMP"])
    ctx = ExecutionContext(
        repo_dir=source,
        work_dir=temp,
        out_dir=Path("out"),
        aws_credentials_active=False,
    )
    prep = adapter.prepare(unit, RevisionSpec(commit_sha=commit_sha, mode="update"), ctx)
    # Preserve historical projection path in RUNNER_TEMP for workflow continuity
    proj_path = Path(prep["projection"])
    legacy_proj = temp / "msp-projection"
    if proj_path != legacy_proj:
        if legacy_proj.exists():
            import shutil
            shutil.rmtree(legacy_proj)
        proj_path.rename(legacy_proj)
    (temp / "region-vars.json").write_text(json.dumps(prep.get("region_vars") or []), encoding="utf-8")
    _write_github_outputs({"commit_sha": commit_sha})


def cmd_drift_plan(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    temp = Path(os.environ["RUNNER_TEMP"])
    projection = temp / "msp-projection"
    region_vars = json.loads((temp / "region-vars.json").read_text(encoding="utf-8"))

    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = ExecutionContext(
        repo_dir=Path("candidate").resolve(),
        work_dir=temp,
        out_dir=out_dir,
        aws_credentials_active=True,
        metadata={
            "projection": str(projection),
            "region_vars": region_vars,
            "commit_sha": os.environ["MSP_COMMIT_SHA"],
            "tf_runner": run_tf_docker,
            **(_pulumi_runtime(adapter, unit, target) if engine == _PULUMI else {}),
        },
    )
    cs = adapter.drift(unit, ctx)
    cs_redacted = redact_changeset(cs)
    raw_plan = ctx.metadata.get("last_raw_plan")
    redacted = redact_plan(raw_plan) if isinstance(raw_plan, dict) else cs_redacted.to_dict()
    entries = drift_entries(cs_redacted) if raw_plan is None else drift_entries(redacted)

    meta = {
        "workflow": "central-drift-check",
        "engine": engine,
        "repo": target["repo"].lower(),
        "correlation_id": os.environ.get("MSP_CORRELATION_ID", ""),
        "commit_sha": os.environ["MSP_COMMIT_SHA"],
        "ref": f"refs/heads/{target.get('branch') or 'main'}",
        "run_id": os.environ["GITHUB_RUN_ID"],
        "root_dir": target["root"],
        "workspace": target["workspace"],
        "target_id": target.get("target_id"),
        "account_id": account,
        "region": target["region"],
        "state_serial": cs.state.serial,
        "state_lineage": cs.state.lineage,
        "state_digest": cs.state.state_digest,
        "terraform_version": redacted.get("terraform_version") or cs.unit.engine_version,
        "drift_count": len(entries),
        "generated_at": redacted.get("timestamp") or cs.timestamp,
        "dependencies": dependency_evidence(projection),
    }
    drift_list = [e.to_dict() for e in entries]
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, separators=(",", ":")), encoding="utf-8")
    (out_dir / "changeset.redacted.json").write_text(json.dumps(cs_redacted.to_dict(), separators=(",", ":")), encoding="utf-8")
    (out_dir / "meta.json").write_text(json.dumps(meta, separators=(",", ":")), encoding="utf-8")
    (out_dir / "drift.json").write_text(json.dumps(drift_list, separators=(",", ":")), encoding="utf-8")
    report = {"plan.redacted.json": redacted, "meta.json": meta, "drift.json": drift_list}
    (out_dir / "report.json").write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")


def cmd_pr_prepare(target: dict[str, Any]) -> None:
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    check_approved_role(unit.plan_role_arn, kind="plan")
    repo_dir = Path("candidate").resolve()
    base_sha = os.environ["BASE_SHA"]
    head_sha = os.environ["HEAD_SHA"]
    branch = os.environ["PR_BRANCH"]
    _verify_checkout_revision(repo_dir, target, head_sha=base_sha)
    temp = Path(os.environ["RUNNER_TEMP"])
    merge_wt = temp / "msp-merge-wt"
    base_wt = temp / "msp-base-wt"
    for wt in (merge_wt, base_wt):
        if wt.exists():
            subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt)], check=False)

    subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(base_wt), base_sha], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(merge_wt), base_sha], check=True)
    subprocess.run(
        ["git", "-C", str(merge_wt), "-c", "user.name=ci", "-c", "user.email=ci@local", "merge", "--no-commit", "--no-ff", head_sha],
        check=True,
    )
    merged_tree = subprocess.check_output(["git", "-C", str(merge_wt), "write-tree"], text=True).strip()
    diff = subprocess.check_output(
        ["git", "-C", str(repo_dir), "diff", "--name-only", "--no-renames", "-z", base_sha, merged_tree],
        text=True,
        encoding="utf-8",
    ).split("\0")

    require(branch.startswith("msp/drift-fix-"), "Central PR gate expects an msp/drift-fix- branch.")
    if engine == _PULUMI:
        _prepare_pulumi_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt,
                           base_sha, head_sha, merged_tree, [p for p in diff if p])
        return
    if engine in _CFN_ENGINES:
        _prepare_cfn_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt,
                        base_sha, head_sha, merged_tree, [p for p in diff if p])
        return
    hit, allowed = adoption_coverage(
        repo_dir,
        base_sha,
        merged_tree,
        (target["root"],),
        diff,
        fallback_keys={target["root"]: target["state_key"]},
        allow_version_ranges=True,
        allowed_registries=adapter.allowed_registries,
        file_suffixes=(".tf", ".tf.json", ".tofu", ".tofu.json") if engine == "opentofu" else (".tf", ".tf.json"),
    )
    require(bool(hit), "Drift-fix PR has no affected registered Terraform root.")
    static_res = adapter.static_security_check(
        unit,
        repo_dir,
        base_sha,
        merged_tree,
        [p for p in diff if p],
        mode="bot",
        protect_adoption=False,
    )
    require(not static_res.errors, "Pre-credential security check failed:\n" + "\n".join(static_res.errors))

    base_proj = temp / "msp-base-projection"
    head_proj = temp / "msp-head-projection"
    base_rvars = copy_config(base_wt, base_proj, target, allow_import_blocks=True)
    head_rvars = copy_config(merge_wt, head_proj, target, allow_import_blocks=True)
    if os.environ.get("MSP_SCOPED_SESSIONS") == "1":
        base_dependencies = prepare_dependencies(base_proj, target, runner=run_tf_docker)
        head_dependencies = prepare_dependencies(head_proj, target, runner=run_tf_docker)
        require(base_dependencies == head_dependencies, "PR dependency resolution differs from the baseline")
    (temp / "pr-meta.json").write_text(
        json.dumps(
            {
                "merged_tree": merged_tree,
                "allowed_roots": sorted(allowed),
                "private_edits": bool(hit[0]["private_edits"]),
                "base_region_vars": base_rvars,
                "head_region_vars": head_rvars,
            }
        ),
        encoding="utf-8",
    )
    _write_github_outputs(
        {
            "merged_tree": merged_tree,
            "private_edits": "true" if hit[0]["private_edits"] else "false",
            "region": target["region"],
            "account_id": target["account_id"],
            "plan_role_arn": target["plan_role_arn"],
            "policy": json.dumps(adapter.session_policy(unit, "preview"), separators=(",", ":")),
        }
    )


def _prepare_cfn_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt, base_sha, head_sha, merged_tree, diff):
    require(bool(diff), "Drift-fix PR has no changes for the bound stack.")
    static = adapter.static_security_check(
        unit, repo_dir, base_sha, merged_tree, diff, mode="bot", protect_adoption=False,
    )
    require(not static.errors, "Pre-credential security check failed:\n" + "\n".join(static.errors))
    types = set()
    for label, checkout, revision in (("base", base_wt, base_sha), ("head", merge_wt, head_sha)):
        projection = temp / f"msp-{label}-projection"
        ctx = ExecutionContext(checkout, temp, Path("out"), False, metadata={"projection": projection})
        prep = adapter.prepare(unit, RevisionSpec(revision, "update"), ctx)
        types.update(prep["resource_types"])
    if unit.identity.engine == "cdk":
        base, head = [adapter._prepared(ExecutionContext(
            repo_dir, temp, Path("out"), False, metadata={"projection": temp / f"msp-{label}-projection"},
        )) for label in ("base", "head")]
        affected = {name for name in base["assembly"].keys() | head["assembly"].keys()
                    if base["assembly"].get(name) != head["assembly"].get(name)}
        require(not affected - {head["assembly_stack"]}, "CDK PR changes additional stacks without approval.")
    (temp / "pr-meta.json").write_text(json.dumps({
        "merged_tree": merged_tree, "allowed_roots": [unit.identity.path], "private_edits": True,
        "base_region_vars": [], "head_region_vars": [],
    }), encoding="utf-8")
    _write_github_outputs({
        "merged_tree": merged_tree, "private_edits": "true", "region": unit.identity.region,
        "account_id": unit.identity.account_id, "plan_role_arn": unit.plan_role_arn,
        "policy": json.dumps(adapter.session_policy(unit, "preview", state_resource_types=types), separators=(",", ":")),
    })


def _prepare_pulumi_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt, base_sha, head_sha, merged_tree, diff):
    require(bool(diff), "Drift-fix PR has no changes for the bound Pulumi project.")
    static = adapter.static_security_check(
        unit, repo_dir, base_sha, merged_tree, diff, mode="bot", protect_adoption=False,
    )
    require(not static.errors, "Pre-credential security check failed:\n" + "\n".join(static.errors))
    tree, _ = adapter._git_tree(repo_dir, merged_tree)
    blast = adapter.consumers(tree, base_sha, merged_tree, diff, [unit])
    require(unit in blast.affected_registered, "Drift-fix PR does not change the bound Pulumi stack.")
    require(not blast.affected_unregistered and not blast.opaque_dependencies and not blast.trust_boundary_violations,
            "Drift-fix PR touches unregistered stacks or unresolvable imports. Plan every consumer or block.")
    types = set(unit.engine_config.get("resource_types", ()))
    for label, checkout, revision in (("base", base_wt, base_sha), ("head", merge_wt, head_sha)):
        ctx = ExecutionContext(checkout, temp, Path("out"), False,
                               metadata={"projection": temp / f"msp-{label}-projection", "execute_program": True})
        prep = adapter.prepare(unit, RevisionSpec(revision, "update"), ctx)
        types.update(prep["resource_types"])
    (temp / "pr-meta.json").write_text(json.dumps({
        "merged_tree": merged_tree, "allowed_roots": [unit.identity.path], "private_edits": True,
        "base_region_vars": [], "head_region_vars": [],
    }), encoding="utf-8")
    _write_github_outputs({
        "merged_tree": merged_tree, "private_edits": "true", "region": unit.identity.region,
        "account_id": unit.identity.account_id, "plan_role_arn": unit.plan_role_arn,
        "policy": json.dumps(adapter.session_policy(unit, "preview", state_resource_types=types), separators=(",", ":")),
    })


def _pulumi_runtime(adapter, unit, target) -> dict[str, Any]:
    """Runner-only inputs for Pulumi containers: the passphrase secret, fetched with its own narrow session."""
    ref = unit.engine_config.get("passphrase_secret_ref")
    if not ref:
        return {}
    from msp_adapters.runner_credentials import fetch_secret_env
    from msp_adapters.session_policy import validate_secret_var_allowed

    source = "secretsmanager" if ref.startswith("arn:aws:secretsmanager:") else "ssm"
    scope = {"region": unit.identity.region, "account_id": unit.identity.account_id,
             "plan_role_arn": unit.plan_role_arn}
    validate_secret_var_allowed(source, ref, scope)
    values, _ = fetch_secret_env({**scope, "secret_vars": [{"name": "PULUMI_CONFIG_PASSPHRASE", "source": source, "ref": ref}]},
                                 adapter.passphrase_session_policy(unit))
    return {"secret_env": {"PULUMI_CONFIG_PASSPHRASE": values["TF_VAR_PULUMI_CONFIG_PASSPHRASE"]}}


def cmd_pr_op_check(target: dict[str, Any]) -> None:
    temp = Path(os.environ["RUNNER_TEMP"])
    intent_path = temp / "msp-intent.json"
    intent = json.loads(intent_path.read_text(encoding="utf-8"))
    validate_current_operation(intent, os.environ.get("MSP_OPERATION_REGION") or target["region"])
    pr_meta_path = temp / "pr-meta.json"
    if _resolve_engine(target) in _NON_HCL_GATED:
        require("approved_adoptions" not in intent, "Attribute adoption is unsupported for this engine.")
    elif "approved_adoptions" in intent and pr_meta_path.is_file():
        pr_meta = json.loads(pr_meta_path.read_text(encoding="utf-8"))
        base_sha = os.environ.get("BASE_SHA") or intent.get("base_sha") or ""
        merged_tree = pr_meta.get("merged_tree") or ""
        allowed_roots = pr_meta.get("allowed_roots") or [target["root"]]
        if base_sha and merged_tree:
            adopt_res = run_git_static_check(
                base_sha,
                merged_tree,
                allowed_roots=allowed_roots,
                repo_dir=Path("candidate").resolve(),
                protect_adoption=True,
            )
            require(
                not adopt_res["errors"],
                "Adoption suppression check failed:\n" + "\n".join(adopt_res["errors"]),
            )
    (temp / "msp-op-checked.json").write_text(
        json.dumps(intent, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def cmd_pr_gate(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    temp = Path(os.environ["RUNNER_TEMP"])
    pr_meta = json.loads((temp / "pr-meta.json").read_text(encoding="utf-8"))
    intent_path = temp / "msp-intent.json"
    intent = json.loads(intent_path.read_text(encoding="utf-8"))
    checked_path_file = temp / "msp-op-checked.json"
    require(checked_path_file.is_file(), "Operation approval check output missing.")
    checked = json.loads(checked_path_file.read_text(encoding="utf-8"))
    require(checked == intent, "Operation approval verification mismatch.")

    for key, val in {
        "repo": target["repo"].lower(),
        "branch": os.environ["PR_BRANCH"],
        "head_sha": os.environ["HEAD_SHA"],
        "base_sha": os.environ["BASE_SHA"],
        "account_id": account,
        "region": target["region"],
        "root_dir": target["root"],
    }.items():
        require(bool(val) and intent.get(key) == val, f"Approval record {key} does not match CI identity.")
    if engine in _NON_HCL_GATED:
        require("approved_adoptions" not in intent, "Attribute adoption is unsupported for this engine.")
        require(intent.get("workspace") == unit.identity.workspace, "Approval workspace differs from the bound stack.")
    elif "approved_adoptions" in intent:
        require(pr_meta["private_edits"], "Use a caller-level change inside the reviewed root.")
        require(
            intent.get("workspace") == target["workspace"]
            and isinstance(intent.get("state_lineage"), str)
            and type(intent.get("state_serial")) is int,
            "Adoption approval is missing the reviewed workspace state identity.",
        )

    head_proj = temp / "msp-head-projection"
    base_proj = temp / "msp-base-projection"
    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = ExecutionContext(
        repo_dir=Path("candidate").resolve(),
        work_dir=temp,
        out_dir=out_dir,
        aws_credentials_active=True,
        metadata={
            "projection": str(head_proj),
            "region_vars": pr_meta["head_region_vars"],
            "baseline_projection": str(base_proj),
            "baseline_region_vars": pr_meta["base_region_vars"],
            "expected_lineage": intent.get("state_lineage") if "approved_adoptions" in intent else None,
            "expected_serial": intent.get("state_serial") if "approved_adoptions" in intent else None,
            "tf_runner": run_tf_docker,
            **(_pulumi_runtime(adapter, unit, target) if engine == _PULUMI else {}),
        },
    )
    try:
        preview_res = adapter.preview(
            unit,
            RevisionSpec(
                commit_sha=os.environ["HEAD_SHA"],
                mode="update",
                baseline_commit_sha=os.environ["BASE_SHA"],
                allow_import_blocks=True,
            ),
            ctx,
        )
    except ValueError as exc:
        if "changed. Sync a fresh scan" in str(exc):
            raise ValueError("Reviewed Terraform state changed. Sync a fresh scan and review again.") from exc
        raise

    raw_head = ctx.metadata.get("last_raw_plan")
    redacted = redact_plan(raw_head) if isinstance(raw_head, dict) else redact_changeset(preview_res.changeset).to_dict()
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, indent=2, default=str), encoding="utf-8")
    (out_dir / "changeset.redacted.json").write_text(
        json.dumps(redact_changeset(preview_res.changeset).to_dict(), indent=2, default=str),
        encoding="utf-8",
    )

    approved_adoptions = resolve_approved_adoptions(intent, mode="update")
    eval_target: Any = raw_head if isinstance(raw_head, dict) else preview_res.changeset
    eval_base: Any = ctx.metadata.get("last_raw_baseline") if isinstance(ctx.metadata.get("last_raw_baseline"), dict) else preview_res.baseline_changeset
    if engine in _NON_HCL_GATED:
        require(eval_base is not None and eval_base.completeness.complete,
                "The baseline could not be reviewed.")
    result = evaluate(
        eval_target,
        "update",
        intent.get("approved_addresses") or [],
        expected_drift_hash=intent.get("expected_drift_hash") or None,
        allow_create=intent.get("allow_create") is True,
        baseline_plan=eval_base,
        allow_scoped_changes=intent.get("allow_scoped_changes") is True,
        scoped_custom_addresses=intent.get("scoped_custom_addresses") or [],
        allowed_imports=intent.get("allowed_imports") or [],
        approved_creates=intent.get("approved_creates") or [],
        approved_replaces=intent.get("approved_replaces") or [],
        expected_values=intent.get("expected_values") or [],
        approved_adoptions=approved_adoptions,
        approved_companions=intent.get("approved_companions") or [],
        acknowledged_high_risk=intent.get("acknowledged_high_risk") or [],
    )
    (out_dir / "policy.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    summary = f"## Stack: `{target['root']}` (`{os.environ['HEAD_SHA'][:8]}` ← `{os.environ['BASE_SHA'][:8]}`)\n" + to_markdown(result)
    (out_dir / "summary.md").write_text(summary, encoding="utf-8")
    if result["decision"] != "allow":
        raise SystemExit(2)


def cmd_restore_inputs(target: dict[str, Any]) -> None:
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    check_approved_role(target["plan_role_arn"], kind="plan")
    check_approved_role(target["apply_role_arn"], kind="apply")
    if engine == _PULUMI:
        require(os.environ.get("MSP_ENABLE_PULUMI_RESTORE", "").lower() == "true",
                "Pulumi Restore AWS is disabled. Set MSP_ENABLE_PULUMI_RESTORE=true to enable it.")
    _write_github_outputs(
        {
            "repo": target["repo"],
            "branch": target.get("branch") or "main",
            "region": target["region"],
            "account_id": target["account_id"],
            "plan_role_arn": target["plan_role_arn"],
            "apply_role_arn": target["apply_role_arn"],
            **({"apply_policy": json.dumps(adapter.session_policy(unit, "apply"), separators=(",", ":")),
                "verify_policy": json.dumps(adapter.session_policy(unit, "verify"), separators=(",", ":"))}
               if engine in _NON_HCL_GATED else {}),
            "policy": json.dumps(adapter.session_policy(unit, "preview"), separators=(",", ":")),
        }
    )


def _restore_projection(source: Path, target: dict[str, Any], name: str) -> tuple[Path, list[str]]:
    temp = Path(os.environ["RUNNER_TEMP"])
    projection = temp / f"msp-{name}-projection"
    if os.environ.get("MSP_SCOPED_SESSIONS") == "1":
        require(dependency_evidence(projection), "Missing credential-free restore preparation")
        return projection, json.loads((temp / f"{name}-region-vars.json").read_text(encoding="utf-8"))
    return projection, copy_config(source, projection, target)


def cmd_restore_prepare(target: dict[str, Any]) -> None:
    if _resolve_engine(target) == _PULUMI:
        _pulumi_restore_prepare(target)
        return
    if _resolve_engine(target) in _CFN_ENGINES:
        # CloudFormation-family engines prepare the reviewed template credential-free in the plan job only.
        # Apply uses the reviewed change set and verify uses fresh drift detection, so later stages need no projection.
        if os.environ.get("MSP_RESTORE_STAGE", "restore") == "restore":
            cmd_drift_prepare(target)
        return
    kind = os.environ["MSP_RESTORE_STAGE"]
    require(kind in ("restore", "restore-apply", "restore-verify"), "Invalid restore preparation stage")
    repo = Path("candidate").resolve()
    expected = os.environ["EXPECTED_COMMIT"]
    actual = _verify_checkout_revision(repo, target, expected_commit=expected)
    temp = Path(os.environ["RUNNER_TEMP"])
    adapter = get_adapter(_resolve_engine(target))
    unit = target_to_bound_unit(target, engine=adapter.engine)

    def project(source: Path, name: str, revision: str) -> None:
        ctx = ExecutionContext(repo_dir=source, work_dir=temp, out_dir=Path("out"), aws_credentials_active=False,
                               metadata={"projection": str(temp / f"msp-{name}-projection")})
        result = adapter.prepare(unit, RevisionSpec(commit_sha=revision, mode="restore"), ctx)
        (temp / f"{name}-region-vars.json").write_text(json.dumps(result["region_vars"]), encoding="utf-8")

    project(repo, kind, actual)
    if kind == "restore" and actual != expected:
        require(_is_git_ancestor(repo, expected, actual), "Restore checkout does not descend from the reviewed commit")
        approved = temp / "approved-wt"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "--detach", str(approved), expected], check=True)
        project(approved, "approved", expected)
        require(dependency_evidence(temp / "msp-approved-projection") == dependency_evidence(temp / "msp-restore-projection"),
                "Restore dependency resolution differs from the approved revision")


def _pulumi_restore_prepare(target: dict[str, Any]) -> None:
    """Install dependencies without credentials where the program will run; verification executes no user code."""
    stage = os.environ["MSP_RESTORE_STAGE"]
    require(stage in ("restore", "restore-apply", "restore-verify"), "Invalid restore preparation stage")
    repo = Path("candidate").resolve()
    actual = _verify_checkout_revision(repo, target, expected_commit=os.environ["EXPECTED_COMMIT"])
    require(actual == os.environ["EXPECTED_COMMIT"] or stage == "restore", "Pulumi restore requires the reviewed commit.")
    temp = Path(os.environ["RUNNER_TEMP"])
    unit = target_to_bound_unit(target, engine=_PULUMI)
    ctx = ExecutionContext(repo, temp, Path("out"), False, metadata={
        "projection": temp / f"msp-{stage}-projection", "execute_program": stage != "restore-verify"})
    get_adapter(_PULUMI).prepare(unit, RevisionSpec(actual, "restore"), ctx)


def _pulumi_restore_plan(adapter, unit, target, repo_dir, temp, commit):
    allowed = json.loads(os.environ["ALLOWED_ADDRESSES"])
    require(isinstance(allowed, list) and bool(allowed) and all(isinstance(a, str) for a in allowed),
            "Select the drifted resource URNs for Pulumi restore.")
    out = Path("out")
    out.mkdir(parents=True, exist_ok=True)
    ctx = ExecutionContext(repo_dir, temp, out, True, metadata={
        "projection": temp / "msp-restore-projection", "commit_sha": commit,
        "expected_lineage": os.environ["EXPECTED_LINEAGE"], "expected_serial": os.environ["EXPECTED_SERIAL"],
        **_pulumi_runtime(adapter, unit, target)})
    targets = tuple(allowed) if os.environ.get("TARGETED_RESTORE", "").lower() == "true" else ()
    result = adapter.preview(unit, RevisionSpec(commit, "restore", targets), ctx)
    artifact = result.artifact
    saved = False
    try:
        redacted = redact_changeset(result.changeset).to_dict()
        for name in ("plan.redacted.json", "changeset.redacted.json"):
            (out / name).write_text(json.dumps(redacted, indent=2), encoding="utf-8")
        verdict = evaluate(result.changeset, mode="restore", allowed=allowed,
                           expected_drift_hash=os.environ["EXPECTED_DRIFT_HASH"], expected_commit=commit)
        (out / "policy.json").write_text(json.dumps(verdict, indent=2), encoding="utf-8")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with Path(summary).open("a", encoding="utf-8") as stream:
                stream.write(to_markdown(verdict) + "\n")
        require(verdict["decision"] == "allow" and artifact is not None, "Pulumi restore policy gate blocked.")
        import base64

        receipt = {
            "engine": artifact.engine, "artifact_kind": artifact.artifact_kind, "unit": artifact.unit.to_dict(),
            "state": artifact.state.to_dict(), "changeset_signature": artifact.changeset_signature,
            "artifact_digest": artifact.artifact_digest, "expires_at": artifact.expires_at, "metadata": artifact.metadata,
            "plan_b64": base64.b64encode(artifact.local_path.read_bytes()).decode(),
        }
        path = temp / "reviewed-pulumi.json"
        data = json.dumps(receipt, separators=(",", ":")).encode()
        path.write_bytes(data)
        _write_github_outputs({"validated_commit": commit, "plan_path": str(path), "sha": hashlib.sha256(data).hexdigest(),
                               "dependency_digest": "", "secret_version_digest": ""})
        saved = True
    finally:
        if artifact and not saved:
            adapter.discard_review(unit, artifact, ctx)


def _pulumi_restore_apply(adapter, unit, target, repo_dir, temp, commit):
    import base64

    data = Path(os.environ["REVIEWED_PLAN_PATH"]).read_bytes()
    require(hashlib.sha256(data).hexdigest() == os.environ["REVIEWED_SHA"], "Pulumi review receipt hash mismatch.")
    receipt = json.loads(data)
    state = StateSnapshot.from_dict(receipt["state"])
    require(state.commit_sha == commit and state.lineage == os.environ["EXPECTED_LINEAGE"]
            and str(state.serial) == os.environ["EXPECTED_SERIAL"],
            "Pulumi review receipt differs from the approved stack state.")
    require(sorted(receipt["metadata"]["applied_urns"]) == sorted(json.loads(os.environ["ALLOWED_ADDRESSES"])),
            "Pulumi review receipt differs from the approved resource selection.")
    plan_dir = temp / "pulumi-reviewed"
    plan_dir.mkdir(parents=True, exist_ok=True)
    plan = plan_dir / receipt["metadata"]["plan_name"]
    plan.write_bytes(base64.b64decode(receipt["plan_b64"]))
    artifact = ReviewedArtifact(
        engine=receipt["engine"], artifact_kind=receipt["artifact_kind"], unit=UnitIdentity.from_dict(receipt["unit"]),
        state=state, changeset_signature=receipt["changeset_signature"], artifact_digest=receipt["artifact_digest"],
        local_path=plan, expires_at=receipt["expires_at"], metadata=receipt["metadata"])
    ctx = ExecutionContext(repo_dir, temp, Path("out"), True, metadata={
        "projection": temp / "msp-restore-apply-projection", "commit_sha": commit, **_pulumi_runtime(adapter, unit, target)})
    adapter.apply_reviewed(unit, artifact, ctx)


def cmd_restore_plan(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    repo_dir = Path("candidate").resolve()
    expected_commit = os.environ["EXPECTED_COMMIT"]
    require(bool(re.fullmatch(r"[0-9a-f]{40}", expected_commit)), "Invalid expected_commit")
    head_sha = _verify_checkout_revision(repo_dir, target, expected_commit=expected_commit)
    temp = Path(os.environ["RUNNER_TEMP"])
    if engine == _PULUMI:
        require(head_sha == expected_commit, "Pulumi restore requires the reviewed commit.")
        _pulumi_restore_plan(adapter, unit, target, repo_dir, temp, head_sha)
        return
    if engine in _CFN_ENGINES:
        require(head_sha == expected_commit, "CloudFormation restore requires the reviewed commit.")
        _cfn_restore_plan(adapter, unit, repo_dir, temp, head_sha)
        return
    proj, rvars = _restore_projection(repo_dir, target, "restore")
    target_addrs = _restore_target_addresses()

    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = ExecutionContext(
        repo_dir=repo_dir,
        work_dir=temp,
        out_dir=out_dir,
        aws_credentials_active=True,
        metadata={
            "projection": str(proj),
            "region_vars": rvars,
            "expected_lineage": os.environ["EXPECTED_LINEAGE"],
            "expected_serial": os.environ["EXPECTED_SERIAL"],
            "tf_runner": run_tf_docker,
        },
    )
    preview_res = adapter.preview(
        unit,
        RevisionSpec(commit_sha=head_sha, mode="restore", target_addresses=target_addrs),
        ctx,
    )
    plan_raw = ctx.metadata.get("last_raw_plan")

    validated_commit = expected_commit
    commit_revalidated = False
    if expected_commit != head_sha:
        require(
            _is_git_ancestor(repo_dir, expected_commit, head_sha),
            f"Checked-out HEAD {head_sha[:8]} does not descend from expected commit {expected_commit[:8]}.",
        )
        approved_wt = temp / "approved-wt"
        if os.environ.get("MSP_SCOPED_SESSIONS") != "1":
            if approved_wt.exists():
                subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(approved_wt)], check=False)
            subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(approved_wt), expected_commit], check=True)
        app_proj, app_rvars = _restore_projection(approved_wt, target, "approved")
        runner = adapter._runner_from_ctx(ctx)
        _init_and_check_state(app_proj, target, runner=runner)
        t_args = _restore_target_flags()
        runner(app_proj, target, "plan", "-input=false", "-lock=false", "-no-color", *_var_args(target, app_rvars), *t_args, "-out=approved.tfplan")
        approved = json.loads(runner(app_proj, target, "show", "-json", "approved.tfplan").stdout)
        require(isinstance(plan_raw, dict), "Current engine plan could not be compared")
        compare_plan_revisions(approved, plan_raw)
        validated_commit = head_sha
        commit_revalidated = True

    redacted = redact_plan(plan_raw) if isinstance(plan_raw, dict) else redact_changeset(preview_res.changeset).to_dict()
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, indent=2), encoding="utf-8")
    (out_dir / "changeset.redacted.json").write_text(
        json.dumps(redact_changeset(preview_res.changeset).to_dict(), indent=2),
        encoding="utf-8",
    )
    gate_target: Any = plan_raw if isinstance(plan_raw, dict) else preview_res.changeset
    gate_res = evaluate(
        gate_target,
        mode="restore",
        allowed=json.loads(os.environ["ALLOWED_ADDRESSES"]),
        expected_drift_hash=os.environ["EXPECTED_DRIFT_HASH"],
        expected_commit=expected_commit,
        actual_commit=head_sha,
        commit_revalidated=commit_revalidated,
    )
    gate_res["dependencies"] = dependency_evidence(proj)
    (out_dir / "policy.json").write_text(json.dumps(gate_res, indent=2, default=str), encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        review_buf = io.StringIO()
        with redirect_stdout(review_buf):
            _review(str(out_dir / "plan.redacted.json"))
        with Path(summary_path).open("a", encoding="utf-8") as stream:
            stream.write(f"## Central Restore Review (`{target['repo']}` · `{target['root']}` · `{target['workspace']}`)\n")
            stream.write(to_markdown(gate_res) + "\n\n")
            stream.write(review_buf.getvalue() + "\n")
    else:
        _review(str(out_dir / "plan.redacted.json"))
    require(gate_res["decision"] == "allow", "Restore policy gate blocked.")

    saved_plan = preview_res.artifact.local_path if preview_res.artifact and preview_res.artifact.local_path else (_tf_root_in(proj, target) / "restore.tfplan")
    sha = preview_res.artifact.artifact_digest if preview_res.artifact else hashlib.sha256(saved_plan.read_bytes()).hexdigest()
    _write_github_outputs(
        {
            "validated_commit": validated_commit,
            "plan_path": str(saved_plan),
            "sha": sha,
            "dependency_digest": dependency_digest(dependency_evidence(proj)),
            "secret_version_digest": dependency_digest(ctx.metadata.get("secret_versions", {})),
        }
    )


def _cfn_restore_plan(adapter, unit, repo_dir, temp, commit):
    allowed = json.loads(os.environ["ALLOWED_ADDRESSES"])
    require(isinstance(allowed, list) and bool(allowed) and all(isinstance(a, str) for a in allowed),
            "Select every drifted logical resource ID for CloudFormation restore.")
    out = Path("out")
    out.mkdir(parents=True, exist_ok=True)
    ctx = ExecutionContext(repo_dir, temp, out, True, metadata={
        "expected_lineage": os.environ["EXPECTED_LINEAGE"],
        "expected_serial": os.environ["EXPECTED_SERIAL"],
    })
    result = adapter.preview(unit, RevisionSpec(commit, "restore", tuple(allowed)), ctx)
    artifact = result.artifact
    saved = False
    try:
        redacted = redact_changeset(result.changeset).to_dict()
        for name in ("plan.redacted.json", "changeset.redacted.json"):
            (out / name).write_text(json.dumps(redacted, indent=2), encoding="utf-8")
        verdict = evaluate(
            result.changeset, mode="restore", allowed=allowed,
            expected_drift_hash=os.environ["EXPECTED_DRIFT_HASH"], expected_commit=commit,
        )
        (out / "policy.json").write_text(json.dumps(verdict, indent=2), encoding="utf-8")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with Path(summary).open("a", encoding="utf-8") as stream:
                stream.write(to_markdown(verdict) + "\n")
        require(verdict["decision"] == "allow" and artifact is not None, "CloudFormation restore policy gate blocked.")
        path = temp / "reviewed-cfn.json"
        data = json.dumps(asdict(artifact), separators=(",", ":")).encode()
        path.write_bytes(data)
        _write_github_outputs({
            "validated_commit": commit, "plan_path": str(path), "sha": hashlib.sha256(data).hexdigest(),
        })
        saved = True
    finally:
        if artifact and not saved:
            adapter.discard_review(unit, artifact, ctx)


def _cfn_restore_apply(adapter, unit, repo_dir, temp, commit):
    data = Path(os.environ["REVIEWED_PLAN_PATH"]).read_bytes()
    require(hashlib.sha256(data).hexdigest() == os.environ["REVIEWED_SHA"],
            "CloudFormation review receipt hash mismatch.")
    receipt = json.loads(data)
    state = StateSnapshot(**receipt.pop("state"))
    identity = UnitIdentity(**receipt.pop("unit"))
    require(state.commit_sha == commit and state.lineage == os.environ["EXPECTED_LINEAGE"]
            and str(state.serial) == os.environ["EXPECTED_SERIAL"],
            "CloudFormation review receipt differs from the approved stack state.")
    require(sorted(receipt["metadata"]["targets"]) == sorted(json.loads(os.environ["ALLOWED_ADDRESSES"])),
            "CloudFormation review receipt differs from the approved resource selection.")
    artifact = ReviewedArtifact(unit=identity, state=state, **receipt)
    ctx = ExecutionContext(repo_dir, temp, Path("out"), True, metadata={"commit_sha": commit})
    adapter.apply_reviewed(unit, artifact, ctx)


def cmd_restore_apply(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS apply identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    temp = Path(os.environ["RUNNER_TEMP"])
    repo_dir = Path("candidate").resolve()
    commit = _verify_checkout_revision(repo_dir, target, expected_commit=os.environ.get("EXPECTED_COMMIT"))
    if engine == _PULUMI:
        require(commit == os.environ["EXPECTED_COMMIT"], "Pulumi apply requires the reviewed commit.")
        _pulumi_restore_apply(adapter, unit, target, repo_dir, temp, commit)
        return
    if engine in _CFN_ENGINES:
        require(commit == os.environ["EXPECTED_COMMIT"], "CloudFormation apply requires the reviewed commit.")
        _cfn_restore_apply(adapter, unit, repo_dir, temp, commit)
        return
    proj, rvars = _restore_projection(repo_dir, target, "restore-apply")
    reviewed_path = Path(os.environ["REVIEWED_PLAN_PATH"])
    expected_sha = os.environ["REVIEWED_SHA"]
    artifact = ReviewedArtifact(
        engine=engine,  # type: ignore[arg-type]
        artifact_kind="tfplan_binary",
        unit=unit.identity,
        state=StateSnapshot(
            commit_sha=os.environ.get("EXPECTED_COMMIT"),
            lineage=os.environ["EXPECTED_LINEAGE"],
            serial=int(os.environ["EXPECTED_SERIAL"]) if os.environ["EXPECTED_SERIAL"].isdigit() else os.environ["EXPECTED_SERIAL"],
        ),
        changeset_signature="",
        artifact_digest=expected_sha,
        local_path=reviewed_path,
        metadata={"dependency_digest": os.environ.get("REVIEWED_DEPENDENCY_DIGEST"),
                  "secret_version_digest": os.environ.get("REVIEWED_SECRET_VERSION_DIGEST")},
    )
    ctx = ExecutionContext(
        repo_dir=repo_dir,
        work_dir=temp,
        out_dir=Path("out"),
        aws_credentials_active=True,
        metadata={
            "projection": str(proj),
            "region_vars": rvars,
            "target_flags": _restore_target_flags(),
            "tf_runner": run_tf_docker,
        },
    )
    adapter.apply_reviewed(unit, artifact, ctx)


def cmd_restore_verify(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    temp = Path(os.environ["RUNNER_TEMP"])
    repo_dir = Path("candidate").resolve()
    _verify_checkout_revision(repo_dir, target, expected_commit=os.environ.get("EXPECTED_COMMIT"))
    if engine in _NON_HCL_GATED:
        proj, rvars = temp / "msp-restore-verify-projection", []
    else:
        proj, rvars = _restore_projection(repo_dir, target, "restore-verify")
    targets = set(json.loads(os.environ["ALLOWED_ADDRESSES"]))
    ctx = ExecutionContext(
        repo_dir=repo_dir,
        work_dir=temp,
        out_dir=Path("out"),
        aws_credentials_active=True,
        metadata={
            "projection": str(proj),
            "region_vars": rvars,
            "tf_runner": run_tf_docker,
            **(_pulumi_runtime(adapter, unit, target) if engine == _PULUMI else {}),
        },
    )
    pre_state = StateSnapshot(

        commit_sha=os.environ.get("EXPECTED_COMMIT"),
        lineage=os.environ["EXPECTED_LINEAGE"],
    )
    ver_cs = adapter.verify(unit, tuple(sorted(targets)), pre_state, ctx)
    raw_plan = ctx.metadata.get("last_raw_plan")
    if isinstance(raw_plan, dict):
        plan = redact_plan(raw_plan)
        unresolved = targets & (
            {entry.address for entry in drift_entries(plan)}
            | {entry.address for entry in resource_changes(plan) if not entry.is_noop}
        )
        require(not plan.get("errored") and plan.get("complete") is not False and not unresolved, f"Verification still sees drift or changes on: {sorted(unresolved)}")
    else:
        cs_red = redact_changeset(ver_cs)
        unresolved = targets & (
            {entry.address for entry in cs_red.drift_entries}
            | {entry.address for entry in cs_red.resource_changes if not entry.is_noop}
        )
        if engine in _CFN_ENGINES:
            unresolved.update(entry.address for entry in cs_red.drift_entries)
        require(
            not cs_red.completeness.errored and cs_red.completeness.complete and not unresolved,
            f"Verification still sees drift or changes on: {sorted(unresolved)}",
        )
    print("Verified restored resources: " + ", ".join(sorted(targets)))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "phase",
        choices=[
            "drift-inputs",
            "drift-prepare",
            "drift-plan",
            "pr-prepare",
            "pr-op-check",
            "pr-gate",
            "restore-inputs",
            "restore-prepare",
            "restore-plan",
            "restore-apply",
            "restore-verify",
        ],
    )
    args = parser.parse_args()
    require_rev = args.phase in ("restore-plan", "restore-prepare", "restore-apply", "restore-verify")
    require_apply = args.phase in ("restore-inputs", "restore-apply")
    raw = json.loads(os.environ["MSP_TARGET"])
    raw["engine"] = _resolve_engine(raw)
    target = parse_target(raw, require_revision=require_rev, require_apply_role=require_apply)
    {
        "drift-inputs": cmd_drift_inputs,
        "drift-prepare": cmd_drift_prepare,
        "drift-plan": cmd_drift_plan,
        "pr-prepare": cmd_pr_prepare,
        "pr-op-check": cmd_pr_op_check,
        "pr-gate": cmd_pr_gate,
        "restore-inputs": cmd_restore_inputs,
        "restore-prepare": cmd_restore_prepare,
        "restore-plan": cmd_restore_plan,
        "restore-apply": cmd_restore_apply,
        "restore-verify": cmd_restore_verify,
    }[args.phase](target)


if __name__ == "__main__":
    main()
