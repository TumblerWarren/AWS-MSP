"""Trusted central runner dispatcher for onboarded AWS IaC repositories.

Never executed from a target checkout. Resolves the configured EngineAdapter
(defaulting to ``engine="terraform"``) from ``ballast_adapters`` and enforces
two-phase prepare/execution boundaries, least-privilege IAM session policies,
and deterministic ``ballast_policy`` gates.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import io
import json
import os
import re
import subprocess
import sys
from contextlib import contextmanager, redirect_stdout
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
_CANDIDATE_PACKAGE_DIRS = (
    _SCRIPTS_DIR.parent / "packages" / "ballast_policy",
    _SCRIPTS_DIR.parent / "packages" / "ballast_adapters",
)
for _p in (str(_SCRIPTS_DIR), *(str(d) for d in _CANDIDATE_PACKAGE_DIRS if d.is_dir())):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ballast_adapters import (  # noqa: E402
    BoundUnit,
    ExecutionContext,
    PreviewResult,
    RepoTree,
    ReviewedArtifact,
    RevisionSpec,
    get_adapter,
)
from ballast_adapters.blast_radius import (  # noqa: E402
    HCL_ENGINES as _HCL_ENGINES,
    BlastRadius,
    ConsumerUnit,
    bound_unit_from_payload,
    key_for_unit,
    resolve_blast_radius,
)
from ballast_adapters.hcl_base import (  # noqa: E402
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
    check_saved_plan_encryption,
    copy_config,
    dependency_digest,
    dependency_evidence,
    prepare_dependencies,
    configuration_warnings,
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
    restore_backend_config,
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
from ballast_adapters.session_policy import build_apply_session_policy, reviewed_operations  # noqa: E402
from ballast_adapters.review_identity import (  # noqa: E402
    REVIEW_CHANGED,
    binding_field_digests,
    binding_identity,
    require_reviewed_binding,
    require_reviewed_state,
    state_identity,
)
from ballast_policy import (  # noqa: E402
    ChangeSet,
    Completeness,
    StateSnapshot,
    UnitIdentity,
    drift_entries,
    evaluate,
    redact_changeset,
    redact_plan,
    resolve_approved_adoptions,
    verification_unresolved,
    to_markdown,
)
from ballast_policy.gate import TASK_ADOPT, TASK_ADOPT_CLEANUP, TASK_CODIFY_STATE  # noqa: E402
from ballast_policy.coverage import adoption_coverage, is_pinned_registry_module  # noqa: E402
from ballast_policy.blast_radius import (  # noqa: E402
    ROLE_TARGET,
    aggregate_verdicts,
    consumer_summary_counts,
    delta_summary,
    effective_unit_approvals,
    evaluate_consumer,
    is_v2,
    max_consumer_units,
    plan_delta,
    plan_digest,
    unit_id,
)
from ballast_policy.operation import validate_current_operation  # noqa: E402
from ballast_policy.pr_report import change_rows, render_pr_report  # noqa: E402
from ballast_policy import restore_authorization as restore_auth  # noqa: E402
from ballast_policy.static_check import run_git_static_check  # noqa: E402
from ballast_policy.workspace import (  # noqa: E402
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
_TG_ENGINE = "terragrunt"


def _tg_meta(engine: str) -> dict[str, Any]:
    """Terragrunt-only runner hook; empty for every other engine so their behaviour is unchanged."""
    if engine != _TG_ENGINE:
        return {}
    from ballast_adapters._tg_exec import run_terragrunt_docker

    return {"tg_runner": run_terragrunt_docker}


def parse_target(raw, *, require_revision=False, require_apply_role=False, engine=None):
    """Validate one target. ``engine`` selects the adapter explicitly. A mixed-engine job passes it so that the
    workflow engine (the unit being planned) is not compared with the approved target's engine."""
    target = json.loads(raw) if isinstance(raw, str) else dict(raw)
    engine = engine or _resolve_engine(target)
    if engine == _PULUMI:
        unit = get_adapter(engine).validate_binding({k: v for k, v in target.items() if k != "terraform_version"})
        require(not require_revision or bool(unit.revision), "Pulumi target revision is required")
        require(not require_apply_role or bool(unit.apply_role_arn), "Pulumi apply role is required")
        return {
            **target, "root": unit.identity.path, "workspace": unit.identity.workspace, "branch": unit.branch,
            "repo": unit.identity.repo, "revision": unit.revision, "terraform_version": "",
        }
    if engine == _TG_ENGINE:
        unit = target_to_bound_unit(target, engine=engine)
        require(not require_revision or bool(unit.revision), "Terragrunt target revision is required")
        require(not require_apply_role or bool(unit.apply_role_arn), "Terragrunt apply role is required")
        return {
            **target, "root": unit.identity.path, "workspace": "default", "branch": unit.branch,
            "repo": unit.identity.repo, "revision": unit.revision, "state_key": unit.engine_config["state_key"],
            "state_bucket": unit.engine_config["state_bucket"], "terraform_version": unit.identity.engine_version,
        }
    if engine not in _CFN_ENGINES:
        return _parse_hcl_target(raw, require_revision=require_revision, require_apply_role=require_apply_role)
    unit = get_adapter(engine).validate_binding({k: v for k, v in target.items() if k != "terraform_version"})
    require(not require_revision or bool(unit.revision), "CloudFormation target revision is required")
    require(not require_apply_role or bool(unit.apply_role_arn), "CloudFormation apply role is required")
    return {
        **target, "root": unit.identity.path, "workspace": unit.identity.workspace, "branch": unit.branch,
        "repo": unit.identity.repo, "revision": unit.revision, "terraform_version": "",
    }


def target_to_bound_unit(target, *, engine="terraform"):
    if engine == _PULUMI:
        return get_adapter(engine).validate_binding({k: v for k, v in target.items() if k != "terraform_version"})
    if engine == _TG_ENGINE:
        binding = {key: value for key, value in target.items() if key not in ("terraform_version", "workspace")}
        return get_adapter(engine).validate_binding(binding)
    if engine in _CFN_ENGINES:
        binding = {key: value for key, value in target.items() if key != "terraform_version"}
        return get_adapter(engine).validate_binding(binding)
    return _hcl_target_to_bound_unit(target, engine=engine)


def _resolve_engine(target: dict[str, Any]) -> str:
    env_engine = os.environ.get("BALLAST_ENGINE", "").strip().lower()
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


def _plan_policy(adapter, unit, phase, **kwargs) -> str:
    if os.environ.get("BALLAST_SCOPED_SESSIONS") != "1":
        return ""
    return json.dumps(adapter.session_policy(unit, phase, **kwargs), separators=(",", ":"))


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
            "policy": _plan_policy(adapter, unit, "drift"),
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
    legacy_proj = temp / "ballast-projection"
    if proj_path != legacy_proj:
        if legacy_proj.exists():
            import shutil
            shutil.rmtree(legacy_proj)
        proj_path.rename(legacy_proj)
    notices = [
        item if isinstance(item, dict) else {"path": unit.identity.path, "message": item}
        for item in prep.get("warnings", [])
    ]
    (temp / "configuration-warnings.json").write_text(json.dumps(notices), encoding="utf-8")
    (temp / "region-vars.json").write_text(json.dumps(prep.get("region_vars") or []), encoding="utf-8")
    _write_github_outputs({"commit_sha": commit_sha})


def cmd_drift_plan(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    temp = Path(os.environ["RUNNER_TEMP"])
    projection = temp / "ballast-projection"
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
            "commit_sha": os.environ["BALLAST_COMMIT_SHA"],
            "tf_runner": run_tf_docker,
            **_tg_meta(engine),
            **(_pulumi_runtime(adapter, unit, target) if engine == _PULUMI else {}),
        },
    )
    cs = adapter.drift(unit, ctx)
    cs_redacted = redact_changeset(cs)
    raw_plan = ctx.metadata.get("last_raw_plan")
    redacted = redact_plan(raw_plan) if isinstance(raw_plan, dict) else cs_redacted.to_dict()
    entries = drift_entries(cs_redacted) if raw_plan is None or target.get("provider_roles") else drift_entries(redacted)

    meta = {
        "workflow": "central-drift-check",
        "engine": engine,
        "repo": target["repo"].lower(),
        "correlation_id": os.environ.get("BALLAST_CORRELATION_ID", ""),
        "commit_sha": os.environ["BALLAST_COMMIT_SHA"],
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
        "reviewed_identity": {**binding_identity(unit), "state": state_identity(cs.state)},
        "binding_fields": binding_field_digests(unit),
        "terraform_version": redacted.get("terraform_version") or cs.unit.engine_version,
        "drift_count": len(entries),
        **({"provider_roles_bound": True} if target.get("provider_roles") else {}),
        "generated_at": redacted.get("timestamp") or cs.timestamp,
        "dependencies": dependency_evidence(projection),
        "configuration_warnings": (
            json.loads((temp / "configuration-warnings.json").read_text(encoding="utf-8"))
            if (temp / "configuration-warnings.json").is_file() else configuration_warnings(projection)
        ),
    }
    inventory = ctx.metadata.get("managed_inventory")
    if engine not in _NON_HCL_GATED and isinstance(inventory, dict):
        # Identifiers from the state the plan ran against. Only HCL engines hold one; the field is absent otherwise.
        meta["managed_inventory"] = inventory
    drift_list = [e.to_dict() for e in entries]
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, separators=(",", ":")), encoding="utf-8")
    (out_dir / "changeset.redacted.json").write_text(json.dumps(cs_redacted.to_dict(), separators=(",", ":")), encoding="utf-8")
    (out_dir / "meta.json").write_text(json.dumps(meta, separators=(",", ":")), encoding="utf-8")
    (out_dir / "drift.json").write_text(json.dumps(drift_list, separators=(",", ":")), encoding="utf-8")
    report = {"plan.redacted.json": redacted, "changeset.redacted.json": cs_redacted.to_dict(), "meta.json": meta, "drift.json": drift_list}
    (out_dir / "report.json").write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")


_LABEL_UNSAFE = re.compile(r"[^A-Za-z0-9 ._/:@-]")


def _pr_checkout(repo_dir: Path, base_sha: str, head_sha: str, temp: Path) -> tuple[Path, Path, str, list[str]]:
    """Create base and merged worktrees. Returns (base_wt, merge_wt, merged_tree, changed paths)."""
    merge_wt = temp / "ballast-merge-wt"
    base_wt = temp / "ballast-base-wt"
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
    return base_wt, merge_wt, merged_tree, [p for p in diff if p]


def _consumer_payloads(target: dict[str, Any]) -> list[dict[str, Any]]:
    """The approved target first, then every onboarded target the backend dispatched for this repository."""
    payloads: list[dict[str, Any]] = [dict(target)]
    raw = os.environ.get("BALLAST_CONSUMER_TARGETS", "").strip()
    if raw:
        parsed = json.loads(raw)
        require(
            isinstance(parsed, list) and len(parsed) <= 200 and all(isinstance(p, dict) for p in parsed),
            "Invalid consumer target list.",
        )
        repo = str(target["repo"]).lower()
        for item in parsed:
            require(str(item.get("repo") or "").lower() == repo, "Consumer targets must belong to the PR repository.")
            payloads.append(dict(item))
    return payloads


def _cdk_assembly_diff(repo_dir, temp, base_wt, merge_wt, base_sha, head_sha):
    """Synthesize base and head offline per CDK app and report stacks whose template digest changed."""

    def compare(consumers):
        adapter = get_adapter("cdk")
        changed: set[str] = set()
        errors: list[str] = []
        seen: set[str] = set()
        for consumer in consumers:
            app = consumer.unit.engine_config["cdk_app_dir"]
            if app in seen:
                continue
            seen.add(app)
            try:
                for label, checkout, revision in (("base", base_wt, base_sha), ("head", merge_wt, head_sha)):
                    projection = temp / f"ballast-{label}-assembly-{consumer.unit_id}"
                    ctx = ExecutionContext(checkout, temp, Path("out"), False, metadata={"projection": projection})
                    adapter.prepare(consumer.unit, RevisionSpec(revision, "update"), ctx)
                base, head = [
                    adapter._prepared(ExecutionContext(
                        repo_dir, temp, Path("out"), False,
                        metadata={"projection": temp / f"ballast-{label}-assembly-{consumer.unit_id}"},
                    )) for label in ("base", "head")
                ]
                for name in base["assembly"].keys() | head["assembly"].keys():
                    if base["assembly"].get(name) != head["assembly"].get(name):
                        changed.add((app, name))  # the adapter keys results by (app, stack)
            except Exception as exc:  # fail closed: an unsynthesizable app cannot be scoped
                errors.append(f"CDK assembly comparison failed for {app}: {exc}")
        return changed, errors

    return compare


def _approval_record() -> tuple[dict[str, Any] | None, str, list[str]]:
    """Load the immutable approval record the trusted approval job downloaded. Returns (record, sha256, errors)."""
    path = Path(os.environ.get("BALLAST_APPROVAL_RECORD", "") or "-")
    pinned = os.environ.get("BALLAST_APPROVAL_SHA", "").strip().lower()
    if not path.is_file():
        return None, "", ["APPROVAL_RECORD_MISSING: the immutable approval record was not downloaded."]
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", pinned) or digest != pinned:
        return None, digest, ["APPROVAL_RECORD_MISMATCH: the approval record is not the one the approval job fetched."]
    try:
        record = json.loads(data)
    except json.JSONDecodeError:
        return None, digest, ["APPROVAL_RECORD_MALFORMED: the approval record is not valid JSON."]
    if not isinstance(record, dict) or not is_v2(record):
        return None, digest, ["LEGACY_APPROVAL_RECORD: the approval record predates per-consumer approvals. Open a new PR."]
    return record, digest, []


def approval_units(record: dict[str, Any]) -> set[str]:
    """Every unit the immutable record approves or lists as a collateral consumer."""
    snapshot = record.get("registered_consumers_snapshot")
    approvals = record.get("unit_approvals")
    keys = [record.get("target_unit"), *(snapshot if isinstance(snapshot, list) else []),
            *(approvals if isinstance(approvals, dict) else [])]
    return {key for key in keys if isinstance(key, str) and key}


def approval_inventory_errors(record: dict[str, Any], planned: set[str], *, approved_target: str | None = None) -> list[str]:
    """The matrix must cover exactly the units in the record. Anything else needs a new review."""
    approved = approval_units(record)
    errors = []
    if approved_target is not None and record.get("target_unit") != approved_target:
        errors.append("APPROVAL_TARGET_MISMATCH: the approval record names a different approved target unit.")
    errors += [f"APPROVED_UNIT_NOT_PLANNED: the approval lists {key} but the matrix has no result for it."
               for key in sorted(approved - planned)]
    errors += [f"CONSUMER_INVENTORY_CHANGED: {key} is affected by this PR but is not in the approval record's "
               "registered consumers snapshot. Review the PR again." for key in sorted(planned - approved)]
    return errors


def _approval_identity_errors(record: dict[str, Any], *, repo: str, branch: str, head_sha: str, base_sha: str) -> list[str]:
    actual = (str(record.get("repo") or "").lower(), record.get("branch"), record.get("head_sha"), record.get("base_sha"))
    if actual != (repo.lower(), branch, head_sha, base_sha):
        return ["APPROVAL_RECORD_MISMATCH: the approval record is for a different repository, branch or revision."]
    return []


def _with_approved_units(radius: BlastRadius, target: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Plan every unit listed in the record. A unit the dispatched inventory cannot supply blocks the PR."""
    known = {c.key for c in radius.consumers}
    missing = approval_units(record) - known
    inventory: dict[str, tuple[dict[str, Any], BoundUnit]] = {}
    for payload in _consumer_payloads(target):
        unit = bound_unit_from_payload(payload)
        inventory.setdefault(key_for_unit(unit), (payload, unit))
    errors = []
    for key in sorted(missing):
        if key in inventory:
            payload, unit = inventory[key]
            radius.consumers.append(ConsumerUnit(key, unit_id(key), unit, payload))
        else:
            errors.append(f"INVENTORY_OMITS_APPROVED_UNIT: the dispatched consumer inventory has no binding for {key}.")
    radius.consumers.sort(key=lambda c: c.key)
    return errors


def _resolve_approved_pr(target, repo_dir, base_sha, merged_tree, diff, temp, base_wt, merge_wt, head_sha):
    """Resolve the blast radius, then bind it to the immutable approval record. Returns (radius, record, digest, errors)."""
    radius = _resolve_pr(target, repo_dir, base_sha, merged_tree, diff, temp, base_wt, merge_wt, head_sha)
    record, digest, errors = _approval_record()
    if record is not None:
        errors += _approval_identity_errors(
            record, repo=str(target["repo"]), branch=os.environ["PR_BRANCH"], head_sha=head_sha, base_sha=base_sha,
        )
        if not errors:
            errors += _with_approved_units(radius, target, record)
            errors += approval_inventory_errors(
                record, {c.key for c in radius.consumers},
                approved_target=key_for_unit(target_to_bound_unit(target, engine=_target_engine(target))),
            )
    return radius, record, digest, errors


def _resolve_pr(target, repo_dir, base_sha, merged_tree, diff, temp, base_wt, merge_wt, head_sha) -> BlastRadius:
    return resolve_blast_radius(
        repo_dir,
        base_sha,
        merged_tree,
        diff,
        _consumer_payloads(target),
        cdk_assembly_diff=_cdk_assembly_diff(repo_dir, temp, base_wt, merge_wt, base_sha, head_sha),
    )


def _unit_paths(adapter, unit, diff: list[str]) -> list[str]:
    inputs = getattr(adapter, "_input_files", None)
    return [p for p in diff if p in inputs(unit)] if inputs else list(diff)


def _static_pr_checks(radius: BlastRadius, repo_dir: Path, base_sha: str, merged_tree: str,
                      diff: list[str]) -> tuple[list[str], list[str]]:
    """Check HCL additions across the whole diff and collect adapter notices."""
    root_set = {c.unit.identity.path for c in radius.consumers} | set(radius.hcl_dirs)
    if any(c.unit.identity.engine == _TG_ENGINE for c in radius.consumers):
        root_set |= {p.rsplit("/", 1)[0] if "/" in p else "." for p in radius.scoped_paths}
    roots = sorted(root_set)
    static = run_git_static_check(base_sha, merged_tree, allowed_roots=roots, repo_dir=repo_dir)
    errors = list(static["errors"])
    review = list(static["warnings"])
    for consumer in radius.consumers:
        if consumer.unit.identity.engine in _HCL_ENGINES:
            continue
        adapter = get_adapter(consumer.unit.identity.engine)
        result = adapter.static_security_check(
            consumer.unit, repo_dir, base_sha, merged_tree, diff, mode="bot", protect_adoption=False,
        )
        errors.extend(result.errors)
        review.extend(result.warnings)
    return list(dict.fromkeys(errors)), list(dict.fromkeys(review))


def cmd_pr_consumers(target: dict[str, Any]) -> None:
    """Prepare job: resolve every affected onboarded unit and decide the matrix. Holds no AWS credentials."""
    repo_dir = Path("candidate").resolve()
    base_sha, head_sha, branch = os.environ["BASE_SHA"], os.environ["HEAD_SHA"], os.environ["PR_BRANCH"]
    _verify_checkout_revision(repo_dir, target, head_sha=base_sha)
    temp = Path(os.environ["RUNNER_TEMP"])
    base_wt, merge_wt, merged_tree, diff = _pr_checkout(repo_dir, base_sha, head_sha, temp)
    errors: list[str] = []
    if not branch.startswith("ballast/drift-fix-"):
        errors.append("Central PR gate expects an ballast/drift-fix- branch.")
    radius, record, record_sha, approval_errors = _resolve_approved_pr(
        target, repo_dir, base_sha, merged_tree, diff, temp, base_wt, merge_wt, head_sha,
    )
    approved = key_for_unit(target_to_bound_unit(target, engine=_target_engine(target)))
    errors.extend(approval_errors)
    if radius.find(approved) is None:
        errors.append("TARGET_NOT_AFFECTED: the PR has no change that reaches the approved target.")
    static_errors, review = _static_pr_checks(radius, repo_dir, base_sha, merged_tree, diff)
    errors.extend(f"STATIC_CHECK: {error}" for error in static_errors)
    review.extend(radius.trust_boundary_violations)
    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    consumers = [{**c.row(), "role": ROLE_TARGET if c.key == approved else "collateral"} for c in radius.consumers]
    report = {
        "schema_version": "2.0",
        "repo": str(target["repo"]).lower(),
        "branch": branch,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "approved_unit": approved,
        "approval_sha": record_sha,
        "consumers": consumers,
        "unregistered": radius.unregistered,
        "opaque": radius.opaque,
        "limit": radius.limit,
        "prepare_errors": errors,
        "review": review,
        "changed_paths": diff,
    }
    (out_dir / "blast-radius.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    include = [
        {
            "unit_id": c["unit_id"],
            "engine": c["engine"],
            "label": _LABEL_UNSAFE.sub("", f"{c['workspace']} / {c['account_id']} / {c['path']}")[:100],
        }
        for c in consumers
    ]
    _write_github_outputs(
        {
            "blocked": "true" if errors else "false",
            "consumer_count": str(len(consumers)),
            "matrix": json.dumps({"include": [] if errors else include}, separators=(",", ":")),
        }
    )
    for error in errors:
        print(f"::error::{error}")


def _target_engine(target: dict[str, Any]) -> str:
    return str(target.get("engine") or "terraform").strip().lower()


def cmd_pr_prepare(target: dict[str, Any]) -> None:
    """Per-unit preparation. ``target`` is the approved target. ``BALLAST_UNIT_ID`` selects the unit to plan."""
    approved_engine = _target_engine(target)
    approved_unit = target_to_bound_unit(target, engine=approved_engine)  # type: ignore[arg-type]
    repo_dir = Path("candidate").resolve()
    base_sha = os.environ["BASE_SHA"]
    head_sha = os.environ["HEAD_SHA"]
    branch = os.environ["PR_BRANCH"]
    _verify_checkout_revision(repo_dir, target, head_sha=base_sha)
    temp = Path(os.environ["RUNNER_TEMP"])
    base_wt, merge_wt, merged_tree, diff = _pr_checkout(repo_dir, base_sha, head_sha, temp)

    require(branch.startswith("ballast/drift-fix-"), "Central PR gate expects an ballast/drift-fix- branch.")
    radius, _record, _record_sha, approval_errors = _resolve_approved_pr(
        target, repo_dir, base_sha, merged_tree, diff, temp, base_wt, merge_wt, head_sha,
    )
    require(not approval_errors, "Approval record does not cover this PR:\n" + "\n".join(approval_errors))
    approved_key = key_for_unit(approved_unit)
    wanted = os.environ.get("BALLAST_UNIT_ID", "").strip()
    consumer = next((c for c in radius.consumers if (c.unit_id == wanted if wanted else c.key == approved_key)), None)
    require(
        consumer is not None,
        "Unit is not a consumer of this PR." if wanted else "Drift-fix PR has no affected registered Terraform root.",
    )
    assert consumer is not None
    engine = consumer.unit.identity.engine
    adapter = get_adapter(engine)
    unit = consumer.unit
    unit_target = parse_target(consumer.payload)
    require(engine == os.environ.get("BALLAST_ENGINE", engine), f"Unit engine {engine!r} disagrees with the workflow engine.")
    check_approved_role(unit.plan_role_arn, kind="plan")
    role = ROLE_TARGET if consumer.key == approved_key else "collateral"
    (temp / "pr-unit.json").write_text(
        json.dumps({"key": consumer.key, "unit_id": consumer.unit_id, "role": role, "approved_key": approved_key, "target": unit_target}),
        encoding="utf-8",
    )

    static_errors, _review = _static_pr_checks(radius, repo_dir, base_sha, merged_tree, diff)
    require(not static_errors, "Agent diff check failed:\n" + "\n".join(static_errors))

    if engine in _CFN_ENGINES:
        own = _unit_paths(adapter, unit, diff)
        consumer_stacks = {
            f"aws://{c.unit.identity.account_id}/{c.unit.identity.region}/{c.unit.identity.workspace}"
            for c in radius.consumers if c.unit.identity.engine == "cdk"
        }
        _prepare_cfn_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt, base_sha, head_sha, merged_tree, own, consumer_stacks)
        return
    if engine == _PULUMI:
        _prepare_pulumi_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt,
                           base_sha, head_sha, merged_tree, [p for p in diff if p])
        return
    if engine == _TG_ENGINE:
        _prepare_tg_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt, base_sha, head_sha, merged_tree,
                       [p for p in diff if p])
        return

    base_proj = temp / "ballast-base-projection"
    head_proj = temp / "ballast-head-projection"
    base_rvars = copy_config(base_wt, base_proj, unit_target, allow_import_blocks=True)
    head_rvars = copy_config(merge_wt, head_proj, unit_target, allow_import_blocks=True)
    base_dependencies = prepare_dependencies(base_proj, unit_target, runner=run_tf_docker)
    head_dependencies = prepare_dependencies(head_proj, unit_target, runner=run_tf_docker)
    review = [
        f'{notice["path"]}: {notice["message"]}'
        for projection in (base_proj, head_proj)
        for notice in configuration_warnings(projection)
    ]
    if base_dependencies != head_dependencies:
        review.append("PR dependency resolution differs from the baseline.")
    private_edits = radius.private_edits.get(consumer.key, False)
    (temp / "pr-meta.json").write_text(
        json.dumps(
            {
                "merged_tree": merged_tree,
                "allowed_roots": sorted({unit_target["root"], *radius.hcl_dirs}),
                "private_edits": private_edits,
                "base_region_vars": base_rvars,
                "head_region_vars": head_rvars,
                "review": list(dict.fromkeys(review)),
            }
        ),
        encoding="utf-8",
    )
    _write_github_outputs(
        {
            "merged_tree": merged_tree,
            "private_edits": "true" if private_edits else "false",
            "region": unit_target["region"],
            "account_id": unit_target["account_id"],
            "plan_role_arn": unit_target["plan_role_arn"],
            "policy": _plan_policy(adapter, unit, "preview"),
        }
    )


def _prepare_tg_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt, base_sha, head_sha, merged_tree, diff):
    """Terragrunt PR prepare (zero credentials): static check, consumer scope, and a rendered projection per side.

    Single-unit gate only. Fan-out over every affected registered unit is the Phase 4 matrix; a change that reaches an
    unregistered unit or an opaque dependency is blocked here (accepted decision 5, no bypass).
    """
    review = []
    region_vars: dict[str, list[str]] = {}
    for label, checkout, revision in (("base", base_wt, base_sha), ("head", merge_wt, head_sha)):
        projection = temp / f"ballast-{label}-projection"
        ctx = ExecutionContext(checkout, temp, Path("out"), False, metadata={"projection": str(projection)})
        prep = adapter.prepare(unit, RevisionSpec(revision, "update", allow_import_blocks=True), ctx)
        region_vars[label] = list(prep.get("region_vars") or [])
        review.extend(f'{notice["path"]}: {notice["message"]}' for notice in prep.get("warnings", []))
    (temp / "pr-meta.json").write_text(json.dumps({
        "merged_tree": merged_tree, "allowed_roots": [unit.identity.path], "private_edits": True,
        "base_region_vars": region_vars["base"], "head_region_vars": region_vars["head"],
        "review": list(dict.fromkeys(review)),
    }), encoding="utf-8")
    _write_github_outputs({
        "merged_tree": merged_tree, "private_edits": "true", "region": unit.identity.region,
        "account_id": unit.identity.account_id, "plan_role_arn": unit.plan_role_arn,
        "policy": _plan_policy(adapter, unit, "preview"),
    })


def _prepare_cfn_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt, base_sha, head_sha, merged_tree, diff,
                    consumer_stacks=frozenset()):
    review = []
    types = set()
    for label, checkout, revision in (("base", base_wt, base_sha), ("head", merge_wt, head_sha)):
        projection = temp / f"ballast-{label}-projection"
        ctx = ExecutionContext(checkout, temp, Path("out"), False, metadata={"projection": projection})
        prep = adapter.prepare(unit, RevisionSpec(revision, "update"), ctx)
        types.update(prep["resource_types"])
        review.extend(prep.get("warnings", []))
    base, head = [adapter._prepared(ExecutionContext(
        repo_dir, temp, Path("out"), False, metadata={"projection": temp / f"ballast-{label}-projection"},
    )) for label in ("base", "head")]
    review.extend(adapter.preview_warnings(base["template"], head["template"]))
    if unit.identity.engine == "cdk":
        affected = {name for name in base["assembly"].keys() | head["assembly"].keys()
                    if base["assembly"].get(name) != head["assembly"].get(name)}
        review.extend(f"CDK changes an unregistered stack: {stack}"
                      for stack in sorted(affected - {head["assembly_stack"]} - set(consumer_stacks)))
    (temp / "pr-meta.json").write_text(json.dumps({
        "merged_tree": merged_tree, "allowed_roots": [unit.identity.path], "private_edits": True,
        "base_region_vars": [], "head_region_vars": [],
        "review": list(dict.fromkeys(review)),
    }), encoding="utf-8")
    _write_github_outputs({
        "merged_tree": merged_tree, "private_edits": "true", "region": unit.identity.region,
        "account_id": unit.identity.account_id, "plan_role_arn": unit.plan_role_arn,
        "policy": _plan_policy(adapter, unit, "preview", state_resource_types=types),
    })


def _load_unit_info(temp: Path) -> dict[str, Any] | None:
    path = temp / "pr-unit.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _load_consumer_approvals(intent: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The collateral entries of the immutable approval record. They bind each unit's identity only."""
    return effective_unit_approvals(intent)


def _prepare_pulumi_pr(adapter, unit, repo_dir, temp, base_wt, merge_wt, base_sha, head_sha, merged_tree, diff):
    review = []
    types = set(unit.engine_config.get("resource_types", ()))
    for label, checkout, revision in (("base", base_wt, base_sha), ("head", merge_wt, head_sha)):
        ctx = ExecutionContext(checkout, temp, Path("out"), False,
                               metadata={"projection": temp / f"ballast-{label}-projection", "execute_program": True})
        prep = adapter.prepare(unit, RevisionSpec(revision, "update"), ctx)
        types.update(prep["resource_types"])
        review.extend(prep.get("warnings", []))
    (temp / "pr-meta.json").write_text(json.dumps({
        "merged_tree": merged_tree, "allowed_roots": [unit.identity.path], "private_edits": True,
        "base_region_vars": [], "head_region_vars": [],
        "review": list(dict.fromkeys(review)),
    }), encoding="utf-8")
    _write_github_outputs({
        "merged_tree": merged_tree, "private_edits": "true", "region": unit.identity.region,
        "account_id": unit.identity.account_id, "plan_role_arn": unit.plan_role_arn,
        "policy": _plan_policy(adapter, unit, "preview", state_resource_types=types),
    })


def _pulumi_runtime(adapter, unit, target) -> dict[str, Any]:
    """Runner-only inputs for Pulumi containers: the passphrase secret, fetched with its own narrow session."""
    ref = unit.engine_config.get("passphrase_secret_ref")
    if not ref:
        return {}
    from ballast_adapters.runner_credentials import fetch_secret_env
    from ballast_adapters.session_policy import validate_secret_var_allowed

    source = "secretsmanager" if ref.startswith("arn:aws:secretsmanager:") else "ssm"
    scope = {"region": unit.identity.region, "account_id": unit.identity.account_id,
             "plan_role_arn": unit.plan_role_arn}
    validate_secret_var_allowed(source, ref, scope)
    values, _ = fetch_secret_env({**scope, "secret_vars": [{"name": "PULUMI_CONFIG_PASSPHRASE", "source": source, "ref": ref}]},
                                 adapter.passphrase_session_policy(unit))
    return {"secret_env": {"PULUMI_CONFIG_PASSPHRASE": values["TF_VAR_PULUMI_CONFIG_PASSPHRASE"]}}


def cmd_pr_op_check(target: dict[str, Any]) -> None:
    temp = Path(os.environ["RUNNER_TEMP"])
    intent_path = temp / "ballast-intent.json"
    intent = json.loads(intent_path.read_text(encoding="utf-8"))
    validate_current_operation(intent, os.environ.get("BALLAST_OPERATION_REGION") or target["region"])
    if is_v2(intent):
        _load_consumer_approvals(intent)  # validate bindings before any credentialed work
    (temp / "ballast-op-checked.json").write_text(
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
    unit_info = _load_unit_info(temp)
    role = unit_info["role"] if unit_info else ROLE_TARGET
    unit_key = unit_info["key"] if unit_info else key_for_unit(unit)
    unit_ident = unit_info["unit_id"] if unit_info else unit_id(unit_key)
    pr_meta = json.loads((temp / "pr-meta.json").read_text(encoding="utf-8"))
    intent_path = temp / "ballast-intent.json"
    intent = json.loads(intent_path.read_text(encoding="utf-8"))
    checked_path_file = temp / "ballast-op-checked.json"
    require(checked_path_file.is_file(), "Operation approval check output missing.")
    checked = json.loads(checked_path_file.read_text(encoding="utf-8"))
    require(checked == intent, "Operation approval verification mismatch.")

    identity = {
        "repo": target["repo"].lower(),
        "branch": os.environ["PR_BRANCH"],
        "head_sha": os.environ["HEAD_SHA"],
        "base_sha": os.environ["BASE_SHA"],
    }
    if role == ROLE_TARGET:
        identity.update({"account_id": account, "region": target["region"], "root_dir": target["root"]})
    for key, val in identity.items():
        require(bool(val) and intent.get(key) == val, f"Approval record {key} does not match CI identity.")
    if role == ROLE_TARGET and is_v2(intent):
        require(intent.get("target_unit") == unit_key, "Approval record target unit does not match the approved target.")
    entry = {}
    if role == ROLE_TARGET:
        reviewed = intent.get("reviewed_identity")
    elif is_v2(intent):
        entry = _load_consumer_approvals(intent).get(unit_key) or {}
        reviewed = (entry.get("unit_identity") or {}).get("reviewed_identity")
    else:
        reviewed = None
    reviewed_state = require_reviewed_binding(unit, reviewed)

    head_proj = temp / "ballast-head-projection"
    base_proj = temp / "ballast-base-projection"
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
            "tf_runner": run_tf_docker,
            **_tg_meta(engine),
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
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, TimeoutError):
        # Command diagnostics may contain repository or provider values. Report the
        # missing plan without publishing those diagnostics as PR evidence.
        preview_res = PreviewResult(ChangeSet(
            unit.identity, StateSnapshot(commit_sha=os.environ["HEAD_SHA"]), "preview",
            datetime.now(timezone.utc).isoformat(),
            Completeness(complete=False, applyable=False, errored=True),
        ))
    live = preview_res.changeset.state
    baseline = preview_res.baseline_changeset
    review = list(pr_meta.get("review") or [])
    if engine == _TG_ENGINE and baseline is not None:
        # Terragrunt's digest includes rendered configuration. Compare the base render.
        live = StateSnapshot(lineage=live.lineage, serial=live.serial, state_digest=baseline.state.state_digest)
    for state in (live, baseline.state if baseline is not None else live):
        if state.lineage is None:
            continue
        try:
            require_reviewed_state(reviewed_state, state)
        except ValueError:
            review.append("State changed since the engineer selected the finding. Review the current plan.")
    raw_baseline = ctx.metadata.get("last_raw_baseline")
    baseline_complete = (
        not raw_baseline.get("errored") and raw_baseline.get("complete") is not False
        if isinstance(raw_baseline, dict) else baseline is not None and baseline.completeness.complete
    )
    if not baseline_complete:
        review.append("An independent baseline comparison is unavailable or incomplete.")

    raw_head = ctx.metadata.get("last_raw_plan")
    redacted = redact_plan(raw_head) if isinstance(raw_head, dict) else redact_changeset(preview_res.changeset).to_dict()
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, indent=2, default=str), encoding="utf-8")
    (out_dir / "changeset.redacted.json").write_text(
        json.dumps(redact_changeset(preview_res.changeset).to_dict(), indent=2, default=str),
        encoding="utf-8",
    )

    eval_target: Any = raw_head if engine == "terraform" and isinstance(raw_head, dict) else preview_res.changeset
    eval_base: Any = ctx.metadata.get("last_raw_baseline") if engine == "terraform" and isinstance(ctx.metadata.get("last_raw_baseline"), dict) else preview_res.baseline_changeset
    if role == ROLE_TARGET:
        approved_adoptions = resolve_approved_adoptions(intent, mode="update") if engine not in _NON_HCL_GATED else None
        task_kind = intent.get("task_kind") if engine not in _NON_HCL_GATED else None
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
            exclusive_import=task_kind == TASK_ADOPT,
            codify_state=task_kind == TASK_CODIFY_STATE,
            adopt_cleanup=task_kind == TASK_ADOPT_CLEANUP,
            removed_imports=intent.get("removed_imports") or [],
        )
        try:
            result["blast_radius"] = {
                "role": ROLE_TARGET,
                "plan_digest": plan_digest(plan_delta(eval_target, eval_base)) if eval_base is not None else None,
                "changes": delta_summary(plan_delta(eval_target, eval_base)) if eval_base is not None else [],
            }
        except (ValueError, KeyError, TypeError):
            result["blast_radius"] = {"role": ROLE_TARGET, "plan_digest": None, "changes": []}
    else:
        consumer_gate = functools.partial(
            evaluate, exclusive_import=intent.get("task_kind") == TASK_ADOPT,
            adopt_cleanup=intent.get("task_kind") == TASK_ADOPT_CLEANUP,
        ) if (
            intent.get("task_kind") in (TASK_ADOPT, TASK_ADOPT_CLEANUP) and engine not in _NON_HCL_GATED
        ) else evaluate  # an Adopt or Adopt cleanup PR may not change any other environment
        result = evaluate_consumer(eval_target, eval_base, evaluate_fn=consumer_gate) if eval_base is not None else evaluate(eval_target, "update")
    if "approved_adoptions" in intent:
        if engine in _NON_HCL_GATED:
            review.append("Attribute-level adoption comparison is unavailable for this engine.")
        elif not pr_meta["private_edits"]:
            review.append("The PR edits shared inputs or modules; review plans for all affected environments.")
    for notice in dict.fromkeys(review):
        check = {"id": "CONFIGURATION_REVIEW", "status": "review", "message": notice, "addresses": []}
        result["checks"].append(check)
        result.setdefault("needs_review", []).append(check)
    (out_dir / "policy.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    label = "Selected environment" if role == ROLE_TARGET else "Other environment"
    summary = (
        f"## {label}: `{target['root']}` / `{target.get('workspace', '')}` (`{os.environ['HEAD_SHA'][:8]}` ← `{os.environ['BASE_SHA'][:8]}`)\n"
        + to_markdown(result)
    )
    (out_dir / "summary.md").write_text(summary, encoding="utf-8")
    blast = result.get("blast_radius") or {}
    verdict = {
        "schema_version": "2.0",
        "unit_id": unit_ident,
        "key": unit_key,
        "role": role,
        "decision": result["decision"],
        "plan_digest": blast.get("plan_digest"),
        "changes": blast.get("changes") or [],
        "counts": blast.get("counts") or consumer_summary_counts(blast.get("changes") or []),
        "checks": [c for c in result["checks"] if c.get("status") == "fail"],
        "review": [c for c in result["checks"] if c.get("status") == "review"],
        "head_sha": os.environ["HEAD_SHA"],
        "base_sha": os.environ["BASE_SHA"],
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
    }
    (out_dir / "unit-verdict.json").write_text(json.dumps(verdict, indent=2, default=str), encoding="utf-8")
    if result["decision"] != "allow":
        raise SystemExit(2)


def cmd_pr_unit_outcome() -> None:
    """Record how this matrix job's own steps ended. Runs last in every unit job, even after a failure."""
    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    outcome = {
        "schema_version": "2.0",
        "unit_id": os.environ.get("BALLAST_UNIT_ID", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "head_sha": os.environ.get("HEAD_SHA", ""),
        "base_sha": os.environ.get("BASE_SHA", ""),
        "gate_outcome": os.environ.get("GATE_OUTCOME", ""),
        "job_status": os.environ.get("JOB_STATUS", ""),
    }
    (out_dir / "unit-outcome.json").write_text(json.dumps(outcome, indent=2), encoding="utf-8")


def _read_json_object(path: Path) -> dict[str, Any] | None:
    try:
        item = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return item if isinstance(item, dict) else None


def _collect_unit_results(verdict_dir: Path, report: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Accept exactly one verdict per unit, from the current run attempt, backed by a successful job outcome."""
    run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "").strip()
    errors: list[str] = []
    verdicts: dict[str, dict[str, Any]] = {}
    for path in sorted(verdict_dir.glob("**/unit-verdict.json")) if verdict_dir.is_dir() else []:
        folder = path.parent
        item = _read_json_object(path)
        if item is None or not isinstance(item.get("unit_id"), str) or not re.fullmatch(r"[0-9a-f]{16}", item["unit_id"]):
            errors.append(f"MALFORMED_CONSUMER_RESULT: {folder.name} has no valid unit id.")
            continue
        uid = item["unit_id"]
        problems = []
        if folder.name != f"ballast-unit-{uid}-{attempt}":
            problems.append(f"RESULT_NAME_MISMATCH: artifact {folder.name} does not belong to unit {uid} of attempt {attempt or '?'}.")
        if item.get("schema_version") != "2.0":
            problems.append(f"MALFORMED_CONSUMER_RESULT: result for {uid} has an unsupported schema.")
        if (str(item.get("run_id") or ""), str(item.get("run_attempt") or "")) != (run_id, attempt) or not run_id or not attempt:
            problems.append(f"STALE_CONSUMER_RESULT: result for {item.get('key')} is not from this run attempt.")
        if item.get("head_sha") != report.get("head_sha") or item.get("base_sha") != report.get("base_sha"):
            problems.append(f"STALE_CONSUMER_RESULT: result for {item.get('key')} is for a different PR revision.")
        outcome = _read_json_object(folder / "unit-outcome.json")
        if (outcome is None or outcome.get("unit_id") != uid or outcome.get("schema_version") != "2.0"
                or (str(outcome.get("run_id") or ""), str(outcome.get("run_attempt") or "")) != (run_id, attempt)
                or (outcome.get("head_sha"), outcome.get("base_sha")) != (item.get("head_sha"), item.get("base_sha"))):
            problems.append(f"UNIT_OUTCOME_MISSING: the job outcome for {item.get('key')} is missing or not from this run.")
        elif (outcome.get("gate_outcome"), outcome.get("job_status")) != ("success", "success"):
            problems.append(f"UNIT_JOB_FAILED: the job for {item.get('key')} ended as "
                            f"{outcome.get('job_status')}/{outcome.get('gate_outcome')} and cannot allow the PR.")
        if uid in verdicts:
            problems.append(f"DUPLICATE_CONSUMER_RESULT: more than one result claims unit {uid}.")
        errors.extend(problems)
        verdicts[uid] = {**item, "decision": "block"} if problems or uid in verdicts else item
    return verdicts, errors


def _unit_report_details(verdict_dir: Path, verdicts: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per-environment gate result and value-safe resource rows, read from each accepted unit artifact."""
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "").strip()
    details: dict[str, dict[str, Any]] = {}
    for uid, verdict in verdicts.items():
        folder = verdict_dir / f"ballast-unit-{uid}-{attempt}"
        policy = _read_json_object(folder / "policy.json")
        changeset = _read_json_object(folder / "changeset.redacted.json")
        entry: dict[str, Any] = {"policy": policy}
        if changeset is not None:
            try:
                introduced = {str(row.get("address")) for row in verdict.get("changes") or [] if row.get("address")}
                entry["rows"] = change_rows(changeset, introduced)
            except (KeyError, TypeError, ValueError):
                pass  # the environment section then shows the gate result only
        details[uid] = entry
    return details


def cmd_pr_aggregate(target: dict[str, Any]) -> None:
    """Aggregate job: one decision across every expected consumer. Holds no AWS credentials."""
    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = Path(os.environ.get("BALLAST_BLAST_REPORT", "blast/blast-radius.json"))
    report: dict[str, Any] = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else {}
    prepare_errors = [str(e) for e in report.get("prepare_errors") or []]
    errors: list[str] = []
    if not report:
        errors.append("PREPARE_MISSING: the consumer resolution report is missing.")
    if os.environ.get("PREPARE_RESULT", "success") != "success":
        errors.append(f"PREPARE_FAILED: the prepare job finished as {os.environ.get('PREPARE_RESULT')}.")
    plan_result = os.environ.get("PLAN_RESULT", "")
    if not prepare_errors and plan_result != "success":
        # A failed, cancelled or skipped matrix cannot allow a PR, whatever its result files claim.
        errors.append(f"MATRIX_INCOMPLETE: the plan jobs finished as {plan_result or 'unknown'}.")
    if report:
        record, record_sha, record_errors = _approval_record()
        errors.extend(record_errors)
        if record is not None:
            errors.extend(_approval_identity_errors(
                record, repo=str(report.get("repo") or ""), branch=str(report.get("branch") or ""),
                head_sha=str(report.get("head_sha") or ""), base_sha=str(report.get("base_sha") or ""),
            ))
            if report.get("approval_sha") != record_sha:
                errors.append("APPROVAL_RECORD_MISMATCH: the matrix was planned against a different approval record.")
            errors.extend(approval_inventory_errors(
                record, {str(c.get("key")) for c in report.get("consumers") or []}, approved_target=report.get("approved_unit"),
            ))
    verdict_dir = Path(os.environ.get("BALLAST_VERDICT_DIR", "units"))
    verdicts, result_errors = _collect_unit_results(verdict_dir, report)
    errors.extend(result_errors)
    result = aggregate_verdicts(
        report.get("consumers") or [],
        verdicts,
        unregistered=report.get("unregistered") or [],
        opaque=report.get("opaque") or [],
        limit=int(report.get("limit") or max_consumer_units()),
        prepare_errors=[*prepare_errors, *errors],
        expect_results=not prepare_errors,
        review_items=report.get("review") or [],
    )
    result.update(
        schema_version="2.0",
        repo=report.get("repo"),
        branch=report.get("branch"),
        head_sha=report.get("head_sha"),
        base_sha=report.get("base_sha"),
        pr_number=os.environ.get("PR_NUMBER", ""),
        run_id=os.environ.get("GITHUB_RUN_ID", ""),
        run_attempt=os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        approval_sha=report.get("approval_sha"),
    )
    (out_dir / "aggregate.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    server, repo_slug, run = (os.environ.get(k, "") for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    report_doc = render_pr_report(
        result, _unit_report_details(verdict_dir, verdicts),
        head_sha=str(report.get("head_sha") or ""), base_sha=str(report.get("base_sha") or ""),
        run_url=f"{server}/{repo_slug}/actions/runs/{run}" if server and repo_slug and run else None,
    )
    (out_dir / "summary.md").write_text(report_doc["markdown"], encoding="utf-8")
    # The workflow posts this as the "Ballast Policy Gate" check run. It holds redacted plan data only.
    (out_dir / "check-run.json").write_text(json.dumps({k: report_doc[k] for k in ("name", "conclusion", "title", "summary")}, indent=2), encoding="utf-8")
    if result["decision"] != "allow":
        raise SystemExit(2)

def cmd_restore_inputs(target: dict[str, Any]) -> None:
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    check_approved_role(target["plan_role_arn"], kind="plan")
    if target.get("apply_role_arn"):
        check_approved_role(target["apply_role_arn"], kind="apply")
    if engine == _PULUMI:
        require(os.environ.get("BALLAST_ENABLE_PULUMI_RESTORE", "").lower() == "true",
                "Pulumi Restore AWS is disabled. Set BALLAST_ENABLE_PULUMI_RESTORE=true to enable it.")
    _write_github_outputs(
        {
            "repo": target["repo"],
            "branch": target.get("branch") or "main",
            "region": target["region"],
            "account_id": target["account_id"],
            "plan_role_arn": target["plan_role_arn"],
            "apply_role_arn": target.get("apply_role_arn") or "",
            **({"verify_policy": _plan_policy(adapter, unit, "verify")}
               if engine in _NON_HCL_GATED else {}),
            "policy": _plan_policy(adapter, unit, "preview"),
        }
    )


def _restore_projection(source: Path, target: dict[str, Any], name: str) -> tuple[Path, list[str]]:
    temp = Path(os.environ["RUNNER_TEMP"])
    projection = temp / f"ballast-{name}-projection"
    if dependency_evidence(projection) or os.environ.get("BALLAST_SCOPED_SESSIONS") == "1" or _resolve_engine(target) == _TG_ENGINE:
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
        if os.environ.get("BALLAST_RESTORE_STAGE", "restore") == "restore":
            cmd_drift_prepare(target)
        return
    kind = os.environ["BALLAST_RESTORE_STAGE"]
    require(kind in ("restore", "restore-apply", "restore-verify"), "Invalid restore preparation stage")
    repo = Path("candidate").resolve()
    expected = os.environ["EXPECTED_COMMIT"]
    actual = _verify_checkout_revision(repo, target, expected_commit=expected)
    temp = Path(os.environ["RUNNER_TEMP"])
    adapter = get_adapter(_resolve_engine(target))
    unit = target_to_bound_unit(target, engine=adapter.engine)

    def project(source: Path, name: str, revision: str) -> None:
        ctx = ExecutionContext(repo_dir=source, work_dir=temp, out_dir=Path("out"), aws_credentials_active=False,
                               metadata={"projection": str(temp / f"ballast-{name}-projection")})
        result = adapter.prepare(unit, RevisionSpec(commit_sha=revision, mode="restore"), ctx)
        (temp / f"{name}-region-vars.json").write_text(json.dumps(result["region_vars"]), encoding="utf-8")

    project(repo, kind, actual)
    if _resolve_engine(target) == _TG_ENGINE:
        # The rendered configuration is bound to the reviewed commit; there is no approved-revision re-plan for Terragrunt.
        require(actual == expected, "Terragrunt restore requires the reviewed commit.")
    if kind == "restore" and actual != expected:
        require(_is_git_ancestor(repo, expected, actual), "Restore checkout does not descend from the reviewed commit")
        approved = temp / "approved-wt"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "--detach", str(approved), expected], check=True)
        project(approved, "approved", expected)
        require(dependency_evidence(temp / "ballast-approved-projection") == dependency_evidence(temp / "ballast-restore-projection"),
                "Restore dependency resolution differs from the approved revision")


def _pulumi_restore_prepare(target: dict[str, Any]) -> None:
    """Install dependencies without credentials where the program will run; verification executes no user code."""
    stage = os.environ["BALLAST_RESTORE_STAGE"]
    require(stage in ("restore", "restore-apply", "restore-verify"), "Invalid restore preparation stage")
    repo = Path("candidate").resolve()
    actual = _verify_checkout_revision(repo, target, expected_commit=os.environ["EXPECTED_COMMIT"])
    require(actual == os.environ["EXPECTED_COMMIT"] or stage == "restore", "Pulumi restore requires the reviewed commit.")
    temp = Path(os.environ["RUNNER_TEMP"])
    unit = target_to_bound_unit(target, engine=_PULUMI)
    ctx = ExecutionContext(repo, temp, Path("out"), False, metadata={
        "projection": temp / f"ballast-{stage}-projection", "execute_program": stage != "restore-verify"})
    get_adapter(_PULUMI).prepare(unit, RevisionSpec(actual, "restore"), ctx)


def _pulumi_restore_plan(adapter, unit, target, repo_dir, temp, commit):
    allowed = json.loads(os.environ["ALLOWED_ADDRESSES"])
    require(isinstance(allowed, list) and bool(allowed) and all(isinstance(a, str) for a in allowed),
            "Select the drifted resource URNs for Pulumi restore.")
    out = Path("out")
    out.mkdir(parents=True, exist_ok=True)
    ctx = ExecutionContext(repo_dir, temp, out, True, metadata={
        "projection": temp / "ballast-restore-projection", "commit_sha": commit,
        "expected_lineage": os.environ["EXPECTED_LINEAGE"], "expected_serial": os.environ["EXPECTED_SERIAL"],
        **_pulumi_runtime(adapter, unit, target)})
    targets = tuple(allowed) if os.environ.get("TARGETED_RESTORE", "").lower() == "true" else ()
    reviewed_state = _restore_reviewed_state(unit)
    with _state_change_error():
        result = adapter.preview(unit, RevisionSpec(commit, "restore", targets), ctx)
    artifact = result.artifact
    saved = False
    try:
        require_reviewed_state(reviewed_state, result.changeset.state)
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
                               **_plan_binding_outputs(result.changeset, verdict, reviewed_state),
                               "dependency_digest": "", "secret_version_digest": ""})
        saved = True
    finally:
        if artifact and not saved:
            adapter.discard_review(unit, artifact, ctx)


def _pulumi_restore_apply(adapter, unit, target, repo_dir, temp, commit):
    import base64

    data = (temp / "reviewed.tfplan").read_bytes()  # the workflow downloads the verified receipt to this fixed path
    require(hashlib.sha256(data).hexdigest() == os.environ["REVIEWED_SHA"], "Pulumi review receipt hash mismatch.")
    receipt = json.loads(data)
    state = StateSnapshot.from_dict(receipt["state"])
    require(state.commit_sha == commit, "Pulumi review receipt differs from the approved commit.")
    require_reviewed_state(_restore_reviewed_state(unit), state)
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
        "projection": temp / "ballast-restore-apply-projection", "commit_sha": commit, **_pulumi_runtime(adapter, unit, target)})
    with _state_change_error():
        adapter.apply_reviewed(unit, artifact, ctx)


@contextmanager
def _state_change_error():
    try:
        yield
    except ValueError as exc:
        message = str(exc).lower()
        if "state mismatch" in message or "verification found a different stack" in message or (
            "changed" in message and any(word in message for word in ("state", "lineage", "serial", "checkpoint", "terragrunt configuration"))
        ):
            raise ValueError(REVIEW_CHANGED) from exc
        raise


def _restore_reviewed_state(unit: BoundUnit) -> dict[str, Any]:
    reviewed = json.loads(os.environ.get("BALLAST_TARGET", "{}")).get("reviewed_identity")
    state = require_reviewed_binding(unit, reviewed)
    require(state["lineage"] == os.environ.get("EXPECTED_LINEAGE")
            and str(state["serial"]) == os.environ.get("EXPECTED_SERIAL"), REVIEW_CHANGED)
    return state


def cmd_restore_plan(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    reviewed_state = _restore_reviewed_state(unit)
    _check_egress(adapter, engine)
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
    if engine == _TG_ENGINE:
        require(head_sha == expected_commit, "Terragrunt restore requires the reviewed commit.")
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
            **_tg_meta(engine),
        },
    )
    with _state_change_error():
        preview_res = adapter.preview(
            unit,
            RevisionSpec(commit_sha=head_sha, mode="restore", target_addresses=target_addrs),
            ctx,
        )
    require_reviewed_state(reviewed_state, preview_res.changeset.state)
    plan_raw = ctx.metadata.get("last_raw_plan")

    validated_commit = expected_commit
    commit_revalidated = False
    if expected_commit != head_sha:
        require(
            _is_git_ancestor(repo_dir, expected_commit, head_sha),
            f"Checked-out HEAD {head_sha[:8]} does not descend from expected commit {expected_commit[:8]}.",
        )
        approved_wt = temp / "approved-wt"
        if not approved_wt.exists():
            subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(approved_wt), expected_commit], check=True)
        app_proj, app_rvars = _restore_projection(approved_wt, target, "approved")
        runner = adapter._runner_from_ctx(ctx)
        lineage, serial = _init_and_check_state(app_proj, target, runner=runner)
        require_reviewed_state(reviewed_state, StateSnapshot(lineage=lineage, serial=serial))
        t_args = _restore_target_flags()
        runner(app_proj, target, "plan", "-input=false", "-lock=false", "-no-color", *_var_args(target, app_rvars), *t_args, "-out=approved.tfplan")
        approved = json.loads(runner(app_proj, target, "show", "-json", "approved.tfplan").stdout)
        lineage, serial = _check_state(app_proj, target, runner=runner)
        require_reviewed_state(reviewed_state, StateSnapshot(lineage=lineage, serial=serial))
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
    # Preserve engine-aware evidence hashes rather than re-reading as Terraform.
    gate_target: Any = plan_raw if engine == "terraform" and isinstance(plan_raw, dict) else preview_res.changeset
    # The adapter marks a targeted ChangeSet. The raw plan dictionary carries no such mark, so pass the trusted flag.
    targeted = bool(target_addrs) or bool(preview_res.changeset.completeness.targeted)
    gate_res = evaluate(
        gate_target,
        mode="restore",
        allowed=json.loads(os.environ["ALLOWED_ADDRESSES"]),
        expected_drift_hash=os.environ["EXPECTED_DRIFT_HASH"],
        expected_commit=expected_commit,
        actual_commit=head_sha,
        commit_revalidated=commit_revalidated,
        targeted=targeted,
    )
    if target.get("provider_roles"):
        selected = set(json.loads(os.environ["ALLOWED_ADDRESSES"]))
        gate_res["accounts"] = sorted({entry.account_id or target["account_id"]
                                       for entry in preview_res.changeset.drift_entries if entry.address in selected})
    gate_res["dependencies"] = dependency_evidence(proj)
    gate_res["configuration_warnings"] = configuration_warnings(proj)
    (out_dir / "policy.json").write_text(json.dumps(gate_res, indent=2, default=str), encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        review_buf = io.StringIO()
        with redirect_stdout(review_buf):
            _review(str(out_dir / "plan.redacted.json"))
        with Path(summary_path).open("a", encoding="utf-8") as stream:
            stream.write(f"## Central Restore Review (`{target['repo']}` · `{target['root']}` · `{target['workspace']}`)\n")
            stream.write(to_markdown(gate_res) + "\n\n")
            if gate_res.get("accounts"):
                stream.write("AWS accounts: " + ", ".join(gate_res["accounts"]) + "\n\n")
            stream.write(review_buf.getvalue() + "\n")
    else:
        _review(str(out_dir / "plan.redacted.json"))
    require(gate_res["decision"] == "allow", "Restore policy gate blocked.")

    root, inner = _restore_authorization_context(adapter, engine, unit, proj, target) if engine == _TG_ENGINE else (None, target)
    saved_plan = preview_res.artifact.local_path if preview_res.artifact and preview_res.artifact.local_path else ((root or _tf_root_in(proj, target)) / "restore.tfplan")
    check_saved_plan_encryption(saved_plan, inner)
    sha = preview_res.artifact.artifact_digest if preview_res.artifact else hashlib.sha256(saved_plan.read_bytes()).hexdigest()
    _write_github_outputs(
        {
            "validated_commit": validated_commit,
            "plan_path": str(saved_plan),
            "sha": sha,
            **_plan_binding_outputs(preview_res.changeset, gate_res, reviewed_state),
            "operations": json.dumps(reviewed_operations(preview_res.changeset.resource_changes), separators=(",", ":")),
            "dependency_digest": dependency_digest(dependency_evidence(proj)),
            "secret_version_digest": dependency_digest(ctx.metadata.get("secret_versions", {})),
            **({"rendered_sha": str(preview_res.artifact.metadata.get("rendered_config_sha256") or "")}
               if engine == _TG_ENGINE and preview_res.artifact else {}),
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
    reviewed_state = _restore_reviewed_state(unit)
    with _state_change_error():
        result = adapter.preview(unit, RevisionSpec(commit, "restore", tuple(allowed)), ctx)
    artifact = result.artifact
    saved = False
    try:
        require_reviewed_state(reviewed_state, result.changeset.state)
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
            **_plan_binding_outputs(result.changeset, verdict, reviewed_state),
        })
        saved = True
    finally:
        if artifact and not saved:
            adapter.discard_review(unit, artifact, ctx)




def _plan_binding_outputs(changeset, verdict: dict[str, Any], reviewed_state: dict[str, Any]) -> dict[str, str]:
    """What the gated plan covers. The apply job checks it against the engineer's signed authorization."""
    addresses = sorted({c.address for c in changeset.resource_changes if not c.is_noop})
    return {
        "plan_addresses": json.dumps(addresses, separators=(",", ":")),
        "plan_drift_hash": str(verdict.get("drift_hash") or ""),
        "plan_lineage": str(reviewed_state["lineage"]),
        "plan_serial": str(reviewed_state["serial"]),
    }


def _restore_manifest() -> dict[str, Any]:
    """The gated plan, as the plan job reported it. Present in apply stages only."""
    return {
        "correlation_id": os.environ["BALLAST_CORRELATION_ID"],
        "revision": os.environ["REVIEWED_COMMIT"],
        "artifact_sha": os.environ["REVIEWED_SHA"],
        "plan_key": os.environ.get("REVIEWED_KEY", ""),
        "operations": json.loads(os.environ.get("REVIEWED_OPERATIONS") or "{}"),
        "plan_addresses": json.loads(os.environ.get("REVIEWED_ADDRESSES") or "[]"),
        "plan_drift_hash": os.environ.get("REVIEWED_DRIFT_HASH", ""),
        "plan_lineage": os.environ.get("REVIEWED_LINEAGE", ""),
        "plan_serial": os.environ.get("REVIEWED_SERIAL", ""),
        "dependency_digest": os.environ.get("REVIEWED_DEPENDENCY_DIGEST", ""),
        "secret_version_digest": os.environ.get("REVIEWED_SECRET_VERSION_DIGEST", ""),
        "rendered_sha": os.environ.get("REVIEWED_RENDERED_SHA", ""),
    }


_RESTORE_OFF = {"false", "0", "no", "off", "disabled"}


def restore_apply_enabled() -> bool:
    """BALLAST_ENABLE_RESTORE is an operator kill switch. Restore apply is on unless it is set to a false value."""
    return os.environ.get("BALLAST_ENABLE_RESTORE", "").strip().lower() not in _RESTORE_OFF


def _dispatched_restore_fields() -> dict[str, Any]:
    return {
        "correlation_id": os.environ["BALLAST_CORRELATION_ID"],
        "finding_id": os.environ["BALLAST_FINDING_ID"],
        "engine": os.environ["BALLAST_ENGINE"],
        "target": json.loads(os.environ["BALLAST_TARGET"]),
        "allowed_addresses": json.loads(os.environ["ALLOWED_ADDRESSES"]),
        "expected_drift_hash": os.environ["EXPECTED_DRIFT_HASH"],
        "expected_commit": os.environ["BALLAST_DISPATCH_COMMIT"],
        "expected_lineage": os.environ["EXPECTED_LINEAGE"],
        "expected_serial": os.environ["EXPECTED_SERIAL"],
        "targeted": os.environ.get("TARGETED_RESTORE", "false").lower() == "true",
    }


_AUTHORIZATION_FILE = "restore-authorization.json"
_BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


def _authorization_path() -> Path:
    return Path(os.environ["RUNNER_TEMP"]) / _AUTHORIZATION_FILE


def _authorization_key() -> str:
    return restore_auth.authorization_key(os.environ["BALLAST_CORRELATION_ID"])


def _approvals_bucket() -> str | None:
    """The approvals bucket when the workflow names one, else None (derived from the account when fetching)."""
    bucket = os.environ.get("BALLAST_DRIFT_REPORT_BUCKET", "").strip()
    require(not bucket or bool(_BUCKET_NAME.fullmatch(bucket)), "BALLAST_DRIFT_REPORT_BUCKET is not a valid bucket name.")
    return bucket or None


def cmd_restore_authorization_scope(target: dict[str, Any]) -> None:
    """Emit the session policy for the one object this restore's authorization lives in.

    The plan role may read the approvals bucket. This policy narrows the session to ``restore-authorizations/<id>.json``.
    The correlation ID is validated here, so a malformed dispatch input never reaches the policy JSON.
    """
    resource = f"arn:aws:s3:::{_approvals_bucket() or '*'}/{_authorization_key()}"
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": [resource]}]}
    _write_github_outputs({"policy": json.dumps(policy, separators=(",", ":"))})


def _fetch_restore_authorization() -> None:
    """Download the authorization with the credentials in the environment into RUNNER_TEMP. Any failure raises."""
    path = _authorization_path()
    path.unlink(missing_ok=True)
    region = os.environ.get("AWS_REGION", "").strip()
    account = subprocess.run(
        ["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"],
        check=True, capture_output=True, text=True, timeout=60,
    ).stdout.strip()
    require(bool(re.fullmatch(r"\d{12}", account)), "Could not resolve the account of the authorization fetch credentials.")
    bucket = _approvals_bucket() or f"ballast-drift-reports-{account}-{region}"
    subprocess.run(
        ["aws", "s3api", "get-object", "--bucket", bucket, "--expected-bucket-owner", account,
         "--key", _authorization_key(), "--no-cli-pager", str(path)],
        check=True, capture_output=True, text=True, timeout=60,
    )


def _verify_restore_authorization(*, reviewed_plan: bool, fetch: bool = False) -> dict[str, Any]:
    """Verify the engineer's selection. Returns the gated plan manifest when ``reviewed_plan`` is set.

    ``fetch`` downloads the document from the approvals bucket first (the plan job before it plans, and the apply job
    right before it assumes apply credentials). Without it the document fetched earlier in this job is re-read from
    RUNNER_TEMP and re-hashed. Either way the document's SHA-256 must equal the dispatched one.

    Before any plan, the document's hash, expiry and every dispatched input must match. Before apply credentials are
    assumed, the gated plan must also match it: only authorized addresses, the authorized drift evidence and state
    identity, and the artifact digest of the plan file this job downloaded.
    """
    require(restore_apply_enabled(), "Restore apply is disabled by the operator (BALLAST_ENABLE_RESTORE=false).")
    try:
        if fetch:
            _fetch_restore_authorization()
        payload = restore_auth.load(
            _authorization_path().read_bytes(), os.environ.get("BALLAST_RESTORE_AUTHORIZATION_SHA256", ""),
            correlation_id=os.environ["BALLAST_CORRELATION_ID"],
        )
        mismatched = restore_auth.binding_mismatches(payload, **_dispatched_restore_fields())
        require(not mismatched, "The engineer's restore authorization does not match this restore: " + ", ".join(mismatched))
        if not reviewed_plan:
            return {}
        manifest = _restore_manifest()
        problems = restore_auth.plan_mismatches(
            payload, plan_addresses=manifest["plan_addresses"], plan_drift_hash=manifest["plan_drift_hash"],
            plan_lineage=manifest["plan_lineage"], plan_serial=manifest["plan_serial"], plan_commit=manifest["revision"],
        )
        require(not problems, "The gated plan does not match the engineer's authorization: " + "; ".join(problems))
        reviewed = Path(os.environ["RUNNER_TEMP"]) / "reviewed.tfplan"
        require(hashlib.sha256(reviewed.read_bytes()).hexdigest() == manifest["artifact_sha"],
                "Reviewed restore artifact digest mismatch.")
    except (OSError, KeyError, TypeError, json.JSONDecodeError, restore_auth.AuthorizationError) as exc:
        raise ValueError(f"Restore apply requires a valid engineer authorization: {exc}") from exc
    except subprocess.SubprocessError as exc:
        raise ValueError("Restore apply requires a valid engineer authorization: it could not be fetched from the approvals bucket.") from exc
    return manifest


def cmd_restore_verify_authorization(target: dict[str, Any]) -> None:
    """Plan job: fetch the authorization and fail fast when the dispatch is not an engineer's selection.

    Runs before the candidate checkout, with only the exact-object session policy of ``restore-authorization-scope``.
    """
    _verify_restore_authorization(reviewed_plan=False, fetch=True)
    print("Engineer restore authorization verified for " + os.environ["BALLAST_CORRELATION_ID"])


def _check_egress(adapter, engine: str) -> None:
    """Pulumi and Terragrunt run user code or render dependencies with credentials. Verify their network first."""
    if engine in (_PULUMI, _TG_ENGINE):
        adapter.check_egress_readiness()


def _restore_authorization_context(adapter, engine, unit, projection, target):
    """The root and target that restore policy and plan-envelope checks use. Terragrunt resolves its reviewed inner unit."""
    if engine == _TG_ENGINE:
        return adapter.restore_authorization_context(unit, projection)
    return _tf_root_in(projection, target), target


def cmd_restore_authorize(target: dict[str, Any]) -> None:
    # Re-fetch and re-hash the authorization, then check it against the reviewed plan, before apply credentials exist.
    review = _verify_restore_authorization(reviewed_plan=True, fetch=True)
    require(target["plan_role_arn"] != target["apply_role_arn"],
            "Restore apply requires a distinct target apply role.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)
    _restore_reviewed_state(unit)
    _check_egress(adapter, engine)
    if engine == _PULUMI:
        # The apply policy comes only from the reviewed plan bytes whose digest matches the authorized plan.
        data = (Path(os.environ["RUNNER_TEMP"]) / "reviewed.tfplan").read_bytes()
        policy = adapter.apply_session_policy_from_receipt(unit, data, review["artifact_sha"])
    elif engine in _NON_HCL_GATED:
        policy = adapter.session_policy(unit, "apply")
    else:
        projection = Path(os.environ["RUNNER_TEMP"]) / "ballast-restore-apply-projection"
        root, inner = _restore_authorization_context(adapter, engine, unit, projection, target)
        policy = build_apply_session_policy(inner, review["operations"], backend=restore_backend_config(root, inner))
        if (root / "ballast_provider_session.tf").is_file():
            # Check the write policy fits before obtaining the primary role.
            build_apply_session_policy(inner, review["operations"], chained=True)
    _write_github_outputs({"policy": json.dumps(policy, separators=(",", ":")) if policy is not None else ""})


def _cfn_restore_apply(adapter, unit, repo_dir, temp, commit):
    data = (Path(os.environ["RUNNER_TEMP"]) / "reviewed.tfplan").read_bytes()
    require(hashlib.sha256(data).hexdigest() == os.environ["REVIEWED_SHA"],
            "CloudFormation review receipt hash mismatch.")
    receipt = json.loads(data)
    state = StateSnapshot(**receipt.pop("state"))
    identity = UnitIdentity(**receipt.pop("unit"))
    require(state.commit_sha == commit, "CloudFormation review receipt differs from the approved commit.")
    require_reviewed_state(_restore_reviewed_state(unit), state)
    require(sorted(receipt["metadata"]["targets"]) == sorted(json.loads(os.environ["ALLOWED_ADDRESSES"])),
            "CloudFormation review receipt differs from the approved resource selection.")
    artifact = ReviewedArtifact(unit=identity, state=state, **receipt)
    ctx = ExecutionContext(repo_dir, temp, Path("out"), True, metadata={"commit_sha": commit})
    with _state_change_error():
        adapter.apply_reviewed(unit, artifact, ctx)


def cmd_restore_apply(target: dict[str, Any]) -> None:
    # The apply session cannot read the bucket. Re-hash the document that restore-authorize fetched and re-check the plan.
    review = _verify_restore_authorization(reviewed_plan=True)
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS apply identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    reviewed_state = _restore_reviewed_state(unit)
    _check_egress(adapter, engine)
    temp = Path(os.environ["RUNNER_TEMP"])
    repo_dir = Path("candidate").resolve()
    commit = _verify_checkout_revision(repo_dir, target, expected_commit=os.environ.get("EXPECTED_COMMIT"))
    if engine == _PULUMI:
        # The workflow passes the validated plan role. The adapter's preflight preview assumes exactly that role.
        require(os.environ.get("BALLAST_PLAN_ROLE_ARN") == target["plan_role_arn"], REVIEW_CHANGED)
        require(commit == os.environ["EXPECTED_COMMIT"], "Pulumi apply requires the reviewed commit.")
        _pulumi_restore_apply(adapter, unit, target, repo_dir, temp, commit)
        return
    if engine in _CFN_ENGINES:
        require(commit == os.environ["EXPECTED_COMMIT"], "CloudFormation apply requires the reviewed commit.")
        _cfn_restore_apply(adapter, unit, repo_dir, temp, commit)
        return
    proj, rvars = _restore_projection(repo_dir, target, "restore-apply")
    reviewed_path = (Path(os.environ["RUNNER_TEMP"]) / "reviewed.tfplan")
    expected_sha = os.environ["REVIEWED_SHA"]
    if engine == _TG_ENGINE:
        require(os.environ.get("REVIEWED_RENDERED_SHA") == reviewed_state["digest"], REVIEW_CHANGED)
        # Check the downloaded plan envelope against the same reviewed inner unit that authorization used.
        _, inner = adapter.restore_authorization_context(unit, proj)
        check_saved_plan_encryption(reviewed_path, inner)
    artifact = ReviewedArtifact(
        engine=engine,  # type: ignore[arg-type]
        artifact_kind="tg_unit_tfplan_binary" if engine == _TG_ENGINE else "tfplan_binary",
        unit=unit.identity,
        state=StateSnapshot(
            commit_sha=os.environ.get("EXPECTED_COMMIT"),
            lineage=reviewed_state["lineage"],
            serial=reviewed_state["serial"],
            state_digest=reviewed_state["digest"],
        ),
        changeset_signature="",
        artifact_digest=expected_sha,
        local_path=reviewed_path,
        metadata={"reviewed_operations": review["operations"],
                  "dependency_digest": os.environ.get("REVIEWED_DEPENDENCY_DIGEST"),
                  "secret_version_digest": os.environ.get("REVIEWED_SECRET_VERSION_DIGEST"),
                  **({"rendered_config_sha256": os.environ.get("REVIEWED_RENDERED_SHA")} if engine == _TG_ENGINE else {})},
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
            "restore_apply": True,
            **_tg_meta(engine),
        },
    )
    with _state_change_error():
        adapter.apply_reviewed(unit, artifact, ctx)


def cmd_restore_verify(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    engine = _resolve_engine(target)
    adapter = get_adapter(engine)
    unit = target_to_bound_unit(target, engine=engine)  # type: ignore[arg-type]
    reviewed_state = _restore_reviewed_state(unit)
    temp = Path(os.environ["RUNNER_TEMP"])
    repo_dir = Path("candidate").resolve()
    _verify_checkout_revision(repo_dir, target, expected_commit=os.environ.get("EXPECTED_COMMIT"))
    if engine in _NON_HCL_GATED:
        proj, rvars = temp / "ballast-restore-verify-projection", []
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
            "target_flags": _restore_target_flags(),
            "tf_runner": run_tf_docker,
            **_tg_meta(engine),
            **(_pulumi_runtime(adapter, unit, target) if engine == _PULUMI else {}),
        },
    )
    pre_state = StateSnapshot(
        commit_sha=os.environ.get("EXPECTED_COMMIT"),
        lineage=reviewed_state["lineage"],
    )
    with _state_change_error():
        ver_cs = adapter.verify(unit, tuple(sorted(targets)), pre_state, ctx)
    require(ver_cs.state.lineage == pre_state.lineage, REVIEW_CHANGED)
    unresolved = verification_unresolved(ver_cs, () if engine in _CFN_ENGINES else targets)
    require(
        not ver_cs.completeness.errored
        and (ver_cs.completeness.complete or ver_cs.completeness.targeted)
        and not unresolved,
        f"Verification still sees drift or changes on: {unresolved}",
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
            "pr-consumers",
            "pr-prepare",
            "pr-op-check",
            "pr-gate",
            "pr-aggregate",
            "pr-unit-outcome",
            "restore-inputs",
            "restore-prepare",
            "restore-plan",
            "restore-verify-authorization",
            "restore-authorization-scope",
            "restore-authorize",
            "restore-apply",
            "restore-verify",
        ],
    )
    args = parser.parse_args()
    if args.phase == "pr-aggregate":
        cmd_pr_aggregate({})  # reads artifacts only; needs no target
        return
    if args.phase == "pr-unit-outcome":
        cmd_pr_unit_outcome()  # records step conclusions only; runs even after a failed gate
        return
    require_rev = args.phase in ("restore-plan", "restore-prepare", "restore-apply", "restore-verify")
    require_apply = args.phase in ("restore-authorize", "restore-apply")
    raw = json.loads(os.environ["BALLAST_TARGET"])
    if args.phase.startswith("restore-"):
        raw.pop("reviewed_identity", None)  # validated separately against the normalized binding
    # A matrix unit may use a different engine than the approved target. Select the unit before parsing, and parse the
    # approved target under its own engine rather than the workflow engine of the unit being planned.
    unit_info = _load_unit_info(Path(os.environ["RUNNER_TEMP"])) if args.phase in ("pr-op-check", "pr-gate") else None
    if unit_info:
        target = parse_target(unit_info["target"])
    else:
        unit_job = args.phase == "pr-prepare" and bool(os.environ.get("BALLAST_UNIT_ID", "").strip())
        raw["engine"] = _target_engine(raw) if unit_job else _resolve_engine(raw)
        target = parse_target(raw, require_revision=require_rev, require_apply_role=require_apply, engine=raw["engine"])
    {
        "drift-inputs": cmd_drift_inputs,
        "drift-prepare": cmd_drift_prepare,
        "drift-plan": cmd_drift_plan,
        "pr-consumers": cmd_pr_consumers,
        "pr-prepare": cmd_pr_prepare,
        "pr-op-check": cmd_pr_op_check,
        "pr-gate": cmd_pr_gate,
        "pr-aggregate": cmd_pr_aggregate,
        "pr-unit-outcome": lambda _target: cmd_pr_unit_outcome(),
        "restore-inputs": cmd_restore_inputs,
        "restore-prepare": cmd_restore_prepare,
        "restore-plan": cmd_restore_plan,
        "restore-verify-authorization": cmd_restore_verify_authorization,
        "restore-authorization-scope": cmd_restore_authorization_scope,
        "restore-authorize": cmd_restore_authorize,
        "restore-apply": cmd_restore_apply,
        "restore-verify": cmd_restore_verify,
    }[args.phase](target)


if __name__ == "__main__":
    main()
