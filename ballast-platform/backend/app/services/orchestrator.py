"""Core orchestration service connecting drift ingestion, AI agents, policy gate, and GitHub CI."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
from contextlib import suppress, asynccontextmanager
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import boto3
import httpx
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import HTTPException
from ballast_adapters.review_identity import (
    REVIEW_CHANGED, binding_differences, require_reviewed_binding, require_reviewed_state, review_mismatch,
)
from ballast_adapters.target_payload import serialize_target
from ballast_policy import (
    ChangeSet,
    StateSnapshot,
    UnitIdentity,
    drift_entries,
    drift_hash,
    evaluate,
    fingerprint,
    redact_changeset,
    state_ahead_entries,
    terraform_plan_to_changeset,
    verification_unresolved,
)
from ballast_policy.adoption import evidence_value, json_collection, known, leaves
from ballast_policy.stacks import CANONICAL_ROOTS, validate_root_dir
from ballast_policy.static_check import agent_file_diff
from starlette.concurrency import run_in_threadpool
from ..agents.patcher_targets import edit_plan_files, edit_plan_markdown
from ..agents.patcher_workspace import prepare_adoption, validate_edit_paths

from ..agents.investigator import (
    SYSTEM_PROMPT as INVESTIGATOR_SYSTEM_PROMPT,
    build_investigation_prompt,
    investigate_finding,
    investigator_role_for,
)
from ..agents.patcher import (
    PATCHER_ENGINE,
    SYSTEM_PROMPT as PATCHER_SYSTEM_PROMPT,
    build_patch_prompt,
    patch_terraform_workspace,
)
from ..config import Settings
from ..models import (
    ExecuteDecisionSurfaceRequest,
    Finding,
    Investigation,
    ModelTrace,
    Remediation,
    RestoreSelection,
    SelectedItemDecision,
    StateObservation,
)
from ..services.a2ui_compiler import compile_decision_surface
from ..services.github_client import GitHubClient, GitHubError
from ..store import Store, _target_covers
from . import blast_radius as blast
from . import state_observations as state_obs
from .operations import Operations, digest, revision, scope
from .repo_variables import active_targets
from .pr_sync import STALE_BASE, UNEXPECTED_MERGE, classify_closed_pr
from .approval_storage import approval_storage_error, canonical_json
from .aws_session import readonly_session
from .change_source import attribute_finding
from . import patch_tasks
from .patch_tasks import TASK_ADOPT, TASK_ADOPT_CLEANUP, TASK_CODIFY_STATE
from .restore_authorization import issue_restore_authorization
from .scan_evidence import normalize_legacy_evidence, normalize_typed_evidence, persisted_restore_evidence

logger = logging.getLogger(__name__)

RESTORE_RUN_LOOKUP_MAX_PAGES = 5
STATE_AHEAD_NO_RESTORE = (
    "This resource exists in Terraform state but not in the configuration. Restoring AWS to the configuration "
    "would delete it, so Restore AWS is not available. Update IaC to declare it, or defer."
)
STATE_AHEAD_CODIFY_UNSUPPORTED = (
    "Update IaC can declare a state-ahead resource only at a root-module address without an index. "
    "Add the resource block by hand, or defer."
)
TASK_ENGINE_REFUSAL = (
    "{task} is available for Terraform and OpenTofu targets only. Terragrunt, CloudFormation, SAM, CDK and Pulumi "
    "targets are not supported yet."
)
RESTORE_RUN_LOOKUP_DEADLINE_SECONDS = 900
ADOPT_CLEANUP_MAX_FILES = 200  # configuration files read from a root module to find the import block


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _approved_adoptions(finding: Finding, selected_paths: list[str] | None) -> list[dict[str, Any]]:
    """Bind authorized display paths to literal keys and values in the observed plan."""
    try:
        raw = json.loads(finding.redacted_plan_json)
        if "unit" not in raw or "completeness" not in raw:
            raise ValueError("Expected typed scan evidence")
        plan = ChangeSet.from_dict(raw)
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(409, "Sync a fresh drift scan before approving Terraform adoption.") from exc
    matches = [entry for entry in plan.drift_entries if entry.address == finding.address]
    resources = [entry for entry in plan.resource_changes if entry.address == finding.address]
    if (
        finding.drift_kind != "modified" or len(matches) != 1 or matches[0].kind != "modified"
        or matches[0].resource_type != finding.resource_type or not plan.redacted
        or plan.completeness.errored or not plan.completeness.complete
        or matches[0].instance_disambiguator or any(row.instance_disambiguator for row in resources)
        or drift_hash(plan, [finding.address]) != finding.drift_hash
    ):
        raise HTTPException(status_code=409, detail="Sync a fresh drift scan before approving Terraform adoption.")

    entry = matches[0]
    # Drift diffs retain literal paths and saved-state -> live values.
    # resource_changes describe live -> configuration, the opposite direction.
    values = {}
    for diff in entry.changes:
        for tail in leaves(diff.before, diff.after):
            path = (*diff.path_segments, *tail)
            values.setdefault(path, []).append((diff, tail))
    # Typed diffs deduplicate tags_all. Recover a matching provider-computed twin
    # only when the restore row confirms both exact reviewed values.
    for path, candidates in list(values.items()):
        if len(path) != 2 or path[0] not in ("tags", "tags_all") or len(candidates) != 1:
            continue
        twin = ("tags_all" if path[0] == "tags" else "tags", path[1])
        diff, tail = candidates[0]
        if twin not in values and any(
            evidence_value(row.after, twin) == evidence_value(diff.before, tail)
            and evidence_value(row.before, twin) == evidence_value(diff.after, tail)
            for row in resources
        ):
            values[twin] = candidates

    reviewed = {item["path"] for item in json.loads(finding.changes_json)}
    requested = selected_paths if selected_paths is not None else sorted(reviewed)
    if not requested or len(set(requested)) != len(requested) or not set(requested) <= reviewed:
        raise HTTPException(status_code=422, detail="Select at least one distinct attribute from the reviewed drift.")
    all_paths = list(values)
    approved: dict[tuple[str, ...], dict[str, Any]] = {}

    for label in requested:
        paths = [path for path in all_paths if ".".join(path) == label]
        if len(paths) != 1:
            raise HTTPException(status_code=422, detail=f"Cannot identify a unique Terraform attribute for {label}.")
        path = paths[0]
        authorized_paths = [path]
        if len(path) == 2 and path[0] in ("tags", "tags_all"):
            twin = ("tags_all" if path[0] == "tags" else "tags", path[1])
            if twin in all_paths:
                authorized_paths.append(twin)
        for authorized_path in authorized_paths:
            candidates = values[authorized_path]
            if len(candidates) != 1:
                raise HTTPException(422, f"Cannot identify a unique Terraform attribute for {label}.")
            diff, tail = candidates[0]
            masks = entry.before_sensitive_paths + entry.after_sensitive_paths + entry.after_unknown_paths + tuple(
                mask for row in resources
                for mask in row.before_sensitive_paths + row.after_sensitive_paths + row.after_unknown_paths
            )
            masked = any(authorized_path[:len(mask)] == mask or mask[:len(authorized_path)] == authorized_path
                         for mask in masks)
            old = evidence_value(diff.before, tail)
            new = evidence_value(diff.after, tail)
            if diff.sensitive or diff.unknown_after or masked or not known(old) or not known(new):
                raise HTTPException(status_code=422, detail=f"Cannot adopt an unknown or sensitive value for {label}.")
            approved[authorized_path] = {
                "address": finding.address,
                "path": list(authorized_path),
                "intended": old,
                "live": new,
            }
    return list(approved.values())


def _infer_severity(resource_type: str, changes: list[dict[str, Any]], drift_kind: str) -> str:
    if drift_kind == "unmanaged_resource":  # its "changes" are a mapping of discovery evidence, not an attribute diff
        return "high" if resource_type in ("aws_security_group", "aws_iam_role", "aws_s3_bucket") else "medium"
    if drift_kind == "deleted":
        return "critical"
    if resource_type == "aws_security_group":
        blob = json.dumps(changes)
        if "0.0.0.0/0" in blob or "::/0" in blob:
            return "critical"
        return "high"
    if resource_type in ("aws_db_instance", "aws_rds_cluster", "aws_vpc"):
        return "high"
    if resource_type == "aws_instance":
        paths = {c.get("path", "") for c in changes}
        if paths and all(p.startswith("tags.") for p in paths):
            return "low"
        return "medium"
    return "medium"


def _resolve_tf_dir(
    base_root: Path, root_dir: str = "infra", *, strict: bool = False, allow_any_relative: bool = False
) -> tuple[Path, str]:
    """Resolve an approved Terraform root directory without silent fallback to another stack."""
    try:
        cleaned = validate_root_dir(root_dir, allow_legacy_infra=True, allow_any_relative=allow_any_relative)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    for base in (base_root, base_root.parent):
        p = base if cleaned == "." else base / cleaned
        if p.is_dir():
            return p, cleaned
    if strict:
        raise RuntimeError(f"Approved Terraform root directory '{cleaned}' not found in workspace.")
    return (base_root if cleaned == "." else base_root / cleaned), cleaned


def _read_local_tf_context(infra_root: Path, root_dir: str = "infra") -> str:
    """Read Terraform .tf files from the local infra checkout to give agents full context."""
    tf_dir, rel_dir = _resolve_tf_dir(infra_root, root_dir, strict=False, allow_any_relative=True)
    if not tf_dir.is_dir():
        return ""
    chunks: list[str] = []
    prefix = "" if rel_dir == "." else f"{rel_dir}/"
    for path in sorted(p for p in tf_dir.iterdir() if p.is_file() and (p.suffix in (".tf", ".tofu") or p.name == "terragrunt.hcl")):
        try:
            content = path.read_text(encoding="utf-8")
            chunks.append(f"### File: {prefix}{path.name}\n```hcl\n{content}\n```")
        except OSError:
            continue
    return "\n\n".join(chunks)


def _serial_not_after(found, scanned) -> bool:
    """True when a finding's state serial is not newer than the scan's.

    Terraform serials are ints; CloudFormation serials are ISO timestamps (stack LastUpdatedTime).
    """
    if type(found) is int and type(scanned) is int:
        return found <= scanned
    if isinstance(found, str) and isinstance(scanned, str):
        try:
            a, b = (datetime.fromisoformat(v.replace("Z", "+00:00")) for v in (found, scanned))
        except ValueError:
            return False
        return a.tzinfo is not None and b.tzinfo is not None and a <= b
    return False


_MANAGED_MAX_ENTRIES = 20000
_MANAGED_MAX_VALUE = 512
_ARN_ACCOUNT = re.compile(r"\d{12}")


def _managed_inventory_rows(inventory: Any, account_id: str, region: str) -> tuple[list[dict[str, Any]], bool, bool] | None:
    """Validate the runner's ``meta.json.managed_inventory`` into ManagedResource rows.

    Returns ``(rows, complete, truncated)``, or None when the field is not an inventory. Entries are re-checked here
    rather than trusted: strings only, bounded lengths, at most 20000. Account and region come from the ARN when it
    names them (a multi-account target's state holds other accounts' resources) and else from the target.
    """
    if not isinstance(inventory, dict) or not isinstance(inventory.get("resources"), list):
        return None
    complete = inventory.get("complete") is True
    truncated = inventory.get("truncated") is True
    rows: list[dict[str, Any]] = []
    for entry in inventory["resources"]:
        if not isinstance(entry, dict):
            complete = False
            continue
        address, rtype = entry.get("address"), entry.get("type")
        values = {key: entry.get(key) for key in ("id", "arn")}
        if (not isinstance(address, str) or not address or len(address) > 1024 or not isinstance(rtype, str) or not rtype
                or len(rtype) > 128 or any(v is not None and (not isinstance(v, str) or len(v) > _MANAGED_MAX_VALUE)
                                           for v in values.values())):
            complete = False
            continue
        if len(rows) >= _MANAGED_MAX_ENTRIES:
            truncated = True
            break
        parts = (values["arn"] or "").split(":", 5)
        arn_region = parts[3] if len(parts) == 6 and parts[0] == "arn" else ""
        arn_account = parts[4] if len(parts) == 6 and parts[0] == "arn" and _ARN_ACCOUNT.fullmatch(parts[4]) else ""
        rows.append({
            "account_id": arn_account or account_id, "region": arn_region or region, "address": address,
            "resource_type": rtype, "resource_id": values["id"] or None, "arn": values["arn"] or None,
        })
    return rows, complete, truncated


class Orchestrator:
    def __init__(self, store: Store, settings: Settings) -> None:
        self.store = store
        self.settings = settings
        self.operations = Operations(store, settings)
        self._restore_lock = asyncio.Lock()
        self._scans: dict[str, dict[str, Any]] = {}
        self._latest_scan_id: str | None = None
        # Tests replace this to read live configuration without AWS.
        self.readonly_session_factory = readonly_session

    @staticmethod
    def _require_restore_role(target: dict[str, Any]) -> None:
        providers = target.get("provider_roles") or (target.get("engine_config") or {}).get("provider_roles") or {}
        if not target.get("apply_role_arn") or any(not role.get("apply_role_arn") for role in providers.values()):
            raise HTTPException(409, "Set the apply role your repository's pipeline uses to enable Restore AWS")

    def _verified_target_for(self, finding: Finding) -> dict[str, Any] | None:
        return self.store.find_verified_target(
            target_id=getattr(finding, "target_id", None),
            repo=finding.repo,
            root_dir=finding.root_dir,
            workspace=getattr(finding, "workspace", "default") or "default",
            account_id=finding.account_id,
            region=finding.region,
        )

    def _finding_branch(self, finding: Finding) -> str | None:
        target = self._verified_target_for(finding)
        return (target or {}).get("branch")

    def _restore_workspace_identity(self, finding: Finding) -> tuple:
        """A state workspace owns the restore; provider accounts own its resources."""
        target = self._verified_target_for(finding)
        return (
            finding.repo.strip().lower(),
            finding.root_dir,
            finding.workspace or "default",
            target["id"] if target else finding.target_id or (finding.account_id, finding.region),
        )

    def _target_payload(self, target: dict[str, Any]) -> dict[str, Any]:
        return serialize_target(target, self.settings.default_terraform_version)

    def reviewed_identity(self, finding: Finding, target: dict[str, Any]) -> dict[str, Any]:
        """Require a trusted scan for the currently verified binding."""
        try:
            reviewed = json.loads(finding.reviewed_identity_json or "null")
            unit = blast.bound_unit_from_payload(self._target_payload(target))
            state = require_reviewed_binding(unit, reviewed)
            if (finding.target_id != unit.target_id or finding.engine != unit.identity.engine
                    or finding.workspace != unit.identity.workspace):
                raise ValueError(REVIEW_CHANGED)
            require_reviewed_state(state, StateSnapshot(
                lineage=finding.state_lineage, serial=finding.state_serial, state_digest=finding.state_digest,
            ))
        except (ValueError, KeyError, TypeError) as exc:
            reason = (target.get("scan_review_error") or {}).get("reason")
            raise HTTPException(409, f"{REVIEW_CHANGED} Reason: {reason}." if reason else REVIEW_CHANGED) from exc
        return reviewed

    def _consumer_candidates(self, repo: str) -> list[dict[str, Any]]:
        """Every onboarded central unit in the repository. The runner decides which ones a PR reaches."""
        repo_key = repo.strip().lower()
        return [
            self._target_payload(t)
            for t in self.store.list_verified_targets()
            if (t.get("repo") or "").strip().lower() == repo_key and t.get("runner", "central") == "central"
        ]

    def _pr_plan_inputs(
        self, finding: Finding, target: dict[str, Any], pr_number: int, head_sha: str, base_sha: str, branch: str,
    ) -> dict[str, str]:
        try:
            candidates = blast.consumer_targets_input(self._consumer_candidates(finding.repo))
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "engine": str(target.get("engine") or finding.engine or "terraform"),
            "target": json.dumps(self._target_payload(target)),
            "pr_number": str(pr_number),
            "head_sha": head_sha,
            "base_sha": base_sha,
            "branch": branch,
            "consumer_targets": candidates,
        }

    def _gh(self, repo: str | None = None) -> GitHubClient:
        repo = repo or self.settings.github_repo
        repo_key = repo.strip().lower()
        resolved_branch = self.settings.registered_repositories.get(repo_key)
        if not resolved_branch:
            resolved_branch = next(
                (t.get("branch") for t in self.store.list_verified_targets() if (t.get("repo") or "").strip().lower() == repo_key),
                None,
            )
        if not resolved_branch:
            raise HTTPException(status_code=409, detail="The Terraform repository is not registered for GitHub Actions.")
        return GitHubClient(
            repo=repo,
            token=self.settings.github_token,
            default_branch=resolved_branch,
        )

    def _gh_for_finding(self, finding: Finding) -> GitHubClient:
        gh = self._gh(finding.repo)
        branch = self._finding_branch(finding)
        if branch and hasattr(gh, "default_branch"):
            gh.default_branch = branch
        return gh

    def _repo_workflow_client(self, target: dict | None = None) -> GitHubClient:
        if not target:
            raise ValueError("A bound target is required for repository workflow dispatch.")
        gh = GitHubClient(target["repo"], self.settings.github_token, target.get("branch") or "main")
        return gh
    # ------------------------------------------------------------------
    # 1. Drift Ingestion & Scanning
    # ------------------------------------------------------------------

    def ingest_plan(
        self, raw_plan: dict[str, Any], meta: dict[str, Any] | None = None, *, clean_addresses: Collection[str] = (),
        trusted_runner: bool = False,
    ) -> list[Finding]:
        """Redact a plan/ChangeSet, extract drift entries, and upsert Findings."""
        meta = meta or {}
        engine = str(meta.get("engine") or "terraform").strip().lower() or "terraform"
        state_digest = str(meta["state_digest"]).strip() if meta.get("state_digest") else None
        account_id = str(meta.get("account_id") or "sandbox-account")
        region = str(meta.get("region") or self.settings.aws_region)
        repo = str(meta.get("repo") or self.settings.github_repo or "ballast-sandbox-infra").strip().lower()
        root_dir = str(meta.get("root_dir") or "infra")
        workspace = str(meta.get("workspace") or "default").strip() or "default"
        target_id = str(meta.get("target_id") or "").strip() or None
        commit_sha = meta.get("commit_sha") or "local-head"
        state_serial = meta.get("state_serial")
        state_lineage = meta.get("state_lineage")
        reviewed = meta.get("reviewed_identity") if trusted_runner else None
        reviewed_identity_json = json.dumps(reviewed, sort_keys=True) if isinstance(reviewed, dict) else None

        typed = "unit" in raw_plan and "completeness" in raw_plan
        if typed:
            cs_redacted = normalize_typed_evidence(raw_plan, trusted_runner=trusted_runner)
            plan = cs_redacted.to_dict()
            entries = drift_entries(cs_redacted) + state_ahead_entries(cs_redacted)
        else:
            plan = normalize_legacy_evidence(raw_plan, trusted_runner=trusted_runner)
            entries = drift_entries(plan)
            cs_unit = UnitIdentity(
                engine=engine,  # type: ignore[arg-type]
                repo=repo,
                path=root_dir,
                workspace=workspace,
                environment=workspace,
                account_id=account_id,
                region=region,
                state_id=f"{repo}:{root_dir}:{workspace}",
                engine_version=plan.get("terraform_version"),
                target_id=target_id,
            )
            cs_state = StateSnapshot(
                commit_sha=commit_sha,
                lineage=state_lineage,
                serial=state_serial,
                state_digest=state_digest,
            )
            cs_redacted = redact_changeset(
                terraform_plan_to_changeset(plan, unit=cs_unit, state=cs_state, mode="drift")
            )
            # The normalized plan still has the raw resource_drift rows, so state ahead of code is exact here.
            entries = drift_entries(cs_redacted) + state_ahead_entries(plan)
        if trusted_runner:
            notices = [
                {"path": str(item.get("path", ""))[:300], "message": str(item.get("message", ""))[:500]}
                for item in (meta.get("configuration_warnings") or [])[:100] if isinstance(item, dict)
            ]
            if notices:
                cs_redacted.engine_metadata["configuration_warnings"] = notices
        plan = cs_redacted.to_dict()
        changeset_json_str = json.dumps(plan, default=str)

        saved: list[Finding] = []
        for entry in entries:
            if entry.address in clean_addresses:
                continue
            resource_account = entry.account_id or account_id
            resource_region = entry.region or region
            changes_list = [c.to_dict() for c in entry.changes]
            d_hash = drift_hash(cs_redacted, [entry.address])
            fp = fingerprint(
                commit_sha=commit_sha,
                state_serial=state_serial,
                state_lineage=state_lineage,
                address=entry.address,
                drift_digest=d_hash,
                engine=engine,
                state_digest=state_digest,
            )
            if reviewed_identity_json:
                fp = hashlib.sha256(canonical_json([fp, reviewed_identity_json])).hexdigest()
            severity = "high" if entry.kind == "state_ahead_of_code" else _infer_severity(entry.type, changes_list, entry.kind)

            candidate = Finding(
                address=entry.address, resource_type=entry.type, resource_name=entry.name,
                account_id=resource_account, region=resource_region, engine=engine, repo=repo, root_dir=root_dir,
                workspace=workspace, target_id=target_id,
                state_lineage=state_lineage, state_digest=state_digest, drift_hash=d_hash, fingerprint=fp,
            )
            identity_key = f"{resource_account}:{resource_region}:{entry.resource_id}" if entry.resource_id else ""
            existing = self.store.find_open_by_address(candidate)
            if existing:
                changed_evidence = existing.fingerprint != fp
                previous_fingerprint = existing.fingerprint
                same_drift = existing.drift_hash == d_hash
                existing.engine = engine
                existing.repo = repo
                existing.workspace = workspace
                if target_id:
                    existing.target_id = target_id
                existing.resource_id = entry.resource_id or existing.resource_id
                if identity_key:
                    existing.aws_identity_key = identity_key
                existing.drift_kind = entry.kind
                existing.severity = severity
                existing.commit_sha = commit_sha
                existing.state_serial = state_serial
                existing.state_lineage = state_lineage
                existing.state_digest = state_digest
                existing.reviewed_identity_json = reviewed_identity_json
                existing.drift_hash = d_hash
                existing.fingerprint = fp
                existing.changes_json = json.dumps(changes_list, default=str)
                existing.restore_actions_json = json.dumps(list(entry.restore_actions or []))
                existing.redacted_plan_json = json.dumps(plan, default=str)
                existing.changeset_json = changeset_json_str
                if changed_evidence and not same_drift and existing.status == "investigated":
                    existing.status = "open"
                finding = self.store.save_finding(existing)
                if changed_evidence and same_drift:
                    # A rescan of the same drift (new commit, state serial or target settings) keeps the
                    # engineer's investigation. The investigation explained the drift, which hasn't changed.
                    for inv in self.store.list_investigations(finding.id)[:1]:
                        if inv.status == "completed" and inv.bound_fingerprint == previous_fingerprint:
                            inv.bound_fingerprint = fp
                            self.store.save_investigation(inv)
                self.store.record_audit(
                    finding.id,
                    "drift_updated" if changed_evidence else "drift_reconfirmed",
                    f"Drift re-scanned for {finding.address} (fp={fp[:12]}).",
                    details={"fingerprint": fp, "evidence_changed": changed_evidence},
                )
            else:
                finding = self.store.save_finding(
                    Finding(
                        address=entry.address,
                        resource_type=entry.type,
                        resource_name=entry.name,
                        resource_id=entry.resource_id,
                        aws_identity_key=identity_key,
                        drift_kind=entry.kind,
                        severity=severity,
                        status="open",
                        account_id=resource_account,
                        region=resource_region,
                        engine=engine,
                        repo=repo,
                        root_dir=root_dir,
                        workspace=workspace,
                        target_id=target_id,
                        commit_sha=commit_sha,
                        state_serial=state_serial,
                        state_lineage=state_lineage,
                        state_digest=state_digest,
                        reviewed_identity_json=reviewed_identity_json,
                        drift_hash=d_hash,
                        fingerprint=fp,
                        changes_json=json.dumps(changes_list, default=str),
                        restore_actions_json=json.dumps(list(entry.restore_actions or [])),
                        redacted_plan_json=json.dumps(plan, default=str),
                        changeset_json=changeset_json_str,
                    )
                )
                self.store.record_audit(
                    finding.id,
                    "drift_detected",
                    f"Detected {entry.kind} drift on {finding.address} ({finding.resource_id or 'no-id'}).",
                    details={"fingerprint": fp, "drift_hash": d_hash, "severity": severity},
                )
            saved.append(finding)
            self.operations.observe(finding)
        if trusted_runner:
            self._resolve_absent_state_ahead(
                cs_redacted, still_ahead={e.address for e in entries if e.kind == "state_ahead_of_code"},
                repo=repo, root_dir=root_dir, workspace=workspace, engine=engine, target_id=target_id,
                state_lineage=state_lineage, meta=meta,
            )
        return saved

    def _resolve_absent_state_ahead(
        self, cs: ChangeSet, *, still_ahead: set[str], repo: str, root_dir: str, workspace: str, engine: str,
        target_id: str | None, state_lineage: str | None, meta: dict[str, Any],
    ) -> None:
        """Resolve state-ahead findings that a later, complete drift plan of the same state no longer shows."""
        if cs.mode != "drift" or not cs.completeness.complete or cs.completeness.errored or cs.completeness.targeted:
            return
        observed = state_obs.parse_time(cs.timestamp)
        if observed is None or observed > _utcnow():
            return
        for finding in self.store.list_findings():
            if (finding.drift_kind != "state_ahead_of_code" or finding.status == "resolved"
                    or finding.address in still_ahead or finding.repo.lower() != repo
                    or (finding.root_dir, finding.workspace, finding.engine, finding.target_id, finding.state_lineage)
                    != (root_dir, workspace, engine, target_id, state_lineage)
                    or state_obs.utc(finding.updated_at) >= observed):
                continue
            self.store.resolve_state_ahead(
                finding, f"{finding.address} is no longer planned for deletion; the configuration and state agree.",
                {k: meta.get(k) for k in ("run_id", "commit_sha", "state_serial", "state_lineage")},
            )
            self.operations.observe(self.store.get_finding(finding.id), timestamp=cs.timestamp,
                                    state_serial=meta.get("state_serial"))

    async def _dispatch_scan(
        self, repo: str, ref: str | None, correlation_id: str, root_dir: str | None = None
    ) -> dict[str, Any] | None:
        if not self.settings.github_configured:
            raise HTTPException(
                status_code=400,
                detail="GitHub token/repo not configured. Set BALLAST_GITHUB_TOKEN (or BALLAST_GITHUB_PAT in GitHub Secrets).",
            )
        gh = self._gh(repo)
        inputs: dict[str, str] = {"correlation_id": correlation_id}
        if root_dir:
            inputs["root_dir"] = root_dir
        try:
            return await gh.dispatch_workflow(
                "drift-check.yml",
                inputs=inputs,
                ref=ref,
            )
        except GitHubError as exc:
            logger.warning("Drift scan dispatch rejected by GitHub (HTTP %s)", exc.status_code)
            if exc.status_code in (401, 403, 404):
                detail = (
                    f"GitHub rejected the drift scan (HTTP {exc.status_code}). Check that the configured "
                    "GitHub token can access this repository and has permission to dispatch drift-check.yml "
                    "(Actions: Read and write for a fine-grained token)."
                )
            else:
                detail = f"GitHub rejected the drift scan (HTTP {exc.status_code}). Check the workflow and branch."
            raise HTTPException(status_code=502, detail=detail) from exc
        except httpx.TimeoutException as exc:
            raise HTTPException(status_code=504, detail="GitHub timed out while dispatching the drift scan.") from exc
        except httpx.RequestError as exc:
            raise HTTPException(status_code=502, detail="Could not reach GitHub to dispatch the drift scan.") from exc

    @staticmethod
    def _recompute_scan_progress(scan: dict[str, Any]) -> dict[str, Any]:
        weights = {"queued": 15, "in_progress": 55, "syncing": 85, "synced": 100, "failed": 100}
        targets = scan["targets"]
        total = max(len(targets), 1)
        pct = round(sum(weights.get(t["status"], 10) for t in targets) / total)
        done = [t for t in targets if t["status"] in ("synced", "failed")]
        failed = [t for t in targets if t["status"] == "failed"]
        synced = [t for t in targets if t["status"] == "synced"]
        findings_total = sum(t.get("findings_count", 0) for t in targets)
        scan["progress_pct"] = pct
        scan["completed_count"] = len(done)
        scan["total_count"] = len(targets)
        scan["findings_ingested"] = findings_total
        scan["updated_at"] = _utcnow().isoformat()
        if len(done) == len(targets):
            if len(failed) == len(targets):
                scan["status"] = "failed"
                scan["message"] = f"Drift scan failed across {len(failed)} stack(s)."
            elif failed:
                scan["status"] = "partial_failure"
                scan["message"] = (
                    f"Scan finished: {len(synced)}/{len(targets)} stack(s) synced "
                    f"({findings_total} finding(s)); {len(failed)} failed."
                )
            else:
                scan["status"] = "completed"
                scan["message"] = (
                    f"Scan complete: {len(synced)}/{len(targets)} stack(s) synced "
                    f"({findings_total} drift finding(s) detected)."
                )
        else:
            in_prog = sum(1 for t in targets if t["status"] == "in_progress")
            scan["status"] = "running"
            scan["message"] = (
                f"Scanning {len(targets)} stack(s) · {len(done)}/{len(targets)} complete"
                + (f" ({in_prog} running)" if in_prog else " (queued on GitHub Actions)")
            )
        return scan

    async def trigger_scan(
        self,
        ref: str | None = None,
        *,
        repo: str | None = None,
        target_id: str | None = None,
    ) -> dict[str, Any]:
        if not self.settings.github_configured:
            raise HTTPException(status_code=400, detail="GitHub token/repo not configured.")
        correlation_id = f"scan-{uuid4().hex[:8]}"
        started_at = _utcnow().isoformat()
        verified = self.store.list_verified_targets()
        if target_id:
            verified = [t for t in verified if t.get("id") == target_id]
            if not verified:
                raise HTTPException(status_code=404, detail="Verified deployment target not found.")
        elif repo:
            repo_norm = repo.strip().lower()
            verified = [t for t in verified if (t.get("repo") or "").strip().lower() == repo_norm]
        if verified:
            specs: list[dict[str, Any]] = []
            for t in verified:
                if t.get("runner") == "central":
                    specs.append({
                        "repo": t["repo"],
                        "root_dir": t["root_dir"],
                        "workspace": t.get("workspace") or "default",
                        "runner_repo": t["repo"],
                        "workflow_file": "ballast-drift.yml",
                        "ref": t.get("branch"),
                        "inputs": {
                            "target": json.dumps(self._target_payload(t)),
                            "engine": str(t.get("engine") or "terraform"),
                        },
                        "target_id": t["id"],
                    })
                else:
                    specs.append({
                        "repo": t["repo"],
                        "root_dir": t["root_dir"],
                        "workspace": t.get("workspace") or "default",
                        "runner_repo": t["repo"],
                        "workflow_file": "drift-check.yml",
                        "ref": ref or t.get("branch"),
                        "inputs": {"root_dir": t["root_dir"]},
                        "target_id": t["id"],
                    })
            return await self._start_scan_specs(specs, correlation_id, started_at)

        repos = list(self.settings.registered_repositories)
        if repo:
            repo_norm = repo.strip().lower()
            repos = [r for r in repos if r == repo_norm]
            if not repos:
                raise HTTPException(status_code=404, detail="Repository not found or not verified.")
        primary = self.settings.github_repo.strip().lower()
        targets_spec: list[tuple[str, str | None]] = []
        for r in repos:
            if r == primary and self.settings.terraform_roots:
                targets_spec.extend((r, root) for root in self.settings.terraform_roots)
            else:
                targets_spec.append((r, None))
        return await self._start_scan(targets_spec, ref, correlation_id, started_at)

    async def _start_scan(
        self, targets_spec: list[tuple[str, str | None]], ref: str | None,
        correlation_id: str, started_at: str,
    ) -> dict[str, Any]:
        specs = [
            {
                "repo": repo,
                "root_dir": root,
                "workspace": "default",
                "runner_repo": repo,
                "workflow_file": "drift-check.yml",
                "ref": ref,
                "inputs": {"root_dir": root} if root else {},
                "target_id": None,
            }
            for repo, root in targets_spec
        ]
        return await self._start_scan_specs(specs, correlation_id, started_at)

    async def _start_scan_specs(
        self, specs: list[dict[str, Any]], correlation_id: str, started_at: str,
    ) -> dict[str, Any]:
        results = []
        scan_targets: list[dict[str, Any]] = []
        for idx, spec in enumerate(specs):
            repo = spec["repo"]
            root = spec.get("root_dir")
            wf_file = spec.get("workflow_file") or "drift-check.yml"
            runner_repo = spec.get("runner_repo") or repo
            dispatch_cid = correlation_id if len(specs) == 1 else f"{correlation_id}-{idx + 1}"
            label = root.split("/")[-1] if root and root != "." else repo.split("/")[-1]
            full_label = f"{repo} ({root})" if root else repo
            try:
                if wf_file == "drift-check.yml" and runner_repo == repo:
                    dispatched = await self._dispatch_scan(repo, spec.get("ref"), dispatch_cid, root_dir=root)
                else:
                    gh = self._gh(runner_repo)
                    dispatched = await gh.dispatch_workflow(
                        wf_file,
                        inputs={"correlation_id": dispatch_cid, **(spec.get("inputs") or {})},
                        ref=spec.get("ref"),
                    )
                results.append(f"{full_label}: dispatched")
                scan_targets.append({
                    "repo": repo,
                    "root_dir": root,
                    "workspace": spec.get("workspace") or "default",
                    "target_id": spec.get("target_id"),
                    "dispatch_correlation_id": dispatch_cid,
                    "runner_repo": runner_repo,
                    "workflow_file": wf_file,
                    "label": label,
                    "status": "queued",
                    "conclusion": None,
                    "run_id": (dispatched or {}).get("workflow_run_id"),
                    "run_number": None,
                    "run_url": (dispatched or {}).get("html_url"),
                    "findings_count": 0,
                    "error": None,
                })
            except (HTTPException, GitHubError, httpx.RequestError) as exc:
                if isinstance(exc, HTTPException):
                    detail = str(exc.detail)
                elif isinstance(exc, GitHubError):
                    detail = f"GitHub dispatch failed (HTTP {exc.status_code})." if exc.status_code else "GitHub dispatch failed."
                else:
                    detail = "Could not reach GitHub."
                if len(specs) == 1:
                    if isinstance(exc, HTTPException):
                        raise
                    raise HTTPException(status_code=502, detail=detail) from exc
                results.append(f"{full_label}: {detail}")
                scan_targets.append({
                    "repo": repo,
                    "root_dir": root,
                    "workspace": spec.get("workspace") or "default",
                    "target_id": spec.get("target_id"),
                    "dispatch_correlation_id": dispatch_cid,
                    "runner_repo": runner_repo,
                    "workflow_file": wf_file,
                    "label": label,
                    "status": "failed",
                    "conclusion": "failure",
                    "run_id": None,
                    "run_number": None,
                    "run_url": None,
                    "findings_count": 0,
                    "error": detail,
                })
        scan = self._recompute_scan_progress({
            "correlation_id": correlation_id,
            "started_at": started_at,
            "updated_at": started_at,
            "status": "running",
            "progress_pct": 15,
            "completed_count": 0,
            "total_count": len(scan_targets),
            "findings_ingested": 0,
            "message": f"Dispatched drift checks across {len(scan_targets)} target(s)...",
            "steps": [
                {
                    "time": started_at,
                    "message": f"Dispatched drift checks for {len(scan_targets)} stack(s): {', '.join(t['label'] for t in scan_targets)}.",
                }
            ],
            "targets": scan_targets,
        })
        self._scans[correlation_id] = scan
        self._latest_scan_id = correlation_id
        self._persist_scan(scan)
        return {
            "mode": "github_actions",
            "correlation_id": correlation_id,
            "message": " · ".join(results),
            "scan": scan,
        }

    def _persist_scan(self, scan: dict[str, Any]) -> None:
        """Keep scans in the database so a restart or redeploy does not orphan a running scan."""
        try:
            self.store.save_scan(scan)
        except Exception:
            logger.warning("Could not persist scan %s", scan.get("correlation_id"), exc_info=True)

    def _find_scan(self, correlation_id: str) -> dict[str, Any] | None:
        scan = self._scans.get(correlation_id)
        if scan is None:
            scan = self.store.get_scan(correlation_id)
            if scan is not None:
                self._scans[correlation_id] = scan
        return scan

    def get_latest_scan(self) -> dict[str, Any] | None:
        if self._latest_scan_id and self._latest_scan_id in self._scans:
            return self._scans[self._latest_scan_id]
        stored = self.store.list_scans(limit=1)
        if not stored:
            return None
        self._latest_scan_id = stored[0]["correlation_id"]
        return self._scans.setdefault(self._latest_scan_id, stored[0])

    def list_scans(self) -> list[dict[str, Any]]:
        known = {s["correlation_id"]: s for s in self.store.list_scans()}
        known.update(self._scans)  # live in-memory state is newer than the stored copy
        return sorted(known.values(), key=lambda s: s.get("started_at") or "", reverse=True)

    @staticmethod
    def _log_scan_step(scan: dict[str, Any], message: str) -> None:
        steps = scan.setdefault("steps", [])
        if not steps or steps[-1].get("message") != message:
            steps.append({"time": _utcnow().isoformat(), "message": message})

    async def poll_scan_status(self, correlation_id: str) -> dict[str, Any]:
        """Poll GitHub Actions for a dispatched scan and auto-ingest completed reports."""
        scan = self._find_scan(correlation_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found.")
        if scan["status"] in ("completed", "partial_failure", "failed"):
            return scan

        by_runner: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for t in scan["targets"]:
            if t["status"] not in ("synced", "failed"):
                runner_repo = t.get("runner_repo") or t["repo"]
                wf_file = t.get("workflow_file") or "drift-check.yml"
                by_runner.setdefault((runner_repo, wf_file), []).append(t)

        started_dt = datetime.fromisoformat(scan["started_at"])
        for (runner_repo, wf_file), pending_targets in by_runner.items():
            gh = self._gh(runner_repo)
            try:
                runs = await gh.list_workflow_runs(wf_file, per_page=25)
            except (GitHubError, httpx.RequestError) as exc:
                logger.warning("Poll list_workflow_runs failed for %s/%s: %s", runner_repo, wf_file, exc)
                continue

            claimed_ids = {t["run_id"] for t in scan["targets"] if t.get("run_id")}
            for target in pending_targets:
                repo = target["repo"]
                target_cid = target.get("dispatch_correlation_id") or correlation_id
                run = None
                if target.get("run_id"):
                    run = next((r for r in runs if r.get("id") == target["run_id"]), None)
                if run is None:
                    # Match by per-target dispatch_correlation_id (or root_dir fallback)
                    for candidate in runs:
                        cid = candidate.get("id")
                        if cid in claimed_ids:
                            continue
                        title = str(candidate.get("display_title") or "")
                        if f"[{target_cid}]" in title or f"({target_cid})" in title:
                            if wf_file.startswith(("central-", "ballast-")) or not target["root_dir"] or target["root_dir"] in title:
                                run = candidate
                                break
                        elif wf_file.startswith("drift-check") and (f"[{correlation_id}]" in title or f"({correlation_id})" in title):
                            if not target["root_dir"] or target["root_dir"] in title:
                                run = candidate
                                break
                if run is None and not correlation_id.startswith("verify-") and not wf_file.startswith(("central-", "ballast-")):
                    # Fallback for older workflow runs without correlation_id in run-name:
                    # match runs created shortly before/after scan start for this root_dir
                    for candidate in runs:
                        cid = candidate.get("id")
                        if cid in claimed_ids:
                            continue
                        created_raw = candidate.get("created_at")
                        if not created_raw:
                            continue
                        try:
                            created_dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
                        except ValueError:
                            continue
                        if (created_dt - started_dt).total_seconds() < -15:
                            continue
                        title = str(candidate.get("display_title") or "")
                        if "[scan-" in title or "(scan-" in title:
                            continue
                        if not target["root_dir"] or target["root_dir"] in title:
                            run = candidate
                            break

                if run is None:
                    continue

                claimed_ids.add(run["id"])
                prev_status = target["status"]
                target["run_id"] = run["id"]
                target["run_number"] = run.get("run_number")
                target["run_url"] = run.get("html_url")
                gh_status = run.get("status")
                conclusion = run.get("conclusion")
                target["conclusion"] = conclusion

                if gh_status in ("queued", "waiting", "pending", "requested"):
                    target["status"] = "queued"
                    if prev_status != "queued" or not target.get("_logged_queued"):
                        target["_logged_queued"] = True
                        self._log_scan_step(scan, f"{target['label']}: GitHub Actions run #{run.get('run_number')} queued.")
                elif gh_status == "in_progress":
                    target["status"] = "in_progress"
                    if prev_status != "in_progress":
                        self._log_scan_step(
                            scan, f"{target['label']}: GitHub Actions run #{run.get('run_number')} running Terraform plan..."
                        )
                elif gh_status == "completed":
                    if conclusion != "success":
                        target["status"] = "failed"
                        target["error"] = f"Workflow finished with conclusion '{conclusion}'."
                        self._log_scan_step(
                            scan, f"{target['label']}: run #{run.get('run_number')} failed ({conclusion})."
                        )
                        continue
                    target["status"] = "syncing"
                    self._log_scan_step(
                        scan, f"{target['label']}: run #{run.get('run_number')} succeeded — fetching redacted drift report..."
                    )
                    try:
                        files = await self._load_run_report(gh, run, repo)
                        if files is None:
                            target["status"] = "failed"
                            target["error"] = f"No drift report found for run #{run.get('run_number')}."
                            self._log_scan_step(scan, f"{target['label']}: drift report missing for run #{run.get('run_number')}.")
                            continue
                        plan = files.get("changeset.redacted.json") if (files.get("meta.json") or {}).get("provider_roles_bound") else files.get("plan.redacted.json")
                        if not isinstance(plan, dict) or not plan:
                            plan = files.get("changeset.redacted.json")
                        meta = files.get("meta.json") or {}
                        if not isinstance(plan, dict) or not plan or not isinstance(meta, dict):
                            target["status"] = "failed"
                            target["error"] = "Invalid drift report payload."
                            self._log_scan_step(scan, f"{target['label']}: invalid drift report payload.")
                            continue
                        ingested = self._ingest_workflow_report(plan, meta, repo, run)
                        await self._resume_pending_decisions(meta.get("target_id"))
                        target["findings_count"] = len(ingested)
                        target["status"] = "synced"
                        self._log_scan_step(
                            scan,
                            f"{target['label']}: auto-synced {len(ingested)} drift finding(s) from run #{run.get('run_number')}.",
                        )
                    except HTTPException as exc:
                        target["status"] = "failed"
                        target["error"] = str(exc.detail)
                        self._log_scan_step(scan, f"{target['label']}: sync failed ({exc.detail}).")
                    except Exception as exc:
                        target["status"] = "failed"
                        target["error"] = str(exc)
                        self._log_scan_step(scan, f"{target['label']}: sync error ({exc}).")

        updated = self._recompute_scan_progress(scan)
        if updated["status"] in ("completed", "partial_failure", "failed"):
            self._log_scan_step(updated, updated["message"])
        self._persist_scan(updated)
        return updated

    def _read_s3_drift_report(self, run_id: int, attempt: int, repo: str) -> dict[str, Any] | None:
        key = f"drift-reports/{repo}/{run_id}/{attempt}.json"
        try:
            s3 = boto3.client("s3", region_name=self.settings.aws_region)
            result = s3.get_object(Bucket=self.settings.drift_report_bucket, Key=key)
            with closing(result["Body"]) as body:
                report = json.load(body)
        except (BotoCoreError, ClientError) as exc:
            code = exc.response.get("Error", {}).get("Code") if isinstance(exc, ClientError) else type(exc).__name__
            if code in ("NoSuchKey", "404"):
                return None
            logger.warning("S3 drift report read failed for run %s (%s)", run_id, code)
            raise HTTPException(
                status_code=502, detail="Could not read the S3 drift report. Check the bucket and AWS permissions."
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=502, detail="The S3 drift report contains invalid JSON.") from exc
        if not isinstance(report, dict):
            raise HTTPException(status_code=502, detail="The S3 drift report has an invalid format.")
        return report

    async def _load_run_report(self, gh: GitHubClient, run: dict[str, Any], repo: str) -> dict[str, Any] | None:
        files = None
        if self.settings.drift_report_bucket:
            files = await run_in_threadpool(self._read_s3_drift_report, run["id"], run.get("run_attempt") or 1, repo)
        if files is None:
            artifacts = await gh.list_run_artifacts(run["id"])
            drift_art = next(
                (a for a in artifacts if str(a.get("name", "")).startswith("drift-report-") and not a.get("expired")),
                None,
            )
            if drift_art is None:
                return None
            files = await gh.download_artifact_files(drift_art["id"])
        return files

    def _store_managed_inventory(self, target: dict, meta: dict, run: dict) -> None:
        """Replace the target's managed inventory with the one a trusted scan reported (HCL engines only).

        Called after the report passed the trust, binding and state review. A scan that carries no inventory
        (other engines, an older runner) leaves the stored one alone; the coverage rule ages it out.
        """
        parsed = _managed_inventory_rows(meta.get("managed_inventory"), str(target.get("account_id") or ""),
                                         str(target.get("region") or ""))
        if parsed is None:
            return
        rows, complete, truncated = parsed
        now = _utcnow()
        try:
            observed = datetime.fromisoformat(str(meta.get("generated_at")).replace("Z", "+00:00"))
            if observed.tzinfo is None or observed > now:
                observed = now
        except (TypeError, ValueError):
            observed = now
        self.store.replace_managed_inventory(
            target["id"], rows, scan_run_id=str(run.get("id")), observed_at=observed.astimezone(timezone.utc),
            complete=complete, truncated=truncated,
        )

    def _correlate_state_writers(self, repo: str, branch: str | None, start: datetime, end: datetime) -> dict[str, Any]:
        """Repository workflow runs that could have written state in the window. Raises when GitHub cannot say."""
        if not self.settings.github_token:
            raise RuntimeError("no GitHub token is configured")
        gh = GitHubClient(repo, self.settings.github_token, branch or "main")
        # The scan runs inside the event loop's thread, so the request runs on its own loop in a worker thread.
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(lambda: asyncio.run(state_obs.fetch_writer_runs(gh, start, end))).result(timeout=90)

    def _record_state_observation(
        self, plan: dict, meta: dict, repo: str, run: dict, verified_target: dict | None,
    ) -> StateObservation | None:
        """Classify the state a trusted scan saw against the target's previous observation. Never raises."""
        try:
            lineage, serial = meta.get("state_lineage"), meta.get("state_serial")
            if not lineage or type(serial) is not int:
                return None
            root_dir = str(meta.get("root_dir") or "")
            workspace = str(meta.get("workspace") or "default")
            target_id = ((verified_target or {}).get("id") or meta.get("target_id")
                         or f"{repo.lower()}:{root_dir}:{workspace}")
            run_id = str(run.get("id") or meta.get("run_id") or "")
            history = self.store.list_state_observations(target_id)
            previous = history[0] if history else None
            if run_id and any(row.run_id == run_id for row in history):
                return None  # the same report synced again
            if (previous and run_id.isdigit() and str(previous.run_id).isdigit()
                    and int(run_id) < int(previous.run_id)):
                return None  # an older report arriving late must not rewrite the history
            started = state_obs.parse_time(run.get("run_started_at") or run.get("created_at"))
            observed = state_obs.parse_time(plan.get("timestamp")) or started or _utcnow()
            branch = (verified_target or {}).get("branch") or self.settings.registered_repositories.get(repo.lower())
            classification, evidence = state_obs.classify(
                previous, lineage=lineage, serial=serial, window_end=started or observed,
                lookup=lambda start: self._correlate_state_writers(repo, branch, start, started or observed),
            )
            obs = self.store.record_state_observation(StateObservation(
                target_id=target_id, repo=repo.lower(), root_dir=root_dir, workspace=workspace, lineage=lineage,
                serial=serial, state_digest=meta.get("state_digest"), commit_sha=meta.get("commit_sha"),
                run_id=run_id or None, observed_at=observed, classification=classification,
                evidence_json=json.dumps(evidence, default=str),
            ))
            if classification in state_obs.NOTICE_CLASSIFICATIONS:
                event = "state_written_outside_pipeline" if classification == "outside_pipeline" else "state_replaced"
                self.store.record_audit(
                    f"target:{target_id}", event, state_obs.describe(obs),
                    details={"target_id": target_id, "run_id": run_id, "serial": serial, "lineage": lineage,
                             "evidence": evidence},
                )
            return obs
        except Exception:
            logger.warning("Could not record a state observation for %s", repo, exc_info=True)
            return None

    def _ingest_workflow_report(self, plan: dict, meta: dict, repo: str, run: dict) -> list[Finding]:
        report_meta = {**meta, "repo": repo}
        report_meta.pop("managed_inventory", None)  # identifiers for the inventory table only, never evidence
        workflow_name = meta.get("workflow")
        is_central = workflow_name == "central-drift-check"
        branch = self.settings.registered_repositories.get(repo.lower())
        verified_target = None
        if not branch or is_central:
            verified_target = self.store.find_verified_target(
                target_id=meta.get("target_id"),
                repo=repo,
                root_dir=meta.get("root_dir"),
                workspace=str(meta.get("workspace") or "default"),
                account_id=meta.get("account_id"),
                region=meta.get("region"),
            )
            if verified_target:
                branch = verified_target.get("branch") or branch
        expected_run_branch = branch
        expected_commit = meta.get("commit_sha") if is_central else run.get("head_sha")
        reviewed = report_meta.pop("reviewed_identity", None)
        complete = (
            plan.get("ballast_redacted") is True and plan.get("complete") is not False and plan.get("errored") is False
        ) or (
            plan.get("redacted") is True and isinstance(plan.get("completeness"), dict)
            and plan["completeness"].get("complete") is True and plan["completeness"].get("errored") is False
        )
        review_error = ""
        if is_central and not verified_target:
            review_error = "no verified target matches this scan (it may have been rebound or archived since)"
        elif is_central:
            review_error = next((reason for failed, reason in (
                (meta.get("target_id") != verified_target["id"], "the scan names a different target"),
                (run.get("head_branch") != expected_run_branch,
                 f"the run ran on branch {run.get('head_branch')!r}, expected {expected_run_branch!r}"),
                (meta.get("ref") != f"refs/heads/{branch}", f"the scan used {meta.get('ref')!r}, expected refs/heads/{branch}"),
                (run.get("status") != "completed" or run.get("conclusion") != "success", "the run did not succeed"),
                (not str(run.get("id")).isdigit() or str(meta.get("run_id")) != str(run.get("id")),
                 "the report belongs to a different run"),
                (not expected_commit, "the report has no commit"),
                (True and
                 (not re.fullmatch(r"[0-9a-f]{40}", str(expected_commit))
                  or run.get("head_sha") and expected_commit != run["head_sha"]), "the report commit differs from the IaC repository run"),
                (True and str(meta.get("repo") or "").lower() != repo.lower(),
                 "the report names a different repository"),
                (not complete, "the plan was incomplete or errored"),
            ) if failed), "")
        if is_central and verified_target and not review_error:
            try:
                unit = blast.bound_unit_from_payload(self._target_payload(verified_target))
                review_error = review_mismatch(unit, reviewed)
                if review_error == "the target binding changed after the scan was dispatched":
                    changed = binding_differences(unit, meta.get("binding_fields"))
                    if changed:
                        review_error += f" ({', '.join(changed[:8])})"
                if not review_error:
                    state = require_reviewed_binding(unit, reviewed)
                    require_reviewed_state(state, StateSnapshot(
                        lineage=meta.get("state_lineage"), serial=meta.get("state_serial"), state_digest=meta.get("state_digest"),
                    ))
            except (ValueError, KeyError, TypeError) as exc:
                review_error = review_error or f"the binding or state evidence did not validate ({exc})"[:300]
            if not review_error:
                report_meta["reviewed_identity"] = reviewed
                # Keep evidence even when this consumer has no findings.
                run_order = (int(run["id"]), int(run.get("run_attempt") or 1))
                if run_order > tuple(verified_target.get("reviewed_scan_run") or (0, 0)):
                    updated_target = self.store.transition_target(verified_target["id"], verified_target, {
                        "reviewed_scan_run": list(run_order), "reviewed_scan_identity": reviewed,
                        "scan_review_error": None,
                    })
                    if updated_target is not None:
                        self._store_managed_inventory(verified_target, meta, run)
                self._record_state_observation(plan, meta, repo, run, verified_target)
        if is_central and review_error:
            # Historical scans stay visible but cannot authorize a new operation. Say why.
            logger.warning("Scan run %s for target %s cannot authorize actions: %s",
                           run.get("id"), meta.get("target_id"), review_error)
            if verified_target:
                self.store.transition_target(verified_target["id"], verified_target, {
                    "scan_review_error": {"run_id": str(run.get("id")), "reason": review_error, "at": _utcnow().isoformat()},
                })
        if ((meta.get("provider_roles_bound") or meta.get("engine") in ("cloudformation", "sam"))
                and "unit" in plan and "reviewed_identity" in report_meta):
            # A multi-account scan keeps the typed evidence: the legacy redactor drops provider keys.
            # A target and address identify the resource even when its account differs from the hub.
            cs = normalize_typed_evidence(plan, trusted_runner=True)
            pending = set(verification_unresolved(cs))
            clean = {row.address: row for row in cs.resource_changes
                     if row.is_noop and not row.is_state_only and row.provider_native_id
                     and row.before == row.after and row.address not in pending}
            if any(address.startswith("output.") for address in pending) and not any(
                not address.startswith("output.") for address in pending
            ):
                clean.clear()
            try:
                observed = datetime.fromisoformat(str(cs.timestamp).replace("Z", "+00:00"))
            except (ValueError, TypeError):
                observed = None
            # CloudFormation drift detection reports only drifted resources, so an in-sync resource has no
            # no-op row. A complete drift scan that lists no entry for the address is the clean evidence.
            stack_scan_complete = (
                str(cs.unit.engine) in ("cloudformation", "sam") and cs.mode == "drift"
                and cs.completeness.complete and not cs.completeness.errored
                and not cs.completeness.unchecked_resources
            )
            drifted_addresses = {entry.address for entry in cs.drift_entries}
            if observed and observed.tzinfo and observed <= _utcnow():
                for finding in self.store.list_findings() if (clean or stack_scan_complete) else ():
                    row = clean.get(finding.address)
                    stack_clean = (stack_scan_complete and finding.address not in drifted_addresses
                                   and finding.engine == str(cs.unit.engine))
                    if ((row or stack_clean) and finding.target_id == meta.get("target_id") and finding.repo.lower() == repo.lower()
                            and finding.root_dir == meta.get("root_dir") and finding.workspace == meta.get("workspace", "default")
                            and json.loads(finding.reviewed_identity_json or "{}").get("binding_hash") == report_meta["reviewed_identity"].get("binding_hash")
                            and finding.state_lineage == meta.get("state_lineage")
                            and _serial_not_after(finding.state_serial, meta.get("state_serial")) and (stack_clean or finding.resource_id == row.provider_native_id)
                            and finding.status != "resolved" and finding.updated_at.replace(tzinfo=timezone.utc) < observed):
                        self.store.resolve_from_report(finding, meta)
                        self.operations.observe(self.store.get_finding(finding.id), timestamp=cs.timestamp,
                                                state_serial=meta["state_serial"])
            return self.ingest_plan(plan, report_meta, clean_addresses=clean.keys(), trusted_runner=True)
        if not (
            branch and expected_run_branch and run.get("head_branch") == expected_run_branch
            and (not is_central or "reviewed_identity" in report_meta)
            and meta.get("ref") == f"refs/heads/{branch}"
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and workflow_name in ("drift-check", "central-drift-check") and run.get("id")
            and str(meta.get("run_id")) == str(run["id"]) and expected_commit
            and meta.get("commit_sha") == expected_commit and plan.get("ballast_redacted") is True
            and plan.get("complete") is not False and plan.get("errored") is False
            and isinstance(plan.get("resource_drift", []), list) and meta.get("state_lineage")
            and type(meta.get("state_serial")) is int
        ):
            return self.ingest_plan(plan, report_meta, trusted_runner=True)
        try:
            observed = datetime.fromisoformat(plan["timestamp"].replace("Z", "+00:00"))
        except (KeyError, AttributeError, ValueError):
            return self.ingest_plan(plan, report_meta, trusted_runner=True)
        if observed.tzinfo is None or observed > _utcnow():
            return self.ingest_plan(plan, report_meta, trusted_runner=True)
        if not is_central:
            self._record_state_observation(plan, meta, repo, run, verified_target)
        # resource_drift compares saved state to live AWS. After adoption it can
        # lag until an apply, even though refreshed AWS and configuration agree.
        drift_by_address: dict[str, list[dict]] = {}
        for row in plan.get("resource_drift", []):
            drift_by_address.setdefault(row.get("address"), []).append(row)
        clean = {}
        seen = set()
        # Recorded drift can lag adoption until the next apply. Only suppress it
        # for the existing live/resource identity check, with no pending operations.
        verification_plan = {**plan, "resource_drift": []}
        for entry in plan.get("resource_changes") or []:
            address = entry.get("address")
            if address in seen:
                clean.pop(address, None)
                continue
            seen.add(address)
            change = entry.get("change") or {}
            before = change.get("before")
            if (entry.get("mode") == "managed" and not entry.get("deposed")
                    and change.get("actions") == ["no-op"] and isinstance(before, dict)
                    and before.get("id") and before == change.get("after")):
                observed_drift = drift_by_address.get(address, [])
                if observed_drift:
                    row = observed_drift[0]
                    drift_change = row.get("change") or {}
                    if (len(observed_drift) != 1 or row.get("type") != entry.get("type")
                            or row.get("mode") != "managed" or row.get("deposed")
                            or drift_change.get("actions") != ["update"] or drift_change.get("after") != before):
                        continue
                clean[address] = (entry.get("type"), before["id"])
        ws_name = str(meta.get("workspace") or "default")
        pending = set(verification_unresolved(verification_plan))
        if any(address.startswith("output.") for address in pending) and not any(
            not address.startswith("output.") for address in pending
        ):
            clean.clear()
        else:
            clean = {address: identity for address, identity in clean.items() if address not in pending}
        for finding in self.store.list_findings() if clean else ():
            if (clean.get(finding.address) != (finding.resource_type, finding.resource_id)
                    or (finding.repo.lower(), finding.root_dir, getattr(finding, "workspace", "default") or "default", finding.account_id, finding.region, finding.state_lineage)
                    != (repo.lower(), meta.get("root_dir"), ws_name, meta.get("account_id"), meta.get("region"), meta["state_lineage"])
                    or type(finding.state_serial) is not int or finding.state_serial > meta["state_serial"]):
                continue
            if finding.status != "resolved" and finding.updated_at.replace(tzinfo=timezone.utc) < observed:
                self.store.resolve_from_report(finding, meta)
                self.operations.observe(self.store.get_finding(finding.id), timestamp=plan.get("timestamp"), state_serial=meta["state_serial"])
        return self.ingest_plan(plan, report_meta, clean_addresses=clean.keys(), trusted_runner=True)

    async def sync_latest_drift_run(self, repo: str | None = None) -> dict[str, Any]:
        """Ingest the latest successful drift report(s) per Terraform folder in the repository."""
        if not self.settings.github_configured:
            raise HTTPException(status_code=400, detail="GitHub token/repo not configured.")
        verified_central = [t for t in self.store.list_verified_targets() if t.get("runner") == "central"]
        if verified_central and (repo is None or repo.strip().lower() in {t["repo"].strip().lower() for t in verified_central}):
            run_clients = {}
            runs = []
            clients = {(t["repo"], t["branch"]): self._repo_workflow_client(t) for t in verified_central
                       if repo is None or t["repo"].lower() == repo.strip().lower()}
            for gh in clients.values():
                for run in await gh.list_workflow_runs("ballast-drift.yml", per_page=40):
                    if run.get("head_branch") == gh.default_branch:
                        runs.append(run)
                        run_clients[run["id"]] = gh
            runs.sort(key=lambda r: r["id"], reverse=True)
            central_gh = next(iter(clients.values()))
            completed_runs = [r for r in runs if r.get("status") == "completed" and r.get("conclusion") == "success"]
            wanted = {
                (t["repo"].strip().lower(), t["root_dir"], t.get("workspace") or "default"): t
                for t in verified_central
                if repo is None or t["repo"].strip().lower() == repo.strip().lower()
            }
            wanted_repos = sorted({t["repo"].strip().lower() for t in wanted.values()})
            seen_targets: set[tuple[str, str, str]] = set()
            all_findings: list[Finding] = []
            summaries: list[str] = []
            for completed in completed_runs:
                central_gh = run_clients.get(completed["id"], central_gh)
                files = None
                artifacts = await central_gh.list_run_artifacts(completed["id"])
                drift_art = next(
                    (a for a in artifacts if str(a.get("name", "")).startswith("drift-report-") and not a.get("expired")),
                    None,
                )
                if drift_art is not None:
                    files = await central_gh.download_artifact_files(drift_art["id"])
                elif self.settings.drift_report_bucket:
                    for candidate_repo in wanted_repos:
                        files = await run_in_threadpool(
                            self._read_s3_drift_report,
                            completed["id"],
                            completed.get("run_attempt") or 1,
                            candidate_repo,
                        )
                        if files is not None:
                            break
                if files is None:
                    continue
                plan = files.get("changeset.redacted.json") if (files.get("meta.json") or {}).get("provider_roles_bound") else files.get("plan.redacted.json")
                if not isinstance(plan, dict) or not plan:
                    plan = files.get("changeset.redacted.json")
                meta = files.get("meta.json") or {}
                if not isinstance(plan, dict) or not plan or not isinstance(meta, dict):
                    continue
                meta_repo = str(meta.get("repo") or "").strip().lower()
                matched = next(
                    (
                        key for key, t in wanted.items()
                        if (meta.get("target_id") and t["id"] == meta.get("target_id"))
                        or (meta_repo and key == (meta_repo, meta.get("root_dir"), str(meta.get("workspace") or "default")))
                    ),
                    None,
                )
                if matched is None or matched in seen_targets:
                    continue
                seen_targets.add(matched)
                ingested = self._ingest_workflow_report(plan, meta, matched[0], completed)
                await self._resume_pending_decisions(meta.get("target_id"))
                all_findings.extend(ingested)
                summaries.append(f"{matched[1]} (#{completed['run_number']}: {len(ingested)})")
                if len(seen_targets) == len(wanted):
                    break
            if seen_targets:
                return {
                    "synced": True,
                    "run_id": completed_runs[0]["id"] if completed_runs else None,
                    "run_url": completed_runs[0].get("html_url") if completed_runs else None,
                    "findings": all_findings,
                    "message": f"Synced {len(seen_targets)} central target(s): {', '.join(summaries)}.",
                }
            if repo is not None and repo.strip().lower() not in self.settings.registered_repositories:
                raise HTTPException(status_code=404, detail="No completed ballast-drift.yml runs found on GitHub.")

        repo = (repo or self.settings.github_repo).strip().lower()
        gh = self._gh(repo)
        expected_roots = (
            set(self.settings.terraform_roots)
            if repo == self.settings.github_repo.strip().lower() and len(self.settings.terraform_roots) > 1
            else set()
        )
        runs = await gh.list_workflow_runs("drift-check.yml", per_page=30 if expected_roots else 10)
        completed_runs = [r for r in runs if r.get("status") == "completed" and r.get("conclusion") == "success"]
        if not completed_runs:
            in_prog = next((r for r in runs if r.get("status") != "completed"), None)
            if in_prog:
                return {"synced": False, "run_id": in_prog["id"], "findings": [], "message": f"drift-check.yml run #{in_prog['run_number']} is still {in_prog['status']}..."}
            raise HTTPException(status_code=404, detail="No completed drift-check.yml runs found on GitHub.")

        if not expected_roots:
            completed = completed_runs[0]
            files = await self._load_run_report(gh, completed, repo)
            if files is None:
                raise HTTPException(status_code=404, detail=f"No drift report found for run #{completed['run_number']}.")
            plan = files.get("plan.redacted.json")
            meta = files.get("meta.json") or {}
            if not isinstance(plan, dict) or not plan or not isinstance(meta, dict):
                raise HTTPException(status_code=502, detail="The drift report contains an invalid plan or metadata.")
            findings = self._ingest_workflow_report(plan, meta, repo, completed)
            return {
                "synced": True,
                "run_id": completed["id"],
                "run_url": completed.get("html_url"),
                "findings": findings,
                "message": f"Synced run #{completed['run_number']}: ingested {len(findings)} drift finding(s) from AWS.",
            }

        seen_roots: set[str] = set()
        all_findings: list[Finding] = []
        summaries: list[str] = []
        for completed in completed_runs:
            files = await self._load_run_report(gh, completed, repo)
            if files is None:
                continue
            plan = files.get("plan.redacted.json")
            meta = files.get("meta.json") or {}
            if not isinstance(plan, dict) or not plan or not isinstance(meta, dict):
                continue
            root = str(meta.get("root_dir") or "infra")
            if root in seen_roots:
                continue
            seen_roots.add(root)
            ingested = self._ingest_workflow_report(plan, meta, repo, completed)
            all_findings.extend(ingested)
            summaries.append(f"{root.split('/')[-1]} (#{completed['run_number']}: {len(ingested)})")
            if expected_roots <= seen_roots:
                break

        if not seen_roots:
            raise HTTPException(status_code=404, detail="No drift reports found for recent drift-check.yml runs.")
        return {
            "synced": True,
            "run_id": completed_runs[0]["id"],
            "run_url": completed_runs[0].get("html_url"),
            "findings": all_findings,
            "message": f"Synced {len(seen_roots)} folder(s): {', '.join(summaries)}.",
        }

    # ------------------------------------------------------------------
    # 2. AI Investigation (Strands Agents SDK + Official AWS MCP Servers)
    # ------------------------------------------------------------------

    def latest_fresh_investigation(self, finding: Finding) -> Investigation | None:
        invs = self.store.list_investigations(finding.id)
        if not invs:
            return None
        inv = invs[0]
        if inv.status != "completed":
            return None
        if inv.bound_fingerprint:
            return inv if inv.bound_fingerprint == finding.fingerprint else None
        return inv if finding.status == "investigated" else None

    async def compute_attribution(self, finding: Finding, *, audit_only_if_found: bool = False) -> dict[str, Any]:
        """Work out, deterministically, who or what changed the finding's resource. Persists it and audits it. Never raises.

        With `audit_only_if_found` the `change_attributed` event is written only when a change source was found (retries).
        """
        try:
            targets = active_targets(self.store, finding.repo)
            attribution = await asyncio.to_thread(attribute_finding, finding, targets, self.settings, _utcnow())
        except Exception as exc:  # attribute_finding does not raise; this guards the target lookup
            logger.warning("Change attribution failed for %s: %s", finding.id, exc)
            now = _utcnow().isoformat()
            attribution = {
                "status": "unavailable", "window_start": None, "window_end": now, "events": [], "latest": None,
                "out_of_band": False, "summary": "Change source could not be determined.", "error": str(exc)[:500],
                "computed_at": now,
            }
        finding.change_attribution_json = json.dumps(attribution, default=str)
        self.store.save_finding(finding)
        if audit_only_if_found and attribution["status"] != "found":
            return attribution
        latest = attribution.get("latest") or {}
        self.store.record_audit(
            finding.id,
            "change_attributed",
            f"Change source for {finding.address}: {latest.get('category') or attribution['status']}. {attribution.get('summary', '')}".strip(),
            actor="ballast",
            details={
                "status": attribution["status"],
                "category": latest.get("category"),
                "principal": latest.get("principal_arn"),
                "tool": latest.get("tool"),
                "event_name": latest.get("event_name"),
                "event_time": latest.get("event_time"),
                "out_of_band": attribution.get("out_of_band"),
                "error": attribution.get("error"),
            },
        )
        return attribution

    async def retry_attributions(self, limit: int = 10) -> int:
        """Attribute again the open drift findings whose attribution came back `none`, because CloudTrail delivers events
        5 to 15 minutes late. At most `limit` per call, least recently attempted first, only within `attribution_retry_hours`.
        Returns how many were attempted. Never raises."""
        attempted = 0
        try:
            now = _utcnow()
            window = timedelta(hours=self.settings.attribution_retry_hours)
            pending: list[tuple[datetime, str, Finding]] = []
            for finding in self.store.list_findings():
                if finding.drift_kind == "unmanaged_resource" or finding.status == "resolved" or not finding.change_attribution_json:
                    continue  # unmanaged findings are retried by discovery
                created = finding.created_at if finding.created_at.tzinfo else finding.created_at.replace(tzinfo=timezone.utc)
                stored = json.loads(finding.change_attribution_json)
                if now - created >= window or not isinstance(stored, dict) or stored.get("status") != "none":
                    continue
                try:
                    attempted_at = datetime.fromisoformat(str(stored.get("computed_at")))
                    attempted_at = attempted_at if attempted_at.tzinfo else attempted_at.replace(tzinfo=timezone.utc)
                except ValueError:
                    attempted_at = created
                pending.append((attempted_at, finding.id, finding))
            for _, _, finding in sorted(pending, key=lambda item: item[:2])[:limit]:
                try:
                    await self.compute_attribution(finding, audit_only_if_found=True)
                    attempted += 1
                except Exception:
                    logger.exception("Attribution retry failed for %s", finding.id)
        except Exception:
            logger.exception("Attribution retry failed")
        return attempted

    async def refresh_attribution(self, finding_id: str) -> Finding:
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        await self.compute_attribution(finding)
        return self.store.get_finding(finding_id) or finding

    async def run_investigation(self, finding_id: str) -> Finding:
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        model_id, region = self.settings.resolve_bedrock_model(
            self.store.get_model_preferences().investigation
        )
        settings = self.settings.model_copy(update={"strands_model_id": model_id, "bedrock_region": region})
        target = self._verified_target_for(finding) or {}
        # Investigate through the read-only member-investigator role in the finding's own account, in every
        # account including the one Ballast runs in. Never a plan role, which can read state and secrets.
        finding.status = "investigating"
        self.store.save_finding(finding)
        self.store.record_audit(
            finding.id,
            "investigation_started",
            f"Started AI investigation for {finding.address}.",
            actor="strands-investigator",
        )

        tf_context = ""
        tf_context_source = "none"
        if not self.settings.github_configured or finding.repo.lower() == self.settings.github_repo.strip().lower():
            local_path = self.settings.resolved_local_infra_path
            if local_path is not None:
                tf_context = _read_local_tf_context(local_path, finding.root_dir)
                if tf_context:
                    tf_context_source = "local"
        if not tf_context and self.settings.github_configured:
            try:
                tf_context = await self._gh_for_finding(finding).read_tf_files(
                    finding.root_dir, ref=finding.commit_sha or None
                )
                if tf_context:
                    tf_context_source = "github"
            except (GitHubError, httpx.RequestError) as exc:
                logger.warning(
                    "GitHub .tf context fetch failed for %s/%s: %s", finding.repo, finding.root_dir, exc
                )
                tf_context_source = f"github_error: {exc}"
        # Facts first: the investigator prompt carries the computed change source and may not contradict it.
        await self.compute_attribution(finding)
        user_prompt = build_investigation_prompt(finding, tf_context)
        trace_events: list[dict[str, str]] = [
            {
                "stage": "start",
                "detail": (
                    f"Sending drift context for {finding.address} to {model_id} ({region}); "
                    f"tf_context={tf_context_source} ({len(tf_context)} chars)."
                ),
            }
        ]
        trace = self.store.save_model_trace(
            ModelTrace(
                finding_id=finding.id,
                finding_address=finding.address,
                kind="investigation",
                status="running",
                engine="strands-bedrock-mcp",
                model_id=model_id,
                bedrock_region=region,
                system_prompt=INVESTIGATOR_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                events_json=json.dumps(trace_events),
            )
        )
        inv = self.store.save_investigation(
            Investigation(
                finding_id=finding.id,
                status="running",
                engine="strands-bedrock-mcp",
                model_id=model_id,
                bound_fingerprint=finding.fingerprint,
            )
        )

        try:
            report, engine_name, mcp_servers = await investigate_finding(
                finding, settings, tf_context, trace_events=trace_events
            )
            if target and mcp_servers:
                latest = self.store.get_target(target["id"])
                evidence = dict(latest.get("investigator_access") or {})
                evidence[finding.account_id] = {"status": "pass", "role_arn": investigator_role_for(finding, settings), "at": _utcnow().isoformat()}
                self.store.transition_target(target["id"], latest, {"investigator_access": evidence})
            inv.status = "completed"
            inv.engine = engine_name
            inv.mcp_servers_json = json.dumps(mcp_servers)
            inv.report_json = report.model_dump_json()
            inv.completed_at = _utcnow()
            self.store.save_investigation(inv)

            trace_events.append(
                {
                    "stage": "completed",
                    "detail": f"Received structured InvestigationReport (recommended={report.recommended_action}, confidence={int(report.confidence * 100)}%).",
                }
            )
            trace.status = "completed"
            trace.engine = engine_name
            trace.mcp_servers_json = json.dumps(mcp_servers)
            trace.reply_text = json.dumps(report.model_dump(), indent=2)
            trace.events_json = json.dumps(trace_events, default=str)
            trace.completed_at = _utcnow()
            self.store.save_model_trace(trace)

            finding.severity = report.severity
            finding.status = "investigated"
            self.store.save_finding(finding)

            self.store.record_audit(
                finding.id,
                "investigation_completed",
                f"Investigation completed via {engine_name}: recommended {report.recommended_action} "
                f"(confidence {int(report.confidence * 100)}%).",
                actor=engine_name,
                details={
                    "investigation_id": inv.id,
                    "trace_id": trace.id,
                    "actor_found": report.actor,
                    "recommended_action": report.recommended_action,
                    "mcp_servers": mcp_servers,
                },
            )
            return finding
        except Exception as exc:
            inv.status = "failed"
            inv.error = str(exc)
            inv.completed_at = _utcnow()
            self.store.save_investigation(inv)

            trace_events.append({"stage": "error", "detail": str(exc)})
            trace.status = "failed"
            trace.error = str(exc)
            trace.events_json = json.dumps(trace_events, default=str)
            trace.completed_at = _utcnow()
            self.store.save_model_trace(trace)

            finding.status = "open"
            self.store.save_finding(finding)
            self.store.record_audit(
                finding.id,
                "investigation_failed",
                f"Investigation failed: {exc}",
                actor="strands-investigator",
            )
            raise HTTPException(status_code=500, detail=f"Investigation failed: {exc}") from exc

    # ------------------------------------------------------------------
    # 3. Engineer Decision A: Restore AWS
    # ------------------------------------------------------------------

    def _assert_fresh_fingerprint(self, finding: Finding, expected_fingerprint: str | None) -> None:
        if expected_fingerprint and expected_fingerprint != finding.fingerprint:
            self.store.record_audit(
                finding.id,
                "decision_rejected_stale",
                "Rejected reconciliation decision because evidence fingerprint changed.",
                details={"expected": expected_fingerprint, "current": finding.fingerprint},
            )
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Stale evidence: you approved fingerprint {expected_fingerprint[:12]}, "
                    f"but current finding evidence is {finding.fingerprint[:12]}. Please review the updated diff."
                ),
            )

    @staticmethod
    def _refuse_unmanaged(finding: Finding) -> None:
        """An unmanaged resource is in no state: there is nothing to restore. Adopt or Ignore decides it."""
        if finding.drift_kind == "unmanaged_resource":
            raise HTTPException(409, "This resource is not in any state. Adopt or ignore it with the unmanaged decision.")

    async def decide_restore(
        self,
        finding_id: str,
        *,
        decided_by: str,
        rationale: str,
        expected_fingerprint: str | None = None,
        authorized_by: str | None = None,
    ) -> Finding:
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        self._refuse_unmanaged(finding)
        if finding.drift_kind == "state_ahead_of_code":
            raise HTTPException(status_code=409, detail=STATE_AHEAD_NO_RESTORE)
        self._assert_fresh_fingerprint(finding, expected_fingerprint)
        if self.settings.github_configured:
            if not expected_fingerprint:
                raise HTTPException(status_code=422, detail="Review the finding's current evidence before preparing a restore.")
            findings, _ = await self.restore_workspace(
                [RestoreSelection(finding_id=finding.id, fingerprint=finding.fingerprint)], rationale, decided_by,
                authorized_by=authorized_by,
            )
            return findings[0]

        # Deterministic pre-flight policy check on the finding's own redacted plan
        # (authoritative gate ALSO runs inside GitHub Actions on the live plan).
        plan = persisted_restore_evidence(finding)
        single_resource_plan = replace(plan, resource_changes=tuple(
            rc for rc in plan.resource_changes if rc.address == finding.address
        ))
        policy = evaluate(
            single_resource_plan,
            mode="restore",
            allowed=[finding.address],
            expected_drift_hash=finding.drift_hash,
            expected_commit=finding.commit_sha,
            actual_commit=finding.commit_sha,
        )

        rem = Remediation(
            finding_id=finding.id,
            direction="restore",
            status="pending",
            decided_by=decided_by,
            rationale=rationale,
            bound_fingerprint=finding.fingerprint,
            bound_drift_hash=finding.drift_hash,
            policy_result_json=json.dumps(policy, default=str),
        )

        if policy["decision"] == "block":
            rem.status = "blocked"
            rem.error = "Blocked by deterministic pre-flight policy gate."
            self.store.save_remediation(rem)
            finding.status = "blocked"
            self.store.save_finding(finding)
            self.store.record_audit(
                finding.id,
                "remediation_blocked",
                f"Restore blocked by policy gate for {finding.address}.",
                actor="policy-engine",
                details={"remediation_id": rem.id, "checks": policy["checks"]},
            )
            return finding

        rem.status = "plan_ready"
        rem.patch_summary = "Local preview mode: policy gate passed. Onboard a central target to dispatch a restore plan."

        self.store.save_remediation(rem)
        finding.status = "remediating"
        self.store.save_finding(finding)
        self.store.record_audit(
            finding.id,
            "restore_dispatched",
            f"Restore AWS selected by {decided_by} (fp={finding.fingerprint[:12]}).",
            actor=decided_by,
            details={"remediation_id": rem.id, "correlation_id": rem.correlation_id, "rationale": rationale},
        )
        return finding

    # ------------------------------------------------------------------
    # 4. Engineer Decision B: Update Terraform (OpenAI Agents SDK -> PR)
    # ------------------------------------------------------------------

    async def restore_workspace(
        self,
        selections: list[RestoreSelection],
        rationale: str,
        decided_by: str = "engineer",
        *,
        targeted: bool = False,
        authorized_by: str | None = None,
    ) -> tuple[list[Finding], Remediation]:
        """Select Restore AWS for a workspace. ``authorized_by`` is a signed-in engineer session.

        The selection is the authorization: its document is written to the approvals bucket here and checked by the
        runner, with no later step. Without an engineer session (no sign-in, or only a bearer token) nothing is written
        and the restore stops after the plan.
        """
        async with self._restore_lock:
            return await self._prepare_workspace_restore(
                selections, rationale, decided_by, targeted=targeted, authorized_by=authorized_by,
            )

    async def _prepare_workspace_restore(
        self,
        selections: list[RestoreSelection],
        rationale: str,
        decided_by: str,
        *,
        targeted: bool = False,
        authorized_by: str | None = None,
    ) -> tuple[list[Finding], Remediation]:
        if not self.settings.github_configured:
            raise HTTPException(status_code=400, detail="Configure GitHub before preparing a workspace plan.")
        if not selections or len({item.finding_id for item in selections}) != len(selections):
            raise HTTPException(status_code=422, detail="Select each finding once.")
        findings = []
        for item in selections:
            finding = self.store.get_finding(item.finding_id)
            if not finding:
                raise HTTPException(status_code=404, detail="Finding not found")
            self._refuse_unmanaged(finding)
            self._assert_fresh_fingerprint(finding, item.fingerprint)
            if finding.drift_kind == "state_ahead_of_code":
                raise HTTPException(status_code=409, detail=STATE_AHEAD_NO_RESTORE)
            if not item.fingerprint or finding.status == "resolved":
                raise HTTPException(status_code=409, detail="Each selected finding must be open with current evidence.")
            findings.append(finding)

        def workspace(f: Finding) -> tuple:
            return (
                *self._restore_workspace_identity(f),
                f.state_lineage,
                f.state_serial,
                f.commit_sha,
                f.engine,
                f.state_digest,
                f.target_id,
            )

        first = findings[0]
        target = self._verified_target_for(first)
        if target:
            self._require_restore_role(target)
        if not first.state_lineage or first.state_serial is None or not first.commit_sha or any(
            workspace(f) != workspace(first) for f in findings
        ):
            raise HTTPException(status_code=409, detail="Select findings from one workspace and its latest scan.")
        for f in self.store.list_findings():
            if f.status != "resolved" and (f.account_id, f.region, f.state_lineage) in {(item.account_id, item.region, item.state_lineage) for item in findings} and (
                f.repo != first.repo or f.root_dir != first.root_dir
                or (getattr(f, "workspace", "default") or "default") != (getattr(first, "workspace", "default") or "default")
            ):
                raise HTTPException(status_code=409, detail="This state is reported by multiple Terraform owners. Resolve the ownership conflict first.")
            if workspace(f)[:5] == workspace(first)[:5] and self.store.has_active_restore(f.id):
                raise HTTPException(status_code=409, detail="Refresh the workspace's existing restore before starting another.")

        plan = persisted_restore_evidence(first)
        addresses = sorted({finding.address for finding in findings})
        if len(addresses) != len(findings) or any(drift_hash(plan, [f.address]) != f.drift_hash for f in findings):
            raise HTTPException(status_code=409, detail="Sync a fresh workspace scan before preparing a restore.")

        cfn = first.engine in {"cloudformation", "sam", "cdk"}
        if cfn and (targeted or set(addresses) != {entry.address for entry in plan.drift_entries}):
            raise HTTPException(409, "CloudFormation restore requires selecting every drifted resource in the stack.")

        bound_hash = drift_hash(plan, addresses)
        plan_for_gate = plan
        if targeted:
            allowed_set = set(addresses)
            plan_for_gate = replace(
                plan,
                resource_changes=tuple(change for change in plan.resource_changes if change.address in allowed_set),
                completeness=replace(plan.completeness, targeted=True),
            )
        policy = evaluate(plan_for_gate, mode="restore", allowed=addresses, expected_drift_hash=bound_hash)
        policy["accounts"] = sorted({f.account_id for f in findings})
        if policy["decision"] == "block":
            reasons = [
                f"{check['message']} {', '.join(check['addresses'])}".strip()
                for check in policy["checks"] if check["status"] == "fail"
            ]
            raise HTTPException(status_code=409, detail=" ".join(reasons))

        central_target = self._verified_target_for(first)
        if not central_target or central_target.get("runner") != "central":
            raise HTTPException(409, "Onboard and verify this target with the central runner before preparing a restore.")
        self._require_restore_role(central_target)
        reviewed = self.reviewed_identity(first, central_target)
        for finding in findings[1:]:
            if self.reviewed_identity(finding, central_target) != reviewed:
                raise HTTPException(409, REVIEW_CHANGED)
        gh = self._repo_workflow_client(central_target)
        correlation_id = f"restore-{uuid4().hex}"
        workflow_name = "ballast-restore.yml"
        workflow_inputs = {
            "finding_id": first.id,
            "correlation_id": correlation_id,
            "engine": str(central_target.get("engine") or first.engine or "terraform"),
            "target": json.dumps({**self._target_payload(central_target), "reviewed_identity": reviewed}),
            "allowed_addresses": json.dumps(addresses),
            "expected_drift_hash": bound_hash,
            "expected_commit": first.commit_sha,
            "expected_lineage": first.state_lineage,
            "expected_serial": str(first.state_serial),
            "targeted": "true" if targeted else "false",
        }
        authorization = None
        if authorized_by:
            # The document is written (write-once) before the dispatch. The workflow receives only its SHA-256.
            authorization = issue_restore_authorization(
                self.settings,
                decided_by=authorized_by,
                correlation_id=correlation_id,
                finding_id=first.id,
                finding_fingerprints=[f.fingerprint for f in findings],
                engine=workflow_inputs["engine"],
                target=json.loads(workflow_inputs["target"]),
                allowed_addresses=addresses,
                expected_drift_hash=bound_hash,
                expected_commit=first.commit_sha,
                expected_lineage=first.state_lineage,
                expected_serial=first.state_serial,
                targeted=targeted,
            )
        workflow_inputs["authorization_sha256"] = authorization["sha256"] if authorization else ""
        policy["restore_ci"] = {
            "phase": "dispatching",
            "approved_commit": first.commit_sha,
            "runner": "central",
            "reviewed_identity": reviewed,
            "authorization": (
                {"issued": True, "decided_by": authorized_by, "expires_at": authorization["expires_at"],
                 "key": authorization["key"], "sha256": authorization["sha256"]}
                if authorization else
                {"issued": False, "reason": (
                    "No signed-in engineer session." if not authorized_by
                    else "No approvals bucket is configured, so the restore stops after the plan.")}
            ),
        }
        default_run_url = f"https://github.com/{gh.repo}/actions/workflows/{workflow_name}"
        remediations = []
        for finding in findings:
            finding.status = "remediating"
            remediations.append(Remediation(
                finding_id=finding.id, direction="restore", status="dispatching", decided_by=decided_by,
                rationale=rationale, bound_fingerprint=finding.fingerprint, bound_drift_hash=bound_hash,
                correlation_id=correlation_id,
                github_run_url=default_run_url,
                policy_result_json=json.dumps(policy),
            ))
        self.store.save_restore_batch(findings, remediations)

        try:
            run = await gh.dispatch_workflow(workflow_name, inputs=workflow_inputs)
        except GitHubError as exc:
            err_msg = "GitHub could not start the workspace restore plan."
            policy["restore_ci"]["phase"] = "failed"
            for finding in findings:
                finding.status = "open"
            for rem in remediations:
                rem.status = "failed"
                rem.error = err_msg
                rem.policy_result_json = json.dumps(policy)
                rem.updated_at = _utcnow()
            self.store.save_restore_batch(findings, remediations)
            raise HTTPException(status_code=502, detail=err_msg) from exc
        except httpx.RequestError as exc:
            raise HTTPException(status_code=502, detail="GitHub could not start the workspace restore plan.") from exc

        policy["restore_ci"]["phase"] = "queued"
        run_id = (run or {}).get("workflow_run_id")
        run_url = (run or {}).get("html_url") or (run or {}).get("run_url") or default_run_url
        for rem in remediations:
            rem.status = "running"
            rem.github_run_id = run_id
            rem.github_run_url = run_url
            rem.policy_result_json = json.dumps(policy)
            rem.updated_at = _utcnow()
        self.store.save_restore_batch([], remediations)
        for finding in findings:
            self.store.record_audit(
                finding.id,
                "workspace_restore_requested",
                f"Restore AWS selected for {len(addresses)} resource(s)"
                + (f"{' (targeted)' if targeted else ''}: the plan, policy gate, apply and verification run automatically."
                   if authorization else f"{' (targeted)' if targeted else ''}: plan only. No authorization was written."),
                actor=decided_by,
                details={"correlation_id": correlation_id, "addresses": addresses, "targeted": targeted,
                         "authorization_issued": bool(authorization), "decided_by": authorized_by if authorization else None,
                         "authorization_key": authorization["key"] if authorization else None,
                         "authorization_sha256": authorization["sha256"] if authorization else None,
                         "authorization_expires_at": authorization["expires_at"] if authorization else None},
            )
        return findings, remediations[0]

    async def refresh_workspace_restore(self, remediation_id: str) -> Remediation:
        rem = self.store.get_remediation(remediation_id)
        if not rem or rem.direction != "restore" or not rem.correlation_id.startswith("restore-"):
            raise HTTPException(status_code=404, detail="Workspace restore not found.")
        if rem.status not in {"dispatching", "running", "awaiting_approval"}:
            return rem
        first = self.store.get_finding(rem.finding_id)
        if not first:
            raise HTTPException(status_code=404, detail="Restore finding not found.")
        restore_ci = (json.loads(rem.policy_result_json or "{}").get("restore_ci") or {})
        use_central = restore_ci.get("runner") == "central"
        gh = self._repo_workflow_client(self._verified_target_for(first)) if use_central else self._gh(first.repo)
        wf_file = "ballast-restore.yml" if use_central else "restore.yml"
        expected_title = f"Central Restore {rem.correlation_id}" if use_central else f"Restore {rem.correlation_id}"
        missing_run_404 = False
        run = None
        try:
            if rem.github_run_id:
                try:
                    run = await gh.get_workflow_run(rem.github_run_id)
                except GitHubError as exc:
                    if exc.status_code == 404:
                        missing_run_404 = True
                    else:
                        raise
            else:
                for page in range(1, RESTORE_RUN_LOOKUP_MAX_PAGES + 1):
                    candidates = await gh.list_workflow_runs(wf_file, per_page=100, page=page)
                    run = next(
                        (candidate for candidate in candidates if candidate.get("display_title") == expected_title),
                        None,
                    )
                    if run is not None or len(candidates) < 100:
                        break
            if run is None:
                created_at = rem.created_at if rem.created_at.tzinfo else rem.created_at.replace(tzinfo=timezone.utc)
                expired = (_utcnow() - created_at).total_seconds() > RESTORE_RUN_LOOKUP_DEADLINE_SECONDS
                if not expired and not missing_run_404:
                    return rem
                records = self.store.list_restore_batch(rem.correlation_id)
                findings = []
                lost_error = "Restore workflow run could not be found on GitHub before the deadline."
                for record in records:
                    if record.status not in {"dispatching", "running", "awaiting_approval"}:
                        continue
                    policy = json.loads(record.policy_result_json or "{}")
                    ci = policy.setdefault("restore_ci", {})
                    ci.update(phase="lost", step=None)
                    record.policy_result_json = json.dumps(policy)
                    record.status = "lost"
                    record.error = lost_error
                    record.updated_at = _utcnow()
                    finding = self.store.get_finding(record.finding_id)
                    if finding and finding.status == "remediating":
                        finding.status = "open"
                        findings.append(finding)
                self.store.save_restore_batch(findings, records)
                return next(record for record in records if record.id == remediation_id)
            # Reusable workflow callers prefix job names, e.g. "ballast / Apply Approved Restore Plan".
            jobs = {job["name"].rsplit(" / ", 1)[-1]: job for job in await gh.list_run_jobs(run["id"])}
        except (GitHubError, httpx.RequestError) as exc:
            raise HTTPException(status_code=502, detail="Could not read the workspace restore status from GitHub.") from exc

        apply = jobs.get("Apply Approved Restore Plan", {})
        verified = jobs.get("Verify Restored Resources", {}).get("conclusion") == "success"
        status, error = "running", None
        if run.get("status") == "completed":
            if apply.get("conclusion") == "success" and verified and run.get("conclusion") == "success":
                status = "succeeded"
            elif jobs.get("Plan & Deterministic Policy Gate", {}).get("conclusion") == "failure":
                status, error = "blocked", "The workspace plan failed validation. Review the linked GitHub run."
            elif apply.get("conclusion") == "skipped" and run.get("conclusion") == "success":
                status = "plan_ready"
            else:
                status, error = "failed", "Apply or verification did not complete. Review the linked GitHub run."

        steps = [step for job in jobs.values() for step in job.get("steps", [])]
        failed_step = next((step.get("name") for step in steps if step.get("conclusion") == "failure"), None)
        active_step = next((step.get("name") for step in steps if step.get("status") == "in_progress"), None)
        check = next((step for step in steps if step.get("name") == "Revalidate approved restore on newer commit"), None)
        if failed_step and status in {"failed", "blocked"}:
            error = f"GitHub Actions failed at {failed_step}. See the run for details."
            if check and check.get("conclusion") == "failure":
                error = "Ballast could not verify the approved restore at the newer commit. Review the run and sync a fresh scan."
        queued = run.get("status") in {"queued", "requested", "pending"}
        records = self.store.list_restore_batch(rem.correlation_id)
        findings = []
        for record in records:
            record.github_run_id = run["id"]
            record.github_run_url = run.get("html_url") or record.github_run_url
            if record.status not in {"dispatching", "running", "awaiting_approval"}:
                continue
            policy = json.loads(record.policy_result_json or "{}")
            ci = policy.setdefault("restore_ci", {})
            ci.update(phase="queued" if queued else status, step=failed_step or active_step)
            if check and check.get("conclusion") != "skipped":
                ci["revision_check"] = {
                    "status": check.get("conclusion") or check.get("status"),
                    "approved_commit": ci.get("approved_commit"), "run_commit": run.get("head_sha"),
                }
            record.policy_result_json = json.dumps(policy)
            record.status, record.error = status, error
            record.updated_at = _utcnow()
            finding = self.store.get_finding(record.finding_id)
            if finding and finding.status == "remediating" and status in {"succeeded", "blocked", "failed", "plan_ready"}:
                finding.status = "resolved" if status == "succeeded" and finding.fingerprint == record.bound_fingerprint else "open"
                findings.append(finding)
        self.store.save_restore_batch(findings, records)
        return next(record for record in records if record.id == remediation_id)

    def _validate_and_scan_patch_files(
        self, work_dir: Path, root_dir: str, *, protect_adoption: bool = False,
        allowed_files: set[str] | None = None, task: dict[str, Any] | None = None,
    ) -> tuple[set[str], list[str]]:
        """Enforce path containment, no symlinks, regular file modes, and static HCL safety rules.

        ``task`` is the Adopt or codify-state approval. The patch must then add exactly the blocks it names.
        """
        raw_out = subprocess.check_output(
            ["git", "-C", str(work_dir), "diff", "--no-renames", "--raw", "-z", "HEAD"], text=True
        )
        tokens = [t for t in raw_out.split("\0") if t != ""]
        files: set[str] = set()
        warnings: list[str] = []
        errors: list[str] = []
        for meta, rel in zip(tokens[::2], tokens[1::2]):
            files.add(rel)
            mode = meta.lstrip(":").split()[1]
            if mode in {"120000", "160000", "100755"}:
                warnings.append(f"Git mode {mode} changed in {rel}")

        untracked_out = subprocess.check_output(
            ["git", "-C", str(work_dir), "ls-files", "--others", "--exclude-standard", "-z"], text=True
        )
        files.update(p for p in untracked_out.split("\0") if p)
        if not files:
            raise RuntimeError("Patcher agent modified no files.")

        paths = validate_edit_paths(files, root_dir, allowed_files=allowed_files, work_dir=work_dir)
        warnings.extend([*paths["errors"], *paths["warnings"]])
        task_base: dict[str, str] = {}
        task_head: dict[str, str] = {}
        for rel in sorted(files):
            if not rel.endswith((".tf", ".tofu", ".tf.json", ".tofu.json", ".hcl", ".terraform.lock.hcl")):
                continue
            candidate = work_dir / rel
            if any(part.is_symlink() for part in (candidate, *candidate.parents) if part != work_dir):
                continue
            head = candidate.read_text(encoding="utf-8", errors="replace") if candidate.is_file() else ""
            base = subprocess.run(
                ["git", "-C", str(work_dir), "show", f"HEAD:{rel}"],
                capture_output=True, encoding="utf-8", check=False,
            ).stdout
            rejected, review = agent_file_diff(base, head, rel)
            errors.extend(rejected)
            warnings.extend(review)
            task_base[rel], task_head[rel] = base, head

        if task:
            errors.extend(patch_tasks.task_patch_errors(task, task_base, task_head))
        if errors:
            raise RuntimeError("Patch rejected by deterministic security checks: " + "; ".join(errors))
        return files, warnings

    @staticmethod
    def _patch_task(task_kind: str, finding: Finding, meta: dict[str, Any]) -> dict[str, Any]:
        """What the static check holds the patch to: the approved address, and for Adopt the approved import."""
        if task_kind in (TASK_ADOPT, TASK_ADOPT_CLEANUP):
            spec = ((meta.get("allowed_imports") if task_kind == TASK_ADOPT else meta.get("removed_imports")) or [{}])[0]
            return {"kind": task_kind, "address": spec.get("address"), "import_id": spec.get("import_id")}
        return {"kind": TASK_CODIFY_STATE, "address": finding.address}

    @staticmethod
    def _extract_added_tf_addresses(work_dir: Path, files: set[str]) -> set[str]:
        import re

        res_re = re.compile(r'^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"')
        mod_re = re.compile(r'^\s*module\s+"([A-Za-z0-9_-]+)"')
        imp_re = re.compile(r'^\s*to\s*=\s*([A-Za-z0-9_."\[\]-]+)')
        untracked = set(subprocess.check_output(
            ["git", "-C", str(work_dir), "ls-files", "--others", "--exclude-standard", "-z"], encoding="utf-8"
        ).split("\0"))
        found: set[str] = set()
        for rel in sorted(files):
            if not rel.endswith((".tf", ".tofu")):
                continue
            if rel in untracked:
                lines = (work_dir / rel).read_text(encoding="utf-8").splitlines()
            else:
                diff_txt = subprocess.check_output(
                    ["git", "-C", str(work_dir), "diff", "-U0", "--no-renames", "HEAD", "--", rel], text=True
                )
                lines = [line[1:] for line in diff_txt.splitlines() if line.startswith("+") and not line.startswith("+++")]
            for line in lines:
                code = line.lstrip()
                if code.startswith("#") or code.startswith("//"):
                    continue
                if m := res_re.match(code):
                    found.add(f"{m.group(1)}.{m.group(2)}")
                elif m := mod_re.match(code):
                    found.add(f"module.{m.group(1)}")
                elif m := imp_re.match(code):
                    found.add(m.group(1))
        return found

    def _write_s3_approval_record(
        self, repo: str, branch: str, head_sha: str, base_sha: str, record: dict[str, Any]
    ) -> str | None:
        if not self.settings.drift_report_bucket:
            if self.settings.github_configured:
                raise HTTPException(
                    status_code=500,
                    detail="BALLAST_DRIFT_REPORT_BUCKET must be configured to store immutable S3 approval records.",
                )
            return None
        key = f"approvals/{repo.strip().lower()}/{branch}/{head_sha}/{base_sha}.json"
        body_bytes = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        try:
            s3 = boto3.client("s3", region_name=self.settings.aws_region)
            s3.put_object(
                Bucket=self.settings.drift_report_bucket,
                Key=key,
                Body=body_bytes,
                ContentType="application/json",
                IfNoneMatch="*",
            )
            return key
        except (BotoCoreError, ClientError) as exc:
            if isinstance(exc, ClientError):
                code = exc.response.get("Error", {}).get("Code")
                status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                if code == "PreconditionFailed" or status == 412:
                    try:
                        existing_obj = s3.get_object(Bucket=self.settings.drift_report_bucket, Key=key)
                        with closing(existing_obj["Body"]) as fh:
                            existing = json.load(fh)
                        transient = {"created_at", "gate_rerun_at", "gate_rerun_by", "reapproved_at", "reapproved_by", "reapprove_rationale"}
                        prior = {k: v for k, v in existing.items() if k not in transient}
                        requested = {k: v for k, v in json.loads(body_bytes).items() if k not in transient}
                        if canonical_json(prior) == canonical_json(requested):
                            return key
                        raise HTTPException(409, "Immutable approval record already exists with different terms.")
                    except (BotoCoreError, ClientError, ValueError, AttributeError) as read_error:
                        raise approval_storage_error(read_error) from read_error
            raise approval_storage_error(exc) from exc

    async def decide_update_iac(
        self,
        finding_id: str,
        *,
        decided_by: str,
        rationale: str,
        expected_fingerprint: str | None = None,
        extra_instructions: str = "",
        engineer_prompt: str = "",
        scoped_addresses: list[str] | None = None,
        allow_scoped_changes: bool = False,
        allow_create: bool = False,
        approval_meta: dict[str, Any] | None = None,
        adoption_paths: list[str] | None = None,
        request_id: str | None = None,
        direction: str = "update_iac",
        task_context: dict[str, Any] | None = None,
    ) -> Finding:
        return await self.decide_update_terraform(
            finding_id,
            decided_by=decided_by,
            rationale=rationale,
            expected_fingerprint=expected_fingerprint,
            extra_instructions=extra_instructions,
            engineer_prompt=engineer_prompt,
            scoped_addresses=scoped_addresses,
            allow_scoped_changes=allow_scoped_changes,
            allow_create=allow_create,
            approval_meta=approval_meta,
            adoption_paths=adoption_paths,
            request_id=request_id,
            direction=direction,
            task_context=task_context,
        )

    async def adopt_unmanaged(
        self, finding_id: str, *, target_id: str, address: str, request_id: str, actor: str,
    ) -> dict[str, Any]:
        """Open a PR that brings an unmanaged AWS resource under Terraform or OpenTofu.

        The engineer picks the target and the Terraform address. The backend validates both, reads the live
        configuration through the read-only role, and runs the Update IaC path under a dedicated approval: one
        approved import and ``task_kind = "adopt"``. The patch must add one resource block and one import block,
        and the gate requires the PR plan to be that pure import and nothing else.

        Returns the remediation summary: ``{finding_id, status, task_kind, target_id, address, import_id,
        remediation_id, remediation_status, branch, pr_number, pr_url, operation_phase}``.
        """
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        if finding.drift_kind != "unmanaged_resource":
            raise HTTPException(409, "Only an unmanaged resource can be adopted into IaC.")
        if finding.status == "resolved":
            raise HTTPException(409, "This finding is resolved. Run discovery again.")
        try:
            details = json.loads(finding.changes_json or "{}")
        except ValueError:
            details = {}
        cfn_type = str(details.get("cfn_type") or "") if isinstance(details, dict) else ""
        identifier, terraform_type = finding.resource_id or "", finding.resource_type
        if not (cfn_type and identifier and terraform_type):
            raise HTTPException(409, "The finding lacks the resource type or identifier needed to adopt it.")

        target = self.store.get_target(target_id)
        if not target or target.get("status") != "verified":
            raise HTTPException(409, "Choose an active, verified target.")
        if (target.get("engine") or "terraform") not in patch_tasks.HCL_ENGINES:
            raise HTTPException(409, TASK_ENGINE_REFUSAL.format(task="Adopt into IaC"))
        if not _target_covers(target, finding.account_id, finding.region):
            raise HTTPException(409, "The target does not deploy into this resource's account and region.")

        address = (address or "").strip()
        parts = patch_tasks.split_root_address(address)
        if parts is None or parts[0] != terraform_type:
            raise HTTPException(422, f"The address must be a root-module `{terraform_type}.<name>` resource address.")
        if address in {row.address for row in self.store.list_managed_resources(target_id=target_id)}:
            raise HTTPException(409, f"{address} is already managed by this target.")

        reviewed = target.get("reviewed_scan_identity")
        observation = self.store.latest_state_observation(target_id)
        if self.settings.github_configured and (not reviewed or not observation or not observation.commit_sha):
            raise HTTPException(409, REVIEW_CHANGED)
        state = (reviewed or {}).get("state") or {}

        try:
            session = await asyncio.to_thread(
                self.readonly_session_factory, finding.account_id, finding.region, self.settings)
            snapshot = await asyncio.to_thread(
                patch_tasks.live_snapshot, session, finding.region, cfn_type, identifier)
        except HTTPException:
            raise
        except (BotoCoreError, ClientError) as exc:
            code = exc.response.get("Error", {}).get("Code", "") if isinstance(exc, ClientError) else ""
            raise HTTPException(502, f"Could not read the live configuration from AWS{f' ({code})' if code else ''}.") from exc
        except (RuntimeError, ValueError, KeyError) as exc:
            raise HTTPException(409, f"Could not read the live configuration: {exc}") from exc

        finding.repo, finding.root_dir = target.get("repo") or finding.repo, target.get("root_dir") or finding.root_dir
        finding.workspace = (target.get("workspace") or "default").strip() or "default"
        finding.target_id, finding.engine = target["id"], target.get("engine") or "terraform"
        finding.commit_sha = observation.commit_sha if observation else finding.commit_sha
        finding.state_lineage = state.get("lineage") or (observation.lineage if observation else None)
        finding.state_serial = state.get("serial") if state else (observation.serial if observation else None)
        finding.state_digest = state.get("digest") if state else (observation.state_digest if observation else None)
        finding.reviewed_identity_json = json.dumps(reviewed, sort_keys=True) if reviewed else None
        finding = self.store.save_finding(finding)
        self.operations.observe(finding, timestamp=_utcnow().isoformat())
        self.store.record_audit(
            finding.id, "adopt_requested",
            f"{actor} chose to adopt {identifier} into {target.get('repo')}/{target.get('root_dir')} as {address}.",
            actor=actor, details={"target_id": target_id, "address": address, "import_id": identifier},
        )

        spec = {"import_id": identifier, "resource_type": terraform_type, "address": address}
        await self.decide_update_iac(
            finding.id,
            decided_by=actor,
            rationale=f"Adopt {identifier} into Terraform as {address}",
            expected_fingerprint=finding.fingerprint,
            extra_instructions=f"Adopt `{identifier}` ({cfn_type}) as `{address}`. Import it; change nothing in AWS.",
            scoped_addresses=[address],
            approval_meta={"task_kind": TASK_ADOPT, "allowed_imports": [spec]},
            request_id=request_id,
            task_context={"address": address, "import_id": identifier, "cfn_type": cfn_type, "snapshot": snapshot},
        )
        finding = self.store.get_finding(finding.id)
        _, document = self.operations.read(scope(finding))
        operation = document.get("operation") or {}
        remediation = self.store.get_remediation(operation.get("id", ""))
        return {
            "finding_id": finding.id,
            "status": finding.status,
            "task_kind": TASK_ADOPT,
            "target_id": target_id,
            "address": address,
            "import_id": identifier,
            "remediation_id": remediation.id if remediation else operation.get("id"),
            "remediation_status": remediation.status if remediation else None,
            "branch": remediation.branch_name if remediation else None,
            "pr_number": remediation.pr_number if remediation else None,
            "pr_url": remediation.pr_url if remediation else None,
            "operation_phase": operation.get("phase"),
        }

    @staticmethod
    def _adopt_import_specs(remediations: list[Remediation]) -> list[dict[str, Any]]:
        """The approved imports of the Adopt PRs this finding opened (``task_kind = "adopt"``), without duplicates."""
        specs: dict[tuple[str, str], dict[str, Any]] = {}
        for rem in remediations:
            try:
                record = json.loads(rem.approval_record_json or "{}")
            except ValueError:
                continue
            imports = record.get("allowed_imports") if isinstance(record, dict) else None
            if not isinstance(record, dict) or record.get("task_kind") != TASK_ADOPT or not isinstance(imports, list):
                continue
            for spec in imports:
                if isinstance(spec, dict) and all(isinstance(spec.get(k), str) and spec[k]
                                                  for k in ("import_id", "resource_type", "address")):
                    specs[(spec["address"], spec["import_id"])] = {
                        k: spec[k] for k in ("import_id", "resource_type", "address")}
        return list(specs.values())

    async def cleanup_adopted_import(self, finding_id: str) -> dict[str, Any]:
        """Open one PR that deletes the import block an Adopt PR left in the repository. Never raises.

        Discovery calls this after it resolved an unmanaged finding as ``adopted``. A finding with no Adopt PR of ours is
        ignored. Otherwise the outcome is audited on the finding: ``adopt_cleanup_opened`` (with the PR number),
        ``adopt_cleanup_not_needed`` (the default branch no longer declares the import) or ``adopt_cleanup_skipped``
        (with the reason: nothing is changed). It is deterministic code: the root module is read through GitHub, the one
        matching ``import`` block is cut out, and the PR carries an ``adopt_cleanup`` approval that the gate holds to
        deleting that block and planning no change. Opened and not-needed results are final: a second call does nothing.

        Returns ``{"outcome": "ignored" | "opened" | "not_needed" | "skipped", ...}``.
        """
        try:
            return await self._open_adopt_cleanup(finding_id)
        except Exception as exc:  # discovery calls this: nothing may escape it
            logger.exception("Adopt cleanup failed for %s", finding_id)
            reason = str(exc.detail) if isinstance(exc, HTTPException) else f"Unexpected {type(exc).__name__}."
            with suppress(Exception):
                self.store.record_audit(finding_id, "adopt_cleanup_skipped", f"Adopt cleanup skipped: {reason}",
                                        actor="discovery", details={"reason": reason})
            return {"outcome": "skipped", "reason": reason}

    async def _open_adopt_cleanup(self, finding_id: str) -> dict[str, Any]:
        finding = self.store.get_finding(finding_id)
        if not finding or finding.drift_kind != "unmanaged_resource" or finding.status != "resolved":
            return {"outcome": "ignored"}
        events = {event.event_type for event in self.store.list_audit(finding.id)}
        if "adopted" not in events or events & {"adopt_cleanup_opened", "adopt_cleanup_not_needed"}:
            return {"outcome": "ignored"}
        specs = self._adopt_import_specs(self.store.list_remediations(finding.id))
        if not specs:
            return {"outcome": "ignored"}  # the resource was imported some other way

        def record(event: str, summary: str, **details: Any) -> None:
            self.store.record_audit(finding.id, event, summary, actor="discovery", details=details)

        def skip(reason: str, **details: Any) -> dict[str, Any]:
            record("adopt_cleanup_skipped", f"Adopt cleanup skipped: {reason}", reason=reason, **details)
            return {"outcome": "skipped", "reason": reason}

        managed = {row.address for row in self.store.list_managed_resources(target_id=finding.target_id)} \
            if finding.target_id else set()
        chosen = [spec for spec in specs if spec["address"] in managed]
        if len(chosen) != 1:
            return skip(f"Expected exactly one adopted address in the target's state, found {len(chosen)}.")
        spec = chosen[0]
        address, import_id = spec["address"], spec["import_id"]
        target = self.store.get_target(finding.target_id)
        if not target or target.get("status") != "verified":
            return skip("The target is no longer active and verified.")
        if (target.get("engine") or "terraform") not in patch_tasks.HCL_ENGINES:
            return skip(TASK_ENGINE_REFUSAL.format(task="Adopt cleanup"))
        if not self.settings.github_configured:
            return skip("GitHub is not configured.")
        reviewed = target.get("reviewed_scan_identity")
        observation = self.store.latest_state_observation(target["id"])
        if not reviewed or not observation or not observation.commit_sha:
            return skip("The target has no reviewed scan to bind the cleanup PR to.")
        state = reviewed.get("state") or {}
        bound = finding.model_copy(update={
            "repo": target.get("repo") or finding.repo, "root_dir": target.get("root_dir") or finding.root_dir,
            "workspace": (target.get("workspace") or "default").strip() or "default",
            "target_id": target["id"], "engine": target.get("engine") or "terraform",
            "commit_sha": observation.commit_sha,
            "state_lineage": state.get("lineage") or observation.lineage,
            "state_serial": state.get("serial") if state else observation.serial,
            "state_digest": state.get("digest") if state else observation.state_digest,
            "reviewed_identity_json": json.dumps(reviewed, sort_keys=True),
        })
        gh = self._gh_for_finding(bound)
        branch = f"ballast/drift-fix-adopt-cleanup-{finding.id}"
        existing = await gh.find_branch_pull_request(branch)
        if existing:  # an earlier attempt opened it and was interrupted before it could say so
            record("adopt_cleanup_opened", f"Adopt cleanup PR #{existing['number']} already exists for {address}.",
                   pr_number=existing["number"], pr_url=existing.get("html_url"), branch=branch, address=address,
                   import_id=import_id, state=existing.get("state"))
            return {"outcome": "opened", "pr_number": existing["number"], "pr_url": existing.get("html_url")}

        head = await gh.get_branch_head(gh.default_branch)
        if not head:
            return skip(f"The branch {gh.default_branch} was not found.")
        try:
            files = await self._read_root_module(gh, bound.root_dir, head)
            edit = patch_tasks.plan_import_removal(files, address, import_id)
        except patch_tasks.ImportCleanupError as exc:
            return skip(str(exc), address=address, import_id=import_id)
        if edit is None:
            record("adopt_cleanup_not_needed", f"{gh.default_branch} no longer declares the import for {address}.",
                   address=address, import_id=import_id, head_sha=head)
            return {"outcome": "not_needed"}
        if head != bound.commit_sha:
            return skip(f"{gh.default_branch} moved since the last reviewed scan. A fresh scan is needed.",
                        head_sha=head, scanned_sha=bound.commit_sha)
        path, updated = edit

        with tempfile.TemporaryDirectory(prefix="ballast-cleanup-") as tmp:
            work = Path(tmp) / "repo"
            try:
                await run_in_threadpool(self._prepare_repo_workspace, work, branch, bound)
                file = work / path
                if file.is_symlink() or not file.is_file() or file.read_bytes().decode("utf-8") != files[path]:
                    return skip(f"{path} changed unexpectedly between reading and checking it out.")
                file.write_bytes(updated.encode("utf-8"))
                task = self._patch_task(TASK_ADOPT_CLEANUP, bound, {"removed_imports": [spec]})
                verified, _ = self._validate_and_scan_patch_files(work, bound.root_dir, task=task)
                if verified != {path}:
                    return skip(f"The cleanup edit changed more than {path}.")
            except (RuntimeError, UnicodeDecodeError, OSError, subprocess.SubprocessError) as exc:
                return skip(f"The cleanup edit was not applied: {exc}", address=address, import_id=import_id)
            summary = (f"Deleted the `import` block for `{address}` (`id = \"{import_id}\"`) from `{path}`. "
                       "The resource is in state, so the plan shows no change.")
            pr, base_sha, head_sha, _ = await self._commit_push_and_open_pr(
                work, branch, bound, decided_by="discovery",
                rationale=f"The import block for {address} did its job once the Adopt PR applied. Remove it.",
                patch_summary=summary, verified_files=verified, scoped_addresses=[address],
                approval_meta={"task_kind": TASK_ADOPT_CLEANUP, "removed_imports": [spec]},
            )
        record("adopt_cleanup_opened", f"Opened PR #{pr.get('number')} to remove the import block for {address}.",
               pr_number=pr.get("number"), pr_url=pr.get("html_url"), branch=branch, address=address, import_id=import_id,
               path=path, base_sha=base_sha, head_sha=head_sha)
        return {"outcome": "opened", "pr_number": pr.get("number"), "pr_url": pr.get("html_url")}

    async def _read_root_module(self, gh: GitHubClient, root_dir: str, ref: str) -> dict[str, str]:
        """Every configuration file directly inside the root module at ``ref``, keyed by repository path."""
        entries = await gh.list_directory(root_dir, ref)
        paths = sorted(str(entry["path"]) for entry in entries if entry.get("type") == "file" and entry.get("path")
                       and str(entry.get("name", "")).endswith(patch_tasks._CONFIG_SUFFIXES))
        if len(paths) > ADOPT_CLEANUP_MAX_FILES:
            raise patch_tasks.ImportCleanupError("The root module has too many configuration files to check.")
        files: dict[str, str] = {}
        for path in paths:
            text = await gh.read_file(path, ref)
            if text is None:
                raise patch_tasks.ImportCleanupError(f"{path} disappeared while reading the root module.")
            files[path] = text
        return files

    async def decide_update_terraform(
        self,
        finding_id: str,
        *,
        decided_by: str,
        rationale: str,
        expected_fingerprint: str | None = None,
        extra_instructions: str = "",
        engineer_prompt: str = "",
        scoped_addresses: list[str] | None = None,
        allow_scoped_changes: bool = False,
        allow_create: bool = False,
        approval_meta: dict[str, Any] | None = None,
        adoption_paths: list[str] | None = None,
        request_id: str | None = None,
        direction: str = "update_terraform",
        task_context: dict[str, Any] | None = None,
    ) -> Finding:
        if os.environ.get("AWS_EXECUTION_ENV", "").startswith("AWS_ECS") and not self.settings.operation_table:
            raise HTTPException(503, "Configure the shared operation registry before enabling patches on ECS.")
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        target = self._verified_target_for(finding) or {}
        task_kind = (approval_meta or {}).get("task_kind")
        if finding.drift_kind == "state_ahead_of_code":
            task_kind = TASK_CODIFY_STATE
            if not patch_tasks.split_root_address(finding.address):
                raise HTTPException(409, STATE_AHEAD_CODIFY_UNSUPPORTED)
        elif task_kind == TASK_CODIFY_STATE:
            raise HTTPException(422, "Only a state-ahead finding can be codified.")
        elif task_kind and task_kind != TASK_ADOPT:
            raise HTTPException(422, f"Unknown task kind {task_kind!r}.")
        if task_kind and (
            (finding.engine or "terraform") not in patch_tasks.HCL_ENGINES
            or (target.get("engine") or "terraform") not in patch_tasks.HCL_ENGINES
        ):
            raise HTTPException(409, TASK_ENGINE_REFUSAL.format(
                task="Adopt into IaC" if task_kind == TASK_ADOPT else "Update IaC for state ahead of code"))
        if finding.engine in {"cloudformation", "sam", "cdk"} or target.get("engine") in {"cloudformation", "sam", "cdk"}:
            raise HTTPException(409, "Update IaC is unavailable for CloudFormation, SAM and CDK until stack-bound approvals are supported.")
        if finding.engine == "pulumi" or target.get("engine") == "pulumi":
            raise HTTPException(409, "Update IaC is unavailable for Pulumi until the AI patcher supports Pulumi programs.")
        if self.settings.github_configured and not expected_fingerprint:
            raise HTTPException(status_code=422, detail="Review the finding's current evidence fingerprint before opening a PR.")
        self._assert_fresh_fingerprint(finding, expected_fingerprint)
        if self.settings.github_configured and (
            target.get("runner", "central") == "central" and (target or finding.target_id)
        ):
            if not target:
                raise HTTPException(409, REVIEW_CHANGED)
            self.reviewed_identity(finding, target)

        meta = dict(approval_meta or {})
        if task_kind:
            meta["task_kind"] = task_kind
            if task_kind == TASK_CODIFY_STATE:
                scoped_addresses = [finding.address]
                task_context = {"address": finding.address, **patch_tasks.state_values(finding)}
            elif not scoped_addresses:
                scoped_addresses = [spec["address"] for spec in meta.get("allowed_imports") or [] if spec.get("address")]
            if task_kind == TASK_ADOPT and (len(meta.get("allowed_imports") or []) != 1 or not task_context):
                raise HTTPException(422, "Adopt needs exactly one approved import and the live configuration snapshot.")
        dedicated_approval = bool(task_kind) or allow_create or any(
            meta.get(key) for key in ("allowed_imports", "approved_creates", "approved_replaces", "expected_values")
        )
        if dedicated_approval and adoption_paths is not None:
            raise HTTPException(status_code=422, detail="Approve adoption of live values separately from dedicated Terraform changes.")
        patch_finding = finding
        if task_kind and finding.status == "resolved":
            raise HTTPException(status_code=409, detail="This finding is resolved. Sync a fresh scan.")
        if not dedicated_approval:
            if finding.drift_kind == "unmanaged_resource":  # adopting one carries a dedicated approval
                raise HTTPException(409, "Adopt an unmanaged resource with the unmanaged decision, not Update IaC.")
            if finding.status == "resolved":
                raise HTTPException(status_code=409, detail="This finding is resolved. Sync a fresh drift scan.")
            if self.settings.github_configured and (
                not finding.commit_sha or not finding.state_lineage or finding.state_serial is None
            ):
                raise HTTPException(status_code=409, detail="Sync a scan with current Terraform state identity before opening a PR.")
            approvals = _approved_adoptions(finding, adoption_paths)
            meta["approved_adoptions"] = approvals
            scoped_addresses = [finding.address]
            allow_scoped_changes = False
            meta.pop("scoped_custom_addresses", None)
            patch_finding = finding.model_copy(update={"changes_json": "[]"})
            scope_instructions = (
                "Implement only the Approved Terraform target values section. "
                "Each approved_target_value is the full live value to adopt. "
                "Keep every other Terraform field unchanged."
            )
            notes = "\n".join(note.strip() for note in (rationale, extra_instructions) if note.strip())
            if notes:
                scope_instructions += "\nEngineer notes for these paths only:\n" + notes
            extra_instructions = scope_instructions
        if engineer_prompt.strip():
            extra_instructions += "\nEngineer implementation request within the approved scope:\n" + engineer_prompt.strip()
        approval_meta = meta

        rem = Remediation(
            finding_id=finding.id,
            direction=direction if direction in ("update_iac", "update_terraform") else "update_iac",
            status="running",
            decided_by=decided_by,
            rationale=rationale,
            bound_fingerprint=finding.fingerprint,
            bound_drift_hash=finding.drift_hash,
            decision_version=(approval_meta or {}).get("decision_version"),
        )
        branch_name = f"ballast/drift-fix-{finding.id}-{rem.id}"
        rem.branch_name = branch_name
        request_hash = digest({"revision": revision(finding), "meta": meta, "scope": scoped_addresses,
            "instructions": extra_instructions, "engineer_prompt": engineer_prompt, "rationale": rationale,
            "actor": decided_by})
        operation_key, operation, acquired = self.operations.claim(finding, request_hash, rem, request_id=request_id)
        rem = Remediation.model_validate(self.operations.remediation(operation))
        rem.finding_id = finding.id  # Rebuild the local projection after task replacement.
        if operation.get("receipt"):
            rem.pr_number = operation["receipt"]["number"]
            rem.pr_url = operation["receipt"]["url"]
        branch_name = rem.branch_name
        if not acquired:
            rem.status = {"generating": "running", "publishing": "running", "stale": "blocked",
                          "revising": "pr_open", "revision_review_required": "pr_open",
                          "publication_review_required": "pr_open" if rem.pr_number else "blocked"}.get(operation["phase"], operation["phase"])
            self.store.restore_remediation_projection(rem)
            if operation["phase"] in ("failed", "stale"):
                raise HTTPException(409, "This attempt ended. Review its result and submit a new request_id to retry.")
            return self.store.get_finding(finding.id)
        rem = self.store.restore_remediation_projection(rem)
        if operation["phase"] == "publishing":
            try:
                pr, base_sha, head_sha, approval_rec = await self._recover_publication(finding, operation_key, operation)
                rem.pr_number, rem.pr_url = pr["number"], pr["html_url"]
                rem.base_sha, rem.head_sha = base_sha, head_sha
                rem.approval_record_json = json.dumps(approval_rec)
                return self._finish_patch(finding, rem, operation_key, operation)
            except Exception:
                # Retain publishing state and receipts; a network failure is not proof of no PR.
                raise
        rem = self.store.save_remediation(rem)
        heartbeat = asyncio.create_task(self._operation_heartbeat(operation_key, operation))
        self.store.record_audit(
            finding.id,
            "update_terraform_started",
            f"Update Terraform approved by {decided_by}; launching OpenAI Agents SDK patcher.",
            actor=decided_by,
            details={
                "remediation_id": rem.id,
                "branch": branch_name,
                "rationale": rationale,
                "engineer_prompt": engineer_prompt.strip(),
                "scoped_addresses": scoped_addresses or [],
            },
        )

        # Work strictly inside an isolated temp copy of the Terraform repo
        with tempfile.TemporaryDirectory(prefix="ballast-patch-") as tmp:
            work_dir = Path(tmp) / "repo"
            try:
                if not operation.get("request_context"):
                    context_key = self.operations.put_artifact(json.dumps({"engineer_prompt": engineer_prompt,
                        "extra_instructions": extra_instructions}).encode(), operation["id"])
                    self.operations.save(operation_key, operation, request_context=context_key)
                if self.operations.table and not operation.get("legacy_checked"):
                    legacy = await self._gh(finding.repo).find_open_resource_proposals(finding.address)
                    if legacy:
                        raise HTTPException(409, "An existing drift PR needs review before starting a coordinated proposal.")
                    self.operations.save(operation_key, operation, legacy_checked=True)
                target_obj = self._verified_target_for(finding)
                self._prepare_repo_workspace(work_dir, branch_name, finding)
                _, resolved_rel = _resolve_tf_dir(
                    work_dir, finding.root_dir, strict=True, allow_any_relative=bool(target_obj)
                )
                finding.root_dir = resolved_rel
                patch_model_id, patch_region = self.settings.resolve_patcher_model(
                    self.store.get_model_preferences().patcher
                )
                patcher_settings = self.settings.model_copy(
                    update={"patcher_model_id": patch_model_id, "patcher_bedrock_region": patch_region}
                )
                patch_finding.root_dir = finding.root_dir
                adoptions = meta.get("approved_adoptions")
                patch_kwargs = {}
                edit_plan = None
                if task_kind:
                    patch_kwargs.update(task_kind=task_kind, task_context=task_context)
                if adoptions and not (target_obj and target_obj.engine == "terragrunt"):
                    target_payload = self._target_payload(target_obj) if target_obj else {}
                    secret_names = frozenset(entry["name"] for entry in (target_payload.get("secret_vars") or []))
                    runtime_names = frozenset(target_payload.get("provider_variables") or {}) | secret_names
                    prepared = await run_in_threadpool(
                        prepare_adoption, work_dir, resolved_rel, tuple(target_payload.get("var_files") or []), adoptions,
                        runtime_names=runtime_names, secret_names=secret_names,
                    )
                    edit_plan = prepared.plan
                    rem.edit_plan_json = json.dumps(edit_plan)
                    patch_kwargs["prepared_adoption"] = prepared
                patch_prompt = build_patch_prompt(
                    patch_finding, extra_instructions, approved_adoptions=adoptions, edit_plan=edit_plan,
                    **({"task_kind": task_kind, "task_context": task_context} if task_kind else {}),
                )
                patch_trace = self.store.save_model_trace(
                    ModelTrace(
                        finding_id=finding.id,
                        finding_address=finding.address,
                        kind="patcher",
                        status="running",
                        engine=PATCHER_ENGINE,
                        model_id=patch_model_id,
                        bedrock_region=patch_region,
                        system_prompt=PATCHER_SYSTEM_PROMPT,
                        user_prompt=patch_prompt,
                        events_json=json.dumps([{"stage": "start", "detail": f"Launching OpenAI Agents SDK on {finding.root_dir}/."}]),
                    )
                )
                try:
                    patch = await patch_terraform_workspace(
                        repo_dir=work_dir,
                        finding=patch_finding,
                        settings=patcher_settings,
                        extra_instructions=extra_instructions,
                        approved_adoptions=adoptions,
                        **patch_kwargs,
                    )
                except Exception as patch_exc:
                    patch_trace.status = "failed"
                    patch_trace.error = str(patch_exc)
                    patch_trace.completed_at = _utcnow()
                    self.store.save_model_trace(patch_trace)
                    raise
                has_patch = bool(patch.diff.strip() and patch.modified_files)
                no_patch_error = "The coding agent saved no Terraform changes. Open Activity → Model Traces for its final report."
                patch_trace.status = "completed" if has_patch else "failed"
                if not has_patch:
                    patch_trace.error = no_patch_error
                patch_trace.engine = patch.engine
                patch_trace.reply_text = (
                    f"{patch.summary}\n\n--- Modified Files ---\n"
                    + ("\n".join(patch.modified_files) or "(none)")
                    + f"\n\n--- Unified Diff ---\n{patch.diff or '(empty diff)'}"
                )
                patch_trace.events_json = json.dumps(
                    [{"stage": "start", "detail": f"Launched OpenAI Agents SDK on {finding.root_dir}/."}]
                    + list(patch.trace_events)
                    + [{"stage": patch_trace.status, "detail": f"Modified {len(patch.modified_files)} file(s)."}],
                    default=str,
                )
                patch_trace.completed_at = _utcnow()
                self.store.save_model_trace(patch_trace)
                rem.patch_summary = patch.summary
                rem.patch_diff = patch.diff

                if not has_patch:
                    raise RuntimeError(no_patch_error)

                verified_files, boundary_warnings = self._validate_and_scan_patch_files(
                    work_dir, finding.root_dir, protect_adoption=not dedicated_approval,
                    allowed_files=edit_plan_files(edit_plan) if edit_plan is not None else None,
                    **({"task": self._patch_task(task_kind, finding, meta)} if task_kind else {}),
                )
                warning_note = ("\nWarnings: " + "; ".join(boundary_warnings)) if boundary_warnings else ""
                self._check_patch_revision(finding, operation_key, operation)
                self.operations.save(operation_key, operation, remediation=rem.model_dump(mode="json"))

                if self.settings.github_configured:
                    pr, base_sha, head_sha, approval_rec = await self._commit_push_and_open_pr(
                        work_dir,
                        branch_name,
                        finding,
                        decided_by=decided_by,
                        rationale=rationale,
                        patch_summary=patch.summary + warning_note + (
                            "\n\n" + edit_plan_markdown(edit_plan) if edit_plan is not None else ""
                        ),
                        verified_files=verified_files,
                        scoped_addresses=scoped_addresses,
                        allow_scoped_changes=allow_scoped_changes,
                        allow_create=allow_create,
                        approval_meta=approval_meta,
                        operation=(operation_key, operation),
                    )
                    rem.pr_number = pr.get("number")
                    rem.pr_url = pr.get("html_url")
                    rem.base_sha = base_sha
                    rem.head_sha = head_sha
                    rem.approval_record_json = json.dumps(approval_rec, default=str)
                    rem.status = "pr_open"
                else:
                    rem.status = "pr_open"
                    rem.patch_summary = (
                        f"{patch.summary}{warning_note}\n\n"
                        "(Local preview mode: patch generated and verified cleanly in an isolated temp workspace. "
                        "Connect BALLAST_GITHUB_REPO & BALLAST_GITHUB_TOKEN to push the branch and open a real PR.)"
                    )

                finding = self._finish_patch(finding, rem, operation_key, operation)
                self.store.record_audit(
                    finding.id,
                    "terraform_patch_prepared",
                    f"Prepared Terraform patch via {patch.engine} on branch {branch_name}.",
                    actor=patch.engine,
                    details={
                        "remediation_id": rem.id,
                        "modified_files": sorted(verified_files),
                        "pr_url": rem.pr_url,
                        "head_sha": rem.head_sha,
                        "base_sha": rem.base_sha,
                        "scoped_addresses": scoped_addresses or [],
                    },
                )
                return finding
            except HTTPException as exc:
                self._patch_failed(rem, operation_key, operation, str(exc.detail), stale=exc.status_code == 409)
                raise
            except Exception as exc:
                self._patch_failed(rem, operation_key, operation, "Patch operation failed; inspect its trace and publication status.")
                self.store.record_audit(
                    finding.id,
                    "update_terraform_failed",
                    f"Terraform patch failed: {exc}",
                    actor=PATCHER_ENGINE,
                )
                raise HTTPException(status_code=500, detail=f"Update Terraform failed: {exc}") from exc
            finally:
                heartbeat.cancel()
                with suppress(asyncio.CancelledError):
                    await heartbeat

    async def _operation_heartbeat(self, key, op):
        while True:
            await asyncio.sleep(60)
            try:
                await run_in_threadpool(self.operations.check, key, op)
                await run_in_threadpool(self.operations.save, key, op)
            except Exception:
                return  # Subsequent publication checks fail closed.

    @asynccontextmanager
    async def _approval_owner(self, finding, rem):
        key, op = self.operations.acquire_revision(finding, rem.id, review=True)
        heartbeat = asyncio.create_task(self._operation_heartbeat(key, op)) if op else None
        try:
            yield key, op
        except BaseException:
            if op and op.get("phase") == "revising":
                with suppress(HTTPException):
                    self.operations.save(key, op, phase="revision_review_required")
            raise
        finally:
            if heartbeat:
                heartbeat.cancel()
                with suppress(asyncio.CancelledError):
                    await heartbeat

    def _check_patch_revision(self, finding, key, op):
        latest = self.store.get_finding(finding.id)
        if not latest or latest.status == "resolved" or revision(latest) != revision(finding):
            raise HTTPException(409, "Evidence changed while preparing this proposal. Review a fresh scan.")
        self.operations.check(key, op)

    def _finish_patch(self, finding, rem, key, op):
        self._check_patch_revision(finding, key, op)
        rem.status = "pr_open"
        self.operations.save(key, op, phase="pr_open", remediation=rem.model_dump(mode="json"))
        self.store.save_remediation(rem)
        if not self.store.mark_patch_prepared(finding):
            self.operations.save(key, op, phase="stale")
            rem.status = "blocked"
            self.store.save_remediation(rem)
            raise HTTPException(409, "A newer finding revision superseded this proposal.")
        return self.store.get_finding(finding.id)

    def _patch_failed(self, rem, key, op, message, *, stale=False):
        # Unknown publication outcomes keep their recoverable journal and resource claim.
        if op["phase"] == "publishing":
            if stale:
                with suppress(HTTPException):
                    self.operations.save(key, op, phase="publication_review_required", error=message)
                    receipt = op.get("receipt")
                    rem.status, rem.error = ("pr_open" if receipt else "blocked"), message
                    if receipt:
                        rem.pr_number, rem.pr_url = receipt["number"], receipt["url"]
                    self.store.save_remediation(rem)
            return
        if op["phase"] in ("pr_closed", "pr_merged"):
            return
        rem.status, rem.error = ("blocked" if stale else "failed"), message
        try:
            self.operations.save(key, op, phase="stale" if stale else "failed", remediation=rem.model_dump(mode="json"))
        except HTTPException:
            return  # An expired owner must not change the current operation/projection.
        self.store.save_remediation(rem)

    @staticmethod
    def _run_authenticated_git(args: list[str], operation: str, token: str) -> None:
        auth = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        auth_env = {
            **os.environ,
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {auth}",
            "GIT_TERMINAL_PROMPT": "0",
        }
        result = subprocess.run(args, capture_output=True, text=True, errors="replace", env=auth_env)
        if result.returncode == 0:
            return

        # Classify Git's output without returning remote text, credential
        # material, or local checkout paths to the UI or audit trail.
        detail = result.stderr.lower()
        if any(marker in detail for marker in ("gh013", "gh006", "repository rule", "protected branch")):
            reason = "GitHub repository rules rejected the branch or commit."
        elif any(marker in detail for marker in ("authentication failed", "invalid username or token", "could not read username", "error: 401")):
            reason = "GitHub rejected authentication. Check the deployed BALLAST_GITHUB_PAT secret."
        elif any(marker in detail for marker in ("write access", "error: 403", "permission denied", "repository not found", "authorized")):
            reason = "GitHub denied repository access. Check that BALLAST_GITHUB_PAT has access to this repository"
            reason += " and Contents: Read and write." if operation == "push" else "."
        elif any(marker in detail for marker in ("could not resolve host", "failed to connect", "connection timed out", "ssl certificate")):
            reason = "The platform could not establish a connection to GitHub."
        else:
            reason = f"Git exited with code {result.returncode}."
        raise RuntimeError(f"GitHub {operation} failed. {reason}")

    def _prepare_repo_workspace(self, work_dir: Path, branch_name: str, finding: Finding) -> None:
        if self.settings.github_configured:
            gh = self._gh_for_finding(finding)
            clone_url = f"https://github.com/{gh.repo}.git"
            self._run_authenticated_git(
                ["git", "clone", "--depth", "1", "--branch", gh.default_branch, clone_url, str(work_dir)],
                "clone",
                gh.token,
            )
            head = subprocess.check_output(["git", "-C", str(work_dir), "rev-parse", "HEAD"], text=True).strip()
            if head != finding.commit_sha:
                raise RuntimeError("The Terraform revision changed. Sync a fresh scan before preparing a patch.")
            _resolve_tf_dir(
                work_dir, finding.root_dir, strict=True, allow_any_relative=bool(self._verified_target_for(finding))
            )
            subprocess.run(["git", "-C", str(work_dir), "checkout", "-b", branch_name], check=True, capture_output=True)
            return

        src = self.settings.resolved_local_infra_path
        if src is None or not src.exists():
            raise RuntimeError(f"Local infra repo path not found: {src or '(not configured)'}")
        ignore_generated = shutil.ignore_patterns(".git", ".terraform", "*.tfstate*")

        def ignore_preview_entries(directory: str, names: list[str]) -> set[str]:
            ignored = set(ignore_generated(directory, names))
            for name in set(names) - ignored:
                entry = (Path(directory) / name).lstat()
                if stat.S_ISLNK(entry.st_mode) or getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    ignored.add(name)
            return ignored

        shutil.copytree(src, work_dir, symlinks=True, ignore=ignore_preview_entries)
        _resolve_tf_dir(
            work_dir, finding.root_dir, strict=True, allow_any_relative=bool(self._verified_target_for(finding))
        )
        subprocess.run(["git", "init", "-q", str(work_dir)], check=True)
        subprocess.run(["git", "-C", str(work_dir), "config", "user.email", "ballast-bot@local"], check=True)
        subprocess.run(["git", "-C", str(work_dir), "config", "user.name", "Ballast Bot"], check=True)
        subprocess.run(["git", "-C", str(work_dir), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(work_dir), "commit", "-q", "-m", "baseline"], check=True)
        subprocess.run(["git", "-C", str(work_dir), "checkout", "-q", "-b", branch_name], check=True)

    async def _commit_push_and_open_pr(
        self,
        work_dir: Path,
        branch_name: str,
        finding: Finding,
        *,
        decided_by: str,
        rationale: str,
        patch_summary: str,
        verified_files: set[str],
        scoped_addresses: list[str] | None = None,
        allow_scoped_changes: bool = False,
        allow_create: bool = False,
        approval_meta: dict[str, Any] | None = None,
        operation: tuple | None = None,
    ) -> tuple[dict[str, Any], str, str, dict[str, Any]]:
        base_sha = subprocess.check_output(["git", "-C", str(work_dir), "rev-parse", "HEAD"], text=True).strip()
        if base_sha != finding.commit_sha:
            raise RuntimeError("Base revision moved before commit. Sync a fresh scan.")

        meta = approval_meta or {}
        task_kind = meta.get("task_kind")
        discovered_addrs: set[str] = set()
        # A dedicated task is held to its approved address; blocks the agent added elsewhere stay outside the scope.
        if not task_kind and (allow_create or meta.get("allowed_imports") or meta.get("approved_creates")):
            discovered_addrs = self._extract_added_tf_addresses(work_dir, verified_files)

        clean_scope = sorted(set(scoped_addresses or []) | discovered_addrs)
        subprocess.run(["git", "-C", str(work_dir), "config", "user.email", "ballast-bot@users.noreply.github.com"], check=True)
        subprocess.run(["git", "-C", str(work_dir), "config", "user.name", "Ballast Drift Bot"], check=True)
        # Stage strictly the validated regular files (never git add -A)
        subprocess.run(["git", "-C", str(work_dir), "add", "--", *sorted(verified_files)], check=True)
        msg = f"fix(drift): reconcile {finding.address} ({finding.id})"
        subprocess.run(["git", "-C", str(work_dir), "commit", "-m", msg], check=True, capture_output=True, text=True)
        commit_head_sha = subprocess.check_output(["git", "-C", str(work_dir), "rev-parse", "HEAD"], text=True).strip()

        approval_record = {
            "version": "1.0",
            "repo": finding.repo.strip().lower(),
            "branch": branch_name,
            "base_sha": base_sha,
            "head_sha": commit_head_sha,
            "root_dir": finding.root_dir,
            "account_id": finding.account_id,
            "region": finding.region,
            "finding_id": finding.id,
            "expected_fingerprint": finding.fingerprint,
            "expected_drift_hash": finding.drift_hash,
            "decision_version": meta.get("decision_version"),
            "decided_by": decided_by,
            "approved_addresses": clean_scope,
            "scoped_custom_addresses": meta.get("scoped_custom_addresses") or [],
            "allowed_imports": meta.get("allowed_imports") or [],
            "approved_creates": meta.get("approved_creates") or [],
            "approved_replaces": meta.get("approved_replaces") or [],
            "expected_values": meta.get("expected_values") or [],
            "allow_scoped_changes": bool(allow_scoped_changes),
            "allow_create": bool(allow_create),
            "created_at": _utcnow().isoformat(),
        }
        if task_kind:
            approval_record["task_kind"] = task_kind
        if "approved_adoptions" in meta:
            approval_record.update(
                approved_adoptions=meta["approved_adoptions"],
                workspace=(getattr(finding, "workspace", None) or "default").strip() or "default",
                state_lineage=finding.state_lineage,
                state_serial=finding.state_serial,
            )
        if meta.get("repository_decisions"):
            approval_record["repository_decisions"] = meta["repository_decisions"]
        if meta.get("removed_imports"):
            approval_record["removed_imports"] = meta["removed_imports"]
        if self.settings.operation_table and task_kind != TASK_ADOPT_CLEANUP:  # a cleanup PR has no operation journal entry
            approval_record["operation_table"] = self.settings.operation_table
        verified_target = self._verified_target_for(finding)
        if finding.target_id and not verified_target:
            raise HTTPException(409, REVIEW_CHANGED)
        if verified_target and verified_target.get("runner", "central") == "central":
            approval_record["reviewed_identity"] = self.reviewed_identity(finding, verified_target)
            radius, target_key, resolve_error = await run_in_threadpool(
                blast.resolve_for_publication, work_dir, base_sha, commit_head_sha,
                self._target_payload(verified_target), self._consumer_candidates(finding.repo),
            )
            if not target_key:
                raise HTTPException(409, REVIEW_CHANGED)
            approvals = {target["id"]: target.get("reviewed_scan_identity")
                         for target in self.store.list_verified_targets()}
            try:
                approval_record = blast.approval_v2(approval_record, radius, target_key, resolve_error, approvals)
            except ValueError as exc:
                raise HTTPException(409, REVIEW_CHANGED) from exc
        if operation:
            key, op = operation
            approval_record.update(operation_key=key, operation_id=op["id"], operation_revision=op["revision"])
            self._check_patch_revision(finding, key, op)
            bundle_path = work_dir.parent / "publication.bundle"
            subprocess.run(["git", "-C", str(work_dir), "bundle", "create", str(bundle_path), f"{base_sha}..HEAD"],
                           check=True, capture_output=True)
            bundle_key = await run_in_threadpool(self.operations.put_artifact, bundle_path.read_bytes(), op["id"])
            publication = {"approval": approval_record, "bundle": bundle_key, "summary": patch_summary,
                           "rationale": rationale, "branch": branch_name}
            publication_key = await run_in_threadpool(self.operations.put_artifact, json.dumps(publication).encode(), op["id"])
            self.operations.save(key, op, phase="publishing", publication=publication_key,
                                 head_sha=commit_head_sha, base_sha=base_sha)
            return await self._recover_publication(finding, key, op, work_dir=work_dir)
        await run_in_threadpool(
            self._write_s3_approval_record,
            finding.repo,
            branch_name,
            commit_head_sha,
            base_sha,
            approval_record,
        )

        gh = self._gh_for_finding(finding)
        self._run_authenticated_git(
            ["git", "-C", str(work_dir), "push", "-u", "origin", branch_name], "push", gh.token,
        )

        imp_ids = [str(i.get("import_id")) for i in approval_record["allowed_imports"] if i.get("import_id")]
        scope_summary = ", ".join(clean_scope) if clean_scope else "workspace-wide"
        body = (
            f"## Drift Reconciliation PR\n\n"
            f"- **Finding:** `{finding.id}`\n"
            f"- **Resource:** `{finding.address}` (`{finding.resource_id or 'n/a'}`)\n"
            f"- **Approved Evidence Fingerprint:** `{finding.fingerprint}`\n"
            f"- **Decision Version:** `{approval_record.get('decision_version') or 'legacy'}`\n"
            f"- **Base / Head Revision:** `{base_sha[:8]}` → `{commit_head_sha[:8]}`\n"
            f"- **Approved Scope:** `{scope_summary}`\n"
            + (f"- **Approved Import IDs:** `{', '.join(imp_ids)}`\n" if imp_ids else "")
            + f"- **Engineer Rationale:** {rationale or '_none provided_'}\n\n"
            f"### Patch Summary\n{patch_summary}\n\n"
            f"> `pr-plan.yml` validates this PR against trusted `origin` policy and the immutable approval record.\n"
        )
        pr = await gh.open_pull_request(
            title=self._pr_title(finding, approval_record),
            body=body,
            head=branch_name,
        )
        await self._dispatch_central_pr_plan(finding, pr["number"], commit_head_sha, base_sha, branch_name)
        return pr, base_sha, commit_head_sha, approval_record

    @staticmethod
    def _pr_title(finding: Finding, record: dict[str, Any]) -> str:
        finding_id = record.get("finding_id") or finding.id
        if record.get("task_kind") == TASK_ADOPT and (record.get("allowed_imports") or [{}])[0].get("address"):
            return f"Adopt {record['allowed_imports'][0]['address']} into Terraform ({finding_id})"
        if record.get("task_kind") == TASK_CODIFY_STATE:
            return f"Declare {finding.address} in Terraform ({finding_id})"
        if record.get("task_kind") == TASK_ADOPT_CLEANUP and (record.get("removed_imports") or [{}])[0].get("address"):
            return f"Remove the import block for {record['removed_imports'][0]['address']} ({finding_id})"
        return f"Reconcile drift on {finding.address} ({finding_id})"

    async def _dispatch_central_pr_plan(
        self, finding: Finding, pr_number: int, head_sha: str, base_sha: str, branch: str
    ) -> None:
        target = self._verified_target_for(finding)
        if not target or target.get("runner") != "central":
            return
        await self._repo_workflow_client(target).dispatch_workflow(
            "ballast-pr-check.yml",
            inputs=self._pr_plan_inputs(finding, target, pr_number, head_sha, base_sha, branch),
        )

    async def _recover_publication(self, finding, key, op, *, work_dir=None):
        publication = json.loads(await run_in_threadpool(self.operations.get_artifact, op["publication"]))
        record, branch = publication["approval"], publication["branch"]
        base, head = record["base_sha"], record["head_sha"]
        gh = self._gh_for_finding(finding)
        self._check_patch_revision(finding, key, op)
        existing = await gh.find_branch_pull_request(branch)
        if existing:
            self.operations.save(key, op, receipt={"number": existing["number"], "url": existing["html_url"], "head": head})
            if existing.get("state") == "closed":
                closed_status, closed_error = classify_closed_pr(existing, record)
                closed_rem = Remediation.model_validate(self.operations.remediation(op))
                closed_rem.finding_id = finding.id
                closed_rem.pr_number, closed_rem.pr_url, closed_rem.status = existing["number"], existing["html_url"], closed_status
                closed_rem.error = closed_error
                if closed_status == "unexpected_merge":
                    # Keep the operation open with its evidence. Only a person can reconcile a merge at other revisions.
                    self.operations.save(key, op, phase="publication_review_required", error=closed_error,
                                         remediation=closed_rem.model_dump(mode="json"))
                    self.store.restore_remediation_projection(closed_rem)
                    self.store.record_audit(finding.id, "unexpected_merge", closed_error or UNEXPECTED_MERGE,
                                            details={"pr_number": existing["number"], "operation_id": op["id"],
                                                     "head_sha": (existing.get("head") or {}).get("sha"),
                                                     "base_sha": (existing.get("base") or {}).get("sha"),
                                                     "approved_head_sha": head, "approved_base_sha": base})
                    raise HTTPException(409, UNEXPECTED_MERGE)
                self.operations.save(key, op, phase=closed_status, remediation=closed_rem.model_dump(mode="json"))
                self.store.restore_remediation_projection(closed_rem)
                raise HTTPException(409, "The operation's PR was closed. A new decision requires a new request_id.")
            self._validate_recovered_pr(existing, record, gh)
            await self._dispatch_central_pr_plan(finding, existing["number"], head, base, branch)
            return existing, base, head, record
        self._check_patch_revision(finding, key, op)
        # Retry the exact immutable payload, including its original created_at.
        await run_in_threadpool(self._write_s3_approval_record, finding.repo, branch, head, base, record)
        self._check_patch_revision(finding, key, op)
        if work_dir is None:
            with tempfile.TemporaryDirectory(prefix="ballast-publication-") as tmp:
                work = Path(tmp) / "repo"
                subprocess.run(["git", "init", "-q", str(work)], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(work), "remote", "add", "origin", f"https://github.com/{gh.repo}.git"],
                               check=True, capture_output=True)
                await run_in_threadpool(self._run_authenticated_git,
                    ["git", "-C", str(work), "fetch", "--no-tags", "origin", base], "fetch", gh.token)
                bundle = Path(tmp) / "publication.bundle"
                bundle.write_bytes(await run_in_threadpool(self.operations.get_artifact, publication["bundle"]))
                subprocess.run(["git", "-C", str(work), "fetch", str(bundle), head], check=True, capture_output=True)
                await self._push_publication(finding, key, op, work, head, branch, gh)
        else:
            await self._push_publication(finding, key, op, work_dir, head, branch, gh)
        self._check_patch_revision(finding, key, op)
        try:
            pr = await gh.open_pull_request(
                title=self._pr_title(finding, record), head=branch,
                body=(f"## Drift Reconciliation PR\n\n- **Finding:** `{record['finding_id']}`\n"
                      f"- **Decision Version:** `{record.get('decision_version') or 'legacy'}`\n"
                      f"- **Base / Head Revision:** `{base[:8]}` → `{head[:8]}`\n"
                      f"- **Approved Evidence Fingerprint:** `{record['expected_fingerprint']}`\n"
                      f"- **Operation:** `{op['id']}`\n- **Engineer Rationale:** {publication['rationale'] or '_none provided_'}\n\n"
                      f"### Patch Summary\n{publication['summary']}\n\n"
                      "> `pr-plan.yml` validates trusted policy and the immutable approval record."))
        except Exception:
            # GitHub can create a PR and lose its response. Reconcile before retrying.
            pr = await gh.find_branch_pull_request(branch)
            if not pr:
                raise
        self.operations.save(key, op, receipt={"number": pr["number"], "url": pr["html_url"], "head": head})
        self._validate_recovered_pr(pr, record, gh, require_metadata=False)
        await self._dispatch_central_pr_plan(finding, pr["number"], head, base, branch)
        return pr, base, head, record

    @staticmethod
    def _validate_recovered_pr(pr, record, gh, *, require_metadata=True):
        # Creation responses and recovery lookups must identify the same reviewed proposal.
        if pr.get("state", "open") != "open":
            raise HTTPException(409, "The operation's PR was closed. Review it before starting a new proposal.")
        for side, sha in (("head", record["head_sha"]), ("base", record["base_sha"])):
            metadata = pr.get(side)
            if require_metadata and not metadata:
                raise HTTPException(409, "The recovered PR metadata is incomplete. Review it manually.")
            if metadata and (metadata.get("sha") != sha or
                    (metadata.get("repo") or {}).get("full_name", "").lower() != gh.repo.lower()):
                raise HTTPException(409, "The recovered PR revision differs from the approval. Review it manually.")

    async def _push_publication(self, finding, key, op, work, head, branch, gh):
        self._check_patch_revision(finding, key, op)
        # Only create a missing branch. On a retry accept exactly our persisted commit;
        # never fast-forward or overwrite an engineer's later changes.
        remote = await gh.get_branch_head(branch)
        if remote == head:
            return
        if remote:
            raise HTTPException(409, "The publication branch changed. Review the existing branch.")
        await run_in_threadpool(self._run_authenticated_git,
            ["git", "-C", str(work), "push", f"--force-with-lease=refs/heads/{branch}:", "origin",
             f"{head}:refs/heads/{branch}"], "push", gh.token)

    async def get_remediation_pr_status(self, remediation_id: str) -> dict[str, Any]:
        """Inspect live PR head/base SHAs and changed files, and whether the policy gate ran for them."""
        rem = self.store.get_remediation(remediation_id)
        if not rem or rem.direction not in ("update_terraform", "update_iac") or not rem.pr_number:
            raise HTTPException(status_code=404, detail="Pull Request remediation not found.")
        finding = self.store.get_finding(rem.finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found.")

        gh = self._gh_for_finding(finding)
        pr = await gh.get_pull_request(rem.pr_number)
        files = await gh.get_pull_request_files(rem.pr_number)
        head_obj = pr.get("head") or {}
        base_obj = pr.get("base") or {}
        head_sha = str(head_obj.get("sha") or "")
        base_sha = str(base_obj.get("sha") or "")
        return {
            "remediation_id": rem.id,
            "pr_number": rem.pr_number,
            "pr_url": rem.pr_url or pr.get("html_url"),
            "state": pr.get("state") or "unknown",
            "branch": str(head_obj.get("ref") or rem.branch_name or ""),
            "head_sha": head_sha,
            "base_sha": base_sha,
            "approved_head_sha": rem.head_sha,
            "approved_base_sha": rem.base_sha,
            "needs_gate_rerun": bool(
                head_sha and base_sha and (
                    rem.error == STALE_BASE or head_sha != (rem.head_sha or "") or base_sha != (rem.base_sha or "")
                )
            ),
            "changed_files": [
                {
                    "filename": str(f.get("filename") or ""),
                    "status": str(f.get("status") or ""),
                    "additions": int(f.get("additions") or 0),
                    "deletions": int(f.get("deletions") or 0),
                }
                for f in files
            ],
        }

    async def revise_pr(
        self, remediation_id: str, feedback: str, expected_head_sha: str, expected_base_sha: str,
        expected_fingerprint: str, decided_by: str,
    ) -> dict[str, Any]:
        """Prepare another commit on the reviewed branch, then re-run the policy gate for the new head."""
        rem = self.store.get_remediation(remediation_id)
        if not rem or rem.direction not in ("update_terraform", "update_iac") or not rem.pr_number:
            raise HTTPException(404, "Patch PR not found.")
        finding = self.store.get_finding(rem.finding_id)
        if not finding or finding.status == "resolved" or rem.status != "pr_open":
            raise HTTPException(409, "Select an open remediation on an unresolved finding.")
        self._assert_fresh_fingerprint(finding, expected_fingerprint)
        repo = finding.repo.strip().lower()
        record = json.loads(rem.approval_record_json or "{}")
        original_finding_id = record.get("finding_id")
        branch = f"ballast/drift-fix-{original_finding_id}-{rem.id}"
        if record.get("operation_id"):
            if (record["operation_id"] != rem.id or record.get("operation_key") != scope(finding)
                    or record.get("account_id") != finding.account_id or record.get("region") != finding.region):
                raise HTTPException(409, "The coordinated approval belongs to a different resource scope.")
        elif original_finding_id != finding.id:
            raise HTTPException(409, "The original approval belongs to a different finding.")
        if (not self.settings.github_configured or branch != rem.branch_name or
                any(record.get(key) != value for key, value in {
                    "repo": repo, "branch": branch, "finding_id": original_finding_id,
                    "expected_fingerprint": finding.fingerprint, "expected_drift_hash": finding.drift_hash,
                    "root_dir": finding.root_dir, "head_sha": rem.head_sha, "base_sha": expected_base_sha,
                }.items()) or rem.bound_fingerprint != finding.fingerprint or
                not any(record.get(k) for k in ("approved_adoptions", "allowed_imports", "expected_values", "approved_creates", "approved_replaces", "task_kind"))):
            raise HTTPException(409, "The original approval no longer matches this target. Review the finding again.")
        if not feedback.strip():
            raise HTTPException(422, "Enter feedback for the coding agent.")
        gh = self._gh_for_finding(finding)

        async def check_revision():
            pr = await gh.get_pull_request(rem.pr_number)
            head, base = pr.get("head") or {}, pr.get("base") or {}
            if (pr.get("state") != "open" or head.get("ref") != branch or base.get("ref") != gh.default_branch
                    or any((side.get("repo") or {}).get("full_name", "").lower() != repo for side in (head, base))
                    or head.get("sha") != expected_head_sha or base.get("sha") != expected_base_sha):
                raise HTTPException(409, "The PR changed or closed. Review its current revision before retrying.")

        await check_revision()
        previous_feedback: list[str] = []
        original_prompt = ""
        for event in self.store.list_audit(finding.id):
            details = json.loads(event.details_json or "{}")
            if details.get("remediation_id") != rem.id:
                continue
            if event.event_type in ("update_terraform_started", "update_iac_started"):
                original_prompt = str(details.get("engineer_prompt") or "")[:8000]
            if event.event_type == "patch_revision_requested" and len(previous_feedback) < 5:
                previous_feedback.append(event.summary[:2000])
        _, existing_operation = self.operations.read(scope(finding))
        durable = existing_operation.get("operation") or {}
        if durable.get("id") == rem.id:
            if not original_prompt and durable.get("request_context"):
                context = json.loads(self.operations.get_artifact(durable["request_context"]))
                original_prompt = "\n".join(str(context.get(name) or "") for name in ("engineer_prompt", "extra_instructions"))
            if not previous_feedback:
                previous_feedback = list(reversed(durable.get("feedback", [])))
        # Keep the evidence schema intact in storage; give the model only explicit live targets.
        prompt_record = {key: value for key, value in record.items() if key != "approved_adoptions"}
        instructions = ("Revise the current PR implementation within the original approval below. "
                        "Keep its approved paths, values, resource scope and restrictions. "
                        "If feedback requires a new outcome, explain it without editing.\n"
                        + json.dumps(prompt_record) + "\nOriginal engineer prompt:\n" + original_prompt
                        + "\nRecent engineer feedback in order:\n" + json.dumps(previous_feedback[::-1])
                        + "\nEngineer feedback:\n" + feedback.strip())
        model, region = self.settings.resolve_patcher_model(self.store.get_model_preferences().patcher)
        settings = self.settings.model_copy(update={"patcher_model_id": model, "patcher_bedrock_region": region})
        self.store.record_audit(finding.id, "patch_revision_requested", feedback.strip(), actor=decided_by,
                                details={"remediation_id": rem.id, "reviewed_head": expected_head_sha})
        revision_key, revision_operation = self.operations.acquire_revision(finding, rem.id)
        heartbeat = asyncio.create_task(self._operation_heartbeat(revision_key, revision_operation)) if revision_operation else None
        with tempfile.TemporaryDirectory(prefix="ballast-revise-") as tmp:
            work = Path(tmp) / "repo"
            git = ["git", "-C", str(work)]
            try:
                await run_in_threadpool(self._run_authenticated_git,
                    ["git", "clone", "--depth", "1", "--branch", branch, f"https://github.com/{repo}.git", str(work)],
                    "clone", gh.token)
                if subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != expected_head_sha:
                    raise HTTPException(409, "PR branch moved before checkout. Reload the diff.")
                _resolve_tf_dir(
                    work, finding.root_dir, strict=True, allow_any_relative=bool(self._verified_target_for(finding))
                )
                patch_finding = finding.model_copy(update={"changes_json": "[]"})
                trace = self.store.save_model_trace(ModelTrace(
                    finding_id=finding.id, finding_address=finding.address, kind="patcher", status="running",
                    engine=PATCHER_ENGINE, model_id=model, bedrock_region=region, system_prompt=PATCHER_SYSTEM_PROMPT,
                    user_prompt=build_patch_prompt(
                        patch_finding, instructions, approved_adoptions=record.get("approved_adoptions"),
                    ),
                ))
                try:
                    patch = await patch_terraform_workspace(repo_dir=work, finding=patch_finding,
                                                           settings=settings, extra_instructions=instructions,
                                                           approved_adoptions=record.get("approved_adoptions"))
                    trace.reply_text = patch.summary + "\n\n" + patch.diff
                    trace.events_json = json.dumps(patch.trace_events, default=str)
                    trace.status = "completed" if patch.modified_files and patch.diff.strip() else "failed"
                    if trace.status == "failed":
                        trace.error = "The agent produced no revision."
                except Exception as exc:
                    trace.status = "failed"
                    trace.error = str(exc)
                    raise
                finally:
                    trace.completed_at = _utcnow()
                    self.store.save_model_trace(trace)
                if not patch.modified_files or not patch.diff.strip():
                    raise HTTPException(422, patch.summary or "The agent produced no revision.")
                files, _ = self._validate_and_scan_patch_files(work, finding.root_dir,
                                                               protect_adoption=bool(record.get("approved_adoptions")))
                subprocess.run([*git, "add", "--", *sorted(files)], check=True, capture_output=True)
                subprocess.run([*git, "-c", "user.name=Ballast Drift Bot", "-c", "user.email=ballast-bot@users.noreply.github.com",
                                "commit", "-m", f"Revise drift patch for {finding.address}"], check=True, capture_output=True)
                new_head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
                await check_revision()
                latest = self.store.get_finding(finding.id)
                if not latest or latest.status == "resolved" or latest.fingerprint != expected_fingerprint:
                    raise HTTPException(409, "Finding changed while preparing this revision.")
                if revision_operation:
                    self._check_patch_revision(finding, revision_key, revision_operation)
                await run_in_threadpool(self._run_authenticated_git,
                    [*git, "push", f"--force-with-lease=refs/heads/{branch}:{expected_head_sha}", "origin",
                     f"HEAD:refs/heads/{branch}"], "push", gh.token)
                if revision_operation:
                    self._check_patch_revision(finding, revision_key, revision_operation)
                    self.operations.save(revision_key, revision_operation, phase="pr_open", head_sha=new_head,
                        feedback=([*revision_operation.get("feedback", []), feedback.strip()[:2000]])[-5:])
            except HTTPException:
                if revision_operation:
                    # Ambiguous revision publication keeps the resource held for manual reconciliation.
                    with suppress(HTTPException):
                        self.operations.save(revision_key, revision_operation, phase="revision_review_required")
                raise
            except (RuntimeError, subprocess.CalledProcessError) as exc:
                if revision_operation:
                    with suppress(HTTPException):
                        self.operations.save(revision_key, revision_operation, phase="revision_review_required")
                raise HTTPException(502, f"Could not publish PR revision: {exc}") from exc
            except BaseException:
                if revision_operation and revision_operation.get("phase") == "revising":
                    with suppress(HTTPException):
                        self.operations.save(revision_key, revision_operation, phase="revision_review_required")
                raise
            finally:
                if heartbeat:
                    heartbeat.cancel()
                    with suppress(asyncio.CancelledError):
                        await heartbeat

        self.store.record_audit(finding.id, "patch_revision_published", patch.summary, actor=decided_by,
                                details={"remediation_id": rem.id, "previous_head": expected_head_sha,
                                         "head_sha": new_head, "files": sorted(files)})
        # The engineer asked for this revision, and the PR review in GitHub is the next human step. The gate re-runs
        # against the new head by itself: there is no separate approval click.
        try:
            rerun = await self.rerun_pr_gate(rem.id, decided_by)
            message = f"New commit pushed to the same PR. {rerun['message']}"
        except HTTPException as exc:
            # The revision itself is published. A failed gate re-run must not hold the PR: the new head has no gate
            # status yet, so branch protection blocks the merge until the engineer re-runs the gate.
            if revision_operation:
                with suppress(HTTPException):
                    held_key, held = self.operations.acquire_revision(finding, rem.id, review=True)
                    if held:
                        self.operations.save(held_key, held, phase="pr_open")
            message = ("New commit pushed to the same PR, but the policy gate could not be re-run: "
                       f"{exc.detail} Use Re-run policy gate to retry.")
        return {"finding": latest, "head_sha": new_head, "message": message}

    async def rerun_pr_gate(self, remediation_id: str, decided_by: str) -> dict[str, Any]:
        """Bind a new immutable S3 approval record to the live open head/base and run the policy gate again.

        This is not an approval. The record still carries only what the engineer selected when the PR was
        opened. The gate checks the live head against it, and the engineer reviews the PR in GitHub.
        """
        rem = self.store.get_remediation(remediation_id)
        if not rem or rem.direction not in ("update_terraform", "update_iac") or not rem.pr_number:
            raise HTTPException(status_code=404, detail="Pull Request remediation not found.")
        finding = self.store.get_finding(rem.finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found.")

        self._assert_fresh_fingerprint(finding, rem.bound_fingerprint)
        if finding.status == "resolved" or (rem.status != "pr_open" and rem.error != STALE_BASE):
            raise HTTPException(409, "Re-running the gate requires an open remediation and unresolved finding.")

        gh = self._gh_for_finding(finding)
        pr = await gh.get_pull_request(rem.pr_number)
        if pr.get("state") != "open":
            raise HTTPException(status_code=409, detail=f"PR #{rem.pr_number} is {pr.get('state')}, not open.")
        head_obj = pr.get("head") or {}
        base_obj = pr.get("base") or {}
        head_repo = ((head_obj.get("repo") or {}).get("full_name") or "").strip().lower()
        if head_repo and head_repo != finding.repo.strip().lower():
            raise HTTPException(status_code=409, detail="Cross-fork PRs cannot be gated for drift reconciliation.")

        head_sha = str(head_obj.get("sha") or "").strip()
        base_sha = str(base_obj.get("sha") or "").strip()
        branch = str(head_obj.get("ref") or rem.branch_name or "").strip()
        if not head_sha or not base_sha or not branch:
            raise HTTPException(status_code=502, detail="GitHub PR response missing head/base commit metadata.")

        base_record: dict[str, Any] = {}
        if rem.approval_record_json:
            try:
                base_record = json.loads(rem.approval_record_json)
            except json.JSONDecodeError:
                base_record = {}
        base_record.pop("_consumer_approvals", None)  # written by earlier releases
        target_obj = self._verified_target_for(finding)
        if finding.target_id and not target_obj:
            raise HTTPException(409, REVIEW_CHANGED)
        if base_record.get("reviewed_identity") or (target_obj and target_obj.get("runner", "central") == "central"):
            if not target_obj or base_record.get("reviewed_identity") != self.reviewed_identity(finding, target_obj):
                raise HTTPException(409, REVIEW_CHANGED)
        if not base_record.get("reviewed_identity") and not any(base_record.get(key) for key in (
            "approved_adoptions", "allowed_imports", "approved_creates", "approved_replaces",
            "expected_values", "allow_create", "task_kind",
        )):
            raise HTTPException(
                status_code=409,
                detail="This PR has no attribute-level or dedicated approval. Review the finding and open a new PR.",
            )

        new_record = {
            **base_record,
            "version": "1.0",
            "repo": finding.repo.strip().lower(),
            "branch": branch,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "root_dir": base_record.get("root_dir") or finding.root_dir,
            "account_id": base_record.get("account_id") or finding.account_id,
            "region": base_record.get("region") or finding.region,
            "finding_id": base_record.get("finding_id") or finding.id,
            "expected_fingerprint": base_record.get("expected_fingerprint") or finding.fingerprint,
            "expected_drift_hash": base_record.get("expected_drift_hash") or finding.drift_hash,
            "decision_version": rem.decision_version or base_record.get("decision_version"),
            "approved_addresses": base_record.get("approved_addresses") or [finding.address],
            "scoped_custom_addresses": base_record.get("scoped_custom_addresses") or [],
            "allowed_imports": base_record.get("allowed_imports") or [],
            "approved_creates": base_record.get("approved_creates") or [],
            "approved_replaces": base_record.get("approved_replaces") or [],
            "expected_values": base_record.get("expected_values") or [],
            "allow_scoped_changes": bool(base_record.get("allow_scoped_changes", False)),
            "allow_create": bool(base_record.get("allow_create", False)),
            "gate_rerun_by": decided_by,
            "gate_rerun_at": _utcnow().isoformat(),
        }
        async with self._approval_owner(finding, rem) as (approval_key, approval_op):
            if approval_op:
                self._check_patch_revision(finding, approval_key, approval_op)
                prior_key = approval_op.get("reapproval")
                if prior_key:
                    prior = json.loads(self.operations.get_artifact(prior_key))
                    if prior.get("head_sha") == head_sha and prior.get("base_sha") == base_sha:
                        new_record = prior
                new_record.update(operation_key=approval_key, operation_id=approval_op["id"],
                                  operation_revision=approval_op["revision"])
                record_key = self.operations.put_artifact(json.dumps(new_record).encode(), approval_op["id"])
                self.operations.save(approval_key, approval_op, reapproval=record_key)
            await run_in_threadpool(
                self._write_s3_approval_record,
                finding.repo,
                branch,
                head_sha,
                base_sha,
                new_record,
            )

            rem.head_sha = head_sha
            rem.base_sha = base_sha
            rem.approval_record_json = json.dumps(new_record, default=str)
            if rem.error == STALE_BASE:
                rem.status, rem.error = "pr_open", None
            rem = self.store.save_remediation(rem)
            if approval_op:
                self._check_patch_revision(finding, approval_key, approval_op)
                self.operations.save(approval_key, approval_op, phase="pr_open", head_sha=head_sha, base_sha=base_sha,
                                     remediation=rem.model_dump(mode="json"))

            target_obj = self._verified_target_for(finding)
            use_central = bool(target_obj and target_obj.get("runner") == "central")
            wf_disp = "ballast-pr-check.yml" if use_central else "pr-plan.yml"
            try:
                if use_central:
                    await self._repo_workflow_client(target_obj).dispatch_workflow(
                        "ballast-pr-check.yml",
                        inputs=self._pr_plan_inputs(finding, target_obj, rem.pr_number, head_sha, base_sha, branch),
                    )
                else:
                    await gh.dispatch_workflow(
                        "pr-plan.yml",
                        inputs={
                            "pr_number": str(rem.pr_number),
                            "head_sha": head_sha,
                            "base_sha": base_sha,
                            "branch": branch,
                        },
                    )
            except (GitHubError, httpx.RequestError) as exc:
                suffix = f" (HTTP {exc.status_code})." if isinstance(exc, GitHubError) and exc.status_code else "."
                raise HTTPException(
                    status_code=502,
                    detail=f"The approval record was saved, but retriggering {wf_disp} failed{suffix}",
                ) from exc

            self.store.record_audit(
                finding.id,
                "pr_gate_rerun",
                f"Re-ran the policy gate for PR #{rem.pr_number} at head={head_sha[:8]} base={base_sha[:8]} ({wf_disp}).",
                actor=decided_by,
                details={"remediation_id": rem.id, "head_sha": head_sha, "base_sha": base_sha},
            )
            return {
                "remediation": rem,
                "finding": self.store.get_finding(finding.id) or finding,
                "message": f"The policy gate is re-running for PR #{rem.pr_number} ({head_sha[:8]}) via {wf_disp}.",
            }

    def _consumer_remediation(self, remediation_id: str) -> tuple[Remediation, Finding]:
        rem = self.store.get_remediation(remediation_id)
        if not rem or rem.direction not in ("update_terraform", "update_iac") or not rem.pr_number:
            raise HTTPException(status_code=404, detail="Pull Request remediation not found.")
        finding = self.store.get_finding(rem.finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return rem, finding

    async def _gate_report(self, rem: Remediation, record: dict[str, Any]) -> dict[str, Any] | None:
        if (not self.settings.github_configured or not rem.head_sha or not rem.base_sha
                or rem.error == STALE_BASE or not blast.is_v2(record)):
            return None
        try:
            return await blast.fetch_gate_report(self._repo_workflow_client(self._verified_target_for(self.store.get_finding(rem.finding_id))), rem.pr_number, rem.head_sha, rem.base_sha)
        except (GitHubError, httpx.RequestError):
            return None

    async def get_remediation_consumers(self, remediation_id: str) -> dict[str, Any]:
        """Environments, accounts and roots this PR changes, with each one's planned change and gate result."""
        rem, _ = self._consumer_remediation(remediation_id)
        record = blast.load_record(rem.approval_record_json)
        report = await self._gate_report(rem, record)
        view = blast.consumer_view(record, report, head_sha=rem.head_sha)
        return {**view, "remediation_id": rem.id, "pr_number": rem.pr_number, "run_url": (report or {}).get("run_url")}

    @staticmethod
    def _validate_and_coerce_inputs(opt: dict[str, Any], raw_inputs: dict[str, Any], item_title: str) -> dict[str, Any]:
        input_specs = opt.get("inputs") or []
        by_name = {inp["name"]: inp for inp in input_specs}
        extra = sorted(set(raw_inputs) - set(by_name))
        if extra:
            raise HTTPException(
                status_code=422,
                detail=f"Unexpected input parameter(s) {', '.join(extra)} for '{item_title}'.",
            )
        coerced: dict[str, Any] = {}
        for name, inp in by_name.items():
            itype = inp.get("input_type", "text")
            required = bool(inp.get("required", False))
            has_key = name in raw_inputs
            val = raw_inputs.get(name)

            if itype == "checkbox":
                if has_key and not isinstance(val, bool):
                    raise HTTPException(status_code=422, detail=f"'{inp['label']}' must be true or false.")
                bval = bool(val) if has_key else False
                if required and bval is not True:
                    raise HTTPException(
                        status_code=422, detail=f"Confirmation '{inp['label']}' is required for '{item_title}'."
                    )
                if has_key:
                    coerced[name] = bval
                continue

            if not has_key or val is None or (isinstance(val, str) and val.strip() == ""):
                if required:
                    raise HTTPException(
                        status_code=422, detail=f"Required input '{inp['label']}' missing for '{item_title}'."
                    )
                if has_key and val is None:
                    coerced[name] = None
                continue

            if itype == "number":
                if isinstance(val, bool):
                    raise HTTPException(status_code=422, detail=f"'{inp['label']}' must be a valid number.")
                if isinstance(val, (int, float)):
                    coerced[name] = val
                elif isinstance(val, str):
                    try:
                        coerced[name] = float(val) if "." in val else int(val)
                    except ValueError as exc:
                        raise HTTPException(
                            status_code=422, detail=f"'{inp['label']}' must be a valid number."
                        ) from exc
                else:
                    raise HTTPException(status_code=422, detail=f"'{inp['label']}' must be a valid number.")
            elif itype == "select":
                choices = [str(c) for c in (inp.get("choices") or [])]
                sval = str(val)
                if choices and sval not in choices:
                    raise HTTPException(
                        status_code=422,
                        detail=f"'{inp['label']}' must be one of: {', '.join(choices)}.",
                    )
                coerced[name] = sval
            elif itype == "json":
                if isinstance(val, str):
                    try:
                        coerced[name] = json.loads(val)
                    except ValueError as exc:
                        raise HTTPException(
                            status_code=422, detail=f"'{inp['label']}' must be valid JSON: {exc}"
                        ) from exc
                else:
                    coerced[name] = val
            else:
                coerced[name] = str(val)
        return coerced

    # ------------------------------------------------------------------
    # Stale evidence never blocks a fix: Ballast refreshes it and continues.
    # ------------------------------------------------------------------

    def _review_error(self, finding: Finding, target: dict[str, Any] | None) -> str:
        """Why the finding's scan can't authorize an operation now. Empty when it can."""
        if not target or target.get("runner", "central") != "central":
            return ""
        try:
            self.reviewed_identity(finding, target)
        except HTTPException:
            return ((target.get("scan_review_error") or {}).get("reason")
                    or "the target settings changed after the last scan")
        return ""

    async def _dispatch_target_scan(self, target: dict[str, Any], finding: Finding, correlation_id: str) -> None:
        await self._start_scan_specs(
            [{
                "repo": target["repo"],
                "root_dir": target["root_dir"],
                "workspace": target.get("workspace") or "default",
                "runner_repo": target["repo"],
                "workflow_file": "ballast-drift.yml",
                "ref": target.get("branch"),
                "inputs": {
                    "target": json.dumps(self._target_payload(target)),
                    "engine": str(target.get("engine") or finding.engine or "terraform"),
                },
                "target_id": target["id"],
            }],
            correlation_id,
            _utcnow().isoformat(),
        )

    def _background(self, coro: Any) -> None:
        tasks = self.__dict__.setdefault("_background_tasks", set())
        task = asyncio.create_task(coro)
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    async def _watch_refresh_scan(self, correlation_id: str, *, interval: float = 10.0, attempts: int = 90) -> None:
        """Drive a refresh scan to completion without the UI polling it; ingestion resumes the decision."""
        for _ in range(attempts):
            await asyncio.sleep(interval)
            try:
                scan = await self.poll_scan_status(correlation_id)
            except Exception:  # noqa: BLE001 - a later scan or UI poll still resumes the decision
                logger.warning("Refresh scan %s polling failed", correlation_id, exc_info=True)
                return
            if scan.get("status") in ("completed", "partial_failure", "failed"):
                return

    async def _queue_for_fresh_scan(
        self, finding: Finding, req: ExecuteDecisionSurfaceRequest, authorized_by: str | None,
    ) -> dict[str, Any] | None:
        """Hold the engineer's choice while Ballast re-scans with the target's current settings.

        Only a fix that is already running or waiting for this finding stops a new one.
        """
        target = self._verified_target_for(finding)
        reason = self._review_error(finding, target)
        if not reason or target is None:
            return None
        if finding.pending_decision_json:
            raise HTTPException(409, "A fix for this finding is already waiting for Ballast's refresh scan. It continues automatically.")
        if self.store.has_active_restore(finding.id):
            raise HTTPException(409, "A restore for this finding is already running.")
        correlation_id = f"refresh-{finding.id}-{uuid4().hex[:6]}"
        finding.pending_decision_json = json.dumps({
            "request": req.model_dump(mode="json"), "authorized_by": authorized_by,
            "drift_hash": finding.drift_hash, "correlation_id": correlation_id,
            "created_at": _utcnow().isoformat(),
        })
        finding = self.store.save_finding(finding)
        try:
            await self._dispatch_target_scan(target, finding, correlation_id)
        except Exception:
            finding.pending_decision_json = None
            self.store.save_finding(finding)
            raise
        self.store.record_audit(
            finding.id, "decision_waiting_for_scan",
            f"Refreshing evidence before continuing: {reason}.",
            actor=req.decided_by, details={"correlation_id": correlation_id, "reason": reason},
        )
        self._background(self._watch_refresh_scan(correlation_id))
        return {
            "finding": finding,
            "executed_lanes": ["refresh_scan"],
            "split_sequence": False,
            "next_steps": ["Ballast is re-scanning with the current target settings. If the drift is unchanged, "
                           "your choice continues automatically."],
            "submission_error": None,
            "summary": f"Refreshing evidence first ({reason}).",
        }

    def _current_decision_version(self, finding: Finding) -> str:
        fresh_inv = self.latest_fresh_investigation(finding)
        report = None
        if fresh_inv and fresh_inv.report_json and fresh_inv.report_json != "{}":
            try:
                report = json.loads(fresh_inv.report_json)
            except json.JSONDecodeError:
                report = None
        return compile_decision_surface(finding, report)["decisionVersion"]

    async def _resume_pending_decisions(self, target_id: str | None) -> None:
        """After a scan lands, continue choices that were waiting for it."""
        from .repository_decisions import RepositoryDecisions
        await RepositoryDecisions(self).resume(target_id)
        waiting = [f for f in self.store.list_findings()
                   if f.pending_decision_json and (not target_id or f.target_id == target_id)]
        for finding in waiting:
            pending = json.loads(finding.pending_decision_json or "{}")
            finding.pending_decision_json = None
            finding = self.store.save_finding(finding)
            details = {"correlation_id": pending.get("correlation_id")}

            def note(event: str, summary: str) -> None:
                self.store.record_audit(finding.id, event, summary, details=details)

            if finding.status == "resolved":
                note("decision_not_needed", "The refresh scan found no remaining drift. Nothing to fix.")
                continue
            if finding.drift_hash != pending.get("drift_hash"):
                note("decision_needs_review", "The drift changed since the choice was made. Review it and choose again.")
                continue
            reason = self._review_error(finding, self._verified_target_for(finding))
            if reason:
                note("decision_blocked", f"The refresh scan still can't be used as evidence: {reason}.")
                continue
            try:
                req = ExecuteDecisionSurfaceRequest(**{
                    **pending.get("request", {}),
                    "expected_fingerprint": finding.fingerprint,
                    "decision_version": self._current_decision_version(finding),
                })
                await self.execute_decision_plan(finding.id, req, authorized_by=pending.get("authorized_by"))
            except HTTPException as exc:
                note("decision_blocked", f"Couldn't continue the choice: {exc.detail}")
            except Exception as exc:  # noqa: BLE001 - record and keep resuming the others
                logger.warning("Resuming decision for %s failed", finding.id, exc_info=True)
                note("decision_blocked", f"Couldn't continue the choice: {type(exc).__name__}.")
            else:
                note("decision_resumed", "Continued the engineer's choice with the refreshed evidence.")

    async def execute_decision_plan(
        self, finding_id: str, req: ExecuteDecisionSurfaceRequest, *, authorized_by: str | None = None,
        repository_plan: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate engineer choices against the compiled A2UI surface and dispatch bounded lanes."""
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        self._refuse_unmanaged(finding)
        if repository_plan is None:
            active = next((b for b in self.store.list_repository_batches(finding.repo) if b.active_repo), None)
            if active:
                raise HTTPException(409, {"message": "Repository fix already running or waiting", "batch_id": active.id})
        self._assert_fresh_fingerprint(finding, req.expected_fingerprint)

        fresh_inv = self.latest_fresh_investigation(finding)
        latest_report: dict[str, Any] | None = None
        if fresh_inv and fresh_inv.report_json and fresh_inv.report_json != "{}":
            try:
                latest_report = json.loads(fresh_inv.report_json)
            except json.JSONDecodeError:
                latest_report = None

        surface = compile_decision_surface(finding, latest_report)
        if not req.decision_version:
            raise HTTPException(
                status_code=422,
                detail="decision_version is required to bind reconciliation selections to reviewed options.",
            )
        if req.decision_version != surface["decisionVersion"]:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Decision options changed (submitted {req.decision_version}, current {surface['decisionVersion']}). "
                    "Reload the finding to review updated options before submitting."
                ),
            )

        items_by_id = {it["item_id"]: it for it in surface["compiledItems"]}
        if len({sel.item_id for sel in req.selections}) != len(req.selections):
            raise HTTPException(status_code=422, detail="Duplicate decision item selected.")

        pr_items: list[tuple[dict[str, Any], dict[str, Any], SelectedItemDecision, dict[str, Any]]] = []
        restore_items: list[tuple[dict[str, Any], dict[str, Any], SelectedItemDecision, dict[str, Any]]] = []
        defer_items: list[tuple[dict[str, Any], dict[str, Any], SelectedItemDecision, dict[str, Any]]] = []
        manual_items: list[tuple[dict[str, Any], dict[str, Any], SelectedItemDecision, dict[str, Any]]] = []
        selected_kind_by_item: dict[str, str] = {}

        for sel in req.selections:
            item = items_by_id.get(sel.item_id)
            if not item:
                raise HTTPException(status_code=422, detail=f"Unknown decision item: {sel.item_id}")
            opt = next((o for o in item["options"] if o["option_id"] == sel.option_id), None)
            if not opt:
                raise HTTPException(
                    status_code=422, detail=f"Unknown option '{sel.option_id}' for item '{item['title']}'."
                )
            coerced_inputs = self._validate_and_coerce_inputs(opt, sel.inputs, item["title"])
            lane = opt["execution_kind"]
            selected_kind_by_item[item["item_id"]] = lane
            entry = (item, opt, sel, coerced_inputs)
            if lane == "no_action":
                continue
            elif lane == "terraform_pr":
                pr_items.append(entry)
            elif lane == "restore_aws":
                restore_items.append(entry)
            elif lane == "defer":
                defer_items.append(entry)
            else:
                manual_items.append(entry)

        if not (pr_items or restore_items or defer_items or manual_items):
            raise HTTPException(status_code=422, detail="Select at least one non-skip action to execute.")

        if repository_plan is None and (restore_items or pr_items) and self.settings.github_configured:
            queued = await self._queue_for_fresh_scan(finding, req, authorized_by)
            if queued is not None:
                return queued

        atomic_paths = {
            change["path"] for change in json.loads(finding.changes_json or "[]")
            if any(isinstance(json_collection(change.get(key)), (dict, list)) for key in ("before", "after"))
        }
        full_fields = set(req.approved_full_fields)
        if len(full_fields) != len(req.approved_full_fields) or not full_fields <= atomic_paths:
            raise HTTPException(status_code=422, detail="Approve only distinct structured fields from the reviewed drift.")
        # A full collection approval must agree with every displayed decision in that field.
        # Never turn a skipped, restored or customized element into an implicit adoption.
        for field in full_fields:
            peers = [it for it in surface["compiledItems"]
                     if (it.get("terraform_address") or finding.address) == finding.address
                     and it["scope_kind"] != "unmanaged_component"
                     and (it.get("attribute_path") == field
                          or str(it.get("attribute_path") or "").startswith((field + ".", field + "[")))]
            ordinary = {it["item_id"] for it, opt, _, inputs in pr_items
                        if not (inputs or opt.get("creates") or it.get("import_id"))}
            if not peers or any(it["item_id"] not in ordinary for it in peers):
                raise HTTPException(status_code=422, detail=(
                    f"Adopting the full live value of {field} requires Update Terraform for every decision in that field. "
                    "Clear conflicting choices or review the field separately."
                ))

        selected_scopes: dict[str, list[str]] = {}
        for item, _, _, _ in pr_items + restore_items + defer_items + manual_items:
            if item["scope_kind"] == "unmanaged_component":
                continue
            address = item.get("terraform_address") or finding.address
            path = str(item.get("attribute_path") or "").strip()
            previous = selected_scopes.setdefault(address, [])
            for other in previous:
                if address == finding.address and path == other and path in full_fields:
                    continue  # All element decisions explicitly approve this same complete field.
                if (not path or not other or path == other
                        or path.startswith((other + ".", other + "["))
                        or other.startswith((path + ".", path + "["))):
                    raise HTTPException(status_code=422, detail=(
                        f"Overlapping decisions for {address} ({path or 'whole resource'}, "
                        f"{other or 'whole resource'}). Choose one outcome for the overlapping scope."
                    ))
            previous.append(path)

        pr_addrs = {it["terraform_address"] for it, _, _, _ in pr_items if it.get("terraform_address")}
        restore_addrs = {it["terraform_address"] for it, _, _, _ in restore_items if it.get("terraform_address")}
        split_addrs = pr_addrs & restore_addrs

        if restore_items:
            target = self._verified_target_for(finding)
            if target:
                self._require_restore_role(target)

        immediate_restore_items = [t for t in restore_items if t[0].get("terraform_address") not in split_addrs]
        held_restore_items = [t for t in restore_items if t[0].get("terraform_address") in split_addrs]

        # Guard ALL sibling attributes from BOTH compiled UI items and raw finding.changes
        untouched_by_addr: dict[str, list[str]] = {}
        for it in surface["compiledItems"]:
            if it["scope_kind"] == "unmanaged_component":
                continue
            addr = it.get("terraform_address") or finding.address
            lane_for_it = selected_kind_by_item.get(it["item_id"], "no_action")
            if lane_for_it in ("no_action", "defer", "manual_handoff"):
                untouched_by_addr.setdefault(addr, []).append(it["title"])

        covered_whole_addrs = {
            (it.get("terraform_address") or finding.address)
            for it, _, _, _ in restore_items
            if not it.get("attribute_path")
        }
        covered_attr_paths = {
            (it.get("terraform_address") or finding.address, str(it["attribute_path"]))
            for it, _, _, _ in restore_items
            if it.get("attribute_path")
        }
        for ch in json.loads(finding.changes_json or "[]"):
            ch_path = str(ch.get("path") or "").strip()
            if (
                ch_path
                and finding.address in restore_addrs
                and finding.address not in covered_whole_addrs
                and (finding.address, ch_path) not in covered_attr_paths
            ):
                label = f"attribute:{ch_path}"
                if label not in untouched_by_addr.get(finding.address, []):
                    untouched_by_addr.setdefault(finding.address, []).append(label)

        for addr in sorted(restore_addrs - split_addrs):
            if untouched_by_addr.get(addr) and not req.confirm_full_resource_restore:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"Restoring {addr} reverts the entire resource, including unselected/deferred/unmodeled item(s): "
                        f"{', '.join(untouched_by_addr[addr])}. Adopt them in Terraform first or confirm full-resource revert."
                    ),
                )

        executed_lanes: list[str] = []
        next_steps: list[str] = []
        submission_error = None
        summary_parts: list[str] = []

        if repository_plan is not None and pr_items:
            # The patcher has distinct deterministic preparation paths for live-value adoption
            # and dedicated imports/creates/custom values. Keep those preparations separate
            # while collecting both into the repository's one publication workspace.
            ordinary = [entry for entry in pr_items if not (
                entry[3] or entry[1].get("creates") or entry[0].get("import_id")
                or entry[0]["scope_kind"] == "unmanaged_component"
            )]
            dedicated = [entry for entry in pr_items if entry not in ordinary]
            if ordinary and dedicated:
                for group in (ordinary, dedicated):
                    subrequest = req.model_copy(update={
                        "selections": [entry[2] for entry in group],
                        "approved_full_fields": req.approved_full_fields if group is ordinary else [],
                    })
                    await self.execute_decision_plan(finding.id, subrequest, authorized_by=authorized_by,
                                                     repository_plan=repository_plan)
                pr_items = []

        if pr_items:
            inst_lines = [
                "Scoped Engineer Reconciliation Plan (apply ONLY the approved terraform_pr items below):"
            ]
            if req.rationale.strip():
                inst_lines.append(f"- **Engineer Rationale:** {req.rationale.strip()}")
            inst_lines.extend(["", "### Approved Terraform Changes / Imports"])

            allowed_imports: list[dict[str, Any]] = []
            approved_creates: list[dict[str, Any]] = []
            expected_values: list[dict[str, Any]] = []
            custom_scoped_addrs: set[str] = set()
            ordinary_adoptions = 0
            # A state-ahead finding has one outcome: declare the resource so its plan is a no-op.
            codify_state = finding.drift_kind == "state_ahead_of_code"

            for idx, (it, opt, sel, c_inputs) in enumerate(pr_items, 1):
                inst_lines.append(f"{idx}. **{it['title']}** (`scope_kind={it['scope_kind']}`, choice=`{opt['label']}`)")
                if it.get("terraform_address"):
                    inst_lines.append(f"   - Terraform Address: `{it['terraform_address']}`")
                if it.get("attribute_path"):
                    inst_lines.append(f"   - Attribute Path: `{it['attribute_path']}`")
                creates_for_opt = list(opt.get("creates") or [])
                imp_id = str(c_inputs.get("import_id") or "").strip() or it.get("import_id")
                if it["scope_kind"] == "unmanaged_component" and not creates_for_opt:
                    exact_imp = str(imp_id or "").strip()
                    if not exact_imp:
                        raise HTTPException(
                            status_code=422,
                            detail=f"Exact AWS import_id is required to adopt '{it['title']}' into Terraform.",
                        )
                    allowed_imports.append(
                        {
                            "import_id": exact_imp,
                            "resource_type": it.get("aws_resource_type"),
                            "address": it.get("terraform_address"),
                        }
                    )
                    inst_lines.append(
                        f"   - Exact Import ID: `{exact_imp}` ({it.get('aws_resource_type') or 'unknown'})"
                    )
                elif imp_id:
                    exact_imp = str(imp_id).strip()
                    allowed_imports.append(
                        {
                            "import_id": exact_imp,
                            "resource_type": it.get("aws_resource_type"),
                            "address": it.get("terraform_address"),
                        }
                    )
                    inst_lines.append(
                        f"   - Exact Import ID: `{exact_imp}` ({it.get('aws_resource_type') or 'unknown'})"
                    )
                elif it.get("aws_resource_id"):
                    inst_lines.append(
                        f"   - AWS Resource ID: `{it['aws_resource_id']}` ({it.get('aws_resource_type') or 'unknown'})"
                    )
                for cspec in creates_for_opt:
                    approved_creates.append(cspec)
                if it.get("after_preview"):
                    inst_lines.append(f"   - Live AWS Value / Preview: `{it['after_preview']}`")
                if opt.get("patch_guidance"):
                    inst_lines.append(f"   - Patch Guidance: {opt['patch_guidance']}")
                non_import_inputs = {k: v for k, v in c_inputs.items() if k != "import_id"}
                previous_expected_count = len(expected_values)
                if c_inputs:
                    inst_lines.append(f"   - Engineer Parameters: `{json.dumps(c_inputs, default=str)}`")
                    if "desired_value" in c_inputs and it.get("attribute_path"):
                        expected_values.append(
                            {
                                "address": it.get("terraform_address"),
                                "attribute_path": it["attribute_path"],
                                "desired_value": c_inputs["desired_value"],
                                "match_mode": "exact",
                            }
                        )
                    elif "allowed_cidr" in c_inputs and it.get("attribute_path"):
                        expected_values.append(
                            {
                                "address": it.get("terraform_address"),
                                "attribute_path": it["attribute_path"],
                                "desired_value": c_inputs["allowed_cidr"],
                                "match_mode": "contains_cidr",
                            }
                        )
                has_custom_value = len(expected_values) != previous_expected_count
                if (
                    opt["option_id"] in ("customize_value", "narrow_cidr")
                    or (non_import_inputs and not (creates_for_opt or imp_id or it["scope_kind"] == "unmanaged_component"))
                ) and not has_custom_value:
                    raise HTTPException(status_code=422, detail="A custom Terraform change needs a specific attribute and value.")
                if not (creates_for_opt or imp_id or it["scope_kind"] == "unmanaged_component" or has_custom_value
                        or codify_state):
                    ordinary_adoptions += 1
                item_addr = it.get("terraform_address") or finding.address
                if non_import_inputs or opt["option_id"] in ("customize_value", "narrow_cidr"):
                    custom_scoped_addrs.add(item_addr)
                if sel.note.strip():
                    inst_lines.append(f"   - Engineer Note: {sel.note.strip()}")

            excluded = restore_items + defer_items + manual_items
            omitted_no_action = [
                it
                for it in surface["compiledItems"]
                if selected_kind_by_item.get(it["item_id"], "no_action") == "no_action"
            ]
            if excluded or omitted_no_action:
                inst_lines.extend(["", "### Explicitly Excluded (DO NOT adopt into HCL)"])
                for it, opt, sel, _ in excluded:
                    note_txt = f" — note: {sel.note.strip()}" if sel.note.strip() else ""
                    inst_lines.append(
                        f"- `{it['title']}` -> chosen `{opt['label']}` ({opt['execution_kind']}){note_txt}"
                    )
                for it in omitted_no_action:
                    inst_lines.append(f"- `{it['title']}` -> chosen `No Action (Skip)` (leave untouched in HCL)")

            non_pr_addrs = {
                it.get("terraform_address") or finding.address
                for it, _, _, _ in excluded
                if it.get("terraform_address") or it["scope_kind"] != "unmanaged_component"
            } | {
                it.get("terraform_address") or finding.address
                for it in omitted_no_action
                if it.get("terraform_address") or it["scope_kind"] != "unmanaged_component"
            }
            custom_scoped_addrs |= (pr_addrs & non_pr_addrs)
            for it, _, _, _ in pr_items:
                if it["scope_kind"] == "sub_attribute" and (excluded or omitted_no_action):
                    custom_scoped_addrs.add(it.get("terraform_address") or finding.address)
            allow_scoped_changes = bool(custom_scoped_addrs)
            allow_create = bool(approved_creates)
            scoped_addresses = sorted(
                pr_addrs
                | ({finding.address} if any(it["scope_kind"] != "unmanaged_component" for it, _, _, _ in pr_items) else set())
            )
            dedicated_approval = bool(allowed_imports or approved_creates or expected_values or codify_state)
            if dedicated_approval and ordinary_adoptions:
                raise HTTPException(
                    status_code=422,
                    detail="Approve adoption of live values separately from Terraform imports, creates, or custom values.",
                )
            adoption_paths = None
            if not dedicated_approval:
                if pr_addrs != {finding.address}:
                    raise HTTPException(status_code=422, detail="Select drift on the finding's Terraform instance.")
                paths = [it.get("attribute_path") for it, _, _, _ in pr_items]
                if any(
                    (not path or path == field or path.startswith(field + ".") or path.startswith(field + "["))
                    and field not in full_fields
                    for field in atomic_paths for path in paths
                ):
                    raise HTTPException(
                        status_code=422,
                        detail="Review the full structured value and explicitly approve the field before submitting these decisions.",
                    )
                # Bind an element's approval to its complete reviewed field, never its preview.
                paths = [next((field for field in full_fields if path == field or
                               str(path or "").startswith((field + ".", field + "["))), path) for path in paths]
                if all(paths):
                    adoption_paths = sorted(set(paths))
                elif excluded or omitted_no_action or len(paths) != 1:
                    raise HTTPException(status_code=422, detail="Select explicit Terraform attributes when leaving drift outside the PR.")

            update_kwargs = dict(
                finding_id=finding.id,
                decided_by=req.decided_by,
                rationale=req.rationale,
                expected_fingerprint=req.expected_fingerprint,
                extra_instructions="\n".join(inst_lines),
                engineer_prompt=req.engineer_prompt,
                scoped_addresses=scoped_addresses,
                allow_scoped_changes=allow_scoped_changes,
                allow_create=allow_create,
                adoption_paths=adoption_paths,
                request_id=req.request_id,
                approval_meta={
                    "decision_version": surface["decisionVersion"],
                    "approved_full_fields": sorted(full_fields),
                    "scoped_custom_addresses": sorted(custom_scoped_addrs),
                    "allowed_imports": allowed_imports,
                    "approved_creates": approved_creates,
                    "expected_values": expected_values,
                    **({"task_kind": TASK_CODIFY_STATE} if codify_state else {}),
                },
            )
            if repository_plan is not None:
                repository_plan.setdefault("updates", []).append(update_kwargs)
            else:
                await self.decide_update_terraform(**update_kwargs)
            executed_lanes.append("terraform_pr")
            summary_parts.append(f"{len(pr_items)} Terraform PR item(s)")

        if repository_plan is not None:
            repository_plan.setdefault("restores", []).extend(
                {"finding_id": finding.id, "item": it, "selection": sel.model_dump(mode="json")}
                for it, _, sel, _ in restore_items
            )
            repository_plan.setdefault("defers", []).extend(
                {"finding_id": finding.id, "item_id": it["item_id"]}
                for it, _, _, _ in defer_items
            )
            return {"finding": finding, "executed_lanes": executed_lanes}

        if held_restore_items:
            held_labels = ", ".join(it["title"] for it, _, _, _ in held_restore_items)
            msg = (
                f"Step 2 restore held back for {', '.join(sorted(split_addrs))} ({held_labels}): "
                "merge the Step 1 Terraform PR first, sync a fresh drift scan, and run Targeted Restore so "
                "adopted rules/attributes are preserved."
            )
            next_steps.append(msg)
            self.store.record_audit(
                finding.id,
                "split_restore_deferred",
                msg,
                actor=req.decided_by,
                details={
                    "split_addresses": sorted(split_addrs),
                    "held_items": [it["item_id"] for it, _, _, _ in held_restore_items],
                },
            )

        if immediate_restore_items:
            immediate_addrs = sorted(
                {it.get("terraform_address") or finding.address for it, _, _, _ in immediate_restore_items} - split_addrs
            )
            plan = json.loads(finding.redacted_plan_json or "{}")
            plan_non_noop = {
                rc.get("address")
                for rc in plan.get("resource_changes", [])
                if set(rc.get("actions") or ["no-op"]) - {"no-op", "read"} and rc.get("address")
            }
            targeted = bool(plan_non_noop - set(immediate_addrs))
            notes = "; ".join(f"{it['title']}: {sel.note.strip()}" for it, _, sel, _ in immediate_restore_items if sel.note.strip())
            restore_rationale = " | ".join(part for part in (req.rationale.strip(), notes) if part)

            try:
                if self.settings.github_configured:
                    same_ws_targets = [
                        f
                        for f in self.store.list_findings()
                        if f.status != "resolved"
                        and f.address in immediate_addrs
                        and (
                            f.repo,
                            f.root_dir,
                            getattr(f, "workspace", "default") or "default",
                            f.target_id or (f.account_id, f.region),
                            f.state_lineage,
                            f.state_serial,
                            f.commit_sha,
                        )
                        == (
                            finding.repo,
                            finding.root_dir,
                            getattr(finding, "workspace", "default") or "default",
                            finding.target_id or (finding.account_id, finding.region),
                            finding.state_lineage,
                            finding.state_serial,
                            finding.commit_sha,
                        )
                    ]
                    missing = set(immediate_addrs) - {f.address for f in same_ws_targets}
                    if missing:
                        raise HTTPException(
                            status_code=409,
                            detail=(
                                f"No open workspace finding with matching state metadata found for "
                                f"{', '.join(sorted(missing))}. Sync a fresh drift scan first."
                            ),
                        )
                    selections = [RestoreSelection(finding_id=f.id, fingerprint=f.fingerprint) for f in same_ws_targets]
                    await self.restore_workspace(
                selections, restore_rationale, req.decided_by, targeted=targeted, authorized_by=authorized_by,
            )
                else:
                    await self.decide_restore(
                        finding.id,
                        decided_by=req.decided_by,
                        rationale=restore_rationale,
                        expected_fingerprint=req.expected_fingerprint,
                        authorized_by=authorized_by,
                    )
                executed_lanes.append("restore_aws")
                summary_parts.append(
                    f"{len(immediate_restore_items)} {'targeted ' if targeted else ''}AWS restore item(s)"
                )
            except Exception as restore_exc:
                if not executed_lanes:
                    raise
                submission_error = f"Restore request failed: {restore_exc}"

        if defer_items:
            defer_summary = "Deferred items: " + "; ".join(
                f"{it['title']}" + (f" ({sel.note.strip()})" if sel.note.strip() else "")
                for it, _, sel, _ in defer_items
            )
            self.store.save_remediation(
                Remediation(
                    finding_id=finding.id,
                    direction="defer",
                    status="deferred",
                    decided_by=req.decided_by,
                    rationale=req.rationale,
                    bound_fingerprint=finding.fingerprint,
                    bound_drift_hash=finding.drift_hash,
                    decision_version=surface["decisionVersion"],
                    patch_summary=defer_summary,
                )
            )
            self.store.record_audit(
                finding.id,
                "drift_deferred",
                defer_summary,
                actor=req.decided_by,
                details={"item_ids": [it["item_id"] for it, _, _, _ in defer_items], "rationale": req.rationale},
            )
            executed_lanes.append("defer")
            summary_parts.append(f"{len(defer_items)} deferred")

        if manual_items:
            checklist_lines = ["Manual Handoff Items (not auto-executed by platform):"]
            for it, opt, sel, c_inputs in manual_items:
                checklist_lines.append(f"- **{it['title']}**: {opt['label']} — {opt['description']}")
                for step in opt.get("manual_steps") or []:
                    checklist_lines.append(f"  - [ ] {step}")
                if c_inputs:
                    checklist_lines.append(f"  - Inputs: {json.dumps(c_inputs, default=str)}")
                if sel.note.strip():
                    checklist_lines.append(f"  - Note: {sel.note.strip()}")
            checklist_text = "\n".join(checklist_lines)
            self.store.save_remediation(
                Remediation(
                    finding_id=finding.id,
                    direction="manual_handoff",
                    status="manual_required",
                    decided_by=req.decided_by,
                    rationale=req.rationale,
                    bound_fingerprint=finding.fingerprint,
                    bound_drift_hash=finding.drift_hash,
                    decision_version=surface["decisionVersion"],
                    patch_summary=checklist_text,
                )
            )
            self.store.record_audit(
                finding.id,
                "manual_handoff_recorded",
                f"Recorded manual handoff checklist for {len(manual_items)} item(s).",
                actor=req.decided_by,
                details={"item_ids": [it["item_id"] for it, _, _, _ in manual_items]},
            )
            executed_lanes.append("manual_handoff")
            next_steps.append("Complete the recorded Manual Handoff checklist in AWS Console/CLI, then click Verify.")
            summary_parts.append(f"{len(manual_items)} manual handoff")

        refreshed = self.store.get_finding(finding.id) or finding
        if not pr_items and "restore_aws" not in executed_lanes and not self.store.has_active_restore(finding.id):
            if defer_items and not manual_items:
                refreshed.status = "deferred"
            elif manual_items:
                refreshed.status = "remediating"
            refreshed = self.store.save_finding(refreshed)

        return {
            "finding": refreshed,
            "executed_lanes": executed_lanes,
            "split_sequence": bool(held_restore_items),
            "next_steps": next_steps,
            "submission_error": submission_error,
            "summary": "Reconciliation request: " + ", ".join(summary_parts) + ".",
        }

    # ------------------------------------------------------------------
    # 5. Independent Post-Remediation Verification
    # ------------------------------------------------------------------

    async def verify_finding(self, finding_id: str, plan: dict[str, Any] | None = None) -> Finding:
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        if plan is not None:
            if self.settings.github_configured:
                raise HTTPException(status_code=400, detail="Use CI results to verify a live workspace.")
            if not self.settings.demo_mode:
                raise HTTPException(
                    status_code=403,
                    detail="Client-supplied verification plans require BALLAST_DEMO_MODE=true.",
                )

        if plan is None:
            if not self.settings.github_configured:
                detail = (
                    "Provide a verification plan payload in demo mode, or configure GitHub to dispatch drift-check.yml."
                    if self.settings.demo_mode
                    else "Configure GitHub to dispatch drift-check.yml for verification."
                )
                raise HTTPException(status_code=400, detail=detail)
            correlation_id = f"verify-{finding.id}-{uuid4().hex[:6]}"
            if not finding.root_dir.strip():
                raise HTTPException(status_code=409, detail="Sync the finding to establish its Terraform root.")
            target_obj = self._verified_target_for(finding)
            if target_obj and target_obj.get("runner") == "central":
                await self._start_scan_specs(
                    [
                        {
                            "repo": target_obj["repo"],
                            "root_dir": target_obj["root_dir"],
                            "workspace": target_obj.get("workspace") or "default",
                            "runner_repo": target_obj["repo"],
                            "workflow_file": "ballast-drift.yml",
                            "ref": target_obj.get("branch"),
                            "inputs": {
                                "target": json.dumps(self._target_payload(target_obj)),
                                "engine": str(target_obj.get("engine") or finding.engine or "terraform"),
                            },
                            "target_id": target_obj["id"],
                        }
                    ],
                    correlation_id,
                    _utcnow().isoformat(),
                )
                wf_used = "ballast-drift.yml"
            else:
                await self._start_scan(
                    [(finding.repo, finding.root_dir)],
                    self._finding_branch(finding),
                    correlation_id,
                    _utcnow().isoformat(),
                )
                wf_used = "drift-check.yml"
            self.store.record_audit(
                finding.id,
                "verification_dispatched",
                f"Dispatched independent verification {wf_used} (correlation={correlation_id}).",
            )
            return finding

        redacted = (normalize_typed_evidence(plan) if "unit" in plan and "completeness" in plan
                    else normalize_legacy_evidence(plan))
        gate = evaluate(redacted, mode="verify")

        if gate["decision"] == "allow":
            finding.status = "resolved"
            self.store.save_finding(finding)
            for rem in self.store.list_remediations(finding.id):
                if rem.status in ("awaiting_approval", "pr_open", "running"):
                    rem.status = "succeeded"
                    self.store.save_remediation(rem)
            self.store.record_audit(
                finding.id,
                "verification_passed",
                f"Independent verification confirmed 0 drift remaining on {finding.address}. Finding resolved.",
                details={"policy_gate": gate},
            )
        else:
            self.store.record_audit(
                finding.id,
                "verification_failed",
                f"Verification still sees drift or planned changes on {finding.address}.",
                details={"unresolved": verification_unresolved(redacted), "policy_gate": gate},
            )
        return finding
