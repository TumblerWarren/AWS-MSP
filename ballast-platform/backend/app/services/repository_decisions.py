"""Repository-wide engineer decisions, persisted before any lane is dispatched."""
from __future__ import annotations

import json
import base64
import hashlib
import re
import asyncio
import logging
import time
import tempfile
from pathlib import Path
from contextlib import suppress
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from ..models import RepositoryDecisionBatch, RepositoryDecisionRequest, RestoreSelection, Remediation
from .a2ui_compiler import compile_decision_surface
from . import patch_tasks
from ballast_policy.adoption import json_collection


class BatchCancelled(Exception):
    """A concurrent cancel must never be overwritten by an in-flight lane."""


class PublicationBusy(HTTPException):
    """Another worker holds a live lease on this publication. It keeps working; this attempt only waits."""

    def __init__(self):
        super().__init__(409, "Repository publication is already owned by another worker")


class RepositoryDecisions:
    MAX_LANE_ATTEMPTS = 3

    def __init__(self, orchestrator):
        self.o = orchestrator
        self.store = orchestrator.store

    def findings(self, repo):
        # Unmanaged-resource findings have their own endpoint (Adopt or Ignore) and are never part of a batch.
        return sorted((f for f in self.store.list_findings() if f.repo.lower() == repo.lower()
                       and f.drift_kind != "unmanaged_resource" and f.status not in {"resolved", "deferred"}),
                      key=lambda f: (f.target_id or "", f.root_dir, f.workspace, f.address))

    def surface(self, finding):
        inv = self.o.latest_fresh_investigation(finding)
        report = json.loads(inv.report_json) if inv and inv.report_json and inv.report_json != "{}" else None
        return compile_decision_surface(finding, report)

    def restore_reason(self, finding):
        target = self.o._verified_target_for(finding)
        if target:
            try:
                self.o._require_restore_role(target)
            except HTTPException as exc:
                return exc.detail
        return ""

    def view(self, repo):
        rows = [{"finding_id": f.id, "target_id": f.target_id, "root_dir": f.root_dir,
                 "workspace": f.workspace, "address": f.address, "fingerprint": f.fingerprint,
                 "decision_version": self.surface(f)["decisionVersion"],
                 "restore_unavailable_reason": self.restore_reason(f),
                 "items": self.surface(f)["compiledItems"],
                 "structured_fields": [c["path"] for c in json.loads(f.changes_json)
                    if any(isinstance(json_collection(c.get(k)), (dict, list)) for k in ("before", "after"))]} for f in self.findings(repo)]
        undecided = [{"finding_id": row["finding_id"], "item_id": it["item_id"]}
                     for row in rows for it in row["items"]]
        return {"repo": repo.lower(), "findings": rows,
                "summary": {"restore_aws": 0, "terraform_pr": 0, "defer": 0,
                            "undecided": undecided},
                "batches": [self.result(b) for b in self.store.list_repository_batches(repo)]}

    def result(self, batch):
        lanes = json.loads(batch.lanes_json)
        for run in lanes.get("restore_runs", []):
            remediation = self.store.get_remediation(run["remediation_id"])
            if remediation:
                run.update(status=remediation.status, url=remediation.github_run_url)
        # Prepared code stays in persisted orchestration state, not the UI result.
        lanes.pop("pr_groups", None)
        return {"id": batch.id, "repo": batch.repo, "status": batch.status,
                "lanes": lanes, "audit": json.loads(batch.audit_json)}

    def save(self, batch, status=None, **lanes):
        persisted = next((b for b in self.store.list_repository_batches(batch.repo) if b.id == batch.id), None)
        if persisted and persisted.status == "cancelled" and status != "cancelled":
            raise BatchCancelled()
        if status:
            batch.status = status
        state = json.loads(batch.lanes_json)
        state.update(lanes)
        batch.lanes_json = json.dumps(state)
        audit = json.loads(batch.audit_json)
        audit.append({"status": batch.status, "lanes": list(lanes),
                      "at": datetime.now(timezone.utc).isoformat()})
        batch.audit_json = json.dumps(audit)
        if batch.status in {"completed", "needs_decisions", "failed", "cancelled"}:
            batch.active_repo = None
        return self.store.save_repository_batch(batch)

    def cancel(self, repo, batch_id, actor):
        batch = next((b for b in self.store.list_repository_batches(repo) if b.id == batch_id), None)
        if not batch:
            raise HTTPException(404, "Repository batch not found")
        if not batch.active_repo:
            return self.result(batch)
        lanes = json.loads(batch.lanes_json)
        audit = json.loads(batch.audit_json)
        audit.append({"event": "batch_cancelled", "actor": actor,
                      "at": datetime.now(timezone.utc).isoformat(),
                      "started_work": {k: lanes.get(k) for k in ("prs", "pr", "restore_runs", "update_operations")}})
        batch.audit_json = json.dumps(audit)
        self.save(batch, "cancelled", publication_lease=0,
                  message="Batch cancelled. Already-started PRs and GitHub runs are unchanged.")
        return self.result(batch)

    async def lane_error(self, batch, exc):
        if isinstance(exc, BatchCancelled):
            return
        if isinstance(exc, PublicationBusy):
            # A live lease handover, not a failure: the owner finishes or its lease expires and the next tick recovers.
            # Do not show it as an error and do not count it against the bounded retries.
            logging.getLogger(__name__).info("Batch %s: publication is leased by another worker; waiting", batch.id)
            return
        lanes = json.loads(batch.lanes_json)
        attempts = lanes.get("lane_attempts", 0) + 1
        message = str(exc.detail) if isinstance(exc, HTTPException) else str(exc)
        self.save(batch, "waiting_error", lane_attempts=attempts, error=message, publication_lease=0)
        stale = any(s in message.lower() for s in ("sync a fresh", "evidence changed", "stale evidence"))
        if stale:
            data = json.loads(batch.request_json)
            selected = {e["finding_id"] for e in data["request"]["findings"]}
            # Discard prepared patches: fresh evidence must compile a new plan.
            try:
                await self.refresh(batch, [f for f in self.findings(batch.repo) if f.id in selected])
            except Exception as refresh_exc:
                self.save(batch, "failed", error=str(refresh_exc), publication_lease=0)
        elif attempts >= self.MAX_LANE_ATTEMPTS:
            self.save(batch, "failed", message="Repository lane failed after bounded retries")

    async def submit(self, repo, req, actor, authorized_by):
        repo = repo.lower()
        prior = self.store.list_repository_batches(repo)
        for batch in prior:
            if batch.request_id == req.request_id:
                stored = json.loads(batch.request_json)
                if stored.get("request") != req.model_dump(mode="json"):
                    raise HTTPException(409, {"message": "Request ID already used for different decisions", "batch_id": batch.id})
                return self.result(batch)
        active = next((b for b in prior if b.active_repo), None)
        if active:
            raise HTTPException(409, {"message": "A repository fix is already running or waiting", "batch_id": active.id})
        findings = self.findings(repo)
        for f in findings:
            if self.store.has_active_restore(f.id) or f.pending_decision_json or any(
                r.status in {"running", "dispatching", "pr_open", "awaiting_approval"}
                for r in self.store.list_remediations(f.id)
            ):
                raise HTTPException(409, {"message": "A fix is already running or waiting for this finding or state", "finding_id": f.id})
        by_id = {entry.finding_id: entry.decision for entry in req.findings}
        if len(by_id) != len(req.findings) or set(by_id) - {f.id for f in findings}:
            raise HTTPException(422, "Select each open repository finding once")
        undecided = []
        for f in findings:
            selected = {s.item_id: s for s in by_id[f.id].selections} if f.id in by_id else {}
            for item in self.surface(f)["compiledItems"]:
                sel = selected.get(item["item_id"])
                opt = next((o for o in item["options"] if sel and o["option_id"] == sel.option_id), None)
                if opt and opt["execution_kind"] == "restore_aws":
                    target = self.o._verified_target_for(f)
                    if target:
                        self.o._require_restore_role(target)
                if not opt or opt["execution_kind"] not in {"restore_aws", "terraform_pr", "defer"}:
                    undecided.append({"finding_id": f.id, "item_id": item["item_id"]})
        if undecided:
            raise HTTPException(422, {"message": "Decide every open drift item", "undecided": undecided})
        batch = RepositoryDecisionBatch(repo=repo, active_repo=repo, request_id=req.request_id,
            request_json=json.dumps({"request": req.model_dump(mode="json"), "actor": actor, "authorized_by": authorized_by}),
            evidence_json=json.dumps({f.id: f.drift_hash for f in findings}))
        try:
            batch = self.store.save_repository_batch(batch)
        except IntegrityError:
            batches = self.store.list_repository_batches(repo)
            prior = next((b for b in batches if b.request_id == req.request_id), None)
            if prior and json.loads(prior.request_json).get("request") == req.model_dump(mode="json"):
                return self.result(prior)
            active = next((b for b in batches if b.active_repo), prior)
            raise HTTPException(409, {"message": "A repository fix is already running or waiting", "batch_id": active.id}) from None
        self.save(batch, reviewed_changes={f.id: json.loads(f.changes_json) for f in findings})
        stale = [f for f in findings if f.id in by_id and (
            f.fingerprint != by_id[f.id].expected_fingerprint or
            self.surface(f)["decisionVersion"] != by_id[f.id].decision_version or
            self.o._review_error(f, self.o._verified_target_for(f)))]
        try:
            if self.o.settings.github_configured:
                heads = {}
                for finding in findings:
                    target = self.o._verified_target_for(finding)
                    if finding.id not in by_id or not target:
                        continue
                    key = (target["repo"], target.get("branch") or "main")
                    if key not in heads:
                        heads[key] = await self.o._repo_workflow_client(target).get_branch_head(key[1])
                    if heads[key] and heads[key] != finding.commit_sha and finding not in stale:
                        stale.append(finding)
            if stale:
                await self.refresh(batch, stale)
            else:
                await self.dispatch(batch, req, actor, authorized_by)
        except Exception as exc:
            await self.lane_error(batch, exc)
        return self.result(batch)

    async def refresh(self, batch, findings, *, held=False):
        targets = {}
        for f in findings:
            target = self.o._verified_target_for(f)
            if target:
                targets[target["id"]] = (target, f)
        if not targets:
            self.save(batch, "needs_decisions", message="Reload current drift decisions")
            return
        self.save(batch, "refreshing_held" if held else "refreshing", pending_targets=list(targets))
        for target, f in targets.values():
            correlation = f"repo-refresh-{batch.id}-{uuid4().hex[:6]}"
            await self.o._dispatch_target_scan(target, f, correlation)
            self.o._background(self.o._watch_refresh_scan(correlation))

    async def resume(self, target_id):
        repos = {f.repo.lower() for f in self.store.list_findings()}
        for repo in repos:
            for batch in self.store.list_repository_batches(repo):
                if batch.status not in {"refreshing", "refreshing_held"}:
                    continue
                lanes = json.loads(batch.lanes_json)
                pending = lanes.get("pending_targets", [])
                if target_id not in pending:
                    continue
                if any(self.o._review_error(f, self.o._verified_target_for(f))
                       for f in self.findings(repo) if f.target_id == target_id):
                    continue
                pending.remove(target_id)
                self.save(batch, pending_targets=pending)
                if pending:
                    continue
                if batch.status == "refreshing_held":
                    await self.resume_held(batch)
                    continue
                evidence = json.loads(batch.evidence_json)
                current = {f.id: f.drift_hash for f in self.findings(repo)}
                reviewed = lanes.get("reviewed_changes", {})
                def unchanged(fid, value):
                    if evidence.get(fid) == value:
                        return True
                    # A subset of the exact reviewed changes may remain after refresh.
                    f = self.store.get_finding(fid)
                    changes = json.loads(f.changes_json)
                    return bool(changes and fid in reviewed and all(c in reviewed[fid] for c in changes))
                if any(fid not in evidence or not unchanged(fid, value) for fid, value in current.items()):
                    self.save(batch, "needs_decisions", message="New or changed drift needs an engineer decision")
                    continue
                data = json.loads(batch.request_json)
                req = RepositoryDecisionRequest.model_validate(data["request"])
                req.findings = [entry for entry in req.findings if entry.finding_id in current]
                for entry in req.findings:
                    f = self.store.get_finding(entry.finding_id)
                    items = {it["item_id"] for it in self.surface(f)["compiledItems"]}
                    entry.decision.selections = [sel for sel in entry.decision.selections if sel.item_id in items]
                    entry.decision.expected_fingerprint = f.fingerprint
                    entry.decision.decision_version = self.surface(f)["decisionVersion"]
                try:
                    await self.dispatch(batch, req, data["actor"], data["authorized_by"])
                except Exception as exc:
                    await self.lane_error(batch, exc)

    async def dispatch(self, batch, req, actor, authorized_by):
        plan = {}
        # Compile and validate every choice before the first external side effect.
        for entry in req.findings:
            await self.o.execute_decision_plan(entry.finding_id,
                entry.decision.model_copy(update={"decided_by": actor}),
                authorized_by=authorized_by, repository_plan=plan)
        self.save(batch, "running", plan=plan)
        previous = json.loads(batch.lanes_json)
        published = {u["finding_id"] for g in (previous.get("pr_groups") or [])
                     if any(pr.get("group", "repo") == g["group"] for pr in previous.get("prs", []))
                     for u in g["updates"]}
        all_updates = plan.get("updates", [])
        updates = [u for u in all_updates if u["finding_id"] not in published]
        plan["updates"] = updates
        completed_groups = [g for g in (previous.get("pr_groups") or [])
                            if any(pr.get("group", "repo") == g["group"] for pr in previous.get("prs", []))]
        self.save(batch, plan=plan, pr_groups=None if updates else completed_groups, completed_groups=completed_groups)
        def resource_key(f, address):
            return (f.root_dir, f.workspace, f.target_id, f.state_lineage, f.account_id, f.region, address)
        update_resources = {resource_key(self.store.get_finding(u["finding_id"]), address): group
                            for group, selected in self.update_groups(all_updates).items()
                            for u in selected for address in u["scoped_addresses"]}
        held, immediate = [], []
        for restore in plan.get("restores", []):
            f = self.store.get_finding(restore["finding_id"])
            address = restore["item"].get("terraform_address") or f.address
            path = restore["item"].get("attribute_path")
            restore["reviewed_changes"] = [c for c in json.loads(f.changes_json)
                if not path or c.get("path") == path]
            if resource_key(f, address) in update_resources:
                restore["pr_group"] = update_resources[resource_key(f, address)]
                held.append(restore)
            else:
                immediate.append(restore)
        self.save(batch, held_restores=held)
        # Different-resource restores do not wait for patch generation or PR merge.
        runs = list(previous.get("restore_runs", []))
        started = {fid for run in runs for fid in run["finding_ids"]}
        runs += await self.restore([it for it in immediate if it["finding_id"] not in started], actor, authorized_by)
        self.save(batch, restore_runs=runs)
        if updates:
            await self.publish_groups(batch, updates, actor)
        deferred_findings = set()
        for defer in plan.get("defers", []):
            f = self.store.get_finding(defer["finding_id"])
            if f.id not in deferred_findings:
                self.store.save_remediation(Remediation(finding_id=f.id, direction="defer", status="deferred",
                    decided_by=actor, bound_fingerprint=f.fingerprint, bound_drift_hash=f.drift_hash,
                    patch_summary="Deferred in repository batch " + batch.id))
                deferred_findings.add(f.id)
            self.store.record_audit(f.id, "drift_deferred", "Repository decision deferred this item",
                actor=actor, details={"batch_id": batch.id, "item_id": defer["item_id"]})
        for finding_id in deferred_findings:
            f = self.store.get_finding(finding_id)
            deferred_items = {item["item_id"] for item in plan["defers"] if item["finding_id"] == finding_id}
            if deferred_items == {item["item_id"] for item in self.surface(f)["compiledItems"]}:
                f.status = "deferred"
                self.store.save_finding(f)
        if not updates:
            self.save(batch, "waiting_pr" if previous.get("prs") else "waiting_restore" if runs else "completed")

    async def restore(self, items, actor, authorized_by):
        groups = {}
        for item in items:
            f = self.store.get_finding(item["finding_id"])
            key = self.o._restore_workspace_identity(f)
            groups.setdefault(key, {})[f.id] = f
        runs = []
        for group in groups.values():
            _, rem = await self.o.restore_workspace(
                [RestoreSelection(finding_id=f.id, fingerprint=f.fingerprint) for f in group.values()],
                "Repository drift decisions", actor,
                targeted=next(iter(group.values())).engine not in {"cloudformation", "sam", "cdk"},
                authorized_by=authorized_by)
            runs.append({"remediation_id": rem.id, "finding_ids": list(group)})
        return runs

    async def prepare(self, work, updates):
        from ..agents.patcher import patch_terraform_workspace
        from ..agents.patcher_workspace import prepare_adoption
        from .orchestrator import _approved_adoptions
        first = self.store.get_finding(updates[0]["finding_id"])
        approvals, summaries, scope = [], [], set()
        model, region = self.o.settings.resolve_patcher_model(self.store.get_model_preferences().patcher)
        patcher_settings = self.o.settings.model_copy(update={"patcher_model_id": model, "patcher_bedrock_region": region})
        for update in updates:
            f = self.store.get_finding(update["finding_id"])
            if f.fingerprint != update["expected_fingerprint"]:
                raise RuntimeError("Evidence changed during repository patch generation")
            meta = dict(update.get("approval_meta") or {})
            task_kind = meta.get("task_kind")
            dedicated = bool(task_kind) or any(meta.get(k) for k in ("allowed_imports", "approved_creates", "expected_values"))
            adoptions = None if dedicated else _approved_adoptions(f, update.get("adoption_paths"))
            if not task_kind:
                meta["approved_adoptions"] = adoptions or []
            target = self.o._verified_target_for(f)
            reviewed = self.o.reviewed_identity(f, target) if target else None
            prepared = {}
            if adoptions and not (target and target.get("engine") == "terragrunt"):
                payload = self.o._target_payload(target) if target else {}
                secret_names = frozenset(v["name"] for v in payload.get("secret_vars", []))
                prepared["prepared_adoption"] = prepare_adoption(work, f.root_dir,
                    tuple(payload.get("var_files") or []), adoptions,
                    runtime_names=frozenset(payload.get("provider_variables") or {}) | secret_names,
                    secret_names=secret_names)
            task = None
            if task_kind:
                # A dedicated task is published alone, and the patch may add only its approved block.
                if task_kind != "codify_state" or len(updates) != 1:
                    raise RuntimeError("A dedicated patch task is published alone, in its own PR.")
                prepared.update(task_kind=task_kind, task_context={
                    "address": f.address, **patch_tasks.state_values(f)})
                task = self.o._patch_task(task_kind, f, meta)
                config_before = await asyncio.to_thread(patch_tasks.config_snapshot, work)
            instructions = update["extra_instructions"]
            if update.get("engineer_prompt", "").strip():
                instructions += "\nEngineer implementation request within the approved scope:\n" + update["engineer_prompt"].strip()
            patch = await patch_terraform_workspace(repo_dir=work, finding=f,
                settings=patcher_settings, extra_instructions=instructions,
                approved_adoptions=adoptions, allow_dirty=True, **prepared)
            if not patch.modified_files or not patch.diff.strip():
                raise RuntimeError("Patcher saved no changes for a selected finding")
            if task:
                config_after = await asyncio.to_thread(patch_tasks.config_snapshot, work)
                task_errors = patch_tasks.snapshot_patch_errors(task, config_before, config_after)
                if task_errors:
                    raise RuntimeError("Patch rejected by deterministic task checks: " + "; ".join(task_errors))
            scope.update(update["scoped_addresses"])
            summaries.append(patch.summary)
            approvals.append({"finding_id": f.id, "fingerprint": f.fingerprint,
                "target_id": f.target_id, "root_dir": f.root_dir, "workspace": f.workspace,
                "reviewed_identity": reviewed, "approved_addresses": update["scoped_addresses"], **meta})
        files, _ = self.o._validate_and_scan_patch_files(work, ".")
        meta = dict(updates[0].get("approval_meta") or {})
        # Same-state adoptions share one target gate; other selected states are planned as consumers.
        same = [a for a in approvals if a["target_id"] == first.target_id and a["root_dir"] == first.root_dir
                and a["workspace"] == first.workspace]
        for key in ("approved_adoptions", "allowed_imports", "approved_creates", "approved_replaces",
                    "expected_values", "scoped_custom_addresses"):
            meta[key] = [v for a in same for v in a.get(key, [])]
        if meta.get("task_kind"):
            meta.pop("approved_adoptions")  # a task approval is never an attribute-level adoption
        meta["repository_decisions"] = approvals
        for approval in approvals:
            current = self.store.get_finding(approval["finding_id"])
            if not current or current.fingerprint != approval["fingerprint"]:
                raise RuntimeError("Evidence changed before repository PR publication")
        scope = {address for approval in same for address in approval["approved_addresses"]}
        return files, summaries, scope, meta

    def update_groups(self, updates):
        groups = {}
        for update in updates:
            finding = self.store.get_finding(update["finding_id"])
            target = self.o._verified_target_for(finding) or {}
            if (update.get("approval_meta") or {}).get("task_kind"):
                key = "task:" + finding.id  # Gated by its own rules, so never combined with other updates.
            else:
                key = "root:" + target.get("root_dir", finding.root_dir) if target.get("pr_group") == "root" else "repo"
            groups.setdefault(key, []).append(update)
        return groups

    @staticmethod
    def group_slug(group):
        return re.sub(r"[^a-zA-Z0-9-]+", "-", group).strip("-")[:60] + "-" + hashlib.sha256(group.encode()).hexdigest()[:8]

    async def publish_groups(self, batch, updates, actor):
        # Keep the watcher from restarting preflight while the request is still generating patches.
        async def heartbeat():
            while True:
                await asyncio.sleep(30)
                self.save(batch, publication_lease=time.time() + 300)
        self.save(batch, publication_lease=time.time() + 300)
        lease = asyncio.create_task(heartbeat())
        try:
            await self._publish_groups(batch, updates, actor)
        finally:
            lease.cancel()
            with suppress(asyncio.CancelledError):
                await lease
            self.save(batch, publication_lease=0)

    async def _publish_groups(self, batch, updates, actor):
        lanes = json.loads(batch.lanes_json)
        groups = lanes.get("pr_groups")
        if groups is None:
            proposed = self.update_groups(updates)
            if len(proposed) == 1:
                key, selected = next(iter(proposed.items()))
                groups = [{"group": key, "members": [key], "updates": selected}]
            else:
                # Generate all proposed patches against one checkout, before any publication.
                # Transitive file overlap combines groups, including shared local modules.
                groups = []
                with tempfile.TemporaryDirectory(prefix="ballast-repo-groups-") as tmp:
                    work = Path(tmp) / "repo"
                    self.o._prepare_repo_workspace(work, f"ballast/drift-fix-{batch.id}", self.store.get_finding(updates[0]["finding_id"]))
                    previous = {}
                    for key, selected in proposed.items():
                        files, summaries, scope, meta = await self.prepare(work, selected)
                        contents = {str(name): base64.b64encode((work / name).read_bytes()).decode()
                                    if (work / name).exists() else None for name in set(map(str, files)) | set(previous)}
                        # The validator returns the cumulative diff; compare snapshots to find this group's writes.
                        touched = {name for name in contents if name not in previous or contents[name] != previous[name]}
                        previous = contents
                        groups.append({"group": key, "members": [key], "updates": selected,
                                       "files": sorted(touched), "summaries": summaries, "meta": meta})
                    merged = []
                    for group in groups:
                        overlaps = [other for other in merged if set(other["files"]) & set(group["files"])]
                        if overlaps and any(g["group"].startswith("task:") for g in (group, *overlaps)):
                            raise RuntimeError(
                                "A resource declared from state shares file paths with another update. "
                                "Decide them in separate batches."
                            )
                        for other in overlaps:
                            merged.remove(other)
                            group["members"] += other["members"]
                            group["updates"] += other["updates"]
                            group["files"] = sorted(set(group["files"]) | set(other["files"]))
                            group["summaries"] += other["summaries"]
                            group["meta"]["repository_decisions"] += other["meta"]["repository_decisions"]
                        group["group"] = "+".join(sorted(group["members"]))
                        merged.append(group)
                    groups = merged
                    for group in groups:
                        group["contents"] = {name: previous[name] for name in group["files"]}
                        first = self.store.get_finding(group["updates"][0]["finding_id"])
                        same = [a for a in group["meta"]["repository_decisions"] if
                                (a["target_id"], a["root_dir"], a["workspace"]) == (first.target_id, first.root_dir, first.workspace)]
                        for key in ("approved_adoptions", "allowed_imports", "approved_creates", "approved_replaces",
                                    "expected_values", "scoped_custom_addresses"):
                            group["meta"][key] = [v for a in same for v in a.get(key, [])]
                        if group["meta"].get("task_kind"):
                            group["meta"].pop("approved_adoptions")
                overlaps = [g["members"] for g in groups if len(g["members"]) > 1]
                if overlaps:
                    audit = json.loads(batch.audit_json)
                    audit.append({"event": "pr_groups_merged", "reason": "Patches touch shared file paths", "groups": overlaps})
                    batch.audit_json = json.dumps(audit)
                    self.save(batch, message="PR groups sharing file paths were merged automatically", merged_groups=overlaps)
            self.save(batch, pr_groups=groups)
        prs = list(json.loads(batch.lanes_json).get("prs", []))
        for group in groups:
            self.save(batch)
            if any(pr.get("group") == group["group"] for pr in prs):
                continue
            if group["group"] == "repo" and len(groups) == 1:
                pr = await self.publish(batch, group["updates"], actor)
            else:
                pr = await self.publish(batch, group["updates"], actor, group=group["group"], prepared=group)
            prs.append({**pr, "group": group["group"]})
            self.save(batch, prs=prs, pr=prs[0])
        completed = json.loads(batch.lanes_json).get("completed_groups", [])
        self.save(batch, "waiting_pr", prs=prs, pr=prs[0], pr_groups=completed + groups)

    async def publish(self, batch, updates, actor, *, group="repo", prepared=None):
        first = self.store.get_finding(updates[0]["finding_id"])
        branch = f"ballast/drift-fix-{batch.id}" + ("-" + self.group_slug(group) if group != "repo" else "")
        from .operations import digest
        rem = Remediation(finding_id=first.id, direction="update_iac", status="running", branch_name=branch,
            decided_by=actor, bound_fingerprint=first.fingerprint, bound_drift_hash=first.drift_hash)
        operation_key, operation, acquired = self.o.operations.claim(
            first, digest(updates), rem, request_id=batch.id if group == "repo" else batch.id + ":" + group)
        rem = Remediation.model_validate(self.o.operations.remediation(operation))
        rem.branch_name = branch
        if acquired:
            self.o.operations.save(operation_key, operation, remediation=rem.model_dump(mode="json"))
        rem = self.store.restore_remediation_projection(rem)
        journals = json.loads(batch.lanes_json).get("update_operations", {})
        journals[group] = {"key": operation_key, "id": rem.id, "finding_id": first.id}
        self.save(batch, update_operations=journals)
        if group == "repo":
            self.save(batch, update_operation=journals[group])
        if not acquired:
            raise PublicationBusy()
        heartbeat = asyncio.create_task(self.o._operation_heartbeat(operation_key, operation))
        try:
            with tempfile.TemporaryDirectory(prefix="ballast-repo-patch-") as tmp:
                work = Path(tmp) / "repo"
                self.o._prepare_repo_workspace(work, branch, first)
                if prepared and "contents" in prepared:
                    for update in updates:
                        if self.store.get_finding(update["finding_id"]).fingerprint != update["expected_fingerprint"]:
                            raise RuntimeError("Evidence changed before repository PR publication")
                    meta, summaries = prepared["meta"], prepared["summaries"]
                    same = [a for a in meta["repository_decisions"] if
                            (a["target_id"], a["root_dir"], a["workspace"]) == (first.target_id, first.root_dir, first.workspace)]
                    scope = {address for a in same for address in a["approved_addresses"]}
                    for name, content in prepared["contents"].items():
                        path = work / name
                        if content is None:
                            path.unlink(missing_ok=True)
                        else:
                            path.parent.mkdir(parents=True, exist_ok=True)
                            path.write_bytes(base64.b64decode(content))
                    files, _ = self.o._validate_and_scan_patch_files(work, ".")
                    if set(map(str, files)) != set(prepared["files"]):
                        raise RuntimeError("PR patch changed since group preparation")
                else:
                    files, summaries, scope, meta = await self.prepare(work, updates)
                pr, base, head, record = await self.o._commit_push_and_open_pr(work, branch, first,
                    decided_by=actor, rationale="Repository drift decisions", patch_summary="\n".join(summaries),
                    verified_files=files, scoped_addresses=sorted(scope), approval_meta=meta,
                    allow_create=any(u.get("allow_create") for u in updates),
                    allow_scoped_changes=any(u.get("allow_scoped_changes") for u in updates),
                    operation=(operation_key, operation))
                rem.pr_number, rem.pr_url = pr["number"], pr["html_url"]
                rem.head_sha, rem.base_sha = head, base
                rem.approval_record_json = json.dumps(record)
                self.o._finish_patch(first, rem, operation_key, operation)
                return {"url": rem.pr_url, "number": rem.pr_number, "remediation_id": rem.id}

        except Exception as exc:
            self.o._patch_failed(rem, operation_key, operation, str(exc))
            raise
        finally:
            heartbeat.cancel()
            with suppress(asyncio.CancelledError):
                await heartbeat


    async def advance(self):
        repos = {f.repo.lower() for f in self.store.list_findings()}
        for repo in sorted(repos):
            for batch in self.store.list_repository_batches(repo):
                try:
                    await self.advance_batch(batch)
                except Exception as exc:
                    await self.lane_error(batch, exc)

    async def advance_batch(self, batch):
        if not batch.active_repo:
            # Older or interrupted batches can keep a waiting label after the repository lane was released.
            if batch.status == "waiting_restore":
                await self.settle_restore_wait(batch, json.loads(batch.lanes_json))
            return
        lanes = json.loads(batch.lanes_json)
        if batch.status in {"running", "waiting_error"}:
            if lanes.get("publication_lease", 0) > time.time():
                return
            journals = lanes.get("update_operations") or ({"repo": lanes["update_operation"]} if lanes.get("update_operation") else {})
            prs = list(lanes.get("prs", []))
            busy = False
            for group, journal in journals.items():
                if any(pr.get("group", "repo") == group for pr in prs):
                    continue
                f = self.store.get_finding(journal["finding_id"])
                _, document = self.o.operations.read(journal["key"])
                operation = document.get("operation") or {}
                if operation.get("phase") == "publishing":
                    rem = Remediation.model_validate(self.o.operations.remediation(operation))
                    key, claimed, acquired = self.o.operations.claim(f, operation["request"], rem,
                        request_id=batch.id if group == "repo" else batch.id + ":" + group)
                    if acquired:
                        pr, base, head, record = await self.o._recover_publication(f, key, claimed)
                        rem.pr_number, rem.pr_url = pr["number"], pr["html_url"]
                        rem.base_sha, rem.head_sha = base, head
                        rem.approval_record_json = json.dumps(record)
                        rem.branch_name = record["branch"]
                        rem = self.store.restore_remediation_projection(rem)
                        self.o._finish_patch(f, rem, key, claimed)
                    else:
                        busy = True
                        continue
                elif operation.get("phase") == "pr_open":
                    rem = self.store.get_remediation(journal["id"])
                elif operation.get("phase") in {"failed", "stale"}:
                    self.save(batch, final_status="needs_decisions",
                              message="Patch preparation ended; review the current drift and choose again")
                    continue
                else:
                    busy = busy or operation.get("lease", 0) > time.time()
                    continue
                if rem and rem.pr_number:
                    prs.append({"group": group, "url": rem.pr_url, "number": rem.pr_number, "remediation_id": rem.id})
                    self.save(batch, prs=prs, pr=prs[0])
            lanes = json.loads(batch.lanes_json)
            if busy:
                return
            elif lanes.get("final_status"):
                self.save(batch, "waiting_pr" if prs else "waiting_restore" if lanes.get("restore_runs") else "needs_decisions")
            elif lanes.get("pr_groups") or lanes.get("plan", {}).get("updates"):
                data = json.loads(batch.request_json)
                await self.publish_groups(batch, lanes["plan"]["updates"], data["actor"])
            elif lanes.get("plan"):
                self.save(batch, "waiting_restore" if lanes.get("restore_runs") else "needs_decisions")
            elif prs:  # legacy single-operation batches
                self.save(batch, "waiting_pr")
            else:
                self.save(batch, "failed", message="No resumable repository plan")
        lanes = json.loads(batch.lanes_json)
        if batch.status == "waiting_pr":
            prs = lanes.get("prs") or ([lanes["pr"]] if lanes.get("pr") else [])
            merged, closed, pending = set(), False, False
            for pr in prs:
                rem = self.store.get_remediation(pr["remediation_id"])
                if rem and rem.status == "pr_merged":
                    merged.add(pr.get("group", "repo"))
                elif rem and rem.status in {"pr_closed", "unexpected_merge"}:
                    closed = True
                else:
                    pending = True
            if closed:
                self.save(batch, final_status="needs_decisions", message="PR was closed or merged at unreviewed revisions")
            ready = []
            for item in lanes.get("held_restores", []):
                group = next((g["group"] for g in lanes.get("pr_groups", [])
                    if item.get("pr_group") in g.get("members", []) or
                    any(u["finding_id"] == item["finding_id"] for u in g["updates"])), "repo")
                if group in merged:
                    ready.append(item)
            if ready:
                self.save(batch, refreshing_restores=ready)
                await self.refresh(batch, [self.store.get_finding(it["finding_id"]) for it in ready], held=True)
            elif not pending:
                self.save(batch, "waiting_restore" if lanes.get("restore_runs") else
                          json.loads(batch.lanes_json).get("final_status", "completed"))
        if batch.status == "waiting_restore":
            await self.settle_restore_wait(batch, lanes)

    RESTORE_ACTIVE = {"running", "dispatching", "awaiting_approval"}
    RESTORE_SUCCESS = {"succeeded", "applied", "verified", "completed", "resolved"}

    async def settle_restore_wait(self, batch, lanes):
        """Move a waiting_restore batch to its terminal state once nothing it started is still running."""
        for run in lanes.get("restore_runs", []):
            rem = self.store.get_remediation(run["remediation_id"])
            if rem and rem.status in self.RESTORE_ACTIVE and batch.active_repo:
                await self.o.refresh_workspace_restore(rem.id)
        rems = [self.store.get_remediation(r["remediation_id"]) for r in lanes.get("restore_runs", [])]
        if all(r and r.status in self.RESTORE_SUCCESS for r in rems):
            self.save(batch, lanes.get("final_status", "completed"))
        # Any other finished state (failed, blocked, lost, cancelled, or a record that no longer exists) holds nothing.
        elif any(r is None or r.status not in self.RESTORE_ACTIVE | self.RESTORE_SUCCESS for r in rems):
            self.save(batch, "needs_decisions", message="A restore ended without verified success; review its result")

    async def resume_held(self, batch):
        lanes = json.loads(batch.lanes_json)
        remaining = []
        ready = lanes.get("refreshing_restores", lanes.get("held_restores", []))
        for item in ready:
            f = self.store.get_finding(item["finding_id"])
            if not f or f.status == "resolved":
                continue
            selected = item["reviewed_changes"]
            current = json.loads(f.changes_json)
            # The PR's adopted attributes may disappear; the selected restore must still match exactly.
            all_selected = [c for held in lanes.get("held_restores", []) if held["finding_id"] == f.id
                            for c in held["reviewed_changes"]]
            if not selected or any(c not in current for c in selected) or any(c not in all_selected for c in current):
                self.save(batch, "waiting_pr" if lanes.get("prs") else "needs_decisions",
                          final_status="needs_decisions", held_restores=[], refreshing_restores=[],
                          message="Held restore drift changed after merge")
                return
            remaining.append(item)
        data = json.loads(batch.request_json)
        runs = await self.restore(remaining, data["actor"], data["authorized_by"])
        held = [item for item in lanes.get("held_restores", []) if item not in ready]
        has_prs = bool(lanes.get("prs") or lanes.get("pr"))
        self.save(batch, "waiting_pr" if has_prs else "waiting_restore" if runs else "completed",
                  restore_runs=lanes.get("restore_runs", []) + runs, held_restores=held, refreshing_restores=[])
        if has_prs:
            await self.advance()


    async def refresh_started_restores(self):
        # A terminal/cancelled batch can still own a running GitHub restore.
        # Refresh it even without an active repository lane so failed workflows
        # release their finding/state reservation without a browser request.
        for finding in self.store.list_findings():
            for rem in self.store.list_remediations(finding.id):
                if (rem.direction == "restore" and rem.correlation_id.startswith("restore-")
                        and rem.status in {"running", "dispatching", "awaiting_approval"}):
                    try:
                        await self.o.refresh_workspace_restore(rem.id)
                    except Exception:
                        logging.getLogger(__name__).exception("Restore status refresh failed; retrying")

    async def watch(self):
        """Resume persisted repository lanes without requiring a browser to remain open."""
        from .pr_sync import sync_pr_statuses
        while True:
            await asyncio.sleep(10)
            try:
                await self.refresh_started_restores()
                repos = {f.repo.lower() for f in self.store.list_findings()}
                batches = [b for repo in repos for b in self.store.list_repository_batches(repo)]
                if not any(b.active_repo or b.status == "waiting_restore" for b in batches):
                    continue
                if any(b.active_repo for b in batches):
                    try:
                        await sync_pr_statuses(self.o.settings, self.store, self.o.verify_finding)
                    except Exception:
                        # A failing PR sync must not keep finished batches from reaching their terminal state.
                        logging.getLogger(__name__).exception("PR status sync failed; advancing batches anyway")
                await self.advance()
            except Exception:
                logging.getLogger(__name__).exception("Repository decision lane refresh failed; retrying")
