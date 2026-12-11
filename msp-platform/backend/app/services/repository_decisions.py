"""Repository-wide engineer decisions, persisted before any lane is dispatched."""
from __future__ import annotations

import json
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
from msp_policy.adoption import json_collection


class RepositoryDecisions:
    def __init__(self, orchestrator):
        self.o = orchestrator
        self.store = orchestrator.store

    def findings(self, repo):
        return sorted((f for f in self.store.list_findings() if f.repo.lower() == repo.lower() and f.status != "resolved"),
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
        return {"id": batch.id, "repo": batch.repo, "status": batch.status,
                "lanes": lanes, "audit": json.loads(batch.audit_json)}

    def save(self, batch, status=None, **lanes):
        if status:
            batch.status = status
        state = json.loads(batch.lanes_json)
        state.update(lanes)
        batch.lanes_json = json.dumps(state)
        audit = json.loads(batch.audit_json)
        audit.append({"status": batch.status, "lanes": list(lanes),
                      "at": datetime.now(timezone.utc).isoformat()})
        batch.audit_json = json.dumps(audit)
        if batch.status in {"completed", "needs_decisions", "failed"}:
            batch.active_repo = None
        return self.store.save_repository_batch(batch)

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
        stale = [f for f in findings if f.id in by_id and (
            f.fingerprint != by_id[f.id].expected_fingerprint or
            self.surface(f)["decisionVersion"] != by_id[f.id].decision_version or
            self.o._review_error(f, self.o._verified_target_for(f)))]
        try:
            if stale:
                await self.refresh(batch, stale)
            else:
                await self.dispatch(batch, req, actor, authorized_by)
        except Exception as exc:
            self.save(batch, "waiting_error" if json.loads(batch.lanes_json).get("plan") else "failed", error=str(exc))
            raise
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
                if current != evidence:
                    self.save(batch, "needs_decisions", message="New or changed drift needs an engineer decision")
                    continue
                data = json.loads(batch.request_json)
                req = RepositoryDecisionRequest.model_validate(data["request"])
                for entry in req.findings:
                    f = self.store.get_finding(entry.finding_id)
                    entry.decision.expected_fingerprint = f.fingerprint
                    entry.decision.decision_version = self.surface(f)["decisionVersion"]
                await self.dispatch(batch, req, data["actor"], data["authorized_by"])

    async def dispatch(self, batch, req, actor, authorized_by):
        plan = {}
        # Compile and validate every choice before the first external side effect.
        for entry in req.findings:
            await self.o.execute_decision_plan(entry.finding_id,
                entry.decision.model_copy(update={"decided_by": actor}),
                authorized_by=authorized_by, repository_plan=plan)
        self.save(batch, "running", plan=plan)
        updates = plan.get("updates", [])
        def resource_key(f, address):
            return (f.root_dir, f.workspace, f.target_id, f.state_lineage, f.account_id, f.region, address)
        update_resources = {resource_key(self.store.get_finding(u["finding_id"]), address)
                            for u in updates for address in u["scoped_addresses"]}
        held, immediate = [], []
        for restore in plan.get("restores", []):
            f = self.store.get_finding(restore["finding_id"])
            address = restore["item"].get("terraform_address") or f.address
            path = restore["item"].get("attribute_path")
            restore["reviewed_changes"] = [c for c in json.loads(f.changes_json)
                if not path or c.get("path") == path]
            (held if resource_key(f, address) in update_resources else immediate).append(restore)
        self.save(batch, held_restores=held)
        # Different-resource restores do not wait for patch generation or PR merge.
        runs = await self.restore(immediate, actor, authorized_by)
        self.save(batch, restore_runs=runs)
        if updates:
            pr = await self.publish(batch, updates, actor)
            self.save(batch, "waiting_pr", pr=pr)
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
        if not updates:
            self.save(batch, "waiting_restore" if runs else "completed")

    async def restore(self, items, actor, authorized_by):
        groups = {}
        for item in items:
            f = self.store.get_finding(item["finding_id"])
            key = (f.root_dir, f.workspace, f.target_id, f.state_lineage, f.account_id, f.region)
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

    async def publish(self, batch, updates, actor):
        from ..agents.patcher import patch_terraform_workspace
        from ..agents.patcher_workspace import prepare_adoption
        from .orchestrator import _approved_adoptions
        first = self.store.get_finding(updates[0]["finding_id"])
        branch = f"msp/drift-fix-{batch.id}"
        approvals, summaries, scope = [], [], set()
        model, region = self.o.settings.resolve_patcher_model(self.store.get_model_preferences().patcher)
        patcher_settings = self.o.settings.model_copy(update={"patcher_model_id": model, "patcher_bedrock_region": region})
        from .operations import digest
        rem = Remediation(finding_id=first.id, direction="update_iac", status="running", branch_name=branch,
            decided_by=actor, bound_fingerprint=first.fingerprint, bound_drift_hash=first.drift_hash)
        operation_key, operation, acquired = self.o.operations.claim(
            first, digest(updates), rem, request_id=batch.id)
        rem = Remediation.model_validate(self.o.operations.remediation(operation))
        rem.branch_name = branch
        if acquired:
            self.o.operations.save(operation_key, operation, remediation=rem.model_dump(mode="json"))
        rem = self.store.restore_remediation_projection(rem)
        self.save(batch, update_operation={"key": operation_key, "id": rem.id, "finding_id": first.id})
        if not acquired:
            raise HTTPException(409, "Repository publication is already owned by another worker")
        heartbeat = asyncio.create_task(self.o._operation_heartbeat(operation_key, operation))
        try:
            with tempfile.TemporaryDirectory(prefix="msp-repo-patch-") as tmp:
                work = Path(tmp) / "repo"
                self.o._prepare_repo_workspace(work, branch, first)
                for update in updates:
                    f = self.store.get_finding(update["finding_id"])
                    if f.fingerprint != update["expected_fingerprint"]:
                        raise RuntimeError("Evidence changed during repository patch generation")
                    meta = dict(update.get("approval_meta") or {})
                    dedicated = any(meta.get(k) for k in ("allowed_imports", "approved_creates", "expected_values"))
                    adoptions = None if dedicated else _approved_adoptions(f, update.get("adoption_paths"))
                    meta["approved_adoptions"] = adoptions or []
                    target = self.o._verified_target_for(f)
                    reviewed = self.o.reviewed_identity(f, target) if target else None
                    prepared = {}
                    if adoptions:
                        payload = self.o._target_payload(target) if target else {}
                        secret_names = frozenset(v["name"] for v in payload.get("secret_vars", []))
                        prepared["prepared_adoption"] = prepare_adoption(work, f.root_dir,
                            tuple(payload.get("var_files") or []), adoptions,
                            runtime_names=frozenset(payload.get("provider_variables") or {}) | secret_names,
                            secret_names=secret_names)
                    instructions = update["extra_instructions"]
                    if update.get("engineer_prompt", "").strip():
                        instructions += "\nEngineer implementation request within the approved scope:\n" + update["engineer_prompt"].strip()
                    patch = await patch_terraform_workspace(repo_dir=work, finding=f,
                        settings=patcher_settings, extra_instructions=instructions,
                        approved_adoptions=adoptions, **prepared)
                    if not patch.modified_files or not patch.diff.strip():
                        raise RuntimeError("Patcher saved no changes for a selected finding")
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
                meta["repository_decisions"] = approvals
                for approval in approvals:
                    current = self.store.get_finding(approval["finding_id"])
                    if not current or current.fingerprint != approval["fingerprint"]:
                        raise RuntimeError("Evidence changed before repository PR publication")
                scope = {address for approval in same for address in approval["approved_addresses"]}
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
        for repo in repos:
            for batch in self.store.list_repository_batches(repo):
                lanes = json.loads(batch.lanes_json)
                if batch.status in {"running", "waiting_error"} and lanes.get("update_operation"):
                    journal = lanes["update_operation"]
                    f = self.store.get_finding(journal["finding_id"])
                    _, document = self.o.operations.read(journal["key"])
                    operation = document.get("operation") or {}
                    if operation.get("phase") == "publishing":
                        rem = Remediation.model_validate(self.o.operations.remediation(operation))
                        key, claimed, acquired = self.o.operations.claim(f, operation["request"], rem, request_id=batch.id)
                        if acquired:
                            pr, base, head, record = await self.o._recover_publication(f, key, claimed)
                            rem.pr_number, rem.pr_url = pr["number"], pr["html_url"]
                            rem.base_sha, rem.head_sha = base, head
                            rem.approval_record_json = json.dumps(record)
                            rem.branch_name = record["branch"]
                            rem = self.store.restore_remediation_projection(rem)
                            self.o._finish_patch(f, rem, key, claimed)
                            self.save(batch, "waiting_pr", pr={"url": rem.pr_url, "number": rem.pr_number, "remediation_id": rem.id})
                    elif operation.get("phase") == "generating" and operation.get("lease", 0) < time.time():
                        data = json.loads(batch.request_json)
                        pr = await self.publish(batch, lanes["plan"]["updates"], data["actor"])
                        self.save(batch, "waiting_pr", pr=pr)
                    elif operation.get("phase") in {"failed", "stale"}:
                        self.save(batch, "waiting_restore" if lanes.get("restore_runs") else "needs_decisions",
                                  final_status="needs_decisions", message="Patch preparation ended; review the current drift and choose again")
                    elif operation.get("phase") == "pr_open":
                        rem = self.store.get_remediation(journal["id"])
                        if rem and rem.pr_number:
                            self.save(batch, "waiting_pr", pr={"url": rem.pr_url, "number": rem.pr_number, "remediation_id": rem.id})
                lanes = json.loads(batch.lanes_json)
                if batch.status == "waiting_pr":
                    rem = self.store.get_remediation(lanes["pr"]["remediation_id"])
                    if rem.status == "pr_merged":
                        held = lanes.get("held_restores", [])
                        if held:
                            await self.refresh(batch, [self.store.get_finding(it["finding_id"]) for it in held], held=True)
                        else:
                            self.save(batch, "waiting_restore" if lanes.get("restore_runs") else "completed")
                    elif rem.status in {"pr_closed", "unexpected_merge"}:
                        self.save(batch, "needs_decisions", message="PR was closed or merged at unreviewed revisions")
                if batch.status == "waiting_restore":
                    for run in lanes.get("restore_runs", []):
                        rem = self.store.get_remediation(run["remediation_id"])
                        if rem and rem.status in {"running", "dispatching", "awaiting_approval"}:
                            await self.o.refresh_workspace_restore(rem.id)
                    rems = [self.store.get_remediation(r["remediation_id"]) for r in lanes.get("restore_runs", [])]
                    if all(r and r.status in {"succeeded", "applied", "verified", "completed", "resolved"} for r in rems):
                        self.save(batch, lanes.get("final_status", "completed"))
                    elif any(r and r.status in {"blocked", "failed", "lost", "plan_ready"} for r in rems):
                        self.save(batch, "needs_decisions", message="A restore ended without verified success; review its result")

    async def resume_held(self, batch):
        lanes = json.loads(batch.lanes_json)
        remaining = []
        for item in lanes.get("held_restores", []):
            f = self.store.get_finding(item["finding_id"])
            if not f or f.status == "resolved":
                continue
            selected = item["reviewed_changes"]
            current = json.loads(f.changes_json)
            # The PR's adopted attributes may disappear; the selected restore must still match exactly.
            all_selected = [c for held in lanes.get("held_restores", []) if held["finding_id"] == f.id
                            for c in held["reviewed_changes"]]
            if not selected or any(c not in current for c in selected) or any(c not in all_selected for c in current):
                self.save(batch, "needs_decisions", message="Held restore drift changed after merge")
                return
            remaining.append(item)
        data = json.loads(batch.request_json)
        runs = await self.restore(remaining, data["actor"], data["authorized_by"])
        self.save(batch, "waiting_restore" if runs else "completed",
                  restore_runs=lanes.get("restore_runs", []) + runs, held_restores=[])


    async def watch(self):
        """Resume persisted repository lanes without requiring a browser to remain open."""
        from .pr_sync import sync_pr_statuses
        while True:
            await asyncio.sleep(10)
            try:
                repos = {f.repo.lower() for f in self.store.list_findings()}
                active = [b for repo in repos for b in self.store.list_repository_batches(repo) if b.active_repo]
                if not active:
                    continue
                await sync_pr_statuses(self.o.settings, self.store, self.o.verify_finding)
                await self.advance()
            except Exception:
                logging.getLogger(__name__).exception("Repository decision lane refresh failed; retrying")
