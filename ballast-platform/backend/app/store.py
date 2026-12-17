"""SQLite persistence layer (behind clean repository methods for DynamoDB migration)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.dialects.sqlite import insert
from sqlalchemy import delete, event, func, text, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlmodel import Session, SQLModel, create_engine, select

from .models import (
    ScanRecord, RepositoryDecisionBatch, OnboardingRecord, AuditEvent, Finding, Investigation, ModelPreferences,
    ModelTrace, Remediation, StateObservation, ManagedResource, ManagedInventorySnapshot,
    DiscoveryRun, DiscoveryIgnore,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def ignore_is_active(ignore: DiscoveryIgnore, now: datetime) -> bool:
    """A discovery ignore applies until ``expires_at``; no ``expires_at`` means it does not expire."""
    return ignore.expires_at is None or _as_utc(ignore.expires_at) > _as_utc(now)

def _parse_dt(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None


def _target_covers(target: dict[str, Any], account_id: str | None, region: str | None) -> bool:
    """Whether a finding's account and region belong to this target: its own, or a bound provider_roles account."""
    if not account_id:
        return not region or target.get("region") == region
    if target.get("account_id") == account_id and (not region or target.get("region") == region):
        return True
    roles = (target.get("engine_config") or {}).get("provider_roles") or target.get("provider_roles") or {}
    return any(role.get("account_id") == account_id and (not region or role.get("region", target.get("region")) == region)
               for role in roles.values())


class Store:
    def __init__(self, database_url: str) -> None:
        connect_args = {"check_same_thread": False, "timeout": 30} if database_url.startswith("sqlite") else {}
        self.engine = create_engine(database_url, connect_args=connect_args)
        if database_url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def _configure_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA busy_timeout=5000")
                cursor.close()

    def init_db(self) -> None:
        SQLModel.metadata.create_all(self.engine)
        if not self.engine.url.drivername.startswith("sqlite"):
            return
        expected_cols = {
            "finding": {
                "aws_identity_key": "TEXT NOT NULL DEFAULT ''",
                "engine": "TEXT NOT NULL DEFAULT 'terraform'",
                "workspace": "TEXT NOT NULL DEFAULT 'default'",
                "target_id": "TEXT",
                "state_digest": "TEXT",
                "reviewed_identity_json": "TEXT",
                "pending_decision_json": "TEXT",
                "change_attribution_json": "TEXT",
                "changeset_json": "TEXT NOT NULL DEFAULT '{}'",
            },
            "investigation": {"bound_fingerprint": "TEXT NOT NULL DEFAULT ''"},
            "remediation": {
                "head_sha": "TEXT",
                "base_sha": "TEXT",
                "decision_version": "TEXT",
                "approval_record_json": "TEXT",
                "edit_plan_json": "TEXT",
            },
        }
        with self.engine.begin() as conn:
            for table, cols in expected_cols.items():
                existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
                for col, ddl in cols.items():
                    if col not in existing:
                        try:
                            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}"))
                        except OperationalError as exc:
                            if "duplicate column name" not in str(exc).lower():
                                raise
                            existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
                            if col not in existing:
                                raise

    def get_model_preferences(self) -> ModelPreferences:
        with Session(self.engine) as session:
            return session.get(ModelPreferences, 1) or ModelPreferences()

    def save_model_preferences(self, investigation: str | None, patcher: str | None) -> None:
        values = {"investigation": investigation, "patcher": patcher}
        stmt = insert(ModelPreferences).values(id=1, **values).on_conflict_do_update(index_elements=["id"], set_=values)
        with Session(self.engine) as session:
            session.execute(stmt)
            session.commit()

    # --- Findings ---
    def list_findings(self) -> list[Finding]:
        with Session(self.engine) as s:
            stmt = select(Finding).order_by(Finding.updated_at.desc())  # type: ignore[union-attr]
            return list(s.exec(stmt).all())

    def get_finding(self, finding_id: str) -> Finding | None:
        with Session(self.engine) as s:
            return s.get(Finding, finding_id)

    def find_open_by_address(self, candidate: Finding) -> Finding | None:
        with Session(self.engine) as s:
            stmt = select(Finding).where(
                Finding.address == candidate.address,
                Finding.account_id == candidate.account_id,
                Finding.region == candidate.region,
                Finding.engine == candidate.engine,
                func.lower(Finding.repo) == candidate.repo,
                Finding.root_dir == candidate.root_dir,
                Finding.workspace == candidate.workspace,
                Finding.state_lineage == candidate.state_lineage,
                Finding.status != "resolved",
            )
            return s.exec(stmt).first()

    def save_restore_batch(self, findings: list[Finding], remediations: list[Remediation]) -> None:
        with Session(self.engine, expire_on_commit=False) as session:
            now = _utcnow()
            for finding in findings:
                if finding.status == "resolved":
                    session.execute(
                        update(Finding)
                        .where(
                            Finding.id == finding.id,
                            Finding.fingerprint == finding.fingerprint,
                            Finding.status == "remediating",
                        )
                        .values(status="resolved", updated_at=now)
                    )
                else:
                    finding.updated_at = now
                    session.add(finding)
            session.add_all(remediations)
            session.commit()

    def resolve_from_report(self, finding: Finding, meta: dict) -> None:
        """Commit the transition and audit together unless another writer won."""
        with Session(self.engine) as session:
            result = session.execute(update(Finding).where(
                Finding.id == finding.id, Finding.status == finding.status,
                Finding.updated_at == finding.updated_at, Finding.fingerprint == finding.fingerprint,
            ).values(status="resolved", updated_at=_utcnow()))
            if result.rowcount:
                session.add(AuditEvent(
                    finding_id=finding.id, event_type="verified_clean",
                    summary=f"Drift check {meta['run_id']} verified {finding.address} has no remaining changes.",
                    details_json=json.dumps({k: meta[k] for k in ("run_id", "commit_sha", "state_serial", "state_lineage")}),
                ))
            session.commit()

    def resolve_state_ahead(self, finding: Finding, summary: str, details: dict[str, Any]) -> bool:
        """Resolve a state-ahead finding and audit it together, unless another writer changed it first."""
        with Session(self.engine) as session:
            result = session.execute(update(Finding).where(
                Finding.id == finding.id, Finding.status == finding.status,
                Finding.updated_at == finding.updated_at, Finding.fingerprint == finding.fingerprint,
            ).values(status="resolved", updated_at=_utcnow()))
            if result.rowcount:
                session.add(AuditEvent(finding_id=finding.id, event_type="state_ahead_resolved", summary=summary,
                                       details_json=json.dumps(details, default=str)))
            session.commit()
            return bool(result.rowcount)

    def save_finding(self, finding: Finding) -> Finding:
        finding.updated_at = _utcnow()
        with Session(self.engine) as s:
            s.add(finding)
            s.commit()
            s.refresh(finding)
            return finding

    def mark_patch_prepared(self, finding: Finding) -> bool:
        """Never overwrite a newer scan or a concurrently resolved finding."""
        with Session(self.engine) as session:
            changed = session.execute(update(Finding).where(
                Finding.id == finding.id, Finding.fingerprint == finding.fingerprint,
                Finding.commit_sha == finding.commit_sha, Finding.state_lineage == finding.state_lineage,
                Finding.state_serial == finding.state_serial, Finding.status != "resolved",
            ).values(status="remediating", updated_at=_utcnow())).rowcount
            session.commit()
            return bool(changed)

    # --- Investigations ---
    def list_investigations(self, finding_id: str) -> list[Investigation]:
        with Session(self.engine) as s:
            stmt = (
                select(Investigation)
                .where(Investigation.finding_id == finding_id)
                .order_by(Investigation.created_at.desc())  # type: ignore[union-attr]
            )
            return list(s.exec(stmt).all())

    def latest_investigation(self, finding_id: str) -> Investigation | None:
        items = self.list_investigations(finding_id)
        return items[0] if items else None

    def save_investigation(self, inv: Investigation) -> Investigation:
        with Session(self.engine) as s:
            s.add(inv)
            s.commit()
            s.refresh(inv)
            return inv

    # --- Remediations ---
    def remediation_history(self):
        with Session(self.engine) as session:
            rows = session.exec(
                select(Remediation, Finding).join(Finding, Finding.id == Remediation.finding_id)
                .order_by(Remediation.created_at.desc(), Remediation.id)
            ).all()
            return [dict(id=r.id, finding_id=f.id, repo=f.repo, root=f.root_dir,
                         address=f.address, account=f.account_id, region=f.region,
                         direction=r.direction, status=r.status, time=r.created_at)
                    for r, f in rows]

    def list_remediations(self, finding_id: str) -> list[Remediation]:
        with Session(self.engine) as s:
            stmt = (
                select(Remediation)
                .where(Remediation.finding_id == finding_id)
                .order_by(Remediation.created_at.desc())  # type: ignore[union-attr]
            )
            return list(s.exec(stmt).all())

    def get_remediation(self, remediation_id: str) -> Remediation | None:
        with Session(self.engine) as s:
            return s.get(Remediation, remediation_id)

    def has_active_restore(self, finding_id: str) -> bool:
        with Session(self.engine) as session:
            statement = select(Remediation.id).where(
                Remediation.finding_id == finding_id,
                Remediation.direction == "restore",
                Remediation.status.in_(("dispatching", "running", "awaiting_approval")),
            ).limit(1)
            return session.exec(statement).first() is not None

    def list_restore_batch(self, correlation_id: str) -> list[Remediation]:
        with Session(self.engine) as s:
            return list(s.exec(select(Remediation).where(
                Remediation.correlation_id == correlation_id, Remediation.direction == "restore"
            )).all())

    def save_remediation(self, rem: Remediation) -> Remediation:
        rem.updated_at = _utcnow()
        with Session(self.engine) as s:
            s.add(rem)
            s.commit()
            s.refresh(rem)
            return rem

    def restore_remediation_projection(self, rem: Remediation) -> Remediation:
        """Hydrate a durable operation receipt without inserting a duplicate primary key."""
        with Session(self.engine) as session:
            restored = session.merge(rem)
            session.commit()
            session.refresh(restored)
            return restored

    # --- State observations ---
    def record_state_observation(self, obs: StateObservation) -> StateObservation:
        with Session(self.engine, expire_on_commit=False) as s:
            s.add(obs)
            s.commit()
            return obs

    def list_state_observations(self, target_id: str, limit: int | None = None) -> list[StateObservation]:
        """Newest first by scan time."""
        with Session(self.engine) as s:
            stmt = (select(StateObservation).where(StateObservation.target_id == target_id)
                    .order_by(StateObservation.observed_at.desc()))  # type: ignore[union-attr]
            if limit:
                stmt = stmt.limit(limit)
            return list(s.exec(stmt).all())

    def latest_state_observation(self, target_id: str) -> StateObservation | None:
        rows = self.list_state_observations(target_id, limit=1)
        return rows[0] if rows else None

    # --- Audit ---
    def record_audit(
        self,
        finding_id: str,
        event_type: str,
        summary: str,
        *,
        actor: str = "system",
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        evt = AuditEvent(
            finding_id=finding_id,
            event_type=event_type,
            actor=actor,
            summary=summary,
            details_json=json.dumps(details or {}, default=str),
        )
        with Session(self.engine) as s:
            s.add(evt)
            s.commit()
            s.refresh(evt)
            return evt

    def list_audit(self, finding_id: str) -> list[AuditEvent]:
        with Session(self.engine) as s:
            stmt = (
                select(AuditEvent)
                .where(AuditEvent.finding_id == finding_id)
                .order_by(AuditEvent.created_at.desc())  # type: ignore[union-attr]
            )
            return list(s.exec(stmt).all())

    # --- Model Traces (Prompts Sent & Replies Received) ---
    def save_model_trace(self, trace: ModelTrace) -> ModelTrace:
        with Session(self.engine) as s:
            s.add(trace)
            s.commit()
            s.refresh(trace)
            return trace

    def list_model_traces(self, finding_id: str | None = None, limit: int = 50) -> list[ModelTrace]:
        with Session(self.engine) as s:
            stmt = select(ModelTrace)
            if finding_id:
                stmt = stmt.where(ModelTrace.finding_id == finding_id)
            stmt = stmt.order_by(ModelTrace.created_at.desc()).limit(limit)  # type: ignore[union-attr]
            return list(s.exec(stmt).all())
    def list_targets(self) -> list[dict[str, Any]]:
        try:
            with Session(self.engine) as session:
                rows = session.exec(select(OnboardingRecord).order_by(OnboardingRecord.id)).all()
                return [json.loads(row.payload) for row in rows]
        except OperationalError as exc:
            if "no such table" in str(exc).lower():
                return []
            raise

    def list_verified_targets(self) -> list[dict[str, Any]]:
        return [target for target in self.list_targets() if target.get("status") == "verified"]

    def find_verified_target(
        self,
        *,
        target_id: str | None = None,
        repo: str | None = None,
        root_dir: str | None = None,
        workspace: str = "default",
        account_id: str | None = None,
        region: str | None = None,
    ) -> dict[str, Any] | None:
        repo_norm = repo.strip().lower() if repo else None
        ws_norm = (workspace or "default").strip() or "default"
        if target_id:
            target = self.get_target(target_id)
            if target and target.get("status") == "verified":
                if (
                    (not repo_norm or (target.get("repo") or "").strip().lower() == repo_norm)
                    and (root_dir is None or target.get("root_dir") == root_dir)
                    and (target.get("workspace") or "default").strip() == ws_norm
                    and _target_covers(target, account_id, region)
                ):
                    return target
                return None
        if not repo_norm or root_dir is None:
            return None
        for target in self.list_verified_targets():
            if (target.get("repo") or "").strip().lower() != repo_norm:
                continue
            if target.get("root_dir") != root_dir:
                continue
            if (target.get("workspace") or "default").strip() != ws_norm:
                continue
            if account_id and target.get("account_id") != account_id:
                continue
            if region and target.get("region") != region:
                continue
            return target
        return None

    def get_target(self, target_id: str) -> dict[str, Any] | None:
        try:
            with Session(self.engine) as session:
                row = session.get(OnboardingRecord, target_id)
                return json.loads(row.payload) if row else None
        except OperationalError as exc:
            if "no such table" in str(exc).lower():
                return None
            raise

    def insert_targets(self, targets: list[dict[str, Any]]) -> None:
        with Session(self.engine) as session:
            for target in targets:
                statement = insert(OnboardingRecord).values(id=target["id"], payload=json.dumps(target))
                session.execute(statement.on_conflict_do_nothing(index_elements=["id"]))
            session.commit()

    def approve_target(self, candidate: dict, target: dict) -> dict | None:
        """Save the approval and consume its discovery candidate in one transaction."""
        with Session(self.engine) as session:
            candidate_row = session.get(OnboardingRecord, candidate["id"])
            if not candidate_row or json.loads(candidate_row.payload) != candidate:
                return None
            consumed = {
                **candidate, "status": "superseded",
                "superseded_by": target["id"], "superseded_at": target["approved_at"],
            }
            result = session.execute(
                update(OnboardingRecord).where(
                    OnboardingRecord.id == candidate["id"],
                    OnboardingRecord.payload == candidate_row.payload,
                ).values(payload=json.dumps(consumed))
            )
            if result.rowcount != 1:
                return None

            row = session.get(OnboardingRecord, target["id"])
            if row is None:
                if candidate.get("rebind_target_id"):
                    return None
                statement = insert(OnboardingRecord).values(id=target["id"], payload=json.dumps(target))
                saved = session.execute(statement.on_conflict_do_nothing(index_elements=["id"]))
            else:
                existing = json.loads(row.payload)
                if existing["status"] in {"verifying", "archived"}:
                    return None
                if candidate.get("rebind_target_id") and existing["revision"] != candidate["rebind_from_revision"]:
                    return None
                saved = session.execute(
                    update(OnboardingRecord).where(
                        OnboardingRecord.id == target["id"],
                        OnboardingRecord.payload == row.payload,
                    ).values(payload=json.dumps(target))
                )
            if saved.rowcount != 1:
                return None
            session.commit()
            return target

    def transition_target(self, target_id: str, expected: dict, changes: dict) -> dict | None:
        """Compare the complete stored snapshot before recording an approval or runner result."""
        with Session(self.engine) as session:
            row = session.get(OnboardingRecord, target_id)
            if row is None:
                return None
            record = json.loads(row.payload)
            if any(record.get(key) != value for key, value in expected.items()):
                return None
            record.update(changes)
            result = session.execute(
                update(OnboardingRecord).where(
                    OnboardingRecord.id == target_id, OnboardingRecord.payload == row.payload
                ).values(payload=json.dumps(record))
            )
            session.commit()
            return record if result.rowcount == 1 else None

    # --- Managed inventory (identifiers from trusted scans) ---
    def replace_managed_inventory(
        self, target_id: str, rows: list[dict[str, Any]], *, scan_run_id: str, observed_at: datetime,
        complete: bool, truncated: bool,
    ) -> None:
        """Replace every ManagedResource row of the target and its snapshot metadata in one transaction.

        Each row has ``account_id``, ``region``, ``address``, ``resource_type`` and optional ``resource_id`` / ``arn``.
        """
        with Session(self.engine) as session:
            session.execute(delete(ManagedResource).where(ManagedResource.target_id == target_id))  # type: ignore[arg-type]
            session.add_all(ManagedResource(
                target_id=target_id, account_id=row["account_id"], region=row.get("region") or "", address=row["address"],
                resource_type=row["resource_type"], resource_id=row.get("resource_id"), arn=row.get("arn"),
                scan_run_id=scan_run_id, observed_at=observed_at,
            ) for row in rows)
            session.merge(ManagedInventorySnapshot(
                target_id=target_id, scan_run_id=scan_run_id, observed_at=observed_at, complete=complete,
                truncated=truncated, resource_count=len(rows),
            ))
            session.commit()

    def list_managed_resources(self, account_id: str | None = None, target_id: str | None = None) -> list[ManagedResource]:
        with Session(self.engine) as session:
            stmt = select(ManagedResource)
            if account_id is not None:
                stmt = stmt.where(ManagedResource.account_id == account_id)
            if target_id is not None:
                stmt = stmt.where(ManagedResource.target_id == target_id)
            return list(session.exec(stmt.order_by(ManagedResource.target_id, ManagedResource.address)).all())  # type: ignore[arg-type]

    def get_managed_inventory_snapshot(self, target_id: str) -> dict[str, Any] | None:
        """``{target_id, scan_run_id, observed_at (aware UTC), complete, truncated, resource_count}`` or None."""
        with Session(self.engine) as session:
            row = session.get(ManagedInventorySnapshot, target_id)
            return self._snapshot_dict(row) if row else None

    def list_managed_inventory_snapshots(self) -> dict[str, dict[str, Any]]:
        """Latest snapshot metadata keyed by target id; a target with no stored inventory has no entry."""
        with Session(self.engine) as session:
            return {row.target_id: self._snapshot_dict(row) for row in session.exec(select(ManagedInventorySnapshot)).all()}

    @staticmethod
    def _snapshot_dict(row: ManagedInventorySnapshot) -> dict[str, Any]:
        observed = row.observed_at if row.observed_at.tzinfo else row.observed_at.replace(tzinfo=timezone.utc)
        return {
            "target_id": row.target_id, "scan_run_id": row.scan_run_id, "observed_at": observed,
            "complete": row.complete, "truncated": row.truncated, "resource_count": row.resource_count,
        }



    # --- Unmanaged-resource discovery ---
    DISCOVERY_ACTIVE_KEY = "discovery"

    def start_discovery_run(self, scope: dict[str, Any], *, stale_after: timedelta = timedelta(hours=2)) -> DiscoveryRun | None:
        """Record a new running discovery run, or return None when another one is active.

        A run that has been "running" longer than ``stale_after`` belongs to a process that died; it is failed first.
        """
        now = _utcnow()
        with Session(self.engine, expire_on_commit=False) as session:
            session.execute(update(DiscoveryRun).where(
                DiscoveryRun.active_key == self.DISCOVERY_ACTIVE_KEY, DiscoveryRun.started_at < now - stale_after,
            ).values(status="failed", finished_at=now, active_key=None,
                     error="The run did not finish; its process stopped or restarted."))
            run = DiscoveryRun(started_at=now, active_key=self.DISCOVERY_ACTIVE_KEY, summary_json=json.dumps({"scope": scope}))
            session.add(run)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                return None
            session.refresh(run)
            return run

    def finish_discovery_run(self, run_id: str, status: str, summary: dict[str, Any], error: str | None = None) -> None:
        with Session(self.engine) as session:
            session.execute(update(DiscoveryRun).where(DiscoveryRun.id == run_id).values(
                status=status, finished_at=_utcnow(), active_key=None, error=error,
                summary_json=json.dumps(summary, default=str),
            ))
            session.commit()

    def get_discovery_run(self, run_id: str) -> DiscoveryRun | None:
        with Session(self.engine) as session:
            return session.get(DiscoveryRun, run_id)

    def get_active_discovery_run(self) -> DiscoveryRun | None:
        with Session(self.engine) as session:
            return session.exec(select(DiscoveryRun).where(DiscoveryRun.active_key == self.DISCOVERY_ACTIVE_KEY)).first()

    def list_discovery_runs(self, limit: int = 50) -> list[DiscoveryRun]:
        """Most recent first."""
        with Session(self.engine) as session:
            return list(session.exec(select(DiscoveryRun).order_by(DiscoveryRun.started_at.desc()).limit(limit)).all())  # type: ignore[attr-defined]

    def add_discovery_ignore(self, ignore: DiscoveryIgnore) -> DiscoveryIgnore:
        with Session(self.engine, expire_on_commit=False) as session:
            session.add(ignore)
            session.commit()
            session.refresh(ignore)
            return ignore

    def get_discovery_ignore(self, ignore_id: str) -> DiscoveryIgnore | None:
        with Session(self.engine) as session:
            return session.get(DiscoveryIgnore, ignore_id)

    def list_discovery_ignores(self, *, include_expired: bool = False, now: datetime | None = None) -> list[DiscoveryIgnore]:
        """Newest first. Expired entries (``expires_at`` in the past) are left out unless asked for."""
        now = now or _utcnow()
        with Session(self.engine) as session:
            rows = session.exec(select(DiscoveryIgnore).order_by(DiscoveryIgnore.created_at.desc())).all()  # type: ignore[attr-defined]
        return [row for row in rows if include_expired or ignore_is_active(row, now)]

    def delete_discovery_ignore(self, ignore_id: str) -> bool:
        with Session(self.engine) as session:
            deleted = session.execute(delete(DiscoveryIgnore).where(DiscoveryIgnore.id == ignore_id)).rowcount  # type: ignore[arg-type]
            session.commit()
            return bool(deleted)
    def list_repository_batches(self, repo: str) -> list[RepositoryDecisionBatch]:
        with Session(self.engine) as session:
            return list(session.exec(select(RepositoryDecisionBatch).where(
                RepositoryDecisionBatch.repo == repo.lower()
            ).order_by(RepositoryDecisionBatch.created_at.desc())).all())

    def save_repository_batch(self, batch: RepositoryDecisionBatch) -> RepositoryDecisionBatch:
        batch.updated_at = _utcnow()
        with Session(self.engine, expire_on_commit=False) as session:
            session.add(batch)
            session.commit()
            session.refresh(batch)
            return batch

    # --- Scans ---
    def save_scan(self, scan: dict[str, Any]) -> None:
        started = _parse_dt(scan.get("started_at")) or _utcnow()
        values = {"status": str(scan.get("status") or "running"), "payload_json": json.dumps(scan, default=str),
                  "started_at": started, "updated_at": _utcnow()}
        stmt = insert(ScanRecord).values(id=scan["correlation_id"], **values).on_conflict_do_update(
            index_elements=["id"], set_=values)
        with Session(self.engine) as session:
            session.execute(stmt)
            session.commit()

    def get_scan(self, correlation_id: str) -> dict[str, Any] | None:
        with Session(self.engine) as session:
            row = session.get(ScanRecord, correlation_id)
            return json.loads(row.payload_json) if row else None

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        """Most recent first."""
        with Session(self.engine) as session:
            rows = session.exec(select(ScanRecord).order_by(ScanRecord.started_at.desc()).limit(limit)).all()
            return [json.loads(r.payload_json) for r in rows]
