"""Durable resource claims, revision fencing and immutable publication artifacts."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import time
from pathlib import PurePosixPath
from datetime import datetime
from uuid import uuid4

import boto3
from botocore.exceptions import ClientError
from botocore.config import Config
from fastapi import HTTPException
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session

from ..models import OperationArtifact, OperationState

LEASE_SECONDS = 300
TERMINAL_PHASES = ("failed", "stale", "pr_closed", "pr_merged")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def scope(finding):
    raw = (finding.root_dir or "").replace("\\", "/").strip()
    if raw in (".", "./"):
        root_str = "."
    else:
        root = PurePosixPath(raw.strip("/"))
        if not raw or raw.startswith("/") or root.is_absolute() or ".." in root.parts or not root.parts:
            raise ValueError("Operation requires a valid relative Terraform root.")
        root_str = root.as_posix()
    workspace = (getattr(finding, "workspace", None) or "default").strip() or "default"
    engine = (getattr(finding, "engine", None) or "terraform").strip().lower() or "terraform"
    parts = [finding.repo.lower().strip(), finding.account_id, finding.region, root_str, workspace, finding.address]
    if engine != "terraform":
        parts.append(engine)
    return digest(parts)


def revision(finding):
    engine = (getattr(finding, "engine", None) or "terraform").strip().lower() or "terraform"
    state_digest = getattr(finding, "state_digest", None)
    parts = [finding.fingerprint, finding.drift_hash, finding.commit_sha, finding.state_lineage, finding.state_serial]
    if engine != "terraform":
        parts.append(engine)
    if state_digest is not None:
        parts.append(state_digest)
    return digest(parts)


class Operations:
    def __init__(self, store, settings):
        self.store, self.settings = store, settings
        options = {"region_name": settings.aws_region, "config": Config(connect_timeout=5, read_timeout=15, retries={"max_attempts": 2})}
        self.table = boto3.client("dynamodb", **options) if settings.operation_table else None
        self.s3 = boto3.client("s3", **options) if self.table else None

    def read(self, key):
        if self.table:
            item = self.table.get_item(TableName=self.settings.operation_table, Key={"key": {"S": key}}, ConsistentRead=True).get("Item")
            return (int(item["version"]["N"]), json.loads(item["payload"]["S"])) if item else (0, {})
        with Session(self.store.engine) as session:
            row = session.get(OperationState, key)
            return (row.version, json.loads(row.payload)) if row else (0, {})

    def cas(self, key, version, document):
        payload = json.dumps(document, separators=(",", ":"))
        if self.table:
            try:
                self.table.put_item(TableName=self.settings.operation_table,
                    Item={"key": {"S": key}, "version": {"N": str(version + 1)}, "payload": {"S": payload}},
                    ConditionExpression="attribute_not_exists(#k)" if not version else "#v = :v",
                    ExpressionAttributeNames={"#k": "key"} if not version else {"#v": "version"},
                    **({} if not version else {"ExpressionAttributeValues": {":v": {"N": str(version)}}}))
                return True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                    return False
                raise
        with Session(self.store.engine) as session:
            try:
                if not version:
                    session.add(OperationState(key=key, version=1, payload=payload))
                    session.commit()
                    return True
                changed = session.execute(update(OperationState).where(OperationState.key == key,
                    OperationState.version == version).values(version=version + 1, payload=payload)).rowcount
                session.commit()
                return bool(changed)
            except IntegrityError:
                session.rollback()
                return False

    def mutate(self, key, change):
        for _ in range(20):
            version, doc = self.read(key)
            result = change(doc)
            if self.cas(key, version, doc):
                return result
        raise HTTPException(409, "Resource operation changed repeatedly. Reload its status.")

    def observe(self, finding, *, timestamp=None, state_serial=None):
        timestamp = timestamp or json.loads(finding.redacted_plan_json or "{}").get("timestamp")
        if timestamp:
            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError("Missing timezone")
                observed = parsed.timestamp()
            except (ValueError, TypeError, AttributeError):
                raise HTTPException(409, "Sync a scan with a valid plan timestamp.") from None
        elif self.table:
            raise HTTPException(409, "Sync a CI scan with a plan timestamp before enabling coordinated patches.")
        else:
            observed = time.time()  # Offline/local fixtures have no CI timestamp.
        serial = finding.state_serial if state_serial is None else state_serial
        def change(doc):
            prior = doc.get("scan", {})
            if observed < prior.get("timestamp", 0):
                return
            if (finding.state_lineage == prior.get("lineage") and serial is not None
                    and prior.get("serial") is not None and serial < prior["serial"]):
                return
            if observed == prior.get("timestamp") and doc.get("revision") != revision(finding):
                doc["conflicted"] = True
                return
            doc["conflicted"] = False
            doc["scan"] = {"timestamp": observed, "lineage": finding.state_lineage, "serial": serial}
            doc.update(revision=revision(finding), resolved=finding.status == "resolved")
            op = doc.get("operation")
            if op and (op["revision"] != doc["revision"] or doc["resolved"]):
                if op["phase"] in ("pr_open", "revising", "revision_review_required", "publication_review_required") or (
                    op["phase"] == "publishing" and op.get("lease", 0) <= time.time()
                ):
                    op["phase"] = "stale"
                    op["terminal_at"] = time.time()
        self.mutate(scope(finding), change)

    def claim(self, finding, request, remediation, *, request_id=None):
        key, bound, owner = scope(finding), revision(finding), uuid4().hex
        prior_request = False
        consumed = False
        if request_id:
            request_key = "request:" + digest([key, request_id])
            for _ in range(20):
                version, receipt = self.read(request_key)
                if version:
                    if receipt["request"] != request:
                        raise HTTPException(409, "The request_id was already used with different parameters.")
                    remediation.id = receipt["id"]
                    prior_request = True
                    consumed = receipt.get("consumed", False)
                    break
                if self.cas(request_key, 0, {"request": request, "id": remediation.id}):
                    break
            else:
                raise HTTPException(409, "Request identity changed repeatedly.")
            remediation.branch_name = f"ballast/drift-fix-{finding.id}-{remediation.id}"
        def change(doc):
            if not doc and self.table:
                raise HTTPException(409, "Sync a fresh scan before starting a coordinated patch.")
            if doc and (doc["revision"] != bound or doc.get("resolved") or doc.get("conflicted")):
                raise HTTPException(409, "The reviewed evidence changed. Sync and review the finding again.")
            doc.setdefault("revision", bound)
            op = doc.get("operation")
            if prior_request and consumed and op and op["id"] != remediation.id:
                raise HTTPException(409, {"message": "This request belongs to an earlier attempt. Review its status; use a new request_id for a new decision.", "remediation_id": remediation.id})
            if op:
                same = op["request"] == request and op["revision"] == bound
                active = op["phase"] not in TERMINAL_PHASES
                if not active and same and request_id and op.get("request_id") != request_id and not consumed:
                    same = False  # Explicitly requested retry after a definitive terminal result.
                if active and not same:
                    raise HTTPException(409, {"message": "A different operation already owns this resource.", "remediation_id": op["remediation"]["id"]})
                if same and (op["phase"] != "generating" or op["lease"] > time.time()):
                    # Published, failed, or currently running requests are idempotent.
                    # Publishing can be recovered only after its owner's lease expires.
                    if op["phase"] != "publishing" or op["lease"] > time.time():
                        return (copy.deepcopy(op), False)
                if active and op["lease"] > time.time():
                    raise HTTPException(409, "An operation is still active.")
                if same and op["phase"] in ("publishing", "generating"):
                    op.update(owner=owner, lease=time.time() + LEASE_SECONDS)
                    return (copy.deepcopy(op), True)
                # Preserve terminal receipts when the resource starts another attempt.
                # No TTL: these small tombstones also prevent unsafe artifact collection.
                retired = copy.deepcopy(op)
                retired.setdefault("terminal_at", time.time())
                self.cas("retired:" + op["id"], 0, {"operation": retired})
            op = {"id": remediation.id, "request": request, "revision": bound, "owner": owner,
                  "request_id": request_id,
                  "lease": time.time() + LEASE_SECONDS, "phase": "generating",
                  "remediation": remediation.model_dump(mode="json")}
            doc["operation"] = op
            return (copy.deepcopy(op), True)
        result = self.mutate(key, change)
        if request_id:
            def bind(receipt):
                receipt.update(id=result[0]["id"], consumed=True)
            self.mutate(request_key, bind)
        return key, *result

    def check(self, key, op):
        _, doc = self.read(key)
        current = doc.get("operation", {})
        if (current.get("owner") != op["owner"] or current.get("id") != op["id"]
                or current.get("lease", 0) <= time.time()):
            raise HTTPException(409, "Operation ownership expired or changed. Reload its status.")
        if doc.get("revision") != op["revision"] or doc.get("resolved") or doc.get("conflicted"):
            raise HTTPException(409, "Evidence changed while preparing this proposal. Review a fresh scan.")

    def save(self, key, op, *, phase=None, **values):
        if "remediation" in values:
            full = values["remediation"]
            values["remediation_artifact"] = self.put_artifact(json.dumps(full).encode(), op["id"])
            values["remediation"] = {k: v for k, v in full.items()
                                     if k not in ("patch_diff", "patch_summary", "approval_record_json", "edit_plan_json")}
        def change(doc):
            current = doc.get("operation", {})
            if current.get("owner") != op["owner"] or current.get("id") != op["id"]:
                raise HTTPException(409, "Operation ownership changed.")
            if current.get("phase") in TERMINAL_PHASES:
                raise HTTPException(409, "This operation finished. Start a new approved attempt.")
            if phase in ("publishing", "pr_open") and (doc.get("revision") != op["revision"] or doc.get("resolved") or doc.get("conflicted")
                                                       or current.get("lease", 0) <= time.time()):
                raise HTTPException(409, "Operation evidence or ownership expired before publication.")
            current.update(values)
            if phase:
                current["phase"] = phase
                if phase in TERMINAL_PHASES:
                    current["terminal_at"] = time.time()
            current["lease"] = time.time() + LEASE_SECONDS
            return copy.deepcopy(current)
        op.update(self.mutate(key, change))

    def remediation(self, op):
        if self.read("cleanup:" + op["id"])[0]:
            return op["remediation"]
        try:
            full = json.loads(self.get_artifact(op["remediation_artifact"])) if op.get("remediation_artifact") else {}
            return {**full, **op["remediation"]}
        except (ClientError, HTTPException):
            # Cleanup may have started between the marker check and object read.
            if self.read("cleanup:" + op["id"])[0]:
                return op["remediation"]
            raise

    def closed(self, finding, remediation, status):
        if status not in ("pr_closed", "pr_merged"):
            raise ValueError("A verified PR closure is required.")
        key = scope(finding)
        def change(doc):
            op = doc.get("operation")
            if op and op["id"] == remediation.id and op["phase"] in (
                "pr_open",
                "stale",
                "revising",
                "publishing",
                "publication_review_required",
                "revision_review_required",
            ):
                op["phase"] = status
                op["terminal_at"] = time.time()
                op["remediation"]["status"] = status
        self.mutate(key, change)
        archived_key = "retired:" + remediation.id
        if self.read(archived_key)[0]:
            self.mutate(archived_key, change)

    def acquire_revision(self, finding, remediation_id, *, review=False):
        key = scope(finding)
        owner = uuid4().hex
        def change(doc):
            op = doc.get("operation")
            if not op or op["id"] != remediation_id:
                if self.table:
                    raise HTTPException(409, "Legacy proposal needs a fresh coordinated approval before revision.")
                return None  # Offline/legacy tests retain the existing SHA and evidence guards.
            permitted = ("pr_open", "revision_review_required") if review else ("pr_open",)
            revising_expired = op["phase"] == "revising" and op.get("lease", 0) <= time.time()
            if (
                doc.get("revision") != revision(finding)
                or doc.get("resolved")
                or doc.get("conflicted")
                or (op["phase"] not in permitted and not revising_expired)
            ):
                raise HTTPException(409, "This proposal is stale or another operation is active.")
            op.update(owner=owner, lease=time.time() + LEASE_SECONDS, phase="revising")
            return copy.deepcopy(op)
        return key, self.mutate(key, change)

    def put_artifact(self, data, operation_id):
        if not re.fullmatch(r"rem_[0-9a-f]{10}", operation_id):
            raise ValueError("Invalid operation artifact owner.")
        key = f"operations/{operation_id}/" + uuid4().hex
        if self.s3:
            self.s3.put_object(Bucket=self.settings.drift_report_bucket, Key=key, Body=data,
                               IfNoneMatch="*", ServerSideEncryption="AES256")
        else:
            with Session(self.store.engine) as session:
                session.add(OperationArtifact(key=key, payload=base64.b64encode(data).decode()))
                session.commit()
        return key

    def get_artifact(self, key):
        if not key.startswith("operations/"):
            raise ValueError("Invalid operation artifact reference.")
        if self.s3:
            response = self.s3.get_object(Bucket=self.settings.drift_report_bucket, Key=key)
            try:
                return response["Body"].read()
            finally:
                response["Body"].close()
        with Session(self.store.engine) as session:
            row = session.get(OperationArtifact, key)
            if not row:
                raise HTTPException(409, "Operation recovery artifact is missing.")
            return base64.b64decode(row.payload)
