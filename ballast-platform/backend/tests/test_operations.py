"""Concurrent claims, revision fencing and idempotent publication recovery, offline."""
import asyncio
import copy
import json
import time
import subprocess
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException
from ballast_policy import terraform_plan_to_changeset
from ballast_policy.operation import validate_operation

from app.agents.patcher import build_patch_prompt
from app.agents.prompt_budget import MAX_PROMPT_BYTES, MAX_REQUEST_BYTES, check_budget
from app.config import Settings
from app.models import Finding, Remediation
from app.services.operations import Operations, revision, scope
from app.services.orchestrator import Orchestrator
from app.store import Store


@pytest.fixture
def registry(tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'operations.db'}")
    store.init_db()
    finding = store.save_finding(Finding(address="aws_db_instance.main", resource_type="aws_db_instance",
        repo="example/infra", root_dir="infra", account_id="123456789012", region="ap-south-1",
        fingerprint="reviewed", drift_hash="drift", commit_sha="a" * 40, state_lineage="lineage", state_serial=1))
    settings = Settings(_env_file=None, github_repo="example/infra", github_token="test", dry_run_github=True)
    return store, finding, settings, Operations(store, settings)


def remediation(finding):
    return Remediation(finding_id=finding.id, direction="update_terraform", bound_fingerprint=finding.fingerprint,
                       bound_drift_hash=finding.drift_hash, status="running")


def test_simultaneous_identical_requests_claim_one_operation(registry):
    store, finding, settings, _ = registry
    def claim(_):
        return Operations(Store(str(store.engine.url)), settings).claim(finding, "same-request", remediation(finding))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(claim, range(2)))
    assert sum(acquired for _, _, acquired in results) == 1
    assert results[0][1]["id"] == results[1][1]["id"]


def test_different_request_conflicts_and_published_receipt_is_reused(registry):
    _, finding, _, operations = registry
    key, op, _ = operations.claim(finding, "first", remediation(finding))
    with pytest.raises(HTTPException):
        operations.claim(finding, "different-target", remediation(finding))
    receipt = {**op["remediation"], "pr_number": 7, "status": "pr_open", "patch_diff": "large" * 100000}
    operations.save(key, op, phase="pr_open", remediation=receipt)
    _, repeated, acquired = operations.claim(finding, "first", remediation(finding))
    assert not acquired and operations.remediation(repeated)["pr_number"] == 7
    assert len(json.dumps(operations.read(key)[1])) < 10000  # Large diffs live outside DynamoDB.


@pytest.mark.parametrize("resolved", [False, True])
def test_scan_changes_fence_generation_and_conditional_status_updates(registry, resolved):
    store, finding, _, operations = registry
    key, op, _ = operations.claim(finding, "request", remediation(finding))
    latest = store.get_finding(finding.id)
    if resolved:
        latest.status = "resolved"
    else:
        latest.fingerprint, latest.state_serial = "new-scan", 2
    store.save_finding(latest)
    operations.observe(latest)
    with pytest.raises(HTTPException):
        operations.check(key, op)
    with pytest.raises(HTTPException):
        operations.save(key, op, phase="publishing")
    assert not store.mark_patch_prepared(finding)
    assert store.get_finding(finding.id).status == latest.status


def test_expired_owner_cannot_finalize_after_takeover(registry):
    _, finding, _, operations = registry
    key, old, _ = operations.claim(finding, "request", remediation(finding))
    operations.mutate(key, lambda doc: doc["operation"].update(lease=time.time() - 1))
    _, current, acquired = operations.claim(finding, "request", remediation(finding))
    assert acquired and old["owner"] != current["owner"] and old["id"] == current["id"]
    with pytest.raises(HTTPException):
        operations.save(key, old, phase="pr_open")
    operations.check(key, current)


def test_expired_publication_only_allows_same_operation_recovery(registry):
    _, finding, _, operations = registry
    key, op, _ = operations.claim(finding, "request", remediation(finding))
    operations.save(key, op, phase="publishing", publication="operations/stable-publication")
    operations.mutate(key, lambda doc: doc["operation"].update(lease=time.time() - 1))
    with pytest.raises(HTTPException):
        operations.claim(finding, "new-request", remediation(finding))
    _, resumed, acquired = operations.claim(finding, "request", remediation(finding))
    assert acquired and resumed["phase"] == "publishing" and resumed["publication"] == "operations/stable-publication"


def test_reconfirming_scan_does_not_invalidate_a_claim(registry):
    _, finding, _, operations = registry
    key, op, _ = operations.claim(finding, "request", remediation(finding))
    operations.observe(finding)
    operations.check(key, op)


def test_late_older_scan_cannot_replace_newer_revision(registry):
    _, finding, _, operations = registry
    operations.observe(finding, timestamp="2026-12-02T00:02:00Z")
    newer = finding.model_copy(update={"fingerprint": "newer", "state_serial": 2})
    operations.observe(newer, timestamp="2026-12-02T00:03:00Z")
    operations.observe(finding, timestamp="2026-12-02T00:01:00Z")
    assert operations.read(scope(finding))[1]["revision"] == revision(newer)
    operations.observe(finding, timestamp="2026-12-02T00:04:00Z")  # Lower state serial is also rejected.
    assert operations.read(scope(finding))[1]["revision"] == revision(newer)


def test_equal_timestamp_with_conflicting_evidence_requires_new_scan(registry):
    _, finding, _, operations = registry
    operations.observe(finding, timestamp="2026-12-02T00:02:00Z")
    key, op, _ = operations.claim(finding, "request", remediation(finding))
    changed = finding.model_copy(update={"fingerprint": "changed"})
    operations.observe(changed, timestamp="2026-12-02T00:02:00Z")
    with pytest.raises(HTTPException): operations.check(key, op)
    operations.observe(finding, timestamp="2026-12-02T00:03:00Z")
    operations.check(key, op)


@pytest.mark.asyncio
async def test_ecs_cannot_silently_fall_back_to_local_coordination(registry, monkeypatch):
    store, finding, settings, _ = registry
    monkeypatch.setenv("AWS_EXECUTION_ENV", "AWS_ECS_FARGATE")
    orchestrator = Orchestrator(store, settings)
    with pytest.raises(HTTPException) as error:
        await orchestrator.decide_update_terraform(finding.id, decided_by="test", rationale="")
    assert error.value.status_code == 503


def test_request_id_cannot_be_reused_with_changed_parameters_after_failure(registry):
    _, finding, _, operations = registry
    key, op, _ = operations.claim(finding, "first-payload", remediation(finding), request_id="request-1")
    operations.save(key, op, phase="failed")
    with pytest.raises(HTTPException) as rejected:
        operations.claim(finding, "changed-payload", remediation(finding), request_id="request-1")
    assert rejected.value.status_code == 409
    _, fresh, acquired = operations.claim(finding, "first-payload", remediation(finding), request_id="request-2")
    assert acquired and fresh["id"] != op["id"]


def test_active_semantic_duplicate_with_new_request_id_reuses_original_operation(registry):
    _, finding, _, operations = registry
    key, first, _ = operations.claim(finding, "same-payload", remediation(finding), request_id="browser-1")
    _, duplicate, acquired = operations.claim(finding, "same-payload", remediation(finding), request_id="browser-2")
    assert not acquired and duplicate["id"] == first["id"]
    _, repeated, acquired = operations.claim(finding, "same-payload", remediation(finding), request_id="browser-2")
    assert not acquired and repeated["id"] == first["id"]


def test_revision_requires_exclusive_owner_and_preserves_original_approval(registry):
    _, finding, _, operations = registry
    key, op, _ = operations.claim(finding, "request", remediation(finding))
    operations.save(key, op, phase="pr_open", head_sha="approved-head")
    key, revision_op = operations.acquire_revision(finding, op["id"])
    with pytest.raises(HTTPException):
        operations.acquire_revision(finding, op["id"])
    operations.save(key, revision_op, phase="revision_review_required")
    _, review_op = operations.acquire_revision(finding, op["id"], review=True)
    operations.save(key, review_op, phase="pr_open", head_sha="reviewed-head")
    assert operations.read(key)[1]["operation"]["head_sha"] == "reviewed-head"


def test_recovered_pr_must_have_the_approved_revision_and_repository():
    github = Mock(repo="example/infra")
    record = {"head_sha": "head", "base_sha": "base"}
    pr = {"state": "open", "head": {"sha": "changed", "repo": {"full_name": "example/infra"}}}
    with pytest.raises(HTTPException):
        Orchestrator._validate_recovered_pr(pr, record, github)


def test_dynamodb_adapter_uses_consistent_reads_and_conditional_writes(registry):
    from botocore.exceptions import ClientError
    _, _, _, operations = registry
    client = Mock()
    operations.table = client
    client.get_item.return_value = {"Item": {"version": {"N": "3"}, "payload": {"S": '{"revision":"rev"}'}}}
    assert operations.read("resource") == (3, {"revision": "rev"})
    assert client.get_item.call_args.kwargs["ConsistentRead"] is True
    assert operations.cas("resource", 3, {"revision": "new"})
    assert client.put_item.call_args.kwargs["ConditionExpression"] == "#v = :v"
    client.put_item.side_effect = ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "PutItem")
    assert not operations.cas("resource", 3, {})


@pytest.mark.asyncio
async def test_initial_workflow_rejects_scan_changed_during_generation(registry, monkeypatch):
    from app.agents.patcher import PatchResult
    from ballast_policy import drift_hash, redact_plan
    store, finding, settings, _ = registry
    settings = settings.model_copy(update={"github_repo": "", "github_token": ""})
    plan = redact_plan({"resource_drift": [{"address": finding.address, "type": finding.resource_type,
        "change": {"before": {"backup_retention_period": 1}, "after": {"backup_retention_period": 7}}}]})
    plan = terraform_plan_to_changeset(plan)
    finding.redacted_plan_json = json.dumps(plan.to_dict())
    finding.changes_json = json.dumps([{"path": "backup_retention_period", "before": 1, "after": 7}])
    finding.drift_hash = drift_hash(plan, [finding.address])
    store.save_finding(finding)
    orchestrator = Orchestrator(store, settings)
    def prepare(work, *_):
        (work / "infra").mkdir(parents=True)
        (work / "infra/main.tf").write_text('resource "aws_db_instance" "main" { backup_retention_period = 1 }\n')
        subprocess.run(["git", "init", "-q", str(work)], check=True)
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "-c", "user.name=Test", "-c", "user.email=t@local",
                        "commit", "-qm", "fixture"], check=True)
    async def generate(**_):
        latest = store.get_finding(finding.id)
        latest.status = "resolved"
        store.save_finding(latest)
        orchestrator.operations.observe(latest)
        return PatchResult("patch", "diff", ["infra/main.tf"])
    monkeypatch.setattr(orchestrator, "_prepare_repo_workspace", prepare)
    monkeypatch.setattr(orchestrator, "_validate_and_scan_patch_files", lambda *_args, **_kwargs: ({"infra/main.tf"}, []))
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", AsyncMock(side_effect=generate))
    publish = AsyncMock()
    monkeypatch.setattr(orchestrator, "_commit_push_and_open_pr", publish)
    with pytest.raises(HTTPException) as rejected:
        await orchestrator.decide_update_terraform(finding.id, decided_by="test", rationale="", expected_fingerprint=finding.fingerprint)
    assert rejected.value.status_code == 409
    publish.assert_not_awaited()
    assert store.get_finding(finding.id).status == "resolved"


@pytest.mark.asyncio
async def test_lost_pr_creation_response_recovers_same_pr_without_second_create(registry, tmp_path, monkeypatch):
    store, finding, settings, operations = registry
    settings = settings.model_copy(update={"dry_run_github": False})
    orchestrator = Orchestrator(store, settings)
    key, op, _ = operations.claim(finding, "request", remediation(finding))
    branch, head = "ballast/drift-fix-existing", "b" * 40
    record = {"repo": finding.repo, "finding_id": finding.id, "head_sha": head, "base_sha": finding.commit_sha,
              "expected_fingerprint": finding.fingerprint, "created_at": "fixed-time"}
    publication = operations.put_artifact(json.dumps({"approval": record, "branch": branch, "summary": "patch",
                                                       "rationale": "approved", "bundle": "unused"}).encode(), op["id"])
    operations.save(key, op, phase="publishing", publication=publication)
    pr = {"number": 7, "html_url": "https://example/7", "state": "open",
          "head": {"sha": head, "repo": {"full_name": finding.repo}},
          "base": {"sha": finding.commit_sha, "repo": {"full_name": finding.repo}}}
    github = Mock(repo=finding.repo)
    github.find_branch_pull_request = AsyncMock(side_effect=[None, pr, pr])
    github.open_pull_request = AsyncMock(side_effect=TimeoutError("response lost"))
    monkeypatch.setattr(orchestrator, "_gh", lambda *_: github)
    monkeypatch.setattr(orchestrator, "_push_publication", AsyncMock())
    approval_write = Mock()
    monkeypatch.setattr(orchestrator, "_write_s3_approval_record", approval_write)
    first = await orchestrator._recover_publication(finding, key, op, work_dir=tmp_path)
    second = await orchestrator._recover_publication(finding, key, op, work_dir=tmp_path)
    assert first[0]["number"] == second[0]["number"] == 7
    github.open_pull_request.assert_awaited_once()
    approval_write.assert_called_once()
    assert approval_write.call_args.args[-1]["created_at"] == "fixed-time"


@pytest.mark.asyncio
async def test_recovery_records_a_closed_pr_without_reopening_or_duplicate_insert(registry, monkeypatch):
    store, finding, settings, operations = registry
    orchestrator = Orchestrator(store, settings)
    rem = store.save_remediation(remediation(finding))
    key, op, _ = operations.claim(finding, "request", rem)
    record = {"head_sha": "head", "base_sha": "base"}
    blob = operations.put_artifact(json.dumps({"approval": record, "branch": "branch"}).encode(), op["id"])
    operations.save(key, op, phase="publishing", publication=blob)
    github = Mock(repo=finding.repo)
    github.find_branch_pull_request = AsyncMock(return_value={"state": "closed", "number": 7,
        "html_url": "https://example/7", "merged_at": None})
    github.open_pull_request = AsyncMock()
    monkeypatch.setattr(orchestrator, "_gh", lambda *_: github)
    with pytest.raises(HTTPException) as closed:
        await orchestrator._recover_publication(finding, key, op)
    assert closed.value.status_code == 409
    assert operations.read(key)[1]["operation"]["phase"] == "pr_closed"
    assert store.get_remediation(rem.id).status == "pr_closed"
    assert store.get_remediation(rem.id).pr_number == 7
    github.open_pull_request.assert_not_awaited()


@pytest.mark.asyncio
async def test_missing_remote_branch_recovers_from_durable_bundle_after_s3_timeout(registry, tmp_path, monkeypatch):
    store, finding, settings, operations = registry
    bare, seed, work = tmp_path / "origin.git", tmp_path / "seed", tmp_path / "work"
    def git(*args, cwd=None):
        return subprocess.check_output(["git", *(["-C", str(cwd)] if cwd else []), *map(str, args)], text=True).strip()
    git("init", "--bare", "-q", bare)
    git("init", "-q", "-b", "master", seed)
    git("config", "user.name", "Test", cwd=seed)
    git("config", "user.email", "test@example.com", cwd=seed)
    (seed / "README").write_text("fixture")
    git("add", ".", cwd=seed); git("commit", "-qm", "initial", cwd=seed)
    (seed / "infra").mkdir()
    (seed / "infra/main.tf").write_text('resource "aws_db_instance" "main" {\nbackup_retention_period = 1\n}\n')
    git("add", ".", cwd=seed); git("commit", "-qm", "database", cwd=seed)
    git("push", "-q", bare, "HEAD:refs/heads/master", cwd=seed)
    finding.commit_sha = git("rev-parse", "HEAD", cwd=seed)
    store.save_finding(finding)
    operations.observe(finding)
    rem = remediation(finding)
    rem.branch_name = f"ballast/drift-fix-{finding.id}-{rem.id}"
    key, op, _ = operations.claim(finding, "request", rem)
    git("clone", "-q", "--depth", "1", bare.as_uri(), work)
    git("checkout", "-qb", rem.branch_name, cwd=work)
    (work / "infra/main.tf").write_text('resource "aws_db_instance" "main" {\nbackup_retention_period = 7\n}\n')
    orchestrator = Orchestrator(store, settings.model_copy(update={"dry_run_github": False}))
    github = Mock(repo=finding.repo, default_branch="master")
    github.find_branch_pull_request = AsyncMock(return_value=None)
    async def branch_head(branch):
        output = git("ls-remote", bare, f"refs/heads/{branch}")
        return output.split()[0] if output else None
    github.get_branch_head = AsyncMock(side_effect=branch_head)
    async def create_pr(**kwargs):
        return {"number": 7, "html_url": "https://example/7", "state": "open",
                "head": {"sha": await branch_head(kwargs["head"]), "repo": {"full_name": finding.repo}},
                "base": {"sha": finding.commit_sha, "repo": {"full_name": finding.repo}}}
    github.open_pull_request = AsyncMock(side_effect=create_pr)
    monkeypatch.setattr(orchestrator, "_gh", lambda *_: github)
    def authenticated(args, *_):
        args = [str(bare) if str(arg).startswith("https://github.com/") else arg for arg in args]
        if args[3] in ("fetch", "push"):
            args = [str(bare) if arg == "origin" else arg for arg in args]
        subprocess.run(args, check=True, capture_output=True)
    monkeypatch.setattr(orchestrator, "_run_authenticated_git", authenticated)
    approval = Mock(side_effect=[TimeoutError("S3 response lost"), None])
    monkeypatch.setattr(orchestrator, "_write_s3_approval_record", approval)
    with pytest.raises(TimeoutError):
        await orchestrator._commit_push_and_open_pr(work, rem.branch_name, finding, decided_by="test", rationale="approved",
            patch_summary="adopt retention", verified_files={"infra/main.tf"}, operation=(key, op))
    assert op["phase"] == "publishing"
    assert not await branch_head(rem.branch_name)
    pr, base, head, record = await orchestrator._recover_publication(finding, key, op)
    assert pr["number"] == 7 and await branch_head(rem.branch_name) == head
    assert base == finding.commit_sha
    assert approval.call_args_list[0].args[-1] == approval.call_args_list[1].args[-1] == record
    github.open_pull_request.assert_awaited_once()


@pytest.mark.parametrize("mutation", ["revision", "resolved", "phase", "head", "owner_operation"])
def test_ci_rejects_stale_or_superseded_operation(mutation):
    intent = {"operation_key": "key", "operation_id": "op", "operation_revision": "revision",
              "head_sha": "head", "base_sha": "base"}
    doc = {"revision": "revision", "resolved": False, "operation": {
        "id": "op", "revision": "revision", "phase": "pr_open", "head_sha": "head", "base_sha": "base"}}
    validate_operation(intent, doc)
    if mutation == "revision": doc["revision"] = "new"
    elif mutation == "resolved": doc["resolved"] = True
    elif mutation == "phase": doc["operation"]["phase"] = "revision_review_required"
    elif mutation == "head": doc["operation"]["head_sha"] = "other"
    else: doc["operation"]["id"] = "different-operation"
    with pytest.raises(ValueError): validate_operation(intent, doc)


def test_partial_operation_metadata_fails_closed(monkeypatch):
    from ballast_policy.operation import validate_current_operation
    read = Mock()
    monkeypatch.setattr("ballast_policy.operation.subprocess.check_output", read)
    validate_current_operation({"version": "1.0"}, "ap-south-1")
    read.assert_not_called()
    with pytest.raises(ValueError):
        validate_current_operation({"operation_id": "incomplete"}, "ap-south-1")
    read.assert_not_called()


def test_large_optional_context_is_bounded_and_required_targets_are_not_cut():
    approval = {"address": "aws_db_instance.main", "path": ["backup_retention_period"], "intended": 1, "live": 7}
    plan = {"resource_changes": [{"address": approval["address"], "change": {
        "before": {"description": "x" * 500000}, "after": {"description": "x" * 500000}}}]}
    finding = Finding(address=approval["address"], resource_type="aws_db_instance", root_dir="infra",
                      redacted_plan_json=json.dumps(terraform_plan_to_changeset(plan).to_dict()),
                      fingerprint="fp", drift_hash="hash")
    prompt = build_patch_prompt(finding, approved_adoptions=[approval])
    assert len(prompt.encode()) < MAX_PROMPT_BYTES and "entries omitted for size: 1" in prompt
    assert '"approved_target_value": 7' in prompt
    with pytest.raises(ValueError, match="not truncated"):
        build_patch_prompt(finding, approved_adoptions=[{**approval, "live": "x" * MAX_PROMPT_BYTES}])
    with pytest.raises(ValueError):
        check_budget({"tool_output": "x" * MAX_REQUEST_BYTES}, MAX_REQUEST_BYTES)


def test_scope_supports_repo_root_dot_and_named_workspaces():
    from app.services.operations import scope

    f_default = Finding(
        address="aws_instance.app",
        resource_type="aws_instance",
        repo="org/app-infra",
        account_id="123456789012",
        region="us-east-1",
        root_dir=".",
        workspace="default",
        drift_hash="h",
        fingerprint="fp",
    )
    f_prod = f_default.model_copy(update={"workspace": "prod"})
    f_subdir = f_default.model_copy(update={"root_dir": "envs/prod"})
    assert len(scope(f_default)) == 64
    assert scope(f_default) != scope(f_prod)
    assert scope(f_default) != scope(f_subdir)


@pytest.mark.asyncio
async def test_revising_cancellation_observe_closed_and_lease_takeover(registry):
    store, finding, settings, operations = registry
    rem = store.save_remediation(remediation(finding))
    key, op, _ = operations.claim(finding, "request", rem)
    operations.save(key, op, phase="pr_open", head_sha="approved-head")
    orchestrator = Orchestrator(store, settings)

    # 1. CancelledError inside _approval_owner moves revising -> revision_review_required
    with pytest.raises(asyncio.CancelledError):
        async with orchestrator._approval_owner(finding, rem):
            assert operations.read(key)[1]["operation"]["phase"] == "revising"
            raise asyncio.CancelledError()
    assert operations.read(key)[1]["operation"]["phase"] == "revision_review_required"

    # 2. Expired revising lease can be taken over by acquire_revision
    _, rev_op = operations.acquire_revision(finding, rem.id, review=True)
    assert rev_op["phase"] == "revising"
    operations.mutate(key, lambda doc: doc["operation"].update(lease=time.time() - 1))
    _, taken_over = operations.acquire_revision(finding, rem.id)
    assert taken_over["owner"] != rev_op["owner"] and taken_over["phase"] == "revising"

    # 3. closed() moves revising and publishing ops to pr_closed/pr_merged
    operations.closed(finding, rem, "pr_merged")
    assert operations.read(key)[1]["operation"]["phase"] == "pr_merged"

    # 4. observe() moves revising (and expired publishing) ops to stale on revision change
    f2 = store.save_finding(Finding(
        address="aws_db_instance.other", resource_type="aws_db_instance",
        repo="example/infra", root_dir="infra", account_id="123456789012", region="ap-south-1",
        fingerprint="fp1", drift_hash="dh1", commit_sha="a" * 40, state_lineage="lineage", state_serial=1,
    ))
    rem2 = store.save_remediation(remediation(f2))
    k2, op2, _ = operations.claim(f2, "req2", rem2)
    operations.save(k2, op2, phase="revising")
    f2_newer = f2.model_copy(update={"fingerprint": "fp2", "state_serial": 2})
    operations.observe(f2_newer)
    assert operations.read(k2)[1]["operation"]["phase"] == "stale"

    f3 = store.save_finding(Finding(
        address="aws_db_instance.pub", resource_type="aws_db_instance",
        repo="example/infra", root_dir="infra", account_id="123456789012", region="ap-south-1",
        fingerprint="fp1", drift_hash="dh1", commit_sha="a" * 40, state_lineage="lineage", state_serial=1,
    ))
    rem3 = store.save_remediation(remediation(f3))
    k3, op3, _ = operations.claim(f3, "req3", rem3)
    operations.save(k3, op3, phase="publishing")
    operations.mutate(k3, lambda doc: doc["operation"].update(lease=time.time() - 1))
    operations.observe(f3.model_copy(update={"fingerprint": "fp2", "state_serial": 2}))
    assert operations.read(k3)[1]["operation"]["phase"] == "stale"


def test_store_wal_busy_timeout_and_conditional_restore_resolve(tmp_path):
    from sqlalchemy import text

    store = Store(f"sqlite:///{tmp_path / 'wal.db'}")
    store.init_db()
    with store.engine.connect() as conn:
        journal = conn.execute(text("PRAGMA journal_mode")).scalar_one()
        busy_timeout = conn.execute(text("PRAGMA busy_timeout")).scalar_one()
    assert str(journal).lower() == "wal"
    assert int(busy_timeout) == 5000

    f_match = store.save_finding(Finding(
        address="aws_instance.match", resource_type="aws_instance",
        fingerprint="fp-match", drift_hash="dh", status="remediating",
    ))
    f_stale = store.save_finding(Finding(
        address="aws_instance.stale", resource_type="aws_instance",
        fingerprint="fp-new", drift_hash="dh", status="remediating",
    ))
    f_not_remediating = store.save_finding(Finding(
        address="aws_instance.open", resource_type="aws_instance",
        fingerprint="fp-open", drift_hash="dh", status="open",
    ))
    r1 = Remediation(finding_id=f_match.id, direction="restore", status="succeeded", bound_fingerprint="fp-match", bound_drift_hash="dh")
    r2 = Remediation(finding_id=f_stale.id, direction="restore", status="succeeded", bound_fingerprint="fp-old", bound_drift_hash="dh")
    r3 = Remediation(finding_id=f_not_remediating.id, direction="restore", status="succeeded", bound_fingerprint="fp-open", bound_drift_hash="dh")

    f_match.status = "resolved"
    f_stale_copy = f_stale.model_copy(update={"fingerprint": "fp-old", "status": "resolved"})
    f_not_remediating.status = "resolved"

    store.save_restore_batch([f_match, f_stale_copy, f_not_remediating], [r1, r2, r3])
    assert store.get_finding(f_match.id).status == "resolved"
    assert store.get_finding(f_stale.id).status == "remediating"
    assert store.get_finding(f_not_remediating.id).status == "open"
