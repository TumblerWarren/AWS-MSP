from datetime import datetime, timezone

import pytest

from app.config import Settings
from app.models import Finding
from app.services.orchestrator import Orchestrator
from app.store import Store


@pytest.mark.parametrize("case", ["clean", "adopted", "first_scan", "wrong_root", "stale", "different_instance", "incomplete", "missing_address", "untrusted_branch", "direct_ingest"])
def test_workflow_resolution_requires_fresh_matching_resource(tmp_path, case):
    store = Store(f"sqlite:///{tmp_path / 'findings.db'}")
    store.init_db()
    repo = "example/infra"
    orchestrator = Orchestrator(store, Settings(github_repo=repo, github_default_branch="main"))
    finding = Finding(
        repo=repo, account_id="123456789012", region="ap-south-1", root_dir="ec2", address="aws_instance.app",
        resource_type="aws_instance", resource_id="i-123", state_lineage="lineage", state_serial=4,
        fingerprint="fingerprint", drift_hash="hash",
    )
    if case != "first_scan":
        finding = store.save_finding(finding)
    resource_id = "i-another" if case == "different_instance" else "i-123"
    observed = datetime.now(timezone.utc).isoformat() if case != "stale" else "2020-01-01T00:00:00Z"
    plan = {
        "complete": case != "incomplete", "errored": False, "timestamp": observed, "resource_drift": [],
        "ballast_redacted": True, "resource_changes": [] if case == "missing_address" else [{
            "address": finding.address, "type": finding.resource_type, "mode": "managed",
            "change": {"actions": ["no-op"], "before": {"id": resource_id}, "after": {"id": resource_id}},
        }],
    }
    if case in {"adopted", "first_scan"}:
        plan["resource_changes"][0]["change"].update(before={"id": resource_id, "disabled": True}, after={"id": resource_id, "disabled": True})
        plan["resource_drift"] = [{"address": finding.address, "type": finding.resource_type, "name": "app", "mode": "managed",
                                   "change": {"actions": ["update"], "before": {"id": resource_id, "disabled": False},
                                              "after": {"id": resource_id, "disabled": True}}}]
    meta = dict(workflow="drift-check", root_dir="network" if case == "wrong_root" else "ec2",
                commit_sha="sha", state_lineage="lineage", state_serial=4, ref="refs/heads/main",
                account_id=finding.account_id, region=finding.region, run_id="123")
    run = dict(id=123, conclusion="success", status="completed", head_sha="sha",
               head_branch="feature" if case == "untrusted_branch" else "main")
    if case == "direct_ingest":
        orchestrator.ingest_plan(plan, {**meta, "repo": repo})
    else:
        orchestrator._ingest_workflow_report(plan, meta, repo, run)
    if case == "first_scan":
        assert store.list_findings() == []
        return
    assert store.get_finding(finding.id).status == ("resolved" if case in {"clean", "adopted"} else "open")
    assert len(store.list_audit(finding.id)) == int(case in {"clean", "adopted"})


def _central_ingest(tmp_path):
    """A verified central target plus a function that ingests a trusted-looking report for it."""
    from test_central_runner import reviewed_identity
    from test_restore_autonomy import REVIEWED, TF_TARGET

    cfg = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'inventory.db'}",
                   github_repo=TF_TARGET["repo"], github_default_branch="main", github_token="test")
    store = Store(cfg.database_url)
    store.init_db()
    other = {**TF_TARGET, "id": "other", "root_dir": "other", "account_id": "999999999999"}
    store.insert_targets([TF_TARGET, other])
    orchestrator = Orchestrator(store, cfg)
    payload = orchestrator._target_payload(TF_TARGET)

    def ingest(run_id, inventory="default", *, serial=4, reviewed_serial=None, conclusion="success", generated_at=None, **extra):
        meta = {"target_id": TF_TARGET["id"], "repo": TF_TARGET["repo"], "root_dir": ".", "workspace": "default",
                "account_id": TF_TARGET["account_id"], "region": TF_TARGET["region"], "state_lineage": "lin",
                "state_serial": serial, "commit_sha": REVIEWED, "workflow": "central-drift-check", "run_id": str(run_id),
                "ref": "refs/heads/main", "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
                "reviewed_identity": reviewed_identity(payload, "lin", serial if reviewed_serial is None else reviewed_serial, None)}
        if inventory == "default":
            inventory = {"complete": True, "truncated": False, "resources": [
                {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket", "id": "acme-logs", "arn": "arn:aws:s3:::acme-logs"},
                {"address": 'module.net.aws_security_group.web["a"]', "type": "aws_security_group", "id": "sg-1",
                 "arn": "arn:aws:ec2:eu-west-1:222222222222:security-group/sg-1"},
                {"address": "aws_vpc.main", "type": "aws_vpc", "id": "vpc-1", "arn": None},
            ]}
        if inventory is not None:
            meta["managed_inventory"] = inventory
        plan = {"complete": True, "errored": False, "ballast_redacted": True, "resource_drift": [], "resource_changes": [],
                "timestamp": datetime.now(timezone.utc).isoformat()}
        run = {"head_branch": "main", "id": run_id, "status": "completed", "conclusion": conclusion}
        orchestrator._ingest_workflow_report(plan, {**meta, **extra}, TF_TARGET["repo"], run)

    return store, ingest


def test_trusted_ingest_replaces_the_managed_inventory_per_target(tmp_path):
    store, ingest = _central_ingest(tmp_path)
    store.replace_managed_inventory("other", [{"account_id": "999999999999", "region": "us-east-1", "address": "aws_vpc.o",
                                               "resource_type": "aws_vpc", "resource_id": "vpc-o"}],
                                    scan_run_id="1", observed_at=datetime.now(timezone.utc), complete=True, truncated=False)
    observed = "2026-01-02T03:04:05+00:00"
    ingest(17, generated_at=observed)
    rows = store.list_managed_resources(target_id="target")
    assert {(r.address, r.resource_type, r.resource_id, r.arn, r.account_id, r.region, r.scan_run_id) for r in rows} == {
        ("aws_s3_bucket.logs", "aws_s3_bucket", "acme-logs", "arn:aws:s3:::acme-logs", "123456789012", "us-east-1", "17"),
        # The ARN names the account and region when it has them (a provider alias can deploy elsewhere).
        ('module.net.aws_security_group.web["a"]', "aws_security_group", "sg-1",
         "arn:aws:ec2:eu-west-1:222222222222:security-group/sg-1", "222222222222", "eu-west-1", "17"),
        ("aws_vpc.main", "aws_vpc", "vpc-1", None, "123456789012", "us-east-1", "17"),
    }
    assert {r.observed_at.replace(tzinfo=timezone.utc) for r in rows} == {datetime.fromisoformat(observed)}
    snapshot = store.get_managed_inventory_snapshot("target")
    assert snapshot == {"target_id": "target", "scan_run_id": "17", "observed_at": datetime.fromisoformat(observed),
                        "complete": True, "truncated": False, "resource_count": 3}
    assert [r.target_id for r in store.list_managed_resources(account_id="222222222222")] == ["target"]
    assert {r.target_id for r in store.list_managed_resources()} == {"target", "other"}

    # The next trusted scan replaces this target's rows and leaves the other target alone.
    ingest(18, {"complete": True, "truncated": True, "resources": [
        {"address": "aws_sqs_queue.q", "type": "aws_sqs_queue", "id": "https://sqs/q", "arn": None}]})
    assert [(r.address, r.scan_run_id) for r in store.list_managed_resources(target_id="target")] == [("aws_sqs_queue.q", "18")]
    assert [r.address for r in store.list_managed_resources(target_id="other")] == ["aws_vpc.o"]
    latest = store.get_managed_inventory_snapshot("target")
    assert (latest["scan_run_id"], latest["truncated"], latest["complete"], latest["resource_count"]) == ("18", True, True, 1)
    assert set(store.list_managed_inventory_snapshots()) == {"target", "other"}
    assert store.get_managed_inventory_snapshot("missing") is None


@pytest.mark.parametrize("failure", ["run_failed", "state_mismatch", "unknown_target"])
def test_inventory_is_not_stored_when_the_review_fails(tmp_path, failure):
    store, ingest = _central_ingest(tmp_path)
    ingest(17)
    before = [(r.address, r.scan_run_id) for r in store.list_managed_resources(target_id="target")]
    assert before
    changed = {"complete": True, "truncated": False, "resources": [
        {"address": "aws_sqs_queue.q", "type": "aws_sqs_queue", "id": "q", "arn": None}]}
    if failure == "run_failed":
        ingest(18, changed, conclusion="failure")
    elif failure == "state_mismatch":
        ingest(18, changed, serial=5, reviewed_serial=4)
    else:
        ingest(18, changed, target_id="gone")
    assert [(r.address, r.scan_run_id) for r in store.list_managed_resources(target_id="target")] == before
    assert store.get_managed_inventory_snapshot("target")["scan_run_id"] == "17"


def test_first_scan_that_fails_review_stores_nothing(tmp_path):
    store, ingest = _central_ingest(tmp_path)
    ingest(17, conclusion="failure")
    assert store.list_managed_resources() == [] and store.list_managed_inventory_snapshots() == {}


def test_reports_without_an_inventory_or_from_an_older_run_leave_it_alone(tmp_path):
    store, ingest = _central_ingest(tmp_path)
    ingest(20)
    ingest(21, None)  # a runner without the field, or a non-HCL engine
    ingest(19, {"complete": True, "truncated": False, "resources": []})  # an older run synced late
    ingest(22, "not-an-inventory")
    assert store.get_managed_inventory_snapshot("target")["scan_run_id"] == "20"
    assert len(store.list_managed_resources(target_id="target")) == 3


def test_inventory_entries_are_revalidated_by_the_backend(tmp_path):
    store, ingest = _central_ingest(tmp_path)
    ingest(17, {"complete": True, "truncated": False, "resources": [
        {"address": "aws_vpc.ok", "type": "aws_vpc", "id": "vpc-1", "arn": None},
        {"address": "aws_vpc.long", "type": "aws_vpc", "id": "v" * 513, "arn": None},
        {"address": "aws_vpc.num", "type": "aws_vpc", "id": 7, "arn": None},
        "junk", {"type": "aws_vpc"}]})
    assert [r.address for r in store.list_managed_resources(target_id="target")] == ["aws_vpc.ok"]
    snapshot = store.get_managed_inventory_snapshot("target")
    assert snapshot["complete"] is False and snapshot["resource_count"] == 1