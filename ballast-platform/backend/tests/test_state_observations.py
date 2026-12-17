"""State observations: was the state written by the repository pipeline, or by something else?

Every trusted scan records the state's lineage and serial. A serial that moved with no repository workflow run able
to write state is a notice for the engineer. It never becomes a finding and never joins a repository decision batch.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from ballast_adapters.blast_radius import bound_unit_from_payload
from ballast_adapters.review_identity import binding_field_digests
from ballast_policy import redact_plan

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.main import create_app
from app.services import state_observations as obs
from app.services.github_client import GitHubClient, GitHubError
from app.services.orchestrator import Orchestrator
from app.services.repository_decisions import RepositoryDecisions
from app.store import Store

from test_central_runner import reviewed_identity
from test_stale_scan_refresh import REV_NEW

REPO = "acme/infra"
HEADERS = {"Authorization": "Bearer engineer-test"}


def setup(tmp_path, *, github_token="github"):
    cfg = Settings(
        _env_file=None, database_url=f"sqlite:///{tmp_path / 'test.db'}", api_token="engineer-test",
        agent_token="agent-test", github_repo="acme/worker", github_token=github_token,
        github_default_branch="main", dry_run_github=False,
    )
    store = Store(cfg.database_url)
    store.init_db()
    store.insert_targets([{
        "id": "target", "repo": REPO, "root_dir": ".", "workspace": "default", "account_id": "123456789012",
        "region": "us-east-1", "plan_role_arn": "arn:aws:iam::123456789012:role/plan",
        "apply_role_arn": "arn:aws:iam::123456789012:role/repository-apply",
        "state_locator": "s3://state-test/app.tfstate", "terraform_version": "1.10.5", "engine": "terraform",
        "status": "verified", "runner": "central", "revision": REV_NEW, "branch": "main",
    }])
    return cfg, store, Orchestrator(store, cfg)


def ingest(orch, run_id, *, serial, lineage="lin-1", drift=True, started=None, now=None):
    now = now or datetime.now(timezone.utc)
    payload = orch._target_payload(orch.store.get_target("target"))
    base = ec2_tag_drift_plan() if drift else {"complete": True, "errored": False,
                                               "resource_drift": [], "resource_changes": []}
    plan = redact_plan({**base, "timestamp": now.isoformat()})
    meta = {
        "engine": "terraform", "target_id": "target", "repo": REPO, "root_dir": ".", "workspace": "default",
        "account_id": "123456789012", "region": "us-east-1", "state_lineage": lineage, "state_serial": serial,
        "state_digest": None, "commit_sha": REV_NEW, "workflow": "central-drift-check", "run_id": str(run_id),
        "ref": "refs/heads/main", "reviewed_identity": reviewed_identity(payload, lineage, serial),
        "binding_fields": binding_field_digests(bound_unit_from_payload(payload)),
    }
    run = {"head_branch": "main", "id": run_id, "status": "completed", "conclusion": "success",
           "run_started_at": (started or now).isoformat()}
    return orch._ingest_workflow_report(plan, meta, REPO, run)


def workflow_run(run_id, name, path, *, created, finished, actor="alice", branch="main", event="push", **extra):
    return {
        "id": run_id, "name": name, "path": path, "event": event, "head_branch": branch, "status": "completed",
        "conclusion": "success", "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}",
        "created_at": created.isoformat(), "updated_at": finished.isoformat(), "triggering_actor": {"login": actor},
        **extra,
    }


@pytest.fixture
def github(monkeypatch):
    """Stub GitHub's repository run listing. Tests set `.runs`, `.fail` or `.total`."""
    class Stub:
        runs: list = []
        fail: Exception | None = None
        total: int | None = None
        calls: list = []

    stub = Stub()
    stub.calls = []

    async def list_repository_runs(self, *, created=None, per_page=100, page=1):
        stub.calls.append({"repo": self.repo, "created": created, "page": page})
        if stub.fail:
            raise stub.fail
        runs = stub.runs[(page - 1) * per_page: page * per_page]
        return {"total_count": stub.total if stub.total is not None else len(stub.runs), "workflow_runs": runs}

    monkeypatch.setattr(GitHubClient, "list_repository_runs", list_repository_runs)
    return stub


def history(store):
    return list(reversed(store.list_state_observations("target")))


def two_scans(orch, github, runs, *, serial=2):
    """A baseline scan, then a scan whose serial moved. Returns the second observation."""
    t0 = datetime.now(timezone.utc)
    ingest(orch, 100, serial=1, now=t0)
    github.runs = runs(t0)
    ingest(orch, 101, serial=serial, now=t0 + timedelta(minutes=30), started=t0 + timedelta(minutes=29))
    return orch.store.latest_state_observation("target")


def test_first_trusted_scan_is_the_baseline(tmp_path, github):
    _, store, orch = setup(tmp_path)
    ingest(orch, 100, serial=3)
    [row] = history(store)
    assert (row.classification, row.target_id, row.repo, row.root_dir, row.workspace) == (
        "baseline", "target", REPO, ".", "default")
    assert (row.lineage, row.serial, row.run_id, row.commit_sha) == ("lin-1", 3, "100", REV_NEW)
    assert github.calls == []  # no previous row, nothing to correlate
    assert store.list_audit("target:target") == []


def test_same_lineage_and_serial_is_unchanged_without_a_github_call(tmp_path, github):
    _, store, orch = setup(tmp_path)
    ingest(orch, 100, serial=3)
    ingest(orch, 101, serial=3)
    assert [r.classification for r in history(store)] == ["baseline", "unchanged"]
    assert github.calls == []


def test_syncing_the_same_run_twice_records_one_row(tmp_path, github):
    _, store, orch = setup(tmp_path)
    ingest(orch, 100, serial=3)
    ingest(orch, 100, serial=3)
    assert len(history(store)) == 1


def test_an_older_run_arriving_late_does_not_rewrite_history(tmp_path, github):
    _, store, orch = setup(tmp_path)
    ingest(orch, 105, serial=5)
    ingest(orch, 100, serial=1)
    assert [(r.run_id, r.serial) for r in history(store)] == [("105", 5)]


def test_a_new_lineage_is_state_replaced_with_an_audit_event(tmp_path, github):
    _, store, orch = setup(tmp_path)
    ingest(orch, 100, serial=3)
    ingest(orch, 101, serial=1, lineage="lin-2")
    row = store.latest_state_observation("target")
    assert row.classification == "state_replaced" and row.lineage == "lin-2"
    assert json.loads(row.evidence_json)["previous"] == {
        "lineage": "lin-1", "serial": 3, "run_id": "100", "observed_at": json.loads(row.evidence_json)["previous"]["observed_at"]}
    [event] = store.list_audit("target:target")
    assert (event.event_type, event.actor) == ("state_replaced", "system")
    assert github.calls == []


def test_a_serial_increase_with_a_pipeline_run_is_pipeline_and_names_the_run(tmp_path, github):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [
        workflow_run(900, "deploy", ".github/workflows/deploy.yml", created=t0 + timedelta(minutes=5),
                     finished=t0 + timedelta(minutes=9), actor="bob", branch="release"),
    ])
    assert row.classification == "pipeline"
    [run] = json.loads(row.evidence_json)["runs"]
    assert (run["id"], run["name"], run["actor"], run["head_branch"]) == (900, "deploy", "bob", "release")
    assert store.list_audit("target:target") == []


@pytest.mark.parametrize("name,path", [
    ("ballast-restore.yml", ".github/workflows/ballast-restore.yml"),
    ("Terraform Apply", ".github/workflows/terraform-apply.yaml"),
    ("CI", ".github/workflows/ci.yml@refs/heads/feature"),
])
def test_restore_and_any_other_workflow_count_as_writers(tmp_path, github, name, path):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [workflow_run(
        901, name, path, created=t0 + timedelta(minutes=2), finished=t0 + timedelta(minutes=3))])
    assert row.classification == "pipeline"


@pytest.mark.parametrize("name,path", [
    ("ballast-drift.yml", ".github/workflows/ballast-drift.yml"),
    ("ballast-verify.yml", ".github/workflows/ballast-verify.yml"),
    ("ballast-pr-check.yml", ".github/workflows/ballast-pr-check.yml"),
    ("drift-check", ".github/workflows/drift-check.yml"),
])
def test_read_only_ballast_callers_do_not_count(tmp_path, github, name, path):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [workflow_run(
        902, name, path, created=t0 + timedelta(minutes=2), finished=t0 + timedelta(minutes=3))])
    assert row.classification == "outside_pipeline"
    assert json.loads(row.evidence_json)["runs"] == []


def test_outside_pipeline_records_evidence_and_an_audit_event(tmp_path, github):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [], serial=4)
    evidence = json.loads(row.evidence_json)
    assert row.classification == "outside_pipeline" and row.serial == 4
    assert (evidence["previous"]["serial"], evidence["serial_delta"]) == (1, 3)
    assert set(evidence["window"]) == {"start", "end"}
    [event] = store.list_audit("target:target")
    assert event.event_type == "state_written_outside_pipeline"
    assert json.loads(event.details_json)["serial"] == 4
    [call] = github.calls
    assert call["repo"] == REPO and ".." in call["created"]


@pytest.mark.parametrize("finished_minutes_before_previous_scan,expected", [(4, "pipeline"), (6, "outside_pipeline")])
def test_the_window_starts_five_minutes_before_the_previous_scan(
    tmp_path, github, finished_minutes_before_previous_scan, expected,
):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [workflow_run(
        910, "deploy", "d.yml", created=t0 - timedelta(hours=2),
        finished=t0 - timedelta(minutes=finished_minutes_before_previous_scan))])
    assert row.classification == expected

def test_a_run_that_started_after_the_scan_does_not_count(tmp_path, github):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [workflow_run(
        920, "deploy", "d.yml", created=t0 + timedelta(minutes=40), finished=t0 + timedelta(minutes=41))])
    assert row.classification == "outside_pipeline"


def test_a_writer_still_running_counts(tmp_path, github):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [{
        **workflow_run(921, "deploy", "d.yml", created=t0 + timedelta(minutes=3), finished=t0), "status": "in_progress",
        "conclusion": None}])
    assert row.classification == "pipeline"


def test_a_skipped_run_never_wrote_anything(tmp_path, github):
    _, store, orch = setup(tmp_path)
    row = two_scans(orch, github, lambda t0: [{
        **workflow_run(922, "deploy", "d.yml", created=t0 + timedelta(minutes=3), finished=t0 + timedelta(minutes=4)),
        "conclusion": "skipped"}])
    assert row.classification == "outside_pipeline"


def test_a_lowered_serial_is_never_a_pipeline_write(tmp_path, github):
    _, store, orch = setup(tmp_path)
    t0 = datetime.now(timezone.utc)
    ingest(orch, 100, serial=5, now=t0)
    github.runs = [workflow_run(930, "deploy", "d.yml", created=t0, finished=t0 + timedelta(minutes=1))]
    ingest(orch, 101, serial=3, now=t0 + timedelta(minutes=30))
    row = store.latest_state_observation("target")
    assert row.classification == "outside_pipeline"
    assert json.loads(row.evidence_json)["serial_decreased"] is True
    assert github.calls == []


@pytest.mark.parametrize("failure", [GitHubError("boom", status_code=403), RuntimeError("network down")])
def test_a_github_failure_is_unknown_and_not_a_notice(tmp_path, github, failure):
    _, store, orch = setup(tmp_path)
    github.fail = failure
    row = two_scans(orch, github, lambda t0: [])
    assert row.classification == "unknown"
    assert "GitHub run lookup failed" in json.loads(row.evidence_json)["error"]
    assert store.list_audit("target:target") == []
    assert obs.notice_for(row) is None


def test_no_github_token_is_unknown(tmp_path, github):
    _, store, orch = setup(tmp_path, github_token="")
    row = two_scans(orch, github, lambda t0: [])
    assert row.classification == "unknown" and github.calls == []


def test_a_truncated_listing_cannot_rule_out_a_pipeline_write(tmp_path, github):
    _, store, orch = setup(tmp_path)
    github.total = 10_000
    row = two_scans(orch, github, lambda t0: [workflow_run(
        940, "ballast-drift.yml", ".github/workflows/ballast-drift.yml", created=t0, finished=t0)])
    assert row.classification == "unknown"
    assert "too many runs" in json.loads(row.evidence_json)["error"]


def test_a_missing_serial_is_not_trusted_evidence(tmp_path, github):
    _, store, orch = setup(tmp_path)
    assert orch._record_state_observation({}, {"state_lineage": "x", "state_serial": None}, REPO, {"id": 1}, None) is None
    assert orch._record_state_observation({}, {"state_serial": 3}, REPO, {"id": 1}, None) is None
    assert store.list_state_observations("target") == []


def test_legacy_reports_without_a_target_are_keyed_by_repository_folder_and_workspace(tmp_path, github):
    cfg = Settings(_env_file=None, github_repo=REPO, github_default_branch="main", database_url=f"sqlite:///{tmp_path / 'l.db'}")
    store = Store(cfg.database_url)
    store.init_db()
    orch = Orchestrator(store, cfg)
    plan = {"complete": True, "errored": False, "ballast_redacted": True, "resource_drift": [], "resource_changes": [],
            "timestamp": datetime.now(timezone.utc).isoformat()}
    meta = dict(workflow="drift-check", root_dir="ec2", commit_sha="sha", state_lineage="lineage", state_serial=4,
                ref="refs/heads/main", account_id="123456789012", region="ap-south-1", run_id="7")
    orch._ingest_workflow_report(plan, meta, REPO, dict(id=7, conclusion="success", status="completed",
                                                         head_sha="sha", head_branch="main"))
    [row] = store.list_state_observations("acme/infra:ec2:default")
    assert (row.classification, row.serial) == ("baseline", 4)


def test_an_untrusted_report_is_not_recorded(tmp_path, github):
    _, store, orch = setup(tmp_path)
    plan = redact_plan({**ec2_tag_drift_plan(), "timestamp": datetime.now(timezone.utc).isoformat()})
    meta = {"engine": "terraform", "target_id": "target", "repo": REPO, "root_dir": ".", "workspace": "default",
            "account_id": "123456789012", "region": "us-east-1", "state_lineage": "lin-1", "state_serial": 1,
            "commit_sha": REV_NEW, "workflow": "central-drift-check", "run_id": "5", "ref": "refs/heads/main"}
    orch._ingest_workflow_report(plan, meta, REPO, {"head_branch": "main", "id": 5, "status": "completed",
                                                    "conclusion": "success"})
    assert store.list_state_observations("target") == []


def test_a_recording_failure_never_breaks_the_scan(tmp_path, github, monkeypatch):
    _, store, orch = setup(tmp_path)
    monkeypatch.setattr(store, "record_state_observation", lambda row: (_ for _ in ()).throw(RuntimeError("db")))
    assert len(ingest(orch, 100, serial=1)) == 1


# --- notices are not findings -------------------------------------------------------------------------------


def test_notices_are_not_findings_and_do_not_touch_repository_decision_batches(tmp_path, github):
    _, store, orch = setup(tmp_path)
    t0 = datetime.now(timezone.utc)
    ingest(orch, 100, serial=1, drift=False, now=t0)
    ingest(orch, 101, serial=2, drift=False, now=t0 + timedelta(minutes=30))
    assert store.latest_state_observation("target").classification == "outside_pipeline"
    assert store.list_findings() == []
    view = RepositoryDecisions(orch).view(REPO)
    assert view["findings"] == [] and view["summary"]["undecided"] == []
    ingest(orch, 102, serial=3, drift=True, now=t0 + timedelta(minutes=60))
    [finding] = store.list_findings()
    view = RepositoryDecisions(orch).view(REPO)
    assert [row["finding_id"] for row in view["findings"]] == [finding.id]
    assert {row["finding_id"] for row in view["summary"]["undecided"]} == {finding.id}



def finding_detail(cfg, finding_id):
    with TestClient(create_app(cfg)) as client:
        response = client.get(f"/api/findings/{finding_id}", headers=HEADERS)
        assert response.status_code == 200
        return response.json()


def test_finding_detail_carries_the_notice_while_the_latest_observation_is_outside_pipeline(tmp_path, github):
    cfg, store, orch = setup(tmp_path)
    t0 = datetime.now(timezone.utc)
    ingest(orch, 100, serial=1, now=t0)
    [finding] = ingest(orch, 101, serial=2, now=t0 + timedelta(minutes=30))
    detail = finding_detail(cfg, finding.id)
    notice = detail["state_notice"]
    assert notice["classification"] == "outside_pipeline" and notice["serial"] == 2
    assert "no GitHub Actions run" in notice["summary"] and notice["evidence"]["previous"]["serial"] == 1
    # the next scan sees an unchanged state, so the latest observation no longer warrants a notice
    ingest(orch, 102, serial=2, now=t0 + timedelta(minutes=60))
    assert finding_detail(cfg, finding.id)["state_notice"] is None


def test_finding_detail_carries_the_notice_for_a_replaced_state(tmp_path, github):
    cfg, store, orch = setup(tmp_path)
    ingest(orch, 100, serial=1)
    [finding] = ingest(orch, 101, serial=1, lineage="lin-2")
    notice = finding_detail(cfg, finding.id)["state_notice"]
    assert notice["classification"] == "state_replaced" and "new lineage" in notice["summary"]


@pytest.mark.parametrize("case", ["baseline", "pipeline", "unknown"])
def test_no_notice_for_other_classifications(tmp_path, github, case):
    cfg, store, orch = setup(tmp_path)
    t0 = datetime.now(timezone.utc)
    if case == "baseline":
        [finding] = ingest(orch, 100, serial=1, now=t0)
    else:
        ingest(orch, 100, serial=1, now=t0)
        if case == "pipeline":
            github.runs = [workflow_run(950, "deploy", "d.yml", created=t0, finished=t0 + timedelta(minutes=1))]
        else:
            github.fail = GitHubError("down", status_code=500)
        [finding] = ingest(orch, 101, serial=2, now=t0 + timedelta(minutes=30))
    assert store.latest_state_observation("target").classification == case
    assert finding_detail(cfg, finding.id)["state_notice"] is None


# --- GET /api/targets/{target_id}/state-history ----------------------------------------------------------


def test_state_history_endpoint_lists_newest_first_with_the_latest_notice(tmp_path, github):
    cfg, store, orch = setup(tmp_path)
    t0 = datetime.now(timezone.utc)
    ingest(orch, 100, serial=1, now=t0)
    ingest(orch, 101, serial=1, now=t0 + timedelta(minutes=30))
    ingest(orch, 102, serial=4, now=t0 + timedelta(minutes=60))
    with TestClient(create_app(cfg)) as client:
        body = client.get("/api/targets/target/state-history", headers=HEADERS).json()
        assert [r["classification"] for r in body["history"]] == ["outside_pipeline", "unchanged", "baseline"]
        assert [r["serial"] for r in body["history"]] == [4, 1, 1]
        assert body["notice"]["classification"] == "outside_pipeline"
        first = body["history"][0]
        assert first["target_id"] == "target" and first["run_id"] == "102" and first["lineage"] == "lin-1"
        assert first["evidence"]["previous"]["serial"] == 1
        assert [r["serial"] for r in client.get("/api/targets/target/state-history?limit=1", headers=HEADERS).json()["history"]] == [4]


def test_state_history_endpoint_for_a_target_with_no_history_and_for_an_unknown_one(tmp_path, github):
    cfg, store, orch = setup(tmp_path)
    with TestClient(create_app(cfg)) as client:
        empty = client.get("/api/targets/target/state-history", headers=HEADERS)
        assert empty.status_code == 200 and empty.json() == {"target_id": "target", "notice": None, "history": []}
        assert client.get("/api/targets/missing/state-history", headers=HEADERS).status_code == 404


def test_state_history_endpoint_requires_the_engineer_token(tmp_path, github):
    cfg, store, orch = setup(tmp_path)
    with TestClient(create_app(cfg)) as client:
        assert client.get("/api/targets/target/state-history").status_code == 401
        assert client.get("/api/targets/target/state-history",
                          headers={"Authorization": "Bearer agent-test"}).status_code == 401
