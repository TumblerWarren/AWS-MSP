"""Phase 4: central runner prepare, per-unit gate and aggregate phases."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

import hashlib

from ballast_adapters.base import PreviewResult
from ballast_adapters.blast_radius import bound_unit_from_payload, key_for_unit
from ballast_policy import StateSnapshot, terraform_plan_to_changeset
from ballast_policy import redact_changeset
from ballast_policy.blast_radius import build_approval_v2, unit_id

from test_blast_radius import CHANGED, CLEAN, DEV, PRD, STG, backend, module, payload, plan, resource
from test_central_runner import reviewed_identity

_PATH = Path(__file__).resolve().parents[2] / "scripts" / "central_runner.py"
_SPEC = importlib.util.spec_from_file_location("central_runner_p4", _PATH)
assert _SPEC and _SPEC.loader
runner = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(runner)


@pytest.mark.parametrize("base_result, expected", [("current", "success"), ("advanced", "failure"), ("unreadable", "failure")])
def test_aggregate_rechecks_live_pr_immediately_before_posting(tmp_path, base_result, expected):
    import os

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required to execute the workflow's github-script step")
    workflow = Path(__file__).resolve().parents[3] / ".github/workflows/ballast-pr-check.yml"
    steps = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["aggregate-gate"]["steps"]
    script = next(step["with"]["script"] for step in steps if str(step.get("uses", "")).startswith("actions/github-script@") and "createCommitStatus" in step["with"]["script"])
    base, head = "b" * 40, "a" * 40
    (tmp_path / "out").mkdir()
    report = tmp_path / "out" / "aggregate.json"
    report.write_text(json.dumps({
        "decision": "allow", "head_sha": head, "base_sha": base, "pr_number": "1", "repo": "acme/infra",
    }), encoding="utf-8")
    harness = """
        const calls = [];
        const fs = require("fs");
        const AsyncFunction = Object.getPrototypeOf(async function() {}).constructor;
        const rest = {
          pulls: { get: async () => {
            calls.push("read");
            if (process.env.BASE_RESULT === "unreadable") throw new Error("403");
            return { data: {
              state: "open",
              head: {sha: process.env.PR_HEAD_SHA, repo: {full_name: "acme/infra"}},
              base: {sha: process.env.BASE_RESULT === "current" ? process.env.PR_BASE_SHA : "c".repeat(40), ref: "main"}
            }};
          }},
          repos: { createCommitStatus: async status => calls.push(status) },
          users: { getAuthenticated: async () => { throw new Error("app tokens cannot read the user"); } },
          issues: {
            listComments: "listComments",
            createComment: async () => calls.push("comment"),
            updateComment: async () => calls.push("update-comment")
          }
        };
        const core = { setFailed: message => calls.push(message) };
        const context = { serverUrl: "https://github.com", repo: {owner: "acme", repo: "worker"}, runId: 1 };
        const execute = new AsyncFunction("require", "github", "context", "core", JSON.parse(fs.readFileSync(0, "utf8")));
        const github = {rest, paginate: async () => []};
        execute(require, github, context, core).then(() => console.log(JSON.stringify(calls)));
    """
    run = subprocess.run([node, "-e", harness], input=json.dumps(script), capture_output=True, text=True, check=True,
                         cwd=tmp_path, env={**os.environ, "PR_BASE_SHA": base, "PR_HEAD_SHA": head, "BASE_RESULT": base_result,
                                            "PR_NUMBER": "1", "BALLAST_TARGET": '{"repo":"acme/infra"}', "GATE_OUTCOME": "success"})
    calls = json.loads(run.stdout)
    assert calls[0] == "read"
    assert calls[1]["state"] == expected and calls[1]["sha"] == head and base in calls[1]["description"]
    saved = json.loads(report.read_text(encoding="utf-8"))
    assert saved["base_sha"] == base and saved["head_sha"] == head
    if expected == "failure":
        assert saved["decision"] == "block"
    if base_result == "advanced":
        assert "base moved, re-run" in calls[1]["description"] and saved["live_base_sha"] == "c" * 40


@pytest.fixture
def pr(tmp_path, monkeypatch):
    pytest.importorskip("hcl2")
    work = tmp_path / "work"
    repo = work / "candidate"
    repo.mkdir(parents=True)

    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

    git("init", "--quiet")
    git("config", "user.name", "CI")
    git("config", "user.email", "ci@example.invalid")

    def commit(files):
        for path, contents in files.items():
            target = repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(contents, encoding="utf-8")
        git("add", "--all")
        git("commit", "--quiet", "-m", "c")
        return git("rev-parse", "HEAD")

    base = commit({
        "roots/net/backend.tf": backend("net"),
        "roots/net/main.tf": module("../../modules/vpc"),
        "roots/app/backend.tf": backend("app"),
        "roots/app/main.tf": module("../../modules/vpc"),
        "modules/vpc/main.tf": 'output "cidr" { value = "10.0.0.0/16" }\n',
    })
    head = commit({"modules/vpc/main.tf": 'output "cidr" { value = "10.1.0.0/16" }\n'})
    temp = tmp_path / "runner_temp"
    temp.mkdir()
    gh_out = tmp_path / "github_output"
    gh_out.touch()
    monkeypatch.chdir(work)
    for key, value in {
        "RUNNER_TEMP": str(temp),
        "GITHUB_OUTPUT": str(gh_out),
        "BASE_SHA": base,
        "HEAD_SHA": head,
        "PR_BRANCH": "ballast/drift-fix-fnd-rem",
        "BALLAST_APPROVED_ROLES": "*",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("BALLAST_UNIT_ID", raising=False)
    monkeypatch.delenv("BALLAST_CONSUMER_TARGETS", raising=False)
    monkeypatch.delenv("BALLAST_MAX_CONSUMER_UNITS", raising=False)

    def targets(*specs):
        out = []
        for root, workspace, account in specs:
            item = payload(root, workspace, account)
            item["revision"] = base
            item["state_key"] = f"{root.split('/')[-1]}/terraform.tfstate"
            out.append(item)
        return out

    def outputs():
        result = {}
        for line in gh_out.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            result[key] = value
        return result

    return SimpleNamespace(work=work, repo=repo, temp=temp, base=base, head=head, targets=targets, outputs=outputs, commit=commit)


def write_record(env, monkeypatch, approved, others, *, snapshot=None, **overrides):
    """Write the immutable approval record the approval job downloads, and pin its digest like the workflow does."""
    keys = {key_for_unit(bound_unit_from_payload(item)): item for item in (approved, *others)}
    target_key = key_for_unit(bound_unit_from_payload(approved))
    record = build_approval_v2(
        {"repo": "acme/infra", "branch": "ballast/drift-fix-fnd-rem", "head_sha": env.head, "base_sha": env.base},
        target_key=target_key,
        consumers=[{"key": key, "identity": {}} for key in (snapshot if snapshot is not None else keys)],
    )
    record.update(overrides)
    path = env.work / "approval" / "approval.json"
    path.parent.mkdir(exist_ok=True)
    data = json.dumps(record).encode()
    path.write_bytes(data)
    monkeypatch.setenv("BALLAST_APPROVAL_RECORD", str(path))
    monkeypatch.setenv("BALLAST_APPROVAL_SHA", hashlib.sha256(data).hexdigest())
    return record


def run_consumers(env, monkeypatch, approved, others, **record):
    monkeypatch.setenv("BALLAST_CONSUMER_TARGETS", json.dumps(others))
    if record.get("record", True):
        write_record(env, monkeypatch, approved, others, **{k: v for k, v in record.items() if k != "record"})
    runner.cmd_pr_consumers(runner.parse_target(approved))
    return json.loads((env.work / "out" / "blast-radius.json").read_text(encoding="utf-8"))


def test_prepare_plans_every_onboarded_environment_and_builds_the_matrix(pr, monkeypatch):
    dev, stg, prd = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG), ("roots/net", "prod", PRD))
    report = run_consumers(pr, monkeypatch, dev, [dev, stg, prd])
    assert report["prepare_errors"] == []
    assert {c["workspace"] for c in report["consumers"]} == {"dev", "staging", "prod"}
    assert [c["role"] for c in report["consumers"] if c["role"] == "approved_target"] == ["approved_target"]
    out = pr.outputs()
    assert out["blocked"] == "false" and out["consumer_count"] == "3"
    matrix = json.loads(out["matrix"])["include"]
    assert {m["unit_id"] for m in matrix} == {c["unit_id"] for c in report["consumers"]}
    assert all(set(m) == {"unit_id", "engine", "label"} for m in matrix)


def test_prepare_includes_registered_matrix_with_an_unregistered_consumer(pr, monkeypatch):
    (pr.repo / ".environments/prod").mkdir(parents=True)
    # An unregistered root consuming the shared module, introduced before the base commit.
    base = pr.commit({".environments/prod/main.tf": module("../../modules/vpc")})
    head = pr.commit({"modules/vpc/main.tf": 'output "cidr" { value = "10.2.0.0/16" }\n'})
    pr.base, pr.head = base, head
    monkeypatch.setenv("BASE_SHA", base)
    monkeypatch.setenv("HEAD_SHA", head)
    dev, app = pr.targets(("roots/net", "dev", DEV), ("roots/app", "dev", DEV))
    report = run_consumers(pr, monkeypatch, dev, [dev, app])
    assert not report["prepare_errors"]
    assert [row["path"] for row in report["unregistered"]] == [".environments/prod"]
    out = pr.outputs()
    assert out["blocked"] == "false" and len(json.loads(out["matrix"])["include"]) == 2


def test_prepare_keeps_consumers_above_the_advisory_cap(pr, monkeypatch):
    monkeypatch.setenv("BALLAST_MAX_CONSUMER_UNITS", "2")
    dev, stg, prd = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG), ("roots/net", "prod", PRD))
    report = run_consumers(pr, monkeypatch, dev, [dev, stg, prd])
    assert len(report["consumers"]) > report["limit"] and not report["prepare_errors"]
    assert pr.outputs()["blocked"] == "false"


def test_consumer_targets_from_another_repository_are_rejected(pr, monkeypatch):
    dev, stg = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG))
    stg["repo"] = "evil/infra"
    with pytest.raises(ValueError, match="PR repository"):
        run_consumers(pr, monkeypatch, dev, [dev, stg])


def test_unit_prepare_selects_its_consumer_and_records_the_role(pr, monkeypatch):
    dev, stg, prd = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG), ("roots/net", "prod", PRD))
    report = run_consumers(pr, monkeypatch, dev, [dev, stg, prd])
    staging = next(c for c in report["consumers"] if c["workspace"] == "staging")
    monkeypatch.setenv("BALLAST_UNIT_ID", staging["unit_id"])
    monkeypatch.setenv("BALLAST_ENGINE", "terraform")
    runner.cmd_pr_prepare(runner.parse_target(dev))
    info = json.loads((pr.temp / "pr-unit.json").read_text(encoding="utf-8"))
    assert info["role"] == "collateral" and info["target"]["workspace"] == "staging" and info["target"]["root"] == "roots/app"
    assert info["unit_id"] == staging["unit_id"]
    monkeypatch.setenv("BALLAST_UNIT_ID", "0" * 16)
    with pytest.raises(ValueError, match="not a consumer"):
        runner.cmd_pr_prepare(runner.parse_target(dev))


def test_shared_module_edit_is_allowed_by_prepare_when_every_consumer_is_onboarded(pr, monkeypatch):
    dev, app = pr.targets(("roots/net", "dev", DEV), ("roots/app", "dev", DEV))
    monkeypatch.setenv("BALLAST_CONSUMER_TARGETS", json.dumps([dev, app]))
    write_record(pr, monkeypatch, dev, [dev, app])
    monkeypatch.setenv("BALLAST_ENGINE", "terraform")
    runner.cmd_pr_prepare(runner.parse_target(dev))
    meta = json.loads((pr.temp / "pr-meta.json").read_text(encoding="utf-8"))
    assert "modules/vpc" in meta["allowed_roots"]


# ---------------------------------------------------------------------------
# Per-unit gate
# ---------------------------------------------------------------------------


class FakeAdapter:
    allowed_registries = ("registry.terraform.io",)

    def __init__(self, head, base, serial):
        self.head, self.base = head, base
        self.serial = serial

    def preview(self, unit, revision, ctx):
        ctx.metadata["last_raw_plan"] = self.head
        ctx.metadata["last_raw_baseline"] = self.base
        return PreviewResult(terraform_plan_to_changeset(
            self.head, state=StateSnapshot(lineage="lin-1", serial=self.serial),
        ))


def gate_unit(pr, monkeypatch, unit_payload, role, record, head, base, *, key="k", serial=1):
    target = runner.parse_target(unit_payload)
    uid = unit_id(key)
    (pr.temp / "pr-unit.json").write_text(
        json.dumps({"key": key, "unit_id": uid, "role": role, "approved_key": "approved", "target": target}), encoding="utf-8"
    )
    (pr.temp / "ballast-intent.json").write_text(json.dumps(record), encoding="utf-8")
    (pr.temp / "ballast-op-checked.json").write_text(json.dumps(record, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    (pr.temp / "pr-meta.json").write_text(json.dumps({"private_edits": False, "head_region_vars": [], "base_region_vars": []}), encoding="utf-8")
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: target["account_id"] + "\n")
    monkeypatch.setattr(runner, "get_adapter", lambda engine: FakeAdapter(head, base, serial))
    code = None
    try:
        runner.cmd_pr_gate(target)
    except SystemExit as exc:
        code = exc.code
    return code, json.loads((pr.work / "out" / "unit-verdict.json").read_text(encoding="utf-8"))


def v2(pr, **extra):
    dev, stg = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG))
    record = build_approval_v2(
        {"repo": "acme/infra", "branch": "ballast/drift-fix-fnd-rem", "head_sha": pr.head, "base_sha": pr.base,
         "account_id": DEV, "region": "us-east-1", "root_dir": "roots/net", "approved_addresses": [],
         "reviewed_identity": reviewed_identity(dev)},
        target_key="approved",
        consumers=[{"key": "approved", "identity": {}},
                   {"key": "k", "identity": {"workspace": "staging", "reviewed_identity": reviewed_identity(stg)}}],
    )
    record.update(extra)
    return record


def test_collateral_change_without_any_approval_is_a_review_item_not_a_block(pr, monkeypatch):
    stg = pr.targets(("roots/app", "staging", STG))[0]
    code, verdict = gate_unit(pr, monkeypatch, stg, "collateral", v2(pr), CHANGED, CLEAN)
    assert code is None and verdict["decision"] == "allow"
    assert verdict["changes"][0]["address"] == "module.vpc.aws_s3_bucket.logs"
    assert [c["id"] for c in verdict["review"]] == ["ENVIRONMENT_CHANGES"] and verdict["checks"] == []


def test_collateral_noop_plan_passes_with_nothing_to_review(pr, monkeypatch):
    stg = pr.targets(("roots/app", "staging", STG))[0]
    code, verdict = gate_unit(pr, monkeypatch, stg, "collateral", v2(pr), CLEAN, CLEAN)
    assert code is None and verdict["decision"] == "allow" and verdict["review"] == []


def test_collateral_protected_delete_needs_review(pr, monkeypatch):
    stg = pr.targets(("roots/app", "staging", STG))[0]
    kept = plan(resource("module.db.aws_db_instance.main", ["no-op"], {"id": "db"}, {"id": "db"}, rtype="aws_db_instance"))
    gone = plan(resource("module.db.aws_db_instance.main", ["delete"], {"id": "db"}, None, rtype="aws_db_instance"))
    code, verdict = gate_unit(pr, monkeypatch, stg, "collateral", v2(pr), gone, kept)
    assert code is None and verdict["decision"] == "allow"
    assert "PROTECTED_RESOURCES" in {c["id"] for c in verdict["review"]}


def test_legacy_v1_intent_without_consumer_identity_fails_closed(pr, monkeypatch):
    stg = pr.targets(("roots/app", "staging", STG))[0]
    legacy = {"repo": "acme/infra", "branch": "ballast/drift-fix-fnd-rem", "head_sha": pr.head, "base_sha": pr.base}
    with pytest.raises(ValueError, match="Reviewed binding or state changed"):
        gate_unit(pr, monkeypatch, stg, "collateral", legacy, CLEAN, CLEAN)


@pytest.mark.parametrize("changes", [{"state_key": "another.tfstate"}, {"plan_role_arn": f"arn:aws:iam::{DEV}:role/another"}, {}])
def test_dedicated_target_approval_rejects_binding_or_state_mismatch(pr, monkeypatch, changes):
    dev = pr.targets(("roots/net", "dev", DEV))[0]
    record = v2(pr, approved_creates=[{"address": "aws_instance.new"}])
    if changes:
        with pytest.raises(ValueError, match="Reviewed binding or state changed"):
            gate_unit(pr, monkeypatch, {**dev, **changes}, "approved_target", record, CLEAN, CLEAN, key="approved")
    else:
        code, verdict = gate_unit(pr, monkeypatch, dev, "approved_target", record, CLEAN, CLEAN, key="approved", serial=2)
        assert code is None and any("State changed" in item["message"] for item in verdict["review"])


def test_collateral_reviews_a_changed_state_serial(pr, monkeypatch):
    stg = pr.targets(("roots/app", "staging", STG))[0]
    code, verdict = gate_unit(pr, monkeypatch, stg, "collateral", v2(pr), CHANGED, CLEAN, serial=2)
    assert code is None and any("State changed" in item["message"] for item in verdict["review"])


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


RUN_ID, ATTEMPT = "4242", "1"


def write_report(pr, rows, *, record=True, **extra):
    (pr.work / "blast").mkdir(exist_ok=True)
    target_key = next((r["key"] for r in rows if r["role"] == "approved_target"), rows[0]["key"] if rows else "")
    sha = ""
    if record:
        approval = build_approval_v2(
            {"repo": "acme/infra", "branch": "b", "head_sha": pr.head, "base_sha": pr.base},
            target_key=target_key, consumers=[{"key": r["key"], "identity": {}} for r in rows],
        )
        data = json.dumps({**approval, **(record if isinstance(record, dict) else {})}).encode()
        (pr.work / "approval").mkdir(exist_ok=True)
        (pr.work / "approval" / "approval.json").write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
    pr.approval_sha = sha
    report = {"repo": "acme/infra", "branch": "b", "head_sha": pr.head, "base_sha": pr.base, "limit": 25,
              "approved_unit": target_key, "approval_sha": sha,
              "consumers": rows, "unregistered": [], "opaque": [], "prepare_errors": [], **extra}
    (pr.work / "blast" / "blast-radius.json").write_text(json.dumps(report), encoding="utf-8")


def write_verdict(pr, row, decision="allow", *, outcome=True, attempt=ATTEMPT, parent="units", **extra):
    folder = pr.work / parent / f"ballast-unit-{row['unit_id']}-{attempt}"
    folder.mkdir(parents=True, exist_ok=True)
    verdict = {"schema_version": "2.0", "unit_id": row["unit_id"], "key": row["key"], "decision": decision,
               "head_sha": pr.head, "base_sha": pr.base, "run_id": RUN_ID, "run_attempt": attempt,
               "changes": [], "counts": {}, "checks": [], **extra}
    (folder / "unit-verdict.json").write_text(json.dumps(verdict), encoding="utf-8")
    (folder / "summary.md").write_text(f"unit {row['workspace']}\n", encoding="utf-8")
    if outcome:
        record = {"schema_version": "2.0", "unit_id": row["unit_id"], "run_id": RUN_ID, "run_attempt": attempt,
                  "head_sha": pr.head, "base_sha": pr.base, "gate_outcome": "success", "job_status": "success",
                  **(outcome if isinstance(outcome, dict) else {})}
        (folder / "unit-outcome.json").write_text(json.dumps(record), encoding="utf-8")


def rows():
    out = []
    for ws, role in (("dev", "approved_target"), ("prod", "collateral")):
        key = f"terraform|{ws}"
        out.append({"key": key, "unit_id": unit_id(key), "engine": "terraform", "path": "roots/net", "workspace": ws,
                    "account_id": DEV, "region": "us-east-1", "role": role})
    return out


def aggregate(pr, monkeypatch, **env):
    monkeypatch.setenv("BALLAST_BLAST_REPORT", str(pr.work / "blast" / "blast-radius.json"))
    monkeypatch.setenv("BALLAST_VERDICT_DIR", str(pr.work / "units"))
    monkeypatch.setenv("BALLAST_APPROVAL_RECORD", str(pr.work / "approval" / "approval.json"))
    monkeypatch.setenv("BALLAST_APPROVAL_SHA", getattr(pr, "approval_sha", ""))
    monkeypatch.setenv("GITHUB_RUN_ID", RUN_ID)
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", ATTEMPT)
    monkeypatch.setenv("PLAN_RESULT", "success")
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    try:
        runner.cmd_pr_aggregate({})
        code = None
    except SystemExit as exc:
        code = exc.code
    return code, json.loads((pr.work / "out" / "aggregate.json").read_text(encoding="utf-8"))

def test_aggregate_allows_when_every_matrix_result_is_present_and_allowed(pr, monkeypatch):
    write_report(pr, rows())
    for row in rows():
        write_verdict(pr, row)
    code, result = aggregate(pr, monkeypatch)
    assert code is None and result["decision"] == "allow"
    summary = (pr.work / "out" / "summary.md").read_text(encoding="utf-8")
    assert "<!-- ballast-policy-gate -->" in summary and "Selected environment" in summary
    check = json.loads((pr.work / "out" / "check-run.json").read_text(encoding="utf-8"))
    assert check["name"] == "Ballast Policy Gate" and check["conclusion"] == "success"
    assert check["summary"].startswith("### Needs your review")


def test_aggregate_blocks_when_a_matrix_result_is_missing(pr, monkeypatch):
    write_report(pr, rows())
    write_verdict(pr, rows()[0])
    code, result = aggregate(pr, monkeypatch, PLAN_RESULT="cancelled")
    assert code == 2 and result["decision"] == "block"
    assert any(r.startswith("MISSING_CONSUMER_RESULT") for r in result["reasons"])


@pytest.mark.parametrize("revision", ["head_sha", "base_sha"])
def test_aggregate_blocks_when_any_unit_blocks_or_the_result_is_for_another_revision(pr, monkeypatch, revision):
    write_report(pr, rows())
    write_verdict(pr, rows()[0])
    write_verdict(pr, rows()[1], "block")
    assert aggregate(pr, monkeypatch)[0] == 2
    write_verdict(pr, rows()[1], "allow", **{revision: "f" * 40})
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith("STALE_CONSUMER_RESULT") for r in result["reasons"])


def test_aggregate_blocks_when_prepare_failed_or_the_report_is_missing(pr, monkeypatch):
    code, result = aggregate(pr, monkeypatch, PREPARE_RESULT="failure")
    assert code == 2 and any(r.startswith("PREPARE_MISSING") for r in result["reasons"])
    write_report(pr, rows(), prepare_errors=["UNREGISTERED_CONSUMERS_AFFECTED: x"])
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and all(u["decision"] == "not planned" for u in result["units"])
    assert not any(r.startswith("MISSING_CONSUMER_RESULT") for r in result["reasons"])


def test_pr_workflow_is_prepare_matrix_aggregate():
    import yaml

    wf = yaml.safe_load((Path(__file__).resolve().parents[3] / ".github/workflows/ballast-pr-check.yml").read_text(encoding="utf-8"))
    jobs = wf["jobs"]
    assert set(jobs) == {"approval", "prepare", "plan-and-gate", "aggregate-gate"}
    assert jobs["prepare"]["needs"] == "approval" and set(jobs["plan-and-gate"]["needs"]) == {"approval", "prepare"}
    assert jobs["plan-and-gate"]["strategy"]["fail-fast"] is False
    assert set(jobs["aggregate-gate"]["needs"]) == {"approval", "prepare", "plan-and-gate"}
    assert "always()" in jobs["aggregate-gate"]["if"]
    for job in jobs.values():
        assert isinstance(job["timeout-minutes"], int)
    text = (Path(__file__).resolve().parents[3] / ".github/workflows/ballast-pr-check.yml").read_text(encoding="utf-8")
    assert text.count("context: 'Ballast Policy Gate'") == 1
    assert "BALLAST_MAX_CONSUMER_UNITS" in text
    # The check run needs checks: write. No consumer approval input or S3 object remains.
    # Least privilege: only the aggregate job, which publishes it, can write checks.
    assert wf["permissions"]["checks"] == "write"
    assert wf["jobs"]["aggregate-gate"]["permissions"]["checks"] == "write"
    assert [name for name, job in wf["jobs"].items() if "checks" in (job.get("permissions") or {})] == ["aggregate-gate"]
    assert "consumer_approvals" not in (wf.get(True) or wf["on"])["workflow_call"]["inputs"]
    assert "BALLAST_CONSUMER_APPROVALS" not in text and ".consumers/" not in text


# ---------------------------------------------------------------------------
# What the aggregate job publishes: the check run, the status and one updated comment
# ---------------------------------------------------------------------------

SECRETS = ("hunter2-db-password", "AKIAFAKEKEYMATERIAL1", "s3cr3t-token-value")


def _secret_plan():
    sg_before, sg_after = {"ingress": []}, {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}
    db = resource("aws_db_instance.main", ["update"], {"password": SECRETS[0], "allocated_storage": 20},
                  {"password": SECRETS[0] + "x", "allocated_storage": 40}, rtype="aws_db_instance")
    db["change"]["before_sensitive"] = {"password": True}
    db["change"]["after_sensitive"] = {"password": True}
    cfg = resource("aws_ssm_parameter.cfg", ["update"], {"value": "a", "access_key": SECRETS[1]},
                   {"value": "b", "access_key": SECRETS[1] + "2", "token": SECRETS[2]}, rtype="aws_ssm_parameter")
    sg = resource("aws_security_group.app", ["update"], sg_before, sg_after, rtype="aws_security_group")
    queue = resource("aws_sqs_queue.q", ["create"], None, {"name": "q"}, rtype="aws_sqs_queue")
    return plan(db, cfg, sg, queue)


def _write_unit_artifacts(pr, row, raw_plan, policy, *, decision="allow", changes=(), counts=None):
    write_verdict(pr, row, decision, changes=list(changes), counts=counts or {}, review=[c for c in policy["checks"] if c["status"] == "review"])
    folder = pr.work / "units" / f"ballast-unit-{row['unit_id']}-{ATTEMPT}"
    (folder / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    (folder / "changeset.redacted.json").write_text(
        json.dumps(redact_changeset(terraform_plan_to_changeset(raw_plan)).to_dict()), encoding="utf-8")


def test_aggregate_check_run_leads_with_review_items_then_one_section_per_environment_without_secrets(pr, monkeypatch):
    from ballast_policy import evaluate

    dev, prod = rows()
    write_report(pr, rows())
    head = _secret_plan()
    baseline = plan(*(dict(r, change={**r["change"], "actions": ["no-op"], "after": r["change"]["before"]}) for r in head["resource_changes"]))
    policy = evaluate(head, "update", ["aws_db_instance.main"], baseline_plan=baseline, allow_scoped_changes=True,
                      scoped_custom_addresses=["aws_db_instance.main"], approved_creates=["aws_sqs_queue"])
    assert policy["decision"] == "allow"
    _write_unit_artifacts(pr, dev, head, policy, counts={"update": 3, "create": 1},
                          changes=[{"address": "aws_db_instance.main", "type": "aws_db_instance", "actions": ["update"], "paths": ["allocated_storage"]}])
    stg_policy = evaluate(CHANGED, "update", [], baseline_plan=CLEAN, collateral=True)
    _write_unit_artifacts(pr, prod, CHANGED, stg_policy, counts={"update": 1},
                          changes=[{"address": "module.vpc.aws_s3_bucket.logs", "type": "aws_s3_bucket", "actions": ["update"], "paths": ["tags.env"]}])
    code, result = aggregate(pr, monkeypatch)
    assert code is None and result["decision"] == "allow"
    check = json.loads((pr.work / "out" / "check-run.json").read_text(encoding="utf-8"))
    summary = check["summary"]
    assert check["conclusion"] == "success" and summary.startswith("### Needs your review")
    review_part, _, env_part = summary.partition("### Selected environment")
    # Risky changes, the other environment, and creates are all in the first section.
    assert "HIGH_RISK_CHANGE" in review_part and "Other environment affected" in review_part
    assert "aws_sqs_queue.q" in review_part and "create" in review_part
    # One section per environment, each with a resource changes table and the gate checks.
    assert env_part.count("| Resource | Type | Action | Changes |") == 2  # one per environment
    assert summary.count("### Selected environment") == 1 and summary.count("### Other environment affected by this PR") == 1
    assert "aws_db_instance.main" in env_part and "allocated_storage" in env_part and "module.vpc.aws_s3_bucket.logs" in env_part
    assert env_part.count("| Check | Result | Detail |") == 2
    for secret in SECRETS:
        assert secret not in summary and secret not in (pr.work / "out" / "summary.md").read_text(encoding="utf-8")
        assert secret not in json.dumps(check)
    assert "(sensitive)" in summary
    comment = (pr.work / "out" / "summary.md").read_text(encoding="utf-8")
    assert comment.startswith("<!-- ballast-policy-gate -->") and summary in comment


def test_blocked_aggregate_reports_failure_and_hard_block_reasons_in_the_check_run(pr, monkeypatch):
    write_report(pr, rows())
    write_verdict(pr, rows()[0])
    write_verdict(pr, rows()[1], "block", checks=[{"id": "PROTECTED_RESOURCES", "status": "fail", "message": "m", "addresses": ["aws_db_instance.main"]}])
    code, _ = aggregate(pr, monkeypatch)
    check = json.loads((pr.work / "out" / "check-run.json").read_text(encoding="utf-8"))
    assert code == 2 and check["conclusion"] == "failure" and check["title"].startswith("Blocked")
    assert "### Blocked by hard-safety checks" in check["summary"] and "CONSUMER_BLOCKED" in check["summary"]
    assert check["summary"].startswith("### Needs your review")


def _run_publish_step(tmp_path, *, comments, final=None, me=None, step_name="comment"):
    import os

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required to execute the workflow's github-script step")
    workflow = Path(__file__).resolve().parents[3] / ".github/workflows/ballast-pr-check.yml"
    steps = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["aggregate-gate"]["steps"]
    wanted = "Publish the Ballast Policy Gate check run" if step_name == "check" else "Publish the Ballast Policy Gate commit status and the PR comment"
    script = next(step["with"]["script"] for step in steps if step.get("name") == wanted)
    base, head = "b" * 40, "a" * 40
    (tmp_path / "out").mkdir(exist_ok=True)
    (tmp_path / "out" / "aggregate.json").write_text(json.dumps({
        "decision": "allow", "head_sha": head, "base_sha": base, "pr_number": "1", "repo": "acme/infra"}), encoding="utf-8")
    (tmp_path / "out" / "summary.md").write_text("<!-- ballast-policy-gate -->\n## Ballast Policy Gate: **ALLOWED**\n", encoding="utf-8")
    (tmp_path / "out" / "check-run.json").write_text(json.dumps({"title": "Passed: 1 environment(s)", "summary": "### Needs your review\n"}), encoding="utf-8")
    if final is not None:
        (tmp_path / "out" / "check-run-final.json").write_text(json.dumps(final), encoding="utf-8")
    harness = """
        const calls = [];
        const fs = require("fs");
        const AsyncFunction = Object.getPrototypeOf(async function() {}).constructor;
        const comments = JSON.parse(process.env.COMMENTS);
        const rest = {
          pulls: { get: async () => ({ data: { state: "open", head: {sha: process.env.PR_HEAD_SHA, repo: {full_name: "acme/infra"}},
                                              base: {sha: process.env.PR_BASE_SHA, ref: "main"} } }) },
          repos: { createCommitStatus: async status => calls.push(["status", status.state]) },
          users: { getAuthenticated: async () => { if (!process.env.ME) throw new Error("app"); return { data: { login: process.env.ME } }; } },
          issues: { listComments: "listComments",
                    createComment: async args => calls.push(["create", args.body.length > 0]),
                    updateComment: async args => calls.push(["update", args.comment_id]) },
          checks: { create: async args => { if (process.env.CHECKS_FAIL) { const e = new Error("nope"); e.status = 403; throw e; }
                                            calls.push(["check", args.name, args.conclusion, args.head_sha, args.output.title]); } }
        };
        const github = {rest, paginate: async () => comments};
        const core = { setFailed: message => calls.push(["failed", message]), warning: message => calls.push(["warning", message]) };
        const context = { serverUrl: "https://github.com", repo: {owner: "acme", repo: "worker"}, runId: 1 };
        const execute = new AsyncFunction("require", "github", "context", "core", JSON.parse(fs.readFileSync(0, "utf8")));
        execute(require, github, context, core).then(() => console.log(JSON.stringify(calls)));
    """
    env = {**os.environ, "PR_BASE_SHA": base, "PR_HEAD_SHA": head, "PR_NUMBER": "1", "BALLAST_TARGET": '{"repo":"acme/infra"}',
           "GATE_OUTCOME": "success", "COMMENTS": json.dumps(comments), "ME": me or ""}
    return json.loads(subprocess.run([node, "-e", harness], input=json.dumps(script), capture_output=True, text=True, check=True,
                                     cwd=tmp_path, env=env).stdout)


MARK = "<!-- ballast-policy-gate --> old"


def test_the_existing_ballast_comment_is_updated_instead_of_adding_a_new_one(tmp_path):
    comments = [
        {"id": 5, "body": "unrelated", "user": {"login": "ana", "type": "User"}},
        {"id": 6, "body": MARK, "user": {"login": "ballast-app[bot]", "type": "Bot"}},
    ]
    calls = _run_publish_step(tmp_path, comments=comments)
    assert ["update", 6] in calls and not any(c[0] == "create" for c in calls)


def test_a_comment_with_the_marker_from_another_user_is_never_edited(tmp_path):
    comments = [{"id": 9, "body": MARK, "user": {"login": "mallory", "type": "User"}}]
    calls = _run_publish_step(tmp_path, comments=comments)
    assert not any(c[0] == "update" for c in calls) and ["create", True] in calls
    calls = _run_publish_step(tmp_path, comments=comments, me="mallory")  # the token's own user may update its own comment
    assert ["update", 9] in calls


def test_the_first_run_creates_the_comment(tmp_path):
    assert ["create", True] in _run_publish_step(tmp_path, comments=[])


def test_the_check_run_is_posted_with_the_final_conclusion(tmp_path):
    final = {"conclusion": "success", "title": "Passed: 2 environment(s)", "summary": "### Needs your review", "details_url": "https://x"}
    calls = _run_publish_step(tmp_path, comments=[], final=final, step_name="check")
    assert calls == [["check", "Ballast Policy Gate", "success", "a" * 40, "Passed: 2 environment(s)"]]


def test_a_missing_checks_app_token_warns_and_leaves_the_commit_status_to_carry_the_gate(tmp_path):
    import os

    final = {"conclusion": "failure", "title": "Blocked", "summary": "s", "details_url": "https://x"}
    os.environ["CHECKS_FAIL"] = "1"
    try:
        calls = _run_publish_step(tmp_path, comments=[], final=final, step_name="check")
    finally:
        del os.environ["CHECKS_FAIL"]
    assert [c[0] for c in calls] == ["warning"] and "BALLAST_CHECKS_TOKEN" in calls[0][1]


def test_the_publish_step_writes_the_final_check_run_with_the_live_pr_decision(tmp_path):
    calls = _run_publish_step(tmp_path, comments=[])
    final = json.loads((tmp_path / "out" / "check-run-final.json").read_text(encoding="utf-8"))
    assert ["status", "success"] in calls and final["conclusion"] == "success"
    assert final["summary"].startswith("### Needs your review") and final["title"] == "Passed: 1 environment(s)"


def test_prod_tfvars_only_pr_projects_both_revisions_and_passes_gate(pr, monkeypatch):
    pr.base = pr.commit({"envs/prod/backend.tf": backend("prod"),
                         "envs/prod/main.tf": module("../../modules/vpc"),
                         "envs/prod/prod.tfvars": 'label = "before"',
                         "envs/prod/dev.tfvars": 'label = "dev"'})
    pr.head = pr.commit({"envs/prod/prod.tfvars": 'label = "after"'})
    monkeypatch.setenv("BASE_SHA", pr.base)
    monkeypatch.setenv("HEAD_SHA", pr.head)
    prod, dev = pr.targets(("envs/prod", "prod", DEV), ("envs/prod", "dev", DEV))
    prod["var_files"], dev["var_files"] = ["prod.tfvars"], ["dev.tfvars"]
    report = run_consumers(pr, monkeypatch, prod, [prod, dev],
                           snapshot=[key_for_unit(bound_unit_from_payload(prod))])
    assert [row["workspace"] for row in report["consumers"]] == ["prod"]
    runner.cmd_pr_prepare(runner.parse_target(prod))
    assert (pr.temp / "ballast-base-projection/envs/prod/prod.tfvars").read_text() == 'label = "before"'
    assert (pr.temp / "ballast-head-projection/envs/prod/prod.tfvars").read_text() == 'label = "after"'
    record = v2(pr, root_dir="envs/prod", reviewed_identity=reviewed_identity(prod), approved_adoptions=[])
    code, verdict = gate_unit(pr, monkeypatch, prod, "approved_target", record, CLEAN, CLEAN, key="approved")
    assert code is None and verdict["decision"] == "allow"


def test_local_module_pr_passes_and_other_consumers_need_review(pr, monkeypatch):
    dev, app = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG))
    report = run_consumers(pr, monkeypatch, dev, [dev, app])
    assert len(report["consumers"]) == 2
    runner.cmd_pr_prepare(runner.parse_target(dev))
    assert (pr.temp / "ballast-base-projection/modules/vpc/main.tf").is_file()
    assert (pr.temp / "ballast-head-projection/modules/vpc/main.tf").is_file()
    code, selected = gate_unit(pr, monkeypatch, dev, "approved_target", v2(pr, approved_adoptions=[]), CLEAN, CLEAN, key="approved")
    assert code is None and selected["decision"] == "allow"
    assert any("all affected environments" in item["message"] for item in selected["review"])
    code, other = gate_unit(pr, monkeypatch, app, "collateral", v2(pr), CHANGED, CLEAN)
    assert code is None and other["decision"] == "allow"
    assert any(item["id"] == "ENVIRONMENT_CHANGES" for item in other["review"])


def test_module_provisioner_addition_still_blocks_the_agent_pr(pr, monkeypatch):
    pr.head = pr.commit({"modules/vpc/main.tf": 'resource "aws_instance" "bad" { provisioner "local-exec" { command = "true" } }'})
    monkeypatch.setenv("HEAD_SHA", pr.head)
    dev, app = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG))
    report = run_consumers(pr, monkeypatch, dev, [dev, app])
    assert any("provisioner" in error for error in report["prepare_errors"])


@pytest.mark.parametrize("forbidden", [False, True])
def test_repository_batch_record_runs_all_consumers_and_preserves_diff_security(pr, monkeypatch, forbidden):
    dev, app = pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG))
    decisions = [{"finding_id": "finding-dev", "target_id": "dev", "reviewed_identity": reviewed_identity(dev)},
                 {"finding_id": "finding-app", "target_id": "app", "reviewed_identity": reviewed_identity(app)}]
    if forbidden:
        pr.head = pr.commit({"modules/vpc/main.tf": 'resource "aws_instance" "bad" { provisioner "local-exec" { command = "true" } }'})
        monkeypatch.setenv("HEAD_SHA", pr.head)
    report = run_consumers(pr, monkeypatch, dev, [dev, app], repository_decisions=decisions)
    assert len(report["consumers"]) == 2
    if forbidden:
        assert any("provisioner" in error for error in report["prepare_errors"])
        return
    assert not report["prepare_errors"]
    runner.cmd_pr_prepare(runner.parse_target(dev))
    record = v2(pr, approved_adoptions=[], repository_decisions=decisions)
    code, selected = gate_unit(pr, monkeypatch, dev, "approved_target", record, CLEAN, CLEAN, key="approved")
    assert code is None and selected["decision"] == "allow"
    code, other = gate_unit(pr, monkeypatch, app, "collateral", record, CHANGED, CLEAN)
    assert code is None and other["decision"] == "allow"
