import asyncio
import json
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.agents.patcher import PatchResult
from app.config import Settings
from app.models import Finding, Remediation
from app.services.orchestrator import Orchestrator
from app.store import Store


@pytest.mark.parametrize("restored_projection", [False, True])
@pytest.mark.parametrize("gate_reruns", [False, True])
def test_review_feedback_appends_commits_and_keeps_original_approval(tmp_path, monkeypatch, restored_projection, gate_reruns):
    origin = tmp_path / "origin"
    origin.mkdir()

    def git(*args):
        return subprocess.check_output(["git", "-C", str(origin), *args], text=True).strip()

    git("init", "-q", "-b", "main")
    git("config", "user.name", "Tester")
    git("config", "user.email", "test@example.com")
    (origin / "infra").mkdir()
    (origin / "infra/main.tf").write_text('locals { size = "micro" }\n')
    git("add", ".")
    git("commit", "-qm", "initial")
    base = git("rev-parse", "HEAD")
    store = Store(f"sqlite:///{tmp_path / 'test.db'}")
    store.init_db()
    cfg = Settings(github_repo="example/infra", github_token="token", github_default_branch="main", dry_run_github=False)
    orch = Orchestrator(store, cfg)
    f = store.save_finding(Finding(address="aws_instance.app", resource_type="aws_instance", root_dir="infra",
                                   repo="example/infra", fingerprint="fp", drift_hash="hash", commit_sha=base))
    r = Remediation(finding_id=f.id, direction="update_terraform", status="pr_open", pr_number=1,
                    bound_fingerprint="fp", bound_drift_hash="hash", base_sha=base)
    branch = f"ballast/drift-fix-{f.id}-{r.id}"
    git("checkout", "-qb", branch)
    (origin / "infra/main.tf").write_text('locals { size = "small" }\n')
    git("commit", "-qam", "initial patch")
    first = git("rev-parse", "HEAD")
    git("checkout", "-q", "main")
    r.branch_name, r.head_sha = branch, first
    r.approval_record_json = json.dumps(dict(repo=f.repo, branch=branch, finding_id=f.id, expected_fingerprint="fp",
        expected_drift_hash="hash", root_dir="infra", base_sha=base, head_sha=first,
        approved_adoptions=[{"address": f.address, "path": ["size"], "intended": "micro", "live": "small"}]))
    store.save_remediation(r)
    store.record_audit(f.id, "update_terraform_started", "Started", details={
        "remediation_id": r.id, "engineer_prompt": "Use root overrides"
    })
    if restored_projection:
        from app.services.operations import scope
        key, operation, _ = orch.operations.claim(f, "request", r)
        context = orch.operations.put_artifact(json.dumps({"engineer_prompt": "Use root overrides"}).encode(), operation["id"])
        orch.operations.save(key, operation, phase="pr_open", request_context=context, head_sha=first, base_sha=base)
        record = json.loads(r.approval_record_json)
        record.update(operation_key=scope(f), operation_id=r.id, operation_revision=operation["revision"],
                      account_id=f.account_id, region=f.region)
        r.approval_record_json = json.dumps(record)
        f = store.save_finding(Finding.model_validate({**f.model_dump(), "id": "restored-finding"}))
        r.finding_id = f.id
        store.save_remediation(r)

    async def get_pr(self, number):
        info = {"repo": {"full_name": f.repo}}
        return {"state": "open", "head": {**info, "ref": branch, "sha": git("rev-parse", branch)},
                "base": {**info, "ref": "main", "sha": base}}

    def authenticated(args, operation, token):
        if operation == "clone":
            args = [*args[:-2], str(origin), args[-1]]
        subprocess.run(args, check=True, capture_output=True)

    async def patcher(repo_dir, finding, settings, extra_instructions, approved_adoptions):
        assert approved_adoptions == [{"address": f.address, "path": ["size"], "intended": "micro", "live": "small"}]
        assert '"intended"' not in extra_instructions
        with (Path(repo_dir) / "infra/main.tf").open("a") as file:
            file.write("# "+extra_instructions.split("Engineer feedback:\n")[-1]+"\n")
        return PatchResult("Revised", "changed", ["infra/main.tf"])

    monkeypatch.setattr("app.services.github_client.GitHubClient.get_pull_request", get_pr)
    monkeypatch.setattr(orch, "_run_authenticated_git", authenticated)
    model = AsyncMock(side_effect=patcher)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", model)
    def revise(head, comment):
        return asyncio.run(orch.revise_pr(r.id, comment, head, base, f.fingerprint, "Alice"))

    rerun = AsyncMock(return_value={"message": "The policy gate is re-running."})
    if gate_reruns:
        monkeypatch.setattr(orch, "rerun_pr_gate", rerun)
    asked = revise(first, "Explain size selection")
    second = asked["head_sha"]
    if gate_reruns:
        # The engineer's revision request is the only step: the gate runs again by itself for the new head.
        rerun.assert_awaited_once_with(r.id, "Alice")
        assert asked["message"].endswith("The policy gate is re-running.")
    else:
        # No S3 bucket is configured here, so the automatic gate re-run cannot store its record. The revision is
        # still published, the PR is not held, and the engineer is told to re-run the gate.
        assert "could not be re-run" in asked["message"] and "Re-run policy gate" in asked["message"]
    with pytest.raises(HTTPException) as err:
        revise(first, "Stale tab")
    assert err.value.status_code == 409
    third = revise(second, "Clarify scope")["head_sha"]
    assert git("rev-parse", branch) == third
    assert git("rev-parse", third + "^^") == first
    assert store.get_remediation(r.id).head_sha == first
    assert model.await_count == 2
    last_instructions = model.await_args.kwargs["extra_instructions"]
    assert "Use root overrides" in last_instructions
    assert "Explain size selection" in last_instructions
    assert "Clarify scope" in last_instructions
    if gate_reruns:
        assert rerun.await_count == 2
        monkeypatch.delattr(orch, "rerun_pr_gate")
    f.fingerprint = "different"
    store.save_finding(f)
    with pytest.raises(HTTPException) as stale:
        asyncio.run(orch.rerun_pr_gate(r.id, "Alice"))
    assert stale.value.status_code == 409
