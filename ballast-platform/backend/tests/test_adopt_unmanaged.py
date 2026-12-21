"""Adopt into IaC: address and engine validation, live snapshot, patcher prompt, static patch check, approval record."""
import asyncio
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from botocore.exceptions import ClientError
from fastapi import HTTPException

from app.agents.patcher import PATCHER_ENGINE, PatchResult, build_patch_prompt
from app.config import Settings
from app.models import Finding, StateObservation
from app.services import patch_tasks
from app.services.orchestrator import Orchestrator
from app.store import Store

ACCOUNT, REGION = "111111111111", "us-east-1"
BUCKET = "acme-logs"
ADDRESS = "aws_s3_bucket.logs"
IMPORT = {"import_id": BUCKET, "resource_type": "aws_s3_bucket", "address": ADDRESS}
TARGET = {
    "id": "tgt_prod", "status": "verified", "engine": "terraform", "repo": "acme/infra", "root_dir": "envs/prod",
    "workspace": "default", "account_id": ACCOUNT, "region": REGION, "branch": "main",
}
LIVE = {
    "BucketName": BUCKET, "VersioningConfiguration": {"Status": "Enabled"}, "Tags": [{"Key": "Team", "Value": "data"}],
    "AccessToken": "super-secret", "NotificationConfiguration": {"password_hint": "x", "Topic": "t"},
}
RESOURCE = 'resource "aws_s3_bucket" "logs" {\n  bucket = "acme-logs"\n}\n'
IMPORT_BLOCK = 'import {\n  to = aws_s3_bucket.logs\n  id = "acme-logs"\n}\n'
BASE_FILES = {"envs/prod/main.tf": 'resource "aws_instance" "web" {\n  ami = "ami-1"\n}\n'}


def with_files(*extra: str) -> dict[str, str]:
    return {"envs/prod/main.tf": BASE_FILES["envs/prod/main.tf"], "envs/prod/adopted.tf": "".join(extra)}


# --- patch_tasks: pure helpers ------------------------------------------------------------------------------

@pytest.mark.parametrize("address,ok", [
    ("aws_s3_bucket.logs", True), ("aws_s3_bucket.logs-2", True), ("aws_s3_bucket._x", True),
    ("module.a.aws_s3_bucket.logs", False), ('aws_s3_bucket.logs["a"]', False), ("aws_s3_bucket.logs[0]", False),
    ("aws_s3_bucket", False), ("data.aws_s3_bucket.logs", False), ("aws_s3_bucket.1x", False),
    ("AWS_S3_bucket.x", False), ("", False), ("aws_s3_bucket.logs\nimport", False),
])
def test_root_resource_address_shape(address, ok):
    assert (patch_tasks.split_root_address(address) is not None) is ok


def test_snapshot_drops_secret_looking_keys_and_masks_variable_maps():
    scrubbed = patch_tasks.scrub_snapshot({
        "Name": "n", "MasterUserPassword": "p", "db_password": "p", "SecretString": "s", "AuthToken": "t",
        "key_material": "k", "PrivateKey": "k", "Nested": [{"ok": 1, "ApiSecretArn": "x"}],
        "Environment": {"Variables": {"DB_HOST": "db", "API_KEY": "abc"}},
    })
    assert scrubbed == {"Name": "n", "Nested": [{"ok": 1}],
                        "Environment": {"Variables": {"DB_HOST": "(omitted)", "API_KEY": "(omitted)"}}}


class CloudControl:
    def __init__(self, properties=None, error=None):
        self.properties, self.error, self.calls = properties, error, []

    def get_resource(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return {"ResourceDescription": {"Identifier": kwargs["Identifier"], "Properties": json.dumps(self.properties)}}


def session_for(client):
    seen = {}

    def factory(account_id, region, settings):
        seen["call"] = (account_id, region)
        return SimpleNamespace(client=lambda name, region_name=None: seen.setdefault("client", (name, region_name, client))[2])

    return factory, seen


def test_live_snapshot_reads_cloud_control_and_scrubs():
    client = CloudControl(LIVE)
    factory, seen = session_for(client)
    snapshot = patch_tasks.live_snapshot(factory(ACCOUNT, REGION, None), REGION, "AWS::S3::Bucket", BUCKET)
    assert client.calls == [{"TypeName": "AWS::S3::Bucket", "Identifier": BUCKET}]
    assert seen["client"][:2] == ("cloudcontrol", REGION)
    assert snapshot == {"BucketName": BUCKET, "VersioningConfiguration": {"Status": "Enabled"},
                        "Tags": [{"Key": "Team", "Value": "data"}], "NotificationConfiguration": {"Topic": "t"}}


def test_live_snapshot_refuses_a_document_too_large_for_the_patcher():
    factory, _ = session_for(CloudControl({"Blob": "x" * (patch_tasks.SNAPSHOT_LIMIT + 1)}))
    with pytest.raises(ValueError, match="too large"):
        patch_tasks.live_snapshot(factory(ACCOUNT, REGION, None), REGION, "AWS::S3::Bucket", BUCKET)


# --- patch_tasks: static check ------------------------------------------------------------------------------

ADOPT = {"kind": "adopt", "address": ADDRESS, "import_id": BUCKET}
CODIFY = {"kind": "codify_state", "address": ADDRESS}


def adopt_errors(*blocks, task=ADOPT):
    return patch_tasks.task_patch_errors(task, BASE_FILES, with_files(*blocks))


def test_adopt_check_accepts_one_resource_and_one_import_in_any_file():
    assert adopt_errors(RESOURCE, IMPORT_BLOCK) == []
    split = {"envs/prod/main.tf": BASE_FILES["envs/prod/main.tf"] + RESOURCE, "envs/prod/imports.tf": IMPORT_BLOCK}
    assert patch_tasks.task_patch_errors(ADOPT, BASE_FILES, split) == []


def test_adopt_check_accepts_formatting_comments_variables_and_secret_ignore_changes():
    resource = ('# adopted\nresource "aws_s3_bucket" "logs" {\n  bucket = var.bucket\n  tags   = local.tags\n'
                '  lifecycle {\n    ignore_changes = [tags]\n  }\n}\n')
    extras = 'variable "bucket" {\n  default = "acme-logs"\n}\nlocals {\n  tags = {}\n}\n'
    assert adopt_errors(extras, resource, IMPORT_BLOCK) == []


def test_adopt_check_accepts_json_configuration():
    document = json.dumps({"resource": {"aws_s3_bucket": {"logs": {"bucket": BUCKET}}},
                           "import": {"to": ADDRESS, "id": BUCKET}})
    assert patch_tasks.task_patch_errors(ADOPT, {}, {"envs/prod/adopted.tf.json": document}) == []


@pytest.mark.parametrize("blocks,fragment", [
    ((RESOURCE,), "added import block"),
    ((IMPORT_BLOCK,), "added resource block"),
    ((RESOURCE, IMPORT_BLOCK.replace('"acme-logs"', '"other"')), "added import block"),
    ((RESOURCE, IMPORT_BLOCK.replace("aws_s3_bucket.logs", "aws_s3_bucket.other")), "added import block"),
    ((RESOURCE, IMPORT_BLOCK.replace('"acme-logs"', '"${var.bucket}"')), "added import block"),
    ((RESOURCE, IMPORT_BLOCK, IMPORT_BLOCK.replace("logs", "logs2")), "added import block"),
    ((RESOURCE.replace('"logs"', '"other"'), IMPORT_BLOCK), "added resource block"),
    ((RESOURCE.replace('"aws_s3_bucket"', '"aws_sqs_queue"'), IMPORT_BLOCK), "added resource block"),
    ((RESOURCE, RESOURCE.replace('"logs"', '"two"'), IMPORT_BLOCK), "added resource block"),
    ((RESOURCE, IMPORT_BLOCK, 'module "m" {\n  source = "./m"\n}\n'), "may not add a module"),
    ((RESOURCE, IMPORT_BLOCK, 'data "aws_ami" "a" {\n  most_recent = true\n}\n'), "may not add a data"),
    ((RESOURCE, IMPORT_BLOCK, 'output "o" {\n  value = 1\n}\n'), "may not add a output"),
    ((RESOURCE, IMPORT_BLOCK, 'moved {\n  from = aws_s3_bucket.a\n  to   = aws_s3_bucket.b\n}\n'), "may not add a moved"),
    ((RESOURCE, IMPORT_BLOCK, 'removed {\n  from = aws_instance.web\n}\n'), "may not add a removed"),
])
def test_adopt_check_rejects(blocks, fragment):
    errors = adopt_errors(*blocks)
    assert errors and any(fragment in error for error in errors), errors


def test_adopt_check_rejects_changing_or_removing_existing_blocks():
    changed = {"envs/prod/main.tf": BASE_FILES["envs/prod/main.tf"].replace("ami-1", "ami-2"),
               "envs/prod/adopted.tf": RESOURCE + IMPORT_BLOCK}
    removed = {"envs/prod/main.tf": "", "envs/prod/adopted.tf": RESOURCE + IMPORT_BLOCK}
    assert any("may not change or remove" in e for e in patch_tasks.task_patch_errors(ADOPT, BASE_FILES, changed))
    assert any("may not change or remove" in e for e in patch_tasks.task_patch_errors(ADOPT, BASE_FILES, removed))


def test_adopt_check_rejects_a_resource_that_already_exists_at_the_address():
    base = {"envs/prod/main.tf": RESOURCE}
    head = {"envs/prod/main.tf": RESOURCE.replace("acme-logs", "changed"), "envs/prod/imports.tf": IMPORT_BLOCK}
    assert patch_tasks.task_patch_errors(ADOPT, base, head)


@pytest.mark.parametrize("content", ['resource "aws_s3_bucket" "logs" {', "not hcl at all {{{"])
def test_check_fails_closed_on_unreadable_configuration(content):
    errors = patch_tasks.task_patch_errors(ADOPT, BASE_FILES, {"envs/prod/adopted.tf": content})
    assert errors and "rejected" in errors[0]


@pytest.mark.parametrize("task", [
    {"kind": "adopt", "address": "module.a.aws_s3_bucket.logs", "import_id": "x"},
    {"kind": "adopt", "address": ADDRESS, "import_id": ""},
    {"kind": "other", "address": ADDRESS},
])
def test_check_rejects_a_malformed_task(task):
    assert patch_tasks.task_patch_errors(task, BASE_FILES, with_files(RESOURCE, IMPORT_BLOCK))


def test_codify_check_accepts_exactly_one_resource():
    assert patch_tasks.task_patch_errors(CODIFY, BASE_FILES, with_files(RESOURCE)) == []


@pytest.mark.parametrize("blocks,fragment", [
    ((), "added resource block"),
    ((RESOURCE, IMPORT_BLOCK), "no import block"),
    ((RESOURCE, RESOURCE.replace('"logs"', '"two"')), "added resource block"),
    ((RESOURCE.replace('"logs"', '"other"'),), "added resource block"),
    ((RESOURCE, 'module "m" {\n  source = "./m"\n}\n'), "may not add a module"),
    ((RESOURCE, 'data "aws_ami" "a" {\n  most_recent = true\n}\n'), "may not add a data"),
    ((RESOURCE, 'output "o" {\n  value = 1\n}\n'), "may not add a output"),
])
def test_codify_check_rejects(blocks, fragment):
    errors = patch_tasks.task_patch_errors(CODIFY, BASE_FILES, with_files(*blocks))
    assert errors and any(fragment in error for error in errors), errors


def test_snapshot_diff_only_judges_what_one_patch_changed(tmp_path):
    (tmp_path / "a.tf").write_text(BASE_FILES["envs/prod/main.tf"])
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "ignored.tf").write_text(RESOURCE)
    before = patch_tasks.config_snapshot(tmp_path)
    assert set(before) == {"a.tf"}
    (tmp_path / "b.tf").write_text(RESOURCE)
    after = patch_tasks.config_snapshot(tmp_path)
    assert patch_tasks.snapshot_patch_errors(CODIFY, before, after) == []
    (tmp_path / "c.tf").write_text(RESOURCE.replace('"logs"', '"two"'))
    assert patch_tasks.snapshot_patch_errors(CODIFY, before, patch_tasks.config_snapshot(tmp_path))


# --- patcher prompt -----------------------------------------------------------------------------------------

def unmanaged_finding(**overrides) -> Finding:
    values = dict(
        id="fnd_unmanaged", address=f"unmanaged:AWS::S3::Bucket:{BUCKET}", resource_type="aws_s3_bucket",
        resource_id=BUCKET, drift_kind="unmanaged_resource", severity="high", account_id=ACCOUNT, region=REGION,
        repo="", root_dir="", drift_hash="", fingerprint="fp-unmanaged", aws_identity_key=f"{ACCOUNT}:{REGION}:{BUCKET}",
        changes_json=json.dumps({
            "arn": f"arn:aws:s3:::{BUCKET}", "cfn_type": "AWS::S3::Bucket", "tags": {"Team": "data"}, "name": BUCKET,
            "candidates": [{"target_id": "tgt_prod", "score": 3}], "source": "cloud-control",
        }),
    )
    return Finding(**{**values, **overrides})


def test_adopt_prompt_gives_the_snapshot_the_import_block_and_the_rules():
    finding = unmanaged_finding(root_dir="envs/prod")
    context = {"address": ADDRESS, "import_id": BUCKET, "cfn_type": "AWS::S3::Bucket",
               "snapshot": patch_tasks.scrub_snapshot(LIVE)}
    prompt = build_patch_prompt(finding, "Engineer note.", task_kind="adopt", task_context=context)
    assert "## Adopt task" in prompt and f"`{ADDRESS}`" in prompt and f'id = "{BUCKET}"' in prompt
    assert f"to = {ADDRESS}" in prompt and 'resource "aws_s3_bucket" "logs"' in prompt
    assert '"Status": "Enabled"' in prompt and "AWS::S3::Bucket" in prompt
    assert "super-secret" not in prompt and "AccessToken" not in prompt
    assert "ignore_changes" in prompt and "naming, variables, locals and tagging" in prompt
    assert "Add no other `resource`, `module`, `data`" in prompt
    assert "Engineer note." in prompt
    assert "Observed Drift" not in prompt and "Approved Terraform target values" not in prompt


def test_codify_prompt_gives_state_values_and_masked_paths():
    finding = Finding(id="f", address="aws_instance.extra", resource_type="aws_instance", resource_id="i-0abc",
                      root_dir="infra", drift_hash="d", fingerprint="fp", drift_kind="state_ahead_of_code")
    context = {"address": "aws_instance.extra", "values": {"instance_type": "t3.micro", "user_data": "(sensitive)"},
               "masked_paths": ["user_data"]}
    prompt = build_patch_prompt(finding, task_kind="codify_state", task_context=context)
    assert "## Codify state task" in prompt and '"instance_type": "t3.micro"' in prompt
    assert "Masked paths (their values are secret): user_data" in prompt
    assert "Add no import block" in prompt and 'resource "aws_instance" "extra"' in prompt
    assert "`infra/`" in prompt


@pytest.mark.parametrize("kind", ["adopt", "codify_state"])
def test_task_prompt_needs_an_address(kind):
    with pytest.raises(ValueError):
        build_patch_prompt(unmanaged_finding(), task_kind=kind, task_context={})


def test_ordinary_prompt_is_unchanged_by_the_task_parameters():
    finding = Finding(id="f", address="aws_instance.a", resource_type="aws_instance", root_dir="infra",
                      drift_hash="d", fingerprint="fp", changes_json=json.dumps([{"path": "x", "before": 1, "after": 2}]))
    assert "Observed Drift" in build_patch_prompt(finding)
    assert build_patch_prompt(finding) == build_patch_prompt(finding, task_kind=None, task_context=None)


# --- orchestrator -------------------------------------------------------------------------------------------

def git(*args, cwd):
    return subprocess.check_output(["git", "-C", str(cwd), *args], text=True).strip()


def infra_repo(tmp_path) -> Path:
    repo = tmp_path / "origin"
    (repo / "envs" / "prod").mkdir(parents=True)
    (repo / "envs" / "prod" / "main.tf").write_text(BASE_FILES["envs/prod/main.tf"])
    return repo


def make(tmp_path, *, github=False, target=TARGET, finding=None, session=None):
    store = Store(f"sqlite:///{tmp_path / 'adopt.db'}")
    store.init_db()
    settings = Settings(
        _env_file=None, local_infra_repo_path=str(infra_repo(tmp_path)),
        **({"github_repo": "acme/infra", "github_token": "token"} if github else {"github_repo": "", "github_token": ""}),
    )
    orch = Orchestrator(store, settings)
    if target:
        store.insert_targets([dict(target)])
    store.save_finding(finding or unmanaged_finding())
    client = CloudControl(LIVE)
    factory, seen = session_for(client)
    orch.readonly_session_factory = session or factory
    return store, orch, client, seen


def adopt(orch, **overrides):
    args = dict(target_id="tgt_prod", address=ADDRESS, request_id="req-1", actor="alice")
    return asyncio.run(orch.adopt_unmanaged("fnd_unmanaged", **{**args, **overrides}))


def refused(orch, status, **overrides):
    with pytest.raises(HTTPException) as exc:
        adopt(orch, **overrides)
    assert exc.value.status_code == status, exc.value.detail
    return str(exc.value.detail)


def writes(files):
    """A patcher stub that writes files into the checkout the way the agent would."""
    async def patch(*, repo_dir, finding, **kwargs):
        for rel, content in files.items():
            path = Path(repo_dir) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return PatchResult("Adopted the bucket.", "diff --git a/x b/x", sorted(files), engine=PATCHER_ENGINE)
    return AsyncMock(side_effect=patch)


GOOD = {"envs/prod/adopted.tf": RESOURCE + "\n" + IMPORT_BLOCK}


def test_adopt_runs_the_update_iac_path_under_a_dedicated_approval(tmp_path, monkeypatch):
    store, orch, client, seen = make(tmp_path)
    patcher = writes(GOOD)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", patcher)
    result = adopt(orch)

    assert seen["call"] == (ACCOUNT, REGION)
    assert client.calls == [{"TypeName": "AWS::S3::Bucket", "Identifier": BUCKET}]
    kwargs = patcher.await_args.kwargs
    assert kwargs["task_kind"] == "adopt" and kwargs["approved_adoptions"] is None
    context = kwargs["task_context"]
    assert (context["address"], context["import_id"], context["cfn_type"]) == (ADDRESS, BUCKET, "AWS::S3::Bucket")
    assert "AccessToken" not in json.dumps(context) and context["snapshot"]["BucketName"] == BUCKET
    assert kwargs["finding"].root_dir == "envs/prod"

    finding = store.get_finding("fnd_unmanaged")
    assert (finding.repo, finding.root_dir, finding.target_id, finding.workspace) == ("acme/infra", "envs/prod", "tgt_prod", "default")
    rem = store.get_remediation(result["remediation_id"])
    assert (rem.direction, rem.status, rem.finding_id, rem.decided_by) == ("update_iac", "pr_open", "fnd_unmanaged", "alice")
    assert result == {
        "finding_id": "fnd_unmanaged", "status": finding.status, "task_kind": "adopt", "target_id": "tgt_prod",
        "address": ADDRESS, "import_id": BUCKET, "remediation_id": rem.id, "remediation_status": "pr_open",
        "branch": rem.branch_name, "pr_number": None, "pr_url": None, "operation_phase": "pr_open",
    }
    assert {"adopt_requested", "update_terraform_started", "terraform_patch_prepared"} <= {
        e.event_type for e in store.list_audit("fnd_unmanaged")}
    trace = store.list_model_traces("fnd_unmanaged")[0]
    assert "## Adopt task" in trace.user_prompt and f'id = "{BUCKET}"' in trace.user_prompt


def test_adopt_is_idempotent_for_the_same_request_id(tmp_path, monkeypatch):
    store, orch, _, _ = make(tmp_path)
    patcher = writes(GOOD)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", patcher)
    first = adopt(orch)
    second = adopt(orch)
    assert first["remediation_id"] == second["remediation_id"]
    assert patcher.await_count == 1
    assert len(store.list_remediations("fnd_unmanaged")) == 1


@pytest.mark.parametrize("files,fragment", [
    ({"envs/prod/adopted.tf": RESOURCE}, "added import block"),
    ({"envs/prod/adopted.tf": RESOURCE + IMPORT_BLOCK + RESOURCE.replace('"logs"', '"extra"')}, "added resource block"),
    ({"envs/prod/adopted.tf": RESOURCE + IMPORT_BLOCK + 'module "m" {\n  source = "./m"\n}\n'}, "may not add a module"),
    ({"envs/prod/adopted.tf": RESOURCE + IMPORT_BLOCK.replace("acme-logs", "wrong")}, "added import block"),
    ({"envs/prod/adopted.tf": RESOURCE + IMPORT_BLOCK,
      "envs/prod/main.tf": BASE_FILES["envs/prod/main.tf"].replace("ami-1", "ami-9")}, "may not change or remove"),
])
def test_a_patch_beyond_the_approval_fails_before_any_pr(tmp_path, monkeypatch, files, fragment):
    store, orch, _, _ = make(tmp_path, github=True)
    prepare_github_double(store, orch, monkeypatch, tmp_path)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", writes(files))
    publish = AsyncMock()
    monkeypatch.setattr(orch, "_commit_push_and_open_pr", publish)
    with pytest.raises(HTTPException) as exc:
        adopt(orch)
    assert exc.value.status_code == 500 and "Update Terraform failed" in exc.value.detail
    publish.assert_not_awaited()
    [rem] = store.list_remediations("fnd_unmanaged")
    assert rem.status == "failed"
    audit = [e.summary for e in store.list_audit("fnd_unmanaged") if e.event_type == "update_terraform_failed"]
    assert audit and fragment in audit[0]
    assert store.get_finding("fnd_unmanaged").status == "open"


def prepare_github_double(store, orch, monkeypatch, tmp_path):
    """Run the GitHub-configured branch without GitHub: a real checkout, no clone, no PR."""
    store.record_state_observation(StateObservation(
        target_id="tgt_prod", repo="acme/infra", root_dir="envs/prod", lineage="lineage", serial=7,
        state_digest="d" * 64, commit_sha="a" * 40, observed_at=datetime.now(timezone.utc),
    ))
    target = store.get_target("tgt_prod")
    target["reviewed_scan_identity"] = {"state": {"lineage": "lineage", "serial": 7, "digest": "d" * 64}}
    store.transition_target("tgt_prod", store.get_target("tgt_prod"), {"reviewed_scan_identity": target["reviewed_scan_identity"]})

    def prepare(work, branch, finding):
        subprocess.run(["git", "init", "-q", str(work)], check=True)
        (work / "envs" / "prod").mkdir(parents=True)
        (work / "envs" / "prod" / "main.tf").write_text(BASE_FILES["envs/prod/main.tf"])
        for args in (["config", "user.email", "t@local"], ["config", "user.name", "T"], ["add", "-A"],
                     ["commit", "-qm", "base"], ["checkout", "-qb", branch]):
            git(*args, cwd=work)

    monkeypatch.setattr(orch, "_prepare_repo_workspace", prepare)
    monkeypatch.setattr(orch, "reviewed_identity", Mock(return_value=target["reviewed_scan_identity"]))


def test_github_flow_binds_the_finding_to_the_targets_reviewed_scan_and_publishes_the_task(tmp_path, monkeypatch):
    store, orch, _, _ = make(tmp_path, github=True)
    prepare_github_double(store, orch, monkeypatch, tmp_path)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", writes(GOOD))
    pr = {"number": 12, "html_url": "https://github.com/acme/infra/pull/12"}
    publish = AsyncMock(return_value=(pr, "a" * 40, "b" * 40, {"task_kind": "adopt"}))
    monkeypatch.setattr(orch, "_commit_push_and_open_pr", publish)
    result = adopt(orch)
    finding = store.get_finding("fnd_unmanaged")
    assert (finding.commit_sha, finding.state_lineage, finding.state_serial) == ("a" * 40, "lineage", 7)
    assert json.loads(finding.reviewed_identity_json)["state"]["lineage"] == "lineage"
    kwargs = publish.await_args.kwargs
    assert kwargs["approval_meta"]["task_kind"] == "adopt"
    assert kwargs["approval_meta"]["allowed_imports"] == [IMPORT]
    assert kwargs["scoped_addresses"] == [ADDRESS]
    assert result["pr_number"] == 12 and result["pr_url"] == pr["html_url"] and result["status"] == "remediating"


def test_the_approval_record_carries_the_task_kind_and_is_not_widened_by_the_patch(tmp_path):
    store, orch, _, _ = make(tmp_path, github=True)
    work = tmp_path / "work"
    work.mkdir()
    (work / "main.tf").write_text(BASE_FILES["envs/prod/main.tf"])
    for args in (["init", "-q"], ["config", "user.email", "t@local"], ["config", "user.name", "T"], ["add", "-A"],
                 ["commit", "-qm", "base"]):
        git(*args, cwd=work)
    (work / "main.tf").write_text(BASE_FILES["envs/prod/main.tf"] + RESOURCE + IMPORT_BLOCK
                                  + RESOURCE.replace('"logs"', '"smuggled"'))
    finding = unmanaged_finding(repo="acme/infra", root_dir=".", commit_sha=git("rev-parse", "HEAD", cwd=work))
    github = SimpleNamespace(token="t", repo="acme/infra", open_pull_request=AsyncMock(return_value={"number": 5, "html_url": "u"}))
    orch._gh_for_finding = lambda f: github
    orch._run_authenticated_git = Mock()
    orch._write_s3_approval_record = Mock()
    orch._dispatch_central_pr_plan = AsyncMock()
    _, _, _, record = asyncio.run(orch._commit_push_and_open_pr(
        work, "ballast/drift-fix-x", finding, decided_by="alice", rationale="r", patch_summary="s",
        verified_files={"main.tf"}, scoped_addresses=[ADDRESS],
        approval_meta={"task_kind": "adopt", "allowed_imports": [IMPORT]},
    ))
    assert record["task_kind"] == "adopt" and record["allowed_imports"] == [IMPORT]
    assert record["approved_addresses"] == [ADDRESS]  # the extra resource the agent added is not approved
    assert github.open_pull_request.await_args.kwargs["title"] == f"Adopt {ADDRESS} into Terraform (fnd_unmanaged)"
    assert orch._write_s3_approval_record.call_args.args[-1] == record


def test_other_approval_records_carry_no_task_kind(tmp_path):
    store, orch, _, _ = make(tmp_path, github=True)
    work = tmp_path / "work"
    work.mkdir()
    (work / "main.tf").write_text(BASE_FILES["envs/prod/main.tf"])
    for args in (["init", "-q"], ["config", "user.email", "t@local"], ["config", "user.name", "T"], ["add", "-A"],
                 ["commit", "-qm", "base"]):
        git(*args, cwd=work)
    (work / "main.tf").write_text(BASE_FILES["envs/prod/main.tf"].replace("ami-1", "ami-2"))
    finding = unmanaged_finding(repo="acme/infra", root_dir=".", commit_sha=git("rev-parse", "HEAD", cwd=work),
                                address="aws_instance.web", drift_kind="modified")
    github = SimpleNamespace(token="t", repo="acme/infra", open_pull_request=AsyncMock(return_value={"number": 5, "html_url": "u"}))
    orch._gh_for_finding = lambda f: github
    orch._run_authenticated_git = Mock()
    orch._write_s3_approval_record = Mock()
    orch._dispatch_central_pr_plan = AsyncMock()
    _, _, _, record = asyncio.run(orch._commit_push_and_open_pr(
        work, "ballast/drift-fix-x", finding, decided_by="alice", rationale="r", patch_summary="s",
        verified_files={"main.tf"}, scoped_addresses=["aws_instance.web"],
        approval_meta={"expected_values": [{"address": "aws_instance.web", "attribute_path": "ami", "desired_value": "ami-2"}]},
    ))
    assert "task_kind" not in record
    assert github.open_pull_request.await_args.kwargs["title"].startswith("Reconcile drift on aws_instance.web")


# --- validation and refusals --------------------------------------------------------------------------------

def test_engine_other_than_terraform_or_opentofu_is_refused_with_409(tmp_path):
    for engine in ("terragrunt", "cloudformation", "sam", "cdk", "pulumi"):
        (tmp_path / engine).mkdir()
        _, orch, client, _ = make(tmp_path / engine, target={**TARGET, "engine": engine})
        assert "Terraform and OpenTofu targets only" in refused(orch, 409)
        assert client.calls == []


def test_opentofu_is_accepted(tmp_path, monkeypatch):
    store, orch, _, _ = make(tmp_path, target={**TARGET, "engine": "opentofu"})
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", writes(GOOD))
    assert adopt(orch)["remediation_status"] == "pr_open"
    assert store.get_finding("fnd_unmanaged").engine == "opentofu"


@pytest.mark.parametrize("address", [
    "aws_sqs_queue.logs",              # another Terraform type
    "module.m.aws_s3_bucket.logs",     # not a root-module address
    'aws_s3_bucket.logs["a"]', "aws_s3_bucket.logs[0]", "aws_s3_bucket", "", "aws s3_bucket.logs",
    "aws_s3_bucket.logs\nimport {}",
])
def test_the_address_must_be_a_root_resource_of_the_findings_terraform_type(tmp_path, address):
    _, orch, client, _ = make(tmp_path)
    refused(orch, 422, address=address)
    assert client.calls == []


def test_the_address_may_not_already_be_managed_by_the_target(tmp_path, monkeypatch):
    store, orch, client, _ = make(tmp_path)
    store.replace_managed_inventory("tgt_prod", [
        {"account_id": ACCOUNT, "region": REGION, "address": ADDRESS, "resource_type": "aws_s3_bucket", "resource_id": "other"},
    ], scan_run_id="1", observed_at=datetime.now(timezone.utc), complete=True, truncated=False)
    assert "already managed" in refused(orch, 409)
    assert client.calls == []
    # Only this target's rows count: the same address under another target is a different resource.
    store.replace_managed_inventory("tgt_prod", [], scan_run_id="2", observed_at=datetime.now(timezone.utc),
                                    complete=True, truncated=False)
    store.replace_managed_inventory("tgt_other", [
        {"account_id": ACCOUNT, "region": REGION, "address": ADDRESS, "resource_type": "aws_s3_bucket"},
    ], scan_run_id="3", observed_at=datetime.now(timezone.utc), complete=True, truncated=False)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", writes(GOOD))
    assert adopt(orch)["remediation_status"] == "pr_open"


@pytest.mark.parametrize("target,fragment", [
    (None, "active, verified target"),
    ({**TARGET, "status": "archived"}, "active, verified target"),
    ({**TARGET, "status": "approved"}, "active, verified target"),
    ({**TARGET, "account_id": "222222222222"}, "account and region"),
    ({**TARGET, "region": "eu-west-1"}, "account and region"),
])
def test_target_must_be_active_and_in_the_same_account_and_region(tmp_path, target, fragment):
    _, orch, client, _ = make(tmp_path, target=target)
    assert fragment in refused(orch, 409)
    assert client.calls == []


def test_a_provider_role_account_counts_as_the_targets_account(tmp_path, monkeypatch):
    target = {**TARGET, "account_id": "999999999999",
              "engine_config": {"provider_roles": {"aws.member": {"account_id": ACCOUNT, "region": REGION}}}}
    _, orch, _, _ = make(tmp_path, target=target)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", writes(GOOD))
    assert adopt(orch)["remediation_status"] == "pr_open"


@pytest.mark.parametrize("finding,status", [
    (unmanaged_finding(drift_kind="modified"), 409),
    (unmanaged_finding(status="resolved"), 409),
    (unmanaged_finding(changes_json="[]"), 409),
    (unmanaged_finding(resource_id=None), 409),
])
def test_only_an_open_unmanaged_finding_with_its_resource_identity_can_be_adopted(tmp_path, finding, status):
    _, orch, client, _ = make(tmp_path, finding=finding)
    refused(orch, status)
    assert client.calls == []


def test_unknown_finding_is_404(tmp_path):
    _, orch, _, _ = make(tmp_path)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.adopt_unmanaged("missing", target_id="tgt_prod", address=ADDRESS, request_id="r", actor="a"))
    assert exc.value.status_code == 404


def test_github_flow_needs_a_reviewed_scan_of_the_target(tmp_path):
    _, orch, client, _ = make(tmp_path, github=True)
    refused(orch, 409)
    assert client.calls == []


@pytest.mark.parametrize("error,status", [
    (ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetResource"), 502),
    (RuntimeError("Cannot assume the read-only role"), 409),
])
def test_unreadable_live_configuration_stops_before_any_change(tmp_path, monkeypatch, error, status):
    def failing(account_id, region, settings):
        raise error

    store, orch, _, _ = make(tmp_path, session=failing)
    patcher = writes(GOOD)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", patcher)
    refused(orch, status)
    patcher.assert_not_awaited()
    assert store.list_remediations("fnd_unmanaged") == []
    assert store.get_finding("fnd_unmanaged").target_id is None


def test_cloud_control_failure_is_reported_without_provider_text(tmp_path):
    client = CloudControl(error=ClientError({"Error": {"Code": "AccessDenied", "Message": "arn:aws:secret"}}, "GetResource"))
    factory, _ = session_for(client)
    _, orch, _, _ = make(tmp_path, session=factory)
    detail = refused(orch, 502)
    assert "AccessDenied" in detail and "arn:aws:secret" not in detail


def test_decide_update_iac_refuses_adopt_for_a_non_hcl_engine_even_when_called_directly(tmp_path):
    store, orch, _, _ = make(tmp_path, finding=unmanaged_finding(engine="cloudformation", repo="acme/infra", root_dir="envs/prod"))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.decide_update_iac(
            "fnd_unmanaged", decided_by="a", rationale="r", expected_fingerprint="fp-unmanaged",
            approval_meta={"task_kind": "adopt", "allowed_imports": [IMPORT]},
            task_context={"address": ADDRESS, "import_id": BUCKET, "snapshot": {}}))
    assert exc.value.status_code == 409 and "Terraform and OpenTofu targets only" in exc.value.detail
    assert store.list_remediations("fnd_unmanaged") == []


def test_decide_update_iac_needs_exactly_one_import_and_a_snapshot_for_adopt(tmp_path):
    _, orch, _, _ = make(tmp_path)
    for meta, context in (({"task_kind": "adopt", "allowed_imports": []}, {"address": ADDRESS}),
                          ({"task_kind": "adopt", "allowed_imports": [IMPORT]}, None),
                          ({"task_kind": "adopt", "allowed_imports": [IMPORT, IMPORT]}, {"address": ADDRESS})):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(orch.decide_update_iac("fnd_unmanaged", decided_by="a", rationale="r",
                                               approval_meta=meta, task_context=context))
        assert exc.value.status_code == 422
