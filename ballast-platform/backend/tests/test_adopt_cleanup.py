"""Adopt cleanup: remove the import block an Adopt PR left behind, once discovery resolves the finding as adopted."""
import asyncio
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from app.config import Settings
from app.models import AuditEvent, Finding, Remediation, StateObservation
from app.services import orchestrator as orchestrator_module
from app.services import patch_tasks
from app.services.github_client import GitHubError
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
RESOURCE = 'resource "aws_s3_bucket" "logs" {\n  bucket = "acme-logs"\n}\n'
OTHER = 'resource "aws_instance" "web" {\n  ami = "ami-1"\n}\n'
IMPORT_BLOCK = 'import {\n  to = aws_s3_bucket.logs\n  id = "acme-logs"\n}\n'
SIBLING = 'import {\n  to = aws_s3_bucket.other\n  id = "acme-other"\n}\n'


def crlf(text):
    return text.replace("\n", "\r\n")


def remove(*parts, address=ADDRESS, import_id=BUCKET):
    return patch_tasks.remove_import_block("".join(parts), address, import_id)


# --- block removal: accepted shapes -------------------------------------------------------------------------

@pytest.mark.parametrize("source,expected", [
    pytest.param(IMPORT_BLOCK + "\n" + RESOURCE, RESOURCE, id="start of file"),
    pytest.param(OTHER + "\n" + IMPORT_BLOCK + "\n" + RESOURCE, OTHER + "\n" + RESOURCE, id="middle"),
    pytest.param(RESOURCE + "\n" + IMPORT_BLOCK, RESOURCE, id="end of file"),
    pytest.param(RESOURCE + "\n" + IMPORT_BLOCK + "\n", RESOURCE, id="end of file, blank line after"),
    pytest.param(RESOURCE + "\n" + IMPORT_BLOCK.rstrip("\n"), RESOURCE, id="end of file, no final newline"),
    pytest.param(OTHER + IMPORT_BLOCK + RESOURCE, OTHER + RESOURCE, id="no blank lines around"),
    pytest.param(IMPORT_BLOCK, "", id="the only block"),
])
def test_block_removal_accepts_the_block_anywhere_in_the_file(source, expected):
    assert remove(source) == expected


def test_only_the_matching_import_block_goes_when_there_are_several():
    other_id = IMPORT_BLOCK.replace('"acme-logs"', '"acme-other-id"')
    source = SIBLING + "\n" + other_id + "\n" + IMPORT_BLOCK + "\n" + RESOURCE
    assert remove(source) == SIBLING + "\n" + other_id + "\n" + RESOURCE


def test_block_removal_keeps_line_endings_byte_for_byte():
    source = crlf(OTHER + "\n" + IMPORT_BLOCK + "\n" + RESOURCE)
    assert remove(source) == crlf(OTHER + "\n" + RESOURCE)
    mixed = OTHER + "\n" + crlf(IMPORT_BLOCK) + "\n" + RESOURCE
    assert remove(mixed) == OTHER + "\n" + RESOURCE
    assert remove(crlf(RESOURCE + "\n" + IMPORT_BLOCK)) == crlf(RESOURCE)


def test_comments_around_the_block_stay_and_comments_inside_it_go():
    commented = ('# Adopted by Ballast.\nimport { # why\n  # the bucket pre-dates the code\n  to = aws_s3_bucket.logs # address\n'
                 '  id = "acme-logs" // id\n}  # end\n')
    result = remove(OTHER, "\n", commented, "# directly after\n", RESOURCE)
    assert result == OTHER + "\n# Adopted by Ballast.\n# directly after\n" + RESOURCE


def test_the_comment_above_the_block_is_left_alone():
    source = OTHER + "\n# Adopted by Ballast.\n" + IMPORT_BLOCK + "\n" + RESOURCE
    assert remove(source) == OTHER + "\n# Adopted by Ballast.\n" + RESOURCE


@pytest.mark.parametrize("block", [
    'import {\n  id = "acme-logs"\n  to = aws_s3_bucket.logs\n}\n',
    'import {\n\tto = aws_s3_bucket.logs\n\tid = "acme-logs"\n}\n',
    'import{\n  to=aws_s3_bucket.logs\n  id="acme-logs"\n}\n',
    '  import {\n    to = aws_s3_bucket.logs\n\n    id = "acme-logs"\n  }\n',
])
def test_block_removal_accepts_formatting_variants(block):
    assert remove(OTHER, "\n", block, "\n", RESOURCE) == OTHER + "\n" + RESOURCE


# --- block removal: refusals --------------------------------------------------------------------------------

@pytest.mark.parametrize("source", [
    RESOURCE,                                                                        # no import at all
    RESOURCE + "\n" + SIBLING,                                                       # another import only
    RESOURCE + "\n" + IMPORT_BLOCK.replace("acme-logs", "acme-other"),               # same address, other id
    RESOURCE + "\n" + IMPORT_BLOCK + "\n" + IMPORT_BLOCK,                            # twice
    RESOURCE + "\n" + IMPORT_BLOCK.replace("}\n", '  provider = aws.west\n}\n'),    # not a block this code writes
    RESOURCE + "\n" + IMPORT_BLOCK.replace("}\n", "  for_each = var.x\n}\n"),
    RESOURCE + '\nimport {\n  to = aws_s3_bucket.logs\n  id = "${var.bucket}"\n}\n',
    RESOURCE + "\nimport { to = aws_s3_bucket.logs }\n",
])
def test_block_removal_refuses_anything_but_exactly_one_plain_block(source):
    with pytest.raises(patch_tasks.ImportCleanupError):
        remove(source)


# --- plan_import_removal: across the root module ------------------------------------------------------------

def plan(files, **kwargs):
    return patch_tasks.plan_import_removal(files, kwargs.get("address", ADDRESS), kwargs.get("import_id", BUCKET))


def test_plan_finds_the_file_that_holds_the_block():
    files = {"envs/prod/main.tf": OTHER, "envs/prod/adopted.tf": RESOURCE + "\n" + IMPORT_BLOCK,
             "envs/prod/imports.tf": SIBLING}
    assert plan(files) == ("envs/prod/adopted.tf", RESOURCE)


def test_plan_accepts_the_import_in_a_file_of_its_own():
    files = {"main.tf": OTHER + RESOURCE, "imports.tf": IMPORT_BLOCK}
    assert plan(files) == ("imports.tf", "")


def test_plan_accepts_crlf_files():
    files = {"main.tf": crlf(RESOURCE + "\n" + IMPORT_BLOCK)}
    assert plan(files) == ("main.tf", crlf(RESOURCE))


@pytest.mark.parametrize("files", [
    {"main.tf": OTHER + RESOURCE},                                      # already removed
    {"main.tf": RESOURCE, "imports.tf": SIBLING},
    {"main.tf": RESOURCE, "imports.tf": IMPORT_BLOCK.replace("acme-logs", "acme-other")},
])
def test_plan_reports_nothing_to_do_when_the_import_is_not_declared(files):
    assert plan(files) is None


@pytest.mark.parametrize("files,fragment", [
    ({"a.tf": RESOURCE + IMPORT_BLOCK, "b.tf": IMPORT_BLOCK}, "declared 2 times"),
    ({"a.tf": RESOURCE + IMPORT_BLOCK + "\n" + IMPORT_BLOCK}, "declared 2 times"),
    ({"a.tf": IMPORT_BLOCK, "b.tf": OTHER}, "0 resource blocks"),
    ({"a.tf": IMPORT_BLOCK + RESOURCE, "b.tf": RESOURCE}, "2 resource blocks"),
    ({"a.tf": IMPORT_BLOCK.replace("}\n", "  provider = aws.x\n}\n") + RESOURCE}, "plain import blocks"),
    ({"a.tf": RESOURCE + "/*\n" + IMPORT_BLOCK + "*/\n" + IMPORT_BLOCK}, "plain import blocks"),
    ({"a.tf": RESOURCE + "import {"}, "cannot be parsed"),
    ({"a.tf.json": json.dumps({"resource": {"aws_s3_bucket": {"logs": {"bucket": BUCKET}}},
                                "import": {"to": ADDRESS, "id": BUCKET}})}, "not an HCL text file"),
])
def test_plan_fails_closed(files, fragment):
    with pytest.raises(patch_tasks.ImportCleanupError, match=fragment):
        plan(files)


@pytest.mark.parametrize("address,import_id", [("module.m.aws_s3_bucket.logs", BUCKET), ('aws_s3_bucket.logs[0]', BUCKET),
                                               (ADDRESS, ""), (ADDRESS, "  ")])
def test_plan_refuses_a_malformed_approval(address, import_id):
    with pytest.raises(patch_tasks.ImportCleanupError):
        plan({"a.tf": RESOURCE + IMPORT_BLOCK}, address=address, import_id=import_id)


# --- the static check for the cleanup task ------------------------------------------------------------------

CLEANUP = {"kind": "adopt_cleanup", "address": ADDRESS, "import_id": BUCKET}


def cleanup_errors(base, head, task=CLEANUP):
    return patch_tasks.task_patch_errors(task, {"a.tf": base}, {"a.tf": head})


def test_the_check_accepts_exactly_the_removal_of_the_approved_import():
    assert cleanup_errors(RESOURCE + "\n" + IMPORT_BLOCK, RESOURCE) == []


@pytest.mark.parametrize("head,fragment", [
    (RESOURCE + "\n" + IMPORT_BLOCK, "removed import block"),                                 # nothing removed
    ("", "removed import block"),                                                            # the resource went too
    (OTHER + "\n" + RESOURCE.replace("acme-logs", "changed"), "may not change"),
    (RESOURCE + "\n" + OTHER, "may not add"),
    (RESOURCE + "\n" + SIBLING, "may not add"),
])
def test_the_check_rejects_any_other_edit(head, fragment):
    errors = cleanup_errors(RESOURCE + "\n" + IMPORT_BLOCK, head)
    assert errors and any(fragment in error for error in errors), errors


def test_the_check_rejects_removing_a_different_import_or_two_imports():
    base = RESOURCE + "\n" + IMPORT_BLOCK + "\n" + SIBLING
    assert cleanup_errors(base, RESOURCE + "\n" + IMPORT_BLOCK)
    assert cleanup_errors(base, RESOURCE)


@pytest.mark.parametrize("task", [
    {"kind": "adopt_cleanup", "address": ADDRESS, "import_id": ""},
    {"kind": "adopt_cleanup", "address": "module.m.aws_s3_bucket.logs", "import_id": BUCKET},
])
def test_the_check_rejects_a_malformed_cleanup_task(task):
    assert cleanup_errors(RESOURCE + IMPORT_BLOCK, RESOURCE, task)


# --- orchestrator -------------------------------------------------------------------------------------------

def git(*args, cwd):
    return subprocess.check_output(["git", "-C", str(cwd), *args], text=True).strip()


class Origin:
    """A GitHub repository double: files on the default branch, a real git checkout of them, and the REST calls."""

    def __init__(self, tmp_path, files):
        self.files, self.dir = dict(files), tmp_path / "origin"
        self.dir.mkdir()
        git("init", "-q", cwd=self.dir)
        git("config", "core.autocrlf", "false", cwd=self.dir)  # the files must reach the checkout byte for byte
        git("config", "user.email", "t@local", cwd=self.dir)
        git("config", "user.name", "T", cwd=self.dir)
        for path, text in files.items():
            (self.dir / path).parent.mkdir(parents=True, exist_ok=True)
            (self.dir / path).write_bytes(text.encode())
        git("add", "-A", cwd=self.dir)
        git("commit", "-qm", "base", cwd=self.dir)
        self.head = git("rev-parse", "HEAD", cwd=self.dir)
        self.existing_pr = None
        self.opened = []
        self.error = None
        self.gh = SimpleNamespace(
            repo="acme/infra", token="token", default_branch="main",
            find_branch_pull_request=AsyncMock(side_effect=lambda branch: self.existing_pr),
            get_branch_head=AsyncMock(side_effect=lambda branch: self.head),
            list_directory=AsyncMock(side_effect=self.list_directory),
            read_file=AsyncMock(side_effect=lambda path, ref: self.files.get(path)),
            open_pull_request=AsyncMock(side_effect=self.open_pull_request),
        )

    async def list_directory(self, path, ref):
        if self.error:
            raise self.error
        prefix = path.strip("/") + "/" if path.strip("/") not in ("", ".") else ""
        return [{"name": p[len(prefix):], "path": p, "type": "file"} for p in sorted(self.files)
                if p.startswith(prefix) and "/" not in p[len(prefix):]]

    async def open_pull_request(self, *, title, body, head, base=None):
        self.opened.append({"title": title, "body": body, "head": head})
        return {"number": 41, "html_url": "https://github.com/acme/infra/pull/41"}

    def checkout(self, work, branch, finding):
        subprocess.run(["git", "clone", "-q", "-c", "core.autocrlf=false", str(self.dir), str(work)], check=True)
        git("checkout", "-qb", branch, cwd=work)


def adopted_finding(**overrides):
    values = dict(
        id="fnd_unmanaged", address=f"unmanaged:AWS::S3::Bucket:{BUCKET}", resource_type="aws_s3_bucket",
        resource_id=BUCKET, drift_kind="unmanaged_resource", severity="high", account_id=ACCOUNT, region=REGION,
        repo="acme/infra", root_dir="envs/prod", target_id="tgt_prod", engine="terraform", status="resolved",
        drift_hash="", fingerprint="fp-unmanaged", aws_identity_key=f"{ACCOUNT}:{REGION}:{BUCKET}",
    )
    return Finding(**{**values, **overrides})


FILES = {"envs/prod/main.tf": OTHER, "envs/prod/adopted.tf": RESOURCE + "\n" + IMPORT_BLOCK}


def world(tmp_path, monkeypatch, *, files=FILES, github=True, target=TARGET, finding=None, adopt=True, managed=True,
          resolved_by="adopted", reviewed=True):
    """An adopted finding on an orchestrator with GitHub, git and the PR publication calls replaced by doubles."""
    store = Store(f"sqlite:///{tmp_path / 'cleanup.db'}")
    store.init_db()
    origin = Origin(tmp_path, files)
    settings = Settings(_env_file=None, **({"github_repo": "acme/infra", "github_token": "token"} if github
                                           else {"github_repo": "", "github_token": ""}))
    orch = Orchestrator(store, settings)
    if target:
        store.insert_targets([dict(target)])
        if reviewed:
            identity = {"state": {"lineage": "lineage", "serial": 8, "digest": "d" * 64}}
            store.transition_target("tgt_prod", store.get_target("tgt_prod"), {"reviewed_scan_identity": identity})
            store.record_state_observation(StateObservation(
                target_id="tgt_prod", repo="acme/infra", root_dir="envs/prod", lineage="lineage", serial=8,
                state_digest="d" * 64, commit_sha=origin.head, observed_at=datetime.now(timezone.utc)))
    store.save_finding(finding or adopted_finding())
    if adopt:
        store.save_remediation(Remediation(
            finding_id="fnd_unmanaged", direction="update_iac", status="pr_open", bound_fingerprint="fp-unmanaged",
            bound_drift_hash="", pr_number=12, approval_record_json=json.dumps(
                {"task_kind": "adopt", "allowed_imports": [IMPORT], "approved_addresses": [ADDRESS]})))
    if managed:
        store.replace_managed_inventory("tgt_prod", [
            {"account_id": ACCOUNT, "region": REGION, "address": ADDRESS, "resource_type": "aws_s3_bucket",
             "resource_id": BUCKET}], scan_run_id="2", observed_at=datetime.now(timezone.utc), complete=True,
            truncated=False)
    if resolved_by:
        store.record_audit("fnd_unmanaged", resolved_by, "now managed", actor="discovery")

    published = {}

    def push(args, operation, token):
        if operation == "push":
            work = args[2]
            published["files"] = git("diff", "--name-only", "HEAD~1", "HEAD", cwd=work).split()
            published["content"] = {p: Path(work, p).read_bytes().decode() for p in published["files"]}
            published["message"] = git("log", "-1", "--format=%B", cwd=work)

    monkeypatch.setattr(orch, "_gh_for_finding", lambda f: origin.gh)
    monkeypatch.setattr(orch, "_prepare_repo_workspace", origin.checkout)
    monkeypatch.setattr(orch, "_run_authenticated_git", push)
    monkeypatch.setattr(orch, "_write_s3_approval_record", Mock())
    monkeypatch.setattr(orch, "_dispatch_central_pr_plan", AsyncMock())
    monkeypatch.setattr(orch, "reviewed_identity", Mock(side_effect=lambda f, t: json.loads(f.reviewed_identity_json)))
    monkeypatch.setattr(orchestrator_module.blast, "resolve_for_publication", lambda *a, **k: (None, "unit-key", None))
    monkeypatch.setattr(orchestrator_module.blast, "approval_v2", lambda record, *a, **k: {**record, "version": "2.0"})
    return SimpleNamespace(store=store, orch=orch, origin=origin, published=published)


def run(env, finding_id="fnd_unmanaged"):
    return asyncio.run(env.orch.cleanup_adopted_import(finding_id))


def events(env, kind=None, finding_id="fnd_unmanaged"):
    rows = [e for e in env.store.list_audit(finding_id) if e.event_type.startswith("adopt_cleanup")]
    return [e for e in rows if kind in (None, e.event_type)]


def details(event: AuditEvent):
    return json.loads(event.details_json)


def test_cleanup_opens_one_pr_that_deletes_only_the_import_block(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    result = run(env)

    assert result == {"outcome": "opened", "pr_number": 41, "pr_url": "https://github.com/acme/infra/pull/41"}
    assert env.published["files"] == ["envs/prod/adopted.tf"]
    assert env.published["content"] == {"envs/prod/adopted.tf": RESOURCE}  # resource block untouched, import gone
    [pr] = env.origin.opened
    assert pr["title"] == f"Remove the import block for {ADDRESS} (fnd_unmanaged)"
    assert pr["head"] == "ballast/drift-fix-adopt-cleanup-fnd_unmanaged"
    [opened] = events(env)
    assert opened.event_type == "adopt_cleanup_opened"
    assert {k: details(opened)[k] for k in ("pr_number", "address", "import_id", "path")} == {
        "pr_number": 41, "address": ADDRESS, "import_id": BUCKET, "path": "envs/prod/adopted.tf"}
    assert env.store.get_finding("fnd_unmanaged").status == "resolved"
    env.orch._dispatch_central_pr_plan.assert_awaited_once()


def test_the_cleanup_approval_record_binds_the_task_and_the_removed_import(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    captured = {}
    env.orch._write_s3_approval_record = Mock(side_effect=lambda *args: captured.update(record=args[-1]))
    env.orch.settings = env.orch.settings.model_copy(update={"operation_table": "ops-table"})
    run(env)
    record = captured["record"]
    assert record["task_kind"] == "adopt_cleanup"
    assert record["removed_imports"] == [IMPORT]
    assert record["approved_addresses"] == [ADDRESS] and record["allowed_imports"] == []
    assert record["approved_creates"] == [] and record["approved_replaces"] == [] and record["expected_values"] == []
    assert record["repo"] == "acme/infra" and record["root_dir"] == "envs/prod" and record["decided_by"] == "discovery"
    assert record["branch"] == "ballast/drift-fix-adopt-cleanup-fnd_unmanaged"
    assert record["base_sha"] == env.origin.head and record["head_sha"] != env.origin.head
    assert record["reviewed_identity"]["state"]["serial"] == 8
    # The CI check treats any operation_* key as a coordinated approval and looks for a journal entry that a cleanup lacks.
    assert not any(key.startswith("operation_") for key in record)


def test_cleanup_handles_crlf_files_and_leaves_other_blocks_alone(tmp_path, monkeypatch):
    files = {"envs/prod/main.tf": crlf(OTHER + "\n" + RESOURCE + "\n" + IMPORT_BLOCK + "\n" + SIBLING.replace("other", "x"))}
    env = world(tmp_path, monkeypatch, files=files)
    assert run(env)["outcome"] == "opened"
    assert env.published["content"] == {"envs/prod/main.tf": crlf(OTHER + "\n" + RESOURCE + "\n"
                                                                  + SIBLING.replace("other", "x"))}


def test_a_second_call_never_opens_a_second_cleanup(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    assert run(env)["outcome"] == "opened"
    assert run(env)["outcome"] == "ignored"
    assert run(env)["outcome"] == "ignored"
    assert len(env.origin.opened) == 1 and len(events(env, "adopt_cleanup_opened")) == 1


def test_a_pr_already_on_the_cleanup_branch_is_recorded_not_duplicated(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    env.origin.existing_pr = {"number": 40, "html_url": "https://github.com/acme/infra/pull/40", "state": "open"}
    assert run(env) == {"outcome": "opened", "pr_number": 40, "pr_url": "https://github.com/acme/infra/pull/40"}
    assert env.origin.opened == [] and details(events(env)[0])["pr_number"] == 40
    env.origin.existing_pr = None
    assert run(env)["outcome"] == "ignored" and env.origin.opened == []


def test_no_cleanup_is_needed_when_the_default_branch_no_longer_declares_the_import(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, files={"envs/prod/main.tf": OTHER + RESOURCE})
    prepare = Mock(side_effect=env.origin.checkout)
    env.orch._prepare_repo_workspace = prepare
    assert run(env) == {"outcome": "not_needed"}
    [event] = events(env)
    assert event.event_type == "adopt_cleanup_not_needed" and details(event)["address"] == ADDRESS
    prepare.assert_not_called()
    assert env.origin.opened == []
    assert run(env)["outcome"] == "ignored" and len(events(env)) == 1


SKIPS = [
    pytest.param({"files": {"envs/prod/a.tf": RESOURCE + IMPORT_BLOCK, "envs/prod/b.tf": IMPORT_BLOCK}},
                 "declared 2 times", id="import declared twice"),
    pytest.param({"files": {"envs/prod/a.tf": RESOURCE + IMPORT_BLOCK + "\n" + IMPORT_BLOCK}},
                 "declared 2 times", id="import duplicated in one file"),
    pytest.param({"files": {"envs/prod/a.tf": IMPORT_BLOCK + OTHER}}, "0 resource blocks", id="resource block missing"),
    pytest.param({"files": {"envs/prod/a.tf": RESOURCE.replace('"logs"', '"two"') + IMPORT_BLOCK}},
                 "0 resource blocks", id="resource block for another address"),
    pytest.param({"files": {"envs/prod/a.tf": RESOURCE + IMPORT_BLOCK.replace("}\n", "  provider = aws.x\n}\n")}},
                 "plain import blocks", id="block shape unknown"),
    pytest.param({"files": {"envs/prod/a.tf": RESOURCE + "import {"}}, "cannot be parsed", id="unreadable HCL"),
    pytest.param({"managed": False}, "exactly one adopted address", id="address not in the target's state"),
    pytest.param({"reviewed": False}, "no reviewed scan", id="no reviewed scan"),
    pytest.param({"github": False}, "GitHub is not configured", id="no GitHub"),
    pytest.param({"target": {**TARGET, "status": "archived"}}, "no longer active", id="target archived"),
    pytest.param({"target": {**TARGET, "engine": "terragrunt"}}, "Terraform and OpenTofu targets only", id="engine"),
    pytest.param({"target": None}, "no longer active", id="target gone"),
]


@pytest.mark.parametrize("setup,reason", SKIPS)
def test_cleanup_fails_closed_and_audits_why(tmp_path, monkeypatch, setup, reason):
    env = world(tmp_path, monkeypatch, **setup)
    result = run(env)
    assert result["outcome"] == "skipped" and reason in result["reason"]
    [event] = events(env)
    assert event.event_type == "adopt_cleanup_skipped" and reason in details(event)["reason"]
    assert env.origin.opened == [] and env.published == {}


def test_cleanup_skips_when_the_default_branch_moved_since_the_reviewed_scan(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    env.origin.head = "f" * 40
    result = run(env)
    assert result["outcome"] == "skipped" and "moved since the last reviewed scan" in result["reason"]
    assert env.origin.opened == []


def test_cleanup_skips_when_the_file_changed_between_reading_and_checking_out(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    env.origin.files["envs/prod/adopted.tf"] += "# edited after the read\n"
    result = run(env)
    assert result["outcome"] == "skipped" and "changed unexpectedly" in result["reason"]
    assert env.origin.opened == [] and env.published == {}


def test_a_github_failure_is_audited_and_never_raised(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    env.origin.error = GitHubError("Could not list the repository directory.", status_code=502)
    result = run(env)
    assert result["outcome"] == "skipped"
    [event] = events(env)
    assert event.event_type == "adopt_cleanup_skipped" and "Unexpected GitHubError" in details(event)["reason"]


def test_a_failure_while_opening_the_pr_is_audited_and_never_raised(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    env.origin.gh.open_pull_request = AsyncMock(side_effect=GitHubError("create PR failed (HTTP 422)", status_code=422))
    assert run(env)["outcome"] == "skipped"
    assert [e.event_type for e in events(env)] == ["adopt_cleanup_skipped"]
    assert env.store.get_finding("fnd_unmanaged").status == "resolved"


def test_any_unexpected_error_is_contained(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    monkeypatch.setattr(env.orch, "_open_adopt_cleanup", AsyncMock(side_effect=RuntimeError("boom")))
    assert run(env) == {"outcome": "skipped", "reason": "Unexpected RuntimeError."}
    assert [e.event_type for e in events(env)] == ["adopt_cleanup_skipped"]


def test_a_cleanup_that_skipped_may_be_tried_again(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    env.origin.head = "f" * 40
    assert run(env)["outcome"] == "skipped"
    env.origin.head = git("rev-parse", "HEAD", cwd=env.origin.dir)
    assert run(env)["outcome"] == "opened"
    assert sorted(e.event_type for e in events(env)) == ["adopt_cleanup_opened", "adopt_cleanup_skipped"]


def test_a_finding_without_an_adopt_pr_is_left_alone(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, adopt=False)
    assert run(env) == {"outcome": "ignored"}
    assert events(env) == [] and env.origin.gh.find_branch_pull_request.await_count == 0
    assert env.origin.gh.list_directory.await_count == 0


def test_a_remediation_of_another_kind_does_not_count_as_adopt(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, adopt=False)
    env.store.save_remediation(Remediation(
        finding_id="fnd_unmanaged", direction="update_iac", status="pr_open", bound_fingerprint="fp", bound_drift_hash="",
        approval_record_json=json.dumps({"task_kind": "codify_state", "approved_addresses": [ADDRESS]})))
    env.store.save_remediation(Remediation(
        finding_id="fnd_unmanaged", direction="update_iac", status="pr_open", bound_fingerprint="fp", bound_drift_hash="",
        approval_record_json=json.dumps({"allowed_imports": [IMPORT]})))
    assert run(env) == {"outcome": "ignored"} and events(env) == []


@pytest.mark.parametrize("resolved_by", ["resource_gone", "unmanaged_ignored", "unmanaged_excluded", None])
def test_only_a_finding_that_resolved_as_adopted_is_cleaned_up(tmp_path, monkeypatch, resolved_by):
    env = world(tmp_path, monkeypatch, resolved_by=resolved_by)
    assert run(env) == {"outcome": "ignored"} and events(env) == []
    assert env.origin.gh.list_directory.await_count == 0


def test_an_open_or_unknown_or_other_kind_of_finding_is_ignored(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, finding=adopted_finding(status="open"))
    assert run(env) == {"outcome": "ignored"}
    assert run(env, "missing") == {"outcome": "ignored"}
    env.store.save_finding(adopted_finding(id="fnd_drift", drift_kind="modified", address="aws_s3_bucket.logs"))
    assert run(env, "fnd_drift") == {"outcome": "ignored"}
    assert events(env) == [] and env.origin.gh.list_directory.await_count == 0


def test_the_cleanup_edit_is_checked_before_a_pr_is_opened(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    monkeypatch.setattr(orchestrator_module.patch_tasks, "plan_import_removal",
                        lambda files, address, import_id: ("envs/prod/adopted.tf", RESOURCE.replace("acme-logs", "x")))
    result = run(env)
    assert result["outcome"] == "skipped" and "deterministic security checks" in result["reason"]
    assert env.origin.opened == [] and env.published == {}


def test_other_approval_records_are_unchanged(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch)
    title = Orchestrator._pr_title(adopted_finding(), {"task_kind": "adopt", "allowed_imports": [IMPORT],
                                                       "finding_id": "fnd_unmanaged"})
    assert title == f"Adopt {ADDRESS} into Terraform (fnd_unmanaged)"
    assert Orchestrator._patch_task("adopt", adopted_finding(), {"allowed_imports": [IMPORT]}) == {
        "kind": "adopt", "address": ADDRESS, "import_id": BUCKET}
    assert Orchestrator._patch_task("adopt_cleanup", adopted_finding(), {"removed_imports": [IMPORT]}) == {
        "kind": "adopt_cleanup", "address": ADDRESS, "import_id": BUCKET}
