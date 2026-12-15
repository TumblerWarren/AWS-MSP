"""Offline tool-loop tests for the SDK Terraform SandboxAgent and Bedrock transport."""

import io
import json
import subprocess
import tarfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx2
import pytest
from agents import ModelBehaviorError
from agents.sandbox import ExecResult, Manifest, User
from agents.sandbox.session.base_sandbox_session import BaseSandboxSession
from agents.sandbox.session.pty_types import PtyExecUpdate
from agents.sandbox.session.sandbox_session_state import SandboxSessionState
from agents.sandbox.snapshot import NoopSnapshot
from botocore.credentials import Credentials
from fastapi.testclient import TestClient

from app.agents import patcher, patcher_workspace
from app.agents.patcher_workspace import _File
from app.config import DEFAULT_INVESTIGATION_MODEL_ID, DEFAULT_PATCHER_MODEL_ID, Settings
from app.main import create_app
from app.models import Finding
from app.services.orchestrator import Orchestrator
from app.store import Store


def _git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], encoding="utf-8")


def _checkout(repo):
    files = {
        ".gitignore": "infra/ignored.tf\n",
        ".github/workflows/plan.yml": "name: repo context\n",
        "infra/main.tf": 'module "shared" { source = "../shared" }\n',
        "shared/main.tf": 'resource "aws_instance" "shared" {}\n',
        "unrelated/main.tf": 'resource "aws_instance" "unrelated" {}\n',
        "infra/.env": "secret fixture\n",
        "infra/terraform.tfvars": 'password = "secret fixture"\n',
        "infra/terraform.tfstate": '{"values": "state fixture"}\n',
    }
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode())
    _git(repo, "init", "-q")
    _git(repo, "add", "--force", "--", *files)
    _git(repo, "-c", "user.name=Test", "-c", "user.email=t@local", "commit", "-qm", "test baseline")


def _finding():
    return Finding(
        id="finding", address="aws_ebs_volume.extra", resource_type="aws_ebs_volume",
        resource_id="vol-123", region="ap-south-1", account_id="111122223333", repo="example/terraform",
        root_dir="infra", fingerprint="reviewed", changes_json="[]",
    )


def _archive(files):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, file in files.items():
            item = tarfile.TarInfo(name)
            item.mode = file.mode
            item.size = len(file.content)
            tar.addfile(item, io.BytesIO(file.content))
    return archive.getvalue()


class _OfflineSandbox(BaseSandboxSession):
    def __init__(self):
        self.state = SandboxSessionState(
            type="offline", manifest=Manifest(),
            snapshot=NoopSnapshot(id="offline"), workspace_root_ready=True,
        )
        self.files = {}
        self.shell_calls = []
        self.closed = False
        self.exported = False

    async def running(self):
        return True

    async def hydrate_workspace(self, data):
        self.files = {
            name.removeprefix("repo/"): file
            for name, file in patcher_workspace._read_archive(data.read()).items()
        }
        assert {"infra/main.tf", "shared/main.tf", "unrelated/main.tf", ".github/workflows/plan.yml"} <= self.files.keys()
        assert not any(b"fixture" in file.content for file in self.files.values())
        assert not any("/.git/" in name for name in self.files)

    async def persist_workspace(self):
        raise AssertionError("The patcher should export file content, without retaining a sandbox snapshot.")

    async def _exec_internal(self, *args, **kwargs):
        raise NotImplementedError

    async def exec(self, *args, **kwargs):
        if args[0] == "/usr/bin/python3":
            self.exported = True
            return ExecResult(exit_code=0, stdout=_archive(self.files), stderr=b"")
        assert args[0] in ("test", "/usr/bin/chown", "/bin/sh")
        return ExecResult(exit_code=0, stdout=b"", stderr=b"")

    async def read(self, path, *, user=None):
        name = path.as_posix().removeprefix("repo/")
        return io.BytesIO(self.files[name].content)

    async def write(self, path, data, *, user=None):
        assert path == Path("/workspace/input-paths.json")
        assert set(json.load(data)) == set(self.files)

    async def _write_new_file(self, path, data, *, user=None):
        assert user in ("patcher", User(name="patcher"))
        name = path.as_posix().removeprefix("repo/")
        assert name not in self.files
        self.files[name] = _File(0o644, data.read())

    def supports_pty(self):
        return True

    async def pty_exec_start(self, command, *, user, **kwargs):
        assert user in ("patcher", User(name="patcher"))
        assert "cd /workspace/repo" in command
        assert "rg --files" in command
        self.shell_calls.append(command)
        self.files["infra/main.tf"] = _File(0o644, self.files["infra/main.tf"].content + b"# shell edit\n")
        return PtyExecUpdate(process_id=123, output=b"shared/main.tf\n", exit_code=None, original_token_count=None)

    async def pty_write_stdin(self, session_id, chars, **kwargs):
        assert (session_id, chars) == (123, "")
        return PtyExecUpdate(process_id=None, output=b"formatted\n", exit_code=0, original_token_count=None)


@pytest.mark.asyncio
@pytest.mark.parametrize(("configured_model", "model", "finish_reason"), [
    (DEFAULT_PATCHER_MODEL_ID, DEFAULT_PATCHER_MODEL_ID, "stop"),
    ("in.moonshotai.kimi-k3", "in.moonshotai.kimi-k3", "length"),
    (DEFAULT_PATCHER_MODEL_ID, DEFAULT_PATCHER_MODEL_ID, "empty_stop"),
    ("minimax.minimax-m2.5", "minimax.minimax-m2.5", "stop"),
    (DEFAULT_PATCHER_MODEL_ID, DEFAULT_PATCHER_MODEL_ID, "missing_tool_calls"),
    (DEFAULT_PATCHER_MODEL_ID, DEFAULT_PATCHER_MODEL_ID, "refusal"),
    (DEFAULT_PATCHER_MODEL_ID, DEFAULT_PATCHER_MODEL_ID, "no_choices"),
    ("global.zai.glm-5.3", DEFAULT_PATCHER_MODEL_ID, "stop"),
])
async def test_bedrock_sandbox_agent_round_trip(tmp_path, monkeypatch, configured_model, model, finish_reason):
    _checkout(tmp_path)
    # The sandbox sees repo-wide source while its patch leaves unrelated host edits alone.
    (tmp_path / "unrelated/main.tf").write_bytes(b"# unrelated work\n")
    _git(tmp_path, "add", "--", "unrelated/main.tf")
    before_index = _git(tmp_path, "ls-files", "--stage")

    sandbox = _OfflineSandbox()

    @asynccontextmanager
    async def offline_sandbox(_):
        try:
            yield sandbox
        finally:
            sandbox.closed = True

    calls = [
        ("exec_command", {"cmd": "rg --files; terraform fmt; git diff", "yield_time_ms": 1}),
        ("write_stdin", {"session_id": 123, "chars": ""}),
        ("apply_patch", {"patch": '*** Begin Patch\n*** Add File: infra/adopted.tf\n'
                                 '+resource "aws_ebs_volume" "extra" {\n+  size = 60\n+}\n*** End Patch'}),
    ]
    wire_calls = [(name, json.dumps(args, separators=(",", ":"))) for name, args in calls]
    requests = []

    async def bedrock(request):
        assert str(request.url) == "https://bedrock-runtime.ap-south-1.amazonaws.com/openai/v1/chat/completions"
        assert request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=example-access/")
        assert "/ap-south-1/bedrock/aws4_request" in request.headers["Authorization"]
        assert request.headers["X-Amz-Security-Token"] == "example-session"
        body = json.loads(request.content)
        turn = len(requests)
        requests.append(body)
        assert body["model"] == model
        assert body.get("reasoning_effort") == (None if model.startswith("minimax.") else "medium")
        assert [tool["function"]["name"] for tool in body["tools"]] == ["exec_command", "write_stdin", "apply_patch"]
        histories = [message for message in body["messages"] if message["role"] == "assistant"]
        outputs = [message for message in body["messages"] if message["role"] == "tool"]
        assert len(histories) == len(outputs) == turn
        for i, (history, output) in enumerate(zip(histories, outputs, strict=True)):
            assert history["reasoning_content"] == f"Reasoning for step {i}."
            previous, = history["tool_calls"]
            assert previous["id"] == output["tool_call_id"] == f"call_{i}"
            assert (previous["function"]["name"], previous["function"]["arguments"]) == wire_calls[i]
            expected_text = ("shared/main.tf", "formatted", "infra/adopted.tf")[i]
            assert expected_text in str(output["content"])

        stop = {"empty_stop": "stop", "missing_tool_calls": "tool_calls",
                "refusal": "stop", "no_choices": "stop"}.get(finish_reason, finish_reason)
        message = {"role": "assistant", "content": "Adopted the EBS volume."}
        if turn < len(calls):
            name, arguments = wire_calls[turn]
            stop = "tool_calls"
            message = {
                "role": "assistant", "content": None, "reasoning_content": f"Reasoning for step {turn}.",
                "tool_calls": [{
                    "id": f"call_{turn}", "type": "function",
                    "function": {"name": name, "arguments": arguments},
                }],
            }
        elif finish_reason == "empty_stop":
            message["content"] = " "
        elif finish_reason == "refusal":
            message["refusal"] = "Patch refused."
        choices = [] if finish_reason == "no_choices" and turn == len(calls) else [
            {"index": 0, "finish_reason": stop, "message": message}
        ]
        return httpx2.Response(200, json={
            "id": f"response_{turn}", "object": "chat.completion", "created": 1, "model": model, "choices": choices,
        })

    monkeypatch.setattr(patcher, "patcher_sandbox", offline_sandbox)
    monkeypatch.setattr(patcher, "AsyncClient", lambda **kwargs: httpx2.AsyncClient(
        transport=httpx2.MockTransport(bedrock), **kwargs,
    ))
    monkeypatch.setattr(patcher, "_bedrock_credentials", lambda *_: Credentials(
        "example-access", "example-secret", "example-session",
    ))
    args = dict(repo_dir=tmp_path, finding=_finding(), settings=Settings(patcher_model_id=configured_model, _env_file=None))
    if finish_reason == "stop":
        result = await patcher.patch_terraform_workspace(**args)
        assert result.modified_files == ["infra/adopted.tf", "infra/main.tf"]
        assert "+  size = 60" in result.diff and "+# shell edit" in result.diff
        assert result.summary == "Adopted the EBS volume."
        assert (tmp_path / "infra/adopted.tf").is_file()
        assert Orchestrator._extract_added_tf_addresses(tmp_path, set(result.modified_files)) == {"aws_ebs_volume.extra"}
        assert sandbox.exported
    else:
        with pytest.raises(ModelBehaviorError, match="did not complete"):
            await patcher.patch_terraform_workspace(**args)
        assert not (tmp_path / "infra/adopted.tf").exists()
        assert not sandbox.exported
    assert len(requests) == 4 and sandbox.closed and len(sandbox.shell_calls) == 1
    assert _git(tmp_path, "ls-files", "--stage") == before_index
    assert (tmp_path / "unrelated/main.tf").read_bytes() == b"# unrelated work\n"


@pytest.mark.parametrize(("name", "mode", "error"), [
    ("shared/state.tfstate", 0o644, "Invalid file"),
    ("infra/ignored.tf", 0o644, "ignored"),
    ("infra/exec.tf", 0o755, "non-executable"),
    ("infra/../escape.tf", 0o644, "Invalid checkout-relative"),
    ("infra/MAIN.tf", 0o644, "differ only in case"),
])
def test_sandbox_changes_are_checked_before_applying_any_files(tmp_path, name, mode, error):
    _checkout(tmp_path)
    before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    proposed = {**before, name: _File(mode, b"# malformed output\n"), "infra/valid.tf": _File(0o644, b"# valid\n")}
    with pytest.raises(ValueError, match=error):
        output = patcher_workspace._read_archive(_archive(proposed))
        patcher_workspace.apply_workspace_changes(tmp_path, "infra", before, output)
    assert not (tmp_path / "infra/valid.tf").exists()
    assert not _git(tmp_path, "status", "--porcelain")


def test_workspace_accepts_checkout_local_shared_hcl_and_lockfile_edits(tmp_path):
    _checkout(tmp_path)
    before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    diff, changed = patcher_workspace.apply_workspace_changes(tmp_path, "infra", before, {
        **before,
        "shared/main.tf": _File(0o644, b"# checkout-local module\n"),
        "infra/.terraform.lock.hcl": _File(0o644, b"# committed lockfile\n"),
    })
    assert changed == ["infra/.terraform.lock.hcl", "shared/main.tf"]
    assert "+# checkout-local module" in diff and "+# committed lockfile" in diff


def test_concurrent_target_edits_are_preserved(tmp_path):
    _checkout(tmp_path)
    before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    target = tmp_path / "infra/main.tf"
    target.write_bytes(b"# engineer edit\n")
    with pytest.raises(ValueError, match="already changed"):
        patcher_workspace.apply_workspace_changes(tmp_path, "infra", before, {
            **before, "infra/main.tf": _File(0o644, b"# sandbox edit\n"),
        })
    assert target.read_bytes() == b"# engineer edit\n"


def test_sequential_patches_on_same_file_succeed_when_allow_dirty_and_still_reject_concurrent_edits(tmp_path):
    _checkout(tmp_path)
    first_before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    first_after = {**first_before, "infra/main.tf": _File(0o644, b"# patch one\n")}
    patcher_workspace.apply_workspace_changes(tmp_path, "infra", first_before, first_after, allow_dirty=True)
    second_before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    second_after = {**second_before, "infra/main.tf": _File(0o644, b"# patch one\n# patch two\n")}
    _, changed = patcher_workspace.apply_workspace_changes(tmp_path, "infra", second_before, second_after, allow_dirty=True)
    assert changed == ["infra/main.tf"]
    assert (tmp_path / "infra/main.tf").read_text(encoding="utf-8") == "# patch one\n# patch two\n"

    stale_before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    (tmp_path / "infra/main.tf").write_bytes(b"# concurrent edit\n")
    with pytest.raises(ValueError, match="already changed"):
        patcher_workspace.apply_workspace_changes(
            tmp_path, "infra", stale_before, {**stale_before, "infra/main.tf": _File(0o644, b"# overwrite\n")},
            allow_dirty=True,
        )
    assert (tmp_path / "infra/main.tf").read_text(encoding="utf-8") == "# concurrent edit\n"


@pytest.mark.asyncio
@pytest.mark.parametrize(("correct_retry", "retry_exception"), [(True, False), (False, False), (False, True)])
async def test_adoption_corrects_wrong_literal_once_before_host_changes(tmp_path, monkeypatch, correct_retry, retry_exception):
    _checkout(tmp_path)
    database = tmp_path / "infra/database.tf"
    original = b'resource "aws_db_instance" "main" {\nvpc_security_group_ids = ["sg-original"]\nbackup_retention_period = 7\n}\n'
    database.write_bytes(original)
    _git(tmp_path, "add", "infra/database.tf")
    _git(tmp_path, "-c", "user.name=Test", "-c", "user.email=t@local", "commit", "-qm", "Add database fixture")
    sandbox = _OfflineSandbox()
    groups = ["sg-extra-a", "sg-extra-b", "sg-original"]
    approval = {"address": "aws_db_instance.main", "path": ["vpc_security_group_ids"],
                "intended": ["sg-original"], "live": groups}
    prompts = []

    @asynccontextmanager
    async def offline_sandbox(_):
        try:
            yield sandbox
        finally:
            sandbox.closed = True

    async def run(_agent, prompt, **_kwargs):
        prompts.append(prompt)
        if len(prompts) == 2 and retry_exception:
            raise RuntimeError("Model failed during correction")
        selected = groups if len(prompts) == 2 and correct_retry else ["sg-original"]
        sandbox.files["infra/database.tf"] = _File(0o644, (
            'resource "aws_db_instance" "main" {\n'
            f'vpc_security_group_ids = {json.dumps(selected)}\nbackup_retention_period = 7\n}}\n'
        ).encode())
        return SimpleNamespace(final_output="Updated database groups.", to_input_list=lambda: [
            {"role": "user", "content": prompts[0]},
            {"role": "assistant", "content": "First proposal."},
        ])

    monkeypatch.setattr(patcher, "patcher_sandbox", offline_sandbox)
    monkeypatch.setattr(patcher, "_bedrock_credentials", lambda *_: Credentials("example-access", "example-secret"))
    monkeypatch.setattr(patcher.Runner, "run", AsyncMock(side_effect=run))
    args = dict(repo_dir=tmp_path, finding=_finding(), settings=Settings(_env_file=None), approved_adoptions=[approval])
    if correct_retry:
        result = await patcher.patch_terraform_workspace(**args)
        assert result.modified_files == ["infra/database.tf"]
        assert groups == json.loads((tmp_path / "infra/database.tf").read_text().split(" = ")[1].split("\n")[0])
        assert result.trace_events[0]["stage"] == "target_mismatch"
    else:
        with pytest.raises(RuntimeError, match="during correction" if retry_exception else "after two attempts"):
            await patcher.patch_terraform_workspace(**args)
        assert database.read_bytes() == original
        assert not _git(tmp_path, "status", "--porcelain")
    assert len(prompts) == 2 and sandbox.closed
    assert '"approved_target_value"' in prompts[0] and '"intended"' not in prompts[0]
    assert "Trusted offline target check rejected" in prompts[1][-1]["content"]


@pytest.mark.asyncio
@pytest.mark.parametrize("bound_input", [True, False])
async def test_agent_edits_bound_tfvars_and_retries_wrong_effective_value(tmp_path, monkeypatch, bound_input):
    _checkout(tmp_path)
    if not bound_input:
        _git(tmp_path, "rm", "infra/terraform.tfvars")
    source = tmp_path / "infra/prod.tfvars"
    source.write_bytes(b"size = 8\n")
    resource = tmp_path / "infra/main.tf"
    resource.write_bytes(resource.read_bytes() + b'''
variable "size" { default = 8 }
resource "aws_ebs_volume" "extra" { size = var.size }
''')
    _git(tmp_path, "add", "infra/prod.tfvars", "infra/main.tf")
    _git(tmp_path, "-c", "user.name=Test", "-c", "user.email=t@local", "commit", "-qm", "Add input fixture")
    target = {"address": "aws_ebs_volume.extra", "path": ["size"], "intended": 8, "live": 10}
    prepared = patcher_workspace.prepare_adoption(tmp_path, "infra", ("prod.tfvars",) if bound_input else (), [target])
    calls = []

    class BoundInputSandbox(_OfflineSandbox):
        async def hydrate_workspace(self, data):
            self.files = {
                name.removeprefix("repo/"): file for name, file in patcher_workspace._read_archive(
                    data.read(), inputs={"repo/infra/prod.tfvars"},
                ).items()
            }
            assert "shared/main.tf" in self.files
            assert ("infra/prod.tfvars" in self.files) == bound_input
            assert not any(b"fixture" in file.content for file in self.files.values())

    sandbox = BoundInputSandbox()

    @asynccontextmanager
    async def offline_sandbox(_):
        yield sandbox

    async def run(_agent, prompt, **_kwargs):
        calls.append(prompt)
        value = b"9" if len(calls) == 1 else b"10"
        if bound_input:
            sandbox.files["infra/prod.tfvars"] = _File(0o644, b"size = " + value + b"\n")
        else:
            sandbox.files["infra/main.tf"] = _File(0o644, resource.read_bytes().replace(b"default = 8", b"default = " + value))
        return SimpleNamespace(final_output="Updated the prod input.", to_input_list=lambda: [
            {"role": "user", "content": calls[0]},
        ])

    monkeypatch.setattr(patcher, "patcher_sandbox", offline_sandbox)
    monkeypatch.setattr(patcher, "_bedrock_credentials", lambda *_: Credentials("example-access", "example-secret"))
    monkeypatch.setattr(patcher.Runner, "run", AsyncMock(side_effect=run))
    result = await patcher.patch_terraform_workspace(
        repo_dir=tmp_path, finding=_finding(), settings=Settings(_env_file=None),
        approved_adoptions=[target], prepared_adoption=prepared,
    )
    assert "Terraform edit plan" in calls[0]
    assert "Effective input does not match" in calls[1][-1]["content"]
    assert result.modified_files == ["infra/prod.tfvars" if bound_input else "infra/main.tf"]
    assert (source.read_text() == "size = 10\n") if bound_input else ("default = 10" in resource.read_text())


@pytest.mark.asyncio
async def test_invalid_approval_fails_before_sandbox_or_credentials(tmp_path, monkeypatch):
    sandbox = AsyncMock()
    credentials = AsyncMock()
    monkeypatch.setattr(patcher, "patcher_sandbox", sandbox)
    monkeypatch.setattr(patcher, "_bedrock_credentials", credentials)
    with pytest.raises(ValueError, match="At least one approved adoption"):
        await patcher.patch_terraform_workspace(repo_dir=tmp_path, finding=_finding(),
            settings=Settings(_env_file=None), approved_adoptions=[])
    sandbox.assert_not_called()
    credentials.assert_not_called()


def test_sandbox_can_delete_a_tracked_terraform_file(tmp_path):
    _checkout(tmp_path)
    before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    after = dict(before)
    del after["infra/main.tf"]
    diff, changed = patcher_workspace.apply_workspace_changes(tmp_path, "infra", before, after)
    assert changed == ["infra/main.tf"]
    assert "deleted file mode 100644" in diff
    assert not (tmp_path / "infra/main.tf").exists()
    assert not _git(tmp_path, "diff", "--cached")


def test_sandbox_handoff_accepts_a_windows_crlf_checkout(tmp_path):
    _checkout(tmp_path)
    _git(tmp_path, "config", "core.autocrlf", "true")
    target = tmp_path / "infra/main.tf"
    target.write_bytes(target.read_bytes().replace(b"\n", b"\r\n"))
    before = patcher_workspace.snapshot_checkout(tmp_path, "infra")
    after = {**before, "infra/main.tf": _File(0o644, b"# Unix sandbox edit\n")}
    assert patcher_workspace.apply_workspace_changes(tmp_path, "infra", before, after)[1] == ["infra/main.tf"]
    assert target.read_text(encoding="utf-8") == "# Unix sandbox edit\n"


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE])
def test_export_archive_rejects_nonregular_members(kind):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        member = tarfile.TarInfo("infra/result.tf")
        member.type = kind
        member.linkname = "infra/main.tf"
        archive.addfile(member)
    with pytest.raises(ValueError, match="Invalid file"):
        patcher_workspace._read_archive(data.getvalue())


@pytest.mark.parametrize("unsupported_model", [
    "in.anthropic.claude-haiku-4-5-20251001-v1:0",
    "global.zai.glm-5.3",
    "zai.glm-5.3",
    "arn:aws:bedrock:ap-south-1:123456789012:application-inference-profile/unlisted-profile",
])
def test_unsupported_model_settings_use_supported_defaults(tmp_path, monkeypatch, unsupported_model):
    monkeypatch.setenv("BALLAST_STRANDS_MODEL_ID", unsupported_model)
    monkeypatch.setenv("BALLAST_BEDROCK_REGION", "us-east-1")
    monkeypatch.setenv("BALLAST_PATCHER_MODEL_ID", unsupported_model)
    monkeypatch.setenv("BALLAST_PATCHER_BEDROCK_REGION", "ap-southeast-2")
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'settings.db'}",
        _env_file=None,
        github_token="",
        api_token="",
        allow_insecure_local=True,
    )
    assert settings.resolve_bedrock_model(unsupported_model) == (DEFAULT_INVESTIGATION_MODEL_ID, "ap-south-1")
    assert settings.resolve_patcher_model() == (DEFAULT_PATCHER_MODEL_ID, "ap-south-1")
    minimax = "minimax.minimax-m2.5"
    assert settings.resolve_patcher_model(minimax) == (minimax, "ap-south-1")
    store = Store(settings.database_url)
    store.init_db()
    store.save_model_preferences(unsupported_model, unsupported_model)
    with TestClient(create_app(settings)) as client:
        config = client.get("/api/config").json()
        assert config["strands_model_id"] == DEFAULT_INVESTIGATION_MODEL_ID
        assert config["patcher_model_id"] == DEFAULT_PATCHER_MODEL_ID
        assert config["model_preferences"] == {"investigation": None, "patcher": None}
        assert store.get_model_preferences().patcher == unsupported_model
        for field in ("investigation", "patcher"):
            response = client.put("/api/config/models", json={field: unsupported_model})
            assert response.status_code == 422
