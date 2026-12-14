"""Ballast-managed provider lockfiles: a repo with version ranges and no committed lockfile is pinned by Ballast."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from ballast_policy import StateSnapshot

from ballast_adapters import ExecutionContext, RepoTree, RevisionSpec, get_adapter
from ballast_adapters.blast_radius import bound_unit_from_payload
from ballast_adapters.hcl_base import (
    bound_unit_to_target,
    build_managed_lockfile,
    copy_config,
    init_and_check_state,
    parse_target,
    pin_managed_lockfile,
    prepare_dependencies,
)
from ballast_adapters.provider_lock import STALE_PIN_MESSAGE, pins_satisfy, version_satisfies
from ballast_adapters.review_identity import binding_identity
from ballast_adapters.target_payload import serialize_target

from app.config import Settings
from app.main import create_app
from app.services.github_client import GitHubClient
from test_onboarding import BINDING, REVISION, action, console, discover  # noqa: F401

ACCOUNT = "123456789012"
ROOT_BACKEND = 'terraform {\n  backend "s3" {\n    bucket = "acme-tfstate"\n    key = "app.tfstate"\n    region = "us-east-1"\n  }\n'
RANGES = ROOT_BACKEND + '  required_providers {\n    aws = { source = "hashicorp/aws", version = "~> 5.80" }\n    random = { source = "hashicorp/random", version = ">= 3.5" }\n  }\n}\n'
H1 = "h1:" + "A" * 43 + "="
ZH = "zh:" + "1" * 64
CREATED = "2025-01-01T00:00:00+00:00"


def lock_text(**versions: str) -> str:
    versions = versions or {"aws": "5.82.2", "random": "3.6.3"}
    return "".join(
        f'provider "registry.terraform.io/hashicorp/{name}" {{\n  version = "{version}"\n'
        f'  hashes = [\n    "{H1}",\n    "{ZH}",\n  ]\n}}\n'
        for name, version in versions.items()
    )


def managed(**versions: str) -> dict:
    return build_managed_lockfile(lock_text(**versions), engine="terraform", created_at=CREATED)


def binding(**kwargs) -> dict:
    return parse_target({
        "repo": "acme/infra", "root": ".", "account_id": ACCOUNT, "region": "us-east-1",
        "state_bucket": "acme-tfstate", "state_key": "app.tfstate",
        "plan_role_arn": f"arn:aws:iam::{ACCOUNT}:role/plan", **kwargs,
    })


def checkout(tmp_path: Path, source: str = RANGES, lock: str | None = None) -> Path:
    base = tmp_path / "checkout"
    base.mkdir(exist_ok=True)
    (base / "main.tf").write_text(source, encoding="utf-8")
    if lock is not None:
        (base / ".terraform.lock.hcl").write_text(lock, encoding="utf-8")
    return base


def provider_rule(files: dict[str, str], pin: dict | None = None):
    adapter = get_adapter()
    unit = adapter.validate_binding({**binding(revision="a" * 40), **({"managed_lockfile": pin} if pin else {})})
    tree = RepoTree(repo="acme/infra", branch="main", revision="a" * 40, files=frozenset(files), reader=files.__getitem__)
    report = adapter.compatibility(unit, tree)
    return next(rule for rule in report.rules if rule.rule_id == "TF_PROVIDERS_PINNED"), report


# --- constraint evaluation -------------------------------------------------------------------------------------

@pytest.mark.parametrize("version,constraint,expected", [
    ("5.82.2", "~> 5.80", True), ("6.0.0", "~> 5.80", False), ("5.79.0", "~> 5.80", False),
    ("5.82.2", "~> 5.82.0", True), ("5.83.0", "~> 5.82.0", False),
    ("3.6.3", ">= 3.5, < 4.0", True), ("4.0.0", ">= 3.5, < 4.0", False),
    ("5.82.2", "5.82.2", True), ("5.82.2", "= 5.82.3", False), ("5.82.2", "!= 5.82.2", False),
    ("5.0.0-beta1", "~> 5.0", False), ("5.82.2", "garbage", False),
])
def test_version_constraints(version, constraint, expected):
    assert version_satisfies(version, constraint) is expected


def test_pin_must_cover_every_declared_provider():
    assert pins_satisfy({"aws": "5.82.2"}, {"aws": ["~> 5.0"]}, {"aws"})
    assert not pins_satisfy({"aws": "5.82.2"}, {"aws": ["~> 5.0"]}, {"aws", "random"})
    assert not pins_satisfy({"aws": "5.82.2"}, {"aws": ["~> 6.0"]}, {"aws"})


# --- compatibility ---------------------------------------------------------------------------------------------

def test_ranges_without_lockfile_warn_instead_of_blocking():
    rule, report = provider_rule({"main.tf": RANGES})
    assert rule.status == "warn"
    assert rule.message == "No committed lockfile. Ballast pins providers at Verify access."
    assert report.overall_status == "compatible_with_warnings"


def test_message_names_the_pinned_versions_once_pinned():
    rule, report = provider_rule({"main.tf": RANGES}, managed())
    assert (rule.status, rule.message) == ("warn", "No committed lockfile. Ballast pinned aws 5.82.2, random 3.6.3.")
    assert report.overall_status == "compatible_with_warnings"


def test_stale_pin_warns():
    rule, report = provider_rule({"main.tf": RANGES}, managed(aws="6.1.0", random="3.6.3"))
    assert rule.status == "warn" and rule.message == STALE_PIN_MESSAGE
    assert report.overall_status == "compatible_with_warnings"


def test_custom_provider_warns():
    source = RANGES.replace("hashicorp/random", "acme/custom")
    rule, report = provider_rule({"main.tf": source})
    assert rule.status == "warn" and report.overall_status == "compatible_with_warnings"


@pytest.mark.parametrize("lock", [
    "this is not hcl {",
    'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.82.2"\n}\n',
    'provider "registry.terraform.io/hashicorp/aws" {\n  version = "~> 5.0"\n  hashes = ["' + ZH + '"]\n}\n',
])
def test_committed_lockfile_that_is_invalid_warns(lock):
    rule, report = provider_rule({"main.tf": RANGES, ".terraform.lock.hcl": lock})
    assert rule.status == "warn" and report.overall_status == "compatible_with_warnings"


def test_committed_lockfile_wins_over_the_managed_pin():
    # The managed pin is stale for these constraints, but the committed lockfile is what Ballast uses.
    rule, report = provider_rule({"main.tf": RANGES, ".terraform.lock.hcl": lock_text()}, managed(aws="6.1.0", random="3.6.3"))
    assert rule.status == "pass" and report.overall_status == "compatible"


# --- the binding -----------------------------------------------------------------------------------------------

def test_binding_accepts_only_a_consistent_managed_lockfile():
    good = managed()
    assert bound_unit_to_target(get_adapter().validate_binding(binding(managed_lockfile=good)))["managed_lockfile"] == good
    for bad in (
        {**good, "sha256": "0" * 64},
        {**good, "content": good["content"] + "# edited\n"},
        {**good, "providers": {"aws": "5.0.0"}},
        {**good, "extra": 1},
        {k: v for k, v in good.items() if k != "created_at"},
        {**build_managed_lockfile(lock_text(), engine="terraform", created_at=CREATED), "content": ""},
    ):
        with pytest.raises(ValueError):
            binding(managed_lockfile=bad)


@pytest.mark.parametrize("content", [
    lock_text().replace(f'"{ZH}",', "").replace(f'"{H1}",', ""),
    'provider "registry.terraform.io/hashicorp/aws" {\n  version = "~> 5.0"\n  hashes = ["' + ZH + '"]\n}\n',
    "not hcl {",
    "",
])
def test_managed_lockfile_is_validated_like_a_committed_one(content):
    with pytest.raises(ValueError):
        build_managed_lockfile(content, engine="terraform", created_at=CREATED)


def test_managed_lockfile_changes_the_binding_hash():
    plain = binding_identity(get_adapter().validate_binding(binding()))
    pinned = binding_identity(get_adapter().validate_binding(binding(managed_lockfile=managed())))
    repinned = binding_identity(get_adapter().validate_binding(binding(managed_lockfile=managed(aws="5.83.0"))))
    assert len({plain["binding_hash"], pinned["binding_hash"], repinned["binding_hash"]}) == 3


def test_dispatch_payload_carries_the_pin_to_every_runner_path():
    record = {
        "id": "t1", "repo": "acme/infra", "branch": "main", "revision": "a" * 40, "root_dir": ".", "workspace": "default",
        "account_id": ACCOUNT, "region": "us-east-1", "state_locator": "s3://acme-tfstate/app.tfstate",
        "variable_files": [], "plan_role_arn": f"arn:aws:iam::{ACCOUNT}:role/plan", "environment": "prod",
        "managed_lockfile": managed(),
    }
    payload = serialize_target(record)
    assert payload["managed_lockfile"] == record["managed_lockfile"]
    assert bound_unit_from_payload(payload).engine_config["managed_lockfile"]["sha256"] == record["managed_lockfile"]["sha256"]
    assert "managed_lockfile" not in serialize_target({**record, "managed_lockfile": None})
    # Verification re-sends the pin, but a re-pin sends none so the worker creates a fresh one.
    assert serialize_target(record, dispatch=False)["managed_lockfile"] == record["managed_lockfile"]
    assert "managed_lockfile" not in serialize_target({**record, "verification_repin": True}, dispatch=False)


# --- projection ------------------------------------------------------------------------------------------------

def test_projection_gets_the_managed_lockfile_only_when_the_repo_has_none(tmp_path):
    pin = managed()
    target = binding(managed_lockfile=pin)
    projection = tmp_path / "projection"
    copy_config(checkout(tmp_path), projection, target)
    written = (projection / ".terraform.lock.hcl").read_bytes()
    assert hashlib.sha256(written).hexdigest() == pin["sha256"]
    assert written.decode() == pin["content"]

    committed = lock_text(aws="5.1.0", random="3.1.0")
    copy_config(checkout(tmp_path, lock=committed), projection, target)
    assert (projection / ".terraform.lock.hcl").read_text() == committed


def test_projection_rejects_a_pin_that_does_not_match_its_hash(tmp_path):
    target = binding(managed_lockfile=managed())
    target["managed_lockfile"] = {**target["managed_lockfile"], "content": lock_text(aws="5.99.0", random="3.6.3")}
    with pytest.raises(ValueError, match="checksum does not match"):
        copy_config(checkout(tmp_path), tmp_path / "projection", target)


def test_projection_reviews_a_stale_pin_and_allows_dependency_resolution(tmp_path):
    from ballast_adapters.hcl_base import configuration_warnings
    target = binding(managed_lockfile=managed(aws="5.82.2", random="3.6.3"))
    tightened = RANGES.replace("~> 5.80", "~> 6.0")
    projection = tmp_path / "projection"
    copy_config(checkout(tmp_path, tightened), projection, target)
    assert not (projection / ".terraform.lock.hcl").exists()
    assert any(item["message"] == STALE_PIN_MESSAGE for item in configuration_warnings(projection))


def test_ranges_without_any_lockfile_warn_outside_verification(tmp_path):
    from ballast_adapters.hcl_base import configuration_warnings
    projection = tmp_path / "projection"
    copy_config(checkout(tmp_path), projection, binding())
    assert any("no provider lockfile" in item["message"] for item in configuration_warnings(projection))


def test_every_runner_projection_uses_the_same_pin(tmp_path):
    """Drift, PR base and head, and restore all project through copy_config with the bound target."""
    pin = managed()
    adapter = get_adapter()
    unit = adapter.validate_binding(binding(managed_lockfile=pin, revision="a" * 40))
    runner_target = bound_unit_to_target(unit)
    base, head = checkout(tmp_path), tmp_path / "head"
    head.mkdir()
    (head / "main.tf").write_text(RANGES + "\n", encoding="utf-8")
    for source, name in ((base, "base"), (head, "head")):
        copy_config(source, tmp_path / f"{name}-projection", runner_target, allow_import_blocks=True)
        assert hashlib.sha256((tmp_path / f"{name}-projection" / ".terraform.lock.hcl").read_bytes()).hexdigest() == pin["sha256"]
    seen = []

    def fake(projection, target, *args, **kwargs):
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    for mode in ("update", "restore"):
        ctx = ExecutionContext(repo_dir=base, work_dir=tmp_path / mode, out_dir=tmp_path, aws_credentials_active=False,
                               metadata={"tf_runner": fake, "projection": str(tmp_path / f"{mode}-projection")})
        prep = adapter.prepare(unit, RevisionSpec(commit_sha="a" * 40, mode=mode), ctx)
        assert prep["dependencies"]["provider_lock_sha256"] == pin["sha256"]
        assert prep["managed_lockfile"] is None
    assert seen and all("-lockfile=readonly" in args for args in seen if args[0] == "init")


# --- init ------------------------------------------------------------------------------------------------------

def test_every_init_runs_with_a_readonly_lockfile(tmp_path):
    target = binding(managed_lockfile=managed())
    projection = tmp_path / "projection"
    copy_config(checkout(tmp_path), projection, target)
    calls = []

    def fake(projected, config, *args, **kwargs):
        calls.append((args, kwargs))
        if args[:2] == ("workspace", "show"):
            return subprocess.CompletedProcess(args, 0, b"default\n", b"")
        if args[:2] == ("state", "pull"):
            return subprocess.CompletedProcess(args, 0, json.dumps({"lineage": "abc", "serial": 1}).encode(), b"")
        return subprocess.CompletedProcess(args, 0, b"", b"")

    # Credential-free stage.
    prepare_dependencies(projection, target, runner=fake)
    init = calls[0]
    assert init[0][0] == "init" and "-backend=false" in init[0] and "-lockfile=readonly" in init[0]
    assert init[1]["pass_aws_creds"] is False
    # Credentialed stage, with and without prepared dependency evidence.
    for prepared in (True, False):
        calls.clear()
        if not prepared:
            (projection / ".ballast-dependencies.json").unlink()
        init_and_check_state(projection, target, runner=fake)
        init_args = next(args for args, _ in calls if args[0] == "init")
        assert "-lockfile=readonly" in init_args and "-get=false" in init_args


def test_init_failure_under_a_managed_pin_points_to_repinning(tmp_path):
    target = binding(managed_lockfile=managed())
    projection = tmp_path / "projection"
    copy_config(checkout(tmp_path), projection, target)

    def failing(*args, **kwargs):
        raise RuntimeError("Terraform init failed: Container diagnostics omitted")

    with pytest.raises(RuntimeError, match="re-pin providers in Ballast"):
        prepare_dependencies(projection, target, runner=failing)


# --- creating the pin at Verify access -------------------------------------------------------------------------

def test_verify_creates_the_pin_credential_free_and_validates_it(tmp_path):
    adapter = get_adapter()
    unit = adapter.validate_binding(binding(revision="a" * 40))
    calls = []

    def fake(projection, target, *args, **kwargs):
        calls.append((args, kwargs))
        lock = projection / ".terraform.lock.hcl"
        if args[0] == "providers":
            lock.write_bytes(lock_text().encode())
        return subprocess.CompletedProcess(args, 0, b"", b"")

    ctx = ExecutionContext(repo_dir=checkout(tmp_path), work_dir=tmp_path / "work", out_dir=tmp_path, aws_credentials_active=False,
                           metadata={"tf_runner": fake, "pin_managed_lock": True, "projection": str(tmp_path / "p")})
    prep = adapter.prepare(unit, RevisionSpec(commit_sha="a" * 40, mode="update"), ctx)
    assert prep["managed_lockfile"] == {"content": lock_text(), "sha256": hashlib.sha256(lock_text().encode()).hexdigest()}
    assert [args[0] for args, _ in calls] == ["init", "providers", "init"]
    assert calls[0][0] == ("init", "-backend=false", "-input=false", "-no-color")
    assert calls[1][0] == ("providers", "lock", "-platform=linux_amd64")
    assert all(kwargs["pass_aws_creds"] is False for _, kwargs in calls)
    # The pin is then exercised exactly as every later run will use it.
    assert "-lockfile=readonly" in calls[2][0]
    assert prep["dependencies"]["provider_lock_sha256"] == prep["managed_lockfile"]["sha256"]


def test_verify_does_not_pin_when_the_repo_commits_a_lockfile(tmp_path):
    adapter = get_adapter()
    unit = adapter.validate_binding(binding(revision="a" * 40))
    calls = []

    def fake(projection, target, *args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    ctx = ExecutionContext(repo_dir=checkout(tmp_path, lock=lock_text()), work_dir=tmp_path / "work", out_dir=tmp_path,
                           aws_credentials_active=False,
                           metadata={"tf_runner": fake, "pin_managed_lock": True, "projection": str(tmp_path / "p")})
    assert adapter.prepare(unit, RevisionSpec(commit_sha="a" * 40, mode="update"), ctx)["managed_lockfile"] is None
    assert not any(args[0] == "providers" for args in calls)


def test_pinning_rejects_missing_checksums(tmp_path):
    target = binding()
    for lock in ('provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.82.2"\n}\n',):
        projection = tmp_path / "projection"
        projection.mkdir(exist_ok=True)

        def fake(projected, config, *args, **kwargs):
            if args[0] == "providers":
                (projected / ".terraform.lock.hcl").write_bytes(lock.encode())
            return subprocess.CompletedProcess(args, 0, b"", b"")

        with pytest.raises(ValueError):
            pin_managed_lockfile(projection, target, runner=fake)
        (projection / ".terraform.lock.hcl").unlink(missing_ok=True)


def test_pinning_failure_is_reported_as_a_dependency_failure(tmp_path):
    projection = tmp_path / "projection"
    projection.mkdir()

    def failing(*args, **kwargs):
        raise RuntimeError("boom")

    with pytest.raises(ValueError, match="Provider pinning failed"):
        pin_managed_lockfile(projection, binding(), runner=failing)


def test_the_receipt_carries_the_pin(tmp_path, monkeypatch):
    scripts = Path(__file__).resolve().parents[2] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    import verify_target

    work = tmp_path
    projection = work / "ballast-projection"
    projection.mkdir()
    pin = {"content": lock_text(), "sha256": hashlib.sha256(lock_text().encode()).hexdigest()}
    (work / "managed-lockfile.json").write_text(json.dumps(pin))
    unit = SimpleNamespace(identity=SimpleNamespace(account_id=ACCOUNT, engine="terraform"))
    adapter = SimpleNamespace(verify_onboarding=lambda unit, ctx: StateSnapshot(lineage="lin", serial=1))
    monkeypatch.setenv("BALLAST_TARGET", json.dumps({"repo": "acme/infra"}))
    monkeypatch.setenv("BALLAST_VERIFICATION_ID", "attempt")
    monkeypatch.setattr(verify_target.subprocess, "check_output", lambda *a, **k: ACCOUNT)
    verify_target.verify(adapter, unit, projection, work / "out")
    receipt = json.loads((work / "out" / "verification.json").read_text())
    assert receipt["managed_lockfile"] == pin and receipt["state_lineage"] == "lin"
    (work / "managed-lockfile.json").unlink()
    verify_target.verify(adapter, unit, projection, work / "out")
    assert "managed_lockfile" not in json.loads((work / "out" / "verification.json").read_text())


@pytest.mark.parametrize("message,code", [
    (STALE_PIN_MESSAGE, "pin_stale"), ("Provider pinning failed", "dependencies"),
])
def test_runner_failure_codes(monkeypatch, message, code):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import verify_target

    assert verify_target._failure_code("prepare", ValueError(message)) == code


# --- backend: receipt, storage, re-pin ------------------------------------------------------------------------

def run_verification(client, monkeypatch, target, endpoint, receipt_extra=None, conclusion="success", mutate=None):
    dispatch = AsyncMock()
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    verifying = action(client, target, endpoint).json()
    nonce = verifying["verification_id"]
    sent = json.loads(dispatch.call_args.args[1]["target"])
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", AsyncMock(return_value=[{
        "event": "workflow_dispatch", "display_title": f"Verify Ballast target {nonce}", "head_branch": "main", "id": 10,
        "html_url": "https://github.com/example/worker/actions/runs/10", "status": "completed", "conclusion": conclusion,
    }]))
    monkeypatch.setattr(GitHubClient, "list_run_artifacts", AsyncMock(return_value=[{"id": 5, "name": f"target-verification-{nonce}"}]))
    receipt = {"verification_id": nonce, "target": sent, "actual_account_id": BINDING["account_id"],
               "state_lineage": "test-lineage", **(receipt_extra or {})}
    files = {"verification.json": receipt} if conclusion == "success" else {
        "failure.json": {"verification_id": nonce, "code": "pin_stale"}}
    monkeypatch.setattr(GitHubClient, "download_artifact_files", AsyncMock(return_value=files))
    return sent, action(client, target, "refresh").json()


def lock_receipt(**versions: str) -> dict:
    text = lock_text(**versions)
    return {"managed_lockfile": {"content": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}}


@pytest.fixture()
def approved(console):  # noqa: F811
    client, store, _ = console
    [candidate] = discover(client)
    target = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    return client, store, target


def test_backend_stores_the_pin_from_the_receipt(approved, monkeypatch):
    client, store, target = approved
    sent, result = run_verification(client, monkeypatch, target, "verify", lock_receipt())
    assert "managed_lockfile" not in sent
    assert result["status"] == "verified"
    stored = store.get_target(target["id"])["managed_lockfile"]
    assert stored["providers"] == {"aws": "5.82.2", "random": "3.6.3"}
    assert stored["sha256"] == hashlib.sha256(stored["content"].encode()).hexdigest()
    assert stored["created_at"]
    rule = next(r for r in result["compatibility"]["rules"] if r["rule_id"] == "TF_PROVIDERS_PINNED")
    assert rule["message"] == "No committed lockfile. Ballast pinned aws 5.82.2, random 3.6.3."
    # The pin travels in the binding every later run is dispatched with.
    assert serialize_target(store.get_target(target["id"]))["managed_lockfile"] == stored


@pytest.mark.parametrize("tamper", [
    lambda lock: {**lock, "sha256": "0" * 64},
    lambda lock: {"content": lock["content"].replace("hashicorp/random", "bad-provider"),
                  "sha256": hashlib.sha256(lock["content"].replace("hashicorp/random", "bad-provider").encode()).hexdigest()},
    lambda lock: {**lock, "providers": {"aws": "1.0.0"}},
    lambda lock: "not a mapping",
])
def test_backend_rejects_an_invalid_receipt_lockfile(approved, monkeypatch, tamper):
    client, store, target = approved
    receipt = lock_receipt()
    receipt["managed_lockfile"] = tamper(receipt["managed_lockfile"])
    _, result = run_verification(client, monkeypatch, target, "verify", receipt)
    assert result["status"] == "verification_failed"
    assert not store.get_target(target["id"]).get("managed_lockfile")


def test_plain_reverification_reuses_the_pin_and_repin_replaces_it(approved, monkeypatch):
    client, store, target = approved
    run_verification(client, monkeypatch, target, "verify", lock_receipt())
    first = store.get_target(target["id"])["managed_lockfile"]

    # Verify access again: the worker is handed the pin and does not create another.
    sent, result = run_verification(client, monkeypatch, store.get_target(target["id"]), "verify")
    assert sent["managed_lockfile"] == first and result["status"] == "verified"
    assert store.get_target(target["id"])["managed_lockfile"] == first

    # Re-pin: no pin is sent, the receipt's new pin replaces the old one.
    sent, result = run_verification(client, monkeypatch, store.get_target(target["id"]), "repin",
                                    lock_receipt(aws="5.90.0", random="3.7.1"))
    assert "managed_lockfile" not in sent and result["status"] == "verified"
    second = store.get_target(target["id"])["managed_lockfile"]
    assert second["providers"] == {"aws": "5.90.0", "random": "3.7.1"} and second["sha256"] != first["sha256"]
    assert store.get_target(target["id"])["verification_repin"] is False
    assert binding_identity(bound_unit_from_payload(serialize_target(store.get_target(target["id"]))))["binding_hash"] != \
        binding_identity(bound_unit_from_payload({**serialize_target(store.get_target(target["id"])), "managed_lockfile": first}))["binding_hash"]


def test_repin_is_dropped_once_the_repository_commits_a_lockfile(approved, monkeypatch):
    client, store, target = approved
    run_verification(client, monkeypatch, target, "verify", lock_receipt())
    _, result = run_verification(client, monkeypatch, store.get_target(target["id"]), "repin")
    assert result["status"] == "verified"
    assert store.get_target(target["id"])["managed_lockfile"] is None
    assert "managed_lockfile" not in serialize_target(store.get_target(target["id"]))


def test_a_stale_pin_failure_gets_its_own_message(approved, monkeypatch):
    client, _, target = approved
    _, result = run_verification(client, monkeypatch, target, "verify", conclusion="failure")
    assert result["verification_error_category"] == "pin_stale"
    assert result["verification_message"] == "Pinned providers no longer satisfy the repository constraints. Re-pin providers in Ballast."


def test_repin_is_refused_for_engines_without_managed_pins(console, monkeypatch):
    client, store, _ = console
    store.insert_targets([{"id": "cfn", "status": "approved", "runner": "central", "engine": "cloudformation"}])
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", AsyncMock())
    assert client.post("/api/onboarding/targets/cfn/repin").status_code == 409


def test_the_agent_token_cannot_repin(tmp_path):
    cfg = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'test.db'}",
                   api_token="engineer-test", agent_token="agent-test")
    path = "/api/onboarding/targets/missing/repin"
    with TestClient(create_app(cfg)) as client:
        assert client.post(path, headers={"Authorization": "Bearer agent-test"}).status_code == 401
        assert client.post(path).status_code == 401
        assert client.post(path, headers={"Authorization": "Bearer engineer-test"}).status_code == 404



def test_local_only_module_pin_then_prepare_is_not_treated_as_remote(tmp_path):
    # Regression (live run): pinning left .terraform/ in the projection, so has_remote_modules() returned True for a
    # repo whose only module is local (../../modules/network), and prepare failed "Missing remote module resolutions".
    from ballast_adapters.hcl_base import has_remote_modules

    projection = tmp_path / "proj"
    (projection / "modules" / "network").mkdir(parents=True)
    (projection / "modules" / "network" / "main.tf").write_text('resource "aws_vpc" "this" {}\n', encoding="utf-8")
    root = projection / "envs" / "prod"
    root.mkdir(parents=True)
    (root / "main.tf").write_text(RANGES + 'module "network" {\n  source = "../../modules/network"\n}\n', encoding="utf-8")
    target = binding(root="envs/prod")

    def runner(proj, tgt, *args, **kwargs):
        if args[:2] == ("providers", "lock"):
            (root / ".terraform.lock.hcl").write_text(lock_text(), encoding="utf-8")
        if args and args[0] == "init":
            # Terraform creates .terraform/ and records local modules in the manifest even with no remote modules.
            mods = root / ".terraform" / "modules"
            mods.mkdir(parents=True, exist_ok=True)
            (mods / "modules.json").write_text(
                '{"Modules":[{"Key":"","Source":"","Dir":"."},'
                '{"Key":"network","Source":"../../modules/network","Dir":"../../modules/network"}]}', encoding="utf-8")
        return subprocess.CompletedProcess(list(args), 0, b"", b"")

    pin = pin_managed_lockfile(projection, target, runner=runner)
    assert pin and not (root / ".terraform").exists(), "pinning must not leave .terraform/ behind"
    runner(projection, target, "init", "-backend=false")  # a later init that writes a local-only manifest
    assert has_remote_modules(projection, target) is False
    assert prepare_dependencies(projection, target, runner=runner)["modules"] == []


def test_plan_session_reuses_the_workflow_session_for_the_same_plan_role(monkeypatch):
    # Live failure: verify-target already assumed the plan role (configure-aws-credentials); the adapter's second
    # web-identity exchange failed and hid the cause. A session for the exact plan role is now reused.
    from ballast_adapters import runner_credentials as rc

    for key, value in (("AWS_ACCESS_KEY_ID", "AKIA"), ("AWS_SECRET_ACCESS_KEY", "s"), ("AWS_SESSION_TOKEN", "t")):
        monkeypatch.setenv(key, value)
    calls = []

    def fake(*args, env, document=None):
        calls.append(args[:2])
        if args[:2] == ("sts", "get-caller-identity"):
            return {"Arn": "arn:aws:sts::123456789012:assumed-role/ballast-plan/ballast-verify-1"}
        raise AssertionError("must not exchange the OIDC token again")

    monkeypatch.setattr(rc, "_aws_json", fake)
    target = {"plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan", "account_id": "123456789012", "region": "us-east-1"}
    assert rc.assume_plan_session(target, {}) == {"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s", "AWS_SESSION_TOKEN": "t"}
    assert calls == [("sts", "get-caller-identity")]


def test_plan_session_does_not_reuse_a_different_role_or_account(monkeypatch):
    from ballast_adapters import runner_credentials as rc

    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(key, "x")
    for arn in ("arn:aws:sts::123456789012:assumed-role/other-role/s", "arn:aws:sts::999999999999:assumed-role/ballast-plan/s",
                "arn:aws:iam::123456789012:user/someone"):
        monkeypatch.setattr(rc, "_aws_json", lambda *a, env, document=None, arn=arn: {"Arn": arn})
        target = {"plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan", "account_id": "123456789012", "region": "us-east-1"}
        assert rc._ambient_plan_session(target) is None


def test_runner_aws_errors_name_only_the_aws_error_code(monkeypatch):
    import subprocess as sp
    from ballast_adapters import runner_credentials as rc

    stderr = b"\nAn error occurred (AccessDenied) when calling the AssumeRoleWithWebIdentity operation: secret detail arn:aws:iam::1:role/x\n"
    monkeypatch.setattr(rc.subprocess, "run", lambda *a, **k: sp.CompletedProcess(a, 254, b"", stderr))
    with pytest.raises(ValueError) as info:
        rc._aws_json("sts", "assume-role-with-web-identity", env={})
    assert str(info.value) == "Runner AWS operation failed (sts assume-role-with-web-identity: AccessDenied)"
    assert "secret detail" not in str(info.value)


def test_aws_json_writes_document_to_private_temp_file_and_cleans_up(monkeypatch):
    import json as _json
    import os
    import subprocess as sp
    from pathlib import Path
    from ballast_adapters import runner_credentials as rc

    observed = {}

    def fake_run(argv, **kwargs):
        idx = argv.index("--cli-input-json")
        arg = argv[idx + 1]
        assert arg.startswith("file://")
        doc_path = Path(arg.removeprefix("file://"))
        observed["path"] = doc_path
        observed["doc"] = _json.loads(doc_path.read_text(encoding="utf-8"))
        if os.name == "posix":
            observed["mode"] = doc_path.stat().st_mode & 0o777
        assert "oidc-secret-jwt" not in " ".join(argv)
        return sp.CompletedProcess(argv, 0, b'{"Credentials": {"AccessKeyId": "A"}}', b"")

    monkeypatch.setattr(rc.subprocess, "run", fake_run)
    out = rc._aws_json(
        "sts", "assume-role-with-web-identity", "--region", "ap-south-1",
        env={}, document={"RoleArn": "arn:aws:iam::123456789012:role/r", "WebIdentityToken": "oidc-secret-jwt"},
    )
    assert out == {"Credentials": {"AccessKeyId": "A"}}
    assert observed["doc"]["WebIdentityToken"] == "oidc-secret-jwt"
    assert not observed["path"].exists()
    assert not observed["path"].parent.exists()
    if os.name == "posix":
        assert observed["mode"] == 0o600


def test_remote_module_without_lock_can_record_the_lock_created_by_init(tmp_path):
    source = RANGES + '\nmodule "remote" { source = "example/vpc/aws" }\n'
    target = binding()
    projection = tmp_path / "projection"
    copy_config(checkout(tmp_path, source), projection, target)

    def init(projected, config, *args, **kwargs):
        assert "-lockfile=readonly" not in args
        assert kwargs["pass_aws_creds"] is False
        (projected / ".terraform.lock.hcl").write_text(lock_text())
        modules = projected / ".terraform/modules"
        modules.mkdir(parents=True)
        (modules / "remote").mkdir()
        (modules / "remote/main.tf").write_text('output "ready" { value = true }')
        (modules / "modules.json").write_text('{"Modules":[{"Key":"","Source":"","Dir":"."},'
                                              '{"Key":"remote","Source":"example/vpc/aws",'
                                              '"Version":"1.0.0","Dir":".terraform/modules/remote"}]}')
        return subprocess.CompletedProcess(args, 0, b"", b"")

    evidence = prepare_dependencies(projection, target, runner=init)
    assert evidence["provider_lock_sha256"] == hashlib.sha256((projection / ".terraform.lock.hcl").read_bytes()).hexdigest()
