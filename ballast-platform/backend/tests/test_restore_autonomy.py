"""Restore AWS is one human checkpoint: the engineer's selection in Ballast. Nothing after the plan needs a person.

The selection is written at selection time as a write-once document in the approvals bucket, the same trust model as
the PR approval records: only the backend can write it and the runner can only read it. The dispatch carries the
correlation ID and the document's SHA-256. The runner fetches the document and verifies it before it plans and again
before it assumes apply credentials, and it checks that the gated plan is the one that was authorized.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from ballast_policy import redact_plan
from ballast_policy import restore_authorization as auth

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.main import create_app
from app.services.orchestrator import Orchestrator
from app.store import Store

from test_adapter_contract import _valid_binding, pulumi_binding
from test_central_runner import central_runner, reviewed_identity

CORRELATION = "restore-" + "a" * 32
COMMIT = "b" * 40
REVIEWED = "c" * 40
BUCKET = "approvals-test"
WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"
RESTORE_WORKFLOW = WORKFLOWS / "ballast-restore.yml"


# ---------------------------------------------------------------------------
# The authorization document (ballast_policy.restore_authorization)
# ---------------------------------------------------------------------------

TARGET = {"repo": "acme/infra", "root": ".", "workspace": "default", "account_id": "123456789012", "region": "us-east-1",
          "reviewed_identity": {"state_lineage": "lin", "state_serial": 4}}
FIELDS = dict(
    correlation_id=CORRELATION, finding_id="finding", engine="terraform", target=TARGET,
    allowed_addresses=["aws_instance.web", "aws_instance.api"], expected_drift_hash="drift", expected_commit=COMMIT,
    expected_lineage="lin", expected_serial="4", targeted=False,
)


def document(**overrides) -> bytes:
    payload = auth.build_payload(decided_by="alice", finding_fingerprints=["fp-2", "fp-1"], **{**FIELDS, **overrides})
    return auth.serialize(payload)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_a_valid_authorization_round_trips_and_binds_every_input():
    doc = document()
    payload = auth.load(doc, sha(doc), correlation_id=CORRELATION)
    assert payload["decided_by"] == "alice" and payload["finding_fingerprints"] == ["fp-1", "fp-2"]
    assert payload["allowed_addresses"] == ["aws_instance.api", "aws_instance.web"]
    assert payload["target_digest"] == auth.target_digest(TARGET)
    assert payload["expires_at"] - payload["issued_at"] == auth.DEFAULT_TTL_SECONDS
    assert set(payload) >= {"kind", "version", "correlation_id", "finding_id", "engine", "target_digest", "allowed_addresses",
                            "expected_drift_hash", "expected_commit", "expected_lineage", "expected_serial", "targeted",
                            "finding_fingerprints", "decided_by", "issued_at", "expires_at"}
    assert auth.binding_mismatches(payload, **FIELDS) == []
    changed = {
        "correlation_id": "restore-" + "f" * 32, "finding_id": "other", "engine": "pulumi", "target": {**TARGET, "region": "eu-west-1"},
        "allowed_addresses": ["aws_instance.web"], "expected_drift_hash": "other", "expected_commit": "d" * 40,
        "expected_lineage": "other", "expected_serial": "5", "targeted": True,
    }
    for name, value in changed.items():
        mismatched = auth.binding_mismatches(payload, **{**FIELDS, name: value})
        assert mismatched == [("target_digest" if name == "target" else name)], name


def test_the_object_key_is_derived_from_a_well_formed_correlation_id_only():
    assert auth.authorization_key(CORRELATION) == f"restore-authorizations/{CORRELATION}.json"
    for bad in ("", "restore-abc", "restore-" + "A" * 32, f"{CORRELATION}/../x", "../" + CORRELATION, CORRELATION + "0", "other-" + "a" * 32):
        with pytest.raises(auth.AuthorizationError, match="malformed"):
            auth.authorization_key(bad)


@pytest.mark.parametrize("break_it, message", [
    (lambda d: d.replace(b'"decided_by":"alice"', b'"decided_by":"mallory"'), "does not match the hash"),
    (lambda d: d.replace(b"aws_instance.web", b"aws_instance.db"), "does not match the hash"),
    (lambda d: d + b" ", "does not match the hash"),
    (lambda d: b"", "missing or too large"),
    (lambda d: d + b" " * 30000, "missing or too large"),
])
def test_a_modified_or_missing_document_does_not_match_the_dispatched_hash(break_it, message):
    doc = document()
    with pytest.raises(auth.AuthorizationError, match=message):
        auth.load(break_it(doc), sha(doc))


@pytest.mark.parametrize("raw, message", [
    (b"{}", "Unsupported"), (b"not json", "malformed"), (b"[]", "malformed"), (b'"x"', "malformed"),
])
def test_a_document_that_is_not_an_authorization_is_rejected_even_when_its_hash_matches(raw, message):
    with pytest.raises(auth.AuthorizationError, match=message):
        auth.load(raw, sha(raw))


@pytest.mark.parametrize("supplied", ["", "   ", "abc", "Z" * 64, "a" * 63, "a" * 65])
def test_the_dispatched_hash_must_be_a_sha256_hex_digest(supplied):
    with pytest.raises(auth.AuthorizationError, match="hash from the Ballast selection"):
        auth.load(document(), supplied)


def test_an_authorization_for_another_correlation_id_and_an_expired_one_are_rejected():
    other = document(correlation_id="restore-" + "f" * 32)
    with pytest.raises(auth.AuthorizationError, match="different restore"):
        auth.load(other, sha(other), correlation_id=CORRELATION)
    old = auth.serialize(auth.build_payload(decided_by="alice", finding_fingerprints=["fp"], now=time.time() - 3 * 3600, **FIELDS))
    with pytest.raises(auth.AuthorizationError, match="expired"):
        auth.load(old, sha(old))
    doc = document()
    with pytest.raises(auth.AuthorizationError, match="expired"):
        auth.load(doc, sha(doc), now=time.time() + auth.DEFAULT_TTL_SECONDS + 1)


def test_the_hmac_signing_helpers_are_gone():
    assert not any(hasattr(auth, name) for name in ("sign", "verify", "_secret_bytes", "MIN_SECRET_BYTES"))


def test_an_authorization_needs_an_engineer_a_fingerprint_addresses_a_full_commit_and_a_valid_correlation_id():
    for overrides in ({"allowed_addresses": []}, {"expected_commit": "abc"}, {"correlation_id": "restore-x"}):
        with pytest.raises(auth.AuthorizationError):
            auth.build_payload(decided_by="alice", finding_fingerprints=["fp"], **{**FIELDS, **overrides})
    for who, prints in (("  ", ["fp"]), ("alice", [])):
        with pytest.raises(auth.AuthorizationError):
            auth.build_payload(decided_by=who, finding_fingerprints=prints, **FIELDS)


def test_the_gated_plan_must_stay_inside_what_the_engineer_authorized():
    doc = document()
    payload = auth.load(doc, sha(doc))
    ok = dict(plan_addresses=["aws_instance.web"], plan_drift_hash="drift", plan_lineage="lin", plan_serial="4", plan_commit=REVIEWED)
    assert auth.plan_mismatches(payload, **ok) == []
    assert auth.plan_mismatches(payload, **{**ok, "plan_addresses": []}) == []  # already restored: nothing to change
    assert "did not select" in auth.plan_mismatches(payload, **{**ok, "plan_addresses": ["aws_instance.web", "aws_db_instance.x"]})[0]
    assert auth.plan_mismatches(payload, **{**ok, "plan_drift_hash": "other"}) == ["drift hash"]
    assert auth.plan_mismatches(payload, **{**ok, "plan_lineage": "other"}) == ["state lineage or serial"]
    assert auth.plan_mismatches(payload, **{**ok, "plan_serial": 5}) == ["state lineage or serial"]
    assert auth.plan_mismatches(payload, **{**ok, "plan_commit": "short"}) == ["commit"]


# ---------------------------------------------------------------------------
# The runner: fetch and verify the authorization, not a post-plan receipt
# ---------------------------------------------------------------------------


class FakeAws:
    """Stands in for the ``aws`` CLI the runner shells out to. ``objects`` maps bucket-relative keys to bytes."""

    def __init__(self, objects: dict[str, bytes] | None = None, account: str = "123456789012"):
        self.objects = dict(objects or {})
        self.account = account
        self.calls: list[list[str]] = []

    def run(self, args, **kwargs):
        self.calls.append(list(args))
        if args[:3] == ["aws", "sts", "get-caller-identity"]:
            return subprocess.CompletedProcess(args, 0, stdout=self.account + "\n", stderr="")
        assert args[:3] == ["aws", "s3api", "get-object"], args
        options = dict(zip(args[3:-1:2], args[4:-1:2]))
        key = options["--key"]
        if key not in self.objects:
            raise subprocess.CalledProcessError(254, args, stderr="An error occurred (NoSuchKey)")
        Path(args[-1]).write_bytes(self.objects[key])
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")


def runner_env(monkeypatch, tmp_path, *, doc=None, doc_sha=None, plan_bytes=b"reviewed plan", fetched=False, **overrides):
    """Set the dispatch and reviewed-plan environment. ``fetched`` places the document where an earlier step left it."""
    doc = document() if doc is None else doc
    values = {
        "BALLAST_CORRELATION_ID": CORRELATION, "BALLAST_FINDING_ID": "finding", "BALLAST_ENGINE": "terraform",
        "BALLAST_TARGET": json.dumps(TARGET), "ALLOWED_ADDRESSES": json.dumps(FIELDS["allowed_addresses"]),
        "EXPECTED_DRIFT_HASH": "drift", "BALLAST_DISPATCH_COMMIT": COMMIT, "EXPECTED_LINEAGE": "lin", "EXPECTED_SERIAL": "4",
        "TARGETED_RESTORE": "false", "RUNNER_TEMP": str(tmp_path), "AWS_REGION": "us-east-1",
        "BALLAST_RESTORE_AUTHORIZATION_SHA256": sha(doc) if doc_sha is None else doc_sha,
        "REVIEWED_COMMIT": REVIEWED, "REVIEWED_SHA": hashlib.sha256(plan_bytes).hexdigest(), "REVIEWED_KEY": "restore-plans/acme/1.tfplan",
        "REVIEWED_OPERATIONS": json.dumps({"aws_instance": ["update"]}), "REVIEWED_ADDRESSES": json.dumps(["aws_instance.web"]),
        "REVIEWED_DRIFT_HASH": "drift", "REVIEWED_LINEAGE": "lin", "REVIEWED_SERIAL": "4",
    }
    values.update(overrides)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    for name in ("BALLAST_ENABLE_RESTORE", "BALLAST_DRIFT_REPORT_BUCKET", "BALLAST_RESTORE_RECEIPT_KEY"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "reviewed.tfplan").write_bytes(plan_bytes)
    (tmp_path / "restore-authorization.json").unlink(missing_ok=True)
    if fetched:
        (tmp_path / "restore-authorization.json").write_bytes(doc)
    return doc


def fake_aws(monkeypatch, objects=None, **kwargs) -> FakeAws:
    fake = FakeAws(objects, **kwargs)
    monkeypatch.setattr(central_runner.subprocess, "run", fake.run)
    return fake


def test_restore_applies_with_the_selection_document_and_no_post_plan_receipt(monkeypatch, tmp_path):
    runner_env(monkeypatch, tmp_path, fetched=True)
    assert list(tmp_path.glob("*approval-*")) == [] and not (tmp_path / "restore-approval.json").exists()
    manifest = central_runner._verify_restore_authorization(reviewed_plan=True)
    assert manifest["operations"] == {"aws_instance": ["update"]} and manifest["revision"] == REVIEWED
    assert manifest["artifact_sha"] == hashlib.sha256(b"reviewed plan").hexdigest()


def test_the_runner_fetches_the_exact_object_for_this_correlation_id_and_checks_the_hash(monkeypatch, tmp_path):
    doc = runner_env(monkeypatch, tmp_path)
    aws = fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": doc})
    assert central_runner._verify_restore_authorization(reviewed_plan=True, fetch=True)["revision"] == REVIEWED
    get = next(call for call in aws.calls if call[:3] == ["aws", "s3api", "get-object"])
    options = dict(zip(get[3:-1:2], get[4:-1:2]))
    assert options["--key"] == f"restore-authorizations/{CORRELATION}.json"
    assert options["--bucket"] == "ballast-drift-reports-123456789012-us-east-1" and options["--expected-bucket-owner"] == "123456789012"
    monkeypatch.setenv("BALLAST_DRIFT_REPORT_BUCKET", "my-approvals")
    aws.calls.clear()
    central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    assert "my-approvals" in next(call for call in aws.calls if "get-object" in call)


def test_a_fetch_re_reads_the_object_instead_of_trusting_a_file_left_in_the_temp_directory(monkeypatch, tmp_path):
    stale = document(expected_serial="3")
    runner_env(monkeypatch, tmp_path)  # the dispatch hash is for the good document
    (tmp_path / "restore-authorization.json").write_bytes(stale)
    good = document()
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": good})
    central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    assert (tmp_path / "restore-authorization.json").read_bytes() == good


def test_an_authorization_for_a_different_correlation_id_is_refused(monkeypatch, tmp_path):
    other_correlation = "restore-" + "f" * 32
    other = document(correlation_id=other_correlation)
    # The dispatch carries the hash of a document that was written for another restore, and the bucket holds it at this key.
    runner_env(monkeypatch, tmp_path, doc=other)
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": other})
    with pytest.raises(ValueError, match="different restore"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    # The runner never reaches for another restore's object, whatever the dispatch says.
    mine = runner_env(monkeypatch, tmp_path)
    aws = fake_aws(monkeypatch, {f"restore-authorizations/{other_correlation}.json": other, f"restore-authorizations/{CORRELATION}.json": mine})
    central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    assert [c[c.index("--key") + 1] for c in aws.calls if "get-object" in c] == [f"restore-authorizations/{CORRELATION}.json"]


def test_a_modified_document_fails_the_hash_check(monkeypatch, tmp_path):
    doc = runner_env(monkeypatch, tmp_path)
    forged = doc.replace(b'"decided_by":"alice"', b'"decided_by":"mallory"')
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": forged})
    with pytest.raises(ValueError, match="does not match the hash Ballast dispatched"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    # Replaced between the plan job and the apply job: the re-fetch catches it.
    runner_env(monkeypatch, tmp_path, fetched=True)
    central_runner._verify_restore_authorization(reviewed_plan=True)
    (tmp_path / "restore-authorization.json").write_bytes(forged)
    with pytest.raises(ValueError, match="does not match the hash"):
        central_runner._verify_restore_authorization(reviewed_plan=True)


def test_an_expired_document_is_refused(monkeypatch, tmp_path):
    old = auth.serialize(auth.build_payload(decided_by="alice", finding_fingerprints=["fp"], now=time.time() - 3 * 3600, **FIELDS))
    runner_env(monkeypatch, tmp_path, doc=old)
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": old})
    with pytest.raises(ValueError, match="expired"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)


def test_a_missing_object_and_any_fetch_error_fail_closed(monkeypatch, tmp_path):
    runner_env(monkeypatch, tmp_path)
    fake_aws(monkeypatch, {})
    with pytest.raises(ValueError, match="could not be fetched"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    assert not (tmp_path / "restore-authorization.json").exists()
    for error in (subprocess.TimeoutExpired(["aws"], 60), OSError("aws is not installed")):
        def broken(args, **kwargs):
            raise error

        monkeypatch.setattr(central_runner.subprocess, "run", broken)
        with pytest.raises(ValueError, match="valid engineer authorization"):
            central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    fake = fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": b""}, account="not-an-account")
    with pytest.raises(ValueError, match="account"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    assert not any("get-object" in call for call in fake.calls)


def test_a_dispatcher_supplied_hash_for_a_document_that_does_not_exist_cannot_authorize(monkeypatch, tmp_path):
    """Someone with only workflow-dispatch rights picks a hash. There is nothing in the bucket to match it."""
    runner_env(monkeypatch, tmp_path, doc_sha="e" * 64)
    fake_aws(monkeypatch, {})
    with pytest.raises(ValueError, match="could not be fetched"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    # And with an unrelated document in the bucket the hash still does not match.
    runner_env(monkeypatch, tmp_path, doc_sha="e" * 64)
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": document()})
    with pytest.raises(ValueError, match="does not match the hash"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)


@pytest.mark.parametrize("supplied", ["", "not-a-hash"])
def test_a_dispatch_without_an_authorization_hash_cannot_apply(monkeypatch, tmp_path, supplied):
    runner_env(monkeypatch, tmp_path, fetched=True, doc_sha=supplied)
    monkeypatch.setenv("BALLAST_RESTORE_AUTHORIZATION_SHA256", supplied)
    with pytest.raises(ValueError, match="hash from the Ballast selection"):
        central_runner._verify_restore_authorization(reviewed_plan=False)


@pytest.mark.parametrize("name, value", [
    ("BALLAST_CORRELATION_ID", "restore-" + "f" * 32), ("BALLAST_FINDING_ID", "someone-else"), ("BALLAST_ENGINE", "pulumi"),
    ("BALLAST_TARGET", json.dumps({**TARGET, "account_id": "999999999999"})),
    ("ALLOWED_ADDRESSES", json.dumps(["aws_instance.web", "aws_db_instance.prod"])), ("EXPECTED_DRIFT_HASH", "other"),
    ("BALLAST_DISPATCH_COMMIT", "d" * 40), ("EXPECTED_LINEAGE", "other"), ("EXPECTED_SERIAL", "5"), ("TARGETED_RESTORE", "true"),
])
def test_a_dispatch_that_differs_from_the_authorization_is_refused_before_planning(monkeypatch, tmp_path, name, value):
    runner_env(monkeypatch, tmp_path, fetched=True, **{name: value})
    with pytest.raises(ValueError, match="does not match this restore|different restore"):
        central_runner._verify_restore_authorization(reviewed_plan=False)


@pytest.mark.parametrize("name, value, message", [
    ("REVIEWED_ADDRESSES", json.dumps(["aws_instance.web", "aws_db_instance.prod"]), "did not select"),
    ("REVIEWED_DRIFT_HASH", "other", "drift hash"),
    ("REVIEWED_LINEAGE", "other", "state lineage or serial"),
    ("REVIEWED_SERIAL", "9", "state lineage or serial"),
    ("REVIEWED_COMMIT", "not-a-sha", "commit"),
])
def test_a_gated_plan_that_differs_from_the_authorization_is_refused_before_apply_credentials(monkeypatch, tmp_path, name, value, message):
    """The state serial moved, or the plan touches addresses the engineer did not select."""
    runner_env(monkeypatch, tmp_path, fetched=True, **{name: value})
    central_runner._verify_restore_authorization(reviewed_plan=False)  # the dispatch itself is fine
    with pytest.raises(ValueError, match=message):
        central_runner._verify_restore_authorization(reviewed_plan=True)


def test_a_state_serial_that_changed_since_the_selection_is_refused_at_both_checks(monkeypatch, tmp_path):
    doc = runner_env(monkeypatch, tmp_path, EXPECTED_SERIAL="5")  # the dispatch was edited
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": doc})
    with pytest.raises(ValueError, match="expected_serial"):
        central_runner._verify_restore_authorization(reviewed_plan=False, fetch=True)
    doc = runner_env(monkeypatch, tmp_path, REVIEWED_SERIAL="5")  # the live state moved before the plan
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": doc})
    with pytest.raises(ValueError, match="state lineage or serial"):
        central_runner._verify_restore_authorization(reviewed_plan=True, fetch=True)


def test_a_swapped_plan_file_is_refused(monkeypatch, tmp_path):
    runner_env(monkeypatch, tmp_path, fetched=True)
    (tmp_path / "reviewed.tfplan").write_bytes(b"a different plan")
    with pytest.raises(ValueError, match="digest mismatch"):
        central_runner._verify_restore_authorization(reviewed_plan=True)


@pytest.mark.parametrize("value, enabled", [
    (None, True), ("", True), ("true", True), ("TRUE", True), ("1", True), ("false", False), ("False", False),
    ("0", False), ("no", False), ("off", False), ("disabled", False),
])
def test_the_enable_restore_variable_is_only_a_kill_switch_that_defaults_to_enabled(monkeypatch, tmp_path, value, enabled):
    runner_env(monkeypatch, tmp_path, fetched=True)
    if value is None:
        monkeypatch.delenv("BALLAST_ENABLE_RESTORE", raising=False)
    else:
        monkeypatch.setenv("BALLAST_ENABLE_RESTORE", value)
    assert central_runner.restore_apply_enabled() is enabled
    if enabled:
        central_runner._verify_restore_authorization(reviewed_plan=True)
    else:
        with pytest.raises(ValueError, match="disabled by the operator"):
            central_runner._verify_restore_authorization(reviewed_plan=True)


def test_the_plan_job_check_fetches_and_verifies_without_a_plan(monkeypatch, tmp_path, capsys):
    doc = runner_env(monkeypatch, tmp_path)
    for name in ("REVIEWED_COMMIT", "REVIEWED_SHA", "REVIEWED_ADDRESSES"):
        monkeypatch.delenv(name)
    aws = fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": doc})
    central_runner.cmd_restore_verify_authorization({})
    assert "authorization verified" in capsys.readouterr().out
    assert any("get-object" in call for call in aws.calls)


def test_the_authorization_scope_is_the_one_object_and_never_takes_a_malformed_correlation_id(monkeypatch, tmp_path):
    runner_env(monkeypatch, tmp_path)
    outputs = {}
    monkeypatch.setattr(central_runner, "_write_github_outputs", outputs.update)
    central_runner.cmd_restore_authorization_scope({})
    statement, = json.loads(outputs["policy"])["Statement"]
    assert statement == {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [f"arn:aws:s3:::*/restore-authorizations/{CORRELATION}.json"]}
    monkeypatch.setenv("BALLAST_DRIFT_REPORT_BUCKET", "my-approvals")
    central_runner.cmd_restore_authorization_scope({})
    assert json.loads(outputs["policy"])["Statement"][0]["Resource"] == [f"arn:aws:s3:::my-approvals/restore-authorizations/{CORRELATION}.json"]
    outputs.clear()
    for bad in ('restore-x", "Resource": "*', "restore-" + "a" * 32 + "/../../x", "restore-*"):
        monkeypatch.setenv("BALLAST_CORRELATION_ID", bad)
        with pytest.raises(ValueError, match="malformed"):
            central_runner.cmd_restore_authorization_scope({})
    monkeypatch.setenv("BALLAST_CORRELATION_ID", CORRELATION)
    monkeypatch.setenv("BALLAST_DRIFT_REPORT_BUCKET", 'x", "Resource": "*')
    with pytest.raises(ValueError, match="valid bucket name"):
        central_runner.cmd_restore_authorization_scope({})
    assert outputs == {}


class _Calls(list):
    def add(self, name, *args):
        self.append((name, *args))


class _Overlay:
    def __init__(self, real, fake):
        self._real, self._fake = real, fake

    def __getattr__(self, name):
        return getattr(self._fake, name) if hasattr(self._fake, name) else getattr(self._real, name)


def _pulumi_runner(monkeypatch, tmp_path, calls):
    target = central_runner.parse_target({**pulumi_binding(), "target_id": "tgt"}, require_apply_role=True)

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

        def apply_session_policy_from_receipt(self, unit, data, digest):
            calls.add("policy", data, digest)
            return {"Version": "2012-10-17", "Statement": []}

    real = central_runner.get_adapter
    monkeypatch.setattr(central_runner, "get_adapter", lambda engine: _Overlay(real(engine), Adapter()))
    monkeypatch.setattr(central_runner, "_restore_reviewed_state", lambda unit: {"lineage": "l", "serial": 1, "digest": "r" * 64})
    outputs = {}
    monkeypatch.setattr(central_runner, "_write_github_outputs", outputs.update)
    return target, outputs


def test_apply_credentials_are_scoped_only_after_the_authorization_is_refetched_and_the_gated_plan_checks_out(monkeypatch, tmp_path):
    calls = _Calls()
    target, outputs = _pulumi_runner(monkeypatch, tmp_path, calls)
    doc = document(engine="pulumi")
    runner_env(monkeypatch, tmp_path, plan_bytes=b"plan-bytes", BALLAST_ENGINE="pulumi", doc=doc)
    fake_aws(monkeypatch, {f"restore-authorizations/{CORRELATION}.json": doc})
    # The dispatched target must be the one that was authorized.
    monkeypatch.setenv("BALLAST_TARGET", json.dumps(TARGET))
    central_runner.cmd_restore_authorize(target)
    assert [c[0] for c in calls] == ["egress", "policy"] and "policy" in outputs

    calls.clear()
    outputs.clear()
    runner_env(monkeypatch, tmp_path, plan_bytes=b"plan-bytes", BALLAST_ENGINE="pulumi", doc=doc,
               REVIEWED_ADDRESSES=json.dumps(["aws_db_instance.prod"]))
    with pytest.raises(ValueError, match="did not select"):
        central_runner.cmd_restore_authorize(target)
    assert calls == [] and outputs == {}  # no policy is issued, so no apply credentials can be assumed


def test_apply_runs_end_to_end_from_the_stored_selection_alone(monkeypatch, tmp_path):
    calls = _Calls()
    runner = central_runner
    target = runner.parse_target({**_valid_binding("terragrunt"), "target_id": "tgt"}, require_apply_role=True, require_revision=True)
    runner_env(monkeypatch, tmp_path, BALLAST_ENGINE="terragrunt", doc=document(engine="terragrunt"), fetched=True,
               BALLAST_TARGET=json.dumps(TARGET), EXPECTED_COMMIT=REVIEWED,
               REVIEWED_RENDERED_SHA="r" * 64)
    monkeypatch.setattr(runner, "_restore_reviewed_state", lambda unit: {"lineage": "lin", "serial": 4, "digest": "r" * 64})
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: target["account_id"])
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: REVIEWED)
    monkeypatch.setattr(runner, "_restore_projection", lambda *a: (tmp_path, []))
    monkeypatch.setattr(runner, "check_saved_plan_encryption", lambda path, tgt: calls.add("encryption"))

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

        def restore_authorization_context(self, unit, projection):
            return tmp_path, {"inner": True}

        def apply_reviewed(self, unit, artifact, ctx):
            calls.add("apply", artifact.artifact_digest)

    real = runner.get_adapter
    monkeypatch.setattr(runner, "get_adapter", lambda engine: _Overlay(real(engine), Adapter()))
    runner.cmd_restore_apply(target)
    assert [c[0] for c in calls] == ["egress", "encryption", "apply"]
    assert calls[-1][1] == hashlib.sha256(b"reviewed plan").hexdigest()


def test_the_runner_and_the_backend_use_the_same_authorization_code():
    assert central_runner.restore_auth is auth


# ---------------------------------------------------------------------------
# The workflow: no environment reviewers, no receipt step, one automatic path
# ---------------------------------------------------------------------------


def _jobs():
    return yaml.safe_load(RESTORE_WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_the_restore_workflow_runs_plan_gate_apply_and_verify_with_no_human_step_in_between():
    jobs = _jobs()
    assert set(jobs) == {"plan-and-gate", "apply", "verify"}
    assert jobs["apply"]["needs"] == "plan-and-gate" and set(jobs["verify"]["needs"]) == {"apply", "plan-and-gate"}
    assert jobs["apply"]["if"] == "needs.plan-and-gate.outputs.apply_enabled == 'true'"
    text = RESTORE_WORKFLOW.read_text(encoding="utf-8")
    for removed in ("restore-approval.json", "approvals/restore", "Download the reviewed plan and engineer approval",
                    "Record the gated review manifest", "central-restore-review"):
        assert removed not in text, removed
    assert "required_reviewers" not in text and "deployment review" not in text.lower()


def test_the_job_names_match_the_ones_the_status_refresh_reads():
    """``refresh_workspace_restore`` finds the jobs by name. A renamed job would leave every restore ``running``."""
    names = {job["name"] for job in _jobs().values()}
    source = (Path(__file__).resolve().parents[1] / "app" / "services" / "orchestrator.py").read_text(encoding="utf-8")
    for name in ("Plan & Deterministic Policy Gate", "Apply Approved Restore Plan", "Verify Restored Resources"):
        assert name in names and f'"{name}"' in source

def test_the_apply_job_reuses_the_repository_deploy_branch_subject():
    apply_job = _jobs()["apply"]
    assert "environment" not in apply_job
    assert _jobs()["plan-and-gate"]["environment"] == "ballast-onboarding"
    assert _jobs()["verify"]["environment"] == "ballast-onboarding"
    text = RESTORE_WORKFLOW.read_text(encoding="utf-8")
    assert "default-branch OIDC subject" in text
    bootstrap = (Path(__file__).resolve().parents[2] / "bootstrap" / "org" / "roles.json").read_text(encoding="utf-8")
    assert "ballast-ci-apply" not in bootstrap  # repository pipeline owns the apply trust


def test_the_authorization_is_verified_before_the_candidate_runs_and_before_apply_credentials():
    jobs = _jobs()
    plan_steps = jobs["plan-and-gate"]["steps"]
    names = [step.get("name") or step.get("id") or step.get("uses") for step in plan_steps]
    check = next(i for i, step in enumerate(plan_steps) if "restore-verify-authorization" in step.get("run", ""))
    candidate = next(i for i, step in enumerate(plan_steps) if step.get("with", {}).get("path") == "candidate")
    credentials = next(i for i, step in enumerate(plan_steps)
                       if "configure-aws-credentials" in step.get("uses", "") and step.get("id") != "authorization-read")
    assert check < candidate < credentials, names
    assert not any("AWS_ACCESS_KEY_ID" in step.get("env", {}) for step in plan_steps[check + 1:credentials])
    # The fetch uses a plan-role session limited to the one authorization object, and its credentials stay out of the job env.
    scope = next(i for i, step in enumerate(plan_steps) if step.get("id") == "authorization-scope")
    read = next(i for i, step in enumerate(plan_steps) if step.get("id") == "authorization-read")
    assert scope < read < check < candidate
    assert plan_steps[read]["with"]["inline-session-policy"] == "${{ steps.authorization-scope.outputs.policy }}"
    assert plan_steps[read]["with"]["role-to-assume"] == "${{ vars.AWS_CI_PLAN_ROLE_ARN }}"
    assert plan_steps[read]["with"]["output-env-credentials"] is False and plan_steps[read]["with"]["output-credentials"] is True
    assert plan_steps[check]["env"]["AWS_ACCESS_KEY_ID"] == "${{ steps.authorization-read.outputs.aws-access-key-id }}"
    apply_steps = jobs["apply"]["steps"]
    scope = next(i for i, step in enumerate(apply_steps) if step.get("id") == "authorization-scope")
    read = next(i for i, step in enumerate(apply_steps) if step.get("id") == "authorization-read")
    verify = next(i for i, step in enumerate(apply_steps) if step.get("id") == "authorization")
    assumed = next(i for i, step in enumerate(apply_steps) if "apply_role_arn" in step.get("with", {}).get("role-to-assume", ""))
    assert scope < read < verify < assumed
    assert apply_steps[read]["with"]["output-env-credentials"] is False
    assert apply_steps[verify]["env"]["AWS_SESSION_TOKEN"] == "${{ steps.authorization-read.outputs.aws-session-token }}"
    assert "restore-authorize" in apply_steps[verify]["run"]
    # The apply step runs with apply credentials only. It re-hashes the fetched file and cannot read the bucket.
    final = next(step for step in apply_steps if "restore-apply" in step.get("run", ""))
    assert "AWS_ACCESS_KEY_ID" not in final["env"]


def test_the_shared_receipt_secret_is_removed_everywhere():
    root = Path(__file__).resolve().parents[3]
    skipped = {".git", "node_modules", ".venv", "dist", "__pycache__"}
    offenders = []
    for path in root.rglob("*"):
        if path.is_file() and not skipped & set(path.parts) and path.suffix in {".py", ".yml", ".yaml", ".md", ".tf", ".example", ".json", ".toml", ".txt", ".ts", ".tsx"}:
            if "BALLAST_RESTORE_RECEIPT_KEY" in path.read_text(encoding="utf-8", errors="ignore") and path.name not in {"test_restore_autonomy.py", "test_round2_review_fixes.py"}:
                offenders.append(path.relative_to(root).as_posix())
    # Only the runbook migration note names the removed variable.
    assert sorted(offenders) == ["ballast-platform/docs/restore-apply.md"], offenders
    assert not hasattr(Settings(_env_file=None), "restore_receipt_key")


def test_the_workflow_takes_only_the_authorization_hash_as_a_dispatch_input_and_feeds_the_runner():
    workflow = yaml.safe_load(RESTORE_WORKFLOW.read_text(encoding="utf-8"))
    inputs = (workflow.get(True) or workflow["on"])["workflow_call"]["inputs"]
    assert inputs["authorization_sha256"]["required"] is False and inputs["authorization_sha256"]["default"] == ""
    assert "authorization" not in inputs  # no token travels through the dispatch
    assert workflow["env"]["BALLAST_RESTORE_AUTHORIZATION_SHA256"] == "${{ inputs.authorization_sha256 }}"
    assert "BALLAST_RESTORE_AUTHORIZATION" not in workflow["env"]
    assert "correlation_id" in inputs
    for name in ("plan_addresses", "plan_drift_hash", "plan_lineage", "plan_serial"):
        assert name in workflow["jobs"]["plan-and-gate"]["outputs"]


def test_the_destroy_workflow_empties_every_prefix_including_the_record_prefixes():
    # Product decision: teardown must remove everything so a sandbox stops costing money.
    text = (WORKFLOWS / "destroy-platform-infra.yml").read_text(encoding="utf-8")
    yaml.safe_load(text)
    assert "test($protected)" not in text and "protected=" not in text
    assert "still holds records that CI cannot delete" not in text
    assert "(.Versions // []) + (.DeleteMarkers // []) | map({Key, VersionId})" in text


def test_the_workflow_kill_switch_matches_the_runner_and_a_dispatch_without_authorization_only_plans():
    step = next(s for s in _jobs()["plan-and-gate"]["steps"] if s.get("id") == "restore-mode")
    script = step["run"]
    case = next(line.strip() for line in script.splitlines() if line.strip().endswith(") echo \"apply_enabled=false\" >> \"$GITHUB_OUTPUT\" ;;"))
    assert set(case.split(")")[0].split("|")) == central_runner._RESTORE_OFF
    assert step["env"]["HAS_AUTHORIZATION"] == "${{ inputs.authorization_sha256 != '' }}"
    assert 'if [[ "$HAS_AUTHORIZATION" == "true" ]]' in script


def test_pulumi_restore_stays_behind_its_engine_maturity_switch(monkeypatch, tmp_path):
    monkeypatch.setenv("BALLAST_APPROVED_ROLES", "*")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    target = central_runner.parse_target({**pulumi_binding(), "target_id": "tgt"}, require_apply_role=True, require_revision=True)
    monkeypatch.delenv("BALLAST_ENABLE_PULUMI_RESTORE", raising=False)
    monkeypatch.setenv("BALLAST_ENABLE_RESTORE", "true")  # the kill switch being on does not enable Pulumi
    with pytest.raises(ValueError, match="BALLAST_ENABLE_PULUMI_RESTORE"):
        central_runner.cmd_restore_inputs(target)
    assert "BALLAST_ENABLE_PULUMI_RESTORE" in RESTORE_WORKFLOW.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The backend: the engineer's session writes the authorization. The agent token never can.
# ---------------------------------------------------------------------------

TF_TARGET = {"repo": "acme/infra", "root_dir": ".", "workspace": "default", "account_id": "123456789012",
             "region": "us-east-1", "plan_role_arn": "arn:aws:iam::123456789012:role/plan",
             "state_locator": "s3://state-test/app.tfstate", "terraform_version": "1.10.5",
             "id": "target", "engine": "terraform", "status": "verified", "runner": "central", "revision": REVIEWED, "branch": "main"}
ORIGIN = {"Origin": "https://testserver"}


@pytest.fixture(autouse=True)
def s3(monkeypatch):
    """The approvals bucket. The backend and the approval-record writer get this client from ``boto3.client``."""
    client = MagicMock()
    monkeypatch.setattr("app.services.restore_authorization.boto3.client", lambda *a, **k: client)
    return client


def settings(tmp_path, **overrides):
    values = dict(_env_file=None, database_url=f"sqlite:///{tmp_path / 'restore.db'}", api_token="engineer-test",
                  agent_token="agent-test", github_repo="acme/worker", github_token="github", github_default_branch="main",
                  dry_run_github=False, drift_report_bucket=BUCKET)
    values.update(overrides)
    return Settings(**values)


def seed(cfg):
    store = Store(cfg.database_url)
    target = {**TF_TARGET, "apply_role_arn": "arn:aws:iam::123456789012:role/repository-apply"}
    store.insert_targets([target])
    orch = Orchestrator(store, cfg)
    identity = reviewed_identity(orch._target_payload(target), "lineage", 1, None)
    findings = list(orch._ingest_workflow_report(
        redact_plan(ec2_tag_drift_plan()),
        {"engine": "terraform", "target_id": "target", "repo": "acme/infra", "root_dir": ".", "workspace": "default",
         "account_id": "123456789012", "region": "us-east-1", "state_lineage": "lineage", "state_serial": 1,
         "state_digest": None, "commit_sha": REVIEWED, "workflow": "central-drift-check", "run_id": "17",
         "ref": "refs/heads/main", "reviewed_identity": identity},
        "acme/infra", {"head_branch": "main", "id": 17, "status": "completed", "conclusion": "success"},
    ))
    assert findings
    return store, [f.model_dump() for f in findings], identity


def login(client, cfg):
    response = client.post("/api/auth/login", json={"username": cfg.login_username, "password": "engineer-test"}, headers=ORIGIN)
    assert response.status_code == 200


def select_restore(client, findings, **kwargs):
    return client.post("/api/remediations/restore-workspace", json={
        "selections": [{"finding_id": f["id"], "fingerprint": f["fingerprint"]} for f in findings], **kwargs.pop("body", {}),
    }, **kwargs)


def client_error(code, status):
    return ClientError({"Error": {"Code": code, "Message": code}, "ResponseMetadata": {"HTTPStatusCode": status}}, "PutObject")


def test_a_signed_in_engineer_selecting_restore_writes_the_authorization_and_starts_the_workflow(tmp_path, monkeypatch, s3):
    cfg = settings(tmp_path)
    order = []
    s3.put_object.side_effect = lambda **kw: order.append("write")
    dispatch = AsyncMock(return_value={"workflow_run_id": 42}, side_effect=lambda *a, **k: order.append("dispatch") or {"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, identity = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers=ORIGIN)
        assert response.status_code == 200, response.text
        assert order == ["write", "dispatch"]  # the document exists before the workflow can ask for it
        inputs = dispatch.await_args.kwargs["inputs"]
        # Only the correlation ID and the document's SHA-256 identify the authorization. No token is dispatched.
        assert "authorization" not in inputs and "token" not in json.dumps(inputs)
        s3.put_object.assert_called_once()
        put = s3.put_object.call_args.kwargs
        assert put["Bucket"] == BUCKET and put["Key"] == f"restore-authorizations/{inputs['correlation_id']}.json"
        assert put["IfNoneMatch"] == "*" and put["ServerSideEncryption"] == "AES256"
        assert inputs["authorization_sha256"] == sha(put["Body"])
        payload = auth.load(put["Body"], inputs["authorization_sha256"], correlation_id=inputs["correlation_id"])
        assert payload["decided_by"] == cfg.login_username
        assert payload["finding_fingerprints"] == sorted(f["fingerprint"] for f in findings)
        assert payload["finding_id"] == inputs["finding_id"] and payload["correlation_id"] == inputs["correlation_id"]
        assert payload["allowed_addresses"] == sorted(f["address"] for f in findings)
        assert payload["expected_drift_hash"] == inputs["expected_drift_hash"] and payload["expected_commit"] == REVIEWED
        assert (payload["expected_lineage"], payload["expected_serial"]) == ("lineage", "1")
        assert payload["engine"] == "terraform" and payload["targeted"] is False
        assert payload["expires_at"] - payload["issued_at"] == auth.DEFAULT_TTL_SECONDS
        dispatched = json.loads(inputs["target"])
        assert dispatched["reviewed_identity"] == identity and payload["target_digest"] == auth.target_digest(dispatched)
        # The runner accepts exactly what the backend dispatched.
        assert auth.binding_mismatches(
            payload, correlation_id=inputs["correlation_id"], finding_id=inputs["finding_id"], engine=inputs["engine"],
            target=dispatched, allowed_addresses=json.loads(inputs["allowed_addresses"]),
            expected_drift_hash=inputs["expected_drift_hash"], expected_commit=inputs["expected_commit"],
            expected_lineage=inputs["expected_lineage"], expected_serial=inputs["expected_serial"], targeted=False,
        ) == []
        # The remediation record names the engineer, the key and the hash.
        rem = store.get_remediation(response.json()["remediation"]["id"])
        ci = json.loads(rem.policy_result_json)["restore_ci"]
        assert ci["authorization"]["issued"] is True and ci["authorization"]["decided_by"] == cfg.login_username
        assert ci["authorization"]["sha256"] == inputs["authorization_sha256"] and ci["authorization"]["key"] == put["Key"]
        events = [e for e in store.list_audit(findings[0]["id"]) if e.event_type == "workspace_restore_requested"]
        assert events and json.loads(events[0].details_json)["authorization_issued"] is True
        assert "automatically" in events[0].summary


def test_a_targeted_selection_binds_the_targeted_flag_in_the_document(tmp_path, monkeypatch, s3):
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        _, findings, _ = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers=ORIGIN, body={"targeted": True})
        assert response.status_code == 200, response.text
        payload = json.loads(s3.put_object.call_args.kwargs["Body"])
        assert payload["targeted"] is True and dispatch.await_args.kwargs["inputs"]["targeted"] == "true"


def test_a_bearer_token_without_a_session_gets_a_plan_but_no_authorization(tmp_path, monkeypatch, s3):
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg)) as client:
        store, findings, _ = seed(cfg)
        response = select_restore(client, findings, headers={"Authorization": "Bearer engineer-test"})
        assert response.status_code == 200, response.text
        s3.put_object.assert_not_called()  # no document, so the runner has nothing to authorize an apply
        assert dispatch.await_args.kwargs["inputs"]["authorization_sha256"] == ""
        ci = json.loads(store.get_remediation(response.json()["remediation"]["id"]).policy_result_json)["restore_ci"]
        assert ci["authorization"] == {"issued": False, "reason": "No signed-in engineer session."}


def test_a_cross_origin_request_with_the_session_cookie_cannot_select_restore(tmp_path, monkeypatch, s3):
    """The cookie alone must not write an authorization for a page on another origin (CSRF)."""
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, _ = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers={"Origin": "https://other.example"})
        assert response.status_code == 403
        dispatch.assert_not_awaited()
        s3.put_object.assert_not_called()
        assert store.get_finding(findings[0]["id"]).status == "open"


def test_without_an_approvals_bucket_a_selection_still_plans_but_cannot_apply(tmp_path, monkeypatch, s3):
    cfg = settings(tmp_path, drift_report_bucket="")
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, _ = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers=ORIGIN)
        assert response.status_code == 200, response.text
        s3.put_object.assert_not_called()
        assert dispatch.await_args.kwargs["inputs"]["authorization_sha256"] == ""
        ci = json.loads(store.get_remediation(response.json()["remediation"]["id"]).policy_result_json)["restore_ci"]
        assert ci["authorization"]["issued"] is False and "approvals bucket" in ci["authorization"]["reason"]


@pytest.mark.parametrize("error", [client_error("AccessDenied", 403), client_error("PreconditionFailed", 412)])
def test_a_failed_or_conflicting_authorization_write_stops_the_selection_before_any_dispatch(tmp_path, monkeypatch, s3, error):
    cfg = settings(tmp_path)
    s3.put_object.side_effect = error
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, _ = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers=ORIGIN)
        assert response.status_code == 502 and response.json()["detail"]["code"] == "approval_storage_failed"
        dispatch.assert_not_awaited()  # never a workflow that asks for a hash whose document does not exist
        assert store.get_finding(findings[0]["id"]).status == "open"


def test_the_agent_token_cannot_select_restore_update_or_defer(tmp_path, monkeypatch, s3):
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    agent = {"Authorization": "Bearer agent-test"}
    with TestClient(create_app(cfg)) as client:
        store, findings, _ = seed(cfg)
        fid, fingerprint = findings[0]["id"], findings[0]["fingerprint"]
        body = {"rationale": "agent decided", "expected_fingerprint": fingerprint}
        assert select_restore(client, findings, headers=agent).status_code == 401
        for path in ("remediate/restore", "remediate/update-iac", "remediate/update-terraform"):
            assert client.post(f"/api/findings/{fid}/{path}", json=body, headers=agent).status_code == 401, path
        assert client.post(f"/api/findings/{fid}/reconcile", headers=agent, json={
            **body, "selections": [{"item_id": "i", "option_id": "o"}]}).status_code == 401
        for action in ("restore", "update_iac", "update_terraform", "reconcile", "defer", "approve"):
            response = client.post("/invocations", headers=agent, json={"action": action, "finding_id": fid})
            assert response.status_code in (400, 403), (action, response.text)
        dispatch.assert_not_awaited()
        s3.put_object.assert_not_called()  # no document, so no apply
        assert store.get_finding(fid).status == "open"


def test_a_session_less_bearer_cannot_select_restore_through_the_decision_routes_either(tmp_path, monkeypatch, s3):
    """The reconcile and per-finding restore routes also hand ``authorized_by`` only to a signed-in session."""
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg)) as client:
        _, findings, _ = seed(cfg)
        client.post(f"/api/findings/{findings[0]['id']}/remediate/restore", headers={"Authorization": "Bearer engineer-test"},
                    json={"rationale": "r", "expected_fingerprint": findings[0]["fingerprint"]})
        s3.put_object.assert_not_called()
        for call in dispatch.await_args_list:
            assert call.kwargs["inputs"]["authorization_sha256"] == ""


def test_the_approval_endpoints_for_restore_no_longer_exist(tmp_path):
    cfg = settings(tmp_path)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        login(client, cfg)
        assert client.get("/api/remediations/rem_x/apply-review").status_code in (404, 405)
        assert client.post("/api/remediations/rem_x/approve-apply", json={"reviewed_manifest_sha": "b" * 64},
                           headers=ORIGIN).status_code in (404, 405)
        assert client.post("/api/remediations/rem_x/reapprove", json={}, headers=ORIGIN).status_code in (404, 405)
    import app.main as main_module

    assert not hasattr(main_module, "issue_receipt") and not hasattr(main_module, "load_review")
    assert not (Path(__file__).resolve().parents[1] / "app" / "services" / "restore_approval.py").exists()


@pytest.mark.parametrize("route, method, target", [
    ("/api/findings/{fid}/remediate/restore", "decide_restore", "authorized_by"),
    ("/api/findings/{fid}/reconcile", "execute_decision_plan", "authorized_by"),
])
def test_only_a_session_reaches_the_orchestrator_as_the_authorizing_engineer(tmp_path, monkeypatch, route, method, target):
    cfg = settings(tmp_path)
    captured = AsyncMock(return_value={"finding": None})
    monkeypatch.setattr(Orchestrator, method, captured)
    monkeypatch.setattr("app.main._serialize_finding", lambda *a, **k: {})
    body = {"expected_fingerprint": "f", "rationale": "r", "selections": [{"item_id": "i", "option_id": "o"}]}
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        path = route.format(fid="fnd_x")
        monkeypatch.setattr("app.main._serialize_finding", lambda *a, **k: {})
        client.post(path, json=body, headers={"Authorization": "Bearer engineer-test"})
        assert captured.await_args.kwargs[target] is None
        login(client, cfg)
        client.post(path, json=body, headers=ORIGIN)
        assert captured.await_args.kwargs[target] == cfg.login_username


def _job(name, conclusion, status="completed", steps=()):
    return {"name": name, "conclusion": conclusion, "status": status, "steps": list(steps)}


@pytest.mark.parametrize("jobs, run, expected", [
    # Apply waiting used to mean "awaiting engineer approval". It is now just a run in progress.
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", None, "waiting")],
     {"status": "in_progress"}, "running"),
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", "success"),
      _job("Verify Restored Resources", "success")], {"status": "completed", "conclusion": "success"}, "succeeded"),
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", "skipped"),
      _job("Verify Restored Resources", "skipped")], {"status": "completed", "conclusion": "success"}, "plan_ready"),
    ([_job("Plan & Deterministic Policy Gate", "failure")], {"status": "completed", "conclusion": "failure"}, "blocked"),
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", "failure")],
     {"status": "completed", "conclusion": "failure"}, "failed"),
])
@pytest.mark.parametrize("job_prefix", ["", "ballast / "])
def test_restore_status_has_no_awaiting_approval_state(tmp_path, monkeypatch, jobs, run, expected, job_prefix):
    cfg = settings(tmp_path)
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", AsyncMock(return_value={"workflow_run_id": 42}))
    monkeypatch.setattr("app.services.github_client.GitHubClient.get_workflow_run",
                        AsyncMock(return_value={"id": 42, "html_url": "https://example/run/42", "head_sha": REVIEWED, **run}))
    monkeypatch.setattr("app.services.github_client.GitHubClient.list_run_jobs",
                        AsyncMock(return_value=[{**job, "name": job_prefix + job["name"]} for job in jobs]))
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, _ = seed(cfg)
        login(client, cfg)
        started = select_restore(client, findings, headers=ORIGIN).json()["remediation"]["id"]
        refreshed = client.get(f"/api/remediations/{started}/refresh", headers=ORIGIN)
        assert refreshed.status_code == 200, refreshed.text
        assert refreshed.json()["status"] == expected
        assert refreshed.json()["status"] != "awaiting_approval"
