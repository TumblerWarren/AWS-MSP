"""Pulumi adapter behavior with fake CLI output. No AWS, Docker, or Pulumi service is used."""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from ballast_adapters import ExecutionContext, RepoTree, RevisionSpec, get_adapter
from ballast_adapters import _pulumi_inputs as inputs
from ballast_adapters import _pulumi_sandbox as sandbox
from ballast_adapters import pulumi as pulumi_mod
from ballast_adapters._pulumi_changes import (
    SECRET_SIGNATURE,
    UNKNOWN_VALUE,
    drift_changeset,
    parse_document,
    parse_path,
    preview_changeset,
)
from ballast_policy import evaluate, redact_changeset
from ballast_policy.changeset import StateSnapshot
from ballast_policy.redact import contains_unredacted_secret
from ballast_policy.resource_types import is_protected_canonical_type, to_canonical_type

from test_adapter_contract import ENGINE_FIXTURES, pulumi_binding

FIX = ENGINE_FIXTURES / "pulumi"
REV = "a" * 40
STACK = "urn:pulumi:dev::app::pulumi:pulumi:Stack::app-dev"
SG = "urn:pulumi:dev::app::aws:ec2/securityGroup:SecurityGroup::web"
DB = "urn:pulumi:dev::app::aws:rds/instance:Instance::db"
CLEAN = {"steps": [], "changeSummary": {"same": 4}, "duration": 10}


def load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def bound(root=None, **config):
    raw = pulumi_binding()
    if root:
        raw["root"] = root
        config.setdefault("project_path", root)
    raw["engine_config"] = {**raw["engine_config"], **config}
    return get_adapter("pulumi").validate_binding(raw)


class FakePulumi:
    """Stands in for the Pulumi CLI container. Mutations are recorded and applied to a fake checkpoint."""

    def __init__(self):
        self.state = load("state_export.json")
        self.drift_doc = load("refresh_drift.json")
        self.preview_doc = load("preview_restore.json")
        self.calls = []
        self.version = "v3.150.0"
        self.plan = b'{"resourcePlans":{"sg":{"steps":["update"]}}}'
        self.refresh_override = None
        self.up_exit = 0
        self.up_writes_before_failing = False

    def tag_restore(self):
        """Use the original security group and a tag-only transition for the supported apply lane."""
        refresh, update = (copy.deepcopy(self.preview_doc["steps"][i]) for i in (0, 2))
        for step in (refresh, update):
            step["detailedDiff"] = {"tags.team": {"kind": "update"}}
            for state in (step["oldState"], step["newState"]):
                state["inputs"]["ingress"] = copy.deepcopy(update["oldState"]["inputs"]["ingress"])
                state["outputs"]["ingress"] = copy.deepcopy(state["inputs"]["ingress"])
            for key in ("inputs", "outputs"):
                step["oldState"][key]["tags"]["team"] = "platform" if step["op"] == "refresh" else "drifted"
                step["newState"][key]["tags"]["team"] = "drifted" if step["op"] == "refresh" else "platform"
        self.preview_doc = {"steps": [refresh, update]}
        self.drift_doc = {"steps": [{**refresh, "op": "update"}]}
        self.plan = json.dumps({"resourcePlans": {SG: {"steps": ["update"], "goal": {
            "type": "aws:ec2/securityGroup:SecurityGroup", "custom": True,
            "inputDiff": {"updates": {"tags": {"team": "platform"}}},
        }}}}).encode()

    def _touch(self, stamp):
        self.state["deployment"]["manifest"]["time"] = stamp

    def __call__(self, args, *, unit, ctx, program, aws, plan_dir, writable, baseline):
        self.calls.append(SimpleNamespace(args=list(args), program=program, aws=aws, plan_dir=plan_dir, baseline=baseline,
                                          live_preview=bool(ctx.metadata.get("pulumi_live_preview"))))
        out, code = b"", 0
        if args[0] == "version":
            out = self.version.encode()
        elif args[:2] == ["stack", "export"]:
            out = json.dumps(self.state).encode()
        elif args[0] == "refresh" and "--preview-only" in args:
            out = json.dumps(self.drift_doc).encode()
        elif args[0] == "refresh":
            raise AssertionError("A standalone refresh would commit the checkpoint before the reviewed update")
        elif args[0] == "preview":
            out = json.dumps(self.preview_doc).encode()
            if "--save-plan" in args:
                (plan_dir / "restore.plan.json").write_bytes(self.plan)
        elif args[0] == "up":
            assert (plan_dir / "restore.plan.json").read_bytes() == self.plan
            code = self.up_exit
            if "--refresh" in args and (not code or self.up_writes_before_failing):
                # The refresh runs inside the update session, so its writes land with the update's.
                resources = {r["urn"]: r for r in self.state["deployment"]["resources"]}
                for step in self.preview_doc["steps"]:
                    if step["op"] == "refresh":
                        resources[step["urn"]].update(copy.deepcopy(self.refresh_override or step["newState"]))
                self._touch("2026-12-01T11:00:00.000000000Z")
            if code:
                return SimpleNamespace(returncode=code, stdout=out, stderr=b"boom")
            for step in self.preview_doc["steps"]:
                if step["op"] == "update":
                    for r in self.state["deployment"]["resources"]:
                        if r["urn"] == step["urn"]:
                            r.update(copy.deepcopy(step["newState"]))
            self._touch("2026-12-01T12:00:00.000000000Z")
            self.drift_doc = CLEAN
        return SimpleNamespace(returncode=code, stdout=out, stderr=b"boom")

    @property
    def verbs(self):
        return [c.args[0] for c in self.calls]


@pytest.fixture
def adapter():
    return get_adapter("pulumi")


@pytest.fixture
def env(tmp_path):
    fake = FakePulumi()
    projection = tmp_path / "ballast-projection"
    projection.mkdir()
    (projection / "pulumi-input.json").write_text(json.dumps({"executes_program": True}))
    ctx = ExecutionContext(tmp_path / "repo", tmp_path, tmp_path / "out", True,
                           metadata={"pulumi_runner": fake, "projection": str(projection), "commit_sha": REV})
    return fake, ctx


# --------------------------------------------------------------- normalization
@pytest.mark.parametrize(("text", "expected"), [
    ("tags.Name", ("tags", "Name")),
    ("ingress[0].cidrBlocks[1]", ("ingress", "0", "cidrBlocks", "1")),
    ('tags["team.owner/primary"]', ("tags", "team.owner/primary")),
])
def test_property_paths(text, expected):
    assert parse_path(text) == expected


@pytest.mark.parametrize(("token", "canonical", "protected"), [
    ("aws:rds/instance:Instance", "AWS::RDS::DBInstance", True),
    ("aws:s3/bucketV2:BucketV2", "AWS::S3::Bucket", True),
    ("aws:ec2/securityGroup:SecurityGroup", "AWS::EC2::SecurityGroup", False),
    ("aws-native:rds:DBInstance", "AWS::RDS::DBInstance", True),
    ("aws:elasticache/someNewThing:SomeNewThing", "AWS::ElastiCache::SomeNewThing", True),
    ("aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock", "AWS::S3::BucketPublicAccessBlock", False),
    ("kubernetes:core/v1:Pod", "unknown:pulumi:kubernetes:core/v1:Pod", False),
])
def test_canonical_types(token, canonical, protected):
    assert to_canonical_type(token, "pulumi") == canonical
    assert is_protected_canonical_type(canonical) is protected


def test_drift_is_zero_code_and_normalized(adapter, env):
    fake, ctx = env
    unit = bound()
    cs = adapter.drift(unit, ctx)
    refresh = next(c for c in fake.calls if c.args[0] == "refresh")
    assert "--run-program" not in refresh.args and not refresh.program and "--preview-only" in refresh.args
    assert cs.mode == "drift" and cs.completeness.complete and cs.state.lineage == unit.identity.state_id
    entries = {e.address: e for e in cs.drift_entries}
    assert set(entries) == {SG, DB}
    sg = entries[SG]
    assert (sg.kind, sg.canonical_type, sg.provider_native_id) == ("modified", "AWS::EC2::SecurityGroup", "sg-0123456789abcdef0")
    assert sg.changes[0].path_segments == ("ingress",)
    assert "0.0.0.0/0" in json.dumps(sg.changes[0].after) and "10.0.0.0/8" in json.dumps(sg.changes[0].before)
    assert [(c.path_segments, c.before, c.after) for c in entries[DB].changes] == [(("backupRetentionPeriod",), 7, 1)]
    redacted = redact_changeset(cs)
    assert not contains_unredacted_secret(redacted, ["hunter2"])


def test_deleted_drift_and_errors(adapter):
    doc = load("refresh_drift.json")
    doc["steps"][0] = {"op": "delete", "urn": SG, "oldState": doc["steps"][0]["oldState"]}
    cs = drift_changeset(doc, unit=bound().identity, state=StateSnapshot())
    assert {e.address: e.kind for e in cs.drift_entries}[SG] == "deleted"
    doc["steps"].append({"op": "mystery", "urn": DB})
    assert drift_changeset(doc, unit=bound().identity, state=StateSnapshot()).completeness.errored
    failed = drift_changeset({"steps": [], "diagnostics": [{"severity": "error", "message": "x"}]},
                             unit=bound().identity, state=StateSnapshot())
    assert failed.completeness.errored and not failed.completeness.complete


@pytest.mark.parametrize("raw", ["{}", "[]", "not json", '{"steps": [1]}'])
def test_rejects_unexpected_cli_output(raw):
    with pytest.raises(ValueError):
        parse_document(raw)


def test_preview_carries_refresh_drift_and_restore_actions():
    unit = bound().identity
    cs = preview_changeset(load("preview_restore.json"), unit=unit, state=StateSnapshot(), mode="restore_plan")
    changes = {c.address: c for c in cs.resource_changes}
    assert set(changes) == {SG, DB} and all(c.is_update for c in changes.values())
    assert changes[DB].attr_diffs[0].path_segments == ("backupRetentionPeriod",)
    assert {e.address: e.restore_actions for e in cs.drift_entries} == {SG: ("update",), DB: ("update",)}
    assert cs.completeness.complete and cs.completeness.applyable
    verdict = evaluate(cs, mode="restore", allowed=[SG, DB])
    assert verdict["decision"] == "allow", verdict
    assert evaluate(cs, mode="restore", allowed=[SG])["decision"] == "block"


@pytest.mark.parametrize(("ops", "order", "actions"), [
    (["create-replacement", "replace", "delete-replaced"], "create_before_destroy", ("create", "delete")),
    (["delete-replaced", "create-replacement"], "delete_before_create", ("delete", "create")),
    (["replace"], "unknown", ("replace",)),
])
def test_replacement_order(ops, order, actions):
    state = load("state_export.json")["deployment"]["resources"][-1]
    steps = [{"op": op, "urn": DB, "oldState": state, "newState": state,
              "replaceReasons": ["engine"], "detailedDiff": {"engine": {"kind": "update-replace"}}} for op in ops]
    cs = preview_changeset({"steps": steps}, unit=bound().identity, state=StateSnapshot(), mode="restore_plan")
    change = cs.resource_changes[0]
    assert (change.replacement_order, change.actions, change.is_replace) == (order, actions, True)
    assert change.replacement_reasons == ("engine",)
    assert evaluate(cs, mode="restore", allowed=[DB])["decision"] == "block"


def test_delete_forget_create_import_and_unknown_values():
    resources = load("state_export.json")["deployment"]["resources"]
    sg_state = resources[2]
    unit = bound().identity

    def one(step, mode="preview"):
        return preview_changeset({"steps": [step]}, unit=unit, state=StateSnapshot(), mode=mode)

    assert one({"op": "delete", "urn": SG, "oldState": sg_state}).resource_changes[0].is_delete
    assert one({"op": "delete", "urn": SG, "oldState": {**sg_state, "retainOnDelete": True}}).resource_changes[0].is_forget
    assert one({"op": "create", "urn": SG, "newState": sg_state}).resource_changes[0].is_create
    imported = one({"op": "import", "urn": SG, "newState": sg_state}).resource_changes[0]
    assert imported.is_import and imported.importing_id == "sg-0123456789abcdef0"
    unknown_state = copy.deepcopy(sg_state)
    unknown_state["inputs"]["description"] = UNKNOWN_VALUE
    update = {"op": "update", "urn": SG, "oldState": sg_state, "newState": unknown_state}
    assert one(update).completeness.applyable
    restore = one(update, "restore_plan")
    assert not restore.completeness.applyable and restore.completeness.errored
    assert restore.resource_changes[0].after_unknown_paths
    assert one({"op": "frobnicate", "urn": SG}).completeness.errored


def test_secrets_are_marked_sensitive_and_redacted():
    state = load("state_export.json")["deployment"]["resources"][3]
    changed = copy.deepcopy(state)
    changed["inputs"]["password"] = {SECRET_SIGNATURE: "x", "ciphertext": "supersecretvalue"}
    cs = preview_changeset({"steps": [{"op": "update", "urn": DB, "oldState": state, "newState": changed}]},
                           unit=bound().identity, state=StateSnapshot(), mode="preview")
    change = cs.resource_changes[0]
    assert ("password",) in change.after_sensitive_paths and ("password",) in change.before_sensitive_paths
    assert not contains_unredacted_secret(redact_changeset(cs), ["supersecretvalue"])


def test_self_tamper_needs_review():
    role = {"urn": "urn:pulumi:dev::app::aws:iam/role:Role::r", "type": "aws:iam/role:Role", "id": "ballast-apply",
            "inputs": {"name": "ballast-apply"}, "outputs": {}}
    cs = preview_changeset({"steps": [{"op": "delete", "urn": role["urn"], "oldState": role}]}, unit=bound().identity,
                           state=StateSnapshot(), mode="preview", markers=("ballast-apply",))
    from ballast_policy.gate import evaluate

    result = evaluate(cs, "update", [role["urn"]])
    assert cs.completeness.complete and result["decision"] == "allow"
    assert any(check["id"] == "NO_SELF_TAMPER" and check["status"] == "review" for check in result["checks"])


# ------------------------------------------------------------------- bindings
def test_binding_round_trips_and_derives_identity():
    unit = bound()
    assert unit.identity.state_id == "s3://acme-pulumi-state/infra#organization/app/dev"
    assert unit.identity.workspace == "dev" and unit.identity.engine_version == "3.150.0"
    again = get_adapter("pulumi").validate_binding({**pulumi_binding(), "engine_config": unit.engine_config})
    assert again.engine_config == unit.engine_config


@pytest.mark.parametrize(("change", "message"), [
    ({"backend_type": "pulumi_cloud"}, "Pulumi Cloud is not supported yet.*S3 backend"),
    ({"backend_url": "https://api.pulumi.com"}, "Pulumi Cloud is not supported"),
    ({"backend_url": "file:///tmp/state"}, "only s3://"),
    ({"backend_url": "s3://bucket/x?endpoint=http://evil"}, "credentials, endpoints"),
    ({"secrets_provider": "passphrase"}, "passphrase_secret_ref"),
    ({"runtime": "python"}, "runtime"),
    ({"runtime": "cobol"}, "runtime"),
    ({"pulumi_version": "^3.150.0"}, "pulumi_version"),
    ({"pulumi_version": "3.50.0"}, "pulumi_version"),
    ({"secrets_provider": "awskms://alias/key?region=us-east-1", "kms_key_arn": None}, "kms_key_arn"),
    ({"kms_key_arn": "arn:aws:kms:us-east-1:999999999999:key/abc"}, "kms_key_arn"),
    ({"pulumi_token_secret_ref": "arn:aws:secretsmanager:us-east-1:123456789012:secret:t-abcdef"}, "pulumi_token_secret_ref"),
    ({"allow_refresh_run_program": True}, "allow_refresh_run_program"),
    ({"project_path": "other"}, "project_path"),
    ({"resource_types": ["not a type"]}, "resource_types"),
])
def test_invalid_bindings_fail_closed(change, message):
    raw = pulumi_binding()
    config = {**raw["engine_config"], **change}
    raw["engine_config"] = {k: v for k, v in config.items() if v is not None}
    with pytest.raises(ValueError, match=message):
        get_adapter("pulumi").validate_binding(raw)


def test_passphrase_with_secret_ref_is_accepted():
    unit = bound(secrets_provider="passphrase", kms_key_arn=None,
                 passphrase_secret_ref="arn:aws:secretsmanager:us-east-1:123456789012:secret:pass-abcdef")
    assert unit.engine_config["secrets_provider"] == "passphrase" and "kms_key_arn" not in unit.engine_config
    policy = get_adapter("pulumi").passphrase_session_policy(unit)
    assert policy["Statement"][0]["Action"] == "secretsmanager:GetSecretValue"
    assert not any("kms" in json.dumps(s) for s in get_adapter("pulumi").session_policy(unit, "preview")["Statement"] if s["Effect"] == "Allow")


def test_passphrase_ssm_session_policy_includes_ssm_kms_decrypt(monkeypatch):
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/ballast/iac-secrets/")
    unit = bound(secrets_provider="passphrase", kms_key_arn=None,
                 passphrase_secret_ref="/ballast/iac-secrets/acme/infra/app-passphrase")
    policy = get_adapter("pulumi").passphrase_session_policy(unit)
    assert policy["Statement"][0] == {
        "Effect": "Allow",
        "Action": "ssm:GetParameter",
        "Resource": "arn:aws:ssm:us-east-1:123456789012:parameter/ballast/iac-secrets/acme/infra/app-passphrase",
    }
    assert policy["Statement"][1] == {
        "Effect": "Allow",
        "Action": "kms:Decrypt",
        "Resource": "arn:aws:kms:us-east-1:123456789012:key/*",
        "Condition": {"StringEquals": {"kms:ViaService": "ssm.us-east-1.amazonaws.com"}},
    }


def test_kms_alias_needs_explicit_key_arn():
    unit = bound(secrets_provider="awskms://alias/infra?region=us-east-1",
                 kms_key_arn="arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab")
    assert unit.engine_config["kms_key_arn"].endswith("key/1234abcd-12ab-34cd-56ef-1234567890ab")


def test_binding_fields_describe_engine_config(adapter):
    names = {f["name"] for f in adapter.binding_fields()}
    assert {"project_path", "stack_name", "backend_type", "backend_url", "secrets_provider", "pulumi_version", "runtime"} <= names
    assert names <= pulumi_mod._FIELDS


# -------------------------------------------------------------- compatibility
def _tree(tmp_path, mutate=None, name="repo"):
    repo = tmp_path / name
    shutil.copytree(FIX, repo)
    if mutate:
        mutate(repo)
    return RepoTree("acme/infra", "main", REV, frozenset(p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file()),
                    local_dir=repo)


def _blocked(adapter, tree):
    report = adapter.compatibility(adapter.detect(tree)[0], tree)
    return {r.rule_id for r in report.rules if r.status == "fail" and r.severity == "blocker"}, report


@pytest.mark.parametrize(("mutate", "rule"), [
    (lambda r: (r / "Pulumi.yaml").write_text("name: app\nruntime: nodejs\nbackend:\n  url: https://api.pulumi.com\n"), "PULUMI_BACKEND_SUPPORTED"),
    (lambda r: (r / "Pulumi.yaml").write_text("name: app\nruntime: python\n"), "PULUMI_RUNTIME_SUPPORTED"),
    (lambda r: (r / "package-lock.json").unlink(), "PULUMI_LOCKFILE_PRESENT"),
    (lambda r: (r / ".npmrc").write_text("registry=https://evil.example"), "PULUMI_NPMRC"),
    (lambda r: (r / "Pulumi.dev.yaml").write_text("secretsprovider: gcpkms://x\nconfig:\n  aws:region: us-east-1\n"), "PULUMI_SECRETS_PROVIDER"),
    (lambda r: (r / "Pulumi.dev.yaml").write_text("secretsprovider: passphrase\nconfig:\n  aws:endpoints: []\n"), "PULUMI_STACK_CONFIG"),
])
def test_compatibility_issues_have_fix_hints(adapter, tmp_path, mutate, rule):
    blocked, report = _blocked(adapter, _tree(tmp_path, mutate))
    advisory = rule in {"PULUMI_LOCKFILE_PRESENT", "PULUMI_NPMRC", "PULUMI_STACK_CONFIG"}
    assert (rule in blocked) is not advisory
    assert report.overall_status == ("compatible_with_warnings" if advisory else "blocked")
    assert any(r.rule_id == rule and r.status == ("warn" if advisory else "fail") for r in report.rules)
    assert all(r.fix_hint for r in report.rules)
    assert report.capabilities["drift_scan"] is advisory


def test_lockfile_with_foreign_registry_warns_on_discovery(adapter, tmp_path):
    def mutate(repo):
        lock = json.loads((repo / "package-lock.json").read_text())
        lock["packages"]["node_modules/@pulumi/aws"]["resolved"] = "https://example.com/aws.tgz"
        (repo / "package-lock.json").write_text(json.dumps(lock))

    _, report = _blocked(adapter, _tree(tmp_path, mutate))
    assert any(r.rule_id == "PULUMI_DEPENDENCY_SOURCES" and r.status == "warn" for r in report.rules)


def test_restore_capability_follows_the_flag(adapter, tmp_path, monkeypatch):
    tree = _tree(tmp_path)
    off = adapter.compatibility(bound("."), tree)
    assert not off.capabilities["restore_aws"] and any(r.rule_id == "PULUMI_RESTORE_DISABLED" for r in off.rules)
    monkeypatch.setenv("BALLAST_ENABLE_PULUMI_RESTORE", "true")
    on = adapter.compatibility(bound("."), tree)
    assert on.capabilities["restore_aws"] and on.capabilities["targeted_restore"]
    limitation = next(rule for rule in on.rules if rule.rule_id == "PULUMI_RESTORE_OPERATIONS")
    assert limitation.status == "warn" and "not supported for this engine yet" in limitation.message
    raw = pulumi_binding()
    raw.update(root=".")
    raw["engine_config"]["project_path"] = "."
    raw.pop("apply_role_arn")
    assert not adapter.compatibility(adapter.validate_binding(raw), tree).capabilities["restore_aws"]
    assert adapter.capabilities().restore_aws


def test_detect_prefills_and_stack_placeholder(adapter, tmp_path):
    tree = _tree(tmp_path)
    [unit] = adapter.detect(tree)
    assert unit.suggested_workspace == "dev" and unit.prefill["project_name"] == "app"
    assert unit.prefill["resource_types"] == ["aws:ec2/securityGroup:SecurityGroup", "aws:rds/instance:Instance"]
    bare = _tree(tmp_path, lambda r: (r / "Pulumi.dev.yaml").unlink(), "bare")
    [placeholder] = adapter.detect(bare)
    assert placeholder.suggested_workspace == "default"
    assert any(r.rule_id == "PULUMI_STACK_NAME" for r in adapter.compatibility(placeholder, bare).rules)


# ---------------------------------------------------------------- session policy
def test_plan_policy_is_read_only_and_scoped(adapter):
    unit = bound()
    for phase in ("drift", "preview", "verify"):
        policy = adapter.session_policy(unit, phase)
        allow = [s for s in policy["Statement"] if s["Effect"] == "Allow"]
        text = json.dumps(allow)
        assert "s3:PutObject" not in text and "kms:Encrypt" not in text and "kms:GenerateDataKey" not in text
        state = next(s for s in allow if s["Action"] == "s3:GetObject")
        assert state["Resource"] == ["arn:aws:s3:::acme-pulumi-state/infra/.pulumi/stacks/app/dev.json",
                                     "arn:aws:s3:::acme-pulumi-state/infra/.pulumi/meta.yaml"]
        kms = next(s for s in allow if str(s["Action"]).find("kms") >= 0)
        assert kms["Resource"] == unit.engine_config["kms_key_arn"] and "kms:Decrypt" in kms["Action"]
        reads = next(s for s in allow if s["Resource"] == "*")["Action"]
        assert "rds:DescribeDBInstances" in reads and "secretsmanager:GetSecretValue" not in reads
        deny = next(s for s in policy["Statement"] if s.get("NotResource"))
        assert deny["Action"] == "s3:GetObject"


def test_apply_policy_scopes_tag_writes_to_reviewed_arn_and_values(adapter, env, restore_on):
    import base64

    unit, result = _reviewed(adapter, env)
    artifact = result.artifact
    receipt = json.dumps({
        "engine": artifact.engine, "unit": unit.identity.to_dict(), "artifact_kind": artifact.artifact_kind,
        "expires_at": artifact.expires_at, "metadata": artifact.metadata, "artifact_digest": artifact.artifact_digest,
        "plan_b64": base64.b64encode(env[0].plan).decode(),
    }).encode()
    policy = adapter.apply_session_policy_from_receipt(unit, receipt, pulumi_mod._sha256(receipt))
    text = json.dumps(policy)
    assert "s3:PutObject" in text and "kms:Encrypt" in text and "ec2:*" not in text and "s3:*" not in text
    tagging = next(s for s in policy["Statement"] if s["Action"] == "ec2:CreateTags")
    assert tagging["Resource"] == "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0123456789abcdef0"
    assert tagging["Condition"]["StringEqualsIfExists"] == {"aws:RequestTag/team": "platform"}
    assert len(json.dumps(policy, separators=(",", ":"))) <= inputs.STS_POLICY_LIMIT


def test_oversized_policy_fails_closed(adapter, env, restore_on):
    unit, result = _reviewed(adapter, env)
    operations = result.artifact.metadata["apply_operations"]
    operations[SG]["set_tags"] = {f"tag-{index}": "value" for index in range(50)}
    with pytest.raises(ValueError, match=r"apply session policy is \d+ characters, above the 2048-character packed limit"):
        pulumi_mod._apply_policy(unit, env[0].plan, operations)


def _plan_with(fake, **mutations):
    document = json.loads(fake.plan)
    document["resourcePlans"][SG].update(mutations.pop("sg", {}))
    document["resourcePlans"].update(mutations.pop("extra", {}))
    return json.dumps(document).encode()


@pytest.mark.parametrize("mutation", [
    {"sg": {"steps": ["create"]}},
    {"sg": {"steps": ["delete"]}},
    {"sg": {"steps": ["create-replacement", "replace", "delete-replaced"]}},
    {"sg": {"steps": ["update", "update"]}},
    {"extra": {DB: {"steps": ["update"], "goal": {"type": "aws:rds/instance:Instance", "custom": True,
                                                  "inputDiff": {"updates": {"tags": {"a": "b"}}}}}}},
    {"extra": {"urn:pulumi:dev::app::aws:iam/role:Role::r": {"steps": ["delete"]}}},
    {"extra": {"urn:pulumi:prod::other::aws:ec2/instance:Instance::i": {"steps": ["update"]}}},
    {"sg": {"goal": {"type": "aws:ec2/securityGroup:SecurityGroup", "custom": True,
                     "inputDiff": {"updates": {"ingress": [{"cidrBlocks": ["0.0.0.0/0"]}]}}}}},
    {"sg": {"goal": {"type": "aws:ec2/securityGroup:SecurityGroup", "custom": True, "id": "sg-0aaaaaaaaaaaaaaaa",
                     "inputDiff": {"updates": {"tags": {"team": "platform"}}}}}},
])
def test_apply_policy_rejects_any_plan_operation_without_a_mapping(adapter, env, restore_on, mutation):
    unit, result = _reviewed(adapter, env)
    operations = result.artifact.metadata["apply_operations"]
    with pytest.raises(ValueError, match="Pulumi"):
        pulumi_mod._apply_policy(unit, _plan_with(env[0], **copy.deepcopy(mutation)), operations)


def test_apply_policy_requires_operations_for_every_planned_update(adapter, env, restore_on):
    unit, result = _reviewed(adapter, env)
    with pytest.raises(ValueError, match="Pulumi Restore AWS is not supported for this engine yet"):
        pulumi_mod._apply_policy(unit, env[0].plan, {})
    operations = copy.deepcopy(result.artifact.metadata["apply_operations"])
    operations[DB] = {**operations[SG], "type": "aws:rds/instance:Instance"}
    with pytest.raises(ValueError, match="do not match the saved plan"):
        pulumi_mod._apply_policy(unit, env[0].plan, operations)


def test_apply_policy_ignores_unchanged_resources_and_the_stack_component(adapter, env, restore_on):
    unit, result = _reviewed(adapter, env)
    extra = {DB: {"steps": ["same"]},
             STACK: {"steps": ["update"], "goal": {"type": "pulumi:pulumi:Stack", "custom": False}}}
    policy = pulumi_mod._apply_policy(unit, _plan_with(env[0], extra=extra), result.artifact.metadata["apply_operations"])
    allowed = [s for s in policy["Statement"] if s["Effect"] == "Allow"]
    # Refresh inside ``up`` reads unchanged resources, but only with read actions and never a write.
    assert any("rds:Describe" in json.dumps(s) for s in allowed)
    assert not any("rds:Create" in json.dumps(s) or "rds:Modify" in json.dumps(s) for s in allowed)


def test_apply_policy_is_derived_from_the_receipt_and_rejects_a_tampered_one(adapter, env, restore_on):
    import base64

    unit, result = _reviewed(adapter, env)
    artifact = result.artifact
    document = {
        "engine": artifact.engine, "unit": unit.identity.to_dict(), "artifact_kind": artifact.artifact_kind,
        "expires_at": artifact.expires_at, "metadata": artifact.metadata, "artifact_digest": artifact.artifact_digest,
        "plan_b64": base64.b64encode(env[0].plan).decode(),
    }

    def authorize(doc, digest=None):
        data = json.dumps(doc).encode()
        return adapter.apply_session_policy_from_receipt(unit, data, digest or pulumi_mod._sha256(data))

    authorize(document)
    with pytest.raises(ValueError, match="receipt hash mismatch"):
        authorize(document, "0" * 64)
    with pytest.raises(ValueError, match="changed after review"):
        authorize({**document, "plan_b64": base64.b64encode(env[0].plan + b" ").decode()})
    with pytest.raises(ValueError, match="Malformed"):
        authorize({k: v for k, v in document.items() if k != "metadata"})
    with pytest.raises(ValueError, match="expired"):
        authorize({**document, "expires_at": "2020-01-01T00:00:00+00:00"})


def test_unsupported_update_cannot_produce_a_review(adapter, env, restore_on):
    fake, ctx = env
    with pytest.raises(ValueError, match="Pulumi Restore AWS is not supported for this engine yet"):
        adapter.preview(bound(), RevisionSpec(REV, "restore"), ctx)
    assert not list(ctx.work_dir.glob("pulumi-plan-*"))


def test_apply_policy_requires_reviewed_plan_evidence(adapter):
    with pytest.raises(ValueError, match="reviewed Pulumi"):
        adapter.session_policy(bound(), "apply")


def test_pulumi_readiness_checks_internal_program_network():
    with pytest.raises(ValueError, match="internal Docker network"):
        pulumi_mod.check_egress_readiness({
            "BALLAST_PULUMI_EGRESS_NETWORK": "pulumi-net",
            "BALLAST_PULUMI_EGRESS_PROXY": "http://proxy:3128",
        }, inspect=lambda _: False)
    assert pulumi_mod.check_egress_readiness({"BALLAST_SANDBOX_OFFLINE_ONLY": "true"}) == ("none", "")


def test_pulumi_readiness_requires_a_proxy_and_fails_closed_on_inspection_errors(monkeypatch):
    internal = {"BALLAST_PULUMI_EGRESS_NETWORK": "pulumi-net", "BALLAST_PULUMI_EGRESS_PROXY": "http://proxy:3128"}
    assert get_adapter("pulumi").check_egress_readiness(internal, inspect=lambda _: True) == ("pulumi-net", "http://proxy:3128")
    with pytest.raises(ValueError, match="BALLAST_PULUMI_EGRESS_PROXY"):
        pulumi_mod.check_egress_readiness({"BALLAST_PULUMI_EGRESS_NETWORK": "pulumi-net"}, inspect=lambda _: True)
    with pytest.raises(ValueError, match="BALLAST_PULUMI_EGRESS_NETWORK"):
        pulumi_mod.check_egress_readiness({}, inspect=lambda _: True)

    def broken(_):
        raise FileNotFoundError("docker")

    with pytest.raises(ValueError, match="could not be inspected"):
        pulumi_mod.check_egress_readiness(internal, inspect=broken)
    # Offline mode does not excuse a network that is configured but not internal.
    with pytest.raises(ValueError, match="internal Docker network"):
        pulumi_mod.check_egress_readiness({**internal, "BALLAST_SANDBOX_OFFLINE_ONLY": "true"}, inspect=lambda _: False)

# ----------------------------------------------------------------- sandbox
def test_install_command_has_no_credentials_and_ignores_scripts(tmp_path):
    network, proxy, cache = sandbox.install_settings(
        {"BALLAST_PULUMI_REGISTRY_NETWORK": "ballast-registry", "BALLAST_PULUMI_REGISTRY_PROXY": "https://npm.internal/"},
        inspect=lambda name: name == "ballast-registry")
    command = sandbox.install_command("pulumi@sha256:" + "a" * 64, tmp_path, "/source/app", network, proxy, cache)
    joined = " ".join(command)
    assert "AWS_" not in joined and "PULUMI_ACCESS_TOKEN" not in joined
    assert "--network=ballast-registry" in command and "--ignore-scripts" in command and "--cap-drop=ALL" in command
    assert "--read-only" in command and "--security-opt=no-new-privileges" in command
    assert command[command.index("--entrypoint=/usr/bin/env") + 1:][:2] == ["--workdir", "/source/app"]
    assert "-i" in command and f"--registry={proxy}" in command
    assert not any(part.startswith("-e") for part in command)


def test_install_requires_an_internal_network_or_offline_mode():
    env = {"BALLAST_PULUMI_REGISTRY_NETWORK": "bridge", "BALLAST_PULUMI_REGISTRY_PROXY": "https://npm.internal"}
    with pytest.raises(ValueError, match="internal Docker network"):
        sandbox.install_settings(env, inspect=lambda _: False)
    with pytest.raises(ValueError, match="BALLAST_PULUMI_REGISTRY_PROXY"):
        sandbox.install_settings({**env, "BALLAST_PULUMI_REGISTRY_PROXY": "ftp://x"}, inspect=lambda _: True)
    network, _, cache = sandbox.install_settings({"BALLAST_SANDBOX_OFFLINE_ONLY": "true"})
    assert network == "none" and cache[-1] == "--offline"


def test_program_command_isolation(tmp_path):
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    command = sandbox.pulumi_command(
        "pulumi@sha256:" + "a" * 64, tmp_path, "/source/app", "ballast-egress", "http://proxy:3128", plugins,
        ["preview", "--stack", "dev"],
        env={"PULUMI_BACKEND_URL": "s3://acme-pulumi-state/infra", "AWS_REGION": "us-east-1"}, pass_aws=True,
        secret_names=("PULUMI_CONFIG_PASSPHRASE",), out_dir=tmp_path, out_writable=False,
        allowlist=["*.us-east-1.amazonaws.com"])
    joined = " ".join(command)
    assert "--network=ballast-egress" in command and "HTTPS_PROXY=http://proxy:3128" in command
    assert any(c.startswith("type=bind") and c.endswith("dst=/source,readonly") for c in command)
    assert any(c.endswith("dst=/out,readonly") for c in command)
    assert "--entrypoint=/bin/sh" in command
    assert "/tmp/work/app" in command
    assert any('cp -a /source/. /tmp/work/' in c and 'exec pulumi "$@"' in c for c in command)
    assert any(c.startswith("/tmp/pulumi-home:rw,nosuid,nodev") for c in command)
    assert any(c.endswith("dst=/tmp/pulumi-home/plugins,readonly") for c in command)
    assert "--cap-drop=ALL" in command and "--read-only" in command and "AWS_EC2_METADATA_DISABLED=true" in command
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "PULUMI_CONFIG_PASSPHRASE"):
        assert name in command and f"{name}=" not in joined
    assert "PULUMI_ACCESS_TOKEN" not in joined and "--run-program" not in joined
    with pytest.raises(ValueError):
        sandbox.pulumi_command("i@sha256:" + "a" * 64, tmp_path, "/source", "n", "http://p", plugins, ["version"],
                               env={"AWS_PROFILE": "x"}, pass_aws=False)


def test_egress_network_must_be_internal_and_image_pinned(monkeypatch):
    env = {"BALLAST_PULUMI_EGRESS_NETWORK": "egress", "BALLAST_PULUMI_EGRESS_PROXY": "http://proxy:3128"}
    with pytest.raises(ValueError, match="internal Docker network"):
        sandbox.egress_settings(env, inspect=lambda _: False)
    assert sandbox.egress_settings(env, inspect=lambda _: True) == ("egress", "http://proxy:3128")
    with pytest.raises(ValueError, match="BALLAST_PULUMI_IMAGE"):
        sandbox.image({"BALLAST_PULUMI_IMAGE": "pulumi:latest"})
    with pytest.raises(ValueError, match="BALLAST_PULUMI_PLUGIN_DIR"):
        sandbox.plugin_dir({})


def test_docker_runner_passes_credentials_by_name_only(adapter, env, tmp_path, monkeypatch):
    fake, ctx = env
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    ctx.metadata.pop("pulumi_runner")
    ctx.metadata["secret_env"] = {}
    monkeypatch.setenv("BALLAST_PULUMI_IMAGE", "pulumi@sha256:" + "a" * 64)
    monkeypatch.setenv("BALLAST_PULUMI_PLUGIN_DIR", str(plugins))
    monkeypatch.setenv("BALLAST_PULUMI_EGRESS_NETWORK", "egress")
    monkeypatch.setenv("BALLAST_PULUMI_EGRESS_PROXY", "http://proxy:3128")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIACANARY")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secretcanary")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_canary")
    monkeypatch.setattr(sandbox, "network_is_internal", lambda name: True)
    monkeypatch.setattr(sandbox, "egress_settings", lambda *a, **k: ("egress", "http://proxy:3128"))
    seen = {}

    def run(command, *, timeout, env=None):
        seen.update(command=list(command), env=env)
        return SimpleNamespace(returncode=0, stdout=b"v3.150.0", stderr=b"")

    monkeypatch.setattr(sandbox, "run", run)
    adapter._docker_runner(["preview", "--stack", "dev"], unit=bound(), ctx=ctx, program=True, aws=True,
                           plan_dir=None, writable=False, baseline=False)
    argv = " ".join(seen["command"])
    assert "AKIACANARY" not in argv and "secretcanary" not in argv and "ghp_canary" not in argv
    assert seen["env"]["AWS_ACCESS_KEY_ID"] == "AKIACANARY" and "GITHUB_TOKEN" not in seen["env"]
    assert "PULUMI_EXPERIMENTAL=true" in seen["command"] and "PULUMI_BACKEND_URL=s3://acme-pulumi-state/infra?region=us-east-1" in seen["command"]
    adapter._docker_runner(["version"], unit=bound(), ctx=ctx, program=False, aws=False, plan_dir=None,
                           writable=False, baseline=False)
    assert "AWS_ACCESS_KEY_ID" not in seen["command"] and "AWS_ACCESS_KEY_ID" not in seen["env"]


# ------------------------------------------------------------------- prepare
def _git_repo(tmp_path, name="work"):
    repo = tmp_path / name
    shutil.copytree(FIX, repo / "stacks/app")
    for cmd in (["init", "-q"], ["add", "."]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True)
    return repo


def _prep_unit():
    return bound()


def test_prepare_for_drift_copies_only_project_files_and_never_installs(adapter, tmp_path, monkeypatch):
    repo = _git_repo(tmp_path)
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: pytest.fail("drift preparation must not execute containers"))
    ctx = ExecutionContext(repo, tmp_path, tmp_path / "out", False)
    unit = bound("stacks/app")
    prep = adapter.prepare(unit, RevisionSpec(REV, "update"), ctx)
    files = {p.relative_to(prep["projection"]).as_posix() for p in Path(prep["projection"]).rglob("*") if p.is_file()}
    assert files == {"pulumi-input.json", "source/stacks/app/Pulumi.yaml", "source/stacks/app/Pulumi.dev.yaml"}
    assert prep["executes_program"] is False


def test_prepare_for_preview_installs_without_credentials(adapter, tmp_path, monkeypatch):
    repo = _git_repo(tmp_path)
    for name in pulumi_mod._ENV_CREDENTIALS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BALLAST_PULUMI_IMAGE", "pulumi@sha256:" + "a" * 64)
    monkeypatch.setenv("BALLAST_PULUMI_REGISTRY_NETWORK", "ballast-registry")
    monkeypatch.setenv("BALLAST_PULUMI_REGISTRY_PROXY", "https://npm.internal")
    monkeypatch.setattr(sandbox, "network_is_internal", lambda _: True)
    commands = []
    ctx = ExecutionContext(repo, tmp_path, tmp_path / "out", False, metadata={
        "execute_program": True, "pulumi_install_runner": lambda c, timeout: commands.append(c) or SimpleNamespace(returncode=0)})
    prep = adapter.prepare(bound(), RevisionSpec(REV, "update"), ctx)
    [command] = commands
    assert "AWS_" not in " ".join(command) and "--ignore-scripts" in command and "--network=ballast-registry" in command
    lock = json.loads((Path(prep["projection"]) / "source/stacks/app/package-lock.json").read_text())
    assert all(e["resolved"].startswith("https://npm.internal/") for p, e in lock["packages"].items() if p)
    assert (Path(prep["projection"]) / "source/stacks/app/index.ts").is_file()


@pytest.mark.parametrize("name", ["AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN", "PULUMI_ACCESS_TOKEN"])
def test_install_refuses_when_credentials_are_present(adapter, tmp_path, monkeypatch, name):
    repo = _git_repo(tmp_path)
    monkeypatch.setenv(name, "canary")
    monkeypatch.setenv("BALLAST_SANDBOX_OFFLINE_ONLY", "true")
    monkeypatch.setenv("BALLAST_PULUMI_IMAGE", "pulumi@sha256:" + "a" * 64)
    ctx = ExecutionContext(repo, tmp_path, tmp_path / "out", False, metadata={
        "execute_program": True, "pulumi_install_runner": lambda *a, **k: pytest.fail("must not install")})
    with pytest.raises(ValueError, match="credentials are present"):
        adapter.prepare(bound(), RevisionSpec(REV, "update"), ctx)


@pytest.mark.parametrize(("mutate", "match"), [
    (lambda r: (r / "stacks/app/Pulumi.yaml").write_text("name: other\nruntime: nodejs\n"), "project name"),
    (lambda r: (r / "stacks/app/Pulumi.dev.yaml").unlink(), "Pulumi.dev.yaml is missing"),
])
def test_prepare_rejects_unsafe_inputs(adapter, tmp_path, mutate, match):
    repo = _git_repo(tmp_path)
    mutate(repo)
    subprocess.run(["git", "-C", str(repo), "add", "-A", "-f"], check=True)
    ctx = ExecutionContext(repo, tmp_path, tmp_path / "out", False)
    with pytest.raises(ValueError, match=f"(?i){match}"):
        adapter.prepare(bound(), RevisionSpec(REV, "update"), ctx)


# ------------------------------------------------------------ restore workflow
@pytest.fixture
def restore_on(monkeypatch):
    monkeypatch.setenv("BALLAST_ENABLE_PULUMI_RESTORE", "true")


def replace_ctx(ctx, **metadata):
    from dataclasses import replace

    return replace(ctx, metadata={**ctx.metadata, **metadata})


def _reviewed(adapter, env, targets=()):
    fake, ctx = env
    fake.tag_restore()
    unit = bound()
    result = adapter.preview(unit, RevisionSpec(REV, "restore", tuple(targets)), ctx)
    return unit, result


def test_restore_is_disabled_by_default(adapter, env):
    fake, ctx = env
    with pytest.raises(ValueError, match="BALLAST_ENABLE_PULUMI_RESTORE=true"):
        adapter.preview(bound(), RevisionSpec(REV, "restore"), ctx)
    assert not fake.calls
    with pytest.raises(ValueError, match="disabled"):
        adapter.apply_reviewed(bound(), SimpleNamespace(), ctx)
    assert "up" not in fake.verbs


def test_update_preview_runs_program_with_baseline_and_no_plan(adapter, env):
    fake, ctx = env
    ctx.metadata["baseline_projection"] = ctx.metadata["projection"]
    result = adapter.preview(bound(), RevisionSpec(REV, "update", baseline_commit_sha="b" * 40), ctx)
    previews = [c for c in fake.calls if c.args[0] == "preview"]
    assert len(previews) == 2 and all(c.program and "--save-plan" not in c.args and "--diff" in c.args for c in previews)
    assert result.artifact is None and result.baseline_changeset is not None and result.changeset.mode == "preview"


def test_full_restore_flow(adapter, env, restore_on):
    fake, ctx = env
    unit, result = _reviewed(adapter, env)
    artifact = result.artifact
    assert artifact and artifact.artifact_kind == "pulumi_update_plan_json"
    assert artifact.artifact_digest == pulumi_mod._sha256(fake.plan) and artifact.changeset_signature == result.changeset.signature()
    save = next(c for c in fake.calls if c.args[0] == "preview")
    assert "--save-plan" in save.args and "--refresh" in save.args and save.program
    assert evaluate(result.changeset, mode="restore", allowed=[SG])["decision"] == "allow"
    applied = adapter.apply_reviewed(unit, artifact, ctx)
    assert applied.succeeded and applied.applied_addresses == (SG,)
    up = next(c for c in fake.calls if c.args[0] == "up")
    assert up.args[:3] == ["up", "--plan", "/out/restore.plan.json"] and "--refresh" in up.args and up.program
    assert not up.live_preview  # no standalone checkpoint-writing refresh, only read-only refresh previews
    assert all("--preview-only" in c.args for c in fake.calls if c.args[0] == "refresh")
    previews = [c for c in fake.calls if c.args[0] == "preview" and c.live_preview]
    assert len(previews) == 1 and "--refresh" in previews[0].args and "--save-plan" not in previews[0].args
    assert fake.verbs.index("up") > max(i for i, c in enumerate(fake.calls) if c.live_preview)
    assert not (ctx.out_dir / "pre-apply-checkpoint.json").exists() and not list(ctx.out_dir.glob("*checkpoint*"))
    verified = adapter.verify(unit, (SG, DB), applied.post_state, ctx)
    assert verified.mode == "verify" and not verified.drift_entries and verified.completeness.complete
    assert "--expect-no-changes" in [c for c in fake.calls if "--preview-only" in c.args][-1].args


def test_targeted_restore_passes_validated_targets(adapter, env, restore_on):
    fake, ctx = env
    unit, result = _reviewed(adapter, env, (SG,))
    assert result.changeset.completeness.targeted
    assert ["--target", SG] == next(c for c in fake.calls if c.args[0] == "preview").args[-2:]
    adapter.apply_reviewed(unit, result.artifact, ctx)
    assert all(["--target", SG] == c.args[-2:] for c in fake.calls if c.args[0] in {"up"} or "--yes" in c.args)


@pytest.mark.parametrize("target", ["urn:pulumi:prod::app::aws:ec2/securityGroup:SecurityGroup::web",
                                    "urn:pulumi:dev::other::aws:ec2/securityGroup:SecurityGroup::web", "--yes", SG + ";rm"])
def test_restore_rejects_foreign_or_malformed_targets(adapter, env, restore_on, target):
    with pytest.raises(ValueError, match="Invalid Pulumi target URN"):
        _reviewed(adapter, env, (target,))
    assert not env[0].calls


def test_restore_with_unknown_outputs_has_no_artifact(adapter, env, restore_on):
    fake, ctx = env
    fake.preview_doc["steps"][2]["newState"]["inputs"]["description"] = UNKNOWN_VALUE
    result = adapter.preview(bound(), RevisionSpec(REV, "restore"), ctx)
    assert result.artifact is None and not result.changeset.completeness.applyable
    assert evaluate(result.changeset, mode="restore", allowed=[SG, DB])["decision"] == "block"


def _mutate_plan(fake, ctx, artifact):
    artifact.local_path.write_bytes(artifact.local_path.read_bytes() + b" ")


def _mutate_checkpoint(fake, ctx, artifact):
    fake._touch("2026-12-01T10:30:00.000000000Z")


def _mutate_resource(fake, ctx, artifact):
    fake.state["deployment"]["resources"][2]["outputs"]["description"] = "changed"


def _mutate_preview(fake, ctx, artifact):
    fake.preview_doc["steps"][1]["newState"]["inputs"]["tags"]["team"] = "changed"


def _mutate_refresh(fake, ctx, artifact):
    fake.preview_doc["steps"][0]["newState"]["outputs"]["tags"]["team"] = "other"


def _expire(fake, ctx, artifact):
    object.__setattr__(artifact, "expires_at", "2020-01-01T00:00:00+00:00")


def _wrong_commit(fake, ctx, artifact):
    ctx.metadata["commit_sha"] = "c" * 40


@pytest.mark.parametrize(("mutation", "message"), [
    (_mutate_plan, "saved Pulumi plan changed"),
    (_mutate_checkpoint, "state checkpoint changed"),
    (_mutate_resource, "state checkpoint changed"),
    (_mutate_preview, "no longer matches"),
    (_mutate_refresh, "live Pulumi preview no longer matches"),
    (_expire, "Invalid or expired"),
    (_wrong_commit, "Invalid or expired"),
])
def test_apply_never_runs_up_for_a_mutated_review(adapter, env, restore_on, mutation, message):
    fake, ctx = env
    unit, result = _reviewed(adapter, env)
    mutation(fake, ctx, result.artifact)
    checkpoint = copy.deepcopy(fake.state)
    with pytest.raises(ValueError, match=message):
        adapter.apply_reviewed(unit, result.artifact, ctx)
    assert "up" not in fake.verbs
    assert fake.state == checkpoint  # a refused apply never commits refreshed state


def test_up_failure_is_not_swallowed(adapter, env, restore_on):
    fake, ctx = env
    unit, result = _reviewed(adapter, env)
    checkpoint = copy.deepcopy(fake.state)
    fake.up_exit = 255
    with pytest.raises(RuntimeError, match="failed"):
        adapter.apply_reviewed(unit, result.artifact, ctx)
    assert not any(c.args[0] == "refresh" and "--preview-only" not in c.args for c in fake.calls)
    assert fake.state == checkpoint
    assert not (ctx.out_dir / "pre-apply-checkpoint.json").exists()
    assert not list(ctx.work_dir.glob("pulumi-apply-*"))


def test_failed_update_reports_a_partial_checkpoint_write(adapter, env, restore_on):
    fake, ctx = env
    unit, result = _reviewed(adapter, env)
    fake.up_exit, fake.up_writes_before_failing = 255, True
    with pytest.raises(RuntimeError, match="checkpoint changed before the failure"):
        adapter.apply_reviewed(unit, result.artifact, ctx)
    assert not list(ctx.work_dir.glob("pulumi-apply-*")) and not list(ctx.out_dir.glob("*checkpoint*"))


def test_apply_preflight_runs_under_a_read_only_plan_session(adapter, env, monkeypatch):
    """The apply-session credentials must never reach program code before the saved plan runs."""
    fake, ctx = env
    unit = bound()
    sessions = []
    monkeypatch.setattr(pulumi_mod, "assume_plan_session",
                        lambda target, policy: sessions.append(policy) or {"AWS_ACCESS_KEY_ID": "plan"})
    docker = get_adapter("pulumi")
    monkeypatch.setattr(sandbox, "egress_settings", lambda *a, **k: ("net", "http://proxy:3128"))
    monkeypatch.setattr(sandbox, "pulumi_command", lambda *a, **k: ["docker"])
    seen = []
    monkeypatch.setattr(sandbox, "run", lambda command, timeout, env: seen.append(env) or SimpleNamespace(returncode=0, stdout=b"", stderr=b""))
    monkeypatch.setattr(sandbox, "plugin_dir", lambda: Path("."))
    monkeypatch.setattr(sandbox, "image", lambda: "pulumi@sha256:" + "a" * 64)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "apply")
    live = replace_ctx(ctx, pulumi_live_preview=True)
    live.metadata.pop("pulumi_runner")
    plain = replace_ctx(ctx)
    plain.metadata.pop("pulumi_runner")
    docker._docker_runner(["preview"], unit=unit, ctx=live, program=True, aws=True, plan_dir=None, writable=False, baseline=False)
    docker._docker_runner(["up"], unit=unit, ctx=plain, program=True, aws=True, plan_dir=None, writable=False, baseline=False)
    assert [env["AWS_ACCESS_KEY_ID"] for env in seen] == ["plan", "apply"]
    assert sessions == [None]  # the live preview uses the read-only role without additional scoping


def test_artifact_for_another_unit_or_kind_is_rejected(adapter, env, restore_on):
    from dataclasses import replace

    fake, ctx = env
    unit, result = _reviewed(adapter, env)
    other = bound(stack_name="prod")
    with pytest.raises(ValueError, match="Invalid or expired"):
        adapter.apply_reviewed(other, result.artifact, ctx)
    with pytest.raises(ValueError, match="Invalid or expired"):
        adapter.apply_reviewed(unit, replace(result.artifact, artifact_kind="tfplan_binary"), ctx)


def test_restore_requires_apply_role(adapter, env, restore_on):
    raw = pulumi_binding()
    raw.pop("apply_role_arn")
    with pytest.raises(ValueError, match="apply role"):
        adapter.preview(adapter.validate_binding(raw), RevisionSpec(REV, "restore"), env[1])


# ---------------------------------------------------------------- guards
def test_state_from_another_stack_or_provider_is_rejected(adapter, env):
    fake, ctx = env
    fake.state["deployment"]["resources"][2]["urn"] = SG.replace("dev::app", "dev::other")
    with pytest.raises(ValueError, match="different Pulumi project or stack"):
        adapter.drift(bound(), ctx)
    fake.state = load("state_export.json")
    fake.state["deployment"]["secrets_providers"]["type"] = "passphrase"
    with pytest.raises(ValueError, match="secrets provider"):
        adapter.drift(bound(), ctx)


def test_cli_version_must_match_binding(adapter, env):
    fake, ctx = env
    fake.version = "v3.151.0"
    with pytest.raises(ValueError, match="does not match the bound version"):
        adapter.drift(bound(), ctx)


def test_state_mutation_during_drift_fails_closed(adapter, env):
    fake, ctx = env
    original = fake.__call__

    def mutating(args, **kw):
        result = original(args, **kw)
        if args[0] == "refresh":
            fake._touch("2026-12-01T10:05:00.000000000Z")
        return result

    ctx.metadata["pulumi_runner"] = mutating
    with pytest.raises(ValueError, match="changed during the drift scan"):
        adapter.drift(bound(), ctx)


def test_passphrase_secret_must_be_supplied_by_runner(adapter, env):
    fake, ctx = env
    unit = bound(secrets_provider="passphrase", kms_key_arn=None,
                 passphrase_secret_ref="arn:aws:secretsmanager:us-east-1:123456789012:secret:pass-abcdef")
    with pytest.raises(ValueError, match="did not supply the Pulumi passphrase"):
        adapter.drift(unit, ctx)
    assert not fake.calls
    ctx.metadata["secret_env"] = {"PULUMI_CONFIG_PASSPHRASE": "x"}
    fake.state["deployment"]["secrets_providers"]["type"] = "passphrase"
    assert adapter.drift(unit, ctx).completeness.complete
    ctx.metadata["secret_env"] = {"PULUMI_CONFIG_PASSPHRASE": "super-secret-passphrase"}
    ctx.metadata["pulumi_runner"] = lambda *a, **k: SimpleNamespace(
        returncode=1, stdout=b"", stderr=b"error: bad passphrase super-secret-passphrase in stack",
    )
    with pytest.raises(RuntimeError) as exc:
        adapter.drift(unit, ctx)
    assert "super-secret-passphrase" not in str(exc.value) and "[REDACTED]" in str(exc.value)


def test_verify_reports_remaining_drift_and_missing_resources(adapter, env):
    fake, ctx = env
    unit = bound()
    cs = adapter.verify(unit, (SG, "urn:pulumi:dev::app::aws:s3/bucket:Bucket::gone"), StateSnapshot(REV, unit.identity.state_id), ctx)
    assert {e.address for e in cs.drift_entries} == {SG, DB}
    assert cs.completeness.unchecked_resources == ("urn:pulumi:dev::app::aws:s3/bucket:Bucket::gone",)
    assert evaluate(cs, mode="verify", allowed=[SG])["decision"] == "block"
    with pytest.raises(ValueError, match="different stack"):
        adapter.verify(unit, (SG,), StateSnapshot(REV, "s3://other#organization/app/dev"), ctx)


def test_verify_onboarding_requires_managed_resources(adapter, env):
    fake, ctx = env
    unit = bound()
    snapshot = adapter.verify_onboarding(unit, ctx)
    assert snapshot.lineage == unit.identity.state_id and snapshot.state_digest
    fake.state["deployment"]["resources"] = fake.state["deployment"]["resources"][:2]
    with pytest.raises(ValueError, match="existing managed resources"):
        adapter.verify_onboarding(unit, ctx)


def test_credentials_gate_every_execution_entry_point(adapter, env, tmp_path):
    fake, ctx = env
    ctx.aws_credentials_active = False
    unit = bound()
    for call in (lambda: adapter.drift(unit, ctx), lambda: adapter.preview(unit, RevisionSpec(REV, "update"), ctx),
                 lambda: adapter.verify(unit, (), StateSnapshot(), ctx), lambda: adapter.verify_onboarding(unit, ctx)):
        with pytest.raises(ValueError, match="active AWS credentials"):
            call()
    assert not fake.calls


# --------------------------------------------------- repo checks and consumers
def _commit(repo, message):
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", message], check=True)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def _history(tmp_path, edit, name="pr"):
    repo = _git_repo(tmp_path, name)
    base = _commit(repo, "base")
    edit(repo / "stacks/app")
    head = _commit(repo, "head")
    changed = subprocess.check_output(["git", "-C", str(repo), "diff", "--name-only", base, head], text=True).split()
    return repo, base, head, changed


def _check(adapter, tmp_path, edit, mode="bot", name="pr"):
    repo, base, head, changed = _history(tmp_path, edit, name)
    return adapter.static_security_check(bound("stacks/app"), repo, base, head, changed, mode=mode, protect_adoption=False)


def test_bot_pr_may_edit_program_logic(adapter, tmp_path):
    result = _check(adapter, tmp_path, lambda p: (p / "index.ts").write_text((p / "index.ts").read_text() + "\nexport const n = 1;\n"))
    assert not result.errors


@pytest.mark.parametrize(("edit", "needle"), [
    (lambda p: (p / "index.ts").write_text("new aws.s3.Bucket('b', {}, { ignoreChanges: ['tags'] });\n"), "ignoreChanges"),
    (lambda p: (p / "index.ts").write_text("export const r = { retainOnDelete: true };\n"), "retainOnDelete"),
    (lambda p: (p / "index.ts").write_text("export const k = process.env.AWS_SECRET_ACCESS_KEY;\n"), "environment"),
    (lambda p: (p / "index.ts").write_text("const cp = require('child_process');\n"), "spawns processes"),
    (lambda p: (p / "package-lock.json").write_text((p / "package-lock.json").read_text() + " "), "dependency files"),
    (lambda p: (p / "Pulumi.yaml").write_text("name: app\nruntime: nodejs\nbackend:\n  url: s3://other/x\n"), "dependency files"),
    (lambda p: (p / "Pulumi.dev.yaml").write_text("secretsprovider: passphrase\nconfig:\n  aws:region: us-east-1\n"), "secretsprovider"),
    (lambda p: (p / ".npmrc").write_text("registry=x\n"), "redirect"),
])
def test_bot_pr_tampering_needs_review(adapter, tmp_path, edit, needle):
    result = _check(adapter, tmp_path, edit)
    assert not result.errors
    assert any(needle in notice for notice in result.warnings), result.warnings


def test_human_pr_dependency_edits_and_npmrc_review(adapter, tmp_path):
    result = _check(adapter, tmp_path, lambda p: (p / "package.json").write_text((p / "package.json").read_text() + " "), mode="human")
    assert not result.errors
    result = _check(adapter, tmp_path, lambda p: (p / ".npmrc").write_text("x"), mode="human", name="second")
    assert not result.errors and any("npmrc" in notice for notice in result.warnings)


def test_adoption_is_unsupported(adapter, tmp_path):
    repo, base, head, changed = _history(tmp_path, lambda p: (p / "index.ts").write_text("export const n = 2;\n"))
    result = adapter.static_security_check(bound("stacks/app"), repo, base, head, changed, mode="human", protect_adoption=True)
    assert not result.errors and any("adoption" in e for e in result.warnings)


def test_consumers_follow_static_imports_and_stack_scope(adapter, tmp_path):
    tree = _tree(tmp_path)
    unit = bound(".")
    prod = get_adapter("pulumi").validate_binding({**pulumi_binding(), "root": ".", "engine_config": {
        **pulumi_binding()["engine_config"], "project_path": ".", "stack_name": "prod"}})
    shared = adapter.consumers(tree, "b" * 40, REV, ["shared/tags.ts"], [unit, prod])
    assert {u.identity.workspace for u in shared.affected_registered} == {"dev", "prod"}
    assert shared.shared_path_consumers == {} and not shared.opaque_dependencies
    scoped = adapter.consumers(tree, "b" * 40, REV, ["Pulumi.dev.yaml"], [unit, prod])
    assert [u.identity.workspace for u in scoped.affected_registered] == ["dev"]
    unregistered = adapter.consumers(tree, "b" * 40, REV, ["index.ts"], [])
    assert unregistered.affected_unregistered and unregistered.affected_unregistered[0].path == "."
    violation = adapter.consumers(tree, "b" * 40, REV, [".npmrc"], [unit])
    assert violation.trust_boundary_violations == (".npmrc",)


def test_shared_code_outside_project_and_dynamic_imports(adapter, tmp_path):
    def mutate(repo):
        project = repo / "proj"
        project.mkdir()
        for child in list(repo.iterdir()):
            if child.name not in {"proj", "shared"}:
                shutil.move(str(child), project / child.name)
        (project / "index.ts").write_text('import { tags } from "../shared/tags";\nconst m = require(name);\n')

    tree = _tree(tmp_path, mutate)
    unit = get_adapter("pulumi").validate_binding({**pulumi_binding(), "root": "proj", "engine_config": {
        **pulumi_binding()["engine_config"], "project_path": "proj"}})
    result = adapter.consumers(tree, "b" * 40, REV, ["shared/tags.ts"], [unit])
    assert result.affected_registered == (unit,) and result.shared_path_consumers == {"shared/tags.ts": ("proj",)}
    assert [o.file_path for o in result.opaque_dependencies] == ["proj/index.ts"]


def test_bot_pr_cannot_add_dynamic_provider(adapter, tmp_path):
    result = _check(adapter, tmp_path, lambda p: (p / "index.ts").write_text(
        "new pulumi.dynamic.Resource(provider, 'resource', {});\n"))
    assert any("adds a dynamic provider" in error for error in result.errors)


def test_update_preview_ignores_output_only_refreshed_values():
    old = {"urn": SG, "type": "aws:ec2/securityGroup:SecurityGroup", "id": "sg-1",
           "inputs": {"name": "sg", "tags": {"Environment": "dev"}},
           "outputs": {"name": "sg", "id": "sg-1", "arn": "arn:aws:ec2:r:1:security-group/sg-1", "ownerId": "1",
                       "revokeRulesOnDelete": False, "tags": {"Environment": "manual"}}}
    new = {"urn": SG, "type": "aws:ec2/securityGroup:SecurityGroup", "id": "sg-1",
           "inputs": {"name": "sg", "tags": {"Environment": "dev"}},
           "outputs": {"name": "sg", "tags": {"Environment": "dev"}}}
    step = {"op": "update", "urn": SG, "oldState": old, "newState": new,
            "detailedDiff": {"tags.Environment": {"kind": "update"}}}
    cs = preview_changeset({"steps": [step]}, unit=bound().identity, state=StateSnapshot(), mode="preview")
    paths = {".".join(map(str, d.path_segments)) for d in cs.resource_changes[0].attr_diffs}
    assert paths == {"tags.Environment"} or paths == {"tags"}
