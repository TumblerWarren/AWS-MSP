"""CloudFormation family API flows and fail-closed boundaries, without AWS."""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from ballast_adapters import ExecutionContext, RepoTree, RevisionSpec, get_adapter
from ballast_adapters._cfn_inputs import load_template
from ballast_adapters import cdk
from ballast_policy import evaluate, redact_changeset

from test_adapter_contract import ENGINE_FIXTURES, _valid_binding

REV = "a" * 40
STACK = "arn:aws:cloudformation:us-east-1:123456789012:stack/app/abc-123"
ROLE = "arn:aws:iam::123456789012:role/app-cfn-service"
STAMP = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_cdk_compares_other_apps_when_a_construct_owned_by_one_app_changes():
    adapter = get_adapter("cdk")
    files = {
        "a/cdk.json": '{"app":"node index.js"}',
        "a/shared.js": "module.exports = {};",
        "b/cdk.json": '{"app":"node index.js"}',
        "b/index.js": "require('./wrapper');",
        "b/wrapper.js": "require('../a/shared');",
        "c/cdk.json": '{"app":"node index.js"}',
        "c/index.js": "require('./unresolved');",
    }
    units = []
    for app in ("a", "b"):
        raw = _valid_binding("cdk")
        raw["root"] = raw["engine_config"]["cdk_app_dir"] = app
        units.append(adapter.validate_binding(raw))
    tree = RepoTree("", "", REV, frozenset(files), reader=files.__getitem__)
    result = adapter.consumers(tree, "b" * 40, REV, ["a/shared.js"], units)
    assert {unit.identity.path for unit in result.affected_registered} == {"a", "b"}
    assert {item.unit_path for item in result.opaque_dependencies} == {"a", "b"}
    assert {item.path for item in result.affected_unregistered} == {"c"}


class CloudFormation:
    def __init__(self, template):
        self.template = template
        self.executed = []
        self.deleted = []
        self.created = []
        self.serial = STAMP
        self.status = "UPDATE_COMPLETE"
        self.drift_status = "MODIFIED"
        self.actual = "3"
        self.description_override = {}
        self.pending = False

    def describe_stacks(self, *, StackName):
        assert StackName in {"app", STACK}
        return {"Stacks": [{"StackId": STACK, "StackName": "app", "StackStatus": self.status,
                            "LastUpdatedTime": self.serial, "RoleARN": ROLE}]}

    def get_template(self, **kwargs):
        assert kwargs == {"StackName": STACK, "TemplateStage": "Original"}
        return {"TemplateBody": json.dumps(self.template)}

    def list_stack_resources(self, *, StackName, NextToken=None):
        assert StackName == STACK
        if NextToken:
            assert NextToken == "resources-2"
            return {"StackResourceSummaries": [{
                "LogicalResourceId": "Firewall", "ResourceType": "AWS::EC2::SecurityGroup",
                "PhysicalResourceId": "sg-123", "ResourceStatus": "CREATE_COMPLETE",
            }]}
        return {"NextToken": "resources-2", "StackResourceSummaries": [{
            "LogicalResourceId": "Database", "ResourceType": "AWS::RDS::DBInstance",
            "PhysicalResourceId": "db-test", "ResourceStatus": "CREATE_COMPLETE",
        }]}

    def detect_stack_drift(self, *, StackName):
        assert StackName == STACK
        return {"StackDriftDetectionId": "drift-123"}

    def describe_stack_drift_detection_status(self, *, StackDriftDetectionId):
        assert StackDriftDetectionId == "drift-123"
        drifted = self.drift_status in {"MODIFIED", "DELETED"}
        return {"DetectionStatus": "DETECTION_IN_PROGRESS" if self.pending else "DETECTION_COMPLETE",
                "StackId": STACK, "Timestamp": STAMP, "StackDriftStatus": "DRIFTED" if drifted else "IN_SYNC",
                "DriftedStackResourceCount": int(drifted)}

    def describe_stack_resource_drifts(self, *, StackName, NextToken=None):
        assert StackName == STACK
        if NextToken:
            assert NextToken == "drift-2"
            return {"StackResourceDrifts": [{
                "StackId": STACK, "Timestamp": STAMP, "LogicalResourceId": "Firewall",
                "ResourceType": "AWS::EC2::SecurityGroup", "PhysicalResourceId": "sg-123",
                "StackResourceDriftStatus": "IN_SYNC",
            }]}
        return {"NextToken": "drift-2", "StackResourceDrifts": [{
            "StackId": STACK, "Timestamp": STAMP, "LogicalResourceId": "Database",
            "ResourceType": "AWS::RDS::DBInstance", "PhysicalResourceId": "db-test",
            "StackResourceDriftStatus": self.drift_status,
            "PropertyDifferences": [{
                "PropertyPath": "/BackupRetentionPeriod", "ExpectedValue": "7", "ActualValue": self.actual,
                "DifferenceType": "NOT_EQUAL",
            }],
        }]}

    def create_change_set(self, **kwargs):
        assert kwargs["StackName"] == STACK and kwargs["ChangeSetType"] == "UPDATE"
        assert kwargs["IncludeNestedStacks"] is False
        self.created.append(kwargs)
        return {"Id": STACK.split(":stack/")[0] + ":changeSet/" + kwargs["ChangeSetName"] + "/abc-456"}

    def describe_change_set(self, *, StackName, ChangeSetName, IncludePropertyValues, NextToken=None):
        assert StackName == STACK and IncludePropertyValues is True
        desc = {"Status": "CREATE_COMPLETE", "ExecutionStatus": "AVAILABLE",
                "StackId": STACK, "ChangeSetId": ChangeSetName, "Parameters": []}
        if not NextToken:
            return {**desc, "NextToken": "changes-2", "Changes": []}
        assert NextToken == "changes-2"
        props = {"Action": "Modify", "LogicalResourceId": "Database", "PhysicalResourceId": "db-test",
                 "ResourceType": "AWS::RDS::DBInstance", "Replacement": "False",
                 "BeforeContext": '{"Properties":{"BackupRetentionPeriod":3}}',
                 "AfterContext": '{"Properties":{"BackupRetentionPeriod":7}}',
                 "ResourceDriftStatus": "MODIFIED",
                 "Details": [{"Evaluation": "Static", "Target": {
                     "Attribute": "Properties", "Path": "/Properties/BackupRetentionPeriod",
                     "AttributeChangeType": "Modify", "BeforeValue": "3", "AfterValue": "7",
                     "BeforeValueFrom": "ACTUAL_STATE", "RequiresRecreation": "Never",
                 }}]}
        props.update(self.description_override)
        return {**desc, "Changes": [{"Type": "Resource", "ResourceChange": props}]}

    def delete_change_set(self, **kwargs):
        self.deleted.append(kwargs)

    def execute_change_set(self, **kwargs):
        self.executed.append(kwargs)
        self.drift_status = "IN_SYNC"
        self.serial = self.serial.replace(day=2)


def _bound(engine, *, stack_role=True):
    binding = _valid_binding(engine)
    binding["engine_config"]["stack_arn"] = STACK
    if stack_role:
        binding["engine_config"]["stack_role_arn"] = ROLE
    return get_adapter(engine).validate_binding(binding)


def _prepare(tmp_path, engine, monkeypatch):
    adapter = get_adapter(engine)
    unit = _bound(engine)
    fixture = ENGINE_FIXTURES / engine
    repo = tmp_path / "repo"
    app = repo / "stacks/app"
    app.mkdir(parents=True)
    if engine == "cdk":
        for name in ("cdk.json", "package.json", "package-lock.json"):
            shutil.copyfile(fixture / name, app / name)
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)

        def synth(_image, _source, _cwd, _network, _args, *, output=None, timeout):
            if output:
                for name in ("manifest.json", "App.template.json"):
                    shutil.copyfile(fixture / name, output / name)

        monkeypatch.setattr(cdk, "_sandbox", synth)
        monkeypatch.setenv("BALLAST_CDK_NODE20_IMAGE", "cdk@sha256:" + "a" * 64)
        monkeypatch.setenv("BALLAST_SANDBOX_OFFLINE_ONLY", "true")
    else:
        shutil.copyfile(fixture / "template.yaml", app / "template.yaml")
    ctx = ExecutionContext(repo, tmp_path, tmp_path / "out", False, metadata={"commit_sha": REV})
    adapter.prepare(unit, RevisionSpec(REV, "update"), ctx)
    prepared = json.loads((tmp_path / "ballast-projection/stack-input.json").read_text())
    fake = CloudFormation(prepared["template"])
    ctx.metadata["cloudformation_client"] = fake
    ctx.aws_credentials_active = True
    return adapter, unit, ctx, fake


@pytest.mark.parametrize("engine", ["cloudformation", "sam", "cdk"])
def test_reviewed_restore_flow(engine, tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, engine, monkeypatch)
    assert adapter.verify_onboarding(unit, ctx).lineage == STACK
    scanned = adapter.drift(unit, ctx)
    entry = scanned.drift_entries[0]
    assert scanned.completeness.complete
    assert entry.canonical_type == "AWS::RDS::DBInstance"
    assert entry.changes[0].path_segments == ("BackupRetentionPeriod",)
    assert (entry.changes[0].before, entry.changes[0].after) == (7, 3)
    result = adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
    assert result.artifact is not None
    assert fake.created[0]["DeploymentMode"] == "REVERT_DRIFT"
    if engine == "sam":
        assert json.loads(fake.created[0]["TemplateBody"]) == fake.template
        assert "UsePreviousTemplate" not in fake.created[0]
    else:
        assert fake.created[0]["UsePreviousTemplate"]
    assert evaluate(result.changeset, mode="restore", allowed=["Database"])["decision"] == "allow"
    assert adapter.apply_reviewed(unit, result.artifact, ctx).succeeded
    assert fake.executed[0]["ChangeSetName"] == result.artifact.remote_ref
    verified = adapter.verify(unit, ("Database",), result.artifact.state, ctx)
    assert not verified.drift_entries and verified.completeness.complete


def test_sam_repeated_restore_preserves_deployed_original_transform(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "sam", monkeypatch)
    original = copy.deepcopy(fake.template)
    logical_id = next(iter(original["Resources"]))
    original["Resources"][logical_id]["Metadata"] = {"SamResourceId": logical_id}
    fake.template = original
    execute = fake.execute_change_set

    def execute_and_store_original(**kwargs):
        previous_day = fake.serial.day
        request = fake.created[-1]
        # Model AWS promoting the processed template for UsePreviousTemplate.
        if request.get("UsePreviousTemplate"):
            fake.template.pop("Transform", None)
        else:
            fake.template = json.loads(request["TemplateBody"])
        execute(**kwargs)
        fake.serial = fake.serial.replace(day=previous_day + 1)

    monkeypatch.setattr(fake, "execute_change_set", execute_and_store_original)
    for _ in range(2):
        fake.drift_status = "MODIFIED"
        result = adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
        assert result.artifact is not None
        assert json.loads(fake.created[-1]["TemplateBody"]) == original
        assert adapter.apply_reviewed(unit, result.artifact, ctx).succeeded
        assert fake.template == original

    fake.drift_status = "MODIFIED"
    fake.template["Description"] = "unapproved source change"
    with pytest.raises(ValueError, match="exact deployed"):
        adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)


@pytest.mark.parametrize(("replacement", "more"), [
    ("Conditional", {}), ("True", {}), ("False", {"Action": "Dynamic"}),
    ("False", {"ResourceDriftIgnoredProperties": [{"Path": "/BackupRetentionPeriod"}]}),
    ("False", {"ResourceDriftIgnoredAttributes": [{"Path": "/BackupRetentionPeriod"}]}),
])
def test_unsafe_change_set_is_cleaned_up(tmp_path, monkeypatch, replacement, more):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    fake.description_override = {"Replacement": replacement, **more}
    result = adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
    assert result.artifact is None
    assert len(fake.deleted) == 1
    decision = evaluate(result.changeset, mode="restore", allowed=["Database"])
    assert decision["decision"] == "block"
    if replacement in {"Conditional", "True"}:
        assert result.changeset.resource_changes[0].is_replace


@pytest.mark.parametrize("status", ["NOT_CHECKED", "UNKNOWN", "UNSUPPORTED", "MISSING"])
def test_unchecked_resource_blocks_restore(tmp_path, monkeypatch, status):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    fake.drift_status = status
    if status == "MISSING":
        original = fake.describe_stack_resource_drifts

        def no_database(**kwargs):
            page = original(**kwargs)
            if not kwargs.get("NextToken"):
                page["StackResourceDrifts"].clear()
            return page

        fake.describe_stack_resource_drifts = no_database
    scanned = adapter.drift(unit, ctx)
    assert scanned.completeness.unchecked_resources == ("Database",)
    assert scanned.drift_entries[0].kind == "not_checked"
    with pytest.raises(ValueError, match="full drift coverage"):
        adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
    assert not fake.created


def test_partial_restore_blocks_before_create(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    original = fake.describe_stack_resource_drifts

    def firewall_drift(**kwargs):
        page = original(**kwargs)
        if kwargs.get("NextToken"):
            page["StackResourceDrifts"][0].update(StackResourceDriftStatus="MODIFIED", PropertyDifferences=[
                {"PropertyPath": "/Tags/team~1service~0id", "ExpectedValue": "prod", "ActualValue": "test"},
            ])
        return page

    fake.describe_stack_resource_drifts = firewall_drift
    status = fake.describe_stack_drift_detection_status
    fake.describe_stack_drift_detection_status = lambda **kwargs: {**status(**kwargs), "DriftedStackResourceCount": 2}
    assert adapter.drift(unit, ctx).drift_entries[1].changes[0].path_segments == ("Tags", "team/service~id")
    with pytest.raises(ValueError, match="every drifted resource"):
        adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
    assert not fake.created


@pytest.mark.parametrize(("mutation", "error"), [
    ("description", "description changed"), ("stack status", "state changed"),
    ("last updated", "state changed"), ("live drift", "drift changed"),
])
def test_apply_never_executes_mutated_review(tmp_path, monkeypatch, mutation, error):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    artifact = adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx).artifact
    if mutation == "description":
        fake.description_override["AfterContext"] = '{"Properties":{"BackupRetentionPeriod":14}}'
    elif mutation == "stack status":
        fake.status = "UPDATE_ROLLBACK_COMPLETE"
    elif mutation == "last updated":
        fake.serial = STAMP.replace(day=2)
    else:
        fake.actual = "2"
    with pytest.raises(ValueError, match=error):
        adapter.apply_reviewed(unit, artifact, ctx)
    assert not fake.executed


def test_pr_candidate_and_baseline_use_ephemeral_change_sets(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    base = tmp_path / "baseline"
    shutil.copytree(tmp_path / "ballast-projection", base)
    ctx.metadata["baseline_projection"] = str(base)
    candidate = ctx.work_dir / "ballast-projection/stack-input.json"
    data = json.loads(candidate.read_text())
    data["template"]["Resources"]["Database"]["Properties"]["BackupRetentionPeriod"] = 3
    candidate.write_text(json.dumps(data))
    describe = fake.describe_change_set

    def compare(**kwargs):
        result = describe(**kwargs)
        if kwargs.get("NextToken") and len(fake.created) == 2:
            change = result["Changes"][0]["ResourceChange"]
            change["AfterContext"] = change["BeforeContext"]
            change["Details"][0]["Target"].update(AfterValue="3", AttributeChangeType="SyncWithActual")
        return result

    fake.describe_change_set = compare
    result = adapter.preview(unit, RevisionSpec(REV, "update", baseline_commit_sha="b" * 40), ctx)
    assert result.baseline_changeset.resource_changes[0].is_update
    assert result.changeset.resource_changes[0].is_noop
    assert evaluate(result.changeset, "update", ["Database"],
                    baseline_plan=result.baseline_changeset)["decision"] == "allow"
    assert len(fake.created) == len(fake.deleted) == 2
    assert json.loads(fake.created[-1]["TemplateBody"]) == data["template"]
    assert result.artifact is None


def test_drift_poll_has_deadline(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    fake.pending = True
    ctx.timeout_seconds = 0.01
    with pytest.raises(TimeoutError, match="deadline"):
        adapter.drift(unit, ctx)


@pytest.mark.parametrize("template", [
    "Transform: ThirdPartyMacro\nResources: {}",
    "Resources: {R: {Type: 'AWS::S3::Bucket', Properties: {Value: !Transform {Name: 'AWS::Include'}}}}",
    "Resources: {R: {Type: 'AWS::CloudFormation::Stack'}}",
])
def test_macros_and_unbound_nested_stacks_warn_before_aws(tmp_path, template):
    unit = _bound("cloudformation")
    (tmp_path / "stacks/app").mkdir(parents=True)
    (tmp_path / unit.engine_config["template_path"]).write_text(template)
    ctx = ExecutionContext(tmp_path, tmp_path, tmp_path, False)
    adapter = get_adapter("cloudformation")
    prepared = adapter.prepare(unit, RevisionSpec(REV, "update"), ctx)
    assert any(any(word in msg.lower() for word in ("macro", "transform", "nested")) for msg in prepared["warnings"])
    tree = RepoTree("acme/infra", "main", REV, frozenset({unit.engine_config["template_path"]}), local_dir=tmp_path)
    report = adapter.compatibility(unit, tree)
    assert report.overall_status == "compatible_with_warnings"
    assert report.capabilities["drift_scan"]


def test_cdk_reads_nested_assemblies_with_a_coverage_warning(tmp_path):
    (tmp_path / "child").mkdir()
    (tmp_path / "manifest.json").write_text(json.dumps({
        "artifacts": {"nested": {"type": "cdk:cloud-assembly", "properties": {"directoryName": "child"}}},
    }))
    (tmp_path / "child/manifest.json").write_text(json.dumps({
        "artifacts": {"app": {"type": "aws:cloudformation:stack", "environment": "aws://123456789012/us-east-1",
                              "properties": {"templateFile": "App.template.json"}}},
    }))
    (tmp_path / "child/App.template.json").write_text('{"Resources": {}}')
    warnings = []
    assert cdk._assembly(tmp_path, warnings=warnings) == {"aws://123456789012/us-east-1/app": {"Resources": {}}}
    assert any("nested cloud assembly" in notice for notice in warnings)


def test_safe_intrinsics_and_duplicate_keys():
    parsed = load_template("Resources: {V: {Type: 'AWS::S3::Bucket', Properties: {BucketName: !Ref Name}}}")
    assert parsed["Resources"]["V"]["Properties"]["BucketName"] == {"Ref": "Name"}
    with pytest.raises(ValueError, match="unique"):
        load_template("Resources: {}\nResources: {}")


def test_cdk_sandbox_clears_credentials_and_offlines_synth(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "HOST_CANARY")
    monkeypatch.setenv("GITHUB_TOKEN", "HOST_TOKEN")
    monkeypatch.setenv("BALLAST_SANDBOX_OFFLINE_ONLY", "true")
    commands = []
    monkeypatch.setattr(cdk.subprocess, "run", lambda argv, **kw: commands.append(argv) or SimpleNamespace(returncode=0))
    network, registry, cache = cdk._install_config()
    assert cache[-1] == "--offline"
    cdk._sandbox("cdk@sha256:" + "a" * 64, tmp_path, "/source", network, [
        "npm", "ci", "--ignore-scripts", f"--registry={registry}", "--cache", *cache,
    ], timeout=1)
    cdk._sandbox("cdk@sha256:" + "a" * 64, tmp_path, "/source", "none", [
        "./node_modules/.bin/cdk", "synth", "--no-lookups",
    ], output=tmp_path / "out", timeout=1)
    assert all("--network=none" in command and "-i" in command for command in commands)
    assert all("HOST_CANARY" not in " ".join(command) and "HOST_TOKEN" not in " ".join(command) for command in commands)
    assert "--ignore-scripts" in commands[0]
    assert "--no-lookups" in commands[1]
    assert all("--cap-drop=ALL" in command and "--read-only" in command for command in commands)
    assert all("--pull=never" in command for command in commands)
    assert all(not arg.startswith("AWS_") for command in commands for arg in command)


def test_cdk_rejects_registry_bypass_and_missing_context(tmp_path, monkeypatch):
    lock = json.loads((ENGINE_FIXTURES / "cdk/package-lock.json").read_text())
    lock["packages"]["node_modules/aws-cdk"]["resolved"] = "https://example.com/payload.tgz"
    with pytest.raises(ValueError, match="outside the approved npm"):
        list(cdk._lock_entries(lock))
    (tmp_path / "manifest.json").write_text(json.dumps({"missing": [{"key": "vpc-provider:account=123"}]}))
    with pytest.raises(ValueError, match="missing from cdk.context.json"):
        cdk._assembly(tmp_path)
    monkeypatch.delenv("BALLAST_SANDBOX_OFFLINE_ONLY", raising=False)
    monkeypatch.setenv("BALLAST_CDK_REGISTRY_NETWORK", "bridge")
    monkeypatch.setenv("BALLAST_CDK_REGISTRY_PROXY", "https://mirror.internal")
    monkeypatch.setattr(cdk.subprocess, "check_output", lambda *a, **kw: "false\n")
    with pytest.raises(ValueError, match="internal Docker network"):
        cdk._install_config()


def test_cfn_drift_redacts_sensitive_values(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    original = fake.describe_stack_resource_drifts

    def details(**kwargs):
        page = original(**kwargs)
        if not kwargs.get("NextToken"):
            page["StackResourceDrifts"][0]["PropertyDifferences"] = [{
                "PropertyPath": "/MasterUserPassword", "ExpectedValue": "original-password-canary",
                "ActualValue": "actual-password-canary",
            }]
        return page

    fake.describe_stack_resource_drifts = details
    redacted = redact_changeset(adapter.drift(unit, ctx))
    assert "password-canary" not in json.dumps(redacted.to_dict())
    assert redacted.engine_metadata["sensitive_digests_by_address"]["Database"]


def test_sam_config_prefills_bound_stack(tmp_path):
    fixture = ENGINE_FIXTURES / "sam"
    tree = RepoTree("acme/infra", "main", REV, frozenset({"template.yaml", "samconfig.toml"}), local_dir=fixture)
    unit, = get_adapter("sam").detect(tree)
    assert unit.prefill["stack_name"] == "app" and unit.prefill["region"] == "us-east-1"
    assert unit.prefill["samconfig_path"] == "samconfig.toml"


def test_central_restore_receipt_round_trip(tmp_path, monkeypatch):
    from test_central_runner import central_runner as runner
    from ballast_adapters.review_identity import binding_identity, state_identity

    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    unit = replace(unit, target_id="target", identity=replace(unit.identity, target_id="target"))
    scanned = adapter.drift(unit, ctx)
    monkeypatch.setattr(adapter, "_client", lambda *_: fake)
    monkeypatch.chdir(tmp_path)
    for key, value in {
        "ALLOWED_ADDRESSES": '["Database"]', "EXPECTED_LINEAGE": STACK,
        "EXPECTED_SERIAL": STAMP.isoformat(), "EXPECTED_DRIFT_HASH": scanned.drift_hash(["Database"]),
        "BALLAST_TARGET": json.dumps({"reviewed_identity": {**binding_identity(unit), "state": state_identity(scanned.state)}}),
    }.items():
        monkeypatch.setenv(key, value)
    outputs = {}
    monkeypatch.setattr(runner, "_write_github_outputs", outputs.update)
    runner._cfn_restore_plan(adapter, unit, ctx.repo_dir, tmp_path, REV)
    Path(outputs["plan_path"]).rename(tmp_path / "reviewed.tfplan")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("REVIEWED_SHA", outputs["sha"])
    runner._cfn_restore_apply(adapter, unit, ctx.repo_dir, tmp_path, REV)
    assert len(fake.executed) == 1
    assert json.loads((tmp_path / "out/policy.json").read_text())["decision"] == "allow"


def test_central_workflows_are_valid_steps():
    import yaml

    root = Path(__file__).resolve().parents[3]
    for name in ("ballast-restore.yml", "ballast-drift.yml", "ballast-pr-check.yml", "ballast-verify.yml"):
        document = yaml.safe_load((root / ".github/workflows" / name).read_text())
        for job in document["jobs"].values():
            for step in job["steps"]:
                assert isinstance(step, dict)
                assert ("run" in step) != ("uses" in step)


def test_cfn_service_role_is_separate_from_runner():
    binding = _valid_binding("cloudformation")
    binding["engine_config"]["stack_role_arn"] = binding["plan_role_arn"]
    with pytest.raises(ValueError, match="distinct"):
        get_adapter("cloudformation").validate_binding(binding)


def test_drift_inventory_mismatch_fails_closed(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "cloudformation", monkeypatch)
    describe = fake.describe_stack_resource_drifts

    def extra(**kwargs):
        page = describe(**kwargs)
        if not kwargs.get("NextToken"):
            page["StackResourceDrifts"].append({"LogicalResourceId": "Unlisted"})
        return page

    fake.describe_stack_resource_drifts = extra
    with pytest.raises(RuntimeError, match="inventory"):
        adapter.drift(unit, ctx)


def test_apply_policy_limits_execution_to_bound_stack():
    unit = _bound("cloudformation")
    adapter = get_adapter("cloudformation")
    for phase in ("verify", "drift", "preview", "apply"):
        pol = adapter.session_policy(unit, phase)
        allowed = {
            act
            for stmt in pol["Statement"]
            if stmt["Effect"] == "Allow"
            for act in (stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]])
        }
        assert {"cloudformation:DetectStackDrift", "cloudformation:DetectStackResourceDrift"} <= allowed
    for phase in ("preview", "apply"):
        pol = adapter.session_policy(unit, phase)
        describe_stmts = [
            s for s in pol["Statement"]
            if s["Effect"] == "Allow" and "cloudformation:DescribeChangeSet" in s["Action"]
        ]
        assert len(describe_stmts) == 1
        assert describe_stmts[0]["Resource"] == STACK
        assert "Condition" not in describe_stmts[0]
    policy = adapter.session_policy(unit, "apply")
    execution, = [s for s in policy["Statement"] if s["Effect"] == "Allow" and
                  "cloudformation:ExecuteChangeSet" in s["Action"]]
    assert execution["Resource"] == STACK
    names = execution["Condition"]["StringLike"]["cloudformation:ChangeSetName"]
    assert names == ["ballast-restore-*", STACK.split(":stack/")[0] + ":changeSet/ballast-restore-*/*"]


def test_sam_restore_tolerates_sam_resource_id_metadata(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "sam", monkeypatch)
    for logical_id, resource in fake.template["Resources"].items():
        resource["Metadata"] = {"SamResourceId": logical_id}
    fake.drift_status = "MODIFIED"
    scanned = adapter.drift(unit, ctx)
    assert scanned.engine_metadata["git_template_diverged"] is False
    res = adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
    assert res.artifact is not None

    # Real template divergence (other Metadata keys) still fails closed.
    first_id = next(iter(fake.template["Resources"]))
    fake.template["Resources"][first_id]["Metadata"]["Extra"] = "drift"
    with pytest.raises(ValueError, match="exact deployed CloudFormation template"):
        adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)


def test_sam_inline_code_write_only_ignored_attribute_allows_unchanged_restore(tmp_path, monkeypatch):
    adapter, unit, ctx, fake = _prepare(tmp_path, "sam", monkeypatch)
    describe = fake.describe_change_set

    def with_write_only(**kwargs):
        result = describe(**kwargs)
        if kwargs.get("NextToken"):
            rc = result["Changes"][0]["ResourceChange"]
            rc["BeforeContext"] = '{"Properties":{"BackupRetentionPeriod":3,"Code":{"ZipFile":"def f(): pass"}}}'
            rc["AfterContext"] = '{"Properties":{"BackupRetentionPeriod":7,"Code":{"ZipFile":"def f(): pass"}}}'
            rc["ResourceDriftIgnoredAttributes"] = [{"Path": "/Properties/Code/ZipFile", "Reason": "WRITE_ONLY_PROPERTY"}]
        return result

    fake.describe_change_set = with_write_only
    res = adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
    assert res.artifact is not None
    assert evaluate(res.changeset, mode="restore", allowed=["Database"])["decision"] == "allow"

    # If the write-only property itself differs between before and after, fail closed.
    def with_changed_write_only(**kwargs):
        result = with_write_only(**kwargs)
        if kwargs.get("NextToken"):
            result["Changes"][0]["ResourceChange"]["BeforeContext"] = (
                '{"Properties":{"BackupRetentionPeriod":3,"Code":{"ZipFile":"def changed(): pass"}}}'
            )
        return result

    fake.describe_change_set = with_changed_write_only
    blocked = adapter.preview(unit, RevisionSpec(REV, "restore", ("Database",)), ctx)
    assert blocked.artifact is None
    assert evaluate(blocked.changeset, mode="restore", allowed=["Database"])["decision"] == "block"


def test_cdk_lockfile_allows_nested_bundled_dependencies():
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/aws-cdk-lib": {
                "version": "2.278.0",
                "resolved": "https://registry.npmjs.org/aws-cdk-lib/-/aws-cdk-lib-2.278.0.tgz",
                "integrity": "sha512-" + "A" * 86 + "==",
            },
            "node_modules/aws-cdk-lib/node_modules/jsonschema": {"version": "1.5.0", "inBundle": True},
        },
    }
    entries = list(cdk._lock_entries(lock))
    assert len(entries) == 1 and entries[0][1] == "/aws-cdk-lib/-/aws-cdk-lib-2.278.0.tgz"

    bad = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/orphan": {"inBundle": True}}}
    with pytest.raises(ValueError, match="bundle dependencies"):
        list(cdk._lock_entries(bad))
