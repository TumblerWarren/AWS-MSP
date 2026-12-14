import copy

import pytest

from app.demo_fixtures import ec2_tag_drift_plan
from ballast_adapters.hcl_base import parse_target
from ballast_adapters.provider_roles import write_provider_overrides
from ballast_policy.changeset import terraform_plan_to_changeset, terraform_resource_provider_keys
from ballast_policy.drift import drift_entries
from ballast_policy import redact_changeset
from ballast_adapters.session_policy import build_session_policy_bundle, build_apply_session_policy
from ballast_policy.restore_authorization import bound_fields


ACCOUNT = "222222222222"
ROLES = {"aws.shared": {"account_id": ACCOUNT, "region": "eu-west-1",
                         "plan_role_arn": f"arn:aws:iam::{ACCOUNT}:role/ballast-member-plan",
                         "apply_role_arn": f"arn:aws:iam::{ACCOUNT}:role/ballast-member-apply"}}


def test_override_uses_ephemeral_role_per_phase(tmp_path):
    (tmp_path / "main.tf").write_text('provider "aws" {\n alias = "shared"\n assume_role { role_arn = "arn:aws:iam::222222222222:role/repo-deploy" }\n}')
    target = {"terraform_version": "1.10.5", "provider_roles": ROLES}
    plan = write_provider_overrides(tmp_path, target)
    files = {name: (tmp_path / name).read_text() for name in ("zzzz_ballast_bound_providers_override.tf", "zzzz_ballast_provider_roles.tf")}
    apply = write_provider_overrides(tmp_path, target, apply=True)
    assert list(plan.values()) == [ROLES["aws.shared"]["plan_role_arn"]]
    assert list(apply.values()) == [ROLES["aws.shared"]["apply_role_arn"]]
    # The saved plan is the same bytes for both phases: only the TF_VAR value differs.
    assert files == {name: (tmp_path / name).read_text() for name in files}
    # Terraform only accepts an override block next to a base block, so variables live in a normal file.
    assert "ephemeral = true" in files["zzzz_ballast_provider_roles.tf"]
    assert "variable" not in files["zzzz_ballast_bound_providers_override.tf"]
    assert "assume_role" in files["zzzz_ballast_bound_providers_override.tf"]
    assert all("repo-deploy" not in text and ROLES["aws.shared"]["plan_role_arn"] not in text for text in files.values())


def test_repository_deploy_role_is_only_a_warning(tmp_path):
    from test_hcl_phase2 import repo, target
    from ballast_adapters.hcl_base import copy_config, configuration_warnings
    checkout = repo(tmp_path, 'provider "aws" {\n alias = "shared"\n assume_role { role_arn = var.repo_deploy_role }\n}')
    projection = tmp_path / "projection"
    binding = target(provider_roles=ROLES)
    copy_config(checkout, projection, binding)
    assert any("hint" in row["message"] for row in configuration_warnings(projection))
    env = write_provider_overrides(projection, binding)
    assert list(env.values()) == [ROLES["aws.shared"]["plan_role_arn"]]


def test_override_collision_and_single_account(tmp_path):
    assert write_provider_overrides(tmp_path, {}) == {}
    path = tmp_path / "zzzz_ballast_bound_providers_override.tf"
    path.write_text("# repository owned")
    with pytest.raises(ValueError, match="collides"):
        write_provider_overrides(tmp_path, {"terraform_version": "1.10.5", "provider_roles": ROLES})


def test_hub_provider_uses_active_runner_session(tmp_path):
    role = ROLES["aws.shared"]
    source = tmp_path / "main.tf"
    source.write_text('provider "aws" {\n alias = "shared"\n assume_role { role_arn = "repo-deploy" }\n}')
    target = {"terraform_version": "1.10.5", "provider_roles": ROLES,
              "plan_role_arn": role["plan_role_arn"], "apply_role_arn": role["apply_role_arn"]}
    assert write_provider_overrides(tmp_path, target) == {}
    assert "assume_role" not in source.read_text()
    assert write_provider_overrides(tmp_path, target, apply=True) == {}


def test_child_owned_credentials_reported(tmp_path):
    child = tmp_path / "child"
    child.mkdir()
    (child / "main.tf").write_text('provider "aws" { assume_role { role_arn = "anything" } }')
    with pytest.raises(ValueError, match="Child module owns"):
        write_provider_overrides(tmp_path, {"terraform_version": "1.10.5", "provider_roles": ROLES})


def test_provider_keys_module_passing_and_instances():
    plan = {"configuration": {"root_module": {"resources": [
        {"address": "aws_instance.root", "provider_config_key": "aws"}], "module_calls": {
        "x": {"providers": {"aws": "aws.shared"}, "module": {"resources": [
            {"address": "aws_instance.app", "provider_config_key": "aws"}], "module_calls": {
                "nested": {"module": {"resources": [{"address": "aws_instance.deep", "provider_config_key": "aws.shared"}]}}
            }}}}}}}
    assert terraform_resource_provider_keys(plan) == {
        "aws_instance.root": "aws", "module.x.aws_instance.app": "aws.shared",
        "module.x.module.nested.aws_instance.deep": "aws.shared"}


def test_finding_provider_account_then_arn():
    raw = copy.deepcopy(ec2_tag_drift_plan())
    address = raw["resource_drift"][0]["address"]
    raw["resource_drift"][0]["change"]["before"]["arn"] = "arn:aws:ec2:us-west-2:333333333333:instance/i-123"
    raw["configuration"] = {"root_module": {"resources": [{"address": address, "provider_config_key": "aws.shared"}]}}
    cs = terraform_plan_to_changeset(raw, provider_roles=ROLES)
    assert cs.drift_entries[0].account_id == ACCOUNT
    assert cs.drift_entries[0].region == "eu-west-1"
    assert drift_entries(cs)[0].to_dict()["account_id"] == ACCOUNT
    other = {"aws.other": ROLES["aws.shared"]}
    fallback = terraform_plan_to_changeset(raw, provider_roles=other)
    # aws.shared resolves but isn't bound, so the resource stays in the target account despite its ARN.
    assert fallback.drift_entries[0].account_id == fallback.unit.account_id != "333333333333"
    # A single-account binding keeps the target account, whatever ARNs the resources carry.
    single = terraform_plan_to_changeset(raw)
    assert single.drift_entries[0].account_id == single.unit.account_id != "333333333333"


def test_binding_validates_role_account():
    target = {"repo": "org/repo", "root": ".", "account_id": "111111111111", "region": "us-east-1",
              "state_bucket": "test-state", "state_key": "tfstate", "plan_role_arn": "arn:aws:iam::111111111111:role/plan",
              "provider_roles": copy.deepcopy(ROLES)}
    assert parse_target(target)["provider_roles"] == ROLES
    target["provider_roles"]["aws.shared"]["account_id"] = "333333333333"
    with pytest.raises(ValueError, match="Provider role"):
        parse_target(target)


def test_scoped_sessions_chain_only_to_phase_bound_roles():
    target = {"account_id": "111111111111", "region": "us-east-1", "state_bucket": "test-state",
              "state_key": "tfstate", "workspace": "default", "provider_roles": ROLES,
              "allowed_assume_roles": ["arn:aws:iam::222222222222:role/repo-deploy"]}
    plan, _ = build_session_policy_bundle(target)
    apply = build_apply_session_policy(target, {})
    def chain_resources(policy):
        return [s["Resource"] for s in policy["Statement"] if s.get("Action") == "sts:AssumeRole"]
    assert chain_resources(plan) == [ROLES["aws.shared"]["plan_role_arn"]]
    assert chain_resources(apply) == [[ROLES["aws.shared"]["apply_role_arn"]]]


def test_authorization_lists_member_accounts_from_engine_config():
    fields = bound_fields(correlation_id="restore-test", finding_id="id", engine="terraform",
                          target={"account_id": "111111111111", "engine_config": {"provider_roles": ROLES}},
                          allowed_addresses=["aws_instance.app"], expected_drift_hash="hash",
                          expected_commit="commit", expected_lineage="lineage", expected_serial=1, targeted=False)
    assert fields["accounts"] == ["111111111111", ACCOUNT]


def test_ingestion_and_restore_ownership_use_each_resource_account(tmp_path):
    import asyncio
    from fastapi import HTTPException
    from app.config import Settings
    from app.demo_fixtures import combined_demo_plan
    from app.models import RestoreSelection, Finding
    from app.services.orchestrator import Orchestrator
    from app.store import Store

    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'multi.db'}",
                        github_token="test", github_repo="org/repo", allow_insecure_local=True)
    store = Store(settings.database_url)
    store.init_db()
    orch = Orchestrator(store, settings)
    raw = combined_demo_plan()
    resources = [{"address": row["address"], "provider_config_key": "aws.shared" if i == 0 else "aws"}
                 for i, row in enumerate(raw["resource_drift"])]
    raw["configuration"] = {"root_module": {"resources": resources}}
    from ballast_policy.changeset import StateSnapshot, UnitIdentity
    unit = UnitIdentity(engine="terraform", repo="org/repo", path=".", workspace="default", environment="test",
                        account_id="111111111111", region="us-east-1", state_id="state")
    cs = terraform_plan_to_changeset(raw, unit=unit, state=StateSnapshot(lineage="lin", serial=1), provider_roles=ROLES)
    findings = orch.ingest_plan(cs.to_dict(), {"account_id": unit.account_id, "region": unit.region,
                                             "repo": unit.repo, "root_dir": ".", "target_id": "multi", "state_lineage": "lin",
                                             "state_serial": 1, "commit_sha": "a" * 40})
    assert findings[0].account_id == ACCOUNT and findings[0].region == "eu-west-1"
    assert len({f.account_id for f in findings}) == 2
    selections = [RestoreSelection(finding_id=f.id, fingerprint=f.fingerprint) for f in findings]
    with pytest.raises(HTTPException, match="central runner"):
        asyncio.run(orch._prepare_workspace_restore(selections, "", "engineer"))
    conflict = Finding(**{**findings[0].model_dump(), "id": "other-owner", "root_dir": "other"})
    store.save_finding(conflict)
    with pytest.raises(HTTPException, match="multiple Terraform owners"):
        asyncio.run(orch._prepare_workspace_restore(selections, "", "engineer"))


@pytest.mark.parametrize("found,scanned", [(1, 1), ("2026-12-14T10:21:15.178000+00:00", "2026-12-14T13:00:00+00:00")])
def test_typed_multi_account_scan_resolves_adopted_resource(tmp_path, found, scanned):
    from datetime import datetime, timezone
    from dataclasses import replace
    from app.config import Settings
    from app.services.orchestrator import Orchestrator
    from app.store import Store
    from test_restore_autonomy import TF_TARGET, REVIEWED
    from test_central_runner import reviewed_identity
    from ballast_adapters import get_adapter
    from ballast_policy.changeset import StateSnapshot

    cfg = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'scan.db'}",
                   github_repo="acme/worker", github_default_branch="main", github_token="test")
    store = Store(cfg.database_url)
    store.init_db()
    target = {**TF_TARGET, "engine_config": {"provider_roles": ROLES}}
    store.insert_targets([target])
    orch = Orchestrator(store, cfg)
    payload = orch._target_payload(target)
    unit = get_adapter().validate_binding(payload)
    raw = ec2_tag_drift_plan()
    address = raw["resource_drift"][0]["address"]
    raw["configuration"] = {"root_module": {"resources": [{"address": address, "provider_config_key": "aws.shared"}]}}
    cs = redact_changeset(terraform_plan_to_changeset(raw, unit=unit.identity, state=StateSnapshot(lineage="lin", serial=found), provider_roles=ROLES))
    meta = {"provider_roles_bound": True, "target_id": target["id"], "repo": target["repo"], "root_dir": ".",
            "workspace": "default", "account_id": target["account_id"], "region": target["region"],
            "state_lineage": "lin", "state_serial": found, "commit_sha": REVIEWED, "workflow": "central-drift-check",
            "run_id": "17", "ref": "refs/heads/main", "reviewed_identity": reviewed_identity(payload, "lin", found, None)}
    run = {"head_branch": "main", "id": 17, "status": "completed", "conclusion": "success"}
    finding = orch._ingest_workflow_report(cs.to_dict(), meta, target["repo"], run)[0]
    assert finding.account_id == ACCOUNT
    assert orch._verified_target_for(finding)["id"] == target["id"]
    finding.updated_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
    store.save_finding(finding)
    clean = replace(cs, timestamp=datetime.now(timezone.utc).isoformat(), drift_entries=(), resource_changes=tuple(
        replace(row, actions=("no-op",), before=row.after, attr_diffs=()) for row in cs.resource_changes))
    meta = {**meta, "state_serial": scanned, "reviewed_identity": reviewed_identity(payload, "lin", scanned, None)}
    assert orch._ingest_workflow_report(clean.to_dict(), meta, target["repo"], run) == []
    assert store.get_finding(finding.id).status == "resolved"


@pytest.mark.parametrize("scan,expected", [("clean", "resolved"), ("unchecked", "open"), ("still_drifted", "open")])
def test_complete_cloudformation_drift_scan_resolves_in_sync_finding(tmp_path, scan, expected):
    from datetime import datetime, timezone
    from dataclasses import replace
    from app.config import Settings
    from app.services.orchestrator import Orchestrator
    from app.store import Store
    from test_restore_autonomy import TF_TARGET, REVIEWED
    from test_central_runner import reviewed_identity
    from ballast_adapters import get_adapter
    from ballast_policy.changeset import Completeness, StateSnapshot

    cfg = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'cfn.db'}",
                   github_repo="acme/worker", github_default_branch="main", github_token="test")
    store = Store(cfg.database_url)
    store.init_db()
    target = {**TF_TARGET, "engine_config": {"provider_roles": ROLES}}
    store.insert_targets([target])
    orch = Orchestrator(store, cfg)
    payload = orch._target_payload(target)
    unit = get_adapter().validate_binding(payload)
    raw = ec2_tag_drift_plan()
    address = raw["resource_drift"][0]["address"]
    raw["configuration"] = {"root_module": {"resources": [{"address": address, "provider_config_key": "aws.shared"}]}}
    old_serial = "2026-12-14T10:21:15.178000+00:00"
    cs = redact_changeset(terraform_plan_to_changeset(raw, unit=unit.identity, state=StateSnapshot(lineage="lin", serial=old_serial), provider_roles=ROLES))
    meta = {"engine": "cloudformation", "target_id": target["id"], "repo": target["repo"], "root_dir": ".",
            "workspace": "default", "account_id": target["account_id"], "region": target["region"],
            "state_lineage": "lin", "state_serial": old_serial, "commit_sha": REVIEWED, "workflow": "central-drift-check",
            "run_id": "17", "ref": "refs/heads/main", "reviewed_identity": reviewed_identity(payload, "lin", old_serial, None)}
    run = {"head_branch": "main", "id": 17, "status": "completed", "conclusion": "success"}
    finding = orch._ingest_workflow_report(cs.to_dict(), meta, target["repo"], run)[0]
    finding.updated_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
    finding.engine = "cloudformation"
    store.save_finding(finding)
    # A clean CloudFormation drift scan has no entry for an in-sync resource and no no-op rows.
    entries = cs.drift_entries if scan == "still_drifted" else ()
    completeness = Completeness(scan != "unchecked", False, False,
                                unchecked_resources=(address,) if scan == "unchecked" else ())
    clean = replace(cs, unit=replace(cs.unit, engine="cloudformation"), mode="drift", completeness=completeness,
                    timestamp=datetime.now(timezone.utc).isoformat(), drift_entries=entries, resource_changes=())
    new_serial = "2026-12-14T13:30:00+00:00"
    meta = {**meta, "state_serial": new_serial, "reviewed_identity": reviewed_identity(payload, "lin", new_serial, None)}
    orch._ingest_workflow_report(clean.to_dict(), meta, target["repo"], run)
    assert store.get_finding(finding.id).status == expected

