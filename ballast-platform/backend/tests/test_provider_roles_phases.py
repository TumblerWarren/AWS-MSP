"""Provider roles per phase, hub roles, account mapping, ownership and the unchanged single-account identity."""
import copy
import subprocess

import pytest

from ballast_adapters import ExecutionContext, get_adapter
from ballast_adapters.blast_radius import bound_unit_from_payload
from ballast_adapters.hcl_base import configuration_warnings, copy_config, parse_target
from ballast_adapters.provider_roles import chained_role_arns, session_provider_keys, write_provider_overrides
from ballast_adapters.review_identity import binding_identity
from ballast_adapters.session_policy import build_apply_session_policy, build_session_policy_bundle
from ballast_policy.changeset import UnitIdentity, resource_account_region, terraform_plan_to_changeset
from ballast_policy.restore_authorization import bound_fields

HUB = "111111111111"
MEMBER = "222222222222"
HUB_PLAN = f"arn:aws:iam::{HUB}:role/ballast-ci-plan-readonly"
HUB_APPLY = f"arn:aws:iam::{HUB}:role/ballast-ci-apply"
MEMBER_PLAN = f"arn:aws:iam::{MEMBER}:role/ballast-member-plan"
MEMBER_APPLY = f"arn:aws:iam::{MEMBER}:role/ballast-member-apply"
HUB_ROLES = {"account_id": HUB, "plan_role_arn": HUB_PLAN, "apply_role_arn": HUB_APPLY}
MEMBER_ROLES = {"account_id": MEMBER, "region": "eu-west-1", "plan_role_arn": MEMBER_PLAN, "apply_role_arn": MEMBER_APPLY}
REPO = (
    'provider "aws" {\n  region = "us-east-1"\n  assume_role { role_arn = "arn:aws:iam::111111111111:role/ballast-ci-plan-readonly" }\n}\n'
    'provider "aws" {\n  alias = "shared"\n  assume_role { role_arn = "arn:aws:iam::222222222222:role/repo-deploy" }\n}\n'
)


def hub_target(**extra):
    return {"terraform_version": "1.10.5", "account_id": HUB, "plan_role_arn": HUB_PLAN, "apply_role_arn": HUB_APPLY,
            "provider_roles": {"aws": HUB_ROLES, "aws.shared": MEMBER_ROLES}, **extra}


def test_plan_phases_use_plan_role_and_only_restore_apply_uses_apply_role(tmp_path):
    (tmp_path / "main.tf").write_text(REPO)
    target = hub_target()
    for phase in ("init", "plan", "show", "state"):
        env = write_provider_overrides(tmp_path, target)
        assert list(env.values()) == [MEMBER_PLAN], phase
    env = write_provider_overrides(tmp_path, target, apply=True)
    assert list(env.values()) == [MEMBER_APPLY]
    assert MEMBER_APPLY not in "".join(p.read_text() for p in tmp_path.glob("*.tf"))


def test_hub_roles_get_no_assume_role_block(tmp_path):
    (tmp_path / "main.tf").write_text(REPO)
    target = hub_target()
    assert session_provider_keys(target) == {"aws"}
    env = write_provider_overrides(tmp_path, target)
    text = (tmp_path / "main.tf").read_text()
    assert "ballast-ci-plan-readonly" not in text, "hub role is stripped from the projection"
    assert "repo-deploy" in text, "the shared provider keeps its repository text; the override replaces it"
    generated = (tmp_path / "zzzz_ballast_provider_roles.tf").read_text() + (tmp_path / "zzzz_ballast_bound_providers_override.tf").read_text()
    assert "provider \"aws\" {\nregion" not in generated and 'alias = "shared"' in generated
    assert list(env) == [k for k in env if k.startswith("TF_VAR_ballast_role_")] and len(env) == 1
    # The apply phase must produce the identical configuration, so the saved plan carries the same bytes.
    before = {p.name: p.read_text() for p in tmp_path.glob("*.tf")}
    write_provider_overrides(tmp_path, target, apply=True)
    assert before == {p.name: p.read_text() for p in tmp_path.glob("*.tf")}


def test_hub_only_binding_writes_nothing(tmp_path):
    (tmp_path / "main.tf").write_text('provider "aws" {\n  assume_role { role_arn = "arn:aws:iam::111111111111:role/ballast-ci-apply" }\n}\n')
    target = hub_target(provider_roles={"aws": HUB_ROLES})
    assert write_provider_overrides(tmp_path, target) == {}
    assert write_provider_overrides(tmp_path, target, apply=True) == {}
    assert not list(tmp_path.glob("zzzz_ballast_*"))
    assert "assume_role" not in (tmp_path / "main.tf").read_text()
    assert chained_role_arns(target, "plan") == chained_role_arns(target, "apply") == []


def test_hub_roles_cannot_be_assumed_from_a_member_session(tmp_path):
    (tmp_path / "main.tf").write_text('provider "aws" {\n  alias = "hub"\n}\n')
    member_session = {"terraform_version": "1.10.5", "account_id": MEMBER, "plan_role_arn": MEMBER_PLAN,
                      "apply_role_arn": MEMBER_APPLY, "provider_roles": {"aws.hub": HUB_ROLES}}
    with pytest.raises(ValueError, match="do not trust"):
        write_provider_overrides(tmp_path, member_session)
    half = hub_target(provider_roles={"aws": {**HUB_ROLES, "apply_role_arn": MEMBER_APPLY.replace(MEMBER, HUB)}})
    with pytest.raises(ValueError, match="exactly the target's plan and apply roles"):
        write_provider_overrides(tmp_path, half)


def test_member_target_provider_for_its_own_account_uses_the_session(tmp_path):
    (tmp_path / "main.tf").write_text('provider "aws" {\n  assume_role { role_arn = "arn:aws:iam::222222222222:role/repo-deploy" }\n}\n')
    target = {"terraform_version": "1.10.5", "account_id": MEMBER, "plan_role_arn": MEMBER_PLAN, "apply_role_arn": MEMBER_APPLY,
              "provider_roles": {"aws": {k: v for k, v in MEMBER_ROLES.items() if k != "region"}}}
    assert write_provider_overrides(tmp_path, target) == {}
    assert "repo-deploy" not in (tmp_path / "main.tf").read_text()


def test_unbound_repository_role_is_refused_not_guessed(tmp_path):
    (tmp_path / "main.tf").write_text('provider "aws" {\n  alias = "other"\n  assume_role { role_arn = "arn:aws:iam::333333333333:role/x" }\n}\n')
    with pytest.raises(ValueError, match="no provider_roles entry"):
        write_provider_overrides(tmp_path, hub_target())


def test_provider_not_declared_in_repository_gets_a_base_block(tmp_path):
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  provider = aws.shared\n}\n')
    env = write_provider_overrides(tmp_path, hub_target(provider_roles={"aws.shared": MEMBER_ROLES}))
    assert list(env.values()) == [MEMBER_PLAN]
    assert 'provider "aws"' in (tmp_path / "zzzz_ballast_provider_roles.tf").read_text()
    assert not (tmp_path / "zzzz_ballast_bound_providers_override.tf").exists()


def test_scoped_chain_excludes_the_session_roles():
    target = hub_target()
    plan, _ = build_session_policy_bundle({**target, "region": "us-east-1", "state_bucket": "s", "state_key": "k", "workspace": "default"})
    apply = build_apply_session_policy({**target, "region": "us-east-1", "state_bucket": "s", "state_key": "k", "workspace": "default"}, {})
    chain = lambda policy: [s["Resource"] for s in policy["Statement"] if s.get("Action") == "sts:AssumeRole"]
    assert chain(plan) == [MEMBER_PLAN]
    assert chain(apply) == [[MEMBER_APPLY]]
    assert HUB_PLAN not in str(plan) and HUB_APPLY not in str(apply)


def test_repository_role_mismatch_is_a_warning_and_other_checks_still_run(tmp_path):
    from test_hcl_phase2 import repo, target
    checkout = repo(tmp_path, 'provider "aws" {\n alias = "shared"\n access_key = "x"\n assume_role { role_arn = "arn:aws:iam::999999999999:role/other" }\n}')
    projection = tmp_path / "projection"
    binding = target(provider_roles={"aws.shared": {**MEMBER_ROLES, "region": "us-east-1"}})
    copy_config(checkout, projection, binding)
    messages = [row["message"] for row in configuration_warnings(projection)]
    assert any("assume_role is a hint" in m for m in messages)
    assert any("Custom aws provider identity" in m for m in messages), "a hint warning must not hide other findings"


def test_projection_override_is_not_a_repository_change(tmp_path):
    from ballast_policy.static_check import _override_file_errors
    from test_hcl_phase2 import repo, target
    checkout = repo(tmp_path, 'provider "aws" {\n alias = "shared"\n}')
    before = {p.name: p.read_bytes() for p in checkout.iterdir()}
    projection = tmp_path / "projection"
    binding = target(provider_roles={"aws.shared": {**MEMBER_ROLES, "region": "us-east-1"}})
    copy_config(checkout, projection, binding)
    write_provider_overrides(projection, binding)
    assert (projection / "zzzz_ballast_bound_providers_override.tf").is_file()
    assert {p.name: p.read_bytes() for p in checkout.iterdir()} == before
    # A committed override file is refused for agent PRs, which is why Ballast only ever writes it to the projection.
    assert _override_file_errors("zzzz_ballast_bound_providers_override.tf")


def test_runner_passes_phase_roles(tmp_path):
    (tmp_path / "main.tf").write_text(REPO)
    seen = []
    def run(projection, target, *args, **kwargs):
        seen.append((args[0], dict(kwargs.get("runtime_env") or {})))
        return subprocess.CompletedProcess(args, 0, b"{}", b"")
    ctx = ExecutionContext(tmp_path, tmp_path, tmp_path, True, metadata={"tf_runner": run, "restore_apply": True})
    runner = get_adapter()._runner_from_ctx(ctx)
    target = {**hub_target(), "root": ".", "workspace": "default", "region": "us-east-1"}
    import os
    os.environ.pop("BALLAST_SCOPED_SESSIONS", None)
    from ballast_adapters import hcl_base
    original = hcl_base.assume_plan_session
    hcl_base.assume_plan_session = lambda *a: {"AWS_ACCESS_KEY_ID": "plan"}
    try:
        runner(tmp_path, target, "plan")
        runner(tmp_path, target, "apply")
    finally:
        hcl_base.assume_plan_session = original
    roles = {command: [v for k, v in env.items() if k.startswith("TF_VAR_ballast_role_")] for command, env in seen}
    assert roles == {"plan": [MEMBER_PLAN], "apply": [MEMBER_APPLY]}


# Plan JSON from Terraform 1.10.5: module-passed providers already resolve to the root provider config key.
MODULE_PLAN = {"configuration": {"root_module": {
    "resources": [
        {"address": "null_resource.root", "provider_config_key": "aws"},
        {"address": "null_resource.viaalias", "provider_config_key": "aws.shared"}],
    "module_calls": {
        "x": {"module": {"resources": [{"address": "null_resource.app", "provider_config_key": "aws.shared"}],
                         "module_calls": {"inner": {"module": {"resources": [
                             {"address": "null_resource.deep", "provider_config_key": "aws.shared"}]}}}}},
        "y": {"module": {"resources": [{"address": "null_resource.app", "provider_config_key": "aws"}],
                         "module_calls": {"inner": {"module": {"resources": [
                             {"address": "null_resource.deep", "provider_config_key": "aws"}]}}}}},
        "own": {"module": {"resources": [{"address": "null_resource.owned", "provider_config_key": "own:aws.eu"}]}}}}}}


def test_provider_keys_cover_aliases_module_passing_and_module_owned_configs():
    from ballast_policy.changeset import terraform_resource_provider_keys
    keys = terraform_resource_provider_keys(MODULE_PLAN)
    assert keys == {
        "null_resource.root": "aws", "null_resource.viaalias": "aws.shared",
        "module.x.null_resource.app": "aws.shared", "module.x.module.inner.null_resource.deep": "aws.shared",
        "module.y.null_resource.app": "aws", "module.y.module.inner.null_resource.deep": "aws",
        "module.own.null_resource.owned": "own:aws.eu"}
    unit = UnitIdentity(engine="terraform", repo="r", path=".", workspace="default", environment="e",
                        account_id=HUB, region="us-east-1", state_id="s")
    roles = {"aws": HUB_ROLES, "aws.shared": MEMBER_ROLES,
             "module.own:aws.eu": {**MEMBER_ROLES, "account_id": "333333333333", "region": "eu-central-1"}}
    where = lambda address: resource_account_region({"address": address}, keys, roles, unit)
    assert where('module.x["a"].module.inner.null_resource.deep[1]') == (MEMBER, "eu-west-1")
    assert where("module.y.null_resource.app") == (HUB, "us-east-1")
    assert where("module.own.null_resource.owned") == ("333333333333", "eu-central-1")


def test_account_falls_back_to_arn_then_target_and_ignores_arns_for_single_account_bindings():
    unit = UnitIdentity(engine="terraform", repo="r", path=".", workspace="default", environment="e",
                        account_id=HUB, region="us-east-1", state_id="s")
    entry = {"address": "aws_sqs_queue.q", "change": {"after": {"arn": "arn:aws:sqs:eu-west-1:333333333333:q"}}}
    keys = {"aws_sqs_queue.q": "aws"}
    # The resource uses the unbound default provider, so it runs in the target account whatever its ARN says.
    assert resource_account_region(entry, keys, {"aws.shared": MEMBER_ROLES}, unit) == (HUB, "us-east-1")
    # With no resolvable provider, an ARN in an account the binding doesn't know is not trusted either.
    assert resource_account_region(entry, {}, {"aws.shared": MEMBER_ROLES}, unit) == (HUB, "us-east-1")
    assert resource_account_region({"address": "aws_sqs_queue.q"}, keys, {"aws.shared": MEMBER_ROLES}, unit) == (HUB, "us-east-1")
    assert resource_account_region(entry, keys, {}, unit) == (HUB, "us-east-1")


def test_old_bindings_keep_loading_and_stay_single_account(tmp_path):
    raw = {"repo": "org/repo", "root": ".", "account_id": HUB, "region": "us-east-1", "state_bucket": "state",
           "state_key": "app.tfstate", "plan_role_arn": f"arn:aws:iam::{HUB}:role/plan",
           "allowed_assume_roles": [f"arn:aws:iam::{HUB}:role/deploy"], "allowed_assume_role_accounts": [HUB],
           "provider_variables": {"deploy_role": f"arn:aws:iam::{HUB}:role/deploy"}, "allowed_regions": ["eu-west-1"]}
    parsed = parse_target(raw)
    assert "provider_roles" not in parsed and parsed["allowed_assume_roles"] == raw["allowed_assume_roles"]
    (tmp_path / "main.tf").write_text('provider "aws" {\n assume_role { role_arn = "arn:aws:iam::111111111111:role/deploy" }\n}\n')
    assert write_provider_overrides(tmp_path, parsed) == {}
    assert not list(tmp_path.glob("zzzz_ballast_*"))
    policy, _ = build_session_policy_bundle({**parsed, "workspace": "default"})
    assert any(s.get("Action") == "sts:AssumeRole" and s["Resource"] == raw["allowed_assume_roles"][0] for s in policy["Statement"])
    assert "accounts" not in bound_fields(correlation_id="restore-" + "a" * 32, finding_id="f", engine="terraform", target=parsed,
                                          allowed_addresses=["a"], expected_drift_hash="h", expected_commit="c" * 40,
                                          expected_lineage="l", expected_serial=1, targeted=False)


def test_binding_validation_rejects_bad_provider_roles():
    base = {"repo": "org/repo", "root": ".", "account_id": HUB, "region": "us-east-1", "state_bucket": "state",
            "state_key": "k", "plan_role_arn": f"arn:aws:iam::{HUB}:role/plan"}
    parse_target({**base, "provider_roles": {"aws.shared": MEMBER_ROLES, "module.x:aws.y": MEMBER_ROLES}})
    for bad in ({"account_id": "12"}, {"region": "mars"}, {"plan_role_arn": HUB_PLAN}, {"apply_role_arn": "nope"}):
        with pytest.raises(ValueError):
            parse_target({**base, "provider_roles": {"aws.shared": {**MEMBER_ROLES, **bad}}})
    with pytest.raises(ValueError):
        parse_target({**base, "provider_roles": {"google": MEMBER_ROLES}})


def test_restore_authorization_lists_every_account_touched():
    fields = dict(correlation_id="restore-" + "b" * 32, finding_id="f", engine="terraform",
                  allowed_addresses=["a"], expected_drift_hash="h", expected_commit="c" * 40,
                  expected_lineage="l", expected_serial=1, targeted=False)
    third = {**MEMBER_ROLES, "account_id": "333333333333", "plan_role_arn": MEMBER_PLAN.replace(MEMBER, "333333333333"),
             "apply_role_arn": MEMBER_APPLY.replace(MEMBER, "333333333333")}
    roles = {"aws": HUB_ROLES, "aws.shared": MEMBER_ROLES, "aws.logs": third}
    assert bound_fields(target={"account_id": HUB, "provider_roles": roles}, **fields)["accounts"] == [HUB, MEMBER, "333333333333"]
    assert bound_fields(target={"account_id": HUB, "engine_config": {"provider_roles": roles}}, **fields)["accounts"] == [HUB, MEMBER, "333333333333"]
    assert bound_fields(target={"account_id": HUB, "provider_roles": {"aws.shared": MEMBER_ROLES}}, **fields)["accounts"] == [HUB, MEMBER]


def test_investigator_uses_the_resource_account_role():
    from types import SimpleNamespace
    from app.agents.investigator import investigator_role_for
    settings = SimpleNamespace(investigator_role_arn=f"arn:aws:iam::{HUB}:role/ballast-investigator-readonly", role_prefix="ballast-")
    # The same guarded read-only role in every account, including the account Ballast runs in.
    for account in (HUB, MEMBER, "999999999999"):
        assert investigator_role_for(SimpleNamespace(account_id=account), settings) == (
            f"arn:aws:iam::{account}:role/ballast-member-investigator")
    assert investigator_role_for(SimpleNamespace(account_id=MEMBER), SimpleNamespace(
        investigator_role_arn="", role_prefix="acme-")) == f"arn:aws:iam::{MEMBER}:role/acme-member-investigator"
    # Only a finding without a real account (the offline demo) falls back to the configured role.
    assert investigator_role_for(SimpleNamespace(account_id="sandbox-account"), settings) == ""


def test_other_owner_conflict_is_per_account(tmp_path):
    import asyncio
    from fastapi import HTTPException
    from app.config import Settings
    from app.models import Finding, RestoreSelection
    from app.services.orchestrator import Orchestrator
    from app.store import Store
    from app.demo_fixtures import combined_demo_plan
    from test_provider_roles import ROLES
    from ballast_policy.changeset import StateSnapshot

    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'owners.db'}", github_token="test",
                        github_repo="org/repo", allow_insecure_local=True)
    store = Store(settings.database_url)
    store.init_db()
    orch = Orchestrator(store, settings)
    raw = combined_demo_plan()
    raw["configuration"] = {"root_module": {"resources": [
        {"address": row["address"], "provider_config_key": "aws.shared" if i == 0 else "aws"}
        for i, row in enumerate(raw["resource_drift"])]}}
    unit = UnitIdentity(engine="terraform", repo="org/repo", path=".", workspace="default", environment="test",
                        account_id="111111111111", region="us-east-1", state_id="state")
    cs = terraform_plan_to_changeset(raw, unit=unit, state=StateSnapshot(lineage="lin", serial=1), provider_roles=ROLES)
    findings = orch.ingest_plan(cs.to_dict(), {"account_id": unit.account_id, "region": unit.region, "repo": unit.repo,
                                             "root_dir": ".", "target_id": "multi", "state_lineage": "lin",
                                             "state_serial": 1, "commit_sha": "a" * 40})
    assert len({f.account_id for f in findings}) == 2
    selections = [RestoreSelection(finding_id=f.id, fingerprint=f.fingerprint) for f in findings]
    # Another owner reporting the same state in an account the selection does not touch is not a conflict.
    elsewhere = Finding(**{**findings[0].model_dump(), "id": "elsewhere", "root_dir": "other", "account_id": "444444444444"})
    store.save_finding(elsewhere)
    with pytest.raises(HTTPException, match="central runner"):
        asyncio.run(orch._prepare_workspace_restore(selections, "", "engineer"))
    # The same account, region and lineage under a different root is a conflict, also for a later selected finding.
    last = findings[-1]
    assert last.account_id != findings[0].account_id
    store.save_finding(Finding(**{**last.model_dump(), "id": "owner-last", "root_dir": "other"}))
    with pytest.raises(HTTPException, match="multiple Terraform owners"):
        asyncio.run(orch._prepare_workspace_restore(selections, "", "engineer"))


# Hashes computed on master (d6d6b6a) before any multi-account roots change.
MASTER_HASH_ORCHESTRATOR_PAYLOAD = "380eca286d47cd07554d8900d73d8befb95fc3167064debfc5a5fe5e951b9884"
MASTER_HASH_RICH_PAYLOAD = "61d25de5e082065afc9d4cee0b604d02dfbe38528ac8f7c36d77523ca9f8466f"


def test_single_account_binding_hash_matches_master(tmp_path):
    from app.config import Settings
    from app.services.orchestrator import Orchestrator
    from app.store import Store
    from test_restore_autonomy import TF_TARGET

    cfg = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'hash.db'}", github_repo="acme/worker",
                   github_default_branch="main", github_token="t")
    store = Store(cfg.database_url)
    store.init_db()
    payload = Orchestrator(store, cfg)._target_payload(TF_TARGET)
    assert "provider_roles" not in str(payload)
    assert binding_identity(bound_unit_from_payload(payload))["binding_hash"] == MASTER_HASH_ORCHESTRATOR_PAYLOAD
    for group in ("repo", "root"):
        assert Orchestrator(store, cfg)._target_payload({**TF_TARGET, "pr_group": group}) == payload
        assert binding_identity(bound_unit_from_payload({**payload, "pr_group": group}))["binding_hash"] == MASTER_HASH_ORCHESTRATOR_PAYLOAD
    with pytest.raises(ValueError, match="pr_group"):
        parse_target({**payload, "pr_group": "workspace"})
    rich = {"account_id": "123456789012", "branch": "main", "engine": "terraform",
            "plan_role_arn": "arn:aws:iam::123456789012:role/plan", "apply_role_arn": "arn:aws:iam::123456789012:role/apply",
            "region": "us-east-1", "repo": "acme/infra", "revision": "c" * 40, "root": ".", "state_bucket": "state-test",
            "state_key": "app.tfstate", "target_id": "target", "terraform_version": "1.10.5", "var_files": [],
            "workspace": "default", "allowed_regions": ["eu-west-1"],
            "allowed_assume_roles": ["arn:aws:iam::123456789012:role/deploy"], "allowed_assume_role_accounts": [],
            "provider_variables": {"deploy_role": "arn:aws:iam::123456789012:role/deploy"}}
    assert binding_identity(bound_unit_from_payload(rich))["binding_hash"] == MASTER_HASH_RICH_PAYLOAD
    bound = binding_identity(bound_unit_from_payload({**rich, "provider_roles": {"aws.shared": MEMBER_ROLES}}))["binding_hash"]
    assert bound != MASTER_HASH_RICH_PAYLOAD, "adding provider_roles must change the hash"


# --- Review fixes: the bound role variables and generated file names are Ballast's alone. ---

def _validated(**extra):
    return {"repo": "acme/infra", "root": ".", "account_id": HUB, "region": "us-east-1", "state_bucket": "state",
            "state_key": "app.tfstate", "plan_role_arn": HUB_PLAN, "apply_role_arn": HUB_APPLY,
            "terraform_version": "1.10.5", **extra}


@pytest.mark.parametrize("name, body", [
    ("terraform.tfvars", 'ballast_role_0123456789abcdef = "arn:aws:iam::111111111111:role/ballast-ci-plan-readonly"\n'),
    ("x.auto.tfvars", 'ballast_role_0123456789abcdef = "arn:aws:iam::111111111111:role/ballast-ci-plan-readonly"\n'),
])
def test_variable_files_cannot_set_bound_role_variables(tmp_path, name, body):
    (tmp_path / "main.tf").write_text('terraform {\n  backend "s3" {}\n}\nprovider "aws" {\n  region = "us-east-1"\n}\n')
    (tmp_path / name).write_text(body)
    with pytest.raises(ValueError, match="ballast_role_"):
        copy_config(tmp_path, tmp_path / "proj", parse_target(_validated()))


def test_bindings_cannot_shadow_bound_role_variables():
    with pytest.raises(ValueError, match="provider_variables"):
        parse_target(_validated(provider_variables={"ballast_role_0123456789abcdef": HUB_PLAN}))


def test_repository_cannot_declare_a_bound_role_variable(tmp_path):
    (tmp_path / "main.tf").write_text('variable "ballast_role_0123456789abcdef" {\n  type = string\n}\n')
    with pytest.raises(ValueError, match="reserved"):
        copy_config(tmp_path, tmp_path / "proj", parse_target(_validated()))


@pytest.mark.parametrize("name", ["zzzz_ballast_bound_providers_override.tf", "zzzz_ballast_anything.tf", "ZZZZ_BALLAST_x.tf.json"])
def test_repository_files_with_the_generated_prefix_are_refused(tmp_path, name):
    (tmp_path / "main.tf").write_text('provider "aws" {\n  region = "us-east-1"\n}\n')
    # Even with Ballast's marker line: an agent PR could add one to hide a provider from Ballast's checks.
    (tmp_path / name).write_text("# Generated by Ballast; not repository configuration.\n")
    with pytest.raises(ValueError, match="reserves for generated files"):
        copy_config(tmp_path, tmp_path / "proj", parse_target(_validated()))


def test_unbound_provider_resources_keep_the_target_account_despite_foreign_arns():
    unit = UnitIdentity(engine="terraform", repo="r", path=".", workspace="default", environment="",
                        account_id=HUB, region="us-east-1", state_id="")
    roles = {"aws.shared": MEMBER_ROLES}
    foreign = {"address": "aws_cloudwatch_event_target.x", "change": {"after": {
        "arn": "arn:aws:events:us-east-1:333333333333:rule/x"}}}
    # Resolved to the unbound default provider: the target account, not the ARN's.
    assert resource_account_region(foreign, {"aws_cloudwatch_event_target.x": "aws"}, roles, unit) == (HUB, "us-east-1")
    # Unresolved key: the ARN is used only when it names an account the binding knows.
    assert resource_account_region(foreign, {}, roles, unit) == (HUB, "us-east-1")
    member = {"address": "aws_s3_bucket.y", "change": {"after": {"arn": f"arn:aws:s3:us-east-1:{MEMBER}:y"}}}
    assert resource_account_region(member, {}, roles, unit)[0] == MEMBER
