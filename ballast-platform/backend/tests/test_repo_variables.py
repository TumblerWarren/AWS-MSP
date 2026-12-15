"""Ballast sets the repository Actions variables from the approved binding, and never overwrites a different value."""
import itertools
import json
import re

import pytest

from app.config import Settings
from app.services import repo_variables
from app.services.engine_images import IMAGE_RE, IMAGE_VARIABLES, PIN_CUTOFF, PINNED_IMAGES, pinned_image, required_images
from app.services.github_client import GitHubClient, GitHubError
from app.store import Store
from test_onboarding import BINDING, REPO, REVISION, action, console, discover  # noqa: F401  (console is a fixture)

HUB = "111111111111"
MEMBER = "222222222222"
HUB_PLAN = f"arn:aws:iam::{HUB}:role/ballast-ci-plan-readonly"
MEMBER_PLAN = f"arn:aws:iam::{MEMBER}:role/ballast-member-plan"
APPLY = f"arn:aws:iam::{MEMBER}:role/deploy"
HUB_APPLY = f"arn:aws:iam::{HUB}:role/deploy"


class FakeGitHub:
    """In-memory repository variables. It has no secret API at all."""

    def __init__(self, variables=None, fail=None):
        self.repo = REPO
        self.variables = dict(variables or {})
        self.writes = []
        self.deletes = []
        self.fail = fail

    async def get_actions_variable(self, name):
        return self.variables.get(name)

    async def list_actions_variables(self):
        return dict(self.variables)

    async def delete_actions_variable(self, name):
        if self.fail:
            raise GitHubError("no", status_code=self.fail)
        self.deletes.append(name)
        self.variables.pop(name, None)

    async def write_actions_variable(self, name, value, *, exists):
        if self.fail:
            raise GitHubError("no", status_code=self.fail)
        assert exists == (name in self.variables)
        self.writes.append((name, value))
        self.variables[name] = value


def settings(**kwargs):
    return Settings(_env_file=None, github_token="token", hub_account_id=HUB, **kwargs)


_COUNTER = itertools.count()


def make_store(tmp_path, *targets):
    store = Store(f"sqlite:///{tmp_path / f'vars{next(_COUNTER)}.db'}")
    store.init_db()
    store.insert_targets([{"id": f"t{i}", "repo": REPO, "branch": "main", "status": "approved", "engine": "terraform",
                           "revision": REVISION, "root_dir": ".", "environment": f"e{i}", **target}
                          for i, target in enumerate(targets)])
    return store


def single(**extra):
    return {"account_id": HUB, "plan_role_arn": HUB_PLAN, **extra}


def multi(**extra):
    return {"account_id": HUB, "plan_role_arn": HUB_PLAN, "apply_role_arn": HUB_APPLY, "engine_config": {"provider_roles": {
        "aws": {"account_id": HUB, "plan_role_arn": HUB_PLAN, "apply_role_arn": HUB_APPLY},
        "aws.member": {"account_id": MEMBER, "plan_role_arn": MEMBER_PLAN, "apply_role_arn": APPLY}}}, **extra}


async def sync(tmp_path, github, *targets, **kwargs):
    store = make_store(tmp_path, *targets)
    results = await repo_variables.sync_repo_variables(kwargs.pop("cfg", settings()), store, REPO, gh=github)
    return {entry["name"]: entry for entry in results}, store


async def test_single_account_repository_gets_only_the_hub_plan_role(tmp_path):
    github = FakeGitHub()
    results, store = await sync(tmp_path, github, single())
    assert github.variables == {"AWS_CI_PLAN_ROLE_ARN": HUB_PLAN}
    assert results["AWS_CI_PLAN_ROLE_ARN"]["status"] == "set"
    assert "BALLAST_APPROVED_PLAN_ROLES" not in results and "BALLAST_APPROVED_APPLY_ROLES" not in results
    # The result is stored on the target so the checklist can show what Ballast set.
    assert store.get_target("t0")["repo_variables"][0]["value"] == HUB_PLAN


async def test_legacy_variables_migrate_but_customer_apply_roles_and_custom_values_survive(tmp_path, caplog):
    legacy = f"arn:aws:iam::{HUB}:role/msp-ci-plan-readonly"
    customer = f"arn:aws:iam::{HUB}:role/msp-ci-terraform"
    github = FakeGitHub({"AWS_CI_PLAN_ROLE_ARN": legacy, "MSP_APPROVED_PLAN_ROLES": "old",
                         "AWS_ROLE_ARN": customer, "AWS_CI_APPLY_ROLE_ARN": customer, "CUSTOM": "keep"})
    import logging
    with caplog.at_level(logging.INFO):
        results, store = await sync(tmp_path, github, single())
    assert github.variables == {"AWS_CI_PLAN_ROLE_ARN": HUB_PLAN, "AWS_ROLE_ARN": customer,
                                "AWS_CI_APPLY_ROLE_ARN": customer, "CUSTOM": "keep"}
    assert set(github.deletes) == {"MSP_APPROVED_PLAN_ROLES", "AWS_CI_PLAN_ROLE_ARN"}
    assert results["AWS_CI_PLAN_ROLE_ARN"]["legacy_removed"]
    assert store.get_target("t0")["repo_variables_legacy_cleanup"] == [{"name": "MSP_APPROVED_PLAN_ROLES", "status": "removed"}]
    assert "MSP_APPROVED_PLAN_ROLES" in caplog.text and "AWS_CI_PLAN_ROLE_ARN" in caplog.text
    await repo_variables.sync_repo_variables(settings(), store, REPO, gh=github)
    assert len(github.deletes) == 2


@pytest.mark.parametrize("value", [f"arn:aws:iam::{MEMBER}:role/msp-ci-plan-readonly",
                                    f"arn:aws:iam::{HUB}:role/msp-custom-plan", "custom-value"])
async def test_legacy_migration_never_removes_a_nonlegacy_plan_value(tmp_path, value):
    github = FakeGitHub({"AWS_CI_PLAN_ROLE_ARN": value})
    results, _ = await sync(tmp_path, github, single())
    assert results["AWS_CI_PLAN_ROLE_ARN"]["status"] == "conflict"
    assert github.variables["AWS_CI_PLAN_ROLE_ARN"] == value and not github.deletes


async def test_legacy_cleanup_does_not_delete_a_value_changed_after_inventory(tmp_path):
    class Changed(FakeGitHub):
        async def list_actions_variables(self):
            snapshot = dict(self.variables)
            self.variables["MSP_CUSTOM"] = "edited"
            return snapshot
    github = Changed({"MSP_CUSTOM": "before"})
    _, store = await sync(tmp_path, github, single())
    assert github.variables["MSP_CUSTOM"] == "edited" and not github.deletes
    assert store.get_target("t0")["repo_variables_legacy_cleanup"][0]["status"] == "kept"


async def test_legacy_cleanup_failure_is_recorded_and_checklist_requires_retry(tmp_path):
    from app.services.onboarding_checklist import _variables
    github = FakeGitHub({"MSP_OLD": "old"}, fail=403)
    _, store = await sync(tmp_path, github, single())
    target = store.get_target("t0")
    assert target["repo_variables_legacy_cleanup"][0]["status"] == "failed"
    step = _variables([target], [{"name": "AWS_CI_PLAN_ROLE_ARN", "status": "unchanged", "value": HUB_PLAN}])
    assert step["status"] == "failed" and step["retry"]["id"] == "set_variables"
    assert github.variables["MSP_OLD"] == "old"


async def test_checklist_reads_do_not_migrate_legacy_variables(tmp_path):
    github = FakeGitHub({"AWS_CI_PLAN_ROLE_ARN": f"arn:aws:iam::{HUB}:role/msp-ci-plan-readonly", "MSP_OLD": "old"})
    store = make_store(tmp_path, single())
    results = await repo_variables.evaluate_repo_variables(settings(), store, REPO, github)
    assert results[0]["status"] == "conflict" and not github.deletes and not github.writes


async def test_multi_account_roots_get_plan_and_apply_allow_lists_from_the_binding_only(tmp_path):
    github = FakeGitHub()
    await sync(tmp_path, github, multi())
    assert github.variables["AWS_CI_PLAN_ROLE_ARN"] == HUB_PLAN
    assert json.loads(github.variables["BALLAST_APPROVED_PLAN_ROLES"]) == sorted([HUB_PLAN, MEMBER_PLAN])
    # The apply roles are exactly the ones the engineer entered, never derived names.
    assert json.loads(github.variables["BALLAST_APPROVED_APPLY_ROLES"]) == sorted([APPLY, HUB_APPLY])


async def test_no_apply_allow_list_without_an_engineer_apply_role(tmp_path):
    github = FakeGitHub()
    target = multi(apply_role_arn="")
    for role in target["engine_config"]["provider_roles"].values():
        role["apply_role_arn"] = ""
    await sync(tmp_path, github, target)
    assert "BALLAST_APPROVED_APPLY_ROLES" not in github.variables
    assert "BALLAST_APPROVED_PLAN_ROLES" in github.variables


async def test_a_different_existing_value_is_a_conflict_and_is_never_overwritten(tmp_path):
    other = f"arn:aws:iam::{HUB}:role/something-else"
    github = FakeGitHub({"AWS_CI_PLAN_ROLE_ARN": other, "BALLAST_APPROVED_PLAN_ROLES": json.dumps([HUB_PLAN])})
    results, store = await sync(tmp_path, github, multi())
    assert github.writes == [("BALLAST_APPROVED_APPLY_ROLES", github.variables["BALLAST_APPROVED_APPLY_ROLES"])]
    assert github.variables["AWS_CI_PLAN_ROLE_ARN"] == other
    assert results["AWS_CI_PLAN_ROLE_ARN"]["status"] == "conflict"
    assert results["AWS_CI_PLAN_ROLE_ARN"]["existing"] == other and results["AWS_CI_PLAN_ROLE_ARN"]["value"] == HUB_PLAN
    assert results["BALLAST_APPROVED_PLAN_ROLES"]["status"] == "conflict"
    assert "will not overwrite" in results["AWS_CI_PLAN_ROLE_ARN"]["message"]
    # Conflicts survive a retry: the value is still not Ballast's to change.
    again = await repo_variables.sync_repo_variables(settings(), store, REPO, gh=github)
    assert {e["name"]: e["status"] for e in again}["AWS_CI_PLAN_ROLE_ARN"] == "conflict"
    assert ("AWS_CI_PLAN_ROLE_ARN", HUB_PLAN) not in github.writes


async def test_an_equivalent_existing_list_is_left_alone(tmp_path):
    github = FakeGitHub({"AWS_CI_PLAN_ROLE_ARN": HUB_PLAN, "BALLAST_APPROVED_PLAN_ROLES": f"{MEMBER_PLAN}, {HUB_PLAN}",
                         "BALLAST_APPROVED_APPLY_ROLES": json.dumps([HUB_APPLY, APPLY])})
    results, _ = await sync(tmp_path, github, multi())
    assert github.writes == []
    assert {entry["status"] for entry in results.values()} == {"unchanged"}


async def test_an_existing_list_that_already_allows_more_is_kept(tmp_path):
    broad = json.dumps([HUB_PLAN, MEMBER_PLAN, f"arn:aws:iam::{MEMBER}:role/extra"])
    github = FakeGitHub({"BALLAST_APPROVED_PLAN_ROLES": broad})
    results, _ = await sync(tmp_path, github, multi())
    assert github.variables["BALLAST_APPROVED_PLAN_ROLES"] == broad
    assert results["BALLAST_APPROVED_PLAN_ROLES"]["status"] == "kept"


async def test_a_value_ballast_set_itself_can_follow_a_new_binding_but_an_edited_one_cannot(tmp_path):
    github = FakeGitHub()
    store = make_store(tmp_path, multi())
    await repo_variables.sync_repo_variables(settings(), store, REPO, gh=github)
    first = github.variables["BALLAST_APPROVED_PLAN_ROLES"]
    third = f"arn:aws:iam::333333333333:role/ballast-member-plan"
    store.insert_targets([{"id": "t9", "repo": REPO, "branch": "main", "status": "approved", "engine": "terraform",
                           "account_id": "333333333333", "plan_role_arn": third, "environment": "third", "root_dir": "third"}])
    results = {e["name"]: e for e in await repo_variables.sync_repo_variables(settings(), store, REPO, gh=github)}
    assert results["BALLAST_APPROVED_PLAN_ROLES"]["status"] == "updated"
    assert third in json.loads(github.variables["BALLAST_APPROVED_PLAN_ROLES"]) and first != github.variables["BALLAST_APPROVED_PLAN_ROLES"]
    # A person edits the variable afterwards. Ballast no longer owns that value.
    github.variables["BALLAST_APPROVED_PLAN_ROLES"] = json.dumps([HUB_PLAN])
    store.insert_targets([{"id": "t10", "repo": REPO, "branch": "main", "status": "approved", "engine": "terraform",
                           "account_id": "444444444444", "plan_role_arn": "arn:aws:iam::444444444444:role/ballast-member-plan",
                           "environment": "fourth", "root_dir": "fourth"}])
    results = {e["name"]: e for e in await repo_variables.sync_repo_variables(settings(), store, REPO, gh=github)}
    assert results["BALLAST_APPROVED_PLAN_ROLES"]["status"] == "conflict"
    assert github.variables["BALLAST_APPROVED_PLAN_ROLES"] == json.dumps([HUB_PLAN])


async def test_only_variables_are_ever_written():
    # BALLAST_APPROVED_SECRET_PREFIXES holds SSM namespace prefixes (paths), never a secret value.
    assert not any(re.search(r"SECRET|TOKEN|PASSPHRASE|KEY", name) for name in repo_variables.MANAGED_VARIABLES
                   if name != "BALLAST_APPROVED_SECRET_PREFIXES")
    assert not hasattr(GitHubClient, "write_actions_secret")
    github = FakeGitHub()
    wanted = repo_variables.desired_variables(settings(), [multi()])
    assert {item["name"] for item in wanted} <= set(repo_variables.MANAGED_VARIABLES)
    assert github.writes == []


async def test_the_hub_role_comes_from_a_hub_binding_when_the_platform_does_not_know_the_hub(tmp_path):
    github = FakeGitHub()
    cfg = Settings(_env_file=None, github_token="token", hub_account_id="")
    results, _ = await sync(tmp_path, github, single(), cfg=cfg)
    assert github.variables["AWS_CI_PLAN_ROLE_ARN"] == HUB_PLAN
    member_only = {"account_id": MEMBER, "plan_role_arn": MEMBER_PLAN}
    github = FakeGitHub()
    results, _ = await sync(tmp_path, github, member_only, cfg=cfg)
    assert results["AWS_CI_PLAN_ROLE_ARN"]["status"] == "needs_input" and github.variables == {}


async def test_github_errors_are_reported_with_a_reason(tmp_path):
    results, _ = await sync(tmp_path, FakeGitHub(fail=403), single())
    assert results["AWS_CI_PLAN_ROLE_ARN"]["status"] == "failed"
    assert "Variables" in results["AWS_CI_PLAN_ROLE_ARN"]["message"]


async def test_without_live_github_nothing_is_attempted(tmp_path):
    store = make_store(tmp_path, single())
    results = await repo_variables.sync_repo_variables(Settings(_env_file=None, hub_account_id=HUB), store, REPO)
    assert results and {entry["status"] for entry in results} == {"failed"}


async def test_archived_and_candidate_targets_are_ignored(tmp_path):
    store = make_store(tmp_path, single(status="archived"), single(status="needs_input", id="x"))
    assert await repo_variables.sync_repo_variables(settings(), store, REPO, gh=FakeGitHub()) == []


# ---- engine images ---------------------------------------------------------------------------------------------

def target(engine, **config):
    return {"engine": engine, "terraform_version": config.pop("terraform_version", ""), "engine_config": config}


def test_pinned_images_are_digest_pinned_and_older_than_the_cutoff():
    assert set(PINNED_IMAGES) == set(IMAGE_VARIABLES)
    for variable, entries in PINNED_IMAGES.items():
        assert entries, variable
        for key, pin in entries.items():
            assert IMAGE_RE.fullmatch(pin.image), (variable, key)
            assert pin.published is None or pin.published < PIN_CUTOFF, (variable, key)
    for version, pin in PINNED_IMAGES["BALLAST_OPENTOFU_IMAGE"].items():
        # hcl_base only accepts this exact form.
        assert re.fullmatch(r"ghcr\.io/opentofu/opentofu:" + re.escape(version) + r"-minimal@sha256:[0-9a-f]{64}", pin.image)


def test_each_engine_asks_for_its_own_image():
    assert required_images(target("opentofu", terraform_version="1.11.14")) == [("BALLAST_OPENTOFU_IMAGE", "1.11.14")]
    assert required_images(target("cdk")) == [("BALLAST_CDK_NODE20_IMAGE", "*")]
    assert required_images(target("pulumi", pulumi_version="3.277.0")) == [("BALLAST_PULUMI_IMAGE", "3.277.0")]
    assert required_images(target("terraform")) == []
    assert required_images(target("terragrunt", terragrunt_version="1.1.3", underlying_version="1.15.9",
                                  underlying_engine="terraform")) == [("BALLAST_TERRAGRUNT_IMAGE", ("1.1.3", "1.15.9"))]
    assert required_images(target("terragrunt", terragrunt_version="1.1.3", underlying_version="1.11.14",
                                  underlying_engine="opentofu"))[1] == ("BALLAST_OPENTOFU_IMAGE", "1.11.14")


async def test_images_are_set_from_the_pinned_defaults_and_never_invented(tmp_path):
    github = FakeGitHub()
    pinned = PINNED_IMAGES["BALLAST_OPENTOFU_IMAGE"]["1.11.14"].image
    results, _ = await sync(tmp_path, github, single(engine="opentofu", terraform_version="1.11.14"))
    assert github.variables["BALLAST_OPENTOFU_IMAGE"] == pinned and results["BALLAST_OPENTOFU_IMAGE"]["status"] == "set"
    github = FakeGitHub()
    results, _ = await sync(tmp_path, github, single(engine="opentofu", terraform_version="1.2.3"))
    unknown = results["BALLAST_OPENTOFU_IMAGE"]
    assert unknown["status"] == "needs_input" and "1.2.3" in unknown["message"]
    assert "BALLAST_OPENTOFU_IMAGE" not in github.variables


async def test_an_existing_image_variable_is_a_conflict(tmp_path):
    mine = "ghcr.io/opentofu/opentofu:1.11.14-minimal@sha256:" + "a" * 64
    github = FakeGitHub({"BALLAST_OPENTOFU_IMAGE": mine})
    results, _ = await sync(tmp_path, github, single(engine="opentofu", terraform_version="1.11.14"))
    assert results["BALLAST_OPENTOFU_IMAGE"]["status"] == "conflict" and github.variables["BALLAST_OPENTOFU_IMAGE"] == mine


async def test_two_bindings_that_need_different_images_are_not_guessed(tmp_path):
    entries = PINNED_IMAGES["BALLAST_OPENTOFU_IMAGE"]
    assert pinned_image("BALLAST_OPENTOFU_IMAGE", "9.9.9") is None and len(entries) >= 1
    github = FakeGitHub()
    results, _ = await sync(tmp_path, github, single(engine="opentofu", terraform_version="1.11.14"),
                            single(engine="opentofu", terraform_version="1.2.3"))
    assert results["BALLAST_OPENTOFU_IMAGE"]["status"] == "needs_input"


# ---- through the approval endpoint ----------------------------------------------------------------------------

def test_approval_sets_variables_and_shows_what_it_set(console, monkeypatch):  # noqa: F811
    client, store, _ = console
    fake = FakeGitHub()
    monkeypatch.setattr(GitHubClient, "get_actions_variable", lambda self, name: fake.get_actions_variable(name))
    monkeypatch.setattr(GitHubClient, "write_actions_variable", lambda self, name, value, *, exists: fake.write_actions_variable(name, value, exists=exists))
    monkeypatch.setattr(Settings, "hub_account_id", "123456789012", raising=False)
    [candidate] = discover(client)
    result = action(client, candidate, "approve", json={**BINDING, "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-ci-plan-readonly",
                                                        "revision": REVISION})
    assert result.status_code == 200, result.text
    assert fake.variables == {"AWS_CI_PLAN_ROLE_ARN": "arn:aws:iam::123456789012:role/ballast-ci-plan-readonly"}
    shown = result.json()["repo_variables"]
    assert [(e["name"], e["status"]) for e in shown] == [("AWS_CI_PLAN_ROLE_ARN", "set")]


def test_a_failure_while_setting_variables_does_not_block_approval(console, monkeypatch):  # noqa: F811
    client, _, _ = console

    async def boom(self, name):
        raise GitHubError("rate limited", status_code=403)

    monkeypatch.setattr(GitHubClient, "get_actions_variable", boom)
    monkeypatch.setattr(Settings, "hub_account_id", "123456789012", raising=False)
    [candidate] = discover(client)
    result = action(client, candidate, "approve", json={**BINDING, "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-ci-plan-readonly",
                                                        "revision": REVISION})
    assert result.status_code == 200
    assert result.json()["status"] == "approved"
    assert result.json()["repo_variables"][0]["status"] == "failed"


def test_secret_prefix_is_the_repository_namespace_only():
    from app.services.repo_variables import secret_prefixes
    base = {'repo': 'TumblerWarren/R', 'engine_config': {'encryption_passphrase_secret_ref': '/ballast/iac-secrets/tumblerwarren/r/p'}}
    assert secret_prefixes([base]) == {'ssm:/ballast/iac-secrets/tumblerwarren/r/'}
    assert secret_prefixes([{'repo': 'o/r', 'engine_config': {'encryption_passphrase_secret_ref': '/other/x'}}]) == set()
    assert secret_prefixes([{'repo': 'o/r', 'engine_config': {}}]) == set()

