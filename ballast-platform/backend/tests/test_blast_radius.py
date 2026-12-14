"""Phase 4: shared-code blast radius across onboarded environments."""

from __future__ import annotations

import subprocess

import pytest

from ballast_adapters.blast_radius import bound_unit_from_payload, key_for_unit, resolve_blast_radius
from ballast_policy.blast_radius import (
    ROLE_COLLATERAL,
    aggregate_markdown,
    aggregate_verdicts,
    build_approval_v2,
    effective_unit_approvals,
    evaluate_consumer,
    max_consumer_units,
    plan_delta,
    plan_digest,
    unit_id,
    validate_unit_approval,
)
from ballast_policy.coverage import adoption_coverage


@pytest.fixture
def repo(tmp_path):
    pytest.importorskip("hcl2")

    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True).strip()

    git("init", "--quiet")
    git("config", "user.name", "CI test")
    git("config", "user.email", "ci@example.invalid")

    def commit(files):
        for path, contents in files.items():
            target = tmp_path / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if contents is None:
                target.unlink()
            else:
                target.write_text(contents, encoding="utf-8")
        git("add", "--all")
        git("commit", "--quiet", "-m", "fixture")
        return git("rev-parse", "HEAD")

    return tmp_path, commit


def backend(key):
    return f'terraform {{\n  backend "s3" {{\n    key = "{key}/terraform.tfstate"\n  }}\n}}\n'


def module(source):
    return f'module "example" {{\n  source = "{source}"\n}}\n'


ROLE = "arn:aws:iam::{account}:role/ballast-plan"


def payload(root, workspace, account, *, region="us-east-1", var_files=(), engine="terraform", key="net/terraform.tfstate"):
    return {
        "engine": engine,
        "repo": "acme/infra",
        "branch": "main",
        "revision": "a" * 40,
        "root": root,
        "workspace": workspace,
        "account_id": account,
        "region": region,
        "state_bucket": f"tfstate-{account}",
        "state_key": key,
        "var_files": list(var_files),
        "plan_role_arn": ROLE.format(account=account),
        "terraform_version": "1.10.5",
        "target_id": f"{root.replace('/', '-')}-{workspace}-{account}",
    }


DEV, STG, PRD = "111111111111", "222222222222", "333333333333"


def shared_repo(commit, *, extra=None):
    files = {
        "roots/net/backend.tf": backend("net"),
        "roots/net/main.tf": module("../../modules/vpc"),
        "roots/app/backend.tf": backend("app"),
        "roots/app/main.tf": module("../../modules/vpc"),
        "modules/vpc/main.tf": 'output "cidr" { value = "10.0.0.0/16" }\n',
    }
    files.update(extra or {})
    return commit(files)


def edit_shared(commit):
    return commit({"modules/vpc/main.tf": 'output "cidr" { value = "10.1.0.0/16" }\n'})


# ---------------------------------------------------------------------------
# consumers(): every onboarded environment, plus unregistered ones
# ---------------------------------------------------------------------------


def test_shared_module_reaches_every_onboarded_workspace_and_account(repo):
    root, commit = repo
    base = shared_repo(commit)
    head = edit_shared(commit)
    payloads = [
        payload("roots/net", "prod", PRD),
        payload("roots/net", "dev", DEV),
        payload("roots/app", "staging", STG),
    ]
    result = resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], payloads)
    assert not result.blocking_reasons()
    assert {(c.unit.identity.path, c.unit.identity.workspace, c.unit.identity.account_id) for c in result.consumers} == {
        ("roots/net", "prod", PRD),
        ("roots/net", "dev", DEV),
        ("roots/app", "staging", STG),
    }
    assert len({c.key for c in result.consumers}) == 3
    assert {c.unit_id for c in result.consumers} == {unit_id(c.key) for c in result.consumers}


def test_caller_edit_reaches_workspaces_of_that_root_only(repo):
    root, commit = repo
    base = shared_repo(commit)
    head = commit({"roots/net/extra.tf": 'output "x" { value = 1 }\n'})
    payloads = [payload("roots/net", "dev", DEV), payload("roots/net", "prod", PRD), payload("roots/app", "dev", DEV)]
    result = resolve_blast_radius(root, base, head, ["roots/net/extra.tf"], payloads)
    assert {c.unit.identity.workspace + c.unit.identity.account_id for c in result.consumers} == {"dev" + DEV, "prod" + PRD}
    assert {c.unit.identity.path for c in result.consumers} == {"roots/net"}


def test_var_file_change_reaches_only_the_workspaces_that_list_it(repo):
    root, commit = repo
    base = shared_repo(commit, extra={"roots/net/dev.tfvars": "a = 1\n", "roots/net/prod.tfvars": "a = 2\n"})
    head = commit({"roots/net/dev.tfvars": "a = 3\n"})
    payloads = [
        payload("roots/net", "dev", DEV, var_files=["dev.tfvars"]),
        payload("roots/net", "prod", PRD, var_files=["prod.tfvars"]),
    ]
    result = resolve_blast_radius(root, base, head, ["roots/net/dev.tfvars"], payloads)
    assert [c.unit.identity.workspace for c in result.consumers] == ["dev"]
    assert not result.blocking_reasons()


def test_auto_loaded_var_file_reaches_every_workspace(repo):
    root, commit = repo
    base = shared_repo(commit, extra={"roots/net/terraform.tfvars": "a = 1\n"})
    head = commit({"roots/net/terraform.tfvars": "a = 2\n"})
    payloads = [
        payload("roots/net", "dev", DEV, var_files=["dev.tfvars"]),
        payload("roots/net", "prod", PRD, var_files=["prod.tfvars"]),
    ]
    result = resolve_blast_radius(root, base, head, ["roots/net/terraform.tfvars"], payloads)
    assert {c.unit.identity.workspace for c in result.consumers} == {"dev", "prod"}


def test_same_root_and_workspace_with_different_var_files_are_distinct_units():
    one = bound_unit_from_payload(payload("roots/net", "dev", DEV, var_files=["a.tfvars"]))
    two = bound_unit_from_payload(payload("roots/net", "dev", DEV, var_files=["b.tfvars"]))
    assert key_for_unit(one) != key_for_unit(two)


def test_unregistered_root_is_reported_with_onboarding_guidance(repo):
    root, commit = repo
    base = shared_repo(commit, extra={".environments/prod/main.tf": module("../../modules/vpc")})
    head = edit_shared(commit)
    payloads = [payload("roots/net", "dev", DEV), payload("roots/app", "dev", DEV)]
    result = resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], payloads)
    assert [u["path"] for u in result.unregistered] == [".environments/prod"]
    assert not result.blocking_reasons()
    assert "Onboard" in result.unregistered[0]["howto"]
    # The onboarded consumers are still resolved so they can be named in the report.
    assert len(result.consumers) == 2


def test_adoption_coverage_names_every_unregistered_root_and_how_to_onboard(repo):
    root, commit = repo
    base = shared_repo(commit, extra={"envs/a/main.tf": module("../../modules/vpc"), "envs/b/main.tf": module("../../modules/vpc")})
    head = edit_shared(commit)
    unregistered = []
    adoption_coverage(root, base, head, ("roots/net", "roots/app"), ["modules/vpc/main.tf"], unregistered_out=unregistered)
    assert [item["path"] for item in unregistered] == ["envs/a", "envs/b"]
    assert all("Onboard it in Ballast" in item["howto"] for item in unregistered)


def test_onboarded_consumers_are_planned_not_rejected(repo):
    root, commit = repo
    base = shared_repo(commit)
    head = edit_shared(commit)
    matrix, _ = adoption_coverage(root, base, head, ("roots/net", "roots/app"), ["modules/vpc/main.tf"])
    assert {row["root_dir"] for row in matrix} == {"roots/net", "roots/app"}


def test_opaque_graph_warns(repo):
    root, commit = repo
    base = shared_repo(commit, extra={"roots/app/files.tf": 'output "x" { value = file(var.filename) }\n'})
    head = edit_shared(commit)
    result = resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], [payload("roots/net", "dev", DEV)])
    assert any("could not be resolved statically" in o["reason"] for o in result.opaque)
    assert not result.blocking_reasons()


def test_consumer_count_above_cap_keeps_registered_consumers(repo, monkeypatch):
    root, commit = repo
    base = shared_repo(commit)
    head = edit_shared(commit)
    payloads = [payload("roots/net", "ws0", DEV), payload("roots/net", "ws1", DEV), payload("roots/app", "ws2", DEV)]
    monkeypatch.setenv("BALLAST_MAX_CONSUMER_UNITS", "2")
    result = resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], payloads)
    assert len(result.consumers) == 3
    assert result.limit == 2 and not result.blocking_reasons()
    monkeypatch.setenv("BALLAST_MAX_CONSUMER_UNITS", "3")
    assert not resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], payloads).blocking_reasons()


def test_cap_defaults_to_25_and_rejects_garbage(monkeypatch):
    monkeypatch.delenv("BALLAST_MAX_CONSUMER_UNITS", raising=False)
    assert max_consumer_units() == 25
    for bad in ("0", "-1", "many", "2.5"):
        monkeypatch.setenv("BALLAST_MAX_CONSUMER_UNITS", bad)
        with pytest.raises(ValueError):
            max_consumer_units()


def test_unrelated_change_has_no_consumers_and_blocks_as_empty(repo):
    root, commit = repo
    base = shared_repo(commit)
    head = commit({"README.md": "docs\n"})
    result = resolve_blast_radius(root, base, head, ["README.md"], [payload("roots/net", "dev", DEV)])
    assert result.consumers == []
    assert any(r.startswith("NO_CONSUMERS") for r in result.blocking_reasons())


# ---------------------------------------------------------------------------
# Per-consumer gate and aggregation
# ---------------------------------------------------------------------------


def resource(address, actions, before, after, rtype="aws_s3_bucket"):
    return {
        "address": address,
        "mode": "managed",
        "type": rtype,
        "name": address.split(".")[-1],
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": actions, "before": before, "after": after, "after_unknown": {}, "before_sensitive": {}, "after_sensitive": {}},
    }


def plan(*changes):
    return {
        "format_version": "1.2",
        "terraform_version": "1.10.5",
        "complete": True,
        "errored": False,
        "applyable": True,
        "resource_drift": [],
        "resource_changes": list(changes),
    }


CLEAN = plan(resource("module.vpc.aws_s3_bucket.logs", ["no-op"], {"tags": {"env": "dev"}}, {"tags": {"env": "dev"}}))
CHANGED = plan(resource("module.vpc.aws_s3_bucket.logs", ["update"], {"tags": {"env": "dev"}}, {"tags": {"env": "shared"}}))


def test_collateral_identical_plan_is_allowed_with_nothing_to_review():
    result = evaluate_consumer(CLEAN, CLEAN)
    assert result["decision"] == "allow"
    assert result["blast_radius"]["changed"] is False
    assert not result["needs_review"]


def test_collateral_change_is_a_review_item_and_does_not_block():
    """Changed from before: another environment's change no longer needs an engineer's approval."""
    result = evaluate_consumer(CHANGED, CLEAN)
    assert result["decision"] == "allow"
    review = {c["id"]: c for c in result["needs_review"]}
    assert set(review) == {"ENVIRONMENT_CHANGES"}
    assert review["ENVIRONMENT_CHANGES"]["status"] == "review"
    assert "module.vpc.aws_s3_bucket.logs" in review["ENVIRONMENT_CHANGES"]["addresses"][0]
    assert result["blast_radius"]["changes"][0]["address"] == "module.vpc.aws_s3_bucket.logs"
    assert result["blast_radius"]["changes"][0]["paths"] == ["tags.env"]
    assert result["blast_radius"]["role"] == ROLE_COLLATERAL


def test_collateral_creates_and_unprotected_replacements_are_review_items():
    created = plan(resource("module.vpc.aws_sqs_queue.q", ["create"], None, {"name": "q"}, rtype="aws_sqs_queue"))
    replaced = plan(resource("module.vpc.aws_sqs_queue.q", ["delete", "create"], {"name": "q"}, {"name": "r"}, rtype="aws_sqs_queue"))
    for head in (created, replaced):
        result = evaluate_consumer(head, plan())
        assert result["decision"] == "allow", result["checks"]
        assert any(c["id"] == "ENVIRONMENT_CHANGES" and c["status"] == "review" for c in result["checks"])


@pytest.mark.parametrize("rtype", ["aws_s3_bucket", "aws_db_instance", "aws_kms_key"])
@pytest.mark.parametrize("actions", [["delete"], ["delete", "create"]])
def test_collateral_protected_delete_or_replace_needs_review(rtype, actions):
    baseline = plan(resource(f"module.vpc.{rtype}.x", ["no-op"], {"id": "x"}, {"id": "x"}, rtype=rtype))
    head = plan(resource(f"module.vpc.{rtype}.x", actions, {"id": "x"}, None if actions == ["delete"] else {"id": "y"}, rtype=rtype))
    result = evaluate_consumer(head, baseline)
    assert result["decision"] == "allow"
    assert any(c["id"] == "PROTECTED_RESOURCES" and c["status"] == "review" for c in result["checks"])


def test_collateral_self_tamper_and_plan_errors_need_review():
    tamper = plan(resource("module.iam.aws_iam_role.ci", ["update"], {"name": "ballast-ci-plan"}, {"name": "ballast-ci-plan", "assume_role_policy": "{}"},
                           rtype="aws_iam_role"))
    result = evaluate_consumer(tamper, plan())
    assert result["decision"] == "allow"
    assert any(c["id"] == "NO_SELF_TAMPER" and c["status"] == "review" for c in result["checks"])
    errored = {**CHANGED, "errored": True, "complete": False, "applyable": False}
    blocked = evaluate_consumer(errored, CLEAN)
    assert blocked["decision"] == "allow"
    assert any(c["id"] == "PLAN_VALID" and c["status"] == "review" for c in blocked["checks"])


@pytest.mark.parametrize("changed", [
    {"after": {"host": "elsewhere"}},
    {"after_sensitive": {"host": True}},
    {"after_unknown": {"host": True}},
])
def test_collateral_digest_binds_output_values_and_evidence(changed):
    output = {"actions": ["update"], "before": {"host": "old"}, "after": {"host": "new"}}
    reviewed = {**CHANGED, "output_changes": {"endpoint": output}}
    modified = {**CHANGED, "output_changes": {"endpoint": {**output, **changed}}}
    first, second = evaluate_consumer(reviewed, CLEAN), evaluate_consumer(modified, CLEAN)
    assert first["decision"] == second["decision"] == "allow"
    assert first["blast_radius"]["plan_digest"] != second["blast_radius"]["plan_digest"]
    assert any(row["address"] == "output.endpoint" for row in second["blast_radius"]["changes"])


def test_collateral_gate_requires_a_baseline():
    with pytest.raises(ValueError, match="baseline"):
        evaluate_consumer(CLEAN, None)


def expected_rows(*names):
    rows = []
    for name in names:
        key = f"terraform|{name}"
        rows.append({"key": key, "unit_id": unit_id(key), "engine": "terraform", "path": "roots/net", "workspace": name,
                     "account_id": DEV, "region": "us-east-1", "role": "approved_target" if name == "dev" else ROLE_COLLATERAL})
    return rows


def verdict(row, decision="allow"):
    return {"unit_id": row["unit_id"], "key": row["key"], "decision": decision, "changes": [], "counts": {}, "checks": []}


def test_aggregate_allows_when_every_expected_unit_allows():
    rows = expected_rows("dev", "prod")
    result = aggregate_verdicts(rows, {r["unit_id"]: verdict(r) for r in rows})
    assert result["decision"] == "allow" and not result["reasons"]
    assert "ALLOWED" in aggregate_markdown(result)
    assert "### Needs your review" in aggregate_markdown(result)


def test_aggregate_carries_review_items_without_blocking():
    rows = expected_rows("dev", "prod")
    review = [{"id": "ENVIRONMENT_CHANGES", "status": "review", "message": "This PR changes the plan of an environment you did not select.",
               "addresses": ["module.vpc.aws_s3_bucket.logs (update: tags.env)"]}]
    prod = {**verdict(rows[1]), "review": review, "counts": {"update": 1},
            "changes": [{"address": "module.vpc.aws_s3_bucket.logs", "type": "aws_s3_bucket", "actions": ["update"], "paths": ["tags.env"]}]}
    result = aggregate_verdicts(rows, {rows[0]["unit_id"]: verdict(rows[0]), rows[1]["unit_id"]: prod})
    assert result["decision"] == "allow"
    assert [u for u in result["units"] if u["workspace"] == "prod"][0]["review"] == review
    text = aggregate_markdown(result)
    assert text.index("Needs your review") < text.index("Other environment affected")


def test_aggregate_blocks_when_any_unit_blocks():
    rows = expected_rows("dev", "prod")
    verdicts = {rows[0]["unit_id"]: verdict(rows[0]), rows[1]["unit_id"]: verdict(rows[1], "block")}
    result = aggregate_verdicts(rows, verdicts)
    assert result["decision"] == "block"
    assert any(r.startswith("CONSUMER_BLOCKED") for r in result["reasons"])


def test_aggregate_blocks_when_a_matrix_result_is_missing():
    rows = expected_rows("dev", "prod")
    result = aggregate_verdicts(rows, {rows[0]["unit_id"]: verdict(rows[0])})
    assert result["decision"] == "block"
    assert any(r.startswith("MISSING_CONSUMER_RESULT") for r in result["reasons"])
    assert [u for u in result["units"] if u["missing"]][0]["workspace"] == "prod"
    assert "missing" in aggregate_markdown(result)


def test_aggregate_rejects_a_verdict_for_the_wrong_unit_or_a_forged_allow():
    rows = expected_rows("dev", "prod")
    forged = verdict(rows[1])
    forged["key"] = "terraform|something-else"
    result = aggregate_verdicts(rows, {rows[0]["unit_id"]: verdict(rows[0]), rows[1]["unit_id"]: forged})
    assert result["decision"] == "block"
    extra = aggregate_verdicts(rows[:1], {rows[0]["unit_id"]: verdict(rows[0]), "feedfeedfeedfeed": {"decision": "allow"}})
    assert extra["decision"] == "block"
    assert any(r.startswith("UNEXPECTED_CONSUMER_RESULT") for r in extra["reasons"])


def test_aggregate_reviews_unregistered_opaque_and_cap():
    rows = expected_rows("dev", "prod")
    verdicts = {r["unit_id"]: verdict(r) for r in rows}
    result = aggregate_verdicts(
        rows, verdicts, unregistered=[{"engine": "terraform", "path": "envs/x", "howto": "Onboard it."}],
        opaque=[{"unit_path": "*", "reason": "Cannot verify"}], limit=1,
    )
    assert result["decision"] == "allow"
    assert {item.split(":", 1)[0] for item in result["review"]} == {
        "UNREGISTERED_CONSUMERS_AFFECTED", "OPAQUE_DEPENDENCY", "BLAST_RADIUS_EXCEEDS_LIMIT",
    }
    from ballast_policy.pr_report import render_pr_report
    summary = render_pr_report(result, {})["markdown"]
    assert all(summary.index("Needs your review") < summary.index(item) for item in (
        "UNREGISTERED_CONSUMERS_AFFECTED", "OPAQUE_DEPENDENCY", "BLAST_RADIUS_EXCEEDS_LIMIT",
    ))
    assert aggregate_verdicts([], {})["decision"] == "block"


# ---------------------------------------------------------------------------
# Approval v2
# ---------------------------------------------------------------------------


def v2_record():
    rows = [
        {"key": "terraform|dev", "identity": {"workspace": "dev"}},
        {"key": "terraform|prod", "identity": {"workspace": "prod"}},
    ]
    base = {"repo": "acme/infra", "branch": "ballast/drift-fix-1", "head_sha": "h" * 40, "base_sha": "b" * 40, "approved_addresses": ["a.b"]}
    return build_approval_v2(base, target_key="terraform|dev", consumers=rows, unregistered=[])


def test_approval_v2_lists_the_target_and_marks_every_other_unit_collateral():
    record = v2_record()
    assert record["schema_version"] == "2.0" and record["target_unit"] == "terraform|dev"
    assert record["registered_consumers_snapshot"] == ["terraform|dev", "terraform|prod"]
    assert record["unit_approvals"] == {"terraform|prod": {"role": ROLE_COLLATERAL, "unit_identity": {"workspace": "prod"}}}
    assert record["approved_addresses"] == ["a.b"]
    assert v2_record() == record  # deterministic: safe for the immutable S3 write


@pytest.mark.parametrize("legacy", ["collateral_unchanged", "collateral_approved"])
def test_records_written_by_earlier_releases_read_as_collateral_and_grant_nothing(legacy):
    record = v2_record()
    record["unit_approvals"]["terraform|prod"] = {
        "role": legacy, "unit_identity": {"workspace": "prod"},
        "approved_addresses": ["a.b"], "approved_plan_digest": "d" * 64,
    }
    assert effective_unit_approvals(record)["terraform|prod"] == {"role": ROLE_COLLATERAL, "unit_identity": {"workspace": "prod"}}


def test_unit_approval_rejects_unknown_roles_and_non_objects():
    with pytest.raises(ValueError, match="unsupported role"):
        validate_unit_approval({"role": "approved_target"}, key="k")
    with pytest.raises(ValueError, match="must be an object"):
        validate_unit_approval("collateral", key="k")


# ---------------------------------------------------------------------------
# CDK: apps can import code owned by another app (safety review round 2, H2)
# ---------------------------------------------------------------------------


def _cdk_payload(app):
    from test_adapter_contract import _valid_binding

    raw = _valid_binding("cdk")
    raw["root"] = raw["engine_config"]["cdk_app_dir"] = app
    return raw


def _cdk_repo(commit):
    manifest = '{"app":"node index.js"}'
    return commit({
        "a/cdk.json": manifest, "a/shared.js": "module.exports = 1;\n",
        "b/cdk.json": manifest, "b/index.js": "require('./wrapper');\n", "b/wrapper.js": "require('../a/shared');\n",
    })


def _cdk_changed(commit):
    return commit({"a/shared.js": "module.exports = 2;\n"})


STACK_KEY = "aws://123456789012/us-east-1/app"


def test_cdk_change_owned_by_one_app_reaches_the_app_that_imports_it(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    seen = []

    def compare(consumers):
        seen.append(sorted(c.unit.identity.path for c in consumers))
        return {("b", STACK_KEY)}, []

    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")],
                                  cdk_assembly_diff=compare)
    assert seen == [["a", "b"]]
    assert [c.unit.identity.path for c in result.consumers] == ["b"]
    assert not result.opaque and not result.unregistered


def test_cdk_apps_with_the_same_stack_name_are_matched_per_app(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")],
                                  cdk_assembly_diff=lambda consumers: ({("a", STACK_KEY)}, []))
    assert [c.unit.identity.path for c in result.consumers] == ["a"]


def test_cdk_without_an_assembly_comparison_reports_every_app(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")])
    assert {c.unit.identity.path for c in result.consumers} == {"a", "b"}
    assert {item["unit_path"] for item in result.opaque} == {"a", "b"} and not result.blocking_reasons()


def test_cdk_comparison_errors_warn(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")],
                                  cdk_assembly_diff=lambda consumers: (set(), ["CDK assembly comparison failed for b"]))
    assert {c.unit.identity.path for c in result.consumers} == {"a", "b"}
    assert any("comparison failed" in item["reason"] for item in result.opaque) and not result.blocking_reasons()


def test_cdk_unregistered_app_is_reported_even_when_its_directory_is_untouched(repo):
    root, commit = repo
    base = commit({"a/cdk.json": '{"app":"node index.js"}', "a/shared.js": "1\n",
                   "c/cdk.json": '{"app":"node index.js"}', "c/index.js": "require('../a/shared');\n"})
    head = commit({"a/shared.js": "2\n"})
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a")],
                                  cdk_assembly_diff=lambda consumers: (set(), []))
    assert [item["path"] for item in result.unregistered] == ["c"]
    assert all(reason.startswith("NO_CONSUMERS") for reason in result.blocking_reasons())


def test_cdk_comparison_result_keyed_only_by_stack_still_matches(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")],
                                  cdk_assembly_diff=lambda consumers: ({STACK_KEY}, []))
    assert {c.unit.identity.path for c in result.consumers} == {"a", "b"}


def test_output_only_collateral_change_is_a_review_item():
    output = {"actions": ["update"], "before": {"host": "old"}, "after": {"host": "new"}}
    head = {**CLEAN, "output_changes": {"endpoint": output}}
    result = evaluate_consumer(head, CLEAN)
    assert result["decision"] == "allow"
    assert any(c["id"] == "OUTPUT_CHANGES" and c["status"] == "review" and c["addresses"] == ["output.endpoint"]
               for c in result["checks"])


def test_other_scoped_update_callers_keep_their_output_handling():
    from ballast_policy import evaluate

    output = {"actions": ["create"], "before": None, "after": {"host": "new"}}
    head = {**CLEAN, "output_changes": {"endpoint": output}}
    result = evaluate(head, "update", ["module.vpc.aws_s3_bucket.logs"], baseline_plan=CLEAN, allow_scoped_changes=True)
    assert not any(c["id"] == "UNAPPROVED_OUTPUT_CHANGES" for c in result["checks"])
