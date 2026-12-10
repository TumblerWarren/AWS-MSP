"""Phase 4: shared-code blast radius across onboarded environments."""

from __future__ import annotations

import subprocess

import pytest

from msp_adapters.blast_radius import bound_unit_from_payload, key_for_unit, resolve_blast_radius
from msp_policy.blast_radius import (
    ROLE_APPROVED,
    ROLE_UNCHANGED,
    aggregate_markdown,
    aggregate_verdicts,
    build_approval_v2,
    build_consumer_amendment,
    effective_unit_approvals,
    evaluate_consumer,
    max_consumer_units,
    plan_delta,
    plan_digest,
    unit_id,
)
from msp_policy.coverage import adoption_coverage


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


ROLE = "arn:aws:iam::{account}:role/msp-plan"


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
    (reason,) = [r for r in result.blocking_reasons() if r.startswith("UNREGISTERED")]
    assert ".environments/prod" in reason and "Onboard" in reason
    # The onboarded consumers are still resolved so they can be named in the report.
    assert len(result.consumers) == 2


def test_adoption_coverage_names_every_unregistered_root_and_how_to_onboard(repo):
    root, commit = repo
    base = shared_repo(commit, extra={"envs/a/main.tf": module("../../modules/vpc"), "envs/b/main.tf": module("../../modules/vpc")})
    head = edit_shared(commit)
    with pytest.raises(ValueError, match=r"unregistered root: envs/a, envs/b\. Onboard it in MSP"):
        adoption_coverage(root, base, head, ("roots/net", "roots/app"), ["modules/vpc/main.tf"])


def test_onboarded_consumers_are_planned_not_rejected(repo):
    root, commit = repo
    base = shared_repo(commit)
    head = edit_shared(commit)
    matrix, _ = adoption_coverage(root, base, head, ("roots/net", "roots/app"), ["modules/vpc/main.tf"])
    assert {row["root_dir"] for row in matrix} == {"roots/net", "roots/app"}


def test_opaque_graph_fails_closed(repo):
    root, commit = repo
    base = shared_repo(commit, extra={"roots/app/files.tf": 'output "x" { value = file(var.filename) }\n'})
    head = edit_shared(commit)
    result = resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], [payload("roots/net", "dev", DEV)])
    assert any("Cannot verify repository file or module dependencies" in o["reason"] for o in result.opaque)
    assert any(r.startswith("OPAQUE_DEPENDENCY") for r in result.blocking_reasons())


def test_consumer_count_above_cap_blocks(repo, monkeypatch):
    root, commit = repo
    base = shared_repo(commit)
    head = edit_shared(commit)
    payloads = [payload("roots/net", "ws0", DEV), payload("roots/net", "ws1", DEV), payload("roots/app", "ws2", DEV)]
    monkeypatch.setenv("MSP_MAX_CONSUMER_UNITS", "2")
    result = resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], payloads)
    assert len(result.consumers) == 3
    assert any(r.startswith("BLAST_RADIUS_EXCEEDS_LIMIT") for r in result.blocking_reasons())
    monkeypatch.setenv("MSP_MAX_CONSUMER_UNITS", "3")
    assert not resolve_blast_radius(root, base, head, ["modules/vpc/main.tf"], payloads).blocking_reasons()


def test_cap_defaults_to_25_and_rejects_garbage(monkeypatch):
    monkeypatch.delenv("MSP_MAX_CONSUMER_UNITS", raising=False)
    assert max_consumer_units() == 25
    for bad in ("0", "-1", "many", "2.5"):
        monkeypatch.setenv("MSP_MAX_CONSUMER_UNITS", bad)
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


def test_collateral_must_be_noop_allows_identical_plans():
    result = evaluate_consumer(ROLE_UNCHANGED, None, CLEAN, CLEAN)
    assert result["decision"] == "allow"
    assert result["blast_radius"]["changed"] is False


def test_collateral_non_noop_under_must_be_noop_blocks():
    result = evaluate_consumer(ROLE_UNCHANGED, None, CHANGED, CLEAN)
    assert result["decision"] == "block"
    assert result["blast_radius"]["changes"][0]["address"] == "module.vpc.aws_s3_bucket.logs"
    assert result["blast_radius"]["changes"][0]["paths"] == ["tags.env"]


def approval_for(head, baseline, **extra):
    return {
        "role": ROLE_APPROVED,
        "approved_addresses": ["module.vpc.aws_s3_bucket.logs"],
        "approved_plan_digest": plan_digest(plan_delta(head, baseline)),
        **extra,
    }


def test_collateral_approved_change_passes_only_for_the_reviewed_plan():
    entry = approval_for(CHANGED, CLEAN)
    assert evaluate_consumer(ROLE_APPROVED, entry, CHANGED, CLEAN)["decision"] == "allow"
    other = plan(resource("module.vpc.aws_s3_bucket.logs", ["update"], {"tags": {"env": "dev"}}, {"tags": {"env": "evil"}}))
    result = evaluate_consumer(ROLE_APPROVED, entry, other, CLEAN)
    assert result["decision"] == "block"
    assert any(c["id"] == "COLLATERAL_PLAN_MISMATCH" for c in result["checks"])


def test_collateral_approval_for_another_address_blocks():
    entry = approval_for(CHANGED, CLEAN, approved_addresses=["module.vpc.aws_s3_bucket.other"])
    assert evaluate_consumer(ROLE_APPROVED, entry, CHANGED, CLEAN)["decision"] == "block"


@pytest.mark.parametrize("changed", [
    {"after": {"host": "elsewhere"}},
    {"after_sensitive": {"host": True}},
    {"after_unknown": {"host": True}},
])
def test_collateral_digest_binds_output_values_and_evidence(changed):
    output = {"actions": ["update"], "before": {"host": "old"}, "after": {"host": "new"}}
    reviewed = {**CHANGED, "output_changes": {"endpoint": output}}
    entry = approval_for(reviewed, CLEAN, approved_outputs=["endpoint"])
    assert evaluate_consumer(ROLE_APPROVED, entry, reviewed, CLEAN)["decision"] == "allow"
    assert evaluate_consumer(ROLE_APPROVED, approval_for(reviewed, CLEAN), reviewed, CLEAN)["decision"] == "block"
    modified = {**CHANGED, "output_changes": {"endpoint": {**output, **changed}}}
    result = evaluate_consumer(ROLE_APPROVED, entry, modified, CLEAN)
    assert result["decision"] == "block"
    assert any(check["id"] == "COLLATERAL_PLAN_MISMATCH" for check in result["checks"])
    assert any(row["address"] == "output.endpoint" for row in result["blast_radius"]["changes"])


def test_collateral_gate_requires_a_baseline_and_a_known_role():
    with pytest.raises(ValueError, match="baseline"):
        evaluate_consumer(ROLE_UNCHANGED, None, CLEAN, None)
    with pytest.raises(ValueError, match="role"):
        evaluate_consumer("approved_target", None, CLEAN, CLEAN)


def expected_rows(*names):
    rows = []
    for name in names:
        key = f"terraform|{name}"
        rows.append({"key": key, "unit_id": unit_id(key), "engine": "terraform", "path": "roots/net", "workspace": name,
                     "account_id": DEV, "region": "us-east-1", "role": "approved_target" if name == "dev" else ROLE_UNCHANGED})
    return rows


def verdict(row, decision="allow"):
    return {"unit_id": row["unit_id"], "key": row["key"], "decision": decision, "changes": [], "counts": {}, "checks": []}


def test_aggregate_allows_when_every_expected_unit_allows():
    rows = expected_rows("dev", "prod")
    result = aggregate_verdicts(rows, {r["unit_id"]: verdict(r) for r in rows})
    assert result["decision"] == "allow" and not result["reasons"]
    assert "ALLOWED" in aggregate_markdown(result)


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


def test_aggregate_blocks_on_unregistered_opaque_and_cap():
    rows = expected_rows("dev", "prod")
    verdicts = {r["unit_id"]: verdict(r) for r in rows}
    assert aggregate_verdicts(rows, verdicts, unregistered=[{"engine": "terraform", "path": "envs/x", "howto": "Onboard it."}])["decision"] == "block"
    assert aggregate_verdicts(rows, verdicts, opaque=[{"unit_path": "*", "reason": "Cannot verify"}])["decision"] == "block"
    over = aggregate_verdicts(rows, verdicts, limit=1)
    assert over["decision"] == "block" and any(r.startswith("BLAST_RADIUS_EXCEEDS_LIMIT") for r in over["reasons"])
    assert aggregate_verdicts([], {})["decision"] == "block"


# ---------------------------------------------------------------------------
# Approval v2
# ---------------------------------------------------------------------------


def v2_record():
    rows = [
        {"key": "terraform|dev", "identity": {"workspace": "dev"}},
        {"key": "terraform|prod", "identity": {"workspace": "prod"}},
    ]
    base = {"repo": "acme/infra", "branch": "msp/drift-fix-1", "head_sha": "h" * 40, "base_sha": "b" * 40, "approved_addresses": ["a.b"]}
    return build_approval_v2(base, target_key="terraform|dev", consumers=rows, unregistered=[])


def test_approval_v2_lists_target_and_defaults_collateral_to_must_be_noop():
    record = v2_record()
    assert record["schema_version"] == "2.0" and record["target_unit"] == "terraform|dev"
    assert record["registered_consumers_snapshot"] == ["terraform|dev", "terraform|prod"]
    assert record["unit_approvals"] == {"terraform|prod": {"role": ROLE_UNCHANGED, "unit_identity": {"workspace": "prod"}}}
    assert record["approved_addresses"] == ["a.b"]
    assert v2_record() == record  # deterministic: safe for the immutable S3 write


def amendment_row(**extra):
    return {"unit_key": "terraform|prod", "approved_addresses": ["module.vpc.aws_s3_bucket.logs"], "approved_plan_digest": "d" * 64, **extra}


def test_amendment_upgrades_only_listed_consumers_and_is_bound_to_the_pr():
    record = v2_record()
    doc = build_consumer_amendment(record, [amendment_row()], approved_by="ana", rationale="ok", approved_at="2026-01-01T00:00:00Z")
    merged = effective_unit_approvals(record, doc)
    assert merged["terraform|prod"]["role"] == ROLE_APPROVED
    assert merged["terraform|prod"]["unit_identity"] == {"workspace": "prod"}
    stale = {**doc, "head_sha": "x" * 40}
    with pytest.raises(ValueError, match="head_sha"):
        effective_unit_approvals(record, stale)


@pytest.mark.parametrize(
    "row,message",
    [
        (amendment_row(unit_key="terraform|dev"), "approved target"),
        (amendment_row(unit_key="terraform|qa"), "not affected"),
        (amendment_row(approved_addresses=[]), "at least one approved address"),
        (amendment_row(approved_plan_digest="nothex"), "approved_plan_digest"),
        (amendment_row(acknowledged_high_risk=["a.b"]), "rationale"),
    ],
)
def test_amendment_rejects_invalid_approvals(row, message):
    with pytest.raises(ValueError, match=message):
        build_consumer_amendment(v2_record(), [row], approved_by="ana", rationale="", approved_at="now")


def test_amendment_requires_a_v2_record():
    with pytest.raises(ValueError, match="predates"):
        build_consumer_amendment({"version": "1.0"}, [amendment_row()], approved_by="ana", rationale="", approved_at="now")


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


def test_cdk_without_an_assembly_comparison_blocks_every_app(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")])
    assert {c.unit.identity.path for c in result.consumers} == {"a", "b"}
    assert {item["unit_path"] for item in result.opaque} == {"a", "b"} and result.blocking_reasons()


def test_cdk_comparison_errors_fail_closed(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")],
                                  cdk_assembly_diff=lambda consumers: (set(), ["CDK assembly comparison failed for b"]))
    assert {c.unit.identity.path for c in result.consumers} == {"a", "b"}
    assert any("comparison failed" in item["reason"] for item in result.opaque) and result.blocking_reasons()


def test_cdk_unregistered_app_is_reported_even_when_its_directory_is_untouched(repo):
    root, commit = repo
    base = commit({"a/cdk.json": '{"app":"node index.js"}', "a/shared.js": "1\n",
                   "c/cdk.json": '{"app":"node index.js"}', "c/index.js": "require('../a/shared');\n"})
    head = commit({"a/shared.js": "2\n"})
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a")],
                                  cdk_assembly_diff=lambda consumers: (set(), []))
    assert [item["path"] for item in result.unregistered] == ["c"] and result.blocking_reasons()


def test_cdk_comparison_result_keyed_only_by_stack_still_matches(repo):
    root, commit = repo
    base = _cdk_repo(commit)
    head = _cdk_changed(commit)
    result = resolve_blast_radius(root, base, head, ["a/shared.js"], [_cdk_payload("a"), _cdk_payload("b")],
                                  cdk_assembly_diff=lambda consumers: ({STACK_KEY}, []))
    assert {c.unit.identity.path for c in result.consumers} == {"a", "b"}


def test_output_only_collateral_change_needs_an_output_scoped_approval():
    output = {"actions": ["update"], "before": {"host": "old"}, "after": {"host": "new"}}
    head = {**CLEAN, "output_changes": {"endpoint": output}}
    assert evaluate_consumer(ROLE_UNCHANGED, None, head, CLEAN)["decision"] == "block"
    entry = {"role": ROLE_APPROVED, "approved_outputs": ["endpoint"],
             "approved_plan_digest": plan_digest(plan_delta(head, CLEAN))}
    assert evaluate_consumer(ROLE_APPROVED, entry, head, CLEAN)["decision"] == "allow"
    elsewhere = {**entry, "approved_outputs": ["other"]}
    result = evaluate_consumer(ROLE_APPROVED, elsewhere, head, CLEAN)
    assert result["decision"] == "block"
    assert any(c["id"] == "UNAPPROVED_OUTPUT_CHANGES" and c["addresses"] == ["output.endpoint"] for c in result["checks"])


def test_output_scope_survives_the_amendment_round_trip():
    output = {"actions": ["update"], "before": {"host": "old"}, "after": {"host": "new"}}
    head = {**CLEAN, "output_changes": {"endpoint": output}}
    record = {
        "schema_version": "2.0", "target_unit": "target", "registered_consumers_snapshot": ["target", "consumer"],
        "repo": "acme/infra", "branch": "main", "head_sha": "b" * 40, "base_sha": "a" * 40,
        "unit_approvals": {"consumer": {"role": ROLE_UNCHANGED, "unit_identity": {}}},
    }
    amendment = build_consumer_amendment(
        record,
        [{"unit_key": "consumer", "approved_outputs": ["endpoint"], "approved_plan_digest": plan_digest(plan_delta(head, CLEAN))}],
        approved_by="eng", rationale="", approved_at="2026-12-10T00:00:00Z",
    )
    effective = effective_unit_approvals(record, amendment)["consumer"]
    assert effective["approved_outputs"] == ["endpoint"]
    assert evaluate_consumer(ROLE_APPROVED, effective, head, CLEAN)["decision"] == "allow"


def test_other_scoped_update_callers_keep_their_output_handling():
    from msp_policy import evaluate

    output = {"actions": ["create"], "before": None, "after": {"host": "new"}}
    head = {**CLEAN, "output_changes": {"endpoint": output}}
    result = evaluate(head, "update", ["module.vpc.aws_s3_bucket.logs"], baseline_plan=CLEAN, allow_scoped_changes=True)
    assert not any(c["id"] == "UNAPPROVED_OUTPUT_CHANGES" for c in result["checks"])
