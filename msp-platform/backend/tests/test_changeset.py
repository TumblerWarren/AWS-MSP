"""Parity and engine-neutral unit tests for ChangeSet, resource_types, risk, and compatibility."""

from __future__ import annotations

import copy
import json
from dataclasses import replace

import pytest

from app.demo_fixtures import (
    clean_plan,
    combined_demo_plan,
    ec2_tag_drift_plan,
    rds_retention_drift_plan,
    sg_ssh_drift_plan,
)
from msp_policy import (
    PROTECTED_TYPE_PREFIXES,
    PROTECTED_TYPES,
    ChangeSet,
    ChangeSetAttrChange,
    ChangeSetDriftEntry,
    ChangeSetResourceChange,
    CompatibilityRule,
    Completeness,
    OutputChange,
    RuleLocation,
    StateSnapshot,
    UnitIdentity,
    build_compatibility_report,
    drift_entries,
    drift_hash,
    evaluate,
    fingerprint,
    is_protected_canonical_type,
    is_protected_type,
    redact_changeset,
    redact_plan,
    terraform_plan_to_changeset,
    to_canonical_type,
)
from msp_policy.redact import contains_unredacted_secret


def _strip_eval_timestamp(res: dict) -> dict:
    out = copy.deepcopy(res)
    out.pop("evaluated_at", None)
    return out


@pytest.mark.parametrize(
    ("fixture_fn", "mode", "allowed"),
    [
        (clean_plan, "update", []),
        (clean_plan, "verify", []),
        (sg_ssh_drift_plan, "restore", ["aws_security_group.app"]),
        (sg_ssh_drift_plan, "apply", []),
        (ec2_tag_drift_plan, "restore", ["aws_instance.app"]),
        (rds_retention_drift_plan, "restore", ["aws_db_instance.main"]),
        (
            combined_demo_plan,
            "restore",
            ["aws_security_group.app", "aws_instance.app", "aws_db_instance.main"],
        ),
        (combined_demo_plan, "restore", ["aws_instance.app"]),  # out-of-scope blocked
    ],
)
def test_gate_parity_legacy_dict_vs_changeset(fixture_fn, mode, allowed):
    raw = fixture_fn()
    red = redact_plan(raw)
    cs_mode = "restore_plan" if mode == "restore" else ("verify" if mode == "verify" else "preview")

    for plan_dict in (raw, red):
        cs = terraform_plan_to_changeset(plan_dict, mode=cs_mode)
        expected_dh = drift_hash(red, allowed) if (mode == "restore" and allowed) else None
        dict_res = evaluate(plan_dict, mode, allowed, expected_drift_hash=expected_dh)
        cs_res = evaluate(cs, mode, allowed, expected_drift_hash=expected_dh)
        assert _strip_eval_timestamp(dict_res) == _strip_eval_timestamp(cs_res)


def test_gate_parity_scoped_update_hardened_rules():
    baseline = redact_plan(clean_plan())
    baseline["resource_changes"] = [
        {
            "address": "aws_security_group.app",
            "mode": "managed",
            "type": "aws_security_group",
            "name": "app",
            "change": {"actions": ["no-op"], "before": {"ingress": []}, "after": {"ingress": []}},
        },
        {
            "address": "aws_instance.companion",
            "mode": "managed",
            "type": "aws_instance",
            "name": "companion",
            "change": {"actions": ["no-op"], "before": {"tags": {"Env": "dev"}}, "after": {"tags": {"Env": "dev"}}},
        },
    ]
    pr = copy.deepcopy(baseline)
    pr["resource_changes"][0]["change"] = {
        "actions": ["update"],
        "before": {"ingress": []},
        "after": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
    }
    pr["resource_changes"][1]["change"] = {
        "actions": ["update"],
        "before": {"tags": {"Env": "dev"}},
        "after": {"tags": {"Env": "prod"}},
    }

    kwargs = dict(
        allowed=["aws_security_group.app"],
        scoped_custom_addresses=["aws_security_group.app"],
        expected_values=[
            {
                "address": "aws_security_group.app",
                "attribute_path": "ingress",
                "desired_value": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}],
            }
        ],
    )
    res_dict_block = evaluate(pr, "update", baseline_plan=baseline, **kwargs)
    res_cs_block = evaluate(
        terraform_plan_to_changeset(pr),
        "update",
        baseline_plan=terraform_plan_to_changeset(baseline),
        **kwargs,
    )
    assert _strip_eval_timestamp(res_dict_block) == _strip_eval_timestamp(res_cs_block)
    assert res_cs_block["decision"] == "block"

    res_dict_allow = evaluate(
        pr,
        "update",
        baseline_plan=baseline,
        approved_companions=["aws_instance.companion"],
        acknowledged_high_risk=["aws_security_group.app"],
        **kwargs,
    )
    res_cs_allow = evaluate(
        terraform_plan_to_changeset(pr),
        "update",
        baseline_plan=terraform_plan_to_changeset(baseline),
        approved_companions=["aws_instance.companion"],
        acknowledged_high_risk=["aws_security_group.app"],
        **kwargs,
    )
    assert _strip_eval_timestamp(res_dict_allow) == _strip_eval_timestamp(res_cs_allow)
    assert res_cs_allow["decision"] == "allow"


def test_gate_parity_adoption_dotted_tag_key():
    key = "team.owner/primary"
    api = 'module.compute.aws_instance.app["api"]'
    intended = {"instance_type": "t3.small", "tags": {key: "platform", "Team": "platform"}, "tags_all": {key: "platform", "Team": "platform"}}
    live = {"instance_type": "t3.large", "tags": {key: "payments", "Team": "operations"}, "tags_all": {key: "payments", "Team": "operations"}}
    baseline = {
        "complete": True,
        "resource_drift": [
            {"address": api, "type": "aws_instance", "change": {"actions": ["update"], "before": copy.deepcopy(intended), "after": copy.deepcopy(live)}}
        ],
        "resource_changes": [
            {"address": api, "type": "aws_instance", "change": {"actions": ["update"], "before": copy.deepcopy(live), "after": copy.deepcopy(intended), "after_unknown": {"tags": {}}}}
        ],
    }
    candidate = copy.deepcopy(baseline)
    candidate["resource_changes"][0]["change"]["after_unknown"] = {}
    candidate["resource_changes"][0]["change"]["after"]["tags"][key] = "payments"
    candidate["resource_changes"][0]["change"]["after"]["tags_all"][key] = "payments"
    intent = [
        {"address": api, "path": ["tags", key], "intended": "platform", "live": "payments"},
        {"address": api, "path": ["tags_all", key], "intended": "platform", "live": "payments"},
    ]

    dict_res = evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent)
    cs_res = evaluate(
        terraform_plan_to_changeset(candidate),
        "update",
        [api],
        baseline_plan=terraform_plan_to_changeset(baseline),
        approved_adoptions=intent,
    )
    assert _strip_eval_timestamp(dict_res) == _strip_eval_timestamp(cs_res)
    assert cs_res["decision"] == "allow"


def test_redact_changeset_and_drift_hash_parity():
    raw = combined_demo_plan()
    needles = ["SUPER_SECRET_DB_PASSWORD_123", "sensitive-bootstrap-token-xyz", "SHOULD_ALWAYS_BE_REDACTED"]
    cs_raw = terraform_plan_to_changeset(raw)
    cs_red = redact_changeset(cs_raw)
    assert cs_red.redacted is True
    assert not contains_unredacted_secret(cs_red, needles)
    assert all(rc.config_provenance is None for rc in cs_red.resource_changes)

    addrs = ["aws_security_group.app", "aws_instance.app", "aws_db_instance.main"]
    assert drift_hash(raw, addrs) == drift_hash(cs_raw, addrs)
    assert drift_hash(raw, addrs) == drift_hash(cs_red, addrs)
    assert drift_hash(redact_plan(raw), addrs) == drift_hash(terraform_plan_to_changeset(redact_plan(raw)), addrs)
    assert len(drift_entries(cs_red)) == len(drift_entries(redact_plan(raw)))

    # Sensitive-only rotation invalidates drift_hash without leaking secrets
    sens1 = {
        "complete": True,
        "resource_drift": [
            {
                "address": "aws_secretsmanager_secret_version.db",
                "mode": "managed",
                "type": "aws_secretsmanager_secret_version",
                "name": "db",
                "change": {
                    "actions": ["update"],
                    "before": {"secret_string": "OLD_SECRET_1"},
                    "after": {"secret_string": "NEW_SECRET_2"},
                    "before_sensitive": {"secret_string": True},
                    "after_sensitive": {"secret_string": True},
                },
            }
        ],
        "resource_changes": [],
    }
    sens2 = copy.deepcopy(sens1)
    sens2["resource_drift"][0]["change"]["after"]["secret_string"] = "ROTATED_SECRET_3"

    cs1 = redact_changeset(terraform_plan_to_changeset(sens1))
    cs2 = redact_changeset(terraform_plan_to_changeset(sens2))
    assert not contains_unredacted_secret(cs1, ["OLD_SECRET_1", "NEW_SECRET_2"])
    assert not contains_unredacted_secret(cs2, ["OLD_SECRET_1", "ROTATED_SECRET_3"])
    assert drift_hash(sens1, ["aws_secretsmanager_secret_version.db"]) == drift_hash(cs1, ["aws_secretsmanager_secret_version.db"])
    assert drift_hash(cs1, ["aws_secretsmanager_secret_version.db"]) != drift_hash(cs2, ["aws_secretsmanager_secret_version.db"])


def test_resource_types_taxonomy_preserves_all_protected_types():
    for rtype in PROTECTED_TYPES:
        ctype = to_canonical_type(rtype, "terraform")
        assert ctype.startswith("AWS::"), f"{rtype} mapped to {ctype}"
        assert is_protected_canonical_type(ctype), f"{rtype} -> {ctype} must be protected"
        assert is_protected_type(rtype)
    for prefix in PROTECTED_TYPE_PREFIXES:
        sample = f"{prefix}sample_resource"
        ctype = to_canonical_type(sample, "terraform")
        assert is_protected_canonical_type(ctype)
        assert is_protected_type(sample)
    assert not is_protected_type("aws_instance")
    assert not is_protected_type("aws_s3_bucket_policy")
    assert to_canonical_type("aws_unmapped_widget", "terraform") == "unknown:terraform:aws_unmapped_widget"
    assert to_canonical_type("AWS::RDS::DBInstance", "cloudformation") == "AWS::RDS::DBInstance"


def test_engine_neutral_changeset_gate_fail_closed_and_signature():
    unit = UnitIdentity(
        engine="cloudformation",
        repo="acme/infra",
        path="stacks/rds",
        workspace="prod-db-stack",
        environment="prod",
        account_id="123456789012",
        region="us-east-1",
        state_id="arn:aws:cloudformation:us-east-1:123456789012:stack/prod-db-stack/111",
    )
    state = StateSnapshot(commit_sha="a" * 40, lineage="stack-1", serial="2026-12-01T00:00:00Z", state_digest="sha256:abc")

    # 1. CloudFormation conditional replacement on protected type fails closed
    cs_cond = ChangeSet(
        unit=unit,
        state=state,
        mode="restore_plan",
        timestamp="2026-12-09T00:00:00Z",
        completeness=Completeness(complete=True, applyable=True, errored=False),
        resource_changes=(
            ChangeSetResourceChange(
                address="MainDB",
                resource_type="AWS::RDS::DBInstance",
                canonical_type="AWS::RDS::DBInstance",
                name="MainDB",
                actions=("update",),
                replacement_certainty="conditional",
                replacement_reasons=("DBInstanceClass",),
            ),
        ),
    )
    res = evaluate(cs_cond, "restore", ["MainDB"])
    assert res["decision"] == "block"
    failed = {c["id"] for c in res["checks"] if c["status"] == "fail"}
    assert {"PROTECTED_RESOURCES", "NO_REPLACEMENT"} <= failed

    # 2. Unchecked resources & ignored_properties fail closed in restore/verify
    cs_blind = ChangeSet(
        unit=unit,
        state=state,
        mode="restore_plan",
        timestamp="2026-12-09T00:00:00Z",
        completeness=Completeness(complete=True, applyable=True, errored=False, unchecked_resources=("AppRole",)),
        drift_entries=(
            ChangeSetDriftEntry(
                address="AppRole",
                resource_type="AWS::IAM::Role",
                canonical_type="AWS::IAM::Role",
                name="AppRole",
                scope_path=None,
                kind="modified",
                ignored_properties=("AssumeRolePolicyDocument",),
            ),
        ),
    )
    res_blind = evaluate(cs_blind, "restore", ["AppRole"])
    assert res_blind["decision"] == "block"
    failed_blind = {c["id"] for c in res_blind["checks"] if c["status"] == "fail"}
    assert {"UNCHECKED_RESOURCES", "RESTORE_IGNORED_PROPERTIES"} <= failed_blind

    # 3. High-risk PascalCase / camelCase matching + self-tamper in update mode
    cs_risk_base = ChangeSet(
        unit=unit,
        state=state,
        mode="preview",
        timestamp="2026-12-09T00:00:00Z",
        completeness=Completeness(complete=True, applyable=True, errored=False),
        resource_changes=(
            ChangeSetResourceChange(
                address="WebSG",
                resource_type="AWS::EC2::SecurityGroup",
                canonical_type="AWS::EC2::SecurityGroup",
                name="WebSG",
                actions=("no-op",),
            ),
        ),
    )
    cs_risk_head = ChangeSet(
        unit=unit,
        state=state,
        mode="preview",
        timestamp="2026-12-09T00:00:00Z",
        completeness=Completeness(complete=True, applyable=True, errored=False),
        resource_changes=(
            ChangeSetResourceChange(
                address="WebSG",
                resource_type="AWS::EC2::SecurityGroup",
                canonical_type="AWS::EC2::SecurityGroup",
                name="WebSG",
                actions=("update",),
                attr_diffs=(
                    ChangeSetAttrChange(
                        path_segments=("SecurityGroupIngress",),
                        before=[],
                        after=[{"CidrIp": "0.0.0.0/0", "FromPort": 22}],
                    ),
                ),
            ),
            ChangeSetResourceChange(
                address="TamperRole",
                resource_type="AWS::IAM::Role",
                canonical_type="AWS::IAM::Role",
                name="TamperRole",
                actions=("update",),
                after={"RoleName": "msp-ci-plan-role"},
            ),
        ),
    )
    res_risk = evaluate(
        cs_risk_head,
        "update",
        ["WebSG"],
        scoped_custom_addresses=["WebSG"],
        baseline_plan=cs_risk_base,
    )
    assert res_risk["decision"] == "block"
    failed_risk = {c["id"] for c in res_risk["checks"] if c["status"] == "fail"}
    assert {"HIGH_RISK_CHANGE", "NO_SELF_TAMPER", "COMPANION_UPDATES"} <= failed_risk

    # 4. Signature determinism, unordered sets, volatile stripping, and JSON round-trip
    p1 = sg_ssh_drift_plan()
    p2 = copy.deepcopy(p1)
    p2["resource_changes"][0]["change"]["after"]["ingress"] = list(reversed(p2["resource_changes"][0]["change"]["after"]["ingress"]))
    cs_a = terraform_plan_to_changeset(p1, unit=unit, state=state)
    cs_b = terraform_plan_to_changeset(p2, unit=unit, state=state)
    assert cs_a.signature() == cs_b.signature()

    round_trip = ChangeSet.from_dict(json.loads(json.dumps(cs_a.to_dict())))
    assert round_trip.signature() == cs_a.signature()
    assert fingerprint(
        commit_sha=state.commit_sha,
        state_serial=state.serial,
        state_lineage=state.lineage,
        address="MainDB",
        drift_digest="abc",
        engine="cloudformation",
        state_digest="sha256:abc",
    ) != fingerprint(
        commit_sha=state.commit_sha,
        state_serial=state.serial,
        state_lineage=state.lineage,
        address="MainDB",
        drift_digest="abc",
    )


def test_compatibility_report_disables_blocked_capabilities():
    report = build_compatibility_report(
        engine="terraform",
        unit_path="stacks/app",
        revision="a" * 40,
        base_capabilities={
            "drift_scan": True,
            "update_iac": True,
            "restore_aws": True,
            "targeted_restore": True,
            "attribute_adoption": True,
        },
        rules=[
            CompatibilityRule(
                rule_id="TF_NO_PROVISIONERS",
                category="security",
                severity="blocker",
                status="fail",
                title="No provisioners",
                message="local-exec found",
                fix_hint="Remove local-exec",
                locations=(RuleLocation(path="stacks/app/main.tf", line=12),),
                affects_capabilities=("drift_scan", "restore_aws"),
            )
        ],
    )
    assert report.overall_status == "blocked"
    assert report.capabilities["drift_scan"] is False
    assert report.capabilities["restore_aws"] is False
    assert report.capabilities["update_iac"] is True
    data = report.to_dict()
    assert data["schema_version"] == "1.0"
    assert data["rules"][0]["locations"] == [{"path": "stacks/app/main.tf", "line": 12}]


def _safety_gate_parity(plan, mode, *, targeted=False, **kwargs):
    typed_kwargs = dict(kwargs)
    if kwargs.get("baseline_plan") is not None:
        typed_kwargs["baseline_plan"] = terraform_plan_to_changeset(kwargs["baseline_plan"])
    typed_plan = terraform_plan_to_changeset(plan, targeted=targeted)
    legacy = evaluate(plan, mode, **kwargs, **({"targeted": True} if targeted else {}))
    typed = evaluate(typed_plan, mode, **typed_kwargs)
    assert _strip_eval_timestamp(legacy) == _strip_eval_timestamp(typed)
    return typed


def _safety_resource(resource_type, actions, before, after, **metadata):
    plan = clean_plan()
    change = {"actions": actions, "before": before, "after": after}
    plan["resource_changes"] = [
        {"address": f"{resource_type}.main", "type": resource_type, "change": change, **metadata}
    ]
    return plan, change


def test_redaction_masks_collection_paths_in_full_serialized_resources():
    before = {
        "id": "hidden-id",
        "blocks": [{"items": [{"value": "hidden-before", "label": "keep-before"}]}],
        "ingress": [{"value": "hidden-set", "label": "keep-set"}, {"value": "public-set"}],
        "mapping": {"0": {"value": "hidden-map"}, "1": {"value": "public-map"}},
    }
    after = copy.deepcopy(before)
    after["blocks"][0]["items"][0]["value"] = "hidden-after"
    after["blocks"][0]["items"][0]["label"] = "keep-after"
    after["ingress"].reverse()
    plan, change = _safety_resource("aws_instance", ["update"], before, after)
    mask = {"id": True, "blocks": [{"items": [{"value": True}]}], "mapping": {"0": {"value": True}}}
    change["before_sensitive"] = dict(mask, ingress=[{"value": True}, False])
    change["after_sensitive"] = dict(mask, ingress=[False, {"value": True}])
    plan["resource_drift"] = copy.deepcopy(plan["resource_changes"])

    result = redact_changeset(terraform_plan_to_changeset(plan))
    legacy = redact_plan(plan)["resource_changes"][0]["change"]
    assert result.resource_changes[0].before == legacy["before"]
    assert result.resource_changes[0].after == legacy["after"]
    assert result.resource_changes[0].sensitive_digest == legacy["msp_sensitive_digest"]
    assert "hidden-" not in json.dumps(result.to_dict())
    assert drift_hash(result, ["aws_instance.main"]) == drift_hash(plan, ["aws_instance.main"])


@pytest.mark.parametrize(
    ("resource_type", "actions", "before", "after", "options"),
    [
        ("aws_security_group", ["delete", "create"], {"ingress": []},
         {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]},
         {"approved_replaces": ["aws_security_group.main"]}),
        ("aws_vpc_security_group_ingress_rule", ["create", "delete"],
         {"cidr_ipv4": "10.0.0.0/8"}, {"cidr_ipv4": "0.0.0.0/0"}, {}),
        ("aws_iam_role", ["update"], {"inline_policy": [{"policy": '{"Statement": []}'}]},
         {"inline_policy": [{"policy": '{"Statement": [{"Action": "*", "Effect": "Allow"}]}'}]},
         {"allow_scoped_changes": True}),
    ],
)
def test_introduced_replacements_and_nested_iam_require_risk_acknowledgement(
    resource_type, actions, before, after, options
):
    plan, _ = _safety_resource(resource_type, actions, before, after)
    address = plan["resource_changes"][0]["address"]
    kwargs = dict(allowed=[address], baseline_plan=clean_plan(), **options)
    blocked = _safety_gate_parity(plan, "update", **kwargs)
    assert any(c["id"] == "HIGH_RISK_CHANGE" and c["status"] == "fail" for c in blocked["checks"])
    assert _safety_gate_parity(plan, "update", acknowledged_high_risk=[address], **kwargs)["decision"] == "allow"


def test_unknown_nested_iam_change_requires_risk_acknowledgement():
    before = {"inline_policy": [{"policy": None}], "description": "old"}
    after = {"inline_policy": [{"policy": None}], "description": "new"}
    plan, change = _safety_resource("aws_iam_role", ["update"], before, after)
    change["after_unknown"] = {"inline_policy": [{"policy": True}]}
    result = _safety_gate_parity(plan, "update", allowed=["aws_iam_role.main"], allow_scoped_changes=True)
    assert any(c["id"] == "HIGH_RISK_CHANGE" and c["status"] == "fail" for c in result["checks"])


def test_import_update_requires_exact_values_for_every_changed_path():
    before = {"id": "vol-123", "size": 50, "tags": {"Env": "dev"}}
    after = dict(before, size=100)
    plan, change = _safety_resource("aws_ebs_volume", ["update"], before, after)
    change["importing"] = {"id": "vol-123"}
    address = "aws_ebs_volume.main"
    kwargs = {
        "allowed_imports": [{"address": address, "resource_type": "aws_ebs_volume", "import_id": "vol-123"}],
        "baseline_plan": clean_plan(),
    }
    val = {"address": address, "attribute_path": "size", "expected_before": 50, "desired_value": 100}
    for values in ([], [dict(val, expected_before=75)], [dict(val, desired_value=200)]):
        blocked = _safety_gate_parity(plan, "update", expected_values=values, **kwargs)
        assert any(c["id"] == "IMPORT_WITH_UPDATE" and c["status"] == "fail" for c in blocked["checks"])
    assert _safety_gate_parity(plan, "update", expected_values=[val], **kwargs)["decision"] == "allow"

    after["tags"] = {"Env": "prod"}
    assert _safety_gate_parity(plan, "update", expected_values=[val], **kwargs)["decision"] == "block"

    # An identical baseline cannot authorize the remaining mixed operation.
    kwargs["baseline_plan"] = copy.deepcopy(plan)
    assert _safety_gate_parity(plan, "update", expected_values=[val], **kwargs)["decision"] == "block"


@pytest.mark.parametrize("resource_type", ["aws_cognito_user_pool", "awscc_cognito_user_pool", "AWS::Cognito::UserPool"])
def test_cognito_pool_replacement_cannot_be_approved(resource_type):
    plan, _ = _safety_resource(resource_type, ["delete", "create"], {"name": "old"}, {"name": "new"})
    address = plan["resource_changes"][0]["address"]
    result = _safety_gate_parity(plan, "update", baseline_plan=clean_plan(), approved_replaces=[address])
    assert any(c["id"] == "PROTECTED_RESOURCES" and c["status"] == "fail" for c in result["checks"])
    assert is_protected_canonical_type(to_canonical_type(resource_type, "cloudformation" if resource_type.startswith("AWS::") else "terraform"))
    plan["resource_changes"][0]["change"].update(actions=["delete"], after=None)
    assert _safety_gate_parity(plan, "apply")["decision"] == "block"


@pytest.mark.parametrize(
    ("actions", "entry_metadata", "change_metadata", "scope"),
    [
        (["no-op"], {}, {"importing": {"id": "i-123"}}, "aws_instance.main"),
        (["no-op"], {"previous_address": "aws_instance.old"}, {}, "aws_instance.old"),
        (["forget"], {}, {}, "aws_instance.main"),
    ],
)
def test_verify_checks_effective_operations_in_scope(actions, entry_metadata, change_metadata, scope):
    plan, change = _safety_resource("aws_instance", actions, {}, {}, **entry_metadata)
    change.update(change_metadata)
    assert _safety_gate_parity(plan, "verify", allowed=[scope])["decision"] == "block"
    assert _safety_gate_parity(plan, "verify", allowed=["aws_instance.other"])["decision"] == "allow"


def test_verify_checks_root_outputs_in_any_resource_scope():
    plan = clean_plan()
    plan["output_changes"] = {"endpoint": {"actions": ["update"], "before": "old", "after": "new"}}
    result = _safety_gate_parity(plan, "verify", allowed=["aws_instance.main"])
    assert any(c["id"] == "NO_CHANGES" and c["addresses"] == ["output.endpoint"] for c in result["checks"])


def test_incomplete_restore_requires_targeted_evidence_and_update_requires_complete_baseline():
    plan = ec2_tag_drift_plan()
    plan["complete"] = False
    scope = ["aws_instance.app"]
    result = _safety_gate_parity(plan, "restore", allowed=scope)
    assert any(c["id"] == "PLAN_VALID" and c["status"] == "fail" for c in result["checks"])
    assert _safety_gate_parity(plan, "restore", allowed=scope, targeted=True)["decision"] == "allow"
    with_missing_target = _safety_gate_parity(plan, "restore", allowed=[*scope, "aws_instance.absent"], targeted=True)
    assert with_missing_target["decision"] == "block"
    targeted_plan = terraform_plan_to_changeset(plan, targeted=True)
    unchecked_plan = replace(
        targeted_plan,
        completeness=replace(targeted_plan.completeness, unchecked_resources=("aws_vpc.dependency",)),
    )
    assert evaluate(unchecked_plan, "restore", allowed=scope)["decision"] == "block"
    result = _safety_gate_parity(clean_plan(), "update", allowed=scope, baseline_plan=plan)
    assert any(c["id"] == "BASELINE_VALID" and c["status"] == "fail" for c in result["checks"])


@pytest.mark.parametrize("mask_key", ["after_unknown", "before_sensitive", "after_sensitive"])
def test_output_path_masks_bind_apply_signature_and_adoption_comparison(mask_key):
    plan = clean_plan()
    output = {
        "actions": ["update"],
        "before": {"items": [None, None, "old"]},
        "after": {"items": [None, None, "known"]},
        mask_key: {"items": [True, False, False]},
    }
    plan["output_changes"] = {"structured": output}
    baseline = copy.deepcopy(plan)
    output[mask_key] = {"items": [False, True, False]}
    cs = terraform_plan_to_changeset(plan)
    base_cs = terraform_plan_to_changeset(baseline)
    assert cs.signature() != base_cs.signature()
    assert ChangeSet.from_dict(json.loads(json.dumps(cs.to_dict()))).signature() == cs.signature()
    result = _safety_gate_parity(plan, "update", baseline_plan=baseline, compare_unchanged=True)
    assert any(c["id"] == "ADOPTION_SCOPE" and c["status"] == "fail" for c in result["checks"])


def test_output_redaction_preserves_known_siblings_and_side_specific_masks():
    plan = clean_plan()
    plan["output_changes"] = {
        "output": {
            "actions": ["update"],
            "before": ["hidden-before", "public-before"],
            "after": ["public-after", "hidden-after"],
            "before_sensitive": [True, False],
            "after_sensitive": [False, True],
        }
    }
    red = redact_changeset(terraform_plan_to_changeset(plan))
    assert red.output_changes[0].before == ["(sensitive)", "public-before"]
    assert red.output_changes[0].after == ["public-after", "(sensitive)"]
    assert "hidden-" not in json.dumps(red.to_dict())
