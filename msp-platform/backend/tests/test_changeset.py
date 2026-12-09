"""Parity and engine-neutral unit tests for ChangeSet, resource_types, risk, and compatibility."""

from __future__ import annotations

import copy
import json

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
