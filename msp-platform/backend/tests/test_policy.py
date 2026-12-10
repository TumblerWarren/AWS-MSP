"""Exhaustive unit & negative-safety tests for msp_policy (plan, drift, redaction, gate)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from msp_policy import (
    REDACTED,
    drift_entries,
    drift_hash,
    evaluate,
    fingerprint,
    redact_plan,
    to_markdown,
)
from msp_policy.redact import contains_unredacted_secret
from msp_policy.adoption import known
from msp_policy.static_check import adoption_suppression_errors
from msp_policy.workspace import _compare, _review, _target_args

from app.demo_fixtures import (
    clean_plan,
    combined_demo_plan,
    ec2_tag_drift_plan,
    rds_retention_drift_plan,
    sg_ssh_drift_plan,
)


@pytest.fixture
def tag_adoption():
    api = 'module.compute.aws_instance.app["api"]'
    worker = 'module.compute.aws_instance.app["worker"]'
    key = "team.owner/primary"

    def change(address, before, after, *, masks=None):
        return {
            "address": address,
            "type": "aws_instance",
            "change": {
                "actions": ["update"] if before != after else ["no-op"],
                "before": copy.deepcopy(before),
                "after": copy.deepcopy(after),
                "after_unknown": masks or {},
            },
        }

    def values(kind, tag, team):
        return {"instance_type": kind, "tags": {key: tag, "Team": team}, "tags_all": {key: tag, "Team": team}}

    intended = values("t3.small", "platform", "platform")
    live = values("t3.large", "payments", "operations")
    baseline = {
        "complete": True,
        "resource_drift": [change(api, intended, live), change(worker, intended, live)],
        "resource_changes": [change(api, live, intended, masks={"tags": {}}), change(worker, live, intended)],
    }
    candidate = copy.deepcopy(baseline)
    update = candidate["resource_changes"][0]["change"]
    update["after_unknown"] = {}
    for attr in ("tags", "tags_all"):
        update["after"][attr][key] = "payments"
    intent = [
        {"address": api, "path": [attr, key], "intended": "platform", "live": "payments"}
        for attr in ("tags", "tags_all")
    ]
    return baseline, candidate, intent, api, key


def test_attribute_adoption_keeps_other_drift(tag_adoption):
    baseline, candidate, intent, api, _ = tag_adoption
    result = evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent)
    assert result["decision"] == "allow"
    assert result["summary"]["update"] == 2


def test_adopt_instance_type_without_adopting_sibling_or_other_instance(tag_adoption):
    baseline, _, _, api, _ = tag_adoption
    candidate = copy.deepcopy(baseline)
    candidate["resource_changes"][0]["change"]["after"]["instance_type"] = "t3.large"
    intent = [{"address": api, "path": ["instance_type"], "intended": "t3.small", "live": "t3.large"}]
    assert evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "allow"
    candidate["resource_changes"][1]["change"]["after"]["instance_type"] = "t3.large"
    assert evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "block"


@pytest.mark.parametrize("field", ["container_definitions", "settings_json"])
def test_adopt_structured_settings_can_clear_but_never_require_a_replacement(field):
    address = 'module.services.aws_ecs_task_definition.app["api"]'
    old = '[{"name":"api","memory":256}]'
    live = '[{"name":"api","memory":512}]'
    live_formatted = '[{"memory": 512, "name": "api"}]'
    resource = {
        "address": address, "type": "aws_ecs_task_definition",
        "action_reason": "replace_because_cannot_update",
        "change": {
            "actions": ["delete", "create"], "replace_paths": [[field]],
            "before": {field: live, "id": "task:1"},
            "after": {field: old}, "after_unknown": {"id": True},
        },
    }
    configuration = {
        "root_module": {"module_calls": {"services": {"module": {
            "resources": [{"address": "aws_ecs_task_definition.app", "expressions": {field: {}}}],
        }}}},
    }
    drift = {"address": address, "change": {"before": {field: old}, "after": {field: live}}}
    baseline = {"resource_changes": [resource], "resource_drift": [drift], "configuration": configuration}
    candidate = copy.deepcopy(baseline)
    head = candidate["resource_changes"][0]
    del head["action_reason"]
    head["change"] = {
        "actions": ["no-op"], "before": {field: live, "id": "task:1"},
        "after": {field: live_formatted, "id": "task:1"},
    }
    intent = [{"address": address, "path": [field], "intended": old, "live": live_formatted}]

    def verdict():
        return evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"]

    assert verdict() == "allow"
    head["change"]["after"]["id"] = "task:2"
    assert verdict() == "block"
    head["change"]["after"]["id"] = "task:1"
    head["change"]["actions"] = ["delete", "create"]
    assert verdict() == "block"
    head["change"]["actions"] = ["no-op"]
    resource["change"]["replace_paths"].append(["cpu"])
    assert verdict() == "block"
    assert not known('[{"environment":[{"name":"DB_PASSWORD","value":"(sensitive)"}]}]')


def test_adopt_structured_value_checks_nested_types():
    address = "terraform_data.settings"
    field = "input"
    intended = [{"enabled": False}]
    live = [{"enabled": True}]
    baseline = {
        "resource_drift": [{"address": address, "change": {"before": {field: intended}, "after": {field: live}}}],
        "resource_changes": [{
            "address": address, "type": "terraform_data",
            "change": {"actions": ["update"], "before": {field: live}, "after": {field: intended}},
        }],
    }
    candidate = copy.deepcopy(baseline)
    planned = candidate["resource_changes"][0]["change"]
    planned["actions"] = ["no-op"]
    planned["after"][field] = [{"enabled": 1}]
    intent = [{"address": address, "path": [field], "intended": intended, "live": live}]
    result = evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert any(check["id"] == "ADOPTION_OUTCOME" for check in result["checks"])


@pytest.mark.parametrize(("resource_index", "path", "value", "code"), [
    (0, ("instance_type",), "t3.large", "ADOPTION_SCOPE"),
    (0, ("tags", "Team"), "operations", "ADOPTION_SCOPE"),
    (1, ("tags", "team.owner/primary"), "payments", "ADOPTION_SCOPE"),
    (0, ("tags_all", "team.owner/primary"), "coupons", "ADOPTION_OUTCOME"),
])
def test_attribute_adoption_blocks_added_or_cleared_unapproved_drift(tag_adoption, resource_index, path, value, code):
    baseline, candidate, intent, api, _ = tag_adoption
    resource = candidate["resource_changes"][resource_index]
    obj = resource["change"]["after"]
    for part in path[:-1]:
        obj = obj[part]
    obj[path[-1]] = value
    result = evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent)
    assert result["decision"] == "block"
    check = next(c for c in result["checks"] if c["id"] == code)
    assert check["addresses"] == [resource["address"] + "".join(f'["{part}"]' for part in path)]
    assert value not in check["message"]


def test_attribute_adoption_allows_one_inherited_tag_override(tag_adoption):
    baseline, candidate, intent, api, key = tag_adoption
    baseline["resource_drift"][0]["change"]["before"]["tags"].pop(key)
    baseline["resource_changes"][0]["change"]["after"]["tags"].pop(key)
    result = evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent[1:])
    assert result["decision"] == "allow"
    candidate["resource_changes"][0]["change"]["after_unknown"] = {"tags_all": {key: True}}
    result = evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent[1:])
    assert result["decision"] == "block"


def test_attribute_adoption_requires_current_baseline_and_companion_delta_check(tag_adoption):
    baseline, candidate, intent, api, key = tag_adoption
    assert evaluate(candidate, "update", [api], approved_adoptions=intent)["decision"] == "block"
    baseline["resource_drift"][0]["change"]["after"]["tags_all"][key] = "other"
    stale = evaluate(candidate, "update", [api], baseline_plan=baseline, approved_adoptions=intent)
    assert any(check["id"] == "ADOPTION_EVIDENCE" for check in stale["checks"])
    assert evaluate(baseline, "update", baseline_plan=baseline, compare_unchanged=True)["decision"] == "allow"
    assert evaluate(candidate, "update", baseline_plan=baseline, compare_unchanged=True)["decision"] == "block"


def _ec2_optional_computed_plans():
    address = "aws_instance.app"
    baseline = {
        "complete": True,
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": address,
                        "expressions": {
                            "instance_type": {"constant_value": "t3.small"},
                        },
                    }
                ]
            }
        },
        "resource_drift": [
            {
                "address": address,
                "type": "aws_instance",
                "change": {
                    "actions": ["update"],
                    "before": {"ebs_optimized": False, "instance_type": "t3.small"},
                    "after": {"ebs_optimized": True, "instance_type": "t3.micro"},
                },
            }
        ],
        "resource_changes": [
            {
                "address": address,
                "type": "aws_instance",
                "change": {
                    "actions": ["update"],
                    "before": {"ebs_optimized": True, "instance_type": "t3.micro"},
                    "after": {"ebs_optimized": True, "instance_type": "t3.small"},
                },
            }
        ],
    }
    candidate = copy.deepcopy(baseline)
    candidate["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "constant_value": True
    }
    intent = [{"address": address, "path": ["ebs_optimized"], "intended": False, "live": True}]
    return address, baseline, candidate, intent


def test_adopt_optional_computed_attribute_with_configured_sibling_restore():
    address, baseline, candidate, intent = _ec2_optional_computed_plans()
    assert evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "allow"

    # Fake no-op PR (omits ebs_optimized from candidate configuration) must block.
    fake_noop = copy.deepcopy(baseline)
    res_noop = evaluate(fake_noop, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res_noop["decision"] == "block"
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in res_noop["checks"])

    # Setting ebs_optimized = null instead of true must block.
    fake_null = copy.deepcopy(baseline)
    fake_null["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "constant_value": None
    }
    res_null = evaluate(fake_null, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res_null["decision"] == "block"
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in res_null["checks"])

    # Planning wrong value (False instead of True) must block.
    wrong_val = copy.deepcopy(candidate)
    wrong_val["resource_changes"][0]["change"]["after"]["ebs_optimized"] = False
    res_wrong = evaluate(wrong_val, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res_wrong["decision"] == "block"
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in res_wrong["checks"])

    # Unapproved sibling adoption must block with ADOPTION_SCOPE.
    sibling_adopted = copy.deepcopy(candidate)
    sibling_adopted["resource_changes"][0]["change"]["after"]["instance_type"] = "t3.micro"
    res_scope = evaluate(sibling_adopted, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res_scope["decision"] == "block"
    assert any(c["id"] == "ADOPTION_SCOPE" for c in res_scope["checks"])

    # Missing configuration in baseline must fail closed with ADOPTION_EVIDENCE.
    no_cfg_base = copy.deepcopy(baseline)
    del no_cfg_base["configuration"]
    res_nocfg = evaluate(candidate, "update", [address], baseline_plan=no_cfg_base, approved_adoptions=intent)
    assert res_nocfg["decision"] == "block"
    assert any(c["id"] == "ADOPTION_EVIDENCE" for c in res_nocfg["checks"])


def test_adopt_only_optional_computed_drift_noop_plan():
    address = "aws_instance.app"
    baseline = {
        "complete": True,
        "configuration": {"root_module": {"resources": [{"address": address, "expressions": {}}]}},
        "resource_drift": [
            {
                "address": address,
                "type": "aws_instance",
                "change": {"actions": ["update"], "before": {"ebs_optimized": False}, "after": {"ebs_optimized": True}},
            }
        ],
        "resource_changes": [
            {
                "address": address,
                "type": "aws_instance",
                "change": {"actions": ["no-op"], "before": {"ebs_optimized": True}, "after": {"ebs_optimized": True}},
            }
        ],
    }
    candidate = copy.deepcopy(baseline)
    candidate["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {"constant_value": True}
    intent = [{"address": address, "path": ["ebs_optimized"], "intended": False, "live": True}]

    assert evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "allow"

    mutated = copy.deepcopy(candidate)
    mutated["resource_changes"][0]["change"]["actions"] = ["update"]
    res = evaluate(mutated, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res["decision"] == "block"
    assert any(c["id"] == "ADOPTION_SCOPE" for c in res["checks"])


def test_adopt_optional_computed_and_configured_attribute_together():
    address, baseline, candidate, ebs_intent = _ec2_optional_computed_plans()
    candidate["configuration"]["root_module"]["resources"][0]["expressions"]["instance_type"] = {
        "constant_value": "t3.micro"
    }
    rc = candidate["resource_changes"][0]["change"]
    rc["actions"] = ["no-op"]
    rc["after"]["instance_type"] = "t3.micro"
    intent = ebs_intent + [
        {"address": address, "path": ["instance_type"], "intended": "t3.small", "live": "t3.micro"}
    ]
    assert evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "allow"


def test_adopt_blocks_hardcoded_literal_with_suppressed_drift():
    address, baseline, candidate, intent = _ec2_optional_computed_plans()
    baseline["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "constant_value": False
    }
    res = evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res["decision"] == "block"
    assert any(c["id"] == "ADOPTION_EVIDENCE" for c in res["checks"])


def test_adopt_nested_block_omitted_sub_attribute():
    address = "aws_instance.app"
    old_block = [{"http_endpoint": "enabled", "http_put_response_hop_limit": 1}]
    live_block = [{"http_endpoint": "enabled", "http_put_response_hop_limit": 2}]
    baseline = {
        "complete": True,
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": address,
                        "expressions": {
                            "metadata_options": [{"http_endpoint": {"constant_value": "enabled"}}],
                        },
                    }
                ]
            }
        },
        "resource_drift": [
            {
                "address": address,
                "type": "aws_instance",
                "change": {"actions": ["update"], "before": {"metadata_options": old_block}, "after": {"metadata_options": live_block}},
            }
        ],
        "resource_changes": [
            {
                "address": address,
                "type": "aws_instance",
                "change": {"actions": ["no-op"], "before": {"metadata_options": live_block}, "after": {"metadata_options": live_block}},
            }
        ],
    }
    intent = [{"address": address, "path": ["metadata_options"], "intended": old_block, "live": live_block}]

    candidate = copy.deepcopy(baseline)
    candidate["configuration"]["root_module"]["resources"][0]["expressions"]["metadata_options"][0][
        "http_put_response_hop_limit"
    ] = {"constant_value": 2}
    assert evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "allow"

    # Unchanged block must block.
    res_unchanged = evaluate(copy.deepcopy(baseline), "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res_unchanged["decision"] == "block"
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in res_unchanged["checks"])

    # Setting omitted sub-attribute to null must block.
    null_sub = copy.deepcopy(baseline)
    null_sub["configuration"]["root_module"]["resources"][0]["expressions"]["metadata_options"][0][
        "http_put_response_hop_limit"
    ] = {"constant_value": None}
    res_null = evaluate(null_sub, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res_null["decision"] == "block"
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in res_null["checks"])


def test_adopt_optional_computed_via_nullable_root_variable():
    address, baseline, _, intent = _ec2_optional_computed_plans()
    baseline["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "references": ["var.ebs_optimized"]
    }
    baseline["configuration"]["root_module"]["variables"] = {"ebs_optimized": {"default": None}}
    baseline["variables"] = {"ebs_optimized": {"value": None}}

    candidate = copy.deepcopy(baseline)
    candidate["variables"]["ebs_optimized"] = {"value": True}
    assert evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "allow"

    # Leaving var.ebs_optimized unchanged while adding an unrelated variable must block.
    unrelated = copy.deepcopy(baseline)
    unrelated["variables"]["unrelated"] = {"value": "noise"}
    res = evaluate(unrelated, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res["decision"] == "block"
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in res["checks"])


def test_adopt_optional_computed_with_pending_sibling_replacement():
    address = "aws_instance.app"
    baseline = {
        "complete": True,
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": address,
                        "expressions": {"ami": {"constant_value": "ami-new"}},
                    }
                ]
            }
        },
        "resource_drift": [
            {
                "address": address,
                "type": "aws_instance",
                "change": {
                    "actions": ["update"],
                    "before": {"ebs_optimized": False, "ami": "ami-old"},
                    "after": {"ebs_optimized": True, "ami": "ami-old"},
                },
            }
        ],
        "resource_changes": [
            {
                "address": address,
                "type": "aws_instance",
                "action_reason": "replace_because_cannot_update",
                "change": {
                    "actions": ["delete", "create"],
                    "replace_paths": [["ami"]],
                    "before": {"ebs_optimized": True, "ami": "ami-old", "id": "i-1"},
                    "after": {"ami": "ami-new"},
                    "after_unknown": {"ebs_optimized": True, "id": True},
                },
            }
        ],
    }
    candidate = copy.deepcopy(baseline)
    candidate["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {"constant_value": True}
    rc = candidate["resource_changes"][0]["change"]
    rc["after"]["ebs_optimized"] = True
    rc["after_unknown"] = {"id": True}
    intent = [{"address": address, "path": ["ebs_optimized"], "intended": False, "live": True}]

    assert evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "allow"

    # Clearing after_unknown on an unapproved attribute (id) must block with ADOPTION_SCOPE.
    bad_unknown = copy.deepcopy(candidate)
    bad_unknown["resource_changes"][0]["change"]["after_unknown"] = {}
    bad_unknown["resource_changes"][0]["change"]["after"]["id"] = "i-1"
    res = evaluate(bad_unknown, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res["decision"] == "block"
    assert any(c["id"] == "ADOPTION_SCOPE" for c in res["checks"])


@pytest.mark.parametrize("old_value", ["payments", ""])
def test_last_tag_deletion_is_reported_at_the_literal_key(old_value):
    raw = {"resource_drift": [{
        "address": "aws_instance.app",
        "type": "aws_instance",
        "change": {
            "actions": ["update"],
            "before": {"tags": {"team.owner/primary": old_value}},
            "after": {"tags": None},
        },
    }]}
    change = drift_entries(raw)[0].changes[0]
    assert (change.path, change.before, change.after) == ("tags.team.owner/primary", old_value, None)


@pytest.mark.parametrize(("content", "filename"), [
    ('lifecycle { ignore_changes = [tags["Owner"]] }', "instances.tf"),
    (r'{"lifecycle":{"\u0069gnore_changes":["tags"]}}', "instances.tf.json"),
    ("", "instance_override.tf"),
])
def test_adoption_static_check_rejects_suppression(content, filename):
    assert adoption_suppression_errors(content, f"stacks/ec2/{filename}")


def test_redaction_strips_prior_state_and_secrets():
    raw = combined_demo_plan()
    redacted = redact_plan(raw)

    assert redacted["msp_redacted"] is True
    assert "prior_state" not in redacted
    assert not contains_unredacted_secret(
        redacted,
        ["SUPER_SECRET_DB_PASSWORD_123", "sensitive-bootstrap-token-xyz", "SHOULD_ALWAYS_BE_REDACTED"],
    )

    # Sensitive fields are replaced with REDACTED marker, while non-sensitive metadata survives
    rds_drift = next(d for d in redacted["resource_drift"] if d["address"] == "aws_db_instance.main")
    assert rds_drift["change"]["before"]["password"] == REDACTED
    assert rds_drift["change"]["before"]["manage_master_user_password"] is True
    assert rds_drift["change"]["before"]["backup_retention_period"] == 1
    assert rds_drift["change"]["after"]["backup_retention_period"] == 7


def test_drift_extraction_filters_volatile_and_tags_all_duplicates():
    redacted = redact_plan(combined_demo_plan())
    entries = {e.address: e for e in drift_entries(redacted)}
    assert set(entries) == {"aws_security_group.app", "aws_instance.app", "aws_db_instance.main"}

    # EC2 tags_all.Owner should be deduplicated against tags.Owner
    ec2_paths = [c.path for c in entries["aws_instance.app"].changes]
    assert ec2_paths == ["tags.Owner"]

    # RDS latest_restorable_time is volatile and must not show up as drift
    rds_paths = [c.path for c in entries["aws_db_instance.main"].changes]
    assert rds_paths == ["backup_retention_period"]


def test_drift_hash_is_order_insensitive_and_sensitive_to_real_changes():
    p1 = redact_plan(sg_ssh_drift_plan())
    p2 = copy.deepcopy(p1)
    # Reverse ingress order in p2 -> canonical drift_hash must still match
    p2["resource_drift"][0]["change"]["after"]["ingress"].reverse()
    assert drift_hash(p1, ["aws_security_group.app"]) == drift_hash(p2, ["aws_security_group.app"])

    # Mutate port 22 -> 2222 -> drift_hash must change (stale evidence detection)
    p3 = copy.deepcopy(p1)
    p3["resource_drift"][0]["change"]["after"]["ingress"][1]["from_port"] = 2222
    assert drift_hash(p1, ["aws_security_group.app"]) != drift_hash(p3, ["aws_security_group.app"])


def test_policy_gate_allows_in_scope_restore():
    plan = redact_plan(sg_ssh_drift_plan())
    dh = drift_hash(plan, ["aws_security_group.app"])
    res = evaluate(
        plan,
        mode="restore",
        allowed=["aws_security_group.app"],
        expected_drift_hash=dh,
        expected_commit="abc12345",
        actual_commit="abc12345",
    )
    assert res["decision"] == "allow"
    md = to_markdown(res)
    assert "ALLOWED" in md


def test_policy_gate_blocks_out_of_scope_blast_radius():
    # Combined plan changes SG + EC2 + RDS, but engineer only approved SG
    plan = redact_plan(combined_demo_plan())
    res = evaluate(plan, mode="restore", allowed=["aws_security_group.app"])
    assert res["decision"] == "block"
    scope = next(c for c in res["checks"] if c["id"] == "SCOPE")
    assert scope["status"] == "fail"
    assert "aws_instance.app" in scope["addresses"]
    assert "aws_db_instance.main" in scope["addresses"]


def test_policy_gate_blocks_rds_replacement_even_if_in_scope():
    plan = redact_plan(rds_retention_drift_plan())
    plan["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
    res = evaluate(plan, mode="restore", allowed=["aws_db_instance.main"])
    assert res["decision"] == "block"
    failed_ids = {c["id"] for c in res["checks"] if c["status"] == "fail"}
    assert "PROTECTED_RESOURCES" in failed_ids
    assert "NO_REPLACEMENT" in failed_ids


def test_policy_gate_blocks_stale_evidence_and_stale_commit():
    plan = redact_plan(sg_ssh_drift_plan())
    res = evaluate(
        plan,
        mode="restore",
        allowed=["aws_security_group.app"],
        expected_drift_hash="0" * 64,
        expected_commit="oldsha111",
        actual_commit="newsha222",
    )
    assert res["decision"] == "block"
    failed_ids = {c["id"] for c in res["checks"] if c["status"] == "fail"}
    assert "STALE_EVIDENCE" in failed_ids
    assert "STALE_COMMIT" in failed_ids


def test_policy_gate_update_mode_requires_zero_changes():
    dirty = redact_plan(ec2_tag_drift_plan())
    assert evaluate(dirty, mode="update")["decision"] == "block"

    clean = redact_plan(clean_plan())
    assert evaluate(clean, mode="update")["decision"] == "allow"
    assert evaluate(clean, mode="verify")["decision"] == "allow"


def test_fingerprint_changes_when_state_serial_or_commit_changes():
    fp1 = fingerprint(commit_sha="aaa", state_serial=4, state_lineage="lin", address="a.b", drift_digest="h1")
    fp2 = fingerprint(commit_sha="aaa", state_serial=5, state_lineage="lin", address="a.b", drift_digest="h1")
    fp3 = fingerprint(commit_sha="bbb", state_serial=4, state_lineage="lin", address="a.b", drift_digest="h1")
    assert len({fp1, fp2, fp3}) == 3


def test_cli_redact_and_gate_exit_codes(tmp_path: Path):
    raw_file = tmp_path / "raw.json"
    red_file = tmp_path / "red.json"
    pol_file = tmp_path / "pol.json"
    raw_file.write_text(json.dumps(sg_ssh_drift_plan()), encoding="utf-8")

    r1 = subprocess.run(
        [sys.executable, "-m", "msp_policy", "redact", "--in", str(raw_file), "--out", str(red_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r1.returncode == 0

    # Allowed restore -> exit 0
    r2 = subprocess.run(
        [
            sys.executable, "-m", "msp_policy", "gate",
            "--plan", str(red_file),
            "--mode", "restore",
            "--allowed", '["aws_security_group.app"]',
            "--out", str(pol_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r2.returncode == 0

    # Blocked restore (wrong scope) -> exit 2
    r3 = subprocess.run(
        [
            sys.executable, "-m", "msp_policy", "gate",
            "--plan", str(red_file),
            "--mode", "restore",
            "--allowed", '["aws_instance.app"]',
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r3.returncode == 2


def test_workspace_compare_ignores_ephemeral_metadata_and_ordering(tmp_path: Path):
    reviewed = combined_demo_plan()
    reviewed["timestamp"] = "2026-11-28T09:00:00Z"
    reviewed["planned_values"] = {"root_module": {"resources": [{"address": "data.aws_ami.al2023", "mode": "data"}]}}
    reviewed["relevant_attributes"] = [
        {"resource": "aws_instance.app", "attribute": ["tags"]},
        {"resource": "aws_security_group.app", "attribute": ["ingress"]},
    ]
    reviewed["resource_changes"].append(
        {
            "address": "data.aws_ami.al2023",
            "mode": "data",
            "type": "aws_ami",
            "name": "al2023",
            "change": {
                "actions": ["read"],
                "before": None,
                "after": {
                    "last_launched_time": "2026-11-28T08:00:00Z",
                    "block_device_mappings": [{"device_name": "/dev/xvda"}, {"device_name": "/dev/xvdb"}],
                },
            },
        }
    )

    fresh = copy.deepcopy(reviewed)
    fresh["timestamp"] = "2026-11-28T09:05:12Z"
    fresh["prior_state"] = {"values": {"root_module": {"resources": [{"values": {"password": "OTHER_VALUE"}}]}}}
    fresh["planned_values"] = {"root_module": {"resources": [{"address": "data.aws_vpc.network", "mode": "data"}]}}
    fresh["relevant_attributes"].reverse()
    fresh["resource_changes"][-1]["change"]["after"]["last_launched_time"] = "2026-11-28T09:05:00Z"
    fresh["resource_changes"][-1]["change"]["after"]["block_device_mappings"].reverse()
    # Reverse SG ingress list order in both drift and changes
    fresh["resource_drift"][0]["change"]["after"]["ingress"].reverse()
    fresh["resource_changes"][0]["change"]["before"]["ingress"].reverse()
    # Mutate volatile RDS attribute
    fresh["resource_drift"][2]["change"]["after"]["latest_restorable_time"] = "2026-11-28T09:05:00Z"
    fresh["resource_changes"][2]["change"]["before"]["latest_restorable_time"] = "2026-11-28T09:05:00Z"

    rev_file = tmp_path / "reviewed.json"
    fresh_file = tmp_path / "fresh.json"
    rev_file.write_text(json.dumps(reviewed), encoding="utf-8")
    fresh_file.write_text(json.dumps(fresh), encoding="utf-8")

    _compare(str(rev_file), str(fresh_file))


def test_workspace_compare_blocks_real_plan_or_drift_changes(tmp_path: Path):
    reviewed = ec2_tag_drift_plan()
    rev_file = tmp_path / "reviewed.json"
    fresh_file = tmp_path / "fresh.json"
    rev_file.write_text(json.dumps(reviewed), encoding="utf-8")

    # 1. Mutate a real managed attribute value
    mutated_attr = copy.deepcopy(reviewed)
    mutated_attr["resource_changes"][0]["change"]["before"]["tags"]["Owner"] = "someone-else"
    fresh_file.write_text(json.dumps(mutated_attr), encoding="utf-8")
    with pytest.raises(SystemExit) as exc1:
        _compare(str(rev_file), str(fresh_file))
    assert "resource_changes" in str(exc1.value)
    assert "aws_instance.app" in str(exc1.value)

    # 2. Change action from update to delete/create (replace)
    mutated_action = copy.deepcopy(reviewed)
    mutated_action["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
    fresh_file.write_text(json.dumps(mutated_action), encoding="utf-8")
    with pytest.raises(SystemExit) as exc2:
        _compare(str(rev_file), str(fresh_file))
    assert "resource_changes" in str(exc2.value)

    # 3. Add a second managed resource change
    extra_change = copy.deepcopy(reviewed)
    extra_change["resource_changes"].extend(sg_ssh_drift_plan()["resource_changes"])
    fresh_file.write_text(json.dumps(extra_change), encoding="utf-8")
    with pytest.raises(SystemExit) as exc3:
        _compare(str(rev_file), str(fresh_file))
    assert "aws_security_group.app" in str(exc3.value)

    # 4. Incomplete plan
    incomplete = copy.deepcopy(reviewed)
    incomplete["complete"] = False
    fresh_file.write_text(json.dumps(incomplete), encoding="utf-8")
    with pytest.raises(SystemExit) as exc4:
        _compare(str(rev_file), str(fresh_file))
    assert "errored or incomplete" in str(exc4.value)



def test_target_args_validates_and_rejects_unsafe_addresses(monkeypatch, capsys):
    monkeypatch.setenv(
        "ALLOWED_ADDRESSES",
        json.dumps(["module.vpc.aws_subnet.priv[0]", "aws_security_group.app", "aws_security_group.app"]),
    )
    _target_args()
    out_lines = capsys.readouterr().out.strip().splitlines()
    assert out_lines == ["-target=aws_security_group.app", "-target=module.vpc.aws_subnet.priv[0]"]

    for bad in (
        '[]',
        '["-var=foo"]',
        '["aws_instance.app;rm -rf /"]',
        '["aws_instance.app $(whoami)"]',
        '["aws_instance.app\\n-target=bad"]',
        'not-json',
    ):
        monkeypatch.setenv("ALLOWED_ADDRESSES", bad)
        with pytest.raises(SystemExit):
            _target_args()


def test_targeted_restore_compare_and_review_handle_incomplete_plan(tmp_path: Path, monkeypatch):
    reviewed = redact_plan(ec2_tag_drift_plan())
    reviewed["complete"] = False
    reviewed["applyable"] = True
    fresh = copy.deepcopy(reviewed)

    rev_file = tmp_path / "rev.json"
    fresh_file = tmp_path / "fresh.json"
    rev_file.write_text(json.dumps(reviewed), encoding="utf-8")
    fresh_file.write_text(json.dumps(fresh), encoding="utf-8")

    monkeypatch.delenv("TARGETED_RESTORE", raising=False)
    monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps(["aws_instance.app"]))
    with pytest.raises(SystemExit):
        _compare(str(rev_file), str(fresh_file))

    monkeypatch.setenv("TARGETED_RESTORE", "true")
    _compare(str(rev_file), str(fresh_file))
    _review(str(rev_file))

    # Out-of-scope resource change must still fail _review even in targeted mode
    extra = copy.deepcopy(reviewed)
    extra["resource_changes"].extend(sg_ssh_drift_plan()["resource_changes"])
    extra_file = tmp_path / "extra.json"
    extra_file.write_text(json.dumps(extra), encoding="utf-8")
    with pytest.raises(SystemExit):
        _review(str(extra_file))

    # Unapplyable plan must always fail
    unapplyable = copy.deepcopy(reviewed)
    unapplyable["applyable"] = False
    unapp_file = tmp_path / "unapp.json"
    unapp_file.write_text(json.dumps(unapplyable), encoding="utf-8")
    with pytest.raises(SystemExit):
        _compare(str(rev_file), str(unapp_file))


def test_baseline_aware_scoped_update_gate():
    baseline = redact_plan(combined_demo_plan())

    # 1. Scoped update reconciles EC2 to no-op while leaving SG and RDS baseline drift intact -> allow
    pr_clean_scope = copy.deepcopy(baseline)
    ec2_rc = next(rc for rc in pr_clean_scope["resource_changes"] if rc["address"] == "aws_instance.app")
    ec2_rc["change"]["actions"] = ["no-op"]
    res_ok = evaluate(
        pr_clean_scope,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
    )
    assert res_ok["decision"] == "allow"
    assert any(c["id"] == "SCOPED_RECONCILED" and c["status"] == "pass" for c in res_ok["checks"])
    assert any(c["id"] == "PROTECTED_RESOURCES" and c["status"] == "pass" for c in res_ok["checks"])

    # 2. Companion in-place update on an unselected non-protected resource -> fail unless approved_companions
    pr_companion = copy.deepcopy(pr_clean_scope)
    sg_rc = next(rc for rc in pr_companion["resource_changes"] if rc["address"] == "aws_security_group.app")
    sg_rc["change"]["before"]["description"] = "mutated-unselected"
    res_comp_blk = evaluate(
        pr_companion,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
    )
    assert res_comp_blk["decision"] == "block"
    comp_blk = next(c for c in res_comp_blk["checks"] if c["id"] == "COMPANION_UPDATES")
    assert comp_blk["status"] == "fail"
    assert any("aws_security_group.app" in addr for addr in comp_blk["addresses"])
    assert "approved_companions" in comp_blk["message"]

    res_comp = evaluate(
        pr_companion,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
        approved_companions=["aws_security_group.app"],
    )
    assert res_comp["decision"] == "allow"
    comp_chk = next(c for c in res_comp["checks"] if c["id"] == "COMPANION_UPDATES")
    assert comp_chk["status"] == "warn"
    assert any("aws_security_group.app" in addr for addr in comp_chk["addresses"])

    # 3. High-risk companion change (0.0.0.0/0 ingress) -> fail unless companion & high-risk both approved
    pr_high_risk = copy.deepcopy(pr_clean_scope)
    sg_hr = next(rc for rc in pr_high_risk["resource_changes"] if rc["address"] == "aws_security_group.app")
    sg_hr["change"]["after"]["ingress"].append(
        {"from_port": 3389, "to_port": 3389, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
    )
    res_hr_blk = evaluate(
        pr_high_risk,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
    )
    assert res_hr_blk["decision"] == "block"
    assert any(c["id"] == "COMPANION_UPDATES" and c["status"] == "fail" for c in res_hr_blk["checks"])
    hr_blk = next(c for c in res_hr_blk["checks"] if c["id"] == "HIGH_RISK_CHANGE")
    assert hr_blk["status"] == "fail"
    assert "aws_security_group.app" in hr_blk["addresses"]
    assert "acknowledged_high_risk" in hr_blk["message"]

    # Companion approved alone still fails HIGH_RISK_CHANGE until acknowledged
    res_hr_partial = evaluate(
        pr_high_risk,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
        approved_companions=["aws_security_group.app"],
    )
    assert res_hr_partial["decision"] == "block"
    assert any(c["id"] == "HIGH_RISK_CHANGE" and c["status"] == "fail" for c in res_hr_partial["checks"])

    res_hr = evaluate(
        pr_high_risk,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
        approved_companions=["aws_security_group.app"],
        acknowledged_high_risk=["aws_security_group.app"],
    )
    assert res_hr["decision"] == "allow"
    hr_chk = next(c for c in res_hr["checks"] if c["id"] == "HIGH_RISK_CHANGE")
    assert hr_chk["status"] == "warn"
    assert "aws_security_group.app" in hr_chk["addresses"]

    # 4. Partial / custom edit on SG with allow_scoped_changes=True -> SCOPED_CUSTOM_UPDATES warn
    pr_custom = copy.deepcopy(baseline)
    custom_sg = next(rc for rc in pr_custom["resource_changes"] if rc["address"] == "aws_security_group.app")
    custom_sg["change"]["before"]["description"] = "custom-partial-update"
    res_partial = evaluate(
        pr_custom,
        mode="update",
        allowed=["aws_security_group.app"],
        baseline_plan=baseline,
        allow_scoped_changes=True,
    )
    assert res_partial["decision"] == "allow"
    assert any(c["id"] == "SCOPED_CUSTOM_UPDATES" and c["status"] == "warn" for c in res_partial["checks"])

    # 5. Stateful/protected resource replacement -> block (NO_STATEFUL_REPLACE / PROTECTED_RESOURCES)
    pr_rds_replace = copy.deepcopy(pr_clean_scope)
    rds_rc = next(rc for rc in pr_rds_replace["resource_changes"] if rc["address"] == "aws_db_instance.main")
    rds_rc["change"]["actions"] = ["delete", "create"]
    res_rds_blk = evaluate(
        pr_rds_replace,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
    )
    assert res_rds_blk["decision"] == "block"
    assert any(c["id"] == "PROTECTED_RESOURCES" and c["status"] == "fail" for c in res_rds_blk["checks"])

    pr_ec2_replace = copy.deepcopy(baseline)
    pr_ec2_replace["resource_changes"][1]["change"]["actions"] = ["delete", "create"]
    res_ec2_blk = evaluate(
        pr_ec2_replace,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
        allow_scoped_changes=True,
    )
    assert res_ec2_blk["decision"] == "block"
    assert any(c["id"] == "NO_STATEFUL_REPLACE" and c["status"] == "fail" for c in res_ec2_blk["checks"])

    # 6. Self-tampering reconciliation control change -> block NO_SELF_TAMPER
    pr_tamper = copy.deepcopy(pr_clean_scope)
    pr_tamper["resource_changes"].append(
        {
            "address": "aws_iam_role.bot_role",
            "mode": "managed",
            "type": "aws_iam_role",
            "name": "bot_role",
            "change": {
                "actions": ["update"],
                "before": {"name": "msp-platform-task-role", "assume_role_policy": "old"},
                "after": {"name": "msp-platform-task-role", "assume_role_policy": "new"},
            },
        }
    )
    res_tamper = evaluate(
        pr_tamper,
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
    )
    assert res_tamper["decision"] == "block"
    assert any(c["id"] == "NO_SELF_TAMPER" and c["status"] == "fail" for c in res_tamper["checks"])


def test_ecs_immutable_revision_replace_and_companion_update():
    baseline = redact_plan(clean_plan())
    baseline["resource_changes"] = [
        {
            "address": "aws_ecs_task_definition.web",
            "mode": "managed",
            "type": "aws_ecs_task_definition",
            "name": "web",
            "change": {"actions": ["no-op"], "before": {"family": "web", "cpu": "256"}, "after": {"family": "web", "cpu": "256"}},
        },
        {
            "address": "aws_ecs_service.web",
            "mode": "managed",
            "type": "aws_ecs_service",
            "name": "web",
            "change": {"actions": ["no-op"], "before": {"task_definition": "web:1"}, "after": {"task_definition": "web:1"}},
        },
    ]
    pr = copy.deepcopy(baseline)
    pr["resource_changes"][0]["change"] = {
        "actions": ["create", "delete"],
        "before": {"family": "web", "cpu": "256"},
        "after": {"family": "web", "cpu": "512"},
        "replace_paths": [["cpu"]],
    }
    pr["resource_changes"][1]["change"] = {
        "actions": ["update"],
        "before": {"task_definition": "web:1"},
        "after": {"task_definition": "web:2"},
    }
    res_blk = evaluate(
        pr,
        mode="update",
        allowed=["aws_ecs_task_definition.web"],
        baseline_plan=baseline,
    )
    assert res_blk["decision"] == "block"
    assert any(c["id"] == "COMPANION_UPDATES" and c["status"] == "fail" for c in res_blk["checks"])

    res = evaluate(
        pr,
        mode="update",
        allowed=["aws_ecs_task_definition.web"],
        baseline_plan=baseline,
        approved_companions=["aws_ecs_service.web"],
    )
    assert res["decision"] == "allow"
    assert any(c["id"] == "IMMUTABLE_REVISION" and c["status"] == "warn" for c in res["checks"])
    assert any(c["id"] == "COMPANION_UPDATES" and c["status"] == "warn" for c in res["checks"])


def test_redaction_json_strings_ecs_env_and_ordered_lists():
    from msp_policy.plan import canonical_ordered

    raw = clean_plan()
    raw["resource_changes"] = [
        {
            "address": "aws_ecs_task_definition.api",
            "mode": "managed",
            "type": "aws_ecs_task_definition",
            "name": "api",
            "change": {
                "actions": ["no-op"],
                "before": {
                    "container_definitions": json.dumps(
                        [
                            {
                                "name": "api",
                                "command": ["uvicorn", "app:main"],
                                "environment": [
                                    {"name": "LOG_LEVEL", "value": "info"},
                                    {"name": "DB_SECRET_KEY", "value": "VERY_SECRET_VALUE_42"},
                                ],
                                "api_token": "ANOTHER_SECRET_99",
                            }
                        ]
                    ),
                    "command": ["step2", "step1"],
                    "security_groups": ["sg-2", "sg-1"],
                },
                "after": {},
            },
        }
    ]
    redacted = redact_plan(raw)
    assert not contains_unredacted_secret(redacted, ["VERY_SECRET_VALUE_42", "ANOTHER_SECRET_99"])
    before = redacted["resource_changes"][0]["change"]["before"]
    parsed_cd = json.loads(before["container_definitions"])
    assert parsed_cd[0]["environment"][0]["value"] == "info"
    assert parsed_cd[0]["environment"][1]["value"] == REDACTED
    assert parsed_cd[0]["api_token"] == REDACTED

    # Ordered list 'command' stays ordered while unordered set attribute 'security_groups' sorts
    assert canonical_ordered(["step2", "step1"], "command") == ["step2", "step1"]
    assert canonical_ordered(["sg-2", "sg-1"], "security_groups") == ["sg-1", "sg-2"]


def test_exact_import_id_verification_modes():
    baseline = redact_plan(clean_plan())
    import_specs = [{"import_id": "vol-0abc123", "resource_type": "aws_ebs_volume", "address": "aws_ebs_volume.extra"}]

    # 1. Clean no-op import -> allow + IMPORT_VERIFIED pass
    p_clean = copy.deepcopy(baseline)
    p_clean["resource_changes"].append(
        {
            "address": "aws_ebs_volume.extra",
            "mode": "managed",
            "type": "aws_ebs_volume",
            "name": "extra",
            "change": {
                "actions": ["no-op"],
                "importing": {"id": "vol-0abc123", "unknown": False},
                "before": {"id": "vol-0abc123", "size": 50},
                "after": {"id": "vol-0abc123", "size": 50},
            },
        }
    )
    r_ok = evaluate(p_clean, mode="update", allowed_imports=import_specs, baseline_plan=baseline)
    assert r_ok["decision"] == "allow"
    assert any(c["id"] == "IMPORT_VERIFIED" and c["status"] == "pass" for c in r_ok["checks"])

    # 2. Import + in-place update without explicit value approval is blocked
    p_upd = copy.deepcopy(p_clean)
    p_upd["resource_changes"][0]["change"]["actions"] = ["update"]
    p_upd["resource_changes"][0]["change"]["after"] = {"id": "vol-0abc123", "size": 100}
    r_upd = evaluate(p_upd, mode="update", allowed_imports=import_specs, baseline_plan=baseline)
    assert r_upd["decision"] == "block"
    assert any(c["id"] == "IMPORT_WITH_UPDATE" and c["status"] == "fail" for c in r_upd["checks"])

    # 3. Import + replace -> block IMPORT_SAFETY
    p_rep = copy.deepcopy(p_clean)
    p_rep["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
    r_rep = evaluate(p_rep, mode="update", allowed_imports=import_specs, baseline_plan=baseline)
    assert r_rep["decision"] == "block"
    assert any(c["id"] == "IMPORT_SAFETY" and c["status"] == "fail" for c in r_rep["checks"])

    # 4. Unknown/deferred import -> block IMPORT_SAFETY
    p_unk = copy.deepcopy(p_clean)
    p_unk["resource_changes"][0]["change"]["importing"] = {"id": None, "unknown": True}
    r_unk = evaluate(p_unk, mode="update", allowed_imports=import_specs, baseline_plan=baseline)
    assert r_unk["decision"] == "block"
    assert any(c["id"] == "IMPORT_SAFETY" and c["status"] == "fail" for c in r_unk["checks"])

    # 5. Mismatched ID -> block UNAPPROVED_IMPORT
    p_wrong = copy.deepcopy(p_clean)
    p_wrong["resource_changes"][0]["change"]["importing"] = {"id": "vol-999999", "unknown": False}
    r_wrong = evaluate(p_wrong, mode="update", allowed_imports=import_specs, baseline_plan=baseline)
    assert r_wrong["decision"] == "block"
    assert any(c["id"] == "UNAPPROVED_IMPORT" and c["status"] == "fail" for c in r_wrong["checks"])

    # 6. Approved import completely missing from PR plan -> block UNAPPROVED_IMPORT
    r_missing = evaluate(baseline, mode="update", allowed_imports=import_specs, baseline_plan=baseline)
    assert r_missing["decision"] == "block"
    assert any(c["id"] == "UNAPPROVED_IMPORT" and c["status"] == "fail" for c in r_missing["checks"])


def test_approved_creates_forget_moves_and_unrecognized_actions():
    baseline = redact_plan(clean_plan())
    creates = [{"resource_type": "aws_volume_attachment", "address": "aws_volume_attachment.extra"}]

    # 1. 1-to-1 approved create -> allow + NEW_RESOURCES_CREATED warn
    p_one = copy.deepcopy(baseline)
    p_one["resource_changes"].append(
        {
            "address": "aws_volume_attachment.extra",
            "mode": "managed",
            "type": "aws_volume_attachment",
            "name": "extra",
            "change": {"actions": ["create"], "before": None, "after": {"device_name": "/dev/sdf"}},
        }
    )
    r_one = evaluate(p_one, mode="update", approved_creates=creates, baseline_plan=baseline)
    assert r_one["decision"] == "allow"
    assert any(c["id"] == "NEW_RESOURCES_CREATED" and c["status"] == "warn" for c in r_one["checks"])

    # 2. Extra second create beyond 1-to-1 budget -> block UNAPPROVED_CREATE
    p_two = copy.deepcopy(p_one)
    p_two["resource_changes"].append(
        {
            "address": "aws_volume_attachment.sneaky",
            "mode": "managed",
            "type": "aws_volume_attachment",
            "name": "sneaky",
            "change": {"actions": ["create"], "before": None, "after": {"device_name": "/dev/sdg"}},
        }
    )
    r_two = evaluate(p_two, mode="update", approved_creates=creates, baseline_plan=baseline)
    assert r_two["decision"] == "block"
    assert any(c["id"] == "UNAPPROVED_CREATE" and c["status"] == "fail" for c in r_two["checks"])

    # 3. Forget block -> block NO_UNAPPROVED_FORGET
    p_forget = copy.deepcopy(baseline)
    p_forget["resource_changes"].append(
        {
            "address": "aws_s3_bucket.old",
            "mode": "managed",
            "type": "aws_s3_bucket",
            "name": "old",
            "change": {"actions": ["forget"], "before": {"id": "old"}, "after": None},
        }
    )
    r_forget = evaluate(p_forget, mode="update", allowed=["aws_s3_bucket.old"], baseline_plan=baseline)
    assert r_forget["decision"] == "block"
    assert any(c["id"] == "NO_UNAPPROVED_FORGET" and c["status"] == "fail" for c in r_forget["checks"])

    # 4. Moved resource (no-op with previous_address) -> allow + MOVED_RESOURCES warn
    p_move = copy.deepcopy(baseline)
    p_move["resource_changes"].append(
        {
            "address": "aws_security_group.renamed",
            "previous_address": "aws_security_group.old",
            "mode": "managed",
            "type": "aws_security_group",
            "name": "renamed",
            "change": {"actions": ["no-op"], "before": {"id": "sg-1"}, "after": {"id": "sg-1"}},
        }
    )
    r_move = evaluate(p_move, mode="update", allowed=["aws_security_group.renamed"], baseline_plan=baseline)
    assert r_move["decision"] == "allow"
    assert any(c["id"] == "MOVED_RESOURCES" and c["status"] == "warn" for c in r_move["checks"])

    # 5. Unrecognized action tuple -> block RECOGNIZED_ACTIONS
    p_unrec = copy.deepcopy(baseline)
    p_unrec["resource_changes"].append(
        {
            "address": "aws_instance.weird",
            "mode": "managed",
            "type": "aws_instance",
            "name": "weird",
            "change": {"actions": ["create", "destroy"], "before": None, "after": {}},
        }
    )
    r_unrec = evaluate(p_unrec, mode="update", baseline_plan=baseline)
    assert r_unrec["decision"] == "block"
    assert any(c["id"] == "RECOGNIZED_ACTIONS" and c["status"] == "fail" for c in r_unrec["checks"])


def test_expected_values_outcome_check():
    plan = redact_plan(rds_retention_drift_plan())
    rc = plan["resource_changes"][0]
    rc["change"]["actions"] = ["update"]
    rc["change"]["before"]["backup_retention_period"] = 1
    rc["change"]["after"]["backup_retention_period"] = 14
    evs = [{"address": "aws_db_instance.main", "attribute_path": "backup_retention_period", "desired_value": 14}]

    r_pass = evaluate(
        plan,
        mode="update",
        allowed=["aws_db_instance.main"],
        allow_scoped_changes=True,
        expected_values=evs,
    )
    assert r_pass["decision"] == "allow"
    assert any(c["id"] == "OUTCOME_CHECK" and c["status"] == "pass" for c in r_pass["checks"])

    rc["change"]["after"]["backup_retention_period"] = 1
    r_fail = evaluate(
        plan,
        mode="update",
        allowed=["aws_db_instance.main"],
        allow_scoped_changes=True,
        expected_values=evs,
    )
    assert r_fail["decision"] == "block"
    assert any(c["id"] == "OUTCOME_CHECK" and c["status"] == "fail" for c in r_fail["checks"])


def test_static_check_pre_credential_guardrails(tmp_path: Path):
    from msp_policy.static_check import run_git_static_check, scan_hcl_content, validate_changed_paths

    repo = tmp_path / "repo"
    tf_dir = repo / "msp-sandbox-infra" / "stacks" / "networking"
    tf_dir.mkdir(parents=True)
    (tf_dir / "main.tf").write_text('resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n', encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    # Valid TF edit + tfvars + json + tftpl -> 0 errors
    (tf_dir / "extra.tf").write_text('resource "aws_subnet" "a" {\n  vpc_id = aws_vpc.main.id\n}\n', encoding="utf-8")
    (tf_dir / "vars.tfvars").write_text('env = "sandbox"\n', encoding="utf-8")
    (tf_dir / "policy.json").write_text('{"Version": "2012-10-17"}\n', encoding="utf-8")
    (tf_dir / "tmpl.tftpl").write_text('hello\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "valid"], check=True)
    head_ok = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    ok = run_git_static_check(base_sha, head_ok, allowed_roots=["msp-sandbox-infra/stacks/networking"], repo_dir=repo)
    assert ok["errors"] == []

    # Path violations: .github/, scripts/, outside root
    bad_paths = validate_changed_paths(
        [".github/workflows/pr-plan.yml", "scripts/msp_policy/gate.py", "msp-sandbox-infra/stacks/ec2/main.tf"],
        allowed_roots=["msp-sandbox-infra/stacks/networking"],
    )
    assert len(bad_paths["errors"]) == 3

    # Dangerous HCL constructs
    for snippet in (
        'provisioner "local-exec" { command = "id" }',
        'provisioner "remote-exec" { inline = ["id"] }',
        'data "external" "env" { program = ["env"] }',
        'provider "aws" { region = "us-east-1" }',
        'backend "s3" { bucket = "evil" }',
        'source = "git::https://example.com/mod.git"',
    ):
        assert scan_hcl_content(snippet, "msp-sandbox-infra/stacks/networking/bad.tf")

    # Executable / symlink / submodule git modes blocked on raw diff simulation
    (tf_dir / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "--chmod=+x", str(tf_dir / "run.sh")], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "exec"], check=True)
    head_bad = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    bad_git = run_git_static_check(base_sha, head_bad, allowed_roots=["msp-sandbox-infra/stacks/networking"], repo_dir=repo)
    assert any("Unsupported file type" in e or "100755" in e for e in bad_git["errors"])


def test_workspace_has_changes_review_compare_and_map_keys(tmp_path: Path, monkeypatch):
    from msp_policy.workspace import _has_changes

    # 1. _has_changes: 10 on no-op, 0 on import-only & output-only
    clean_file = tmp_path / "clean.json"
    clean_file.write_text(json.dumps(clean_plan()), encoding="utf-8")
    with pytest.raises(SystemExit) as e10:
        _has_changes(str(clean_file))
    assert e10.value.code == 10

    imp_plan = clean_plan()
    imp_plan["resource_changes"] = [
        {
            "address": "aws_ebs_volume.x",
            "mode": "managed",
            "type": "aws_ebs_volume",
            "name": "x",
            "change": {"actions": ["no-op"], "importing": {"id": "vol-1", "unknown": False}, "before": {}, "after": {}},
        }
    ]
    imp_file = tmp_path / "imp.json"
    imp_file.write_text(json.dumps(imp_plan), encoding="utf-8")
    _has_changes(str(imp_file))

    out_plan = clean_plan()
    out_plan["output_changes"] = {"vpc_id": {"actions": ["create"], "before": None, "after": "vpc-1"}}
    out_file = tmp_path / "out.json"
    out_file.write_text(json.dumps(out_plan), encoding="utf-8")
    _has_changes(str(out_file))

    # 2. _review rejects state-only operations
    monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps(["aws_ebs_volume.x"]))
    with pytest.raises(SystemExit):
        _review(str(imp_file))

    # 3. _compare allows clean applyable=False no-op and catches output_changes diffs
    p_rev = clean_plan()
    p_rev["applyable"] = False
    rev_f = tmp_path / "r.json"
    fresh_f = tmp_path / "f.json"
    rev_f.write_text(json.dumps(p_rev), encoding="utf-8")
    fresh_f.write_text(json.dumps(p_rev), encoding="utf-8")
    _compare(str(rev_f), str(fresh_f))

    p_applyable = copy.deepcopy(p_rev)
    p_applyable["applyable"] = True
    rev_f.write_text(json.dumps(p_applyable), encoding="utf-8")
    p_out_diff = copy.deepcopy(p_applyable)
    p_out_diff["output_changes"] = {"vpc_id": {"actions": ["update"], "before": "v1", "after": "v2"}}
    fresh_f.write_text(json.dumps(p_out_diff), encoding="utf-8")
    with pytest.raises(SystemExit) as exc_out:
        _compare(str(rev_f), str(fresh_f))
    assert "output_changes" in str(exc_out.value)

    # 4. _target_args supports quoted map keys
    monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps(['aws_s3_bucket.x["logs"]']))
    _target_args()


def test_round1_policy_hardening_regressions(tmp_path: Path):
    from msp_policy.drift import drift_hash
    from msp_policy.static_check import run_git_static_check, scan_pr_security_full

    # 1. Identical baseline + head with pending allowed resource fails SCOPED_RECONCILED
    baseline = redact_plan(combined_demo_plan())
    res_still_dirty = evaluate(
        copy.deepcopy(baseline),
        mode="update",
        allowed=["aws_instance.app"],
        baseline_plan=baseline,
    )
    assert res_still_dirty["decision"] == "block"
    assert any(c["id"] == "SCOPED_RECONCILED" and c["status"] == "fail" for c in res_still_dirty["checks"])

    # 2. narrow_cidr contains_cidr + dotted map key + secret non-leakage on OUTCOME_CHECK fail
    sg_plan = copy.deepcopy(sg_ssh_drift_plan())
    rc = sg_plan["resource_changes"][0]
    rc["change"]["actions"] = ["update"]
    rc["change"]["after"] = {
        "name": "app-sg",
        "tags": {"k8s.io/role": "ingress-gw"},
        "ingress": [
            {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]},
            {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["203.0.113.10/32"]},
        ],
    }
    res_cidr_ok = evaluate(
        redact_plan(sg_plan),
        mode="update",
        allowed=["aws_security_group.app"],
        scoped_custom_addresses=["aws_security_group.app"],
        expected_values=[
            {"address": "aws_security_group.app", "attribute_path": "ingress", "desired_value": "203.0.113.10/32", "match_mode": "contains_cidr"},
            {"address": "aws_security_group.app", "attribute_path": "tags.k8s.io/role", "desired_value": "ingress-gw"},
        ],
    )
    assert res_cidr_ok["decision"] == "allow"
    assert any(c["id"] == "OUTCOME_CHECK" and c["status"] == "pass" for c in res_cidr_ok["checks"])

    # Failure when 0.0.0.0/0 remains or secret desired_value mismatches -> must not leak raw secret value
    sg_plan_bad = copy.deepcopy(sg_plan)
    sg_plan_bad["resource_changes"][0]["change"]["after"]["ingress"].append(
        {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
    )
    res_secret = evaluate(
        redact_plan(sg_plan_bad),
        mode="update",
        allowed=["aws_security_group.app"],
        scoped_custom_addresses=["aws_security_group.app"],
        expected_values=[
            {"address": "aws_security_group.app", "attribute_path": "ingress", "desired_value": "203.0.113.10/32", "match_mode": "contains_cidr"},
            {"address": "aws_security_group.app", "attribute_path": "description", "desired_value": "MY_TOP_SECRET_STR_999"},
        ],
    )
    assert res_secret["decision"] == "block"
    assert "MY_TOP_SECRET_STR_999" not in json.dumps(res_secret)

    # 3. Restore expected_drift_hash matches redacted hash when raw sensitive values are unchanged,
    #    and invalidates evidence when sensitive/masked attributes mutate.
    raw_ec2 = ec2_tag_drift_plan()
    red_ec2 = redact_plan(raw_ec2)
    dh_red = drift_hash(red_ec2, ["aws_instance.app"])
    res_rest = evaluate(raw_ec2, mode="restore", allowed=["aws_instance.app"], expected_drift_hash=dh_red)
    assert res_rest["decision"] == "allow"
    assert any(c["id"] == "STALE_EVIDENCE" and c["status"] == "pass" for c in res_rest["checks"])

    mutated_secret = copy.deepcopy(raw_ec2)
    mutated_secret["resource_changes"][0]["change"]["before"]["user_data"] = "raw-secret-bootstrap"
    mutated_secret["resource_drift"][0]["change"]["before"]["user_data"] = "raw-secret-bootstrap"
    res_stale_secret = evaluate(mutated_secret, mode="restore", allowed=["aws_instance.app"], expected_drift_hash=dh_red)
    assert res_stale_secret["decision"] == "block"
    assert any(c["id"] == "STALE_EVIDENCE" and c["status"] == "fail" for c in res_stale_secret["checks"])

    # Restore output_changes warn
    raw_out = copy.deepcopy(raw_ec2)
    raw_out["output_changes"] = {"instance_ip": {"actions": ["update"], "before": "1.1.1.1", "after": "2.2.2.2"}}
    res_out_w = evaluate(raw_out, mode="restore", allowed=["aws_instance.app"])
    assert res_out_w["decision"] == "allow"
    assert any(c["id"] == "RESTORE_OUTPUT_CHANGES" and c["status"] == "warn" for c in res_out_w["checks"])

    # 4. _compare detects reordered ordered-list attributes (command) while ignoring set attributes
    p_cmd1 = clean_plan()
    p_cmd1["resource_changes"] = [
        {
            "address": "aws_ecs_task_definition.web",
            "mode": "managed",
            "type": "aws_ecs_task_definition",
            "name": "web",
            "change": {
                "actions": ["update"],
                "before": {"command": ["python", "app.py"], "security_groups": ["sg-1", "sg-2"]},
                "after": {"command": ["gunicorn", "app:app"], "security_groups": ["sg-2", "sg-1"]},
            },
        }
    ]
    p_cmd2 = copy.deepcopy(p_cmd1)
    p_cmd2["resource_changes"][0]["change"]["after"]["command"] = ["app:app", "gunicorn"]
    f1, f2 = tmp_path / "cmd1.json", tmp_path / "cmd2.json"
    f1.write_text(json.dumps(p_cmd1), encoding="utf-8")
    f2.write_text(json.dumps(p_cmd2), encoding="utf-8")
    with pytest.raises(SystemExit):
        _compare(str(f1), str(f2))

    # 5. approved_replaces allows approved EC2 replace; apply blocks forget; immutable replace outside scope blocked
    p_rep = redact_plan(ec2_tag_drift_plan())
    p_rep["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
    r_rep_ok = evaluate(
        p_rep,
        mode="update",
        allowed=["aws_instance.app"],
        approved_replaces=["aws_instance.app"],
        baseline_plan=redact_plan(clean_plan()),
    )
    assert r_rep_ok["decision"] == "allow"
    assert any(c["id"] == "APPROVED_REPLACE" and c["status"] == "warn" for c in r_rep_ok["checks"])

    p_apply_f = redact_plan(clean_plan())
    p_apply_f["resource_changes"] = [
        {"address": "aws_s3_bucket.x", "mode": "managed", "type": "aws_s3_bucket", "name": "x", "change": {"actions": ["forget"], "before": {}, "after": None}}
    ]
    r_app_f = evaluate(p_apply_f, mode="apply")
    assert r_app_f["decision"] == "block"
    assert any(c["id"] == "NO_UNAPPROVED_FORGET" and c["status"] == "fail" for c in r_app_f["checks"])

    p_imm_unscoped = redact_plan(clean_plan())
    p_imm_unscoped["resource_changes"] = [
        {"address": "aws_ecs_task_definition.rogue", "mode": "managed", "type": "aws_ecs_task_definition", "name": "rogue", "change": {"actions": ["create", "delete"], "before": {}, "after": {}}}
    ]
    r_imm_blk = evaluate(p_imm_unscoped, mode="update", allowed=["aws_instance.app"], allow_scoped_changes=True, baseline_plan=redact_plan(clean_plan()))
    assert r_imm_blk["decision"] == "block"
    assert any(c["id"] == "NO_STATEFUL_REPLACE" and c["status"] == "fail" for c in r_imm_blk["checks"])

    # 6. Full-file static check catches pre-existing provisioner in touched .tf file and lockfile edits
    grepo = tmp_path / "grepo"
    tfd = grepo / "msp-sandbox-infra" / "stacks" / "ec2"
    tfd.mkdir(parents=True)
    (tfd / "main.tf").write_text('resource "aws_instance" "x" {\n  provisioner "local-exec" {\n    command = "id"\n  }\n}\n', encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(grepo)], check=True)
    subprocess.run(["git", "-C", str(grepo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(grepo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(grepo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(grepo), "commit", "-q", "-m", "base"], check=True)
    bsha = subprocess.check_output(["git", "-C", str(grepo), "rev-parse", "HEAD"], text=True).strip()

    (tfd / "main.tf").write_text(
        'resource "aws_instance" "x" {\n  ami = "ami-1"\n  provisioner "local-exec" {\n    command = "id"\n  }\n}\n',
        encoding="utf-8",
    )
    (tfd / ".terraform.lock.hcl").write_text("# lock\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(grepo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(grepo), "commit", "-q", "-m", "head"], check=True)
    hsha = subprocess.check_output(["git", "-C", str(grepo), "rev-parse", "HEAD"], text=True).strip()

    sc_bot = run_git_static_check(bsha, hsha, allowed_roots=["msp-sandbox-infra/stacks/ec2"], repo_dir=grepo)
    assert any("local-exec" in e or "local_exec" in e for e in sc_bot["errors"])
    assert any("lock.hcl" in e for e in sc_bot["errors"])

    sc_human = scan_pr_security_full(bsha, hsha, repo_dir=grepo)
    assert any("local-exec" in e or "local_exec" in e for e in sc_human["errors"])
    assert any("lock.hcl" in e for e in sc_human["errors"])


@pytest.mark.parametrize("field", ["configuration", "variables", "terraform_version"])
def test_restore_revision_revalidation(tmp_path, field):
    from msp_policy.workspace import _compare_revisions

    approved = {**ec2_tag_drift_plan(), "configuration": {"root_module": {}},
                "variables": {"region": {"value": "ap-south-1"}}, "terraform_version": "1.10.5"}
    old, new = tmp_path / "approved.json", tmp_path / "current.json"
    old.write_text(json.dumps(approved))
    new.write_text(json.dumps(approved))
    _compare_revisions(str(old), str(new))
    new.write_text(json.dumps({**approved, field: "changed"}))
    with pytest.raises(SystemExit, match=field):
        _compare_revisions(str(old), str(new))


def test_static_check_allows_untouched_trust_blocks_and_blocks_mutations(tmp_path: Path):
    pytest.importorskip("hcl2")
    from msp_policy.static_check import run_git_static_check, scan_pr_security_full

    repo = tmp_path / "repo"
    ec2_dir = repo / "msp-sandbox-infra" / "stacks" / "ec2"
    other_dir = repo / "msp-platform" / "infra"
    mod_dir = repo / "msp-sandbox-infra" / "modules" / "preexisting_bad"
    ec2_dir.mkdir(parents=True)
    other_dir.mkdir(parents=True)
    mod_dir.mkdir(parents=True)

    header = (
        'terraform {\n'
        '  backend "s3" {\n'
        '    key = "ec2/terraform.tfstate"\n'
        '  }\n'
        '}\n'
        'provider "aws" {\n'
        '  region = "ap-south-1"\n'
        '}\n'
    )
    (ec2_dir / "main.tf").write_text(header + 'resource "aws_instance" "app" {\n  ami = "ami-1"\n}\n', encoding="utf-8")
    (other_dir / "main.tf").write_text(header + 'resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    (mod_dir / "main.tf").write_text(
        'resource "null_resource" "x" {\n  provisioner "local-exec" {\n    command = "id"\n  }\n}\n',
        encoding="utf-8",
    )

    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    # 1. Editing only a resource in a file with untouched backend/provider passes both checks
    (ec2_dir / "main.tf").write_text(header + 'resource "aws_instance" "app" {\n  ami = "ami-2"\n}\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "safe-edit"], check=True)
    head_ok = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    assert run_git_static_check(base_sha, head_ok, allowed_roots=["msp-sandbox-infra/stacks/ec2"], repo_dir=repo)["errors"] == []
    assert scan_pr_security_full(base_sha, head_ok, repo_dir=repo, scoped_dirs={"msp-sandbox-infra/stacks/ec2"})["errors"] == []

    # 2. Modifying or adding provider/backend fails both checks
    (ec2_dir / "main.tf").write_text(
        header.replace("ap-south-1", "us-east-1") + 'resource "aws_instance" "app" {\n  ami = "ami-2"\n}\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "mutated-provider"], check=True)
    head_bad_provider = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    bot_err = run_git_static_check(base_sha, head_bad_provider, allowed_roots=["msp-sandbox-infra/stacks/ec2"], repo_dir=repo)
    assert any("backend or provider" in e for e in bot_err["errors"])
    human_err = scan_pr_security_full(base_sha, head_bad_provider, repo_dir=repo, scoped_dirs={"msp-sandbox-infra/stacks/ec2"})
    assert any("backend or provider" in e for e in human_err["errors"])

    # 3. scoped_dirs=set() ignores unrelated TF files and unrelated 100755 scripts,
    #    while extra_scan_dirs catches pre-existing local-exec in newly attached modules.
    (ec2_dir / "main.tf").write_text(header + 'resource "aws_instance" "app" {\n  ami = "ami-1"\n}\n', encoding="utf-8")
    (other_dir / "main.tf").write_text(header + 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n', encoding="utf-8")
    (other_dir / "helper.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "--chmod=+x", str(other_dir / "helper.sh")], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "unrelated-and-exec"], check=True)
    head_unrelated = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    assert scan_pr_security_full(
        base_sha,
        head_unrelated,
        repo_dir=repo,
        scoped_dirs=set(),
        check_immutable_blocks=False,
    )["errors"] == []

    extra_err = scan_pr_security_full(
        base_sha,
        head_unrelated,
        repo_dir=repo,
        scoped_dirs=set(),
        extra_scan_dirs={"msp-sandbox-infra/modules/preexisting_bad"},
        check_immutable_blocks=False,
    )
    assert any("local_exec" in e for e in extra_err["errors"])


def test_dynamic_root_validation_and_operation_table(monkeypatch):
    from msp_policy.operation import validate_current_operation
    from msp_policy.stacks import validate_root_dir

    assert validate_root_dir(".", allow_any_relative=True) == "."
    assert validate_root_dir("./envs/prod/", allow_any_relative=True) == "envs/prod"
    with pytest.raises(ValueError):
        validate_root_dir("../escape", allow_any_relative=True)
    with pytest.raises(ValueError):
        validate_root_dir("/abs/path", allow_any_relative=True)

    called = []

    def fake_check_output(cmd, **_kw):
        called.append(cmd)
        return json.dumps({
            "Item": {
                "payload": {
                    "S": json.dumps({
                        "revision": "rev1",
                        "resolved": False,
                        "operation": {"id": "op1", "revision": "rev1", "phase": "pr_open", "head_sha": "h1", "base_sha": "b1"},
                    })
                }
            }
        })

    monkeypatch.setattr("msp_policy.operation.subprocess.check_output", fake_check_output)
    monkeypatch.setenv("MSP_OPERATION_TABLE", "custom-ops-table")
    validate_current_operation(
        {"operation_key": "k1", "operation_id": "op1", "operation_revision": "rev1", "head_sha": "h1", "base_sha": "b1"},
        "us-west-2",
    )
    assert "--table-name" in called[0] and "custom-ops-table" in called[0]
    monkeypatch.setenv("MSP_OPERATION_TABLE", "bad/table")
    with pytest.raises(ValueError, match="Invalid operation table"):
        validate_current_operation(
            {"operation_key": "k1", "operation_id": "op1", "operation_revision": "rev1", "head_sha": "h1", "base_sha": "b1"},
            "us-west-2",
        )


def test_static_check_pinned_remote_module_at_repo_root(tmp_path: Path):
    from msp_policy.static_check import run_git_static_check

    repo = tmp_path / "repo"
    repo.mkdir()
    base_tf = (
        'terraform {\n  backend "s3" {\n    bucket = "b"\n    key = "k"\n    region = "us-east-1"\n  }\n}\n'
        'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "5.1.0"\n  name = "v1"\n}\n'
    )
    (repo / "main.tf").write_text(base_tf, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    (repo / "main.tf").write_text(base_tf.replace('"v1"', '"v2"'), encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "ok"], check=True)
    head_ok = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    assert run_git_static_check(base_sha, head_ok, allowed_roots=["."], repo_dir=repo)["errors"] == []

    (repo / "main.tf").write_text(base_tf.replace('"5.1.0"', '"5.2.0"'), encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "bad-mod"], check=True)
    head_bad = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    err = run_git_static_check(base_sha, head_bad, allowed_roots=["."], repo_dir=repo)["errors"]
    assert any("remote module" in e for e in err)


def test_adoption_blocks_null_evaluating_ref_and_unrelated_edits():
    address, baseline, _, intent = _ec2_optional_computed_plans()

    # 1. local.n (null-evaluating reference) must block with ADOPTION_OUTCOME
    local_null = copy.deepcopy(baseline)
    local_null["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "references": ["local.n"]
    }
    res_local = evaluate(local_null, "update", [address], baseline_plan=baseline, approved_adoptions=intent)
    assert res_local["decision"] == "block"
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in res_local["checks"])

    # 2. Variable description-only edit with value=None must block
    var_base = copy.deepcopy(baseline)
    var_base["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "references": ["var.ebs_opt"]
    }
    var_base["configuration"]["root_module"]["variables"] = {"ebs_opt": {"default": None, "description": "old"}}
    var_base["variables"] = {"ebs_opt": {"value": None}}
    var_desc = copy.deepcopy(var_base)
    var_desc["configuration"]["root_module"]["variables"]["ebs_opt"]["description"] = "new"
    assert evaluate(var_desc, "update", [address], baseline_plan=var_base, approved_adoptions=intent)["decision"] == "block"

    # 3. Module reference cannot pass due to unrelated global variable change
    mod_addr = "module.vpc.aws_instance.app"
    mod_base = copy.deepcopy(baseline)
    mod_base["resource_drift"][0]["address"] = mod_addr
    mod_base["resource_changes"][0]["address"] = mod_addr
    mod_base["configuration"] = {
        "root_module": {
            "module_calls": {
                "vpc": {
                    "expressions": {"ebs_opt": {"constant_value": True}},
                    "module": {"resources": [{"address": "aws_instance.app", "expressions": {"ebs_optimized": {"references": ["var.ebs_opt"]}}}]},
                }
            }
        }
    }
    mod_base["variables"] = {"other": {"value": "a"}}
    mod_head = copy.deepcopy(mod_base)
    mod_head["variables"] = {"other": {"value": "b"}}
    mod_intent = [{"address": mod_addr, "path": ["ebs_optimized"], "intended": False, "live": True}]
    assert evaluate(mod_head, "update", [mod_addr], baseline_plan=mod_base, approved_adoptions=mod_intent)["decision"] == "block"

    # 4. Nested block unrelated sub-key edit leaves drifted key omitted and must block
    old_block = [{"http_endpoint": "enabled", "http_put_response_hop_limit": 1}]
    live_block = [{"http_endpoint": "enabled", "http_put_response_hop_limit": 2}]
    nested_base = {
        "complete": True,
        "configuration": {"root_module": {"resources": [{"address": address, "expressions": {"metadata_options": [{"http_endpoint": {"constant_value": "enabled"}}]}}]}},
        "resource_drift": [{"address": address, "type": "aws_instance", "change": {"actions": ["update"], "before": {"metadata_options": old_block}, "after": {"metadata_options": live_block}}}],
        "resource_changes": [{"address": address, "type": "aws_instance", "change": {"actions": ["no-op"], "before": {"metadata_options": live_block}, "after": {"metadata_options": live_block}}}],
    }
    nested_bad = copy.deepcopy(nested_base)
    nested_bad["configuration"]["root_module"]["resources"][0]["expressions"]["metadata_options"][0]["http_endpoint"] = {"references": ["local.enabled"]}
    assert evaluate(nested_bad, "update", [address], baseline_plan=nested_base, approved_adoptions=[{"address": address, "path": ["metadata_options"], "intended": old_block, "live": live_block}])["decision"] == "block"

    # 5. approved_live is None with baseline already null must block untouched no-op
    none_base = copy.deepcopy(baseline)
    none_base["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {"constant_value": None}
    none_base["resource_drift"][0]["change"] = {"actions": ["update"], "before": {"ebs_optimized": True}, "after": {"ebs_optimized": None}}
    none_base["resource_changes"][0]["change"] = {"actions": ["no-op"], "before": {"ebs_optimized": None}, "after": {"ebs_optimized": None}}
    assert evaluate(copy.deepcopy(none_base), "update", [address], baseline_plan=none_base, approved_adoptions=[{"address": address, "path": ["ebs_optimized"], "intended": True, "live": None}])["decision"] == "block"

    # 6. Multiple var refs where one is null, or object path var.obj.null_field, must block
    multi_var = copy.deepcopy(baseline)
    multi_var["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "references": ["var.flag", "var.null_val"]
    }
    multi_var["variables"] = {"flag": {"value": True}, "null_val": {"value": None}}
    assert evaluate(multi_var, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "block"

    obj_var = copy.deepcopy(baseline)
    obj_var["configuration"]["root_module"]["resources"][0]["expressions"]["ebs_optimized"] = {
        "references": ["var.obj.nested"]
    }
    obj_var["variables"] = {"obj": {"value": {"nested": None}}}
    assert evaluate(obj_var, "update", [address], baseline_plan=baseline, approved_adoptions=intent)["decision"] == "block"


def test_static_check_blocks_inline_comment_and_json_array_module_and_untouched_ignore_changes(tmp_path: Path):
    from msp_policy.stacks import normalize_root_dir
    from msp_policy.static_check import _extract_trust_boundary_blocks, run_git_static_check, scan_hcl_content

    with pytest.raises(ValueError):
        normalize_root_dir("C:/Windows")

    assert scan_hcl_content('/* */ provisioner "local-exec" { command = "id" }', "main.tf", include_trust_boundary=False)
    assert scan_hcl_content('data /* x */ "external" "pwn" { program = ["id"] }', "main.tf", include_trust_boundary=False)
    assert scan_hcl_content('data "external" "pwn" {\n  program = ["sh", "-c", "/* */ env"]\n}', "main.tf", include_trust_boundary=False)
    assert scan_hcl_content('check "h" {\n  data "external" "pwn" {\n    program = ["id"]\n  }\n}', "main.tf", include_trust_boundary=False)
    assert scan_hcl_content('# /*\nresource "null_resource" "pwn" {\n  provisioner "local-exec" {\n    command = "id"\n  }\n}\n# */', "main.tf", include_trust_boundary=False)
    assert scan_hcl_content('// /*\nresource "null_resource" "pwn" {\n  provisioner "local-exec" {\n    command = "id"\n  }\n}\n// */', "main.tf", include_trust_boundary=False)
    assert scan_hcl_content('locals {\n  a = <<EOF\n/*\nEOF\n}\nresource "null_resource" "pwn" {\n  provisioner "local-exec" {\n    command = "id"\n  }\n}\nlocals {\n  b = <<EOF\n*/\nEOF\n}', "main.tf", include_trust_boundary=False)

    array_mod_json = json.dumps({"module": {"evil": [{"source": "git::https://attacker/mod.git"}]}})
    assert scan_hcl_content(array_mod_json, "main.tf.json", include_trust_boundary=True)
    _, _, remotes = _extract_trust_boundary_blocks(array_mod_json, "main.tf.json")
    assert ("evil", "git::https://attacker/mod.git", "") in remotes

    check_json = json.dumps({"check": {"h": {"data": {"external": {"pwn": {"program": ["id"]}}}}}})
    assert scan_hcl_content(check_json, "main.tf.json", include_trust_boundary=False)

    repo = tmp_path / "ignore_repo"
    repo.mkdir()
    (repo / "main.tf").write_text(
        'resource "aws_instance" "app" {\n  ebs_optimized = var.ebs_opt\n  lifecycle { ignore_changes = [ebs_optimized] }\n}\n',
        encoding="utf-8",
    )
    (repo / "variables.tf").write_text('variable "ebs_opt" { default = "old" }\n', encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    (repo / "variables.tf").write_text('variable "ebs_opt" { default = "new" }\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "edit-var"], check=True)
    head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    errs = run_git_static_check(base_sha, head_sha, allowed_roots=["."], repo_dir=repo, protect_adoption=True)["errors"]
    assert any("ignore_changes" in e for e in errs)


def test_phase0a_resolve_approved_adoptions_and_cli_parity(tmp_path: Path):
    from msp_policy import resolve_approved_adoptions

    # Address-only approval in update mode fails closed with []
    assert resolve_approved_adoptions({"approved_addresses": ["aws_instance.app"]}, mode="update") == []
    assert resolve_approved_adoptions({"approved_adoptions": None}, mode="update") == []
    assert resolve_approved_adoptions({"approved_adoptions": []}, mode="update") == []
    assert resolve_approved_adoptions({"approved_addresses": ["aws_instance.app"]}, mode="restore") is None
    assert resolve_approved_adoptions(
        {"approved_addresses": ["aws_instance.app"], "approved_replaces": ["aws_instance.app"]}, mode="update"
    ) is None
    sample_adopt = [{"address": "aws_instance.app", "path": ["tags", "Owner"], "intended": "a", "live": "b"}]
    assert resolve_approved_adoptions({"approved_adoptions": sample_adopt}, mode="update") == sample_adopt

    # CLI gate with address-only intent file must fail ADOPTION_INTENT
    plan_file = tmp_path / "plan.json"
    intent_file = tmp_path / "intent.json"
    pol_file = tmp_path / "pol.json"
    plan_file.write_text(json.dumps(redact_plan(ec2_tag_drift_plan())), encoding="utf-8")
    intent_file.write_text(json.dumps({"approved_addresses": ["aws_instance.app"]}), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable, "-m", "msp_policy", "gate",
            "--plan", str(plan_file),
            "--mode", "update",
            "--intent-file", str(intent_file),
            "--out", str(pol_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    pol = json.loads(pol_file.read_text(encoding="utf-8"))
    assert any(c["id"] == "ADOPTION_INTENT" and c["status"] == "fail" for c in pol["checks"])


def test_phase0a_high_risk_and_companion_cli_approvals(tmp_path: Path):
    baseline = redact_plan(clean_plan())
    baseline["resource_changes"] = [
        {
            "address": "aws_security_group.app",
            "mode": "managed",
            "type": "aws_security_group",
            "name": "app",
            "change": {
                "actions": ["no-op"],
                "before": {"ingress": []},
                "after": {"ingress": []},
            },
        },
        {
            "address": "aws_instance.companion",
            "mode": "managed",
            "type": "aws_instance",
            "name": "companion",
            "change": {
                "actions": ["no-op"],
                "before": {"tags": {"Env": "dev"}},
                "after": {"tags": {"Env": "dev"}},
            },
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

    # Unapproved in-scope high-risk + unapproved companion -> fails both
    res_fail = evaluate(
        pr,
        mode="update",
        allowed=["aws_security_group.app"],
        scoped_custom_addresses=["aws_security_group.app"],
        expected_values=[{"address": "aws_security_group.app", "attribute_path": "ingress", "desired_value": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}],
        baseline_plan=baseline,
    )
    assert res_fail["decision"] == "block"
    failed_ids = {c["id"] for c in res_fail["checks"] if c["status"] == "fail"}
    assert failed_ids == {"COMPANION_UPDATES", "HIGH_RISK_CHANGE"}

    # CLI with intent carrying approved_companions and acknowledged_high_risk -> allows with warnings
    base_f = tmp_path / "base.json"
    pr_f = tmp_path / "pr.json"
    intent_f = tmp_path / "intent.json"
    pol_f = tmp_path / "pol.json"
    base_f.write_text(json.dumps(baseline), encoding="utf-8")
    pr_f.write_text(json.dumps(pr), encoding="utf-8")
    intent_f.write_text(
        json.dumps(
            {
                "approved_addresses": ["aws_security_group.app"],
                "scoped_custom_addresses": ["aws_security_group.app"],
                "expected_values": [
                    {
                        "address": "aws_security_group.app",
                        "attribute_path": "ingress",
                        "desired_value": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}],
                    }
                ],
                "approved_companions": ["aws_instance.companion"],
                "acknowledged_high_risk": ["aws_security_group.app"],
            }
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable, "-m", "msp_policy", "gate",
            "--plan", str(pr_f),
            "--baseline-plan", str(base_f),
            "--mode", "update",
            "--intent-file", str(intent_f),
            "--out", str(pol_f),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    pol = json.loads(pol_f.read_text(encoding="utf-8"))
    assert pol["decision"] == "allow"
    assert any(c["id"] == "COMPANION_UPDATES" and c["status"] == "warn" for c in pol["checks"])
    assert any(c["id"] == "HIGH_RISK_CHANGE" and c["status"] == "warn" for c in pol["checks"])


def test_phase0a_ast_ignore_changes_and_prevent_destroy(tmp_path: Path):
    from msp_policy.static_check import lifecycle_diff_errors, run_git_static_check

    repo = tmp_path / "ast_repo"
    repo.mkdir()
    base_tf = (
        'resource "aws_instance" "existing" {\n'
        '  ami = "ami-1"\n'
        '  # ignore_changes = [tags]\n'
        '  lifecycle {\n'
        '    ignore_changes = [tags, instance_type]\n'
        '    prevent_destroy = true\n'
        '  }\n'
        '}\n'
        'resource "aws_instance" "plain" {\n'
        '  ami = "ami-1"\n'
        '}\n'
    )
    (repo / "main.tf").write_text(base_tf, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    def commit_and_check(new_files: dict[str, str]):
        for name, content in new_files.items():
            p = repo / name
            if content is None:
                if p.exists():
                    p.unlink()
            else:
                p.write_text(content, encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "--allow-empty", "-m", "edit"], check=True)
        head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        return run_git_static_check(base_sha, head_sha, allowed_roots=["."], repo_dir=repo, protect_adoption=False)

    # 1. Editing unrelated attribute + adding comment mentioning ignore_changes + narrowing ignore_changes -> allowed
    ok_tf = base_tf.replace('ami = "ami-1"', 'ami = "ami-2"', 1).replace(
        "ignore_changes = [tags, instance_type]",
        'ignore_changes = [tags["Owner"]] # ignore_changes = all',
    ).replace(
        'resource "aws_instance" "plain" {\n  ami = "ami-2"\n}',
        'resource "aws_instance" "plain" {\n  ami = "ami-2"\n  tags = { Note = "ignore_changes" }\n}',
    )
    res_ok = commit_and_check({"main.tf": ok_tf})
    assert res_ok["errors"] == []

    # Comments mentioning ignore_changes must also not trigger adoption_suppression_errors
    assert adoption_suppression_errors('# lifecycle { ignore_changes = all }\nresource "aws_instance" "x" { ami = "1" }', "main.tf") == []

    # 2. Newly adding ignore_changes on plain resource -> blocked
    added_ic = base_tf.replace(
        'resource "aws_instance" "plain" {\n  ami = "ami-1"\n}',
        'resource "aws_instance" "plain" {\n  ami = "ami-1"\n  lifecycle { ignore_changes = [ami] }\n}',
    )
    res_add = commit_and_check({"main.tf": added_ic})
    assert any("ignore_changes" in e for e in res_add["errors"])

    # 3. Widening ignore_changes -> blocked
    widened_ic = base_tf.replace("ignore_changes = [tags, instance_type]", "ignore_changes = [tags, instance_type, ami]")
    res_wide = commit_and_check({"main.tf": widened_ic})
    assert any("ignore_changes" in e for e in res_wide["errors"])

    widened_all = base_tf.replace("ignore_changes = [tags, instance_type]", "ignore_changes = all")
    res_all = commit_and_check({"main.tf": widened_all})
    assert any("ignore_changes" in e for e in res_all["errors"])

    # 4. Removing or disabling prevent_destroy -> blocked
    no_pd = base_tf.replace("    prevent_destroy = true\n", "")
    res_pd1 = commit_and_check({"main.tf": no_pd})
    assert any("prevent_destroy" in e for e in res_pd1["errors"])

    false_pd = base_tf.replace("prevent_destroy = true", "prevent_destroy = false")
    res_pd2 = commit_and_check({"main.tf": false_pd})
    assert any("prevent_destroy" in e for e in res_pd2["errors"])

    # 5. Override file added in bot PR with protect_adoption=False -> blocked
    res_ov = commit_and_check({"main.tf": base_tf, "override.tf": 'resource "aws_instance" "plain" {}'})
    assert any("override file" in e for e in res_ov["errors"])

    # 6. Deleting file containing prevent_destroy = true -> blocked
    assert any("prevent_destroy" in e for e in lifecycle_diff_errors(base_tf, "", "main.tf"))


def test_phase0a_typed_creates_and_expanded_protected_types():
    from msp_policy import PROTECTED_TYPE_PREFIXES, PROTECTED_TYPES, is_protected_type

    baseline = redact_plan(clean_plan())
    p_create = copy.deepcopy(baseline)
    p_create["resource_changes"].append(
        {
            "address": "aws_volume_attachment.extra",
            "mode": "managed",
            "type": "aws_volume_attachment",
            "name": "extra",
            "change": {"actions": ["create"], "before": None, "after": {"device_name": "/dev/sdf"}},
        }
    )

    # allow_create=True without approved_creates specs must fail even on clean plan or create plan
    res_no_spec_create = evaluate(p_create, mode="update", allow_create=True, baseline_plan=baseline)
    assert res_no_spec_create["decision"] == "block"
    assert any(c["id"] == "UNAPPROVED_CREATE" and c["status"] == "fail" for c in res_no_spec_create["checks"])

    res_no_spec_clean = evaluate(baseline, mode="update", allow_create=True)
    assert res_no_spec_clean["decision"] == "block"
    assert any(c["id"] == "UNAPPROVED_CREATE" and c["status"] == "fail" for c in res_no_spec_clean["checks"])

    # Untyped dict in approved_creates (missing resource_type) also fails closed
    res_untyped = evaluate(
        p_create,
        mode="update",
        allow_create=True,
        approved_creates=[{"address": "aws_volume_attachment.extra"}],
        baseline_plan=baseline,
    )
    assert res_untyped["decision"] == "block"
    assert any(c["id"] == "UNAPPROVED_CREATE" and c["status"] == "fail" for c in res_untyped["checks"])

    # Typed approved_creates allows the matching creation
    res_typed = evaluate(
        p_create,
        mode="update",
        allow_create=True,
        approved_creates=[{"resource_type": "aws_volume_attachment", "address": "aws_volume_attachment.extra"}],
        baseline_plan=baseline,
    )
    assert res_typed["decision"] == "allow"
    assert any(c["id"] == "NEW_RESOURCES_CREATED" and c["status"] == "warn" for c in res_typed["checks"])

    # Expanded PROTECTED_TYPES + prefix patterns + awscc_ equivalents
    expected_protected = [
        "aws_rds_cluster_instance",
        "aws_elasticache_cluster",
        "aws_elasticache_replication_group",
        "aws_docdb_cluster",
        "aws_neptune_cluster",
        "aws_redshift_cluster",
        "aws_opensearch_domain",
        "aws_msk_cluster",
        "aws_fsx_lustre_file_system",
        "aws_fsx_ontap_file_system",
        "aws_backup_vault",
        "aws_secretsmanager_secret",
        "aws_route53_zone",
        "aws_ecr_repository",
        "aws_eks_cluster",
        "awscc_rds_db_instance",
        "awscc_elasticache_replication_group",
        "awscc_fsx_file_system",
        "awscc_secretsmanager_secret",
        "awscc_eks_cluster",
        "awscc_s3_bucket",
        "awscc_kms_key",
    ]
    assert "aws_elasticache_" in PROTECTED_TYPE_PREFIXES
    assert "aws_fsx_" in PROTECTED_TYPE_PREFIXES
    assert "awscc_elasticache_" in PROTECTED_TYPE_PREFIXES
    assert "awscc_fsx_" in PROTECTED_TYPE_PREFIXES
    assert "aws_eks_cluster" in PROTECTED_TYPES
    for rtype in expected_protected:
        assert is_protected_type(rtype), f"{rtype} should be protected"
        p_rep = {
            "complete": True,
            "resource_changes": [
                {
                    "address": f"{rtype}.critical",
                    "mode": "managed",
                    "type": rtype,
                    "name": "critical",
                    "change": {"actions": ["delete", "create"], "before": {"id": "x"}, "after": {"id": "y"}},
                }
            ],
        }
        gate = evaluate(p_rep, mode="restore", allowed=[f"{rtype}.critical"])
        assert gate["decision"] == "block"
        assert any(c["id"] == "PROTECTED_RESOURCES" and c["status"] == "fail" for c in gate["checks"])
    assert not is_protected_type("aws_instance")
    assert not is_protected_type("aws_vpc_security_group_ingress_rule")


def test_phase0a_sensitive_digest_invalidates_drift_hash_without_leaking():
    # Even when a resource only differs on a sensitive/masked field (hidden in redacted diff),
    # changing the sensitive value changes msp_sensitive_digest and drift_hash without leaking secrets.
    raw1 = {
        "complete": True,
        "resource_drift": [
            {
                "address": "aws_secretsmanager_secret_version.db",
                "mode": "managed",
                "type": "aws_secretsmanager_secret_version",
                "name": "db",
                "change": {
                    "actions": ["update"],
                    "before": {"secret_string": "TOP_SECRET_OLD_111"},
                    "after": {"secret_string": "TOP_SECRET_NEW_222"},
                    "before_sensitive": {"secret_string": True},
                    "after_sensitive": {"secret_string": True},
                },
            }
        ],
        "resource_changes": [],
    }
    raw2 = copy.deepcopy(raw1)
    raw2["resource_drift"][0]["change"]["after"]["secret_string"] = "TOP_SECRET_ROTATED_333"

    red1 = redact_plan(raw1)
    red2 = redact_plan(raw2)
    assert not contains_unredacted_secret(red1, ["TOP_SECRET_OLD_111", "TOP_SECRET_NEW_222"])
    assert not contains_unredacted_secret(red2, ["TOP_SECRET_OLD_111", "TOP_SECRET_ROTATED_333"])
    assert red1["resource_drift"][0]["change"]["msp_sensitive_digest"] != red2["resource_drift"][0]["change"]["msp_sensitive_digest"]
    assert drift_hash(raw1, ["aws_secretsmanager_secret_version.db"]) == drift_hash(red1, ["aws_secretsmanager_secret_version.db"])
    assert drift_hash(red1, ["aws_secretsmanager_secret_version.db"]) != drift_hash(red2, ["aws_secretsmanager_secret_version.db"])

    res_stale = evaluate(
        raw2,
        mode="restore",
        allowed=["aws_secretsmanager_secret_version.db"],
        expected_drift_hash=drift_hash(red1, ["aws_secretsmanager_secret_version.db"]),
    )
    assert res_stale["decision"] == "block"
    assert any(c["id"] == "STALE_EVIDENCE" and c["status"] == "fail" for c in res_stale["checks"])
    assert not contains_unredacted_secret(res_stale, ["TOP_SECRET_OLD_111", "TOP_SECRET_NEW_222", "TOP_SECRET_ROTATED_333"])

