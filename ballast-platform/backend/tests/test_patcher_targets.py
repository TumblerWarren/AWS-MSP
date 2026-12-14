"""Regression checks for adopting live values without changing restore selections."""

import copy
import json

import pytest
from ballast_policy import evaluate, terraform_plan_to_changeset

from app.agents.patcher import build_patch_prompt
from app.agents.patcher_targets import literal_adoption_errors
from app.models import Finding


ORIGINAL = "sg-original"
LIVE = ["sg-extra-a", "sg-extra-b", ORIGINAL]
APPROVAL = {"address": "aws_db_instance.main", "path": ["vpc_security_group_ids"],
            "intended": [ORIGINAL], "live": LIVE}


def test_model_receives_baseline_context_and_explicit_selected_targets():
    approvals = [APPROVAL, {"address": "aws_db_instance.main", "path": ["tags", "Cost.Center/Team"],
                            "intended": "old-team", "live": "new-team"}]
    before = copy.deepcopy(approvals)
    finding = Finding(address="aws_db_instance.main", root_dir="infra", changes_json=json.dumps([
        {"path": "backup_retention_period", "before": 7, "after": 1},
    ]))
    prompt = build_patch_prompt(finding, approved_adoptions=approvals)
    targets = json.loads(prompt.split("```json\n")[1].split("\n```")[0])
    assert len(targets) == 2
    assert targets[0] == {"address": "aws_db_instance.main", "path": ["vpc_security_group_ids"],
                          "action": "update_terraform", "terraform_baseline_value": [ORIGINAL],
                          "live_value": LIVE, "approved_target_value": LIVE}
    assert targets[1]["path"] == ["tags", "Cost.Center/Team"]
    assert targets[1]["terraform_baseline_value"] == "old-team"
    assert targets[1]["approved_target_value"] == targets[1]["live_value"] == "new-team"
    assert '"intended"' not in prompt and "backup_retention_period" not in prompt
    assert '+  "sg-extra-a"' in prompt
    assert '-"old-team"' in prompt and '+"new-team"' in prompt
    assert approvals == before  # The immutable evidence schema is unchanged.


def test_plan_context_labels_direction_and_redacts_secrets_without_adding_approvals():
    change = {"actions": ["update"], "before": {"vpc_security_group_ids": LIVE, "password": "private-fixture"},
              "after": {"vpc_security_group_ids": [ORIGINAL], "password": "private-fixture"},
              "before_sensitive": {"password": True}, "after_sensitive": {"password": True}}
    plan = {"resource_changes": [
        {"address": APPROVAL["address"], "type": "aws_db_instance", "change": change},
        {"address": "aws_instance.unselected", "change": {"actions": ["delete"]}},
    ]}
    finding = Finding(address=APPROVAL["address"], root_dir="infra", redacted_plan_json=json.dumps(terraform_plan_to_changeset(plan).to_dict()))
    prompt = build_patch_prompt(finding, approved_adoptions=[APPROVAL])
    assert "private-fixture" not in prompt and "aws_instance.unselected" not in prompt
    assert "before = live AWS" in prompt and "BEFORE this patch" in prompt
    targets = json.loads(prompt.split("```json\n")[1].split("\n```")[0])
    assert len(targets) == 1 and targets[0]["approved_target_value"] == LIVE


@pytest.mark.parametrize("json_format", [False, True])
def test_wrong_rds_literal_is_rejected_but_full_live_set_is_accepted(json_format):
    def files(groups):
        if json_format:
            return {"infra/database.tf.json": json.dumps({"resource": {"aws_db_instance": {"main": {
                "vpc_security_group_ids": groups, "backup_retention_period": 7,
            }}}}).encode()}
        return {"infra/database.tf": ('resource "aws_db_instance" "main" {\n'
                f'vpc_security_group_ids = {json.dumps(groups)}\nbackup_retention_period = 7\n}}').encode()}

    assert len(literal_adoption_errors(files([ORIGINAL]), "infra", [APPROVAL])) == 1
    assert literal_adoption_errors(files(list(reversed(LIVE))), "infra", [APPROVAL]) == []


def test_expressions_are_left_to_the_trusted_plan_not_rejected_as_literals():
    files = {"infra/database.tf": b'resource "aws_db_instance" "main" {\n'
             b'vpc_security_group_ids = concat([data.aws_security_group.rds.id], var.extra_groups)\n}'}
    assert literal_adoption_errors(files, "infra", [APPROVAL]) == []


def test_json_string_targets_use_semantic_comparison_without_losing_types():
    approval = {"address": "terraform_data.settings", "path": ["input"],
                "live": '[{"enabled":true,"memory":512}]'}
    def files(value):
        return {"infra/main.tf.json": json.dumps({"resource": {"terraform_data": {"settings": {
            "input": json.dumps(value, indent=2),
        }}}}).encode()}
    assert literal_adoption_errors(files([{"memory": 512, "enabled": True}]), "infra", [approval]) == []
    assert literal_adoption_errors(files([{"memory": 512, "enabled": 1}]), "infra", [approval])


def test_mixed_adoption_preserves_restorable_fields_and_other_resources():
    address = "aws_db_instance.main"
    original = {"vpc_security_group_ids": [ORIGINAL], "instance_class": "db.t3.micro", "backup_retention_period": 7}
    live = {"vpc_security_group_ids": LIVE, "instance_class": "db.t3.small", "backup_retention_period": 1}
    baseline = {
        "resource_drift": [{"address": address, "change": {"before": original, "after": live}}],
        "resource_changes": [
            {"address": address, "type": "aws_db_instance", "change": {
                "actions": ["update"], "before": live, "after": original}},
            {"address": "aws_instance.other", "type": "aws_instance", "change": {
                "actions": ["update"], "before": {"instance_type": "t3.large"},
                "after": {"instance_type": "t3.small"}}},
        ],
    }
    approvals = [APPROVAL, {"address": address, "path": ["instance_class"],
                            "intended": "db.t3.micro", "live": "db.t3.small"}]
    candidate = copy.deepcopy(baseline)
    planned = candidate["resource_changes"][0]["change"]["after"]
    planned.update(vpc_security_group_ids=LIVE, instance_class="db.t3.small")

    def verdict():
        return evaluate(candidate, "update", [address], baseline_plan=baseline, approved_adoptions=approvals)

    assert verdict()["decision"] == "allow"  # Retention still plans a restore to 7; sibling is unchanged.
    planned["vpc_security_group_ids"] = [ORIGINAL]
    assert any(c["id"] == "ADOPTION_OUTCOME" for c in verdict()["checks"])
    planned["vpc_security_group_ids"] = LIVE
    planned["backup_retention_period"] = 1  # Accidentally adopting the restore selection must fail.
    assert any(c["id"] == "ADOPTION_SCOPE" for c in verdict()["checks"])
    planned["backup_retention_period"] = 7
    candidate["resource_changes"][1]["change"]["after"]["instance_type"] = "t3.large"
    assert any(c["id"] == "ADOPTION_SCOPE" for c in verdict()["checks"])


@pytest.mark.parametrize(("configured", "live"), [
    ('"7"', 7), ('7.0', 7), ('"true"', True), ('true', "true"),
    ('["7"]', [7]), ('{ count = "7" }', {"count": 7}),
])
def test_offline_guard_defers_possible_terraform_primitive_conversions(configured, live):
    files = {"infra/main.tf": f'resource "terraform_data" "settings" {{\ninput = {configured}\n}}'.encode()}
    approval = {"address": "terraform_data.settings", "path": ["input"], "live": live}
    assert literal_adoption_errors(files, "infra", [approval]) == []


@pytest.mark.parametrize(("configured", "live", "wrong"), [
    ('false', False, True), ('0', 0, 1), ('""', "", "different"),
    ('[]', [], ["extra"]), ('{}', {}, {"extra": "value"}),
])
def test_falsy_and_empty_targets_are_not_treated_as_missing(configured, live, wrong):
    files = {"infra/main.tf": f'resource "terraform_data" "settings" {{\ninput = {configured}\n}}'.encode()}
    approval = {"address": "terraform_data.settings", "path": ["input"], "live": live}
    assert not literal_adoption_errors(files, "infra", [approval])
    assert literal_adoption_errors(files, "infra", [{**approval, "live": wrong}])


def test_literal_map_keys_and_indexed_resource_addresses():
    files = {"infra/main.tf": b'resource "aws_instance" "app" {\n'
             b'tags = { "Cost.Center/Team" = "payments", Cost = "unrelated" }\n}'}
    approval = {"address": 'aws_instance.app["api.eu"]', "path": ["tags", "Cost.Center/Team"], "live": "payments"}
    assert not literal_adoption_errors(files, "infra", [approval])
    assert literal_adoption_errors(files, "infra", [{**approval, "live": "old"}])


@pytest.mark.parametrize("content", [b'resource "aws_db_instance" "main" {', b'\xff'])
def test_unparseable_hcl_returns_a_safe_error(content):
    errors = literal_adoption_errors({"infra/main.tf": content}, "infra", [APPROVAL])
    assert errors == ["Cannot parse Terraform configuration: infra/main.tf"]


@pytest.mark.parametrize("attributes", ["", "input = null", 'input = var.current_value'])
def test_omitted_null_and_computed_fields_require_ci(attributes):
    files = {"infra/main.tf": f'resource "terraform_data" "settings" {{\n{attributes}\n}}'.encode()}
    assert not literal_adoption_errors(files, "infra", [{"address": "terraform_data.settings", "path": ["input"], "live": 7}])


def test_nested_module_values_are_not_misread_as_root_resource_literals():
    files = {"infra/main.tf": b'resource "aws_db_instance" "main" {\nvpc_security_group_ids = ["root-only"]\n}'}
    assert not literal_adoption_errors(files, "infra", [{**APPROVAL, "address": 'module.db["eu"].aws_db_instance.main'}])


def test_one_possible_conversion_does_not_hide_a_separate_wrong_literal():
    files = {"infra/main.tf": b'resource "terraform_data" "settings" {\n'
             b'input = { count = "7", owner = "wrong" }\n}'}
    approval = {"address": "terraform_data.settings", "path": ["input"], "live": {"count": 7, "owner": "correct"}}
    assert literal_adoption_errors(files, "infra", [approval])


def test_ordered_lists_keep_their_order_and_duplicate_declarations_fail_closed():
    approval = {"address": "terraform_data.settings", "path": ["input"], "live": ["first", "second"]}
    resource = b'resource "terraform_data" "settings" {\ninput = ["second", "first"]\n}'
    assert literal_adoption_errors({"infra/a.tf": resource}, "infra", [approval])
    errors = literal_adoption_errors({"infra/a.tf": resource, "infra/b.tf": resource}, "infra", [approval])
    assert "Duplicate Terraform resource" in errors[0]


def test_nested_sensitive_plan_context_does_not_expose_credentials():
    data = {"container_definitions": json.dumps([{"name": "api", "environment": [
        {"name": "DB_PASSWORD", "value": "nested-secret-fixture"},
    ]}]), "settings": {"private": "masked-secret-fixture"}}
    plan = {"resource_changes": [{"address": APPROVAL["address"], "change": {
        "actions": ["update"], "before": data, "after": data,
        "before_sensitive": {"settings": True}, "after_sensitive": {"settings": True},
    }}]}
    finding = Finding(address=APPROVAL["address"], root_dir="infra", redacted_plan_json=json.dumps(terraform_plan_to_changeset(plan).to_dict()))
    prompt = build_patch_prompt(finding, approved_adoptions=[APPROVAL])
    assert "nested-secret-fixture" not in prompt and "masked-secret-fixture" not in prompt


def test_nested_block_allows_omitted_computed_fields_but_requires_drifted_keys():
    intended_block = {
        "delete_on_termination": True, "device_name": "/dev/xvda", "encrypted": True,
        "iops": 3000, "kms_key_id": "arn:aws:kms:ap-south-1:123456789012:key/abc",
        "tags": None, "tags_all": {"Env": "prod"}, "throughput": 125,
        "volume_id": "vol-12345", "volume_size": 8, "volume_type": "gp3",
    }
    live_block = {**intended_block, "tags": {}}
    approval = {
        "address": "aws_instance.app", "path": ["root_block_device"],
        "intended": [intended_block], "live": [live_block],
    }
    with_drifted_key = (
        b'resource "aws_instance" "app" {\n'
        b'  root_block_device {\n'
        b'    volume_type = "gp3"\n'
        b'    volume_size = 8\n'
        b'    encrypted   = true\n'
        b'    tags        = {}\n'
        b'  }\n'
        b'}\n'
    )
    missing_drifted_key = (
        b'resource "aws_instance" "app" {\n'
        b'  root_block_device {\n'
        b'    volume_type = "gp3"\n'
        b'    volume_size = 8\n'
        b'    encrypted   = true\n'
        b'  }\n'
        b'}\n'
    )
    wrong_value = with_drifted_key.replace(b"volume_size = 8", b"volume_size = 16")
    assert literal_adoption_errors({"envs/prod/compute.tf": with_drifted_key}, "envs/prod", [approval]) == []
    assert literal_adoption_errors({"envs/prod/compute.tf": missing_drifted_key}, "envs/prod", [approval])
    assert literal_adoption_errors({"envs/prod/compute.tf": wrong_value}, "envs/prod", [approval])
