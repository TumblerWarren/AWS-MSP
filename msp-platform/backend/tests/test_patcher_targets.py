"""Regression checks for adopting live values without changing restore selections."""

import copy
import json

import pytest
from msp_policy import evaluate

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
    finding = Finding(address=APPROVAL["address"], root_dir="infra", redacted_plan_json=json.dumps(plan))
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
