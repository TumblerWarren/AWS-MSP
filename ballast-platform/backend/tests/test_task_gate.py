"""Gate rules for the dedicated approval kinds: Adopt (``exclusive_import``), codify state and Adopt cleanup."""
import copy
import functools
import json
import subprocess
import sys
from dataclasses import replace

import pytest

from ballast_policy import drift_hash, evaluate, redact_plan, resolve_approved_adoptions
from ballast_policy.blast_radius import evaluate_consumer
from ballast_policy.changeset import terraform_plan_to_changeset
from ballast_policy.gate import ADOPT_ADDITIVE_ATTRIBUTES

ADDRESS = "aws_s3_bucket.logs"
IMPORT_ID = "acme-logs"
IMPORT = {"import_id": IMPORT_ID, "resource_type": "aws_s3_bucket", "address": ADDRESS}
VALUES = {"id": IMPORT_ID, "bucket": IMPORT_ID}


def plan(*rows, outputs=None):
    return {
        "format_version": "1.2", "terraform_version": "1.10.5", "resource_drift": [], "applyable": True,
        "complete": True, "errored": False, "resource_changes": list(rows),
        **({"output_changes": outputs} if outputs else {}),
    }


def row(address, actions, *, importing=None, before=None, after=None, reason=None, previous=None):
    rtype, name = address.rsplit(".", 1)
    change = {"actions": list(actions), "before": before, "after": after}
    if importing:
        change["importing"] = {"id": importing}
    out = {"address": address, "mode": "managed", "type": rtype.split(".")[-1], "name": name, "change": change}
    if reason:
        out["action_reason"] = reason
    if previous:
        out["previous_address"] = previous
    return out


def pure_import(address=ADDRESS, import_id=IMPORT_ID, actions=("no-op",)):
    return row(address, actions, importing=import_id, before=VALUES, after=VALUES)


def adopt(head, baseline=None, **kwargs):
    return evaluate(
        redact_plan(head), "update", [ADDRESS], baseline_plan=redact_plan(baseline or plan()), allowed_imports=[IMPORT],
        exclusive_import=True, **kwargs,
    )


def check(result, rule):
    return next((c for c in result["checks"] if c["id"] == rule), None)


# --- Adopt --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("actions", [("no-op",), ("import",)])
def test_adopt_accepts_one_pure_import_and_nothing_else(actions):
    result = adopt(plan(pure_import(actions=actions)))
    assert result["decision"] == "allow"
    assert check(result, "ADOPT_EXCLUSIVE")["status"] == "pass"
    assert check(result, "IMPORT_VERIFIED")["status"] == "pass"


def test_adopt_accepts_a_baseline_that_already_plans_other_changes_unchanged():
    other = row("aws_instance.old", ["update"], before={"id": "i-1", "instance_type": "t3.micro"},
                after={"id": "i-1", "instance_type": "t3.large"})
    result = adopt(plan(pure_import(), other), baseline=plan(other))
    assert result["decision"] == "allow"
    assert check(result, "ADOPT_EXCLUSIVE")["status"] == "pass"


def blocked(result):
    return result["decision"] == "block" and check(result, "ADOPT_EXCLUSIVE")["status"] == "fail"


def test_adopt_rejects_import_with_update():
    update = row(ADDRESS, ["update"], importing=IMPORT_ID, before=VALUES, after={**VALUES, "bucket": "other"})
    result = adopt(plan(update))
    assert blocked(result)
    assert ADDRESS in " ".join(check(result, "ADOPT_EXCLUSIVE")["addresses"])


def test_adopt_rejects_a_second_introduced_resource():
    result = adopt(plan(pure_import(), row("aws_s3_bucket.extra", ["create"], after={"bucket": "extra"})))
    assert blocked(result)
    assert any("aws_s3_bucket.extra" in a for a in check(result, "ADOPT_EXCLUSIVE")["addresses"])


@pytest.mark.parametrize("extra", [
    row("aws_instance.web", ["update"], before={"id": "i-1", "instance_type": "a"}, after={"id": "i-1", "instance_type": "b"}),
    row("aws_instance.web", ["delete"], before={"id": "i-1"}),
    row("aws_instance.web", ["delete", "create"], before={"id": "i-1"}, after={"ami": "x"}),
    row("aws_s3_bucket.new", ["no-op"], importing="other-bucket", before=VALUES, after=VALUES),
    row("aws_s3_bucket.moved", ["no-op"], before=VALUES, after=VALUES, previous="aws_s3_bucket.old"),
    row("aws_s3_bucket.gone", ["forget"], before=VALUES),
])
def test_adopt_rejects_collateral_changes_of_every_kind(extra):
    assert blocked(adopt(plan(pure_import(), extra)))


def test_adopt_rejects_output_changes():
    outputs = {"bucket_name": {"actions": ["create"], "before": None, "after": IMPORT_ID}}
    result = adopt(plan(pure_import(), outputs=outputs))
    assert blocked(result)
    assert "output.bucket_name" in check(result, "ADOPT_EXCLUSIVE")["addresses"]


def test_adopt_rejects_a_plan_without_the_import():
    result = adopt(plan())
    assert blocked(result) and "exactly one pure import" in check(result, "ADOPT_EXCLUSIVE")["message"]


def test_adopt_rejects_a_plan_with_the_import_twice():
    result = adopt(plan(pure_import(), pure_import(address="aws_s3_bucket.logs2")))
    assert blocked(result)


@pytest.mark.parametrize("head", [
    pure_import(import_id="other-id"),                    # not the approved id
    pure_import(address="aws_s3_bucket.elsewhere"),       # not the approved address
])
def test_adopt_rejects_an_import_that_is_not_the_approved_one(head):
    assert blocked(adopt(plan(head)))


def test_adopt_rejects_a_resource_type_that_is_not_approved():
    wrong = row(ADDRESS.replace("aws_s3_bucket", "aws_sqs_queue"), ["no-op"], importing=IMPORT_ID, before=VALUES, after=VALUES)
    assert blocked(adopt(plan(wrong)))


def test_adopt_rejects_an_import_whose_id_is_unknown():
    unknown = pure_import()
    unknown["change"]["importing"] = {"id": None, "unknown": True}
    assert blocked(adopt(plan(unknown)))


@pytest.mark.parametrize("specs", [[], [IMPORT, {**IMPORT, "address": "aws_s3_bucket.two", "import_id": "two"}],
                                   [{"import_id": IMPORT_ID}]])
def test_adopt_needs_exactly_one_fully_specified_approved_import(specs):
    result = evaluate(redact_plan(plan(pure_import())), "update", [ADDRESS], baseline_plan=redact_plan(plan()),
                      allowed_imports=specs, exclusive_import=True)
    assert blocked(result)


def test_adopt_rule_keeps_blocking_in_update_mode_while_other_failures_become_review():
    update = row(ADDRESS, ["update"], importing=IMPORT_ID, before=VALUES, after={**VALUES, "bucket": "other"})
    result = adopt(plan(update))
    assert check(result, "IMPORT_WITH_UPDATE")["status"] == "review"
    assert check(result, "ADOPT_EXCLUSIVE")["status"] == "fail"


def test_adopt_collateral_environment_may_change_nothing():
    gate = functools.partial(evaluate, exclusive_import=True)
    quiet = evaluate_consumer(redact_plan(plan()), redact_plan(plan()), evaluate_fn=gate)
    assert quiet["decision"] == "allow"
    changed = plan(row("aws_instance.web", ["update"], before={"id": "i-1", "a": 1}, after={"id": "i-1", "a": 2}))
    loud = evaluate_consumer(redact_plan(changed), redact_plan(plan()), evaluate_fn=gate)
    assert loud["decision"] == "block" and check(loud, "ADOPT_EXCLUSIVE")["status"] == "fail"
    # Without the flag the same change is only a review item.
    assert evaluate_consumer(redact_plan(changed), redact_plan(plan()))["decision"] == "allow"


def test_exclusive_import_without_the_flag_keeps_existing_behaviour():
    update = row(ADDRESS, ["update"], importing=IMPORT_ID, before=VALUES, after={**VALUES, "bucket": "other"})
    result = evaluate(redact_plan(plan(pure_import(), update, row("aws_s3_bucket.extra", ["create"], after={"b": 1}))),
                      "update", [ADDRESS], baseline_plan=redact_plan(plan()), allowed_imports=[IMPORT])
    assert check(result, "ADOPT_EXCLUSIVE") is None


# --- Adopt: additive in-place update next to the import -----------------------------------------------------

TAGS = {"Environment": "prod", "Project": "msp-sec-app", "Repository": "acme/logs"}
LIVE_BEFORE = {**VALUES, "force_destroy": None, "tags": {}, "tags_all": dict(TAGS)}
LIVE_AFTER = {**VALUES, "force_destroy": False, "tags": dict(TAGS), "tags_all": {**TAGS, "ManagedBy": "terraform"}}
LIVE_PATHS = ["force_destroy", "tags.Environment", "tags.Project", "tags.Repository", "tags_all.ManagedBy"]
OTHER = "the PR plan also changes another address"


def import_update(before=None, after=None, actions=("update",), address=ADDRESS, **overrides):
    """An import whose plan also updates the imported resource in place (the plan shows ``importing`` + update)."""
    out = row(address, actions, importing=IMPORT_ID, before=LIVE_BEFORE if before is None else before,
              after=LIVE_AFTER if after is None else after)
    out["change"].update(overrides)
    return out


def with_values(before_extra=None, after_extra=None, **kwargs):
    return import_update(before={**VALUES, **(before_extra or {})}, after={**VALUES, **(after_extra or {})}, **kwargs)


def accepted(result):
    return result["decision"] == "allow" and check(result, "ADOPT_EXCLUSIVE")["status"] == "pass"


@pytest.mark.parametrize("actions", [("update",), ("import", "update")])
def test_adopt_accepts_the_live_import_with_additive_tags_and_force_destroy(actions):
    result = adopt(plan(import_update(actions=actions)), expected_drift_hash="0" * 64)
    assert accepted(result)
    additive = check(result, "ADOPT_ADDITIVE_ONLY")
    assert additive["status"] == "warn" and additive["addresses"] == LIVE_PATHS
    assert "tags_all.ManagedBy" in additive["addresses"]
    # Neither review item is emitted for an address whose only changes are the allow-listed additions.
    assert check(result, "IMPORT_WITH_UPDATE") is None and check(result, "STALE_EVIDENCE") is None
    assert result["needs_review"] == []


def test_adopt_accepts_the_live_import_update_from_a_typed_changeset_and_an_unredacted_plan():
    raw = plan(import_update())
    typed = terraform_plan_to_changeset(redact_plan(raw))
    for head in (typed, raw):
        result = evaluate(head, "update", [ADDRESS], baseline_plan=redact_plan(plan()), allowed_imports=[IMPORT],
                          exclusive_import=True)
        assert accepted(result)
        assert check(result, "ADOPT_ADDITIVE_ONLY")["addresses"] == LIVE_PATHS


def test_adopt_pure_import_does_not_report_additive_changes():
    result = adopt(plan(pure_import()))
    assert accepted(result) and check(result, "ADOPT_ADDITIVE_ONLY") is None


@pytest.mark.parametrize("attribute", sorted(ADOPT_ADDITIVE_ATTRIBUTES - {"tags", "tags_all", "timeouts"}))
def test_adopt_accepts_each_additive_scalar_attribute(attribute):
    result = adopt(plan(with_values(after_extra={attribute: True})))
    assert accepted(result)
    assert check(result, "ADOPT_ADDITIVE_ONLY")["addresses"] == [attribute]


def test_adopt_accepts_added_timeouts_and_tags_on_a_resource_whose_before_has_no_tags():
    result = adopt(plan(with_values(after_extra={"timeouts": {"create": "30m"}, "tags": {"a": "b"}})))
    assert accepted(result)
    assert check(result, "ADOPT_ADDITIVE_ONLY")["addresses"] == ["tags.a", "timeouts"]


def rejected_with_review_items(result, *, path=None):
    assert blocked(result)
    assert check(result, "IMPORT_WITH_UPDATE")["status"] == "review"
    assert check(result, "ADOPT_ADDITIVE_ONLY") is None
    if path:
        assert path in " ".join(check(result, "ADOPT_EXCLUSIVE")["addresses"])


@pytest.mark.parametrize("before_extra,after_extra,path", [
    ({}, {"instance_type": "t3.large"}, "instance_type"),                     # not on the allow-list
    ({"description": "a"}, {"description": "b"}, "description"),
    ({}, {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}, "ingress"),
    ({"tags": {"Env": "a"}}, {"tags": {"Env": "b"}}, "tags.Env"),             # existing value changed
    ({"tags": {"Env": "a", "Keep": "x"}}, {"tags": {"Keep": "x"}}, "tags.Env"),  # tag removed
    ({"tags": {"Env": "a"}}, {"tags": {"Env": None}}, "tags.Env"),            # tag set to null
    ({"tags_all": {"Env": "a"}}, {"tags_all": {"Env": "b"}}, "tags_all.Env"),
    ({"force_destroy": True}, {"force_destroy": False}, "force_destroy"),     # existing value changed
    ({"force_destroy": False}, {"force_destroy": True}, "force_destroy"),
    ({"force_destroy": False}, {"force_destroy": None}, "force_destroy"),     # existing value removed
    ({"timeouts": {"create": "10m"}}, {"timeouts": {"create": "20m"}}, "timeouts.create"),
    ({"skip_destroy": "", "tags": {}}, {"skip_destroy": True}, "skip_destroy"),  # before is not null
])
def test_adopt_rejects_updates_that_are_not_additive_and_allow_listed(before_extra, after_extra, path):
    rejected_with_review_items(adopt(plan(with_values(before_extra, after_extra))), path=path)


def test_adopt_rejects_an_allow_listed_addition_next_to_a_disallowed_change():
    result = adopt(plan(with_values(after_extra={"tags": {"a": "b"}, "instance_type": "t3.large"})))
    rejected_with_review_items(result, path="instance_type")


@pytest.mark.parametrize("extra", [
    row("aws_s3_bucket.other", ["update"], before={"id": "b", "tags": {}}, after={"id": "b", "tags": {"a": "b"}}),
    row("aws_s3_bucket.other", ["create"], after={"bucket": "x", "tags": {"a": "b"}}),
    row("aws_s3_bucket.other", ["update"], importing="other-bucket", before=LIVE_BEFORE, after=LIVE_AFTER),
    row("aws_s3_bucket.other", ["no-op"], importing="other-bucket", before=VALUES, after=VALUES),
])
def test_adopt_rejects_other_addresses_even_when_their_change_is_additive(extra):
    result = adopt(plan(import_update(), extra))
    assert blocked(result) and check(result, "ADOPT_ADDITIVE_ONLY") is None


@pytest.mark.parametrize("actions,kwargs", [
    (("delete", "create"), {}),
    (("create", "delete"), {}),
    (("delete",), {}),
    (("no-op",), {"previous": "aws_s3_bucket.old"}),
    (("update",), {"previous": "aws_s3_bucket.old"}),
    (("forget",), {}),
])
def test_adopt_rejects_replace_delete_move_and_forget_at_the_approved_address(actions, kwargs):
    head = row(ADDRESS, actions, importing=IMPORT_ID, before=LIVE_BEFORE, after=LIVE_AFTER, **kwargs)
    assert blocked(adopt(plan(head)))


def test_adopt_rejects_a_move_of_another_resource_next_to_an_additive_import():
    moved = row("aws_s3_bucket.moved", ["no-op"], before=VALUES, after=VALUES, previous="aws_s3_bucket.old")
    assert blocked(adopt(plan(import_update(), moved)))


def test_adopt_rejects_output_changes_next_to_an_additive_import():
    outputs = {"bucket_name": {"actions": ["create"], "before": None, "after": IMPORT_ID}}
    assert blocked(adopt(plan(import_update(), outputs=outputs)))


def test_adopt_rejects_an_additive_import_update_that_is_not_the_approved_import():
    assert blocked(adopt(plan(import_update(address="aws_s3_bucket.elsewhere"))))
    other_id = import_update()
    other_id["change"]["importing"] = {"id": "other-id"}
    assert blocked(adopt(plan(other_id)))
    assert blocked(adopt(plan(import_update(), import_update(address="aws_s3_bucket.logs2"))))


def test_adopt_rejects_a_collateral_environment_with_an_additive_import_update():
    gate = functools.partial(evaluate, exclusive_import=True, allowed_imports=[IMPORT])
    result = evaluate_consumer(redact_plan(plan(import_update())), redact_plan(plan()), evaluate_fn=gate)
    assert result["decision"] == "block" and check(result, "ADOPT_EXCLUSIVE")["status"] == "fail"


def test_adopt_rejects_an_additive_import_update_that_the_approval_does_not_fully_specify():
    result = evaluate(redact_plan(plan(import_update())), "update", [ADDRESS], baseline_plan=redact_plan(plan()),
                      allowed_imports=[{"import_id": IMPORT_ID}], exclusive_import=True)
    assert blocked(result)


def test_adopt_additive_rule_does_not_apply_without_the_flag():
    result = evaluate(redact_plan(plan(import_update())), "update", [ADDRESS], baseline_plan=redact_plan(plan()),
                      allowed_imports=[IMPORT])
    assert check(result, "ADOPT_ADDITIVE_ONLY") is None
    assert check(result, "IMPORT_WITH_UPDATE")["status"] == "review"


def test_adopt_fails_closed_when_the_update_shows_no_attribute_difference():
    result = adopt(plan(import_update(before=VALUES, after=VALUES)))
    assert blocked(result) and "no attribute difference" in " ".join(check(result, "ADOPT_EXCLUSIVE")["addresses"])


@pytest.mark.parametrize("before,after", [
    (None, LIVE_AFTER),
    (LIVE_BEFORE, None),
    ({}, LIVE_AFTER),
    (LIVE_BEFORE, {}),
    ("(sensitive)", LIVE_AFTER),
])
def test_adopt_fails_closed_when_before_or_after_values_are_unavailable(before, after):
    head = import_update()
    head["change"]["before"], head["change"]["after"] = before, after
    result = adopt(plan(head))
    assert blocked(result)
    assert check(result, "IMPORT_WITH_UPDATE")["status"] == "review"
    assert "unavailable" in " ".join(check(result, "ADOPT_EXCLUSIVE")["addresses"])


def test_adopt_fails_closed_when_values_are_masked_or_unknown():
    masked = import_update(before={**LIVE_BEFORE, "password": "hunter2"}, after={**LIVE_AFTER, "password": "hunter2"})
    result = adopt(plan(masked))  # redaction replaces both sides with "(sensitive)", so a change could hide there
    assert blocked(result) and "masked" in " ".join(check(result, "ADOPT_EXCLUSIVE")["addresses"])
    unknown = import_update(after_unknown={"tags_all": True})
    result = adopt(plan(unknown))
    assert blocked(result) and "unknown" in " ".join(check(result, "ADOPT_EXCLUSIVE")["addresses"])


def test_adopt_fails_closed_when_an_allow_listed_path_is_sensitive():
    head = import_update(after_sensitive={"tags_all": {"ManagedBy": True}})
    assert blocked(adopt(plan(head)))


def test_adopt_fails_closed_for_a_changeset_without_values():
    typed = terraform_plan_to_changeset(redact_plan(plan(import_update())))
    stripped = replace(typed, resource_changes=tuple(replace(rc, before=None, after=None) for rc in typed.resource_changes))
    result = evaluate(stripped, "update", [ADDRESS], baseline_plan=redact_plan(plan()), allowed_imports=[IMPORT],
                      exclusive_import=True)
    assert blocked(result) and "unavailable" in " ".join(check(result, "ADOPT_EXCLUSIVE")["addresses"])


def test_adopt_keeps_review_items_for_anything_other_than_the_allowed_additions():
    hash_ = "0" * 64
    allowed = adopt(plan(import_update()), expected_drift_hash=hash_)
    assert check(allowed, "IMPORT_WITH_UPDATE") is None and check(allowed, "STALE_EVIDENCE") is None
    disallowed = adopt(plan(with_values(after_extra={"tags": {"a": "b"}, "instance_type": "t3.large"})),
                       expected_drift_hash=hash_)
    assert check(disallowed, "IMPORT_WITH_UPDATE")["status"] == "review"
    assert check(disallowed, "STALE_EVIDENCE")["status"] == "review"
    # Drift evidence on an address outside the additive import still counts.
    both = evaluate(redact_plan(plan(import_update())), "update", [ADDRESS, "aws_s3_bucket.other"],
                    baseline_plan=redact_plan(plan()), allowed_imports=[IMPORT], exclusive_import=True,
                    expected_drift_hash=hash_)
    assert check(both, "STALE_EVIDENCE")["status"] == "review"


def test_adopt_additive_import_blocks_in_update_mode_when_it_is_not_additive():
    result = adopt(plan(with_values({"tags": {"a": "x"}}, {"tags": {"a": "y"}})))
    assert result["decision"] == "block" and check(result, "ADOPT_EXCLUSIVE")["status"] == "fail"


# --- Codify state -------------------------------------------------------------------------------------------

STATE_ADDRESS = "aws_instance.extra"
LIVE = {"id": "i-0abc", "instance_type": "t3.micro"}
NO_CONFIG = "delete_because_no_resource_config"


def ahead():
    """The default branch plans a delete for a resource that state tracks and the code omits."""
    return plan(row(STATE_ADDRESS, ["delete"], before=LIVE, reason=NO_CONFIG))


def codified():
    return plan(row(STATE_ADDRESS, ["no-op"], before=LIVE, after=LIVE))


def codify(head, baseline=None, allowed=(STATE_ADDRESS,), **kwargs):
    return evaluate(redact_plan(head), "update", list(allowed), baseline_plan=redact_plan(ahead() if baseline is None else baseline),
                    codify_state=True, **kwargs)


def test_codify_accepts_an_address_that_plans_as_a_noop():
    result = codify(codified())
    assert result["decision"] == "allow"
    assert check(result, "CODIFY_STATE_NOOP")["status"] == "pass"
    assert check(result, "CODIFY_STATE_EXCLUSIVE")["status"] == "pass"
    assert check(result, "SCOPED_RECONCILED")["status"] == "pass"


def test_codify_evidence_hash_of_the_baseline_still_matches_the_head_plan():
    stored = drift_hash(redact_plan(ahead()), [STATE_ADDRESS])
    result = codify(codified(), expected_drift_hash=stored)
    assert check(result, "STALE_EVIDENCE")["status"] == "pass"


def assert_codify_blocks(result, rule):
    assert result["decision"] == "block"
    assert check(result, rule)["status"] == "fail"


def test_codify_rejects_a_block_that_was_not_written():
    assert_codify_blocks(codify(ahead()), "CODIFY_STATE_NOOP")  # still plans the delete


def test_codify_rejects_an_address_missing_from_the_plan():
    assert_codify_blocks(codify(plan()), "CODIFY_STATE_NOOP")


@pytest.mark.parametrize("actions,after", [
    (["update"], {**LIVE, "instance_type": "t3.large"}),
    (["delete", "create"], {"ami": "ami-1"}),
])
def test_codify_rejects_a_declaration_that_changes_the_live_resource(actions, after):
    head = plan(row(STATE_ADDRESS, actions, before=LIVE, after=after))
    assert_codify_blocks(codify(head), "CODIFY_STATE_NOOP")


def test_codify_rejects_a_declaration_that_is_an_import_or_move():
    imported = plan(row(STATE_ADDRESS, ["no-op"], importing="i-0abc", before=LIVE, after=LIVE))
    moved = plan(row(STATE_ADDRESS, ["no-op"], before=LIVE, after=LIVE, previous="aws_instance.old"))
    assert_codify_blocks(codify(imported), "CODIFY_STATE_NOOP")
    assert_codify_blocks(codify(moved), "CODIFY_STATE_NOOP")


@pytest.mark.parametrize("extra", [
    row("aws_s3_bucket.new", ["create"], after={"bucket": "x"}),
    row("aws_instance.other", ["update"], before={"id": "i-2", "a": 1}, after={"id": "i-2", "a": 2}),
    row("aws_instance.other", ["delete"], before={"id": "i-2"}),
    row("aws_s3_bucket.imp", ["no-op"], importing="b", before=VALUES, after=VALUES),
])
def test_codify_rejects_any_other_introduced_change(extra):
    assert_codify_blocks(codify(plan(codified()["resource_changes"][0], extra)), "CODIFY_STATE_EXCLUSIVE")


def test_codify_rejects_output_changes():
    head = plan(codified()["resource_changes"][0], outputs={"x": {"actions": ["create"], "before": None, "after": 1}})
    assert_codify_blocks(codify(head), "CODIFY_STATE_EXCLUSIVE")


def test_codify_rejects_clearing_another_state_ahead_delete():
    other = row("aws_instance.second", ["delete"], before={"id": "i-2"}, reason=NO_CONFIG)
    baseline = plan(ahead()["resource_changes"][0], other)
    assert_codify_blocks(codify(codified(), baseline=baseline), "CODIFY_STATE_EXCLUSIVE")


def test_codify_leaves_unrelated_baseline_changes_alone():
    other = row("aws_instance.second", ["update"], before={"id": "i-2", "a": 1}, after={"id": "i-2", "a": 2})
    baseline = plan(ahead()["resource_changes"][0], other)
    head = plan(codified()["resource_changes"][0], other)
    assert codify(head, baseline=baseline)["decision"] == "allow"


def test_codify_needs_an_address():
    assert_codify_blocks(codify(codified(), allowed=()), "CODIFY_STATE_NOOP")


def test_codify_rules_keep_blocking_in_update_mode():
    result = codify(ahead())
    assert check(result, "SCOPED_RECONCILED")["status"] == "review"
    assert check(result, "CODIFY_STATE_NOOP")["status"] == "fail"


# --- Adopt cleanup: the PR that deletes the import block Adopt left behind -------------------------------------

def noop(address=ADDRESS):
    return row(address, ["no-op"], before=VALUES, after=VALUES)


def cleanup(head, baseline=None, *, allowed=(ADDRESS,), removed=(IMPORT,), **kwargs):
    """The default branch still carries the import (it plans as a no-op import); the PR deletes the block."""
    return evaluate(redact_plan(head), "update", list(allowed),
                    baseline_plan=redact_plan(plan(pure_import()) if baseline is None else baseline),
                    adopt_cleanup=True, removed_imports=list(removed), **kwargs)


def cleanup_blocked(result, rule):
    assert result["decision"] == "block" and check(result, rule)["status"] == "fail"
    return check(result, rule)


@pytest.mark.parametrize("baseline", [
    plan(pure_import()),                                                   # Terraform plans the import as a no-op import
    plan(noop()),                                                          # Terraform skips an import that is in state
])
def test_cleanup_accepts_the_removal_of_the_import_of_a_resource_that_plans_as_a_noop(baseline):
    result = cleanup(plan(noop()), baseline)
    assert result["decision"] == "allow"
    assert check(result, "ADOPT_CLEANUP_NOOP")["status"] == "pass"
    assert check(result, "ADOPT_CLEANUP_EXCLUSIVE")["status"] == "pass"
    assert result["needs_review"] == [] and result["changes"] == []


def test_cleanup_leaves_unrelated_baseline_changes_alone():
    other = row("aws_instance.old", ["update"], before={"id": "i-1", "a": 1}, after={"id": "i-1", "a": 2})
    result = cleanup(plan(noop(), other), plan(pure_import(), other))
    assert result["decision"] == "allow"


def test_cleanup_accepts_a_typed_changeset_and_an_unredacted_plan():
    raw = plan(noop())
    for head in (terraform_plan_to_changeset(redact_plan(raw)), raw):
        result = evaluate(head, "update", [ADDRESS], baseline_plan=redact_plan(plan(pure_import())),
                          adopt_cleanup=True, removed_imports=[IMPORT])
        assert result["decision"] == "allow"


@pytest.mark.parametrize("head", [
    plan(pure_import()),                                                            # the block is still there
    plan(row(ADDRESS, ["no-op"], importing=IMPORT_ID, before=VALUES, after=VALUES)),
    plan(row(ADDRESS, ["create"], after=VALUES)),                                   # the resource is not in state
    plan(row(ADDRESS, ["update"], before=VALUES, after={**VALUES, "bucket": "other"})),
    plan(row(ADDRESS, ["delete"], before=VALUES)),
    plan(row(ADDRESS, ["delete", "create"], before=VALUES, after=VALUES)),
    plan(row(ADDRESS, ["no-op"], before=VALUES, after=VALUES, previous="aws_s3_bucket.old")),
    plan(),                                                                         # not in the plan at all
    plan(noop("aws_s3_bucket.elsewhere")),                                          # only another address
])
def test_cleanup_rejects_an_address_that_does_not_plan_as_a_noop(head):
    cleanup_blocked(cleanup(head), "ADOPT_CLEANUP_NOOP")


@pytest.mark.parametrize("extra", [
    row("aws_s3_bucket.new", ["create"], after={"bucket": "x"}),
    row("aws_instance.web", ["update"], before={"id": "i-1", "a": 1}, after={"id": "i-1", "a": 2}),
    row("aws_instance.web", ["delete"], before={"id": "i-1"}),
    row("aws_instance.web", ["delete", "create"], before={"id": "i-1"}, after={"ami": "x"}),
    row("aws_s3_bucket.imp", ["no-op"], importing="other-bucket", before=VALUES, after=VALUES),
    row("aws_s3_bucket.moved", ["no-op"], before=VALUES, after=VALUES, previous="aws_s3_bucket.old"),
    row("aws_s3_bucket.gone", ["forget"], before=VALUES),
])
def test_cleanup_rejects_any_other_introduced_change(extra):
    result = cleanup(plan(noop(), extra))
    assert cleanup_blocked(result, "ADOPT_CLEANUP_EXCLUSIVE")["addresses"]
    assert check(result, "ADOPT_CLEANUP_NOOP")["status"] == "pass"


def test_cleanup_rejects_output_changes():
    outputs = {"bucket_name": {"actions": ["create"], "before": None, "after": IMPORT_ID}}
    assert "output.bucket_name" in cleanup_blocked(cleanup(plan(noop(), outputs=outputs)),
                                                   "ADOPT_CLEANUP_EXCLUSIVE")["addresses"]


@pytest.mark.parametrize("baseline,leaving", [
    # Another pending change of the default branch disappears with the PR.
    (plan(pure_import(), row("aws_s3_bucket.other", ["no-op"], importing="other-bucket", before=VALUES, after=VALUES)),
     "aws_s3_bucket.other"),
    (plan(pure_import(), row("aws_instance.web", ["delete"], before={"id": "i-1"}, reason="delete_because_no_resource_config")),
     "aws_instance.web"),
    # The approved address itself carried more than the bare import.
    (plan(row(ADDRESS, ["update"], importing=IMPORT_ID, before=VALUES, after={**VALUES, "bucket": "other"})), ADDRESS),
    (plan(pure_import(actions=("import",))), ADDRESS),                              # the baseline had not found it in state
    (plan(row(ADDRESS, ["no-op"], importing="another-id", before=VALUES, after=VALUES)), ADDRESS),
    (plan(row(ADDRESS, ["no-op"], importing=IMPORT_ID, before=VALUES, after=VALUES, previous="aws_s3_bucket.old")), ADDRESS),
])
def test_cleanup_rejects_clearing_anything_but_the_noop_import_of_the_approved_address(baseline, leaving):
    result = cleanup(plan(noop()), baseline)
    addresses = " ".join(cleanup_blocked(result, "ADOPT_CLEANUP_EXCLUSIVE")["addresses"])
    assert leaving in addresses and "baseline change cleared" in addresses


@pytest.mark.parametrize("allowed,removed", [
    ((ADDRESS,), ()),                                                               # nothing approved
    ((ADDRESS,), (IMPORT, {**IMPORT, "address": "aws_s3_bucket.two", "import_id": "two"})),
    ((ADDRESS,), ({"import_id": IMPORT_ID},)),                                      # no address or type
    ((ADDRESS,), ({**IMPORT, "resource_type": None},)),
    ((), (IMPORT,)),                                                                # no approved address
    ((ADDRESS, "aws_s3_bucket.two"), (IMPORT,)),                                    # approves more than the import
    (("aws_s3_bucket.elsewhere",), (IMPORT,)),                                      # approves another address
])
def test_cleanup_needs_exactly_one_fully_specified_removed_import_for_the_approved_address(allowed, removed):
    result = cleanup(plan(noop()), allowed=allowed, removed=removed)
    assert "exactly one removed import" in cleanup_blocked(result, "ADOPT_CLEANUP_EXCLUSIVE")["message"]
    assert check(result, "ADOPT_CLEANUP_NOOP")["status"] == "fail"


def test_cleanup_rules_keep_blocking_in_update_mode_while_other_failures_become_review():
    result = cleanup(plan(noop(), row("aws_s3_bucket.imp", ["no-op"], importing="other-bucket", before=VALUES, after=VALUES)))
    assert result["decision"] == "block"
    assert check(result, "ADOPT_CLEANUP_EXCLUSIVE")["status"] == "fail"
    assert check(result, "UNAPPROVED_IMPORT")["status"] == "review"


def test_cleanup_collateral_environment_may_change_nothing():
    gate = functools.partial(evaluate, adopt_cleanup=True)
    quiet = evaluate_consumer(redact_plan(plan()), redact_plan(plan()), evaluate_fn=gate)
    assert quiet["decision"] == "allow" and check(quiet, "ADOPT_CLEANUP_NOOP") is None
    changed = plan(row("aws_instance.web", ["update"], before={"id": "i-1", "a": 1}, after={"id": "i-1", "a": 2}))
    loud = evaluate_consumer(redact_plan(changed), redact_plan(plan()), evaluate_fn=gate)
    assert loud["decision"] == "block" and check(loud, "ADOPT_CLEANUP_EXCLUSIVE")["status"] == "fail"
    # A pending change that disappears in another environment is a change too, even a bare no-op import of the address.
    cleared = evaluate_consumer(redact_plan(plan()), redact_plan(plan(pure_import())), evaluate_fn=gate)
    assert cleared["decision"] == "block" and check(cleared, "ADOPT_CLEANUP_EXCLUSIVE")["status"] == "fail"
    # Without the flag the same change is only a review item.
    assert evaluate_consumer(redact_plan(changed), redact_plan(plan()))["decision"] == "allow"


def test_cleanup_rules_do_not_apply_without_the_flag():
    result = evaluate(redact_plan(plan(noop())), "update", [ADDRESS], baseline_plan=redact_plan(plan(pure_import())),
                      removed_imports=[IMPORT])
    assert check(result, "ADOPT_CLEANUP_NOOP") is None and check(result, "ADOPT_CLEANUP_EXCLUSIVE") is None


# --- Approval intent plumbing ------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["adopt", "codify_state", "adopt_cleanup"])
def test_task_approvals_are_not_attribute_adoptions(kind):
    assert resolve_approved_adoptions({"task_kind": kind}, mode="update") is None
    assert resolve_approved_adoptions({"task_kind": kind, "approved_adoptions": []}, mode="update") is None
    assert resolve_approved_adoptions({}, mode="update") == []  # an address-only approval still fails closed


@pytest.mark.parametrize("kind,head,baseline,allowed,intent_extra", [
    ("adopt", plan(pure_import()), plan(), [ADDRESS], {"allowed_imports": [IMPORT]}),
    ("codify_state", codified(), ahead(), [STATE_ADDRESS], {}),
    ("adopt_cleanup", plan(noop()), plan(pure_import()), [ADDRESS], {"removed_imports": [IMPORT]}),
])
def test_cli_reads_task_kind_from_the_approval_record(tmp_path, kind, head, baseline, allowed, intent_extra):
    files = {name: tmp_path / name for name in ("head", "base", "intent", "out")}
    files["head"].write_text(json.dumps(redact_plan(head)))
    files["base"].write_text(json.dumps(redact_plan(baseline)))
    intent = {"approved_addresses": allowed, "task_kind": kind, **intent_extra}
    files["intent"].write_text(json.dumps(intent))

    def gate(head_plan, record):
        files["head"].write_text(json.dumps(redact_plan(head_plan)))
        files["intent"].write_text(json.dumps(record))
        return subprocess.run(
            [sys.executable, "-m", "ballast_policy", "gate", "--plan", str(files["head"]), "--mode", "update",
             "--baseline-plan", str(files["base"]), "--intent-file", str(files["intent"]), "--out", str(files["out"])],
            capture_output=True, text=True, check=False,
        ).returncode

    assert gate(head, intent) == 0
    spoiled = copy.deepcopy(head)
    spoiled["resource_changes"].append(row("aws_s3_bucket.extra", ["create"], after={"bucket": "x"}))
    assert gate(spoiled, intent) == 2
    assert any(c["status"] == "fail" for c in json.loads(files["out"].read_text())["checks"])
