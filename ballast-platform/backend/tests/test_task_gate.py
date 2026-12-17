"""Gate rules for the two dedicated approval kinds: Adopt (``exclusive_import``) and codify state."""
import copy
import functools
import json
import subprocess
import sys

import pytest

from ballast_policy import drift_hash, evaluate, redact_plan, resolve_approved_adoptions
from ballast_policy.blast_radius import evaluate_consumer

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


# --- Approval intent plumbing ------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["adopt", "codify_state"])
def test_task_approvals_are_not_attribute_adoptions(kind):
    assert resolve_approved_adoptions({"task_kind": kind}, mode="update") is None
    assert resolve_approved_adoptions({"task_kind": kind, "approved_adoptions": []}, mode="update") is None
    assert resolve_approved_adoptions({}, mode="update") == []  # an address-only approval still fails closed


@pytest.mark.parametrize("kind,head,baseline,allowed,intent_extra", [
    ("adopt", plan(pure_import()), plan(), [ADDRESS], {"allowed_imports": [IMPORT]}),
    ("codify_state", codified(), ahead(), [STATE_ADDRESS], {}),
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
