"""Refreshed values that the plan doesn't act on are not drift findings.

Taken from a live scan run right after a clean `terraform apply` of
msp-iac-compute-security: Terraform reported these as changed outside Terraform,
but every one was owned by a companion resource or computed, and the plan was a no-op.
"""

from ballast_policy import terraform_plan_to_changeset
from ballast_policy.drift import drift_entries


def _entry(address, rtype, before, after, actions=("update",)):
    return {
        "address": address, "mode": "managed", "type": rtype, "name": address.split(".")[-1],
        "change": {"actions": list(actions), "before": before, "after": after},
    }


def _pending(address, rtype, actions, before=None, after=None):
    return {
        "address": address, "mode": "managed", "type": rtype, "name": address.split(".")[-1],
        "change": {"actions": list(actions), "before": before, "after": after},
    }


def _plan():
    return {
        "format_version": "1.2",
        "terraform_version": "1.10.5",
        "resource_drift": [
            _entry("aws_iam_policy.app", "aws_iam_policy", {"attachment_count": 0}, {"attachment_count": 1}),
            _entry("aws_iam_role.app", "aws_iam_role", {"managed_policy_arns": []},
                   {"managed_policy_arns": ["arn:aws:iam::111111111111:policy/app"]}),
            _entry("aws_security_group.edge", "aws_security_group", {"ingress": []},
                   {"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/16"]}]}),
            _entry("aws_instance.app", "aws_instance", {"tags": {"Owner": "platform"}},
                   {"tags": {"Owner": "someone-else"}}),
            _entry("aws_s3_bucket.gone", "aws_s3_bucket", {"bucket": "gone"}, None, actions=("delete",)),
        ],
        "resource_changes": [
            _pending("aws_iam_policy.app", "aws_iam_policy", ("no-op",)),
            _pending("aws_iam_role.app", "aws_iam_role", ("no-op",)),
            _pending("aws_security_group.edge", "aws_security_group", ("no-op",)),
            _pending("aws_instance.app", "aws_instance", ("update",),
                     {"tags": {"Owner": "someone-else"}}, {"tags": {"Owner": "platform"}}),
            _pending("aws_s3_bucket.gone", "aws_s3_bucket", ("create",), None, {"bucket": "gone"}),
        ],
    }


def test_no_op_drift_is_not_reported_by_the_runner_path():
    assert sorted(e.address for e in drift_entries(_plan())) == ["aws_instance.app", "aws_s3_bucket.gone"]


def test_no_op_drift_is_not_reported_by_the_changeset_path():
    cs = terraform_plan_to_changeset(_plan(), mode="drift")
    assert sorted(e.address for e in cs.drift_entries) == ["aws_instance.app", "aws_s3_bucket.gone"]
    assert cs.engine_metadata["unactionable_drift"] == [
        "aws_iam_policy.app", "aws_iam_role.app", "aws_security_group.edge",
    ]


def test_deleted_resources_are_kept_even_when_the_plan_would_recreate_them():
    entries = {e.address: e for e in drift_entries(_plan())}
    assert entries["aws_s3_bucket.gone"].kind == "deleted"
