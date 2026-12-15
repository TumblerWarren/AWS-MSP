"""A repository can read only its own encrypted-state passphrases: /ballast/iac-secrets/<owner>/<repo>/<name>."""
import json

import pytest

from ballast_adapters import get_adapter
from ballast_adapters.hcl_base import parse_target
from ballast_adapters.session_policy import (
    build_session_policy_bundle,
    iac_secret_prefix,
    own_repository_ssm_deny,
    validate_passphrase_ref,
)
from test_pulumi_adapter import bound as pulumi_bound

ACCOUNT = "123456789012"
OWN = "/ballast/iac-secrets/acme/infra/app-passphrase"
DENY_RESOURCE = f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/ballast/iac-secrets/acme/infra/*"


def tofu(**kwargs):
    return parse_target({
        "engine": "opentofu", "terraform_version": "1.11.0", "repo": "acme/infra", "root": ".", "account_id": ACCOUNT,
        "region": "us-east-1", "state_bucket": "acme-tfstate", "state_key": "app.tfstate",
        "plan_role_arn": f"arn:aws:iam::{ACCOUNT}:role/plan", **kwargs,
    })


@pytest.fixture(autouse=True)
def approved_prefix(monkeypatch):
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/ballast/iac-secrets/")


def test_prefix_is_per_repository_and_lowercase():
    assert iac_secret_prefix("Acme/Infra") == "/ballast/iac-secrets/acme/infra/"
    for bad in ("", "acme", "acme/", "/infra", "acme/in fra", "acme/../x", "../acme/x"):
        with pytest.raises(ValueError):
            iac_secret_prefix(bad)


@pytest.mark.parametrize("ref", [OWN, f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter{OWN}", "/ballast/iac-secrets/acme/infra/a.b_c-d"])
def test_own_passphrase_paths_are_accepted(ref):
    validate_passphrase_ref(ref, "acme/infra")


@pytest.mark.parametrize("ref", [
    "/ballast/iac-secrets/app-passphrase",                        # the old shared layout
    "/ballast/iac-secrets/other/infra/app-passphrase",            # another owner
    "/ballast/iac-secrets/acme/other/app-passphrase",             # another repository
    "/ballast/iac-secrets/acme/infra-two/app-passphrase",         # a repository whose name starts the same
    "/ballast/iac-secrets/acme/infra/nested/app-passphrase",      # not one level below the repository path
    "/ballast/iac-secrets/acme/infra/",
    "/ballast/iac-secrets/acme/infra",
    "/elsewhere/acme/infra/app-passphrase",
    f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/ballast/iac-secrets/other/infra/app",
])
def test_other_paths_are_refused_with_the_path_to_use(ref):
    with pytest.raises(ValueError, match=r"/ballast/iac-secrets/acme/infra/<name>"):
        validate_passphrase_ref(ref, "acme/infra")


def test_secrets_manager_passphrases_are_not_path_scoped():
    validate_passphrase_ref(f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:app-AbCdEf", "acme/infra")


def test_opentofu_binding_requires_the_repository_path():
    assert tofu(encryption_passphrase_secret_ref=OWN)["encryption_passphrase_secret_ref"] == OWN
    with pytest.raises(ValueError, match="encryption_passphrase_secret_ref.*/ballast/iac-secrets/acme/infra/<name>"):
        tofu(encryption_passphrase_secret_ref="/ballast/iac-secrets/app-passphrase")
    with pytest.raises(ValueError, match="/ballast/iac-secrets/acme/infra/<name>"):
        tofu(encryption_passphrase_secret_ref="/ballast/iac-secrets/globex/infra/app-passphrase")


def test_opentofu_session_policy_denies_every_other_repository_path():
    policy, _ = build_session_policy_bundle(tofu(encryption_passphrase_secret_ref=OWN))
    allow = [s for s in policy["Statement"] if s.get("Action") == "ssm:GetParameter" and s["Effect"] == "Allow"]
    deny = [s for s in policy["Statement"] if s.get("Action") == "ssm:GetParameter" and s["Effect"] == "Deny"]
    assert allow == [{"Effect": "Allow", "Action": "ssm:GetParameter",
                      "Resource": f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter{OWN}"}]
    assert deny == [{"Effect": "Deny", "Action": "ssm:GetParameter", "NotResource": DENY_RESOURCE}]
    assert len(json.dumps(policy, separators=(",", ":"))) <= 2048


def test_session_policy_rejects_a_passphrase_that_bypassed_binding_validation():
    forged = {**tofu(), "encryption_passphrase_secret_ref": "/ballast/iac-secrets/globex/infra/app-passphrase"}
    with pytest.raises(ValueError, match="/ballast/iac-secrets/acme/infra/<name>"):
        build_session_policy_bundle(forged)
    no_repo = {key: value for key, value in tofu(encryption_passphrase_secret_ref=OWN).items() if key != "repo"}
    with pytest.raises(ValueError, match="owner/name"):
        build_session_policy_bundle(no_repo)


def test_secret_vars_inside_the_shared_namespace_cannot_reach_another_repository():
    mine = tofu(secret_vars=[{"name": "token", "source": "ssm", "ref": "/ballast/iac-secrets/acme/infra/token"}])
    policy, _ = build_session_policy_bundle(mine)
    assert any(s["Effect"] == "Deny" and s["Action"] == "ssm:GetParameter" and s["NotResource"] == DENY_RESOURCE for s in policy["Statement"])
    theirs = {**mine, "secret_vars": [{"name": "token", "source": "ssm", "ref": "/ballast/iac-secrets/globex/infra/token"}]}
    with pytest.raises(ValueError, match="another repository"):
        build_session_policy_bundle(theirs)


def test_secret_vars_outside_the_namespace_keep_working_alongside_the_own_path_deny(monkeypatch):
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/app/")
    config = tofu(secret_vars=[{"name": "token", "source": "ssm", "ref": "/app/token"}])
    policy, _ = build_session_policy_bundle(config)
    deny = next(s for s in policy["Statement"] if s["Effect"] == "Deny" and s["Action"] == "ssm:GetParameter")
    assert deny["NotResource"] == [DENY_RESOURCE, f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/app/token"]


def test_no_ssm_deny_without_ssm_secrets():
    policy, _ = build_session_policy_bundle(tofu())
    assert "ssm:GetParameter" not in json.dumps(policy)
    assert own_repository_ssm_deny({"repo": "a/b", "region": "us-east-1", "account_id": ACCOUNT})["Effect"] == "Deny"


# ---- Pulumi ----------------------------------------------------------------------------------------------------

def test_pulumi_binding_requires_the_repository_path():
    unit = pulumi_bound(secrets_provider="passphrase", kms_key_arn=None, passphrase_secret_ref=OWN)
    assert unit.engine_config["passphrase_secret_ref"] == OWN
    with pytest.raises(ValueError, match="passphrase_secret_ref.*/ballast/iac-secrets/acme/infra/<name>"):
        pulumi_bound(secrets_provider="passphrase", kms_key_arn=None, passphrase_secret_ref="/ballast/iac-secrets/app-passphrase")
    with pytest.raises(ValueError, match="/ballast/iac-secrets/acme/infra/<name>"):
        pulumi_bound(secrets_provider="passphrase", kms_key_arn=None, passphrase_secret_ref="/ballast/iac-secrets/globex/infra/app")


def test_pulumi_passphrase_policy_is_limited_to_the_repository_path():
    unit = pulumi_bound(secrets_provider="passphrase", kms_key_arn=None, passphrase_secret_ref=OWN)
    statements = get_adapter("pulumi").passphrase_session_policy(unit)["Statement"]
    assert statements[0]["Resource"] == f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter{OWN}"
    assert statements[-1] == {"Effect": "Deny", "Action": "ssm:GetParameter", "NotResource": DENY_RESOURCE}


def test_pulumi_secrets_manager_passphrases_get_no_ssm_deny():
    ref = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:app-passphrase-AbCdEf"
    unit = pulumi_bound(secrets_provider="passphrase", kms_key_arn=None, passphrase_secret_ref=ref)
    statements = get_adapter("pulumi").passphrase_session_policy(unit)["Statement"]
    assert [s["Action"] for s in statements] == ["secretsmanager:GetSecretValue"]


def test_the_plan_role_keeps_its_prefix_and_documents_the_per_repository_narrowing():
    from stackset_helpers import template
    text = json.dumps(template()["Resources"]["HubPlanRole"])
    assert text.count("parameter/ballast/iac-secrets/*") == 2
    assert "own_repository_ssm_deny" in text and "/ballast/iac-secrets/<owner>/<repo>/" in text
    from ballast_adapters.session_policy import own_repository_ssm_deny
    assert own_repository_ssm_deny({"repo": "acme/app", "region": "us-east-1", "account_id": ACCOUNT})["NotResource"] == f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/ballast/iac-secrets/acme/app/*"
