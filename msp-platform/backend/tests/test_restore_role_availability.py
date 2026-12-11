from fastapi import HTTPException
import pytest
from app.services.orchestrator import Orchestrator


def test_restore_without_repo_apply_role_is_unavailable():
    with pytest.raises(HTTPException) as error:
        Orchestrator._require_restore_role({"plan_role_arn": "read-only"})
    assert error.value.status_code == 409
    assert error.value.detail == "Set the apply role your repository's pipeline uses to enable Restore AWS"


def test_provider_apply_role_is_required_only_for_restore():
    with pytest.raises(HTTPException):
        Orchestrator._require_restore_role({"apply_role_arn": "repo-role", "provider_roles": {"aws.shared": {"plan_role_arn": "read-only"}}})
    Orchestrator._require_restore_role({"apply_role_arn": "repo-role"})
