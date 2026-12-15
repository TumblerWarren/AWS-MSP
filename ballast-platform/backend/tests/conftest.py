import pytest

@pytest.fixture(autouse=True)
def offline_repository_callers(request, monkeypatch):
    from app.services.github_client import GitHubClient
    from unittest.mock import AsyncMock
    monkeypatch.setattr(GitHubClient, "list_actions_variables", AsyncMock(return_value={}))
    if request.node.path.name == "test_repo_workflows.py":
        return
    from app.services import repo_variables, repo_workflows
    from unittest.mock import AsyncMock
    if request.node.path.name not in {"test_repo_variables.py", "test_onboarding_checklist.py"}:
        # Approval sets repository variables through the GitHub API. Tests that cover it opt back in.
        monkeypatch.setattr(repo_variables, "sync_repo_variables", AsyncMock(return_value=[]))
    monkeypatch.setattr(repo_workflows, "caller_status", AsyncMock(return_value={"status": "installed", "changed": [], "missing": []}))
    monkeypatch.setattr(repo_workflows, "install_callers", AsyncMock(return_value={"workflow_install_status": "installed"}))
