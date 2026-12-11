import pytest

@pytest.fixture(autouse=True)
def offline_repository_callers(request, monkeypatch):
    if request.node.path.name == "test_repo_workflows.py":
        return
    from app.services import repo_workflows
    from unittest.mock import AsyncMock
    monkeypatch.setattr(repo_workflows, "caller_status", AsyncMock(return_value={"status": "installed", "changed": [], "missing": []}))
    monkeypatch.setattr(repo_workflows, "install_callers", AsyncMock(return_value={"workflow_install_status": "installed"}))
