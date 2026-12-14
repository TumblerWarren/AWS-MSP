"""A dispatched scan stays pollable after the app restarts (ECS redeploy)."""
import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.config import Settings
from app.services.orchestrator import Orchestrator
from app.store import Store


def make(store):
    orch = Orchestrator(store, Settings(_env_file=None, github_repo="acme/infra", github_token="t"))
    orch._dispatch_scan = AsyncMock(return_value={"workflow_run_id": 11, "html_url": "https://github.com/x/runs/11"})
    gh = MagicMock()
    gh.list_workflow_runs = AsyncMock(return_value=[])
    orch._gh = lambda repo: gh
    return orch


def spec():
    return {"repo": "acme/infra", "root_dir": "infra", "workspace": "default", "runner_repo": "acme/infra",
            "workflow_file": "drift-check.yml", "ref": "main", "inputs": {}, "target_id": None}


def test_scan_survives_restart(tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'scans.db'}")
    store.init_db()
    first = make(store)
    started = asyncio.run(first._start_scan_specs([spec()], "scan-8cf2714a", "2026-12-14T10:00:00+00:00"))
    assert started["correlation_id"] == "scan-8cf2714a"

    restarted = make(store)  # new process, empty memory
    polled = asyncio.run(restarted.poll_scan_status("scan-8cf2714a"))
    assert polled["correlation_id"] == "scan-8cf2714a"
    assert polled["targets"][0]["run_id"] == 11
    assert [s["correlation_id"] for s in restarted.list_scans()] == ["scan-8cf2714a"]
    assert restarted.get_latest_scan()["correlation_id"] == "scan-8cf2714a"


def test_poll_progress_is_persisted(tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'scans.db'}")
    store.init_db()
    orch = make(store)
    asyncio.run(orch._start_scan_specs([spec()], "scan-5be3aae9", "2026-12-14T10:00:00+00:00"))
    orch._gh("acme/infra").list_workflow_runs = AsyncMock(return_value=[
        {"id": 11, "status": "in_progress", "conclusion": None, "run_number": 4, "html_url": "u",
         "display_title": "Drift [scan-5be3aae9]", "created_at": "2026-12-14T10:00:05Z"}])
    asyncio.run(orch.poll_scan_status("scan-5be3aae9"))
    stored = store.get_scan("scan-5be3aae9")
    assert stored["targets"][0]["status"] == "in_progress"


def test_unknown_scan_is_still_404(tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'scans.db'}")
    store.init_db()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(make(store).poll_scan_status("scan-nope"))
    assert exc.value.status_code == 404
