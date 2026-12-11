"""The offline demo (scripts/demo) must keep producing its three findings, or the demo silently rots."""
import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.demo_fixtures import combined_demo_plan


def _demo_meta():
    path = Path(__file__).resolve().parents[2] / "scripts" / "demo" / "seed_demo.py"
    spec = importlib.util.spec_from_file_location("seed_demo", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.DEMO_META


def test_demo_seed_ingests_three_findings_and_a_repository_decision_page(tmp_path):
    cfg = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'demo.db'}", api_token="demo-token",
                   agent_token="agent-token", demo_mode=True)
    headers = {"Authorization": "Bearer demo-token"}
    meta = _demo_meta()
    with TestClient(create_app(cfg)) as client:
        response = client.post("/api/scans/ingest", headers=headers, json={"plan": combined_demo_plan(), "meta": meta})
        assert response.status_code == 200, response.text
        findings = response.json()["findings"]
        assert {f["address"] for f in findings} == {"aws_security_group.app", "aws_instance.app", "aws_db_instance.main"}
        assert {f["severity"] for f in findings} >= {"critical"}
        page = client.get(f"/api/repositories/{meta['repo']}/decisions", headers=headers).json()
        assert len(page["findings"]) == 3 and len(page["summary"]["undecided"]) == 3
