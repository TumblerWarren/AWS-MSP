

def test_drift_plan_writes_redacted_report_through_the_shared_path(tmp_path, monkeypatch):
    fake = FakePulumi()
    adapter = get_adapter("pulumi")
    adapter._docker_runner = fake
    projection = tmp_path / "msp-projection"
    projection.mkdir()
    (projection / "pulumi-input.json").write_text(json.dumps({"executes_program": False}))
    (tmp_path / "region-vars.json").write_text("[]")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner, "get_adapter", lambda engine: adapter)
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: "123456789012\n")
    for key, value in {"MSP_ENGINE": "pulumi", "RUNNER_TEMP": str(tmp_path), "MSP_COMMIT_SHA": REV, "GITHUB_RUN_ID": "1",
                       "MSP_CORRELATION_ID": "c1"}.items():
        monkeypatch.setenv(key, value)
    runner.cmd_drift_plan(runner.parse_target(target()))
    meta = json.loads((tmp_path / "out/meta.json").read_text())
    drift = json.loads((tmp_path / "out/drift.json").read_text())
    assert meta["engine"] == "pulumi" and meta["state_lineage"].startswith("s3://acme-pulumi-state/infra#") and meta["drift_count"] == 2
    assert {d["address"] for d in drift} == {SG, DB} and "password" not in json.dumps(drift)
    assert "up" not in fake.verbs and all(not c.program for c in fake.calls)