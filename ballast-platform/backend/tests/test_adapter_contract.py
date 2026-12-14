"""EngineAdapter contract test suite parametrized over all registered adapters."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import jsonschema
import pytest

from app.demo_fixtures import combined_demo_plan, sg_ssh_drift_plan
from ballast_adapters import (
    ExecutionContext,
    RepoTree,
    RevisionSpec,
    get_adapter,
    registered_engines,
)
from ballast_policy import (
    StateSnapshot,
    UnitIdentity,
    redact_changeset,
    terraform_plan_to_changeset,
)
from ballast_policy.redact import contains_unredacted_secret

CFN_ENGINES = {"cloudformation", "sam", "cdk"}
PULUMI_ENGINES = {"pulumi"}
ENGINE_FIXTURES = Path(__file__).parent / "fixtures/engines"

COMPATIBILITY_REPORT_SCHEMA = {
    "type": "object",
    "required": [
        "schema_version",
        "engine",
        "unit_path",
        "revision",
        "evaluated_at",
        "overall_status",
        "capabilities",
        "prefill",
        "rules",
    ],
    "additionalProperties": False,
    "properties": {
        "schema_version": {"const": "1.0"},
        "engine": {"enum": ["terraform", "opentofu", "terragrunt", "cloudformation", "sam", "cdk", "pulumi"]},
        "unit_path": {"type": "string"},
        "revision": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
        "evaluated_at": {"type": "string"},
        "overall_status": {"enum": ["compatible", "compatible_with_warnings", "blocked"]},
        "capabilities": {
            "type": "object",
            "required": ["drift_scan", "update_iac", "restore_aws", "targeted_restore", "attribute_adoption"],
            "additionalProperties": False,
            "properties": {
                "drift_scan": {"type": "boolean"},
                "update_iac": {"type": "boolean"},
                "restore_aws": {"type": "boolean"},
                "targeted_restore": {"type": "boolean"},
                "attribute_adoption": {"type": "boolean"},
            },
        },
        "prefill": {"type": "object"},
        "rules": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["rule_id", "category", "severity", "status", "title", "message", "fix_hint"],
                "additionalProperties": False,
                "properties": {
                    "rule_id": {"type": "string", "pattern": "^[A-Z0-9_]+$"},
                    "category": {
                        "enum": ["backend", "security", "dependencies", "drift_coverage", "restore_support", "determinism"]
                    },
                    "severity": {"enum": ["blocker", "warning", "info"]},
                    "status": {"enum": ["pass", "fail", "warn", "skip"]},
                    "title": {"type": "string"},
                    "message": {"type": "string"},
                    "locations": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["path"],
                            "properties": {
                                "path": {"type": "string"},
                                "line": {"type": ["integer", "null"]},
                            },
                        },
                    },
                    "fix_hint": {"type": "string"},
                    "doc_url": {"type": ["string", "null"]},
                    "affects_capabilities": {
                        "type": "array",
                        "items": {"enum": ["drift_scan", "update_iac", "restore_aws", "targeted_restore", "attribute_adoption"]},
                    },
                },
            },
        },
    },
}


def _sample_repo_tree(engine: str, tmp_path: Path, *, blocked: bool = False) -> RepoTree:
    repo = tmp_path / f"repo_{engine}_{'bad' if blocked else 'ok'}"
    repo.mkdir()
    (repo / "stacks" / "app").mkdir(parents=True)
    (repo / ".terraform" / "modules").mkdir(parents=True)
    (repo / "cdk.out").mkdir(parents=True)
    (repo / "node_modules").mkdir(parents=True)

    (repo / ".terraform" / "modules" / "ignored.tf").write_text('resource "aws_instance" "x" {}\n', encoding="utf-8")
    (repo / "cdk.out" / "ignored.tf").write_text('resource "aws_instance" "y" {}\n', encoding="utf-8")
    (repo / "node_modules" / "ignored.tf").write_text('resource "aws_instance" "z" {}\n', encoding="utf-8")

    if engine in CFN_ENGINES:
        root = repo / "stacks/app"
        fixture = ENGINE_FIXTURES / engine
        if engine == "cdk":
            for name in ("cdk.json", "package.json", "package-lock.json"):
                shutil.copyfile(fixture / name, root / name)
            if blocked:
                (root / "package-lock.json").unlink()
        else:
            body = (fixture / "template.yaml").read_text(encoding="utf-8")
            if blocked:
                body += ("\nTransform: UntrustedMacro\n" if engine == "cloudformation" else
                         "\n  Unsafe:\n    Type: Custom::Untrusted\n")
            (root / "template.yaml").write_text(body, encoding="utf-8")
            shutil.copyfile(fixture / "template.yaml", repo / "cdk.out/template.yaml")
        return RepoTree("acme/infra", "main", "a" * 40, frozenset(
            p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file()
        ), local_dir=repo)

    if engine in PULUMI_ENGINES:
        root = repo / "stacks/app"
        shutil.copytree(ENGINE_FIXTURES / "pulumi", root, dirs_exist_ok=True)
        if blocked:
            (root / "Pulumi.yaml").write_text("name: app\nruntime: nodejs\nbackend:\n  url: file:///tmp/state\n", encoding="utf-8")
        return RepoTree("acme/infra", "main", "a" * 40, frozenset(
            p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file()
        ), local_dir=repo)

    if blocked:
        (repo / "stacks" / "app" / "main.tf").write_text(
            'resource "null_resource" "bad" {\n  provisioner "local-exec" { command = "id" }\n}\n',
            encoding="utf-8",
        )
        files = frozenset(
            {
                "stacks/app/main.tf",
                ".terraform/modules/ignored.tf",
                "cdk.out/ignored.tf",
                "node_modules/ignored.tf",
            }
        )
    else:
        (repo / "stacks" / "app" / "main.tf").write_text(
            'terraform {\n'
            '  backend "s3" {\n'
            '    bucket = "acme-tfstate"\n'
            '    key = "app.tfstate"\n'
            '    region = "us-east-1"\n'
            '  }\n'
            '}\n'
            'provider "aws" {\n  region = "us-east-1"\n}\n'
            'resource "aws_instance" "web" {}\n',
            encoding="utf-8",
        )
        (repo / "stacks" / "app" / ".terraform.lock.hcl").write_text(
            'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.0.0"\n'
            '  hashes = ["zh:' + '1' * 64 + '"]\n}\n',
            encoding="utf-8",
        )
        files = frozenset(
            {
                "stacks/app/main.tf",
                "stacks/app/.terraform.lock.hcl",
                ".terraform/modules/ignored.tf",
                "cdk.out/ignored.tf",
                "node_modules/ignored.tf",
            }
        )
    if engine == "terragrunt":
        hcl = ('locals {\n  x = run_cmd("echo", "hi")\n}\n' if blocked else 'inputs = {\n  env = "prod"\n}\n')
        (repo / "stacks" / "app" / "terragrunt.hcl").write_text(hcl, encoding="utf-8")
        files = files | {"stacks/app/terragrunt.hcl"}
    if engine == "opentofu":
        # OpenTofu only claims roots with OpenTofu evidence, not every HCL root.
        (repo / "stacks" / "app" / ".opentofu-version").write_text("1.9.0\n", encoding="utf-8")
        files = files | {"stacks/app/.opentofu-version"}
    return RepoTree(
        repo="acme/infra",
        branch="main",
        revision="a" * 40,
        files=files,
        local_dir=repo,
    )


def pulumi_binding() -> dict:
    return {
        "engine": "pulumi", "repo": "acme/infra", "branch": "main", "revision": "a" * 40,
        "root": "stacks/app", "account_id": "123456789012", "region": "us-east-1",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
        "apply_role_arn": "arn:aws:iam::123456789012:role/ballast-apply", "runner": "central",
        "engine_config": {
            "project_path": "stacks/app", "project_name": "app", "stack_name": "dev", "backend_type": "s3",
            "backend_url": "s3://acme-pulumi-state/infra?region=us-east-1",
            "secrets_provider": "awskms://arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab?region=us-east-1",
            "pulumi_version": "3.150.0", "runtime": "nodejs",
            "resource_types": ["aws:ec2/securityGroup:SecurityGroup", "aws:rds/instance:Instance"],
        },
    }


def _valid_binding(engine: str) -> dict:
    if engine in CFN_ENGINES:
        config = {"stack_name": "app", "resource_types": ["AWS::RDS::DBInstance", "AWS::EC2::SecurityGroup"]}
        if engine == "cdk":
            config.update(cdk_app_dir="stacks/app", runtime="node20", cdk_version="2.1000.0")
        else:
            config["template_path"] = "stacks/app/template.yaml"
        return {
            "engine": engine, "repo": "acme/infra", "branch": "main", "revision": "a" * 40,
            "root": "stacks/app", "account_id": "123456789012", "region": "us-east-1",
            "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
            "apply_role_arn": "arn:aws:iam::123456789012:role/ballast-apply", "runner": "central",
            "engine_config": config,
        }
    if engine == "terragrunt":
        return {
            "engine": engine, "repo": "acme/infra", "branch": "main", "revision": "a" * 40,
            "root": "stacks/app", "account_id": "123456789012", "region": "us-east-1",
            "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
            "apply_role_arn": "arn:aws:iam::123456789012:role/ballast-apply", "runner": "central",
            "engine_config": {
                "underlying_engine": "terraform", "underlying_version": "1.10.5", "terragrunt_version": "0.93.0",
                "state_bucket": "acme-tfstate", "state_key": "app.tfstate",
            },
        }
    if engine in PULUMI_ENGINES:
        return pulumi_binding()
    return {
        "engine": engine,
        "repo": "acme/infra",
        "branch": "main",
        "revision": "a" * 40,
        "root": "stacks/app",
        "workspace": "default",
        "account_id": "123456789012",
        "region": "us-east-1",
        "state_bucket": "acme-tfstate",
        "state_key": "app.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
        "apply_role_arn": "arn:aws:iam::123456789012:role/ballast-apply",
        "terraform_version": "1.10.5",
        "runner": "central",
    }


@pytest.mark.parametrize("engine", registered_engines())
def test_adapter_detect_determinism_and_ignored_dirs(engine: str, tmp_path: Path):
    adapter = get_adapter(engine)
    tree = _sample_repo_tree(engine, tmp_path)
    first = adapter.detect(tree)
    second = adapter.detect(tree)
    assert first == second
    assert len(first) == 1
    assert first[0].engine == engine
    assert first[0].path == "stacks/app"
    assert all(
        not any(ign in u.path for ign in (".terraform", "cdk.out", "node_modules"))
        for u in first
    )


@pytest.mark.parametrize("engine", registered_engines())
def test_adapter_compatibility_schema_and_rule_severity(engine: str, tmp_path: Path):
    adapter = get_adapter(engine)
    ok_tree = _sample_repo_tree(engine, tmp_path, blocked=False)
    ok_units = adapter.detect(ok_tree)
    ok_report = adapter.compatibility(ok_units[0], ok_tree)
    ok_dict = ok_report.to_dict()
    jsonschema.validate(instance=ok_dict, schema=COMPATIBILITY_REPORT_SCHEMA)
    if engine in CFN_ENGINES:
        assert ok_report.overall_status in {"compatible", "compatible_with_warnings"}
        assert ok_report.capabilities["drift_scan"]
        assert ok_report.capabilities["update_iac"]
        assert not ok_report.capabilities["targeted_restore"]
    elif engine in PULUMI_ENGINES:
        assert ok_report.overall_status == "compatible_with_warnings"
        assert any(rule.rule_id == "PULUMI_RESTORE_OPERATIONS" and rule.status == "warn"
                   for rule in ok_report.rules)
        assert ok_report.capabilities["drift_scan"] and ok_report.capabilities["update_iac"]
        assert not ok_report.capabilities["attribute_adoption"]
    else:
        assert ok_report.overall_status == "compatible"
        assert all(ok_report.capabilities.values())

    bad_tree = _sample_repo_tree(engine, tmp_path, blocked=True)
    bad_units = adapter.detect(bad_tree)
    bad_report = adapter.compatibility(bad_units[0], bad_tree)
    bad_dict = bad_report.to_dict()
    jsonschema.validate(instance=bad_dict, schema=COMPATIBILITY_REPORT_SCHEMA)
    if engine in {"cloudformation", "sam", "terragrunt"}:
        assert bad_report.overall_status == "compatible_with_warnings"
        assert bad_report.capabilities["drift_scan"]
        assert any(rule.status == "warn" and rule.fix_hint for rule in bad_report.rules)
        return
    assert bad_report.overall_status == "blocked"
    failed_blockers = [r for r in bad_report.rules if r.severity == "blocker" and r.status == "fail"]
    assert failed_blockers
    for rule in failed_blockers:
        assert rule.fix_hint.strip()
        for cap in rule.affects_capabilities:
            assert bad_report.capabilities[cap] is False


@pytest.mark.parametrize("engine", registered_engines())
def test_adapter_validate_binding_rejects_invalid_inputs(engine: str):
    adapter = get_adapter(engine)
    valid = _valid_binding(engine)
    bound = adapter.validate_binding(valid)
    assert bound.identity.engine == engine
    assert bound.identity.account_id == "123456789012"

    # Account / role mismatch
    bad_role = {**valid, "plan_role_arn": "arn:aws:iam::999999999999:role/ballast-plan"}
    with pytest.raises(ValueError):
        adapter.validate_binding(bad_role)

    # Path traversal
    bad_path = {**valid, "root": "../../etc"}
    with pytest.raises(ValueError):
        adapter.validate_binding(bad_path)

    # Invalid version
    if engine == "cdk":
        bad_ver = {**valid, "engine_config": {**valid["engine_config"], "cdk_version": "1.0.0"}}
    elif engine in CFN_ENGINES:
        bad_ver = {**valid, "engine_config": {**valid["engine_config"], "stack_name": "bad/name"}}
    elif engine == "terragrunt":
        bad_ver = {**valid, "engine_config": {**valid["engine_config"], "underlying_version": "0.12.0"}}
    elif engine in PULUMI_ENGINES:
        bad_ver = {**valid, "engine_config": {**valid["engine_config"], "pulumi_version": "latest"}}
    else:
        bad_ver = {**valid, "terraform_version": "0.12.0"}
    with pytest.raises(ValueError):
        adapter.validate_binding(bad_ver)

    # Unknown extra fields
    extra_field = {**valid, "unexpected_admin_override": True}
    with pytest.raises(ValueError, match="Unknown binding fields"):
        adapter.validate_binding(extra_field)


@pytest.mark.parametrize("engine", registered_engines())
def test_adapter_session_policy_least_privilege(engine: str):
    adapter = get_adapter(engine)
    bound = adapter.validate_binding(_valid_binding(engine))
    for phase in ("drift", "preview", "verify"):
        pol = adapter.session_policy(bound, phase)  # type: ignore[arg-type]
        stmts = pol.get("Statement") or []
        allows = [s for s in stmts if s.get("Effect") == "Allow"]
        denies = [s for s in stmts if s.get("Effect") == "Deny"]
        if engine in CFN_ENGINES:
            assert any("cloudformation:ExecuteChangeSet" in d["Action"] for d in denies)
            mutations = {"cloudformation:CreateChangeSet", "cloudformation:DeleteChangeSet"}
            for statement in allows:
                actions = statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]]
                assert "cloudformation:ExecuteChangeSet" not in actions
                for action in actions:
                    if action in mutations:
                        assert phase == "preview"
                        assert statement["Resource"] == bound.identity.state_id or all(
                            ":aws:transform/" in arn for arn in statement["Resource"]
                        )
                    else:
                        assert not any(verb in action.lower() for verb in ("put", "create", "delete", "update", "modify", "execute"))
            continue
        for s in allows:
            actions = s.get("Action") if isinstance(s.get("Action"), list) else [s.get("Action")]
            for act in actions:
                assert not any(
                    verb in str(act).lower()
                    for verb in ("put", "create", "delete", "update", "modify", "terminate", "execute", "passrole")
                ), f"Write permission {act!r} leaked into {phase} session policy"
        assert any(
            "s3:GetObject" in (d.get("Action") if isinstance(d.get("Action"), list) else [d.get("Action")])
            and d.get("NotResource")
            for d in denies
        )


@pytest.mark.parametrize("engine", registered_engines())
def test_adapter_two_phase_execution_boundary(engine: str, tmp_path: Path):
    adapter = get_adapter(engine)
    bound = adapter.validate_binding(_valid_binding(engine))
    rev = RevisionSpec(commit_sha="a" * 40, mode="update")

    bad_prep_ctx = ExecutionContext(
        repo_dir=tmp_path,
        work_dir=tmp_path / "work",
        out_dir=tmp_path / "out",
        aws_credentials_active=True,
    )
    with pytest.raises(ValueError, match="before AWS credentials"):
        adapter.prepare(bound, rev, bad_prep_ctx)

    bad_exec_ctx = ExecutionContext(
        repo_dir=tmp_path,
        work_dir=tmp_path / "work",
        out_dir=tmp_path / "out",
        aws_credentials_active=False,
    )
    with pytest.raises(ValueError, match="active AWS credentials"):
        adapter.drift(bound, bad_exec_ctx)
    with pytest.raises(ValueError, match="active AWS credentials"):
        adapter.preview(bound, rev, bad_exec_ctx)
    with pytest.raises(ValueError, match="active AWS credentials"):
        adapter.verify(bound, ("aws_instance.web",), StateSnapshot(), bad_exec_ctx)


@pytest.mark.parametrize("engine", registered_engines())
def test_adapter_changeset_signature_and_redaction(engine: str):
    unit = UnitIdentity(
        engine=engine,  # type: ignore[arg-type]
        repo="acme/infra",
        path="stacks/app",
        workspace="default",
        environment="prod",
        account_id="123456789012",
        region="us-east-1",
        state_id="s3://acme-tfstate/app.tfstate",
    )
    state = StateSnapshot(commit_sha="a" * 40, lineage="lin-1", serial=1)
    p1 = sg_ssh_drift_plan()
    p2 = copy.deepcopy(p1)
    p2["resource_changes"][0]["change"]["after"]["ingress"] = list(reversed(p2["resource_changes"][0]["change"]["after"]["ingress"]))

    cs1 = terraform_plan_to_changeset(p1, unit=unit, state=state)
    cs2 = terraform_plan_to_changeset(p2, unit=unit, state=state)
    assert cs1.signature() == cs2.signature()

    p3 = copy.deepcopy(p1)
    p3["resource_changes"][0]["change"]["after"]["description"] = "changed"
    cs3 = terraform_plan_to_changeset(p3, unit=unit, state=state)
    assert cs1.signature() != cs3.signature()

    combo_cs = terraform_plan_to_changeset(combined_demo_plan(), unit=unit, state=state)
    red_cs = redact_changeset(combo_cs)
    assert red_cs.redacted is True
    assert not contains_unredacted_secret(
        red_cs,
        ["SUPER_SECRET_DB_PASSWORD_123", "sensitive-bootstrap-token-xyz", "SHOULD_ALWAYS_BE_REDACTED"],
    )


def test_registry_rejects_unknown_engine():
    with pytest.raises(ValueError, match="Unsupported"):
        get_adapter("nonexistent-engine")
