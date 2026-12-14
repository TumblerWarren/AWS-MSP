"""Phase 2 HCL adapter trust boundaries and evidence."""

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from ballast_adapters import ExecutionContext, RepoTree, RevisionSpec, get_adapter
from ballast_adapters import docker_exec, hcl_base, runner_credentials
from ballast_adapters.hcl_base import (
    bound_unit_to_target,
    copy_config,
    dependency_digest,
    parse_target,
    prepare_dependencies,
)
from ballast_adapters.session_policy import build_session_policy_bundle, extract_state_resource_types
from ballast_adapters.base import ReviewedArtifact
from ballast_policy.changeset import StateSnapshot
from ballast_policy.coverage import extract_static_file_reads

ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/workload"
OTHER_ROLE = "arn:aws:iam::012345678901:role/workload"
BACKEND = '''
terraform {
  backend "s3" {
    bucket = "acme-tfstate"
    key    = "app.tfstate"
    region = "us-east-1"
  }
}
'''


def target(**kwargs):
    return parse_target({
        "repo": "acme/infra", "root": ".", "account_id": ACCOUNT, "region": "us-east-1",
        "state_bucket": "acme-tfstate", "state_key": "app.tfstate",
        "plan_role_arn": f"arn:aws:iam::{ACCOUNT}:role/plan", **kwargs,
    })


def repo(tmp_path, source, *, lock_registry="registry.terraform.io", lock=True):
    base = tmp_path / "checkout"
    base.mkdir(exist_ok=True)
    (base / "main.tf").write_text(BACKEND + source, encoding="utf-8")
    if lock:
        (base / ".terraform.lock.hcl").write_text(
            f'provider "{lock_registry}/hashicorp/aws" {{\n  version = "5.1.0"\n'
            f'  hashes = ["zh:{"1" * 64}"]\n}}\n', encoding="utf-8",
        )
    return base


def test_assume_role_alias_region_and_binding_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("BALLAST_SCOPED_SESSIONS", "1")
    base = repo(tmp_path, '''
variable "workload_role" { type = string }
provider "aws" {
  alias  = "west"
  region = "us-west-2"
  assume_role {
    role_arn     = var.workload_role
    session_name = "ballast"
    external_id  = "external"
  }
}
provider "awscc" {
  alias = "east"
  assume_role = { role_arn = "''' + ROLE + '''" }
}
''')
    binding = target(allowed_assume_roles=[ROLE, OTHER_ROLE], allowed_regions=["us-west-2"],
                     allowed_assume_role_accounts=["012345678901"], provider_variables={"workload_role": OTHER_ROLE})
    adapter = get_adapter()
    unit = adapter.validate_binding(binding)
    flat = bound_unit_to_target(unit)
    projection = tmp_path / "projection"
    rvars = copy_config(base, projection, flat)
    assert f"-var=workload_role={OTHER_ROLE}" in hcl_base.var_args(flat, rvars)
    assert (projection / "main.tf").read_text().count("policy = var.ballast_provider_session_policy") == 2
    assert "ephemeral = true" in (projection / "ballast_provider_session.tf").read_text()
    policy, _ = build_session_policy_bundle(flat)
    assert {"us-east-1", "us-west-2"} == set(policy["Statement"][1]["Condition"]["StringEquals"]["aws:RequestedRegion"])
    assert any(stmt["Resource"] == sorted([ROLE, OTHER_ROLE]) for stmt in policy["Statement"]
               if stmt["Action"] == "sts:AssumeRole")
    chained, _ = build_session_policy_bundle(flat, chained=True)
    assert not any(stmt["Action"] == "sts:AssumeRole" for stmt in chained["Statement"])


@pytest.mark.parametrize("config,match", [
    ('region = "us-west-1"', "allowed_regions"),
    ('assume_role { role_arn = var.unbound }', "allowed_assume_roles"),
    ('assume_role { role_arn = "' + ROLE + '" }', "allowed_assume_roles"),
    ('profile = "default"', "provider identity"),
    ('skip_credentials_validation = true', "provider identity"),
    ('assume_role_with_web_identity { role_arn = "' + ROLE + '" }', "provider identity"),
])
def test_provider_identity_warns_on_unbound_values(tmp_path, config, match):
    base = repo(tmp_path, 'provider "aws" {\n' + config + '\n}')
    projection = tmp_path / "projection"
    copy_config(base, projection, target())
    assert any(match in item["message"] for item in hcl_base.configuration_warnings(projection))


def test_target_rejects_cross_account_role_without_opt_in():
    with pytest.raises(ValueError, match="allowed_assume_role_accounts"):
        target(allowed_assume_roles=[OTHER_ROLE])


def test_allowlisted_remote_state_is_exact_and_read_only(tmp_path):
    base = repo(tmp_path, '''
data "terraform_remote_state" "network" {
  backend = "s3"
  config  = { bucket = "network-state", key = "network/terraform.tfstate", region = "us-east-1" }
}
''')
    projection = tmp_path / "projection"
    copy_config(base, projection, target())
    assert any("remote_state_keys" in item["message"] for item in hcl_base.configuration_warnings(projection))
    binding = target(remote_state_keys=[{"bucket": "network-state", "key": "network/terraform.tfstate"}])
    copy_config(base, tmp_path / "projection", binding)
    statements = build_session_policy_bundle(binding)[0]["Statement"]
    arn = "arn:aws:s3:::network-state/network/terraform.tfstate"
    assert arn in statements[0]["Resource"]
    assert arn in statements[-1]["NotResource"]
    for bad in ("s3://network-state/network/*", "s3://network-state/network/../tfstate"):
        with pytest.raises(ValueError, match="remote_state_keys"):
            target(remote_state_keys=[bad])
    original = (base / "main.tf").read_text()
    for replacement in ('bucket = var.bucket', 'bucket = "network-state", profile = "host"',
                        'bucket = "network-state", endpoint = "https://example.com"'):
        (base / "main.tf").write_text(original.replace('bucket = "network-state"', replacement))
        copy_config(base, projection, binding)
        assert any("remote_state" in item["message"] for item in hcl_base.configuration_warnings(projection))


def test_projection_and_coverage_of_literal_file_reads(tmp_path):
    raw = 'output "a" { value = filebase64("${path.root}/scripts/boot.sh") }'
    base = repo(tmp_path, raw)
    (base / "scripts").mkdir()
    (base / "scripts" / "boot.sh").write_bytes(b"script\x00data")
    (base / "scripts" / "ignored.sh").write_text("don't copy")
    projection = tmp_path / "projection"
    copy_config(base, projection, target())
    assert (projection / "scripts" / "boot.sh").read_bytes() == b"script\x00data"
    assert (projection / "scripts" / "ignored.sh").read_text() == "don't copy"
    assert extract_static_file_reads(raw) == ([("filebase64", "root", "scripts/boot.sh")], False)


@pytest.mark.parametrize("expr", [
    'file(var.filename)', 'file("${path.module}/${var.filename}")',
    'fileset(path.module, "**")',
])
def test_opaque_file_reads_warn_in_projection(tmp_path, expr):
    raw = f'output "a" {{ value = {expr} }}'
    assert extract_static_file_reads(raw)[1] is True
    base = repo(tmp_path, raw)
    projection = tmp_path / "projection"
    copy_config(base, projection, target())
    assert any("file reads" in item["message"] for item in hcl_base.configuration_warnings(projection))


@pytest.mark.parametrize("expr", ['file("/etc/passwd")', 'file("${path.module}/../secret")', 'file("${path.module}/C:/foo")'])
def test_static_file_reads_cannot_escape_the_checkout(tmp_path, expr):
    base = repo(tmp_path, f'output "a" {{ value = {expr} }}')
    with pytest.raises(ValueError, match="escapes"):
        copy_config(base, tmp_path / "projection", target())


def test_symlink_asset_is_never_projected(tmp_path):
    base = repo(tmp_path, 'output "a" { value = file("${path.module}/link.txt") }')
    (base / "actual").write_text("value")
    try:
        (base / "link.txt").symlink_to(base / "actual")
    except OSError:
        pytest.skip("Host cannot create symlinks")
    with pytest.raises(ValueError, match="link"):
        copy_config(base, tmp_path / "projection", target())


@pytest.mark.parametrize("source,version,resolved,allow", [
    ("hashicorp/consul/aws", "~> 5.0", "5.2.0", ""),
    ("private.example/acme/vpc/aws", "5.2.0", "5.2.0", "private.example/acme"),
    ("git::https://github.com/acme/infra.git?ref=" + "a" * 40, None, None, "github.com/acme"),
])
def test_dependency_resolution_evidence_and_content_fence(tmp_path, monkeypatch, source, version, resolved, allow):
    monkeypatch.setenv("BALLAST_APPROVED_MODULE_SOURCES", allow)
    base = repo(tmp_path, f'module "test" {{\n source = "{source}"\n' +
                (f' version = "{version}"\n' if version is not None else "") + "}\n")
    projection = tmp_path / "projection"
    binding = target()
    copy_config(base, projection, binding)
    module_source = 'resource "aws_vpc" "test" {}'

    def init(projected, config, *args, **kwargs):
        assert kwargs["pass_aws_creds"] is False
        assert "-backend=false" in args and "-lockfile=readonly" in args
        modules = projected / ".terraform" / "modules"
        package = modules / "test"
        package.mkdir(parents=True, exist_ok=True)
        (package / "main.tf").write_text(module_source)
        manifest = {"Modules": [{"Key": "", "Source": "", "Dir": "."}, {
            "Key": "test", "Source": source, "Version": resolved, "Dir": ".terraform/modules/test",
        }]}
        (modules / "modules.json").write_text(json.dumps(manifest))
        return subprocess.CompletedProcess(args, 0, b"", b"")

    evidence = prepare_dependencies(projection, binding, runner=init)
    assert evidence["modules"][0]["version"] == resolved
    assert evidence["modules"][0]["source_sha256"] == hashlib.sha256(source.encode()).hexdigest()
    module_source = 'resource "aws_vpc" "changed" {}'
    assert dependency_digest(prepare_dependencies(projection, binding, runner=init)) != dependency_digest(evidence)
    module_source = 'resource "aws_vpc" "bad" {\n provisioner "local-exec" { command = "id" }\n}'
    modified = prepare_dependencies(projection, binding, runner=init)
    assert dependency_digest(modified) != dependency_digest(evidence)
    assert any("Provisioner" in item["message"] for item in hcl_base.configuration_warnings(projection))


@pytest.mark.parametrize("source,version", [
    ("git::https://github.com/acme/infra.git?ref=main", None),
    ("git::https://github.com/other/infra.git?ref=" + "a" * 40, None),
    ("git::https://github.com@other.example/acme/infra.git?ref=" + "a" * 40, None),
    ("private.example/acme/vpc/aws", "~> 5.0"),
])
def test_unapproved_module_sources_warn_before_init(tmp_path, monkeypatch, source, version):
    monkeypatch.setenv("BALLAST_APPROVED_MODULE_SOURCES", "github.com/acme,private.example/acme")
    base = repo(tmp_path, f'module "test" {{\n source = "{source}"\n' +
                (f' version = "{version}"\n' if version is not None else "") + "}\n")
    projection = tmp_path / "projection"
    copy_config(base, projection, target())
    assert any("BALLAST_APPROVED_MODULE_SOURCES" in item["message"] for item in hcl_base.configuration_warnings(projection))


def test_provider_constraint_without_lockfile_warns(tmp_path):
    config = '''terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}'''
    base = repo(tmp_path, config, lock=False)
    copy_config(base, tmp_path / "projection", target())
    assert any("no provider lockfile" in item["message"]
               for item in hcl_base.configuration_warnings(tmp_path / "projection"))
    repo(tmp_path, config)
    copy_config(base, tmp_path / "projection", target())


def test_session_policy_derives_resources_and_fails_on_size():
    types = extract_state_resource_types({"resources": [{"mode": "managed", "type": "aws_cloudfront_distribution"}]})
    policy, arns = build_session_policy_bundle(target(), state_resource_types=types, config_resource_types={"aws_eks_cluster"})
    assert not arns
    assert "cloudfront:Get*" in policy["Statement"][2]["Action"]
    assert "eks:Describe*" in policy["Statement"][1]["Action"]
    assert "ec2:Describe*" in policy["Statement"][1]["Action"]
    with pytest.raises(ValueError, match="2048-character"):
        build_session_policy_bundle(target(remote_state_keys=[f"long/{i}/" + "x" * 100 for i in range(20)]))


def test_secrets_use_exact_runner_permissions_and_ephemeral_vars(tmp_path, monkeypatch):
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/app/,secretsmanager:app/")
    secret_arn = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:app/token-AbC123"
    entries = [{"name": "token", "source": "secretsmanager", "ref": secret_arn},
               {"name": "password", "source": "ssm", "ref": "/app/password"}]
    binding = target(secret_vars=entries)
    base = repo(tmp_path, '''
variable "token" {
  sensitive = true
  ephemeral = true
}
variable "password" {
  sensitive = true
  ephemeral = true
}
''')
    projection = tmp_path / "projection"
    copy_config(base, projection, binding)
    policy, _ = build_session_policy_bundle(binding)
    scoped, _ = build_session_policy_bundle(binding, include_secrets=False)
    assert {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn} in policy["Statement"]
    assert "ssm:GetParameter" not in json.dumps(scoped)
    assert "secretsmanager:GetSecretValue" not in json.dumps(scoped)
    monkeypatch.setattr(runner_credentials, "assume_plan_session", lambda *_: {"AWS_SESSION_TOKEN": "test"})
    monkeypatch.setattr(runner_credentials, "_aws_json", lambda *args, **kw:
                        {"SecretString": "example-token", "VersionId": "v1"} if args[0] == "secretsmanager" else
                        {"Parameter": {"Value": "example-password", "Version": 1, "LastModifiedDate": "today"}})
    env, versions = runner_credentials.fetch_secret_env(binding, policy)
    assert env == {"TF_VAR_token": "example-token", "TF_VAR_password": "example-password"}
    assert "example-token" not in json.dumps(versions)
    (base / "terraform.tfvars").write_text('token = "override"')
    with pytest.raises(ValueError, match="may not override secret_vars"):
        copy_config(base, projection, binding)
    with pytest.raises(ValueError, match="BALLAST_APPROVED_SECRET_PREFIXES"):
        target(secret_vars=[{"name": "token", "source": "ssm", "ref": "/outside/token"}])
    with pytest.raises(ValueError, match="literal absolute"):
        target(secret_vars=[{"name": "token", "source": "ssm", "ref": "/app/*"}])


def test_secret_docker_env_is_never_on_argv_or_failed_diagnostics(tmp_path, monkeypatch):
    def run(argv, **options):
        assert "ultrasensitive" not in " ".join(argv)
        assert options["env"]["TF_VAR_token"] == "ultrasensitive"
        assert "--log-driver=none" in argv
        return subprocess.CompletedProcess(argv, 1, b"", b'error: "ultrasensitive"')

    monkeypatch.setattr(docker_exec.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="diagnostics omitted") as error:
        docker_exec.run_container("example", "/source", tmp_path, "plan",
                                  secret_env_vars={"TF_VAR_token": "ultrasensitive"})
    assert "ultrasensitive" not in str(error.value)


def test_opentofu_runtime_oci_pin_and_encryption(tmp_path, monkeypatch):
    binding = target(engine="opentofu", terraform_version="1.11.0")
    base = repo(tmp_path, "", lock_registry="registry.opentofu.org")
    projection = tmp_path / "projection"
    copy_config(base, projection, binding)
    with pytest.raises(ValueError, match="BALLAST_OPENTOFU_IMAGE"):
        hcl_base.run_tf_docker(projection, binding, "show")
    image = "ghcr.io/opentofu/opentofu:1.11.0-minimal@sha256:" + "a" * 64
    monkeypatch.setenv("BALLAST_OPENTOFU_IMAGE", image)
    monkeypatch.setattr(hcl_base, "run_container", lambda selected, *_args, **_kwargs: selected)
    assert hcl_base.run_tf_docker(projection, binding, "show") == image
    kms = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/12345678-1234-1234-1234-123456789abc"
    extra = '''
terraform {
  encryption {
    key_provider "aws_kms" "ballast" {
      kms_key_id = "''' + kms + '''"
      region = "us-east-1"
      key_spec = "AES_256"
    }
    method "aes_gcm" "ballast" { keys = key_provider.aws_kms.ballast }
    state {
      method = method.aes_gcm.ballast
      enforced = true
    }
    plan {
      method = method.aes_gcm.ballast
      enforced = true
    }
  }
}
'''
    (base / "main.tf").write_text(BACKEND + extra)
    binding = {**binding, "encryption_kms_key_arn": kms}
    copy_config(base, projection, binding)
    assert any(kms == stmt["Resource"] and "kms:GenerateDataKey" in stmt["Action"]
               for stmt in build_session_policy_bundle(binding)[0]["Statement"])
    (base / "main.tf").write_text(BACKEND + extra.replace('"aws_kms"', '"external"'))
    copy_config(base, projection, binding)
    assert any("Unsupported OpenTofu encryption" in item["message"] for item in hcl_base.configuration_warnings(projection))


def test_compatibility_names_exact_fix_fields(tmp_path):
    base = repo(tmp_path, '''
provider "aws" { region = "us-west-2" }
data "terraform_remote_state" "network" {
  backend = "s3"
  config = { bucket = "net-state", key = "net.tfstate" }
}
''')
    adapter = get_adapter()
    files = frozenset(path.name for path in base.iterdir())
    tree = RepoTree("acme/infra", "main", "a" * 40, files, local_dir=base)
    unit = adapter.validate_binding(target())
    blocked = {r.rule_id: r for r in adapter.compatibility(unit, tree).rules}
    assert blocked["TF_PROVIDER_IDENTITY"].status == "warn"
    assert "allowed_regions" in blocked["TF_PROVIDER_IDENTITY"].fix_hint
    assert blocked["TF_REMOTE_STATE"].status == "warn"
    assert "remote_state_keys" in blocked["TF_REMOTE_STATE"].fix_hint
    unit = adapter.validate_binding(target(allowed_regions=["us-west-2"], remote_state_keys=["s3://net-state/net.tfstate"]))
    passed = {r.rule_id: r for r in adapter.compatibility(unit, tree).rules}
    assert passed["TF_PROVIDER_IDENTITY"].status == passed["TF_REMOTE_STATE"].status == "pass"


def test_phase2_engine_config_round_trip_and_conflicts():
    adapter = get_adapter()
    binding = target()
    binding["engine_config"] = {"allowed_regions": ["us-west-2"], "allowed_assume_roles": [ROLE]}
    unit = adapter.validate_binding(binding)
    assert bound_unit_to_target(unit)["allowed_assume_roles"] == [ROLE]
    assert adapter.validate_binding({**target(), "engine_config": unit.engine_config}) == unit
    with pytest.raises(ValueError, match="Conflicting engine_config"):
        adapter.validate_binding({**binding, "allowed_regions": ["us-east-2"]})


@pytest.mark.parametrize("config", [
    'terraform { cloud { organization = "unapproved" } }',
    'provider "aws" { endpoints { s3 = "https://unapproved.example" } }',
    'data "terraform_remote_state" "bad" { backend = "http" }',
])
def test_bound_compatibility_shares_runner_validation(tmp_path, config):
    base = repo(tmp_path, config)
    adapter = get_adapter()
    unit = adapter.validate_binding(target())
    tree = RepoTree("acme/infra", "main", "a" * 40,
                    frozenset(path.name for path in base.iterdir()), local_dir=base)
    assert adapter.compatibility(unit, tree).overall_status == "compatible_with_warnings"
    projection = tmp_path / "projection"
    copy_config(base, projection, target())
    assert hcl_base.configuration_warnings(projection)


def test_compatibility_revalidates_operator_secret_prefix(tmp_path, monkeypatch):
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/app/")
    adapter = get_adapter()
    unit = adapter.validate_binding(target(secret_vars=[{"name": "token", "source": "ssm", "ref": "/app/token"}]))
    base = repo(tmp_path, 'variable "token" { sensitive = true\n ephemeral = true }')
    tree = RepoTree("acme/infra", "main", "a" * 40,
                    frozenset(path.name for path in base.iterdir()), local_dir=base)
    assert adapter.compatibility(unit, tree).overall_status == "compatible"
    (base / "terraform.tfvars").write_text('token = "override"')
    overridden = RepoTree("acme/infra", "main", "a" * 40,
                          frozenset(path.name for path in base.iterdir()), local_dir=base)
    assert adapter.compatibility(unit, overridden).overall_status == "blocked"
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/other/")
    assert adapter.compatibility(unit, tree).overall_status == "blocked"


def test_provider_only_dependency_evidence_is_fenced_before_apply(tmp_path):
    adapter = get_adapter()
    unit = adapter.validate_binding(target())
    plan = tmp_path / "reviewed.tfplan"
    plan.write_bytes(b"reviewed")
    evidence = {"provider_lock_sha256": "current", "modules": []}
    (tmp_path / ".ballast-dependencies.json").write_text(json.dumps(evidence))
    artifact = ReviewedArtifact(
        engine="terraform", artifact_kind="tfplan_binary", unit=unit.identity,
        state=StateSnapshot(commit_sha="a" * 40, lineage="lineage", serial=1),
        changeset_signature="", artifact_digest="", local_path=plan,
        metadata={"dependencies": {**evidence, "provider_lock_sha256": "reviewed"}},
    )
    def forbidden(*args, **kwargs):
        pytest.fail("AWS execution must not happen after dependency evidence changes")
    ctx = ExecutionContext(repo_dir=tmp_path, work_dir=tmp_path, out_dir=tmp_path,
                           aws_credentials_active=True,
                           metadata={"projection": str(tmp_path), "tf_runner": forbidden})
    with pytest.raises(ValueError, match="resolution changed"):
        adapter.apply_reviewed(unit, artifact, ctx)


@pytest.mark.parametrize("host,allowed", [("private.example", True), ("other.example", False)])
def test_module_credentials_are_scoped_to_operator_hosts(monkeypatch, host, allowed):
    monkeypatch.setenv("BALLAST_APPROVED_MODULE_SOURCES", "private.example/acme")
    monkeypatch.setenv("BALLAST_MODULE_REGISTRY_TOKENS", json.dumps({host: "runner-token"}))
    if allowed:
        assert runner_credentials.module_fetch_env()["TF_TOKEN_private_example"] == "runner-token"
    else:
        with pytest.raises(ValueError, match="BALLAST_APPROVED_MODULE_SOURCES"):
            runner_credentials.module_fetch_env()


@pytest.mark.parametrize("pin", ['version = "5.1.0"', 'version = "~> 5.0"\n hashes = ["bad"]'])
def test_prepare_reviews_unverifiable_provider_pins(tmp_path, pin):
    (tmp_path / ".terraform.lock.hcl").write_text('provider "registry.terraform.io/hashicorp/aws" {\n' + pin + '\n}')
    calls = []
    def init(*args, **kwargs):
        calls.append(args)
        assert kwargs["pass_aws_creds"] is False
        return subprocess.CompletedProcess(args, 0, b"", b"")
    prepare_dependencies(tmp_path, target(), runner=init)
    assert calls
    assert any("checksums" in item["message"] for item in hcl_base.configuration_warnings(tmp_path))


def test_opentofu_compatibility_requires_operator_image_pin(tmp_path, monkeypatch):
    monkeypatch.delenv("BALLAST_OPENTOFU_IMAGE", raising=False)
    base = repo(tmp_path, "", lock_registry="registry.opentofu.org")
    adapter = get_adapter("opentofu")
    unit = adapter.validate_binding(target(engine="opentofu", terraform_version="1.11.0"))
    tree = RepoTree("acme/infra", "main", "a" * 40,
                    frozenset(path.name for path in base.iterdir()), local_dir=base)
    assert adapter.compatibility(unit, tree).overall_status == "blocked"
    monkeypatch.setenv("BALLAST_OPENTOFU_IMAGE", "ghcr.io/opentofu/opentofu:1.11.0-minimal@sha256:" + "a" * 64)
    assert adapter.compatibility(unit, tree).overall_status == "compatible"


def test_default_secret_fetch_does_not_build_a_service_session_policy(tmp_path, monkeypatch):
    monkeypatch.delenv("BALLAST_SCOPED_SESSIONS", raising=False)
    monkeypatch.setattr(hcl_base, "secret_entries", lambda target: [{"name": "token"}])
    def no_policy(*args, **kwargs):
        pytest.fail("Default plan credentials must not be narrowed")
    monkeypatch.setattr(hcl_base, "build_session_policy_bundle", no_policy)
    policies = []
    def fetch(target, policy):
        policies.append(policy)
        return {"TF_VAR_token": "runner-only"}, {"TF_VAR_token": "v1"}
    monkeypatch.setattr(hcl_base, "fetch_secret_env", fetch)
    ctx = ExecutionContext(repo_dir=tmp_path, work_dir=tmp_path, out_dir=tmp_path, aws_credentials_active=True,
                           metadata={"tf_runner": lambda *a, **kw: subprocess.CompletedProcess(a, 0, b"", b"")})
    get_adapter()._runner_from_ctx(ctx)(tmp_path, target(), "plan")
    assert policies == [None]


def test_opentofu_adapter_detects_pure_tofu_root_and_version(tmp_path):
    (tmp_path / ".opentofu-version").write_text("1.11.14\n", encoding="utf-8")
    infra = tmp_path / "infra"
    infra.mkdir()
    (infra / "main.tofu").write_text('terraform {\n  backend "s3" {\n    bucket = "b"\n    key = "k"\n    region = "ap-south-1"\n  }\n}\n', encoding="utf-8")
    files = frozenset({".opentofu-version", "infra/main.tofu"})
    tree = RepoTree("acme/infra", "main", "a" * 40, files, local_dir=tmp_path)
    detected = get_adapter("opentofu").detect(tree)
    assert [u.path for u in detected] == ["infra"]
    assert detected[0].prefill.get("engine_version") == "1.11.14"


def test_minimal_image_mounts_ca_bundle_when_present(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(docker_exec.Path, "is_file", lambda self: self.as_posix() == "/etc/ssl/certs/ca-certificates.crt")
    monkeypatch.setattr(
        docker_exec.subprocess,
        "run",
        lambda cmd, **_: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, b"", b""),
    )
    docker_exec.run_container(
        "ghcr.io/opentofu/opentofu:1.11.14-minimal@sha256:" + "a" * 64,
        "/source",
        tmp_path,
        "plan",
        pass_aws_creds=False,
    )
    assert "/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro" in seen[0]
    assert "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt" in seen[0]

