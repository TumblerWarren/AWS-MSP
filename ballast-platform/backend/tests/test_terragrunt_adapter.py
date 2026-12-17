"""Phase 7 Terragrunt adapter: detection, binding, static hard-blocks, consumers and the fake-CLI end-to-end flow.

No AWS and no containers: Terragrunt and Terraform CLI outputs are faked through the ``tg_runner`` / ``tf_runner`` hooks.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from ballast_adapters import ExecutionContext, RepoTree, RevisionSpec, get_adapter, registered_engines
from ballast_adapters import _tg_exec as ex
from ballast_adapters import _tg_static as st
from ballast_adapters.base import ReviewedArtifact

ACCOUNT = "123456789012"
REV = "a" * 40
BUCKET = "acme-tfstate"
APP_KEY = "prod/app/terraform.tfstate"
VPC_KEY = "prod/vpc/terraform.tfstate"
GOOD_SHA = "b" * 40

ROOT_HCL = '''
remote_state {
  backend  = "s3"
  generate = { path = "backend.tf", if_exists = "overwrite_terragrunt" }
  config = {
    bucket = "acme-tfstate"
    key    = "${path_relative_to_include()}/terraform.tfstate"
    region = "us-east-1"
  }
}
'''
ENVCOMMON_APP = '''
terraform {
  source = "${get_repo_root()}//modules/app"
}
dependency "vpc" {
  config_path = "../vpc"
}
inputs = {
  vpc_id = dependency.vpc.outputs.vpc_id
  env    = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals.env
}
'''
APP_HCL = '''
include "root" {
  path = find_in_parent_folders("root.hcl")
}
include "envcommon" {
  path = "${dirname(find_in_parent_folders("root.hcl"))}/_envcommon/app.hcl"
}
'''
VPC_HCL = '''
include "root" {
  path = find_in_parent_folders("root.hcl")
}
terraform {
  source = "../../../modules/vpc"
}
'''
APP_TF = '''
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}
provider "aws" {
  region = "us-east-1"
}
variable "vpc_id" { type = string }
variable "env" { type = string }
resource "aws_security_group" "x" {
  vpc_id = var.vpc_id
}
'''
BACKEND_TF = f'''
terraform {{
  backend "s3" {{
    bucket = "{BUCKET}"
    key    = "{APP_KEY}"
    region = "us-east-1"
  }}
}}
'''


def write_tree(base: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        path = base / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return base


def standard_files(**overrides: str) -> dict[str, str]:
    files = {
        "live/root.hcl": ROOT_HCL,
        "live/_envcommon/app.hcl": ENVCOMMON_APP,
        "live/prod/env.hcl": 'locals {\n  env = "prod"\n}\n',
        "live/prod/app/terragrunt.hcl": APP_HCL,
        "live/prod/vpc/terragrunt.hcl": VPC_HCL,
        "modules/app/main.tf": APP_TF,
        "modules/shared/main.tf": 'resource "null_resource" "s" {}\n',
        "modules/vpc/main.tf": 'resource "null_resource" "v" {}\n',
    }
    files.update(overrides)
    return files


def tree_of(base: Path) -> RepoTree:
    return st.tree_from_dir(base, revision=REV)


def binding(**config: object) -> dict:
    cfg = {
        "underlying_engine": "terraform", "underlying_version": "1.10.5", "terragrunt_version": "0.93.0",
        "state_bucket": BUCKET, "state_key": APP_KEY,
        "dependency_state_keys": [f"s3://{BUCKET}/{VPC_KEY}"],
    }
    cfg.update(config)
    return {
        "engine": "terragrunt", "repo": "acme/infra", "branch": "main", "revision": REV, "path": "live/prod/app",
        "environment": "prod", "account_id": ACCOUNT, "region": "us-east-1",
        "plan_role_arn": f"arn:aws:iam::{ACCOUNT}:role/ballast-plan",
        "apply_role_arn": f"arn:aws:iam::{ACCOUNT}:role/ballast-apply", "runner": "central", "engine_config": cfg,
    }


def adapter():
    return get_adapter("terragrunt")


def codes(analysis: st.UnitAnalysis) -> set[str]:
    return {f.code for f in analysis.findings}


def analyze(tmp_path: Path, files: dict[str, str], unit: str = "live/prod/app", **policy) -> st.UnitAnalysis:
    base = write_tree(tmp_path / "repo", files)
    return st.analyze_unit(tree_of(base), unit, st.Policy(**policy))


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("BALLAST_APPROVED_MODULE_SOURCES", "BALLAST_APPROVED_MODULE_NAMESPACES", "BALLAST_SCOPED_SESSIONS",
                 "BALLAST_TERRAGRUNT_ALLOWED_ENV", "BALLAST_TERRAGRUNT_GENERATE_PATTERNS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/app/")


def test_registered_and_capabilities():
    assert "terragrunt" in registered_engines()
    caps = adapter().capabilities()
    assert caps.restore_aws and caps.targeted_restore and not caps.supports_existing_runner


# ---------------------------------------------------------------------------------------------------------------------
# Detection and compatibility
# ---------------------------------------------------------------------------------------------------------------------

def test_detect_returns_leaf_units_only_and_reads_engine_versions(tmp_path):
    files = standard_files(**{
        "live/prod/app/.opentofu-version": "1.9.1\n",
        "live/terragrunt.hcl": ROOT_HCL,  # legacy include-only parent: remote_state only, no source
        ".terragrunt-version": "0.93.1\n",
    })
    units = adapter().detect(tree_of(write_tree(tmp_path / "repo", files)))
    assert [u.path for u in units] == ["live/prod/app", "live/prod/vpc"]
    app = units[0]
    assert app.engine == "terragrunt"
    assert app.prefill["underlying_engine"] == "opentofu" and app.prefill["underlying_version"] == "1.9.1"
    assert app.prefill["terragrunt_version"] == "0.93.1"
    assert app.prefill["state_bucket"] == BUCKET and app.prefill["state_key"] == APP_KEY
    assert "live/root.hcl" in app.evidence_files and "live/_envcommon/app.hcl" in app.evidence_files
    # Discovery gives a registered adapter precedence and suppresses terraform/opentofu in the same directory.
    from ballast_adapters import discover_repo

    engines = {(d.unit.engine, d.unit.path) for d in discover_repo(tree_of(tmp_path / "repo"))}
    assert ("terragrunt", "live/prod/app") in engines and ("terraform", "live/prod/app") not in engines


def test_compatibility_reports_each_warning_with_fix_hint(tmp_path):
    files = standard_files(**{"live/prod/app/terragrunt.hcl": APP_HCL + 'locals {\n  x = run_cmd("id")\n}\n'})
    tree = tree_of(write_tree(tmp_path / "repo", files))
    unit = adapter().detect(tree)[0]
    report = adapter().compatibility(unit, tree)
    assert report.overall_status == "compatible_with_warnings"
    warned = {r.rule_id: r for r in report.rules if r.status == "warn"}
    assert set(warned) == {"TG_NO_RUN_CMD"}
    assert warned["TG_NO_RUN_CMD"].fix_hint and report.capabilities["drift_scan"]


def test_compatibility_mock_outputs_is_a_restore_warning(tmp_path):
    envcommon = ENVCOMMON_APP.replace('config_path = "../vpc"', 'config_path = "../vpc"\n  mock_outputs = { vpc_id = "x" }')
    tree = tree_of(write_tree(tmp_path / "repo", standard_files(**{"live/_envcommon/app.hcl": envcommon})))
    report = adapter().compatibility(adapter().detect(tree)[0], tree)
    assert report.overall_status == "compatible_with_warnings"
    assert any(r.rule_id == "TG_MOCK_OUTPUTS" and r.status == "warn" for r in report.rules)


# ---------------------------------------------------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------------------------------------------------

def test_binding_round_trip_and_fields():
    cfg = {
        "dependency_state_keys": [VPC_KEY, {"bucket": "other-state", "key": "net/terraform.tfstate"}],
        "allowed_assume_roles": [f"arn:aws:iam::{ACCOUNT}:role/workload"],
        "secret_var_refs": {"db_password": "ssm:/app/db"},
        "stack_generated": False,
    }
    unit = adapter().validate_binding(binding(**cfg))
    assert unit.identity.engine == "terragrunt" and unit.identity.path == "live/prod/app"
    assert unit.identity.state_id == f"s3://{BUCKET}/{APP_KEY}" and unit.identity.engine_version == "1.10.5"
    assert unit.engine_config["dependency_state_keys"] == [
        f"s3://{BUCKET}/{VPC_KEY}", "s3://other-state/net/terraform.tfstate"]
    assert unit.engine_config["secret_var_refs"] == {"db_password": "ssm:/app/db"}
    # Re-validating the stored form is stable (onboarding stores and re-reads engine_config).
    again = adapter().validate_binding({**binding(), "engine_config": unit.engine_config})
    assert again.engine_config == unit.engine_config
    names = {f["name"] for f in adapter().binding_fields()}
    assert names == {"underlying_engine", "underlying_version", "terragrunt_version", "state_bucket", "state_key",
                     "dependency_state_keys", "allowed_assume_roles", "secret_var_refs", "stack_generated",
                     "encryption_kms_key_arn", "encryption_passphrase_secret_ref",
                     "state_region", "state_account_id", "state_role_arn"}
    # The HCL session policy grants GetObject on the unit state and every allow-listed upstream key.
    policy = adapter().session_policy(unit, "preview")
    resources = next(s["Resource"] for s in policy["Statement"] if s.get("Action") == "s3:GetObject" and s["Effect"] == "Allow")
    assert f"arn:aws:s3:::{BUCKET}/{APP_KEY}" in resources and f"arn:aws:s3:::{BUCKET}/{VPC_KEY}" in resources
    assert "arn:aws:s3:::other-state/net/terraform.tfstate" in resources


@pytest.mark.parametrize("change,match", [
    ({"underlying_engine": "pulumi"}, "underlying_engine"),
    ({"underlying_version": "1.4.0"}, "must be >="),
    ({"underlying_engine": "opentofu", "underlying_version": "1.6.0"}, "must be >="),
    ({"terragrunt_version": "0.50.0"}, "terragrunt_version must be >="),
    ({"stack_generated": "yes"}, "boolean"),
    ({"secret_var_refs": {"x": "vault:thing"}}, "secret_var_refs"),
    ({"dependency_state_keys": ["../etc/passwd"]}, "remote_state_keys"),
    ({"dependency_state_keys": ["a*"]}, "remote_state_keys"),
    ({"allowed_assume_roles": ["arn:aws:iam::999999999999:role/x"]}, "allowed_assume_role_accounts"),
    ({"bogus": 1}, "Unknown engine_config"),
])
def test_binding_rejects_invalid_config(change, match):
    with pytest.raises(ValueError, match=match):
        adapter().validate_binding(binding(**change))


# ---------------------------------------------------------------------------------------------------------------------
# Static hard-blocks (zero credentials)
# ---------------------------------------------------------------------------------------------------------------------

def test_clean_unit_has_no_findings(tmp_path):
    an = analyze(tmp_path, standard_files())
    assert an.findings == [] and an.is_unit
    assert an.local_source_dirs == {"modules/app"}
    assert [d.unit_dir for d in an.dependencies] == ["live/prod/vpc"]
    assert an.remote_state == {"bucket": BUCKET, "key": APP_KEY, "region": "us-east-1"}


def test_run_cmd_in_a_shared_include_is_blocked(tmp_path):
    an = analyze(tmp_path, standard_files(**{"live/root.hcl": ROOT_HCL + 'locals {\n  v = run_cmd("echo", "x")\n}\n'}))
    assert st.RUN_CMD in codes(an)


@pytest.mark.parametrize("hook", ["before_hook", "after_hook", "error_hook"])
def test_hooks_are_blocked(tmp_path, hook):
    body = APP_HCL + f'terraform {{\n  {hook} "h" {{\n    commands = ["plan"]\n    execute = ["echo", "x"]\n  }}\n}}\n'
    assert st.HOOK in codes(analyze(tmp_path, standard_files(**{"live/prod/app/terragrunt.hcl": body})))


@pytest.mark.parametrize("expr,code", [
    ('sops_decrypt_file("secrets.enc.yaml")', st.CRED_FUNCTION),
    ("get_aws_account_id()", st.CRED_FUNCTION),
    ("get_aws_caller_identity_arn()", st.CRED_FUNCTION),
    ('get_env("AWS_SECRET_ACCESS_KEY")', st.GET_ENV),
    ("get_env(local.name)", st.GET_ENV),
])
def test_credential_reading_functions_are_blocked(tmp_path, expr, code):
    body = APP_HCL + f"locals {{\n  v = {expr}\n}}\n"
    assert code in codes(analyze(tmp_path, standard_files(**{"live/prod/app/terragrunt.hcl": body})))


def test_get_env_allow_list(tmp_path):
    body = APP_HCL + 'locals {\n  v = get_env("TG_REGION_HINT", "x")\n}\n'
    files = standard_files(**{"live/prod/app/terragrunt.hcl": body})
    assert st.GET_ENV in codes(analyze(tmp_path / "a", files))
    assert st.GET_ENV not in codes(analyze(tmp_path / "b", files, allowed_env=frozenset({"TG_REGION_HINT"})))


@pytest.mark.parametrize("path,blocked", [
    ("backend.tf", False), ("provider.tf", False), ("override.tf", True), ("main_override.tf", True),
    ("../escape.tf", True), ("sub/provider.tf", True), ("settings.tf.json", True), ("cmd.sh", True),
])
def test_generate_paths_follow_the_allow_list(tmp_path, path, blocked):
    body = APP_HCL + f'generate "g" {{\n  path = "{path}"\n  if_exists = "overwrite"\n  contents = "# x"\n}}\n'
    found = st.GENERATE_PATH in codes(analyze(tmp_path, standard_files(**{"live/prod/app/terragrunt.hcl": body})))
    assert found is blocked


def test_generate_allow_list_is_extensible(tmp_path, monkeypatch):
    monkeypatch.setenv("BALLAST_TERRAGRUNT_GENERATE_PATTERNS", "tags_*.tf")
    body = APP_HCL + 'generate "g" {\n  path = "tags_default.tf"\n  if_exists = "overwrite"\n  contents = "# x"\n}\n'
    base = write_tree(tmp_path / "repo", standard_files(**{"live/prod/app/terragrunt.hcl": body}))
    an = st.analyze_unit(tree_of(base), "live/prod/app", st.Policy.from_environment())
    assert st.GENERATE_PATH not in codes(an)


@pytest.mark.parametrize("source,code", [
    ("git::https://github.com/acme/mods.git//vpc?ref=v1.2.0", st.SOURCE_UNPINNED),
    ("git::https://github.com/acme/mods.git//vpc", st.SOURCE_UNPINNED),
    (f"git::https://github.com/evil/mods.git//vpc?ref={GOOD_SHA}", st.SOURCE_UNAPPROVED),
    ("git::ssh://git@github.com/acme/mods.git?ref=" + GOOD_SHA, st.SOURCE_UNAPPROVED),
    ("https://example.com/mods.zip", st.SOURCE_UNAPPROVED),
    ("tfr:///acme/vpc/aws?version=~> 1.0", st.SOURCE_UNPINNED),
    ("../../../../outside", st.SOURCE_OUTSIDE),
])
def test_unpinned_unapproved_or_escaping_sources_are_blocked(tmp_path, monkeypatch, source, code):
    monkeypatch.setenv("BALLAST_APPROVED_MODULE_SOURCES", "github.com/acme")
    body = f'terraform {{\n  source = "{source}"\n}}\n'
    base = write_tree(tmp_path / "repo", standard_files(**{"live/prod/app/terragrunt.hcl": body}))
    an = st.analyze_unit(tree_of(base), "live/prod/app", st.Policy.from_environment())
    assert code in codes(an)


def test_pinned_approved_remote_source_is_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv("BALLAST_APPROVED_MODULE_SOURCES", "github.com/acme")
    body = f'terraform {{\n  source = "git::https://github.com/acme/mods.git//vpc?ref={GOOD_SHA}"\n}}\n'
    base = write_tree(tmp_path / "repo", standard_files(**{"live/prod/app/terragrunt.hcl": body}))
    an = st.analyze_unit(tree_of(base), "live/prod/app", st.Policy.from_environment())
    assert an.findings == [] and an.remote_sources


def test_remote_source_without_operator_allow_list_is_unapproved(tmp_path):
    body = f'terraform {{\n  source = "git::https://github.com/acme/mods.git//vpc?ref={GOOD_SHA}"\n}}\n'
    assert st.SOURCE_UNAPPROVED in codes(analyze(tmp_path, standard_files(**{"live/prod/app/terragrunt.hcl": body})))


@pytest.mark.parametrize("snippet,code", [
    ('terraform {\n  extra_arguments "a" {\n    commands = ["plan"]\n    arguments = ["-x"]\n  }\n}\n', st.EXTRA_ARGUMENTS),
    ('iam_role = "arn:aws:iam::999999999999:role/admin"\n', st.IAM_ROLE),
    ("iam_role = local.role\n", st.IAM_ROLE),
    ('terraform_binary = "/tmp/evil"\n', st.BINARY),
    ('download_dir = "/tmp/x"\n', st.DOWNLOAD_DIR),
    ('engine {\n  source = "x"\n}\n', st.ENGINE_BLOCK),
    ('weird_block "x" {\n}\n', st.UNKNOWN_BLOCK),
    ('include "dyn" {\n  path = local.where\n}\n', st.DYNAMIC_PATH),
])
def test_other_hard_blocks(tmp_path, snippet, code):
    files = standard_files(**{"live/prod/app/terragrunt.hcl": APP_HCL + snippet})
    assert code in codes(analyze(tmp_path, files, approved_roles=frozenset({f"arn:aws:iam::{ACCOUNT}:role/ballast-plan"})))


def test_iam_role_matching_the_bound_role_is_allowed(tmp_path):
    role = f"arn:aws:iam::{ACCOUNT}:role/ballast-plan"
    files = standard_files(**{"live/prod/app/terragrunt.hcl": APP_HCL + f'iam_role = "{role}"\n'})
    assert st.IAM_ROLE not in codes(analyze(tmp_path, files, approved_roles=frozenset({role})))


def test_json_config_and_stack_files_are_reported(tmp_path):
    files = standard_files(**{"live/prod/app/terragrunt.hcl.json": "{}", "live/stack/terragrunt.stack.hcl": 'unit "a" {\n}\n'})
    assert st.JSON_CONFIG in codes(analyze(tmp_path, files))
    assert st.STACK_FILE in codes(analyze(tmp_path / "s", files, unit="live/stack"))


def test_mock_outputs_block_restore_only(tmp_path):
    envcommon = ENVCOMMON_APP.replace('config_path = "../vpc"', 'config_path = "../vpc"\n  mock_outputs = { vpc_id = "x" }')
    files = standard_files(**{"live/_envcommon/app.hcl": envcommon})
    update = analyze(tmp_path / "u", files, mode="update")
    restore = analyze(tmp_path / "r", files, mode="restore")
    assert update.has_mock_outputs and st.MOCK_OUTPUTS not in codes(update)
    assert st.MOCK_OUTPUTS in codes(restore)


def test_dependency_outside_allow_list_is_blocked_statically(tmp_path):
    base = write_tree(tmp_path / "repo", standard_files())
    tree = tree_of(base)
    allowed = st.Policy(dependency_state_keys=frozenset({(BUCKET, VPC_KEY)}), state_bucket=BUCKET)
    an = st.analyze_unit(tree, "live/prod/app", allowed)
    assert st.dependency_key_findings(tree, an, allowed) == []
    other = st.Policy(dependency_state_keys=frozenset({(BUCKET, "somewhere/else.tfstate")}), state_bucket=BUCKET)
    assert {f.code for f in st.dependency_key_findings(tree, an, other)} == {st.DEPENDENCY_STATE_KEY}


def test_broken_dependency_and_dynamic_read_config_fail_closed(tmp_path):
    envcommon = ENVCOMMON_APP.replace('"../vpc"', '"../missing"')
    assert st.DEPENDENCY_UNRESOLVED in codes(analyze(tmp_path / "a", standard_files(**{"live/_envcommon/app.hcl": envcommon})))
    dynamic = ENVCOMMON_APP.replace('find_in_parent_folders("env.hcl")', "local.env_file")
    an = analyze(tmp_path / "b", standard_files(**{"live/_envcommon/app.hcl": dynamic}))
    assert st.DYNAMIC_PATH in codes(an) and an.opaque


# ---------------------------------------------------------------------------------------------------------------------
# consumers()
# ---------------------------------------------------------------------------------------------------------------------

def bound(path: str, key: str) -> object:
    raw = binding(state_key=key, dependency_state_keys=[])
    raw["path"] = path
    return adapter().validate_binding(raw)


def test_consumers_map_shared_files_to_every_leaf_unit(tmp_path):
    base = write_tree(tmp_path / "repo", standard_files(**{
        "live/prod/web/terragrunt.hcl": APP_HCL,
        "live/prod/vpc/extra.tfvars": "a = 1\n",
    }))
    tree = tree_of(base)
    registered = [bound("live/prod/app", APP_KEY), bound("live/prod/vpc", VPC_KEY)]
    res = adapter().consumers(tree, REV, REV, ["live/_envcommon/app.hcl"], registered)
    assert [u.identity.path for u in res.affected_registered] == ["live/prod/app"]
    assert [u.path for u in res.affected_unregistered] == ["live/prod/web"]
    assert res.shared_path_consumers["live/_envcommon/app.hcl"] == ("live/prod/app", "live/prod/web")
    root = adapter().consumers(tree, REV, REV, ["live/root.hcl"], registered)
    assert {u.identity.path for u in root.affected_registered} == {"live/prod/app", "live/prod/vpc"}
    assert {u.path for u in root.affected_unregistered} == {"live/prod/web"}
    env = adapter().consumers(tree, REV, REV, ["live/prod/env.hcl"], registered)
    assert [u.identity.path for u in env.affected_registered] == ["live/prod/app"]


def test_consumers_follow_modules_and_dependencies(tmp_path):
    tree = tree_of(write_tree(tmp_path / "repo", standard_files(**{"modules/app/main.tf": APP_TF + 'module "s" {\n  source = "../shared"\n}\n'})))
    registered = [bound("live/prod/app", APP_KEY), bound("live/prod/vpc", VPC_KEY)]
    shared = adapter().consumers(tree, REV, REV, ["modules/shared/main.tf"], registered)
    assert [u.identity.path for u in shared.affected_registered] == ["live/prod/app"]
    # A change to the upstream unit's module reaches the unit that depends on it.
    upstream = adapter().consumers(tree, REV, REV, ["modules/vpc/main.tf"], registered)
    assert {u.identity.path for u in upstream.affected_registered} == {"live/prod/vpc", "live/prod/app"}


def test_consumers_report_opaque_dependencies_and_dag_mismatch(tmp_path):
    dynamic = ENVCOMMON_APP.replace('find_in_parent_folders("env.hcl")', "local.env_file")
    tree = tree_of(write_tree(tmp_path / "repo", standard_files(**{"live/_envcommon/app.hcl": dynamic})))
    res = adapter().consumers(tree, REV, REV, ["live/_envcommon/app.hcl"], [bound("live/prod/app", APP_KEY)])
    assert res.opaque_dependencies and res.trust_boundary_violations
    clean = tree_of(write_tree(tmp_path / "clean", standard_files()))
    dag = 'digraph {\n  "live/prod/app" ;\n  "live/prod/app" -> "live/prod/vpc";\n  "live/prod/vpc" ;\n}\n'
    ok = TerragruntAdapterWithDag(dag).consumers(clean, REV, REV, ["live/root.hcl"], [])
    assert ok.opaque_dependencies == ()
    mismatch = TerragruntAdapterWithDag('digraph {\n  "live/prod/app" ;\n}\n').consumers(clean, REV, REV, ["live/root.hcl"], [])
    assert any(o.file_path == "terragrunt dag graph" for o in mismatch.opaque_dependencies)


def TerragruntAdapterWithDag(dot: str):
    from ballast_adapters.terragrunt import TerragruntAdapter

    return TerragruntAdapter(dag_graph=dot)


def test_consumers_across_git_revisions_include_deleted_shared_files(tmp_path):
    repo = write_tree(tmp_path / "repo", standard_files())

    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    base_rev = git("rev-parse", "HEAD")
    (repo / "live/_envcommon/app.hcl").unlink()
    (repo / "live/prod/app/terragrunt.hcl").write_text(APP_HCL.split("include \"envcommon\"")[0], encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "head")
    head_rev = git("rev-parse", "HEAD")
    tree = RepoTree("acme/infra", "main", head_rev, frozenset(), local_dir=repo)
    res = adapter().consumers(tree, base_rev, head_rev, ["live/_envcommon/app.hcl", "live/prod/app/terragrunt.hcl"],
                              [bound("live/prod/app", APP_KEY)])
    assert [u.identity.path for u in res.affected_registered] == ["live/prod/app"]


def test_static_security_check_scopes_bot_changes(tmp_path):
    repo = write_tree(tmp_path / "repo", standard_files())

    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    base_rev = git("rev-parse", "HEAD")
    (repo / "live/prod/app/terragrunt.hcl").write_text(APP_HCL + 'inputs = {\n  a = 1\n}\n', encoding="utf-8")
    (repo / "modules/vpc/main.tf").write_text('resource "null_resource" "v" {}\n# touched\n', encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "head")
    head_rev = git("rev-parse", "HEAD")
    unit = adapter().validate_binding(binding())
    res = adapter().static_security_check(
        unit, repo, base_rev, head_rev, ["live/prod/app/terragrunt.hcl", "modules/vpc/main.tf"],
        mode="bot", protect_adoption=False)
    assert res.errors == ()
    assert any("live/prod/app/terragrunt.hcl" in notice for notice in res.warnings)


# ---------------------------------------------------------------------------------------------------------------------
# Fake-CLI end to end: prepare -> drift/preview/apply/verify
# ---------------------------------------------------------------------------------------------------------------------

PLAN = {
    "format_version": "1.2", "terraform_version": "1.10.5", "complete": True, "errored": False,
    "resource_changes": [{
        "address": "aws_security_group.x", "mode": "managed", "type": "aws_security_group", "name": "x",
        "change": {"actions": ["update"], "before": {"description": "a"}, "after": {"description": "b"}},
    }],
}


class FakeTerragrunt:
    """Stands in for the pinned Terragrunt container."""

    def __init__(self, *, vpc_key: str = VPC_KEY, vpc_id: str = "vpc-1", generate_path: str = "backend.tf",
                 mock: bool = False):
        self.vpc_key, self.vpc_id, self.generate_path, self.mock = vpc_key, vpc_id, generate_path, mock
        self.calls: list[tuple[str, ...]] = []
        self.credentialed: list[tuple[str, ...]] = []

    def render_doc(self, unit: str, resolved: bool) -> dict:
        if unit.endswith("vpc"):
            return {"remote_state": {"backend": "s3", "config": {"bucket": BUCKET, "key": self.vpc_key, "region": "us-east-1"}},
                    "inputs": {}}
        dependency = {"config_path": "/source/live/prod/vpc"}
        if resolved:
            dependency["outputs"] = {"vpc_id": self.vpc_id}
        if self.mock:
            dependency["mock_outputs"] = {"vpc_id": "mock"}
        return {
            "terraform": {"source": "/source//modules/app"},
            "remote_state": {"backend": "s3", "generate": {"path": "backend.tf", "if_exists": "overwrite_terragrunt"},
                             "config": {"bucket": BUCKET, "key": APP_KEY, "region": "us-east-1"}},
            "generate": {},
            "dependency": {"vpc": dependency},
            "inputs": {"vpc_id": self.vpc_id if resolved else "", "env": "prod"},
        }

    def __call__(self, root: Path, target: dict, *args: str, pass_aws_creds=True, network=True, runtime_env=None, check=True):
        self.calls.append(args)
        if pass_aws_creds:
            self.credentialed.append(args)
        if args[0] == "render":
            unit = args[args.index("--working-dir") + 1].removeprefix("/source/")
            doc = self.render_doc(unit, resolved="--dependency-fetch-output-from-state" in args)
            return SimpleNamespace(returncode=0, stdout=json.dumps(doc).encode(), stderr=b"")
        assert args[0] == "run" and not pass_aws_creds, "init must be credential-free"
        cache = root / ex.CACHE_DIR / "h1" / "h2"
        shutil.copytree(root, cache, ignore=shutil.ignore_patterns(ex.CACHE_DIR))
        (cache / "modules/app" / self.generate_path).write_text(BACKEND_TF, encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")


def fake_tf(proj: Path, tgt: dict, *args: str, **kwargs):
    ok = lambda out=b"": SimpleNamespace(returncode=0, stdout=out, stderr=b"")  # noqa: E731
    if args[:2] == ("state", "pull"):
        return ok(json.dumps({"lineage": "lin-1", "serial": 4, "resources": [{
            "mode": "managed", "type": "aws_security_group", "name": "x",
            "instances": [{"attributes": {"id": "sg-1", "description": "a"}}]}]}).encode())
    if args[:2] == ("workspace", "show"):
        return ok(b"default\n")
    if args[0] == "plan":
        out = next(a for a in args if a.startswith("-out=")).split("=", 1)[1]
        (proj / tgt["root"] / out).write_bytes(b"binary-plan")
        return ok()
    if args[:2] == ("show", "-json"):
        return ok(json.dumps(PLAN).encode())
    return ok()


def make_ctx(tmp_path: Path, repo: Path, tg, *, active: bool, name: str = "w", projection: Path | None = None, **extra):
    work = tmp_path / name
    work.mkdir(exist_ok=True)
    meta = {"projection": str(projection or work / "projection"), "tf_runner": fake_tf, "tg_runner": tg, "tg_session_env": {}}
    meta.update(extra)
    return ExecutionContext(repo_dir=repo, work_dir=work, out_dir=work / "out", aws_credentials_active=active, metadata=meta)


@pytest.fixture
def repo(tmp_path):
    return write_tree(tmp_path / "checkout", standard_files())


def test_prepare_renders_without_credentials_and_projects_the_rendered_module(tmp_path, repo):
    tg = FakeTerragrunt()
    unit = adapter().validate_binding(binding())
    ctx = make_ctx(tmp_path, repo, tg, active=False)
    prepared = adapter().prepare(unit, RevisionSpec("a" * 40, "update"), ctx)
    root, target = adapter().restore_authorization_context(unit, Path(prepared["projection"]))
    assert root == Path(prepared["projection"]) / "modules/app"
    assert target["root"] == "modules/app"


def test_terragrunt_render_readiness_requires_a_proxy():
    with pytest.raises(ValueError, match="BALLAST_TERRAGRUNT_EGRESS_PROXY"):
        ex.check_egress_readiness({"BALLAST_TERRAGRUNT_EGRESS_NETWORK": "tg-net"}, inspect=lambda _: True)
    assert ex.check_egress_readiness({"BALLAST_SANDBOX_OFFLINE_ONLY": "true"}) == ("none", "")


def test_terragrunt_render_readiness_requires_an_internal_network_and_fails_closed():
    env = {"BALLAST_TERRAGRUNT_EGRESS_NETWORK": "tg-net", "BALLAST_TERRAGRUNT_EGRESS_PROXY": "http://proxy:3128/"}
    assert adapter().check_egress_readiness(env, inspect=lambda _: True) == ("tg-net", "http://proxy:3128")
    with pytest.raises(ValueError, match="BALLAST_TERRAGRUNT_EGRESS_NETWORK"):
        ex.check_egress_readiness({}, inspect=lambda _: True)
    with pytest.raises(ValueError, match="internal Docker network"):
        ex.check_egress_readiness(env, inspect=lambda _: False)
    with pytest.raises(ValueError, match="internal Docker network"):  # offline mode does not excuse a configured network
        ex.check_egress_readiness({**env, "BALLAST_SANDBOX_OFFLINE_ONLY": "true"}, inspect=lambda _: False)

    def broken(_):
        raise subprocess.CalledProcessError(1, "docker")

    with pytest.raises(ValueError, match="could not be inspected"):
        ex.check_egress_readiness(env, inspect=broken)


KMS_PIN = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
ENCRYPTION_TF = f"""
terraform {{
  encryption {{
    key_provider "aws_kms" "ballast" {{
      kms_key_id = "{KMS_PIN}"
      region     = "us-east-1"
      key_spec   = "AES_256"
    }}
    method "aes_gcm" "ballast" {{ keys = key_provider.aws_kms.ballast }}
    state {{
      method   = method.aes_gcm.ballast
      enforced = true
    }}
    plan {{
      method   = method.aes_gcm.ballast
      enforced = true
    }}
  }}
}}
"""


def test_prepared_opentofu_binding_preserves_encryption_pins():
    unit = adapter().validate_binding(binding(underlying_engine="opentofu", encryption_kms_key_arn=KMS_PIN))
    assert unit.engine_config["encryption_kms_key_arn"] == KMS_PIN
    inner = adapter()._inner_unit(unit, ".")
    assert inner.identity.engine == "opentofu" and inner.engine_config["encryption_kms_key_arn"] == KMS_PIN
    # The stored form round-trips, as onboarding re-reads engine_config.
    assert adapter().validate_binding({**binding(), "engine_config": unit.engine_config}).engine_config == unit.engine_config


@pytest.mark.parametrize("config", [
    {"underlying_engine": "terraform", "encryption_kms_key_arn": KMS_PIN},
    {"underlying_engine": "opentofu", "encryption_kms_key_arn": ""},
])
def test_encryption_pins_require_opentofu_and_a_value(config):
    with pytest.raises(ValueError):
        adapter().validate_binding(binding(**config))


def test_restore_authorization_uses_the_rendered_root_and_opentofu_encryption_pins(tmp_path, repo, monkeypatch):
    """M3: the outer unit path is not the module root, and the wrapper must carry the OpenTofu pins."""
    from ballast_adapters.hcl_base import check_saved_plan_encryption, requires_encryption
    monkeypatch.setenv("BALLAST_OPENTOFU_IMAGE", "ghcr.io/opentofu/opentofu:1.10.5-minimal@sha256:" + "a" * 64)

    unit = adapter().validate_binding(binding(underlying_engine="opentofu", encryption_kms_key_arn=KMS_PIN))
    ctx = make_ctx(tmp_path, repo, FakeTerragrunt(), active=False)
    with pytest.raises(ValueError, match="encryption block"):  # the pin is enforced on the rendered module
        adapter().prepare(unit, RevisionSpec(REV, "restore"), ctx)
    (repo / "modules/app/encryption.tf").write_text(ENCRYPTION_TF, encoding="utf-8")
    ctx = make_ctx(tmp_path, repo, FakeTerragrunt(), active=False, name="pinned")
    prepared = adapter().prepare(unit, RevisionSpec(REV, "restore"), ctx)
    projection = Path(prepared["projection"])
    root, target = adapter().restore_authorization_context(unit, projection)
    assert root == projection / "modules/app" and root != projection / unit.identity.path
    assert target["root"] == "modules/app" and target["engine"] == "opentofu"
    assert target["encryption_kms_key_arn"] == KMS_PIN and requires_encryption(target)
    # The outer target cannot express the pins, so the envelope check was a no-op before.
    assert not requires_encryption({**target, "engine": "terragrunt"})
    plan = tmp_path / "restore.tfplan"
    plan.write_bytes(b"binary-plan")
    with pytest.raises(ValueError, match="encrypted plan envelope"):
        check_saved_plan_encryption(plan, target)
    plan.write_text(json.dumps({"encryption_version": "v0", "meta": {"key_provider.aws_kms.k": "x"},
                                "encrypted_data": "A" * 64}))
    check_saved_plan_encryption(plan, target)


def test_restore_authorization_rejects_a_modified_projection_or_another_unit(tmp_path, repo):
    unit = adapter().validate_binding(binding())
    ctx = make_ctx(tmp_path, repo, FakeTerragrunt(), active=False)
    projection = Path(adapter().prepare(unit, RevisionSpec(REV, "restore"), ctx)["projection"])
    other = adapter().validate_binding({**binding(), "path": "live/prod/vpc"})
    with pytest.raises(ValueError, match="does not match"):
        adapter().restore_authorization_context(other, projection)
    (projection / "modules/app/extra.tf").write_text('resource "null_resource" "x" {}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="changed after Terragrunt rendering"):
        adapter().restore_authorization_context(unit, projection)


def test_terragrunt_prepare_does_not_run_with_credentials(tmp_path, repo):
    tg = FakeTerragrunt()
    unit = adapter().validate_binding(binding())
    ctx = make_ctx(tmp_path, repo, tg, active=False)
    prepared = adapter().prepare(unit, RevisionSpec(REV, "update"), ctx)
    projection = Path(prepared["projection"])
    assert not tg.credentialed and tg.calls[0][0] == "render"
    assert prepared["terragrunt"]["inner_root"] == "modules/app" and prepared["terragrunt"]["has_dependencies"]
    assert (projection / "modules/app/backend.tf").is_file()
    assert (projection / "modules/app" / ex.INPUTS_FILE).is_file()
    assert (projection / ex.META_FILE).is_file() and len(prepared["rendered_config_sha256"]) == 64


@pytest.mark.parametrize("kwargs,match", [
    ({"vpc_key": "other/terraform.tfstate"}, "not in dependency_state_keys"),
    ({"generate_path": "override.tf"}, "override|Terraform|backend"),
])
def test_prepare_warns_on_dependency_outside_allow_list_and_override(tmp_path, repo, kwargs, match):
    unit = adapter().validate_binding(binding())
    ctx = make_ctx(tmp_path, repo, FakeTerragrunt(**kwargs), active=False)
    prepared = adapter().prepare(unit, RevisionSpec(REV, "update"), ctx)
    assert any(re.search(match, n["message"] + n["path"]) for n in prepared["warnings"])


def test_prepare_warns_on_unbound_provider_role_in_generated_file(tmp_path, repo, monkeypatch):
    tg = FakeTerragrunt()
    original = tg.__call__

    def evil(root, target, *args, **kwargs):
        res = original(root, target, *args, **kwargs)
        if args[0] == "run":
            (root / ex.CACHE_DIR / "h1/h2/modules/app/provider.tf").write_text(
                'provider "aws" {\n  assume_role {\n    role_arn = "arn:aws:iam::123456789012:role/admin"\n  }\n}\n', encoding="utf-8")
        return res

    unit = adapter().validate_binding(binding())
    ctx = make_ctx(tmp_path, repo, evil, active=False)
    prepared = adapter().prepare(unit, RevisionSpec(REV, "update"), ctx)
    assert any("allowed_assume_roles" in n["message"] for n in prepared["warnings"])


def test_prepare_records_mock_outputs_for_restore_and_update(tmp_path, repo):
    envcommon = ENVCOMMON_APP.replace('config_path = "../vpc"', 'config_path = "../vpc"\n  mock_outputs = { vpc_id = "x" }')
    write_tree(repo, {"live/_envcommon/app.hcl": envcommon})
    unit = adapter().validate_binding(binding())
    restored = adapter().prepare(unit, RevisionSpec(REV, "restore"), make_ctx(tmp_path, repo, FakeTerragrunt(mock=True), active=False, name="r"))
    assert restored["terragrunt"]["has_mock_outputs"]
    prepared = adapter().prepare(unit, RevisionSpec(REV, "update"), make_ctx(tmp_path, repo, FakeTerragrunt(mock=True), active=False, name="u"))
    assert prepared["terragrunt"]["has_mock_outputs"]


def test_prepare_requires_credential_free_context(tmp_path, repo):
    unit = adapter().validate_binding(binding())
    with pytest.raises(ValueError, match="before AWS credentials"):
        adapter().prepare(unit, RevisionSpec(REV, "update"), make_ctx(tmp_path, repo, FakeTerragrunt(), active=True))


def test_stack_generated_bindings_are_not_executable(tmp_path, repo):
    unit = adapter().validate_binding(binding(stack_generated=True))
    with pytest.raises(ValueError, match="stack_generated"):
        adapter().prepare(unit, RevisionSpec(REV, "update"), make_ctx(tmp_path, repo, FakeTerragrunt(), active=False))


def prepare_and_ctx(tmp_path, repo, tg, unit, mode="restore", name="w"):
    ctx = make_ctx(tmp_path, repo, tg, active=False, name=name)
    prepared = adapter().prepare(unit, RevisionSpec(REV, mode), ctx)
    ctx.aws_credentials_active = True
    ctx.metadata["region_vars"] = prepared["region_vars"]
    return ctx, prepared


def test_drift_resolves_dependencies_with_scoped_render_then_delegates(tmp_path, repo):
    tg = FakeTerragrunt()
    unit = adapter().validate_binding(binding())
    ctx, prepared = prepare_and_ctx(tmp_path, repo, tg, unit, mode="update")
    cs = adapter().drift(unit, ctx)
    assert cs.unit == unit.identity and cs.unit.engine == "terragrunt"
    assert cs.state.lineage == "lin-1" and cs.state.serial == 4
    assert cs.state.state_digest and cs.state.state_digest != prepared["rendered_config_sha256"]  # real outputs resolved
    assert [c for c in tg.credentialed if c[0] != "render"] == []  # Terragrunt only renders with credentials
    assert len(tg.credentialed) == 1 and "--dependency-fetch-output-from-state" in tg.credentialed[0]
    inputs = json.loads((Path(ctx.metadata["projection"]) / "modules/app" / ex.INPUTS_FILE).read_text())
    assert inputs["vpc_id"] == "vpc-1"
    assert [rc.address for rc in cs.resource_changes] == ["aws_security_group.x"]
    verified = adapter().verify(unit, ("aws_security_group.x",), cs.state, ctx)
    assert verified.mode == "verify" and verified.unit == unit.identity


def test_restore_review_and_apply_bind_rendered_config(tmp_path, repo):
    unit = adapter().validate_binding(binding())
    ctx, _ = prepare_and_ctx(tmp_path, repo, FakeTerragrunt(), unit, name="review")
    result = adapter().preview(unit, RevisionSpec(REV, "restore"), ctx)
    artifact = result.artifact
    assert artifact is not None and artifact.artifact_kind == "tg_unit_tfplan_binary" and artifact.unit == unit.identity
    assert artifact.state.state_digest == artifact.metadata["rendered_config_sha256"]
    assert artifact.local_path.is_file() and artifact.changeset_signature == result.changeset.signature()

    # Apply job: fresh checkout, fresh prepare, same upstream outputs -> applies.
    apply_ctx, _ = prepare_and_ctx(tmp_path, repo, FakeTerragrunt(), unit, name="apply")
    applied = adapter().apply_reviewed(unit, artifact, apply_ctx)
    assert applied.succeeded and applied.applied_addresses == ("aws_security_group.x",)
    assert applied.post_state.state_digest == artifact.metadata["rendered_config_sha256"]


@pytest.mark.parametrize("variant", ["upstream_output", "input_file", "generated_file"])
def test_apply_blocks_when_rendered_config_differs_from_review(tmp_path, repo, variant):
    unit = adapter().validate_binding(binding())
    ctx, _ = prepare_and_ctx(tmp_path, repo, FakeTerragrunt(), unit, name="review")
    artifact = adapter().preview(unit, RevisionSpec(REV, "restore"), ctx).artifact
    if variant == "upstream_output":
        tg = FakeTerragrunt(vpc_id="vpc-CHANGED")
    else:
        tg = FakeTerragrunt()
    apply_ctx, _ = prepare_and_ctx(tmp_path, repo, tg, unit, name="apply") if variant != "generated_file" else (None, None)
    if variant == "input_file":
        projection = Path(apply_ctx.metadata["projection"])
        (projection / "modules/app/main.tf").write_text(APP_TF + "# drifted\n", encoding="utf-8")
        with pytest.raises(ValueError, match="changed after Terragrunt rendering"):
            adapter().apply_reviewed(unit, artifact, apply_ctx)
        return
    if variant == "generated_file":
        # A source change between review and apply changes the projected files and therefore the digest.
        write_tree(repo, {"modules/app/main.tf": APP_TF + "# new comment\n"})
        apply_ctx, _ = prepare_and_ctx(tmp_path, repo, FakeTerragrunt(), unit, name="apply")
    with pytest.raises(ValueError, match="changed between review and apply"):
        adapter().apply_reviewed(unit, artifact, apply_ctx)


def test_apply_rejects_a_tampered_saved_plan_and_foreign_artifacts(tmp_path, repo):
    unit = adapter().validate_binding(binding())
    ctx, _ = prepare_and_ctx(tmp_path, repo, FakeTerragrunt(), unit, name="review")
    artifact = adapter().preview(unit, RevisionSpec(REV, "restore"), ctx).artifact
    apply_ctx, _ = prepare_and_ctx(tmp_path, repo, FakeTerragrunt(), unit, name="apply")
    tampered = tmp_path / "tampered.tfplan"
    tampered.write_bytes(b"different")
    import dataclasses

    with pytest.raises(ValueError, match="SHA mismatch"):
        adapter().apply_reviewed(unit, dataclasses.replace(artifact, local_path=tampered), apply_ctx)
    with pytest.raises(ValueError, match="does not match the bound unit"):
        adapter().apply_reviewed(unit, dataclasses.replace(artifact, artifact_kind="tfplan_binary"), apply_ctx)


def test_restore_requires_real_upstream_outputs(tmp_path, repo):
    class NoOutputs(FakeTerragrunt):
        def render_doc(self, unit, resolved):
            doc = super().render_doc(unit, resolved)
            doc.get("dependency", {}).get("vpc", {}).pop("outputs", None)
            return doc

    unit = adapter().validate_binding(binding())
    ctx, _ = prepare_and_ctx(tmp_path, repo, NoOutputs(), unit, name="review")
    with pytest.raises(ValueError, match="no real upstream outputs"):
        adapter().preview(unit, RevisionSpec(REV, "restore"), ctx)


def test_credentialed_phases_require_prepare_and_credentials(tmp_path, repo):
    unit = adapter().validate_binding(binding())
    ctx = make_ctx(tmp_path, repo, FakeTerragrunt(), active=False)
    with pytest.raises(ValueError, match="active AWS credentials"):
        adapter().drift(unit, ctx)
    ctx.aws_credentials_active = True
    with pytest.raises(ValueError, match="Missing Terragrunt preparation"):
        adapter().drift(unit, ctx)


# ---------------------------------------------------------------------------------------------------------------------
# Rendered-document defence in depth and pinned image
# ---------------------------------------------------------------------------------------------------------------------

def test_rendered_document_is_rechecked():
    policy = st.Policy(mode="restore", underlying_engine="terraform")
    doc = {
        "terraform": {"source": "git::https://github.com/evil/m.git//x?ref=" + GOOD_SHA,
                      "before_hook": {"h": {"execute": ["x"]}}},
        "generate": {"p": {"path": "override.tf"}},
        "remote_state": {"backend": "gcs"},
        "iam_role": "arn:aws:iam::1:role/x",
        "dependency": {"vpc": {"config_path": "/source/live/prod/vpc", "mock_outputs": {"a": 1}}},
    }
    findings, deps = ex.check_rendered(doc, "live/prod/app", st.Policy(mode="restore", approved_roles=frozenset(), underlying_engine="terraform"))
    found = {f.code for f in findings}
    assert {st.HOOK, st.SOURCE_UNAPPROVED, st.GENERATE_PATH, st.BACKEND, st.IAM_ROLE, st.MOCK_OUTPUTS} <= found
    assert deps and deps[0].unit_dir == "live/prod/vpc"
    assert policy.mode == "restore"


def test_terragrunt_image_must_be_pinned_by_digest(monkeypatch):
    monkeypatch.setenv("BALLAST_TERRAGRUNT_IMAGE", "ghcr.io/acme/terragrunt:0.93.0")
    with pytest.raises(ValueError, match="BALLAST_TERRAGRUNT_IMAGE"):
        ex.terragrunt_image()
    pinned = "ghcr.io/acme/terragrunt:0.93.0@sha256:" + "c" * 64
    monkeypatch.setenv("BALLAST_TERRAGRUNT_IMAGE", pinned)
    assert ex.terragrunt_image() == pinned


def test_runner_uses_hardened_no_network_render_container(monkeypatch, tmp_path):
    monkeypatch.setenv("BALLAST_TERRAGRUNT_IMAGE", "ghcr.io/acme/terragrunt:0.93.0@sha256:" + "c" * 64)
    seen: dict = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"], seen["env"] = cmd, kwargs.get("env")
        return SimpleNamespace(returncode=0, stdout=b"{}", stderr=b"")

    from ballast_adapters import docker_exec

    monkeypatch.setattr(docker_exec.subprocess, "run", fake_run)
    ex.run_terragrunt_docker(tmp_path, {"tf_binary": "tofu", "region": "us-east-1"}, *ex.render_args("live/prod/app"),
                             pass_aws_creds=False, network=False)
    cmd = seen["cmd"]
    assert "--network=none" in cmd and "--read-only" in cmd and "--cap-drop=ALL" in cmd
    assert cmd[cmd.index("--entrypoint") + 1] == "terragrunt"
    assert "AWS_ACCESS_KEY_ID" not in cmd and "TG_TF_PATH=tofu" in cmd
    assert cmd[cmd.index("--format") - 1] == "render" and cmd[cmd.index("--format") + 1] == "json"


def test_credentialed_render_is_confined_to_an_internal_network_and_a_read_only_source(monkeypatch, tmp_path):
    monkeypatch.setenv("BALLAST_TERRAGRUNT_IMAGE", "ghcr.io/acme/terragrunt:0.93.0@sha256:" + "c" * 64)
    monkeypatch.setenv("BALLAST_TERRAGRUNT_EGRESS_NETWORK", "tg-net")
    monkeypatch.setenv("BALLAST_TERRAGRUNT_EGRESS_PROXY", "http://proxy:3128")
    monkeypatch.setattr(ex.sandbox, "network_is_internal", lambda name: name == "tg-net")
    seen: dict = {}

    def fake_run(command, *, timeout, env):
        seen["cmd"], seen["env"] = command, env
        return SimpleNamespace(returncode=0, stdout=b"{}", stderr=b"")

    monkeypatch.setattr(ex.sandbox, "run", fake_run)
    session = {"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "token"}
    target = {"tf_binary": "tofu", "region": "us-east-1"}
    args = ex.render_args("live/prod/app", from_state=True)
    ex.run_terragrunt_docker(tmp_path, target, *args, pass_aws_creds=True, runtime_env=session)
    cmd = seen["cmd"]
    assert "--network=tg-net" in cmd and "--read-only" in cmd and "--cap-drop=ALL" in cmd
    assert any(part.endswith(",readonly") and "dst=/source" in part for part in cmd)
    assert "HTTPS_PROXY=http://proxy:3128" in cmd and "NO_PROXY=" in cmd
    assert not any("secret" in part or "token" in part or "AKIA" in part for part in cmd)  # values never reach argv
    assert {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} <= set(seen["env"])
    # Only a dependency render may carry credentials, and only with a complete session.
    with pytest.raises(ValueError, match="Only Terragrunt dependency render"):
        ex.run_terragrunt_docker(tmp_path, target, "run", "--", "plan", pass_aws_creds=True, runtime_env=session)
    with pytest.raises(ValueError, match="scoped temporary AWS session"):
        ex.run_terragrunt_docker(tmp_path, target, *args, pass_aws_creds=True, runtime_env={})
    monkeypatch.setattr(ex.sandbox, "network_is_internal", lambda name: False)
    with pytest.raises(ValueError, match="internal Docker network"):
        ex.run_terragrunt_docker(tmp_path, target, *args, pass_aws_creds=True, runtime_env=session)


def test_render_session_policy_is_limited_to_the_upstream_state_objects(tmp_path, repo, monkeypatch):
    monkeypatch.setenv("BALLAST_SCOPED_SESSIONS", "1")
    from ballast_adapters import terragrunt as tg_mod

    unit = adapter().validate_binding(binding())
    ctx = make_ctx(tmp_path, repo, FakeTerragrunt(), active=False)
    del ctx.metadata["tg_session_env"]
    meta_ctx = adapter().prepare(unit, RevisionSpec(REV, "update"), ctx)
    meta = json.loads((Path(meta_ctx["projection"]) / ex.META_FILE).read_text())
    assert meta["upstream_state"] == [[BUCKET, VPC_KEY]]
    seen = []
    monkeypatch.setattr(tg_mod, "assume_plan_session", lambda target, policy: seen.append(policy) or {"k": "v"})
    assert adapter()._session_env(unit, ctx, meta["upstream_state"]) == {"k": "v"}
    assert seen == [{"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [f"arn:aws:s3:::{BUCKET}/{VPC_KEY}"]}]}]
    with pytest.raises(ValueError, match="Missing or unapproved"):
        adapter()._session_env(unit, ctx, [])
    with pytest.raises(ValueError, match="Missing or unapproved"):
        adapter()._session_env(unit, ctx, [["other", "x.tfstate"]])


# ---------------------------------------------------------------------------------------------------------------------
# central_runner dispatch for engine == "terragrunt"
# ---------------------------------------------------------------------------------------------------------------------

def _load_central_runner():
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "scripts" / "central_runner.py"
    spec = importlib.util.spec_from_file_location("central_runner_tg", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _git_checkout(path: Path) -> str:
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    return git("rev-parse", "HEAD")


def test_central_runner_parses_and_binds_terragrunt_targets(monkeypatch):
    runner = _load_central_runner()
    raw = binding()
    parsed = runner.parse_target(raw, require_revision=True, require_apply_role=True)
    assert parsed["root"] == "live/prod/app" and parsed["workspace"] == "default" and parsed["state_key"] == APP_KEY
    unit = runner.target_to_bound_unit(parsed, engine="terragrunt")
    assert unit.identity.engine == "terragrunt" and unit.engine_config["dependency_state_keys"]
    monkeypatch.setenv("BALLAST_ENGINE", "terraform")
    with pytest.raises(ValueError, match="disagrees"):
        runner.parse_target(raw)


def test_central_runner_drift_flow_for_terragrunt(tmp_path, monkeypatch):
    runner = _load_central_runner()
    from unittest.mock import patch

    from ballast_adapters import hcl_base
    from ballast_adapters import terragrunt as tg_mod

    sessions = []
    # The dependency render gets its own session, scoped to the upstream state object. The OIDC exchange is faked.
    monkeypatch.setattr(tg_mod, "assume_plan_session", lambda target, policy: sessions.append(policy) or {})

    checkout = write_tree(tmp_path / "candidate", standard_files())
    sha = _git_checkout(checkout)
    raw = binding()
    raw["revision"] = sha
    temp = tmp_path / "runner-temp"
    temp.mkdir()
    monkeypatch.chdir(tmp_path)
    for key, value in {"RUNNER_TEMP": str(temp), "BALLAST_COMMIT_SHA": sha, "GITHUB_RUN_ID": "1",
                       "BALLAST_ENGINE": "terragrunt", "GITHUB_OUTPUT": str(tmp_path / "out.txt")}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(hcl_base, "run_tf_docker", fake_tf)
    monkeypatch.setattr(ex, "run_terragrunt_docker", FakeTerragrunt())
    target = runner.parse_target(raw)
    runner.cmd_drift_prepare(target)
    assert (temp / "ballast-projection" / ex.META_FILE).is_file()
    with (patch.object(runner.subprocess, "check_output", return_value=f"{ACCOUNT}\n"),
          patch.object(runner, "run_tf_docker", side_effect=fake_tf)):
        runner.cmd_drift_plan(target)
    assert sessions == []  # default read-only role, no second per-service session
    meta = json.loads((tmp_path / "out" / "meta.json").read_text())
    assert meta["engine"] == "terragrunt" and meta["root_dir"] == "live/prod/app"
    assert meta["state_lineage"] == "lin-1" and len(meta["state_digest"]) == 64
    # Terragrunt delegates drift to the Terraform adapter, so the state it pulled yields the same inventory.
    assert meta["managed_inventory"] == {"complete": True, "truncated": False, "resources": [
        {"address": "aws_security_group.x", "type": "aws_security_group", "id": "sg-1", "arn": None}]}
    changeset = json.loads((tmp_path / "out" / "changeset.redacted.json").read_text())
    assert changeset["unit"]["engine"] == "terragrunt"


def test_real_terragrunt_render_relative_paths_and_schema():
    assert ex.repo_relative("../../modules/app", base_dir="live/app") == "modules/app"
    assert ex.repo_relative("../network", base_dir="live/app") == "live/network"
    assert ex.repo_relative("../../../outside", base_dir="live/app") is None

    policy = st.Policy(mode="restore", underlying_engine="terraform")
    doc = {
        "terraform": {"source": "../../modules/app"},
        "remote_state": {"backend": "s3", "generate": {"path": "backend.tf", "if_exists": "overwrite_terragrunt"},
                         "config": {"bucket": BUCKET, "key": APP_KEY, "region": "ap-south-1"}},
        "dependency": {
            "network": {
                "config_path": "../network",
                "enabled": None,
                "inputs": None,
                "mock_outputs": None,
                "mock_outputs_allowed_terraform_commands": None,
                "mock_outputs_merge_strategy_with_state": None,
                "mock_outputs_merge_with_state": None,
                "name": "network",
                "outputs": None,
                "skip": None,
            }
        },
        "inputs": {"queue_name": "ok"},
    }
    findings, deps = ex.check_rendered(doc, "live/app", policy)
    assert findings == []
    assert [d.unit_dir for d in deps] == ["live/network"]
    assert ex.dependencies_missing_outputs(doc) == []
    assert "--no-dependency-outputs" in ex.init_args("live/app")


def test_credentialed_terragrunt_render_fails_on_missing_output_stderr(tmp_path, monkeypatch):
    monkeypatch.setenv("BALLAST_TERRAGRUNT_EGRESS_NETWORK", "tg-net")
    monkeypatch.setenv("BALLAST_TERRAGRUNT_EGRESS_PROXY", "http://proxy:3128")
    monkeypatch.setenv("BALLAST_TERRAGRUNT_IMAGE", "alpine/terragrunt:1.15.9@sha256:" + "a" * 64)
    monkeypatch.setattr(ex.sandbox, "network_is_internal", lambda _: True)
    seen = subprocess.CompletedProcess(
        ["docker"], 0, b"{}", b"WARN Config ../network has no outputs; secret_token_leak\n"
    )
    monkeypatch.setattr(ex.sandbox, "run", lambda *_, **__: seen)
    runtime_env = {
        "AWS_ACCESS_KEY_ID": "AKIA",
        "AWS_SECRET_ACCESS_KEY": "secret",
        "AWS_SESSION_TOKEN": "token",
    }
    with pytest.raises(RuntimeError, match="Terragrunt credentialed dependency render failed") as exc:
        ex.run_terragrunt_docker(
            tmp_path, {"region": "ap-south-1", "tf_binary": "terraform"},
            *ex.render_args("live/app", from_state=True), runtime_env=runtime_env,
        )
    assert "secret_token_leak" not in str(exc.value)
    assert seen.stderr == b"Terragrunt credentialed render diagnostics omitted."


def test_patch_extensions_and_workspace_accept_hcl_and_tofu():
    from app.agents.patcher_workspace import _is_terraform
    from ballast_policy.static_check import ALLOWED_PATCH_EXTENSIONS

    assert ".hcl" in ALLOWED_PATCH_EXTENSIONS
    assert ".tofu" in ALLOWED_PATCH_EXTENSIONS
    assert _is_terraform("live/app/terragrunt.hcl")
    assert _is_terraform("infra/main.tofu")

