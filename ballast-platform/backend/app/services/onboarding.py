"""Discover immutable GitHub trees, evaluate compatibility, and manage deployment target bindings."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any, Literal
from urllib.parse import quote

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

from ballast_adapters import (
    DiscoveredUnit,
    ENGINE_LABELS,
    RepoTree,
    discover_repo,
    get_adapter,
    is_registered,
)
from ballast_adapters.ci_inference import AWS_ROLE, Hint, is_workflow
from ballast_adapters.detection import IGNORED_DISCOVERY_DIRS
from ballast_adapters.provider_lock import pinned_message
from ballast_adapters.session_policy import iac_secret_prefix

from .github_client import GitHubError
from ..config import Settings
from ..store import Store

_MAX_FETCH_FILES = 120
_MAX_FETCH_BYTES = 524_288

_CLEARED_VERIFICATION_FIELDS: dict[str, Any] = {
    "verification_id": None,
    "verification_started": None,
    "verification_url": "",
    "verification_message": "",
    "verification_error_category": None,
    "state_lineage": None,
    "state_digest": None,
    "verification_repin": False,
}

_CARRY_OVER_FIELDS: tuple[str, ...] = (
    "pr_group",
    "environment",
    "workspace",
    "account_id",
    "region",
    "state_locator",
    "plan_role_arn",
    "apply_role_arn",
    "terraform_version",
    "workspace_key_prefix",
    "state_region", "state_account_id", "state_role_arn",
    "variable_files",
    "engine_config",
    "managed_lockfile",
)

_CANDIDATE_STATUSES = frozenset({"discovered", "discovered_blocked", "detected_unsupported", "needs_input"})
_ACTIVE_TARGET_STATUSES = frozenset({"approved", "verified", "verification_failed"})


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def with_pinned_message(report: Any, managed: Any) -> Any:
    """Show the pinned versions on the lockfile rule once Ballast has pinned providers for the target."""
    if not (isinstance(report, dict) and isinstance(managed, dict) and isinstance(managed.get("providers"), dict)):
        return report
    rules = [
        {**rule, "message": pinned_message(managed["providers"])}
        if rule.get("rule_id") == "TF_PROVIDERS_PINNED" and rule.get("status") == "warn" else rule
        for rule in report.get("rules", [])
    ]
    return {**report, "rules": rules}


def _field_error(field: str, message: str) -> HTTPException:
    return HTTPException(
        status_code=422,
        detail=[{"loc": ["body", field], "msg": message, "type": "value_error"}],
    )


def _branch_changed(candidate: dict[str, Any], current: str) -> HTTPException:
    previous = candidate["revision"]
    return HTTPException(409, detail={
        "code": "branch_revision_changed",
        "message": (
            f"Branch {candidate['branch']} moved from {previous[:8]} to {current[:8]}. "
            "Rebind to the current revision to keep your form values."
        ),
        "current_revision": current,
        "candidate_revision": previous,
    })


def _map_adapter_error_to_field(message: str) -> str:
    low = message.lower()
    if "secret_vars" in low or "secret ref" in low or "secret arn" in low:
        return "secret_vars"
    for field in ("encryption_kms_key_arn", "encryption_passphrase_secret_ref"):
        if field in low:
            return field
    if "terraform_version" in low or "version must be" in low or "engine_version" in low:
        return "terraform_version"
    for field in ("state_region", "state_account_id", "state_role_arn"):
        if field in low:
            return field
    if "state_bucket" in low or "state_key" in low or "state_locator" in low:
        return "state_locator"
    if "workspace_key_prefix" in low:
        return "workspace_key_prefix"
    if "workspace" in low:
        return "workspace"
    if "plan role" in low or "plan_role_arn" in low:
        return "plan_role_arn"
    if "apply role" in low or "apply_role_arn" in low:
        return "apply_role_arn"
    if "account_id" in low or "expected account" in low:
        return "account_id"
    if "region" in low:
        return "region"
    if "variable file" in low or "var_files" in low:
        return "variable_files"
    if "runner" in low:
        return "runner"
    if "revision" in low:
        return "revision"
    if "branch" in low:
        return "branch"
    if "repository-relative path" in low:
        return "state_locator"
    if "engine_config" in low or "binding fields" in low:
        return "engine_config"
    return "_form"


class DiscoverRequest(BaseModel):
    repo: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$", max_length=160)
    branch: str = Field(min_length=1, max_length=255)

    @field_validator("repo", "branch")
    @classmethod
    def safe_segments(cls, value: str) -> str:
        if any(part in {"", ".", ".."} for part in value.split("/")) or any(c in value for c in "\\?#%"):
            raise ValueError("Invalid repository or branch.")
        return value


class _BaseBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pr_group: Literal["repo", "root"] = "repo"
    environment: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    workspace: str = Field(default="default", pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,89}$")
    account_id: str = Field(pattern=r"^[0-9]{12}$")
    region: str = Field(pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]+$")
    state_region: str = Field(default="", pattern=r"^(?:|[a-z]{2}(?:-[a-z]+)+-[0-9]+)$")
    state_account_id: str = Field(default="", pattern=r"^(?:|[0-9]{12})$")
    state_role_arn: str = Field(default="", pattern=r"^(?:|arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+)$", max_length=512)
    state_locator: str = Field(default="", max_length=1100)
    plan_role_arn: str = Field(pattern=r"^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$", max_length=512)
    apply_role_arn: str = Field(default="", pattern=r"^(?:|arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+)$", max_length=512)
    terraform_version: str = Field(default="", max_length=32)
    workspace_key_prefix: str = Field(default="env:", max_length=128)
    runner: str = Field(default="central", max_length=32)
    variable_files: list[str] = Field(default_factory=list, max_length=32)
    engine_config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("state_role_arn")
    @classmethod
    def check_state_role_account(cls, value: str, info: ValidationInfo) -> str:
        account = info.data.get("state_account_id") or info.data.get("account_id")
        if value and value.split(":")[4] != account:
            raise ValueError("The state role must belong to state_account_id.")
        return value

    @field_validator("runner")
    @classmethod
    def check_runner(cls, value: str) -> str:
        norm = str(value or "").strip().lower()
        if norm == "existing":
            raise ValueError(
                "Existing CI workflow runner cannot be verified by Ballast. Use Ballast worker (central)."
            )
        if norm != "central":
            raise ValueError("Unsupported runner. Use Ballast worker (central).")
        return norm

    @field_validator("apply_role_arn", "plan_role_arn")
    @classmethod
    def check_role_account(cls, value: str, info: ValidationInfo) -> str:
        account = info.data.get("account_id")
        if value and account and value.split(":")[4:5] != [account]:
            role = "apply" if info.field_name == "apply_role_arn" else "plan"
            raise ValueError(f"The {role} role must belong to the expected account.")
        return value

    @field_validator("variable_files")
    @classmethod
    def check_variable_files(cls, paths: list[str]) -> list[str]:
        if len(set(paths)) != len(paths):
            raise ValueError("Variable files must be unique.")
        for path in paths:
            if any(c in path for c in "\\\r\n\x00:") or not path.endswith((".tfvars", ".tfvars.json")) or any(
                part in {"", ".", ".."} for part in path.split("/")
            ):
                raise ValueError("Use relative .tfvars or .tfvars.json files within the deployment unit.")
        return paths


class Approval(_BaseBinding):
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    #: The engineer confirms apply roles Ballast inferred from the repository. They are never used unconfirmed.
    apply_role_confirmed: bool = False


class BindingUpdate(_BaseBinding):
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token.strip()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


async def github_json(client: httpx.AsyncClient, route: str, params: dict | None = None) -> dict:
    try:
        response = await client.get(route, params=params)
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(
            502,
            f"GitHub returned {exc.response.status_code} while reading the repository. Check repository access and branch.",
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(502, "GitHub could not be reached for repository discovery.") from exc


def _should_fetch_for_discovery(rel_path: str) -> bool:
    posix = PurePosixPath(rel_path)
    if any(part in IGNORED_DISCOVERY_DIRS for part in posix.parts):
        return False
    if rel_path.startswith(".github/"):
        return is_workflow(rel_path)
    name = posix.name
    lower = name.lower()
    if lower in (
        "yarn.lock",
        "pnpm-lock.yaml",
        "tsconfig.json",
        "docker-compose.yml",
        "docker-compose.yaml",
    ):
        return False
    if name in (
        "terragrunt.hcl",
        "terragrunt.stack.hcl",
        ".terragrunt-version",
        ".tool-versions",
        ".terraform-version",
        ".opentofu-version",
        ".terraform.lock.hcl",
        "cdk.json",
        "cdk.context.json",
        "package.json",
        "package-lock.json",
        "samconfig.toml",
        "Pulumi.yaml",
        "Pulumi.yml",
        "app.py",
        "app.ts",
    ):
        return True
    if name.startswith("Pulumi.") and name.endswith((".yaml", ".yml")):
        return True
    if rel_path.endswith((".tf", ".tf.json", ".tofu", ".hcl", ".tfbackend", ".template")):
        return True
    # Variable files and templates are inputs to the plan; compatibility must read them.
    if rel_path.endswith((".tfvars", ".tfvars.json", ".tftpl")):
        return True
    if "/bin/" in f"/{rel_path}" and rel_path.endswith((".ts", ".js", ".py")):
        return True
    if rel_path.endswith((".yaml", ".yml", ".json")):
        return True
    return False


async def _fetch_blob_texts(
    client: httpx.AsyncClient,
    repo: str,
    revision: str,
    entries: list[dict[str, Any]],
) -> dict[str, str]:
    candidates_list = [
        entry
        for entry in entries
        if entry.get("mode") in {"100644", "100755"}
        and _should_fetch_for_discovery(str(entry.get("path") or ""))
        and int(entry.get("size") or 0) <= _MAX_FETCH_BYTES
    ]
    # Prioritize IaC config markers ahead of generic yaml/json files
    def _priority(entry: dict[str, Any]) -> tuple[int, str]:
        path = str(entry.get("path") or "")
        if path.endswith((".tf", ".tf.json", ".tofu", ".hcl", ".toml")) or PurePosixPath(path).name in (
            "cdk.json",
            "cdk.context.json",
            "package.json",
            "package-lock.json",
            "Pulumi.yaml",
            "Pulumi.yml",
            ".terraform-version",
            ".opentofu-version",
            ".terragrunt-version",
            "template.yaml",
            "template.yml",
            "template.json",
        ):
            return (0, path)
        if is_workflow(path) or path.endswith(".tfbackend") or PurePosixPath(path).name in (
            ".tool-versions", "atlantis.yaml", "atlantis.yml",
        ):
            return (1, path)
        return (2, path)

    selected = sorted(candidates_list, key=_priority)[:_MAX_FETCH_FILES]
    if not selected:
        return {}

    sem = asyncio.Semaphore(8)
    contents: dict[str, str] = {}

    async def _fetch_one(entry: dict[str, Any]) -> None:
        path = str(entry["path"])
        sha = entry.get("sha")
        async with sem:
            try:
                if sha:
                    resp = await client.get(f"/repos/{repo}/git/blobs/{sha}")
                else:
                    resp = await client.get(f"/repos/{repo}/contents/{quote(path, safe='/')}", params={"ref": revision})
                if resp.status_code != 200:
                    return
                payload = resp.json()
                raw_content = payload.get("content")
                if not isinstance(raw_content, str):
                    return
                encoding = payload.get("encoding", "base64")
                if encoding == "base64":
                    decoded = base64.b64decode(raw_content.encode("ascii"), validate=False)
                    if len(decoded) > _MAX_FETCH_BYTES:
                        return
                    contents[path] = decoded.decode("utf-8", errors="replace")
                else:
                    if len(raw_content.encode("utf-8")) <= _MAX_FETCH_BYTES:
                        contents[path] = raw_content
            except Exception:
                return

    await asyncio.gather(*(_fetch_one(e) for e in selected))
    return contents


async def inventory_tree(
    settings: Settings,
    repo: str,
    branch: str,
    *,
    fetch_contents: bool = True,
    pinned_revision: str | None = None,
) -> tuple[int, str, set[str], dict[str, str]]:
    if not settings.github_token.strip() or settings.dry_run_github:
        raise HTTPException(409, "Configure GitHub repository read access before discovery.")
    async with httpx.AsyncClient(
        base_url="https://api.github.com",
        timeout=30,
        headers=_github_headers(settings.github_token),
    ) as client:
        metadata = await github_json(client, f"/repos/{repo}")
        if pinned_revision:
            reference = await github_json(client, f"/repos/{repo}/git/commits/{pinned_revision}")
            revision = reference["sha"]
            tree_sha = reference["tree"]["sha"]
        else:
            reference = await github_json(client, f"/repos/{repo}/branches/" + quote(branch, safe=""))
            revision = reference["commit"]["sha"]
            tree_sha = reference["commit"]["commit"]["tree"]["sha"]
        tree = await github_json(client, f"/repos/{repo}/git/trees/" + tree_sha, {"recursive": "1"})
        if tree.get("truncated"):
            raise HTTPException(422, "GitHub truncated this inventory. Discovery cannot verify full coverage.")
        entries = list(tree.get("tree") or [])
        paths = {entry["path"] for entry in entries if entry.get("mode") in {"100644", "100755"}}
        file_contents = (
            await _fetch_blob_texts(client, repo, revision, entries) if fetch_contents and entries else {}
        )
    return metadata["id"], revision, paths, file_contents


async def inventory(settings: Settings, repo: str, branch: str) -> tuple[int, str, set[str]]:
    repo_id, revision, paths, _ = await inventory_tree(settings, repo, branch, fetch_contents=False)
    return repo_id, revision, paths


def _build_repo_tree(
    repo: str,
    branch: str,
    revision: str,
    paths: set[str],
    file_contents: dict[str, str] | None,
) -> RepoTree:
    reader = None
    if file_contents is not None:
        def _read(rel: str) -> str:
            if rel not in file_contents:
                raise FileNotFoundError(rel)
            return file_contents[rel]

        reader = _read
    return RepoTree(repo=repo, branch=branch, revision=revision, files=frozenset(paths), reader=reader)


def identify(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()[:32]


def _status_for_discovered(supported: bool, overall_status: str) -> str:
    if not supported:
        return "detected_unsupported"
    if overall_status == "blocked":
        return "discovered_blocked"
    return "needs_input"


def _inferred_key(discovered: DiscoveredUnit) -> str:
    if not discovered.inferred_environment:
        return ""
    fields = discovered.provenance
    return identify(*(
        (fields[key].value, fields[key].references, fields[key].source if fields[key].needs_input and not fields[key].references else "")
        for key in ("workspace", "var_files") if key in fields
    ))


def _find_carry_over_source(
    previous: list[dict[str, Any]],
    repo_id: int,
    branch: str,
    root_dir: str,
    engine: str,
    workspace: str | None = None,
    inferred_key: str = "",
) -> dict[str, Any] | None:
    """Find the best prior target/candidate for the same repo+path+engine to carry binding fields forward."""
    priority = {
        "verified": 0,
        "approved": 1,
        "verification_failed": 2,
        "needs_input": 3,
        "superseded": 4,
        "archived": 5,
    }
    matches = [
        item for item in previous
        if item.get("repo_id") == repo_id
        and item.get("branch") == branch
        and (item.get("root_dir") or ".") == root_dir
        and (item.get("engine") or "terraform") == engine
        and item.get("status") in priority
        and (not inferred_key or item.get("inferred_key") == inferred_key)
    ]
    matches.sort(
        key=lambda item: (
            (item.get("unit_name") or "default") == workspace,
            -priority[item["status"]],
            item.get("updated_at") or item.get("approved_at") or item.get("discovered_at") or "",
        ),
        reverse=True,
    )
    return matches[0] if matches else None


def _build_candidate_record(
    *,
    repo_id: int,
    repo: str,
    branch: str,
    revision: str,
    discovered: DiscoveredUnit,
    ai_note: str,
    carry_over: dict[str, Any] | None,
    multiple_for_workspace: bool = False,
    hub_account_id: str | None = None,
    role_prefix: str | None = None,
) -> dict[str, Any]:
    unit = discovered.unit
    report_dict = discovered.compatibility.to_dict()
    status = _status_for_discovered(discovered.supported, report_dict["overall_status"])
    prefill = dict(unit.prefill or {})
    import os
    if os.environ.get("BALLAST_HUB_ACCOUNT_ID"):
        prefill["hub_account_id"] = os.environ["BALLAST_HUB_ACCOUNT_ID"]
    if prefill.get("state_bucket") and prefill.get("state_key") and not prefill.get("state_locator"):
        prefill["state_locator"] = f"s3://{prefill['state_bucket']}/{prefill['state_key']}"

    inferred_key = _inferred_key(discovered)
    identity = (
        "candidate",
        repo_id,
        branch,
        revision,
        unit.engine,
        unit.path,
        unit.suggested_workspace,
    )
    cand_id = identify(*identity, inferred_key) if inferred_key else identify(*identity)
    record: dict[str, Any] = {
        "id": cand_id,
        "repo": repo,
        "repo_id": repo_id,
        "branch": branch,
        "revision": revision,
        "root_dir": unit.path,
        "path": unit.path,
        "engine": unit.engine,
        "engine_supported": bool(discovered.supported),
        "unit_name": unit.suggested_workspace or "default",
        "workspace": unit.suggested_workspace or "default",
        "status": status,
        "evidence": list(unit.evidence_files),
        "prefill": prefill,
        "compatibility": report_dict,
        "ai_note": ai_note,
        "runner": "central",
        "discovered_at": _utcnow_iso(),
        "latest_branch_revision": revision,
        "branch_moved": False,
    }
    if discovered.supported:
        field_spec = getattr(get_adapter(unit.engine), "binding_fields", None)
        record["binding_fields"] = field_spec() if callable(field_spec) else []

    record["pr_group"] = prefill.get("pr_group", "repo")
    prefill.pop("pr_group", None)
    # Populate non-auth defaults from repo prefill first
    if prefill.get("region"):
        record["region"] = prefill["region"]
    if prefill.get("state_locator"):
        record["state_locator"] = prefill["state_locator"]
    for field in ("state_region", "state_account_id"):
        if prefill.get(field):
            record[field] = prefill[field]
    if prefill.get("workspace_key_prefix"):
        record["workspace_key_prefix"] = prefill["workspace_key_prefix"]
    if prefill.get("engine_version"):
        record["terraform_version"] = prefill["engine_version"]
    if prefill.get("var_files"):
        record["variable_files"] = list(prefill["var_files"])
    if unit.engine not in {"terraform", "opentofu"}:
        record["engine_config"] = dict(prefill)
        if unit.engine == "terragrunt":
            specs = {spec["name"] for spec in record.get("binding_fields", [])}
            record["engine_config"] = {key: value for key, value in prefill.items() if key in specs}

    account = None
    if discovered.provenance:
        fields = discovered.provenance.copy()
        fields["terraform_version"] = fields.get("engine_version", Hint(None, ""))
        fields["variable_files"] = fields.get("var_files", Hint([], ""))
        fields.setdefault("workspace", Hint(unit.suggested_workspace, "CLI default"))
        fields.setdefault("workspace_key_prefix", Hint("env:", "CLI default"))
        role = fields.get("ci_role_arn", Hint(None, ""))
        fields["plan_role_arn"] = Hint(None, role.source if role.needs_input else "", role.references)
        account = AWS_ROLE.fullmatch(role.value or "")
        fields.setdefault("account_id", Hint(account[1] if account else None, role.source, role.references))
        account = fields["account_id"].value
        fields["environment"] = fields["workspace"] if inferred_key else Hint(None, "")
        for spec in record.get("binding_fields", []):
            if spec.get("required"):
                fields.setdefault(spec["name"], Hint(record.get("engine_config", {}).get(spec["name"]), ""))
        record["provenance"] = {key: hint.provenance() for key, hint in fields.items()}
        if account:
            record["account_id"] = account
        if inferred_key:
            record["inferred_key"] = inferred_key
            record["workspace"] = unit.suggested_workspace
            if unit.suggested_workspace:
                environment = unit.suggested_workspace[:64]
                if multiple_for_workspace:
                    environment = f"{environment[:55]}-{inferred_key[:8]}"
                record["environment"] = environment
        if discovered.tf_vars:
            record["proposed_secret_vars"] = [
                {"name": name, **hint.provenance(), "required": hint.incomplete or bool(hint.references),
                 "fix_hint": "Map this input to an SSM parameter path or Secrets Manager ARN."}
                for name, hint in sorted(discovered.tf_vars.items())
            ]

    # Carry over operator-entered values from previous candidate/target for same repo+path+engine
    if discovered.supported and carry_over:
        for field in _CARRY_OVER_FIELDS:
            val = carry_over.get(field)
            # Inferred values describe this revision. Only reuse engineer-entered
            # fields where the new candidate has no proposal.
            if inferred_key and field not in {"engine_config", "managed_lockfile", "plan_role_arn",
                                               "apply_role_arn", "account_id", "environment", "pr_group"}:
                continue
            if inferred_key and field == "environment" and carry_over.get("status") not in _ACTIVE_TARGET_STATUSES:
                continue
            if inferred_key and field == "account_id" and account:
                continue
            if field == "apply_role_arn" and carry_over.get("status") in _ACTIVE_TARGET_STATUSES and not val:
                record[field] = ""
            if field in {"plan_role_arn", "apply_role_arn"} and account and carry_over.get("account_id") != account:
                continue
            if val not in (None, "", []):
                if inferred_key and field == "engine_config":
                    val = {key: value for key, value in val.items() if key not in {
                        "workspace", "engine_version", "state_bucket", "state_key", "var_files", "workspace_key_prefix",
                    }}
                record[field] = val
                if field in record.get("provenance", {}):
                    record["provenance"][field] = Hint(val, "previous binding").provenance()
        record["carried_from"] = carry_over["id"]
        record["compatibility"] = with_pinned_message(record["compatibility"], record.get("managed_lockfile"))

    _derive_candidate_roles(record, hub_account_id=hub_account_id, role_prefix=role_prefix)
    _propose_apply_roles(record, discovered)
    return record


_VARIABLE_REFERENCE = re.compile(r"vars\.([A-Za-z_]\w*)")


def _propose_apply_roles(record: dict[str, Any], discovered: DiscoveredUnit) -> None:
    """Suggest apply roles found in the repository. A suggestion is never a binding: the engineer confirms it."""
    hint = (discovered.provenance or {}).get("ci_role_arn")
    if hint is not None and (hint.value or hint.references):
        record["apply_role_suggestion"] = {"value": hint.value or "", "source": hint.source, "references": list(hint.references)}
    providers = (discovered.provenance or {}).get("provider_apply_roles")
    if providers is not None and isinstance(providers.value, dict) and providers.value:
        if "apply_role_suggestion" not in record and providers.value.get("aws"):
            record["apply_role_suggestion"] = {"value": providers.value["aws"], "source": providers.source, "references": []}
        record["provider_apply_role_suggestions"] = {
            key: {"value": arn, "source": providers.source} for key, arn in providers.value.items() if arn}
    if (discovered.unit.engine or "terraform") in {"opentofu", "terragrunt", "pulumi"}:
        record["passphrase_path_prefix"] = iac_secret_prefix(record["repo"])


async def _resolve_variable_suggestions(settings: Settings, records: list[dict[str, Any]]) -> None:
    """Read a referenced repository variable (such as AWS_ROLE_ARN) to complete an apply-role suggestion.

    Only variables are read, never secrets. A value that is not an IAM role ARN is ignored.
    """
    from .github_client import GitHubClient

    cache: dict[tuple[str, str], str | None] = {}
    for record in records:
        suggestion = record.get("apply_role_suggestion")
        if not suggestion or suggestion["value"] or len(suggestion["references"]) != 1:
            continue
        match = _VARIABLE_REFERENCE.fullmatch(suggestion["references"][0])
        if not match or not settings.github_token.strip() or settings.dry_run_github:
            continue
        key = (record["repo"], match[1])
        if key not in cache:
            try:
                cache[key] = await GitHubClient(record["repo"], settings.github_token, record["branch"]).get_actions_variable(match[1])
            except (GitHubError, httpx.HTTPError):
                cache[key] = None
        value = cache[key]
        if value and AWS_ROLE.fullmatch(value.strip()):
            suggestion["value"] = value.strip()
            suggestion["source"] = f"{suggestion['source']}; repository variable {match[1]}"


def _derive_candidate_roles(record: dict[str, Any], *, hub_account_id: str | None = None,
                            role_prefix: str | None = None) -> None:
    """Propose read-only roles; explicit engineer bindings survive rediscovery."""
    import os
    account = record.get("account_id")
    prefill = record["prefill"]
    prefix = role_prefix if role_prefix is not None else os.environ.get("BALLAST_ROLE_PREFIX", "ballast-")
    prefill["role_prefix"] = prefix
    hub = hub_account_id or os.environ.get("BALLAST_HUB_ACCOUNT_ID") or account
    if hub:
        prefill["hub_account_id"] = hub

    def roles(acct):
        name = "ballast-ci-plan-readonly" if acct == hub else f"{prefix}member-plan"
        return f"arn:aws:iam::{acct}:role/{name}"

    def propose(name, value):
        if not record.get(name):
            record[name] = value
            record.setdefault("provenance", {})[name] = Hint(value, "derived from standard role names").provenance()
        prefill[name] = record[name]

    if account:
        propose("plan_role_arn", roles(account))
        state = record.get("state_account_id")
        if (state and state != record["plan_role_arn"].split(":")[4]
                and not record.get("provenance", {}).get("state_account_id", {}).get("needs_input")):
            propose("state_role_arn", f"arn:aws:iam::{state}:role/{prefix}state-reader")
    providers = prefill.get("provider_roles")
    if providers:
        for config in providers.values():
            if config.get("account_id"):
                config["plan_role_arn"] = roles(config["account_id"])
                config.setdefault("apply_role_arn", "")
        record.setdefault("engine_config", {}).setdefault("provider_roles", providers)
        origins = record.setdefault("provenance", {})
        for key, config in providers.items():
            for field in ("plan_role_arn",):
                if config.get(field):
                    origins[f"provider_roles.{key}.{field}"] = Hint(
                        config[field], "derived from standard role names").provenance()
        origins.setdefault("provider_roles", Hint(providers, "derived from standard role names",
            incomplete=any(not c.get("account_id") for c in providers.values())).provenance())


def _require_confirmed_apply_roles(candidate: dict[str, Any], binding: dict[str, Any], confirmed: bool) -> None:
    """An apply role Ballast inferred from the repository is a suggestion. It binds only after the engineer confirms it."""
    inferred: dict[str, str] = {}
    suggestion = candidate.get("apply_role_suggestion") or {}
    if suggestion.get("value") and binding.get("apply_role_arn") == suggestion["value"]:
        inferred["apply_role_arn"] = suggestion.get("source", "the repository")
    bound = (binding.get("engine_config") or {}).get("provider_roles") or {}
    for key, found in (candidate.get("provider_apply_role_suggestions") or {}).items():
        role = bound.get(key) if isinstance(bound, dict) else None
        if isinstance(role, dict) and role.get("apply_role_arn") and role["apply_role_arn"] == found.get("value"):
            inferred[f"provider_roles.{key}"] = found.get("source", "the repository")
    if inferred and not confirmed:
        field, source = next(iter(inferred.items()))
        raise _field_error("apply_role_arn", f"Confirm the apply role inferred from {source}: tick the confirmation, or enter the role your pipeline uses.")


def _check_proposed_inputs(candidate: dict[str, Any], binding: dict[str, Any]) -> None:
    entries = binding["engine_config"].get("secret_vars")
    mapped = {
        entry.get("name") for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry.get("ref")
    } if isinstance(entries, list) else set()
    if candidate.get("engine") == "terragrunt":
        fields = candidate.get("provenance", {})
        if candidate.get("workspace", "default") != "default" or fields.get("workspace", {}).get("needs_input"):
            raise _field_error("engine_config", "The Terragrunt runner only supports the default workspace; CI uses another or unresolved workspace.")
        if candidate.get("variable_files") or fields.get("var_files", {}).get("needs_input"):
            raise _field_error("engine_config", "The Terragrunt runner does not yet accept explicit CI variable files.")
        refs = binding["engine_config"].get("secret_var_refs")
        if isinstance(refs, dict):
            mapped.update(name for name, ref in refs.items() if ref)
    for proposal in candidate.get("proposed_secret_vars") or []:
        if proposal.get("required", bool(proposal["references"])) and proposal["name"] not in mapped:
            raise _field_error("secret_vars", f"Map TF_VAR_{proposal['name']} to its AWS parameter or secret.")


def _check_variable_files(files: list[str], root_dir: str, paths: set[str]) -> None:
    for file in files:
        if str(PurePosixPath(root_dir) / file) not in paths:
            raise _field_error("variable_files", f"Variable file is missing from the pinned revision: {file}")


def _validate_binding_with_adapter(
    *,
    engine: str,
    repo: str,
    branch: str,
    revision: str,
    root_dir: str,
    binding: dict[str, Any],
    default_tf_version: str,
):
    if not is_registered(engine):
        label = ENGINE_LABELS.get(engine, engine)
        raise _field_error("engine", f"{label} engine is not yet enabled for onboarding.")
    runner = str(binding.get("runner") or "central").strip().lower()
    if runner != "central":
        raise _field_error(
            "runner",
            "Existing CI workflow runner cannot be verified by Ballast. Use Ballast worker (central).",
        )

    adapter = get_adapter(engine)
    raw: dict[str, Any] = {
        "engine": engine,
        "repo": repo,
        "branch": branch,
        "revision": revision,
        "path": root_dir,
        "environment": binding["environment"],
        **({"pr_group": binding.get("pr_group", "repo")} if engine in {"terraform", "opentofu"} else {}),
        "workspace": binding.get("workspace") or "default",
        "account_id": binding["account_id"],
        "region": binding["region"],
        "state_locator": binding["state_locator"],
        "plan_role_arn": binding["plan_role_arn"],
        "terraform_version": binding.get("terraform_version") or default_tf_version,
        "workspace_key_prefix": binding.get("workspace_key_prefix") or "env:",
        "variable_files": list(binding.get("variable_files") or []),
        "runner": "central",
    }
    for field in ("state_region", "state_account_id", "state_role_arn"):
        if binding.get(field):
            raw[field] = binding[field]
    if engine not in {"terraform", "opentofu"}:
        for field in ("state_locator", "terraform_version", "workspace_key_prefix", "pr_group", "variable_files", "workspace"):
            raw.pop(field, None)
        raw["engine_config"] = dict(binding.get("engine_config") or {})
    elif not binding.get("state_locator", "").startswith("s3://"):
        raise _field_error("state_locator", "Enter an S3 state location (s3://bucket/key).")
    if binding.get("apply_role_arn"):
        raw["apply_role_arn"] = binding["apply_role_arn"]
    if binding.get("engine_config"):
        config = dict(binding["engine_config"])
        if engine in {"terraform", "opentofu"}:
            bucket, _, key = binding["state_locator"].removeprefix("s3://").partition("/")
            canonical = {
                "state_bucket": bucket, "state_key": key,
                "var_files": raw["variable_files"], "engine_version": raw["terraform_version"],
                "workspace": raw["workspace"], "workspace_key_prefix": raw["workspace_key_prefix"],
            }
            for field, value in canonical.items():
                if field in config and config[field] != value:
                    raise _field_error(_map_adapter_error_to_field(field), f"Conflicting binding value for {field}.")
        raw["engine_config"] = config

    try:
        return adapter.validate_binding(raw)
    except ValueError as exc:
        msg = str(exc)
        if engine not in {"terraform", "opentofu"}:
            specs = getattr(adapter, "binding_fields", None)
            fields = specs() if callable(specs) else []
            field = next((spec["name"] for spec in fields if spec["name"] in msg), None)
            # Adapter errors may contain user-supplied configuration, including secrets. The passphrase path rule is safe to show.
            if "passphrase_secret_ref" in msg and "/ballast/iac-secrets/" in msg:
                raise _field_error(field or "engine_config", msg) from exc
            raise _field_error(field or "engine_config", "Invalid engine configuration. Check the required fields and supported values.") from exc
        raise _field_error(_map_adapter_error_to_field(msg), msg) from exc


def _supersede_stale_candidates(
    store: Store,
    repo_id: int,
    branch: str,
    new_revision: str,
    new_records: list[dict[str, Any]],
) -> None:
    new_by_key = {
        (r["engine"], r["root_dir"], r["unit_name"], r.get("inferred_key", "")): r["id"]
        for r in new_records
    }
    now = _utcnow_iso()
    for existing in store.list_targets():
        if existing.get("repo_id") != repo_id or existing.get("branch") != branch:
            continue
        status = existing.get("status")
        if status in _CANDIDATE_STATUSES:
            key = (
                existing.get("engine") or "terraform",
                existing.get("root_dir") or ".",
                existing.get("unit_name") or "default",
                existing.get("inferred_key", ""),
            )
            replacement = new_by_key.get(key)
            inferred = []
            if not replacement and not key[-1]:
                inferred = [value for candidate_key, value in new_by_key.items()
                            if candidate_key[:2] == key[:2] and candidate_key[-1]]
                replacement = inferred[0] if len(inferred) == 1 else None
            if existing.get("revision") == new_revision and not inferred and replacement in (None, existing["id"]):
                continue
            store.transition_target(
                existing["id"],
                {"status": status, "revision": existing.get("revision")},
                {
                    "status": "superseded",
                    "superseded_at": now,
                    "superseded_by": replacement,
                    "superseded_on_revision": new_revision if existing.get("revision") != new_revision else None,
                },
            )
        elif status in _ACTIVE_TARGET_STATUSES:
            moved = existing.get("revision") != new_revision
            if existing.get("latest_branch_revision") != new_revision or existing.get("branch_moved") != moved:
                store.transition_target(
                    existing["id"],
                    {"status": status, "revision": existing.get("revision")},
                    {"latest_branch_revision": new_revision, "branch_moved": moved},
                )


def router(settings: Settings, store: Store) -> APIRouter:
    result = APIRouter(prefix="/api/onboarding")

    @result.get("/targets")
    def list_targets(
        include_superseded: bool = False,
        include_archived: bool = False,
    ) -> list[dict[str, Any]]:
        items = store.list_targets()
        out: list[dict[str, Any]] = []
        for item in items:
            status = item.get("status")
            if status == "superseded" and not include_superseded:
                continue
            if status == "archived" and not include_archived:
                continue
            out.append(item)
        return out

    @result.post("/discover")
    async def discover(body: DiscoverRequest) -> list[dict[str, Any]]:
        from .onboarding_ai import interpret_inventory

        repo = body.repo.lower()
        repo_id, revision, paths, file_contents = await inventory_tree(settings, repo, body.branch, fetch_contents=True)
        repo_tree = _build_repo_tree(repo, body.branch, revision, paths, file_contents)
        discovered_units = discover_repo(repo_tree)

        evidence_by_path = {
            d.unit.path: list(d.unit.evidence_files)
            for d in discovered_units
            if d.supported
        }
        notes = await interpret_inventory(settings, repo, revision, evidence_by_path) if evidence_by_path else {}

        previous = store.list_targets()
        by_id = {item["id"]: item for item in previous}
        workspace_counts: dict[tuple[str, str, str], int] = {}
        for item in discovered_units:
            key = (item.unit.engine, item.unit.path, item.unit.suggested_workspace)
            workspace_counts[key] = workspace_counts.get(key, 0) + 1
        records: list[dict[str, Any]] = []
        for item in discovered_units:
            key = (item.unit.engine, item.unit.path, item.unit.suggested_workspace)
            carry = (
                _find_carry_over_source(previous, repo_id, body.branch, item.unit.path, item.unit.engine,
                                        item.unit.suggested_workspace, _inferred_key(item))
                if item.supported
                else None
            )
            note = notes.get(item.unit.path) or notes.get(f"{item.unit.engine}:{item.unit.path}") or ""
            records.append(
                _build_candidate_record(
                    repo_id=repo_id,
                    repo=repo,
                    branch=body.branch,
                    revision=revision,
                    discovered=item,
                    ai_note=note,
                    carry_over=carry,
                    multiple_for_workspace=workspace_counts[key] > 1,
                    hub_account_id=settings.hub_account_id, role_prefix=settings.role_prefix,
                )
            )

        await _resolve_variable_suggestions(settings, records)
        store.insert_targets([record for record in records if record["id"] not in by_id])
        for record in records:
            old = by_id.get(record["id"])
            if old and old["status"] in _CANDIDATE_STATUSES:
                changes = {key: record[key] for key in (
                    "status", "evidence", "ai_note", "compatibility", "prefill", "engine_supported",
                )}
                for key in ("provenance", "proposed_secret_vars", "region", "state_region", "state_account_id", "state_locator",
                            "terraform_version", "workspace_key_prefix", "pr_group", "variable_files",
                            "account_id", "environment", "plan_role_arn", "apply_role_arn", "state_role_arn", "engine_config",
                            "apply_role_suggestion", "provider_apply_role_suggestions", "passphrase_path_prefix"):
                    if key in record or key in old:
                        changes[key] = record.get(key)
                store.transition_target(record["id"], old, changes)
        _supersede_stale_candidates(store, repo_id, body.branch, revision, records)
        return [
            saved for record in records
            if (saved := store.get_target(record["id"])) and saved["status"] in _CANDIDATE_STATUSES
        ]

    @result.post("/check-revisions")
    async def check_revisions() -> list[dict[str, Any]]:
        """Check GitHub branch heads for active pinned targets and update branch_moved indicators."""
        targets = store.list_targets()
        active_pinned = [t for t in targets if t.get("status") in _ACTIVE_TARGET_STATUSES and t.get("repo") and t.get("branch")]
        if not active_pinned or not settings.github_token.strip() or settings.dry_run_github:
            return list_targets(include_archived=True)

        pairs = sorted({(str(t["repo"]).lower(), str(t["branch"])) for t in active_pinned})
        heads: dict[tuple[str, str], str] = {}
        async with httpx.AsyncClient(
            base_url="https://api.github.com",
            timeout=15,
            headers=_github_headers(settings.github_token),
        ) as client:
            for repo_name, branch_name in pairs:
                try:
                    resp = await client.get(f"/repos/{repo_name}/branches/" + quote(branch_name, safe=""))
                    if resp.status_code == 200:
                        sha = (resp.json().get("commit") or {}).get("sha")
                        if isinstance(sha, str) and len(sha) == 40:
                            heads[(repo_name, branch_name)] = sha
                except httpx.RequestError:
                    continue

        for t in active_pinned:
            key = (str(t["repo"]).lower(), str(t["branch"]))
            latest = heads.get(key)
            if not latest:
                continue
            moved = t.get("revision") != latest
            if t.get("latest_branch_revision") != latest or t.get("branch_moved") != moved:
                store.transition_target(
                    t["id"],
                    {"status": t["status"], "revision": t["revision"]},
                    {"latest_branch_revision": latest, "branch_moved": moved},
                )

        return list_targets(include_archived=True)

    def _root_files(paths: set[str], contents: dict[str, str], root_dir: str) -> dict[str, str | None]:
        prefix = "" if root_dir in {"", "."} else root_dir.strip("/") + "/"
        # The Ballast install PR and other workflow edits move the head without touching the deployment unit.
        return {path: contents.get(path) for path in sorted(paths)
                if path.startswith(prefix) and not path.startswith(".github/")}

    async def _refresh_for_reapproval(candidate: dict[str, Any], body: Approval) -> tuple[dict[str, Any], Approval]:
        """Re-approve a candidate an earlier approval already consumed, when the branch head moved.

        The deployment unit's own files must be unchanged. Ballast then rebinds to the current head itself, so the engineer
        does not run discovery first. Otherwise it says why it cannot.
        """
        active = store.get_target(candidate["superseded_by"])
        if (not active or active["status"] not in _ACTIVE_TARGET_STATUSES or active.get("candidate_id") != candidate["id"]
                or active["revision"] != candidate["revision"]):
            return candidate, body
        root_dir = str(active.get("root_dir") or ".")
        repo_id, current, _ = await inventory(settings, active["repo"], active["branch"])
        if repo_id != active.get("repo_id"):
            raise HTTPException(409, "Repository identity changed. Run discovery again.")
        if current == active["revision"]:
            raise HTTPException(409, (
                f"This target is already approved at revision {current[:8]} and the branch has not moved, so there is "
                f"nothing new to approve. To change its settings, edit the binding (PUT /api/onboarding/targets/{active['id']}/binding)."))
        old = await inventory_tree(settings, active["repo"], active["branch"], pinned_revision=active["revision"])
        new = await inventory_tree(settings, active["repo"], active["branch"], pinned_revision=current)
        if _root_files(old[2], old[3], root_dir) != _root_files(new[2], new[3], root_dir):
            raise HTTPException(409, detail={
                "code": "root_changed",
                "message": (f"Files under '{root_dir}' changed between {active['revision'][:8]} and {current[:8]}, so Ballast will not "
                            "carry the earlier approval forward. Review the change, rebind to the current revision, then approve."),
                "current_revision": current, "candidate_revision": candidate["revision"]})
        fresh = await rebind_to_current_revision(active["id"])
        return fresh, body.model_copy(update={"revision": fresh["revision"]})

    @result.post("/targets/{target_id}/approve")
    async def approve(target_id: str, body: Approval) -> dict[str, Any]:
        candidate = store.get_target(target_id)
        if candidate is None:
            raise HTTPException(404, "Unknown discovery candidate.")

        if (
            candidate["status"] == "superseded"
            and candidate.get("superseded_on_revision")
            and candidate["revision"] == body.revision
        ):
            raise _branch_changed(candidate, candidate["superseded_on_revision"])

        if (candidate["status"] == "superseded" and candidate.get("superseded_by")
                and not candidate.get("superseded_on_revision") and candidate["revision"] == body.revision):
            candidate, body = await _refresh_for_reapproval(candidate, body)
            target_id = candidate["id"]

        engine = str(candidate.get("engine") or "terraform")
        if candidate["status"] == "detected_unsupported" or not is_registered(engine):
            label = ENGINE_LABELS.get(engine, engine)
            raise _field_error("engine", f"{label} engine is detected but not yet enabled for onboarding.")
        if not candidate.get("compatibility"):
            raise HTTPException(409, "Re-discover this repository to generate a compatibility report before approval.")
        if candidate["status"] == "discovered_blocked" or candidate["compatibility"].get("overall_status") == "blocked":
            raise HTTPException(
                409,
                "Resolve all compatibility blockers in the repository and re-discover before approving.",
            )
        if candidate["status"] != "needs_input" or body.revision != candidate["revision"]:
            raise HTTPException(409, "Select the current discovery candidate before approving.")

        repo_id, current, paths = await inventory(settings, candidate["repo"], candidate["branch"])
        if repo_id != candidate["repo_id"]:
            raise HTTPException(409, "Repository identity changed. Run discovery again.")
        if current != body.revision:
            raise _branch_changed(candidate, current)

        binding = body.model_dump(exclude={"apply_role_confirmed"})
        _require_confirmed_apply_roles(candidate, binding, body.apply_role_confirmed)
        _check_proposed_inputs(candidate, binding)
        if not binding.get("terraform_version"):
            binding["terraform_version"] = settings.default_terraform_version

        bound = _validate_binding_with_adapter(
            engine=engine,
            repo=candidate["repo"],
            branch=candidate["branch"],
            revision=body.revision,
            root_dir=candidate["root_dir"],
            binding=binding,
            default_tf_version=settings.default_terraform_version,
        )

        _check_variable_files(body.variable_files, candidate["root_dir"], paths)

        record_id = candidate.get("rebind_target_id") or (
            identify("target", repo_id, candidate["branch"], candidate["root_dir"], body.environment)
            if engine == "terraform"
            else identify("target", repo_id, candidate["branch"], engine, candidate["root_dir"], candidate["unit_name"], body.environment)
        )
        bound_workspace = getattr(getattr(bound, "identity", None), "workspace", None)
        now = _utcnow_iso()
        new_fields: dict[str, Any] = {
            **candidate,
            **binding,
            **_CLEARED_VERIFICATION_FIELDS,
            "id": record_id,
            "engine": engine,
            "engine_supported": True,
            "engine_config": dict(bound.engine_config),
            **({"workspace": bound_workspace} if engine not in {"terraform", "opentofu"} and bound_workspace else {}),
            "status": "approved",
            "approved_at": now,
            "updated_at": now,
            "candidate_id": target_id,
            "rebind_target_id": None,
            "rebind_from_revision": None,
            "latest_branch_revision": current,
            "branch_moved": False,
        }

        saved = store.approve_target(candidate, new_fields)
        if saved is None:
            raise HTTPException(409, "The deployment target changed or verification is in progress. Refresh and try again.")
        from .repo_workflows import install_callers
        try:
            fields = await install_callers(settings, saved)
        except (GitHubError, httpx.HTTPError, ValueError):
            fields = {"workflow_install_status": "pending", "workflow_install_message": "Install Ballast workflows: check GitHub permissions and BALLAST_WORKFLOWS_REF, then retry from prerequisites."}
        saved = store.transition_target(saved["id"], saved, fields) or saved
        from .repo_variables import sync_after_binding
        return await sync_after_binding(settings, store, saved)

    @result.put("/targets/{target_id}/binding")
    async def update_binding(target_id: str, body: BindingUpdate) -> dict[str, Any]:
        """Edit binding on an approved, verified, or failed target; requires re-verification."""
        target = store.get_target(target_id)
        if target is None:
            raise HTTPException(404, "Unknown deployment target.")
        if target["status"] == "verifying":
            raise HTTPException(409, "Cannot edit binding while verification is in progress.")
        if target["status"] not in _ACTIVE_TARGET_STATUSES:
            raise HTTPException(409, "Only approved, verified, or failed deployment targets can be edited.")
        if body.revision and body.revision != target["revision"]:
            raise HTTPException(409, "Target revision changed. Reload the target before saving.")

        engine = str(target.get("engine") or "terraform")
        binding = body.model_dump(exclude={"revision"})
        _check_proposed_inputs(target, binding)
        if not binding.get("terraform_version"):
            binding["terraform_version"] = settings.default_terraform_version

        bound = _validate_binding_with_adapter(
            engine=engine,
            repo=target["repo"],
            branch=target["branch"],
            revision=target["revision"],
            root_dir=target["root_dir"],
            binding=binding,
            default_tf_version=settings.default_terraform_version,
        )

        if binding["variable_files"] and binding["variable_files"] != target.get("variable_files"):
            repo_id, revision, paths, _ = await inventory_tree(
                settings, target["repo"], target["branch"],
                fetch_contents=False, pinned_revision=target["revision"],
            )
            if revision != target["revision"] or (target.get("repo_id") and repo_id != target["repo_id"]):
                raise HTTPException(409, "Repository identity or pinned revision changed.")
            _check_variable_files(binding["variable_files"], target["root_dir"], paths)

        bound_workspace = getattr(getattr(bound, "identity", None), "workspace", None)
        now = _utcnow_iso()
        changes = {
            **binding,
            **_CLEARED_VERIFICATION_FIELDS,
            "engine": engine,
            "engine_config": dict(bound.engine_config),
            **({"workspace": bound_workspace} if engine not in {"terraform", "opentofu"} and bound_workspace else {}),
            "status": "approved",
            "updated_at": now,
        }
        updated = store.transition_target(
            target_id,
            target,
            changes,
        )
        if updated is None:
            raise HTTPException(409, "Target changed concurrently. Reload and try again.")
        from .repo_variables import sync_after_binding
        return await sync_after_binding(settings, store, updated)

    @result.post("/targets/{target_id}/archive")
    def archive_target(target_id: str) -> dict[str, Any]:
        """Archive a deployment target or candidate (preserves historical findings & audit trail)."""
        target = store.get_target(target_id)
        if target is None:
            raise HTTPException(404, "Unknown deployment target.")
        if target["status"] == "verifying":
            raise HTTPException(409, "Cannot archive a target while verification is in progress.")
        if target["status"] == "archived":
            return target
        if target["status"] == "superseded":
            raise HTTPException(409, "Superseded candidates cannot be archived.")
        updated = store.transition_target(
            target_id,
            target,
            {
                "status": "archived",
                "previous_status": target["status"],
                "archived_at": _utcnow_iso(),
            },
        )
        if updated is None:
            raise HTTPException(409, "Target changed concurrently. Reload and try again.")
        return updated

    @result.post("/targets/{target_id}/unarchive")
    def unarchive_target(target_id: str) -> dict[str, Any]:
        """Restore an archived target (back to approved requiring re-verification) or candidate."""
        target = store.get_target(target_id)
        if target is None:
            raise HTTPException(404, "Unknown deployment target.")
        if target["status"] != "archived":
            raise HTTPException(409, "Only archived targets can be restored.")

        has_binding = target.get("previous_status") in _ACTIVE_TARGET_STATUSES
        if has_binding:
            next_status = "approved"
            extra = {**_CLEARED_VERIFICATION_FIELDS}
        else:
            compat = target.get("compatibility") or {}
            next_status = _status_for_discovered(
                bool(target.get("engine_supported", True)),
                str(compat.get("overall_status") or "compatible"),
            )
            extra = {}

        updated = store.transition_target(
            target_id,
            {"status": "archived"},
            {
                "status": next_status,
                "archived_at": None,
                "updated_at": _utcnow_iso(),
                **extra,
            },
        )
        if updated is None:
            raise HTTPException(409, "Target changed concurrently. Reload and try again.")
        return updated

    @result.post("/targets/{target_id}/rebind")
    async def rebind_to_current_revision(target_id: str) -> dict[str, Any]:
        """Rebind a discovery candidate or pinned target to the current branch HEAD revision."""
        target = store.get_target(target_id)
        if target is None:
            raise HTTPException(404, "Unknown deployment target.")
        if target["status"] == "verifying":
            raise HTTPException(409, "Cannot rebind while verification is in progress.")
        if target["status"] == "archived" or (
            target["status"] == "superseded" and not target.get("superseded_on_revision")
        ):
            raise HTTPException(409, "This record cannot be rebound. Review the current deployment target.")

        repo = str(target["repo"]).lower()
        branch = str(target["branch"])
        engine = str(target.get("engine") or "terraform")
        root_dir = str(target.get("root_dir") or ".")

        repo_id, current, paths, file_contents = await inventory_tree(settings, repo, branch, fetch_contents=True)
        if target.get("repo_id") and repo_id != target["repo_id"]:
            raise HTTPException(409, "Repository identity changed. Run discovery again.")

        repo_tree = _build_repo_tree(repo, branch, current, paths, file_contents)
        discovered_units = discover_repo(repo_tree)
        matches = [d for d in discovered_units if d.unit.engine == engine and d.unit.path == root_dir]
        unit_name = target.get("unit_name") or "default"
        matched = next((d for d in matches if (d.unit.suggested_workspace or "default") == unit_name
                        and _inferred_key(d) == target.get("inferred_key", "")), None)
        if matched is None:
            workspace_matches = [d for d in matches if d.unit.suggested_workspace == target.get("workspace")]
            file_matches = [d for d in workspace_matches
                            if d.unit.prefill.get("var_files", []) == target.get("variable_files", [])]
            if len(file_matches) == 1:
                matched = file_matches[0]
            elif len(workspace_matches) == 1:
                matched = workspace_matches[0]
        if matched is None and len(matches) == 1 and not target.get("inferred_key"):
            matched = matches[0]
        if matched is None:
            raise HTTPException(409, f"Deployment unit is missing at revision {current[:8]}. Discover the repository again.")

        if target["status"] in _ACTIVE_TARGET_STATUSES and current == target["revision"]:
            raise HTTPException(409, "This deployment target is already pinned to the current revision.")

        new_record = _build_candidate_record(
            repo_id=repo_id,
            repo=repo,
            branch=branch,
            revision=current,
            discovered=matched,
            ai_note="",
            carry_over=target,
            multiple_for_workspace=sum(d.unit.suggested_workspace == matched.unit.suggested_workspace for d in matches) > 1,
            hub_account_id=settings.hub_account_id, role_prefix=settings.role_prefix,
        )
        if target["status"] in _ACTIVE_TARGET_STATUSES:
            new_record["rebind_target_id"] = target_id
            new_record["rebind_from_revision"] = target["revision"]
        store.insert_targets([new_record])
        saved = store.get_target(new_record["id"])
        if not saved or saved["status"] not in _CANDIDATE_STATUSES:
            raise HTTPException(409, "The current candidate has already been approved or archived. Refresh the list.")
        if target["status"] in _ACTIVE_TARGET_STATUSES and saved.get("rebind_target_id") != target_id:
            saved = store.transition_target(saved["id"], saved, {
                "rebind_target_id": target_id, "rebind_from_revision": target["revision"],
                **{key: new_record[key] for key in _CARRY_OVER_FIELDS if key in new_record},
                "provenance": new_record.get("provenance"),
            })
            if saved is None:
                raise HTTPException(409, "The current candidate changed. Refresh and try again.")
        if new_record["id"] != target_id and target["status"] in _CANDIDATE_STATUSES:
            store.transition_target(target_id, target, {
                "status": "superseded",
                "superseded_by": new_record["id"],
                "superseded_on_revision": current,
                "superseded_at": _utcnow_iso(),
            })
        return saved

    return result
