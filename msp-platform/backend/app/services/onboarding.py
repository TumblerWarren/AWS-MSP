"""Discover immutable GitHub trees, evaluate compatibility, and manage deployment target bindings."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from msp_adapters import (
    ENGINE_LABELS,
    RepoTree,
    discover_repo,
    get_adapter,
    is_registered,
)
from msp_adapters.detection import IGNORED_DISCOVERY_DIRS

from ..config import Settings
from ..store import Store

REQUIRED_CENTRAL_WORKFLOWS: tuple[str, ...] = (
    "verify-target.yml",
    "central-drift-check.yml",
    "central-pr-plan.yml",
    "central-restore.yml",
)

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
}

_CARRY_OVER_FIELDS: tuple[str, ...] = (
    "environment",
    "workspace",
    "account_id",
    "region",
    "state_locator",
    "plan_role_arn",
    "apply_role_arn",
    "terraform_version",
    "workspace_key_prefix",
    "variable_files",
    "engine_config",
)

_CANDIDATE_STATUSES = frozenset({"discovered", "discovered_blocked", "detected_unsupported", "needs_input"})
_ACTIVE_TARGET_STATUSES = frozenset({"approved", "verified", "verification_failed"})


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _field_error(field: str, message: str) -> HTTPException:
    return HTTPException(
        status_code=422,
        detail=[{"loc": ["body", field], "msg": message, "type": "value_error"}],
    )


def _map_adapter_error_to_field(message: str) -> str:
    low = message.lower()
    if "terraform_version" in low or "version must be" in low or "engine_version" in low:
        return "terraform_version"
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

    environment: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    workspace: str = Field(default="default", pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,89}$")
    account_id: str = Field(pattern=r"^[0-9]{12}$")
    region: str = Field(pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]+$")
    state_locator: str = Field(min_length=5, max_length=1100)
    plan_role_arn: str = Field(pattern=r"^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$", max_length=512)
    apply_role_arn: str = Field(default="", max_length=512)
    terraform_version: str = Field(default="", max_length=32)
    workspace_key_prefix: str = Field(default="env:", max_length=128)
    runner: str = Field(default="central", max_length=32)
    variable_files: list[str] = Field(default_factory=list, max_length=32)
    engine_config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("runner")
    @classmethod
    def check_runner(cls, value: str) -> str:
        norm = str(value or "").strip().lower()
        if norm == "existing":
            raise ValueError(
                "Existing CI workflow runner cannot be verified by MSP. Use MSP worker (central)."
            )
        if norm != "central":
            raise ValueError("Unsupported runner. Use MSP worker (central).")
        return norm

    @model_validator(mode="after")
    def check_binding(self):
        if self.plan_role_arn.split(":")[4] != self.account_id:
            raise ValueError("The plan role must belong to the expected account.")
        if self.apply_role_arn:
            if not re.fullmatch(r"^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$", self.apply_role_arn):
                raise ValueError("Invalid restore apply role ARN.")
            if self.apply_role_arn.split(":")[4] != self.account_id:
                raise ValueError("The apply role must belong to the expected account.")
        if self.terraform_version and not re.fullmatch(r"^\d+\.\d+\.\d+$", self.terraform_version):
            raise ValueError("Invalid Terraform version (expected X.Y.Z).")
        if self.workspace_key_prefix:
            if (
                ".." in self.workspace_key_prefix
                or self.workspace_key_prefix.startswith("/")
                or not re.fullmatch(r"^[A-Za-z0-9_./:-]+$", self.workspace_key_prefix)
            ):
                raise ValueError("Invalid workspace_key_prefix.")
        if len(set(self.variable_files)) != len(self.variable_files):
            raise ValueError("Variable files must be unique.")
        for path in self.variable_files:
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*\.tfvars(?:\.json)?", path) or any(
                p in {"", ".", ".."} for p in path.split("/")
            ):
                raise ValueError("Use a relative .tfvars or .tfvars.json file within the root.")
        return self


class Approval(_BaseBinding):
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")


class BindingUpdate(_BaseBinding):
    revision: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")


class RebindRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    draft: dict[str, Any] = Field(default_factory=dict)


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
        return False
    name = posix.name
    lower = name.lower()
    if lower in (
        "package-lock.json",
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
        ".terraform-version",
        ".opentofu-version",
        ".terraform.lock.hcl",
        "cdk.json",
        "cdk.context.json",
        "package.json",
        "samconfig.toml",
        "Pulumi.yaml",
        "Pulumi.yml",
        "app.py",
        "app.ts",
    ):
        return True
    if name.startswith("Pulumi.") and name.endswith((".yaml", ".yml")):
        return True
    if rel_path.endswith((".tf", ".tf.json", ".tofu", ".template")):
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
        return (1, path)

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
) -> tuple[int, str, set[str], dict[str, str]]:
    if not settings.github_token.strip() or settings.dry_run_github:
        raise HTTPException(409, "Configure GitHub repository read access before discovery.")
    async with httpx.AsyncClient(
        base_url="https://api.github.com",
        timeout=30,
        headers=_github_headers(settings.github_token),
    ) as client:
        metadata = await github_json(client, f"/repos/{repo}")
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
    if file_contents:
        def _read(rel: str) -> str:
            if rel not in file_contents:
                raise FileNotFoundError(rel)
            return file_contents[rel]

        reader = _read
    return RepoTree(repo=repo, branch=branch, revision=revision, files=frozenset(paths), reader=reader)


def identify(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()[:32]


def candidates(paths: set[str]) -> dict[str, list[str]]:
    roots: dict[str, list[str]] = {}
    for path in sorted(paths):
        if path.endswith((".tf", ".tf.json")) and ".terraform" not in PurePosixPath(path).parts:
            roots.setdefault(str(PurePosixPath(path).parent), []).append(path)
    return roots


def _status_for_discovered(supported: bool, overall_status: str) -> str:
    if not supported:
        return "detected_unsupported"
    if overall_status == "blocked":
        return "discovered_blocked"
    return "needs_input"


def _find_carry_over_source(
    store: Store,
    repo: str,
    root_dir: str,
    engine: str,
    workspace: str | None = None,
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
    matches: list[tuple[int, str, dict[str, Any]]] = []
    repo_low = repo.strip().lower()
    for item in store.list_targets():
        if (item.get("repo") or "").strip().lower() != repo_low:
            continue
        if (item.get("root_dir") or ".") != root_dir:
            continue
        if (item.get("engine") or "terraform") != engine:
            continue
        if workspace and item.get("workspace") and item.get("workspace") != workspace:
            # Allow carrying over from default if workspace wasn't set yet, otherwise prefer matching workspace
            pass
        has_binding = any(item.get(k) for k in ("environment", "account_id", "state_locator", "plan_role_arn"))
        if not has_binding:
            continue
        rank = priority.get(str(item.get("status") or ""), 9)
        ts = str(item.get("approved_at") or item.get("updated_at") or item.get("discovered_at") or "")
        matches.append((rank, ts, item))
    if not matches:
        return None
    matches.sort(key=lambda tup: (tup[0], tup[1]))
    # Within best rank, pick newest timestamp
    best_rank = matches[0][0]
    best_group = [m for m in matches if m[0] == best_rank]
    best_group.sort(key=lambda tup: tup[1], reverse=True)
    return best_group[0][2]


def _build_candidate_record(
    *,
    repo_id: int,
    repo: str,
    branch: str,
    revision: str,
    discovered: Any,
    ai_note: str,
    carry_over: dict[str, Any] | None,
    draft_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    unit = discovered.unit
    report_dict = discovered.compatibility.to_dict()
    status = _status_for_discovered(discovered.supported, report_dict["overall_status"])
    prefill = dict(unit.prefill or {})
    if prefill.get("state_bucket") and prefill.get("state_key") and not prefill.get("state_locator"):
        prefill["state_locator"] = f"s3://{prefill['state_bucket']}/{prefill['state_key']}"

    cand_id = identify(
        "candidate",
        repo_id,
        branch,
        revision,
        unit.engine,
        unit.path,
        unit.suggested_workspace,
    )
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

    # Populate non-auth defaults from repo prefill first
    if prefill.get("region"):
        record["region"] = prefill["region"]
    if prefill.get("state_locator"):
        record["state_locator"] = prefill["state_locator"]
    if prefill.get("workspace_key_prefix"):
        record["workspace_key_prefix"] = prefill["workspace_key_prefix"]
    if prefill.get("engine_version"):
        record["terraform_version"] = prefill["engine_version"]
    if prefill.get("var_files"):
        record["variable_files"] = list(prefill["var_files"])

    # Carry over operator-entered values from previous candidate/target for same repo+path+engine
    if discovered.supported and carry_over:
        for field in _CARRY_OVER_FIELDS:
            val = carry_over.get(field)
            if val not in (None, "", []):
                record[field] = val
        record["carried_from"] = carry_over["id"]

    # Optional in-progress draft overrides (from rebind after 409)
    if discovered.supported and draft_override:
        for field in _CARRY_OVER_FIELDS:
            if field in draft_override and draft_override[field] not in (None, ""):
                record[field] = draft_override[field]

    return record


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
            "Existing CI workflow runner cannot be verified by MSP. Use MSP worker (central).",
        )

    adapter = get_adapter(engine)
    raw: dict[str, Any] = {
        "engine": engine,
        "repo": repo,
        "branch": branch,
        "revision": revision,
        "path": root_dir,
        "environment": binding["environment"],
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
    if binding.get("apply_role_arn"):
        raw["apply_role_arn"] = binding["apply_role_arn"]
    if binding.get("engine_config"):
        raw["engine_config"] = dict(binding["engine_config"])

    try:
        return adapter.validate_binding(raw)
    except ValueError as exc:
        msg = str(exc)
        raise _field_error(_map_adapter_error_to_field(msg), msg) from exc


def _supersede_stale_candidates(
    store: Store,
    repo: str,
    branch: str,
    new_revision: str,
    new_records: list[dict[str, Any]],
) -> None:
    repo_low = repo.strip().lower()
    new_by_key = {
        (r["engine"], r["root_dir"], r.get("workspace") or "default"): r["id"]
        for r in new_records
    }
    now = _utcnow_iso()
    for existing in store.list_targets():
        if (existing.get("repo") or "").strip().lower() != repo_low or existing.get("branch") != branch:
            continue
        status = existing.get("status")
        if status in _CANDIDATE_STATUSES and existing.get("revision") != new_revision:
            key = (
                existing.get("engine") or "terraform",
                existing.get("root_dir") or ".",
                existing.get("workspace") or "default",
            )
            store.transition_target(
                existing["id"],
                {"status": status, "revision": existing.get("revision")},
                {
                    "status": "superseded",
                    "superseded_at": now,
                    "superseded_by": new_by_key.get(key, "rediscovered"),
                },
            )
        elif status in _ACTIVE_TARGET_STATUSES:
            moved = existing.get("revision") != new_revision
            if existing.get("latest_branch_revision") != new_revision or existing.get("branch_moved") != moved:
                store.transition_target(
                    existing["id"],
                    {"status": status},
                    {"latest_branch_revision": new_revision, "branch_moved": moved},
                )


async def evaluate_prerequisites(settings: Settings) -> dict[str, Any]:
    """Evaluate all onboarding prerequisites and return structured checks with fix hints."""
    checks: list[dict[str, Any]] = []

    # 1. Authentication enabled
    auth_ok = bool(settings.api_token.strip())
    checks.append(
        {
            "id": "auth_enabled",
            "title": "MSP authentication enabled",
            "status": "pass" if auth_ok else "fail",
            "message": (
                "Operator authentication (MSP_API_TOKEN) is active."
                if auth_ok
                else "MSP_API_TOKEN is not configured; onboarding routes are locked."
            ),
            "fix_hint": (
                ""
                if auth_ok
                else "Set MSP_API_TOKEN in the backend environment and restart MSP before onboarding repositories."
            ),
        }
    )

    # 2. GitHub token present and DRY_RUN off
    has_token = bool(settings.github_token.strip())
    dry_run = bool(settings.dry_run_github)
    gh_ok = has_token and not dry_run
    if not has_token:
        gh_msg = "GitHub access token is missing."
        gh_hint = "Configure a GitHub token on the Credentials page (or set MSP_GITHUB_TOKEN)."
    elif dry_run:
        gh_msg = "GitHub DRY_RUN mode (MSP_DRY_RUN_GITHUB=true) is enabled."
        gh_hint = "Disable MSP_DRY_RUN_GITHUB so MSP can inspect repositories and dispatch verification runs."
    else:
        gh_msg = "GitHub token is configured and live API access is enabled."
        gh_hint = ""
    checks.append(
        {
            "id": "github_access",
            "title": "GitHub access configured (DRY_RUN off)",
            "status": "pass" if gh_ok else "fail",
            "message": gh_msg,
            "fix_hint": gh_hint,
        }
    )

    central_repo = settings.resolved_central_runner_repo
    local_plan_roles = (
        os.environ.get("MSP_APPROVED_PLAN_ROLES", "").strip()
        or os.environ.get("MSP_APPROVED_ROLES", "").strip()
        or os.environ.get("MSP_APPROVED_ROLE", "").strip()
    )

    # 3 & 4: Central runner repo/workflows + Plan role allow-list
    if not central_repo:
        checks.append(
            {
                "id": "central_runner_workflows",
                "title": "Central runner repository & workflows",
                "status": "fail",
                "message": "Central runner repository is not configured.",
                "fix_hint": "Set MSP_CENTRAL_RUNNER_REPO (or MSP_GITHUB_REPO) to the repository containing MSP's central workflows.",
            }
        )
        checks.append(
            {
                "id": "plan_role_allowlist",
                "title": "Plan role allow-list configured",
                "status": "pass" if local_plan_roles else "fail",
                "message": (
                    "Plan role allow-list is configured in the local environment."
                    if local_plan_roles
                    else "Cannot verify MSP_APPROVED_PLAN_ROLES / MSP_APPROVED_ROLES without a central runner repo."
                ),
                "fix_hint": (
                    ""
                    if local_plan_roles
                    else "Set MSP_APPROVED_PLAN_ROLES or MSP_APPROVED_ROLES as a GitHub Actions variable on the central runner repository."
                ),
            }
        )
        return {
            "ready": all(c["status"] != "fail" for c in checks),
            "central_runner_repo": central_repo,
            "checks": checks,
        }

    if not gh_ok:
        checks.append(
            {
                "id": "central_runner_workflows",
                "title": "Central runner repository & workflows",
                "status": "warn",
                "message": f"Skipped remote workflow check for {central_repo} until GitHub access is configured.",
                "fix_hint": "Configure GitHub access above to verify verify-target.yml and central runner workflows.",
            }
        )
        checks.append(
            {
                "id": "plan_role_allowlist",
                "title": "Plan role allow-list configured",
                "status": "pass" if local_plan_roles else "warn",
                "message": (
                    "Plan role allow-list is configured in the local environment."
                    if local_plan_roles
                    else f"Skipped GitHub Actions variable check on {central_repo} until GitHub access is configured."
                ),
                "fix_hint": (
                    ""
                    if local_plan_roles
                    else f"Ensure MSP_APPROVED_PLAN_ROLES or MSP_APPROVED_ROLES is configured on {central_repo}."
                ),
            }
        )
        return {
            "ready": all(c["status"] != "fail" for c in checks),
            "central_runner_repo": central_repo,
            "checks": checks,
        }

    async with httpx.AsyncClient(
        base_url="https://api.github.com",
        timeout=10,
        headers=_github_headers(settings.github_token),
    ) as client:
        # Check central runner workflows
        wf_status = "fail"
        wf_msg = ""
        wf_hint = ""
        try:
            wf_resp = await client.get(f"/repos/{central_repo}/actions/workflows", params={"per_page": 100})
            if wf_resp.status_code == 200:
                wf_paths = {
                    PurePosixPath(str(item.get("path") or "")).name
                    for item in (wf_resp.json().get("workflows") or [])
                    if isinstance(item, dict)
                }
                missing = [wf for wf in REQUIRED_CENTRAL_WORKFLOWS if wf not in wf_paths]
                if not missing:
                    wf_status = "pass"
                    wf_msg = f"All {len(REQUIRED_CENTRAL_WORKFLOWS)} MSP worker workflows found in {central_repo}."
                else:
                    wf_status = "fail"
                    wf_msg = f"Missing workflow(s) in {central_repo}: {', '.join(missing)}."
                    wf_hint = (
                        f"Commit {', '.join(missing)} under .github/workflows/ on the default branch of {central_repo}."
                    )
            else:
                wf_status = "fail"
                wf_msg = f"Could not inspect workflows in {central_repo} (GitHub HTTP {wf_resp.status_code})."
                wf_hint = f"Verify MSP_CENTRAL_RUNNER_REPO ({central_repo}) exists and the GitHub token has Actions read permission."
        except httpx.RequestError:
            wf_status = "warn"
            wf_msg = f"GitHub could not be reached while checking workflows in {central_repo}."
            wf_hint = "Check network connectivity to api.github.com and retry."

        checks.append(
            {
                "id": "central_runner_workflows",
                "title": "Central runner repository & workflows",
                "status": wf_status,
                "message": wf_msg,
                "fix_hint": wf_hint,
            }
        )

        # Check plan role allow-list (local env OR GitHub Actions variables/secrets on central_repo)
        if local_plan_roles:
            checks.append(
                {
                    "id": "plan_role_allowlist",
                    "title": "Plan role allow-list configured",
                    "status": "pass",
                    "message": "Plan role allow-list is configured via MSP_APPROVED_PLAN_ROLES / MSP_APPROVED_ROLES.",
                    "fix_hint": "",
                }
            )
        else:
            role_status = "fail"
            role_msg = ""
            role_hint = ""
            found_sources: list[str] = []
            saw_forbidden = False
            saw_ok = False
            try:
                var_endpoints = [
                    f"/repos/{central_repo}/actions/variables",
                    f"/repos/{central_repo}/environments/msp-onboarding/variables",
                ]
                sec_endpoints = [
                    f"/repos/{central_repo}/actions/secrets",
                    f"/repos/{central_repo}/environments/msp-onboarding/secrets",
                ]
                for ep in var_endpoints:
                    r = await client.get(ep, params={"per_page": 100})
                    if r.status_code == 200:
                        saw_ok = True
                        for item in r.json().get("variables") or []:
                            name = str(item.get("name") or "")
                            val = str(item.get("value") or "").strip()
                            if name in ("MSP_APPROVED_PLAN_ROLES", "MSP_APPROVED_ROLES") and val:
                                found_sources.append(name)
                    elif r.status_code == 403:
                        saw_forbidden = True
                for ep in sec_endpoints:
                    r = await client.get(ep, params={"per_page": 100})
                    if r.status_code == 200:
                        saw_ok = True
                        for item in r.json().get("secrets") or []:
                            name = str(item.get("name") or "")
                            if name in ("AWS_CI_PLAN_ROLE_ARN", "AWS_CI_ROLE_ARN"):
                                found_sources.append(f"secret:{name}")
                    elif r.status_code == 403:
                        saw_forbidden = True

                if found_sources:
                    unique = ", ".join(dict.fromkeys(found_sources))
                    role_status = "pass"
                    role_msg = f"Plan role allow-list configured on {central_repo} ({unique})."
                elif saw_ok and not saw_forbidden:
                    role_status = "fail"
                    role_msg = (
                        f"No plan role allow-list (MSP_APPROVED_PLAN_ROLES / MSP_APPROVED_ROLES) found on {central_repo}."
                    )
                    role_hint = (
                        f"Add GitHub Actions variable MSP_APPROVED_PLAN_ROLES (or MSP_APPROVED_ROLES) on {central_repo} "
                        "containing the allowed read-only IAM role ARNs."
                    )
                else:
                    role_status = "warn"
                    role_msg = (
                        f"Could not inspect GitHub Actions variables on {central_repo} (insufficient token permissions)."
                    )
                    role_hint = (
                        f"Grant Actions variables read access or confirm MSP_APPROVED_PLAN_ROLES / MSP_APPROVED_ROLES "
                        f"is configured in {central_repo} Settings -> Secrets and variables -> Actions."
                    )
            except httpx.RequestError:
                role_status = "warn"
                role_msg = f"GitHub could not be reached while checking plan role allow-list on {central_repo}."
                role_hint = "Check network connectivity and retry."

            checks.append(
                {
                    "id": "plan_role_allowlist",
                    "title": "Plan role allow-list configured",
                    "status": role_status,
                    "message": role_msg,
                    "fix_hint": role_hint,
                }
            )

    return {
        "ready": all(c["status"] != "fail" for c in checks),
        "central_runner_repo": central_repo,
        "checks": checks,
    }


def prerequisites_router(settings: Settings) -> APIRouter:
    """Mounted behind require_api_token (not require_onboarding_auth) so auth status is visible."""
    routes = APIRouter(prefix="/api/onboarding")

    @routes.get("/prerequisites")
    async def get_prerequisites() -> dict[str, Any]:
        return await evaluate_prerequisites(settings)

    return routes


def router(settings: Settings, store: Store) -> APIRouter:
    result = APIRouter(prefix="/api/onboarding")

    @result.get("/targets")
    def list_targets(
        include_superseded: bool = False,
        include_archived: bool = True,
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

        evidence_by_key = {
            f"{d.unit.engine}:{d.unit.path}": list(d.unit.evidence_files)
            for d in discovered_units
            if d.supported
        }
        # Also key by path for backward compatibility with AI prompt responses
        evidence_by_path = {
            d.unit.path: list(d.unit.evidence_files)
            for d in discovered_units
            if d.supported
        }
        notes = await interpret_inventory(settings, repo, revision, evidence_by_path) if evidence_by_path else {}

        records: list[dict[str, Any]] = []
        for item in discovered_units:
            carry = (
                _find_carry_over_source(store, repo, item.unit.path, item.unit.engine, item.unit.suggested_workspace)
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
                )
            )

        _ = evidence_by_key
        if records:
            store.insert_targets(records)
        _supersede_stale_candidates(store, repo, body.branch, revision, records)
        return [store.get_target(record["id"]) or record for record in records]

    @result.post("/check-revisions")
    async def check_revisions() -> list[dict[str, Any]]:
        """Check GitHub branch heads for active pinned targets and update branch_moved indicators."""
        targets = store.list_targets()
        active_pinned = [t for t in targets if t.get("status") in _ACTIVE_TARGET_STATUSES and t.get("repo") and t.get("branch")]
        if not active_pinned or not settings.github_token.strip() or settings.dry_run_github:
            return [t for t in targets if t.get("status") != "superseded"]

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
                    {"status": t["status"]},
                    {"latest_branch_revision": latest, "branch_moved": moved},
                )

        return [t for t in store.list_targets() if t.get("status") != "superseded"]

    @result.post("/targets/{target_id}/approve")
    async def approve(target_id: str, body: Approval) -> dict[str, Any]:
        candidate = store.get_target(target_id)
        if candidate is None:
            raise HTTPException(404, "Unknown discovery candidate.")

        engine = str(candidate.get("engine") or "terraform")
        if candidate["status"] == "detected_unsupported" or not is_registered(engine):
            label = ENGINE_LABELS.get(engine, engine)
            raise _field_error("engine", f"{label} engine is detected but not yet enabled for onboarding.")
        if candidate["status"] == "discovered_blocked":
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
            raise HTTPException(
                409,
                detail={
                    "code": "branch_revision_changed",
                    "message": (
                        f"Branch '{candidate['branch']}' moved from {body.revision[:8]} to {current[:8]}. "
                        "Rebind to the current revision to keep your form values."
                    ),
                    "current_revision": current,
                    "candidate_revision": body.revision,
                },
            )

        for file in body.variable_files:
            rel = file if candidate["root_dir"] == "." else str(PurePosixPath(candidate["root_dir"]) / file)
            if rel not in paths:
                raise _field_error("variable_files", f"Variable file is missing from this revision: {file}")

        binding = body.model_dump()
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

        record_id = (
            identify("target", repo_id, candidate["branch"], candidate["root_dir"], body.environment)
            if engine == "terraform"
            else identify("target", repo_id, candidate["branch"], engine, candidate["root_dir"], body.environment)
        )
        now = _utcnow_iso()
        new_fields: dict[str, Any] = {
            **candidate,
            **binding,
            **_CLEARED_VERIFICATION_FIELDS,
            "id": record_id,
            "engine": engine,
            "engine_supported": True,
            "engine_config": dict(bound.engine_config),
            "status": "approved",
            "approved_at": now,
            "updated_at": now,
            "candidate_id": target_id,
            "latest_branch_revision": current,
            "branch_moved": False,
        }

        existing = store.get_target(record_id)
        if existing is None:
            store.insert_targets([new_fields])
            saved = store.get_target(record_id) or new_fields
        else:
            if existing["status"] == "verifying":
                raise HTTPException(409, "A verification is in progress for this target.")
            updated = store.transition_target(record_id, existing, new_fields)
            if updated is None:
                raise HTTPException(409, "Target changed during approval. Refresh the target.")
            saved = updated

        # Mark the consumed discovery candidate as superseded so it does not linger in the active list
        if target_id != record_id:
            store.transition_target(
                target_id,
                {"status": "needs_input"},
                {"status": "superseded", "superseded_by": record_id, "superseded_at": now},
            )
        return saved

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

        # If variable_files changed and GitHub is configured, verify they exist at pinned revision
        prev_vars = list(target.get("variable_files") or [])
        if binding["variable_files"] and binding["variable_files"] != prev_vars and settings.github_configured:
            try:
                _, _, paths = await inventory(settings, target["repo"], target["branch"])
                for vf in binding["variable_files"]:
                    rel = vf if target["root_dir"] == "." else str(PurePosixPath(target["root_dir"]) / vf)
                    if rel not in paths:
                        raise _field_error("variable_files", f"Variable file is missing from repository: {vf}")
            except HTTPException as exc:
                if exc.status_code == 422:
                    raise

        now = _utcnow_iso()
        changes = {
            **binding,
            **_CLEARED_VERIFICATION_FIELDS,
            "engine": engine,
            "engine_config": dict(bound.engine_config),
            "status": "approved",
            "updated_at": now,
        }
        updated = store.transition_target(
            target_id,
            {"status": target["status"], "revision": target["revision"]},
            changes,
        )
        if updated is None:
            raise HTTPException(409, "Target changed concurrently. Reload and try again.")
        return updated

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
            {"status": target["status"]},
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

        has_binding = bool(target.get("account_id") and target.get("plan_role_arn"))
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
    async def rebind_to_current_revision(target_id: str, body: RebindRequest | None = None) -> dict[str, Any]:
        """Rebind a discovery candidate or pinned target to the current branch HEAD revision."""
        target = store.get_target(target_id)
        if target is None:
            raise HTTPException(404, "Unknown deployment target.")
        if target["status"] == "verifying":
            raise HTTPException(409, "Cannot rebind while verification is in progress.")
        if target["status"] in ("archived", "superseded"):
            raise HTTPException(409, "Archived or superseded records cannot be rebound.")

        repo = str(target["repo"]).lower()
        branch = str(target["branch"])
        engine = str(target.get("engine") or "terraform")
        root_dir = str(target.get("root_dir") or ".")

        repo_id, current, paths, file_contents = await inventory_tree(settings, repo, branch, fetch_contents=True)
        if target.get("repo_id") and repo_id != target["repo_id"]:
            raise HTTPException(409, "Repository identity changed. Run discovery again.")

        repo_tree = _build_repo_tree(repo, branch, current, paths, file_contents)
        discovered_units = discover_repo(repo_tree)
        matched = next(
            (d for d in discovered_units if d.unit.engine == engine and d.unit.path == root_dir),
            None,
        )
        if matched is None:
            raise HTTPException(
                409,
                f"Unit '{root_dir}' ({engine}) was not found at the current revision {current[:8]}.",
            )

        # Case 1: Rebinding a discovery candidate (e.g., after 409 branch push during approval)
        if target["status"] in _CANDIDATE_STATUSES:
            draft = body.draft if body else {}
            new_record = _build_candidate_record(
                repo_id=repo_id,
                repo=repo,
                branch=branch,
                revision=current,
                discovered=matched,
                ai_note=str(target.get("ai_note") or ""),
                carry_over=target,
                draft_override=draft,
            )
            store.insert_targets([new_record])
            if new_record["id"] != target_id:
                store.transition_target(
                    target_id,
                    {"status": target["status"]},
                    {
                        "status": "superseded",
                        "superseded_by": new_record["id"],
                        "superseded_at": _utcnow_iso(),
                    },
                )
            return store.get_target(new_record["id"]) or new_record

        # Case 2: Rebinding an approved / verified / verification_failed pinned target
        report_dict = matched.compatibility.to_dict()
        if report_dict["overall_status"] == "blocked":
            raise HTTPException(
                409,
                detail={
                    "code": "compatibility_blocked",
                    "message": (
                        f"Cannot rebind to revision {current[:8]} because compatibility blockers were found."
                    ),
                    "compatibility": report_dict,
                },
            )
        for vf in target.get("variable_files") or []:
            rel = vf if root_dir == "." else str(PurePosixPath(root_dir) / vf)
            if rel not in paths:
                raise _field_error("variable_files", f"Variable file is missing at revision {current[:8]}: {vf}")

        changes = {
            **_CLEARED_VERIFICATION_FIELDS,
            "revision": current,
            "latest_branch_revision": current,
            "branch_moved": False,
            "evidence": list(matched.unit.evidence_files),
            "prefill": dict(matched.unit.prefill or {}),
            "compatibility": report_dict,
            "status": "approved",
            "updated_at": _utcnow_iso(),
        }
        updated = store.transition_target(
            target_id,
            {"status": target["status"], "revision": target["revision"]},
            changes,
        )
        if updated is None:
            raise HTTPException(409, "Target changed concurrently. Reload and try again.")
        return updated

    return result
