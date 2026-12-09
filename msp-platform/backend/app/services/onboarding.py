"""Discover immutable GitHub trees and record reviewed Terraform deployment bindings."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any, Literal
from urllib.parse import quote

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..config import Settings
from ..store import Store


class DiscoverRequest(BaseModel):
    repo: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$", max_length=160)
    branch: str = Field(min_length=1, max_length=255)

    @field_validator("repo", "branch")
    @classmethod
    def safe_segments(cls, value: str) -> str:
        if any(part in {"", ".", ".."} for part in value.split("/")) or any(c in value for c in "\\?#%"):
            raise ValueError("Invalid repository or branch.")
        return value


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    environment: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    workspace: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,89}$")
    account_id: str = Field(pattern=r"^[0-9]{12}$")
    region: str = Field(pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]+$")
    state_locator: str = Field(pattern=r"^s3://[a-z0-9][a-z0-9.-]+/[A-Za-z0-9_./=-]+$", max_length=1100)
    plan_role_arn: str = Field(pattern=r"^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$", max_length=512)
    apply_role_arn: str = Field(default="", max_length=512)
    terraform_version: str = Field(default="", max_length=32)
    workspace_key_prefix: str = Field(default="env:", max_length=128)
    runner: Literal["central", "existing"]
    variable_files: list[str] = Field(default_factory=list, max_length=32)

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


async def github_json(client: httpx.AsyncClient, route: str, params: dict | None = None) -> dict:
    try:
        response = await client.get(route, params=params)
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"GitHub returned {exc.response.status_code} while reading the repository. Check repository access and branch.") from exc
    except httpx.RequestError as exc:
        raise HTTPException(502, "GitHub could not be reached for repository discovery.") from exc


async def inventory(settings: Settings, repo: str, branch: str) -> tuple[int, str, set[str]]:
    if not settings.github_token.strip() or settings.dry_run_github:
        raise HTTPException(409, "Configure GitHub repository read access before discovery.")
    async with httpx.AsyncClient(
        base_url="https://api.github.com",
        timeout=30,
        headers={
            "Authorization": f"Bearer {settings.github_token.strip()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    ) as client:
        metadata = await github_json(client, f"/repos/{repo}")
        reference = await github_json(client, f"/repos/{repo}/branches/" + quote(branch, safe=""))
        revision = reference["commit"]["sha"]
        tree_sha = reference["commit"]["commit"]["tree"]["sha"]
        tree = await github_json(client, f"/repos/{repo}/git/trees/" + tree_sha, {"recursive": "1"})
    if tree.get("truncated"):
        raise HTTPException(422, "GitHub truncated this inventory. Discovery cannot verify full coverage.")
    paths = {entry["path"] for entry in tree["tree"] if entry["mode"] in {"100644", "100755"}}
    return metadata["id"], revision, paths


def identify(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()[:32]


def candidates(paths: set[str]) -> dict[str, list[str]]:
    roots: dict[str, list[str]] = {}
    for path in sorted(paths):
        if path.endswith((".tf", ".tf.json")) and ".terraform" not in PurePosixPath(path).parts:
            roots.setdefault(str(PurePosixPath(path).parent), []).append(path)
    return roots


def router(settings: Settings, store: Store) -> APIRouter:
    result = APIRouter(prefix="/api/onboarding")

    @result.get("/targets")
    def list_targets() -> list[dict[str, Any]]:
        return store.list_targets()

    @result.post("/discover")
    async def discover(body: DiscoverRequest) -> list[dict[str, Any]]:
        from .onboarding_ai import interpret_inventory

        repo = body.repo.lower()
        repo_id, revision, paths = await inventory(settings, repo, body.branch)
        roots = candidates(paths)
        notes = await interpret_inventory(settings, repo, revision, roots) if roots else {}
        records = [
            dict(id=identify("candidate", repo_id, body.branch, revision, root), repo=repo,
                 repo_id=repo_id, branch=body.branch, revision=revision, root_dir=root,
                 status="needs_input", evidence=files, ai_note=notes.get(root, ""))
            for root, files in roots.items()
        ]
        store.insert_targets(records)
        return [store.get_target(record["id"]) for record in records]

    @result.post("/targets/{target_id}/approve")
    async def approve(target_id: str, body: Approval) -> dict:
        candidate = store.get_target(target_id)
        if candidate is None:
            raise HTTPException(404, "Unknown discovery candidate.")
        if candidate["status"] != "needs_input" or body.revision != candidate["revision"]:
            raise HTTPException(409, "Select the current discovery candidate before approving.")
        repo_id, current, paths = await inventory(settings, candidate["repo"], candidate["branch"])
        if repo_id != candidate["repo_id"] or current != body.revision:
            raise HTTPException(409, "Repository identity or branch revision changed. Run discovery again.")
        for file in body.variable_files:
            if str(PurePosixPath(candidate["root_dir"]) / file) not in paths:
                raise HTTPException(422, f"Variable file is missing from this revision: {file}")
        binding = body.model_dump()
        if not binding.get("terraform_version"):
            binding["terraform_version"] = settings.default_terraform_version
        record_id = identify("target", repo_id, candidate["branch"], candidate["root_dir"], body.environment)
        record = {**candidate, **binding, "id": record_id, "status": "approved",
                  "approved_at": datetime.now(timezone.utc).isoformat(), "candidate_id": target_id}
        store.insert_targets([record])
        existing = store.get_target(record_id)
        if any(existing.get(k) != v for k, v in binding.items()):
            if existing["status"] == "verifying":
                raise HTTPException(409, "A verification is in progress for this target.")
            updated = store.transition_target(record_id, existing, {**record, "verification_id": None})
            if updated is None:
                raise HTTPException(409, "Target changed during approval. Refresh the target.")
            return updated
        return existing

    return result
