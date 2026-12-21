"""Application configuration via environment variables (.env) and runtime updates."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Load .env into os.environ so boto3, Strands BedrockModel and AWS MCP servers
# immediately see AWS_* variables.
load_dotenv(override=False)

DEFAULT_INVESTIGATION_MODEL_ID = "apac.amazon.nova-pro-v1:0"
DEFAULT_PATCHER_MODEL_ID = "in.moonshotai.kimi-k3.1"
BEDROCK_MODELS = {
    DEFAULT_INVESTIGATION_MODEL_ID: ("Amazon Nova Pro · APAC", "ap-south-1"),
    "apac.amazon.nova-lite-v1:0": ("Amazon Nova Lite · APAC", "ap-south-1"),
}
PATCHER_MODELS = {
    DEFAULT_PATCHER_MODEL_ID: ("Kimi K3.1 · India", "ap-south-1"),
    "minimax.minimax-m2.5": ("MiniMax M2.5 · Mumbai", "ap-south-1"),
    "in.moonshotai.kimi-k3": ("Kimi K3 · India", "ap-south-1"),
}


def _merge_model_catalog(
    base: dict[str, tuple[str, str]],
    raw_json: str,
) -> dict[str, tuple[str, str]]:
    catalog = dict(base)
    if raw_json.strip():
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for mid, entry in parsed.items():
                    if isinstance(mid, str) and mid.strip() and isinstance(entry, (list, tuple)) and len(entry) >= 2:
                        catalog[mid.strip()] = (str(entry[0]), str(entry[1]))
        except ValueError:
            pass
    return catalog


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="BALLAST_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    database_url: str = "sqlite:///./ballast.db"
    operation_table: str = ""  # Shared DynamoDB registry on Fargate; SQLite for local use.

    # Target IaC repository (GitHub + local path fallback)
    github_repo: str = "TumblerWarren/AWS-MSP"  # owner/repo
    github_token: str = ""
    github_default_branch: str = "master"
    central_runner_repo: str = ""  # Defaults to github_repo when unset
    workflows_ref: str = Field(default="", pattern=r"^(?:[0-9a-f]{40})?$")
    default_terraform_version: str = "1.10.5"
    terraform_repositories: dict[str, str] = Field(default_factory=dict)
    terraform_roots: list[str] = Field(default_factory=list)
    local_infra_repo_path: str = ""
    dry_run_github: bool = False
    drift_report_bucket: str = ""  # The approvals bucket: PR approval records and restore authorizations are written here
    api_token: str = ""  # Engineer password and API credential
    agent_token: str = ""  # Preparation-only bearer credential
    login_username: str = "admin"
    allow_insecure_local: bool = False  # Must be explicitly enabled to run without BALLAST_API_TOKEN
    demo_mode: bool = False  # Explicit opt-in for client-supplied verification plans (BALLAST_DEMO_MODE)

    # AWS credentials (supports static IAM key+secret OR temporary key+secret+session_token)
    aws_region: str = Field(
        default="ap-south-1",
        validation_alias=AliasChoices("BALLAST_AWS_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"),
    )
    aws_access_key_id: str = Field(
        default="",
        validation_alias=AliasChoices("BALLAST_AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID"),
    )
    aws_secret_access_key: str = Field(
        default="",
        validation_alias=AliasChoices("BALLAST_AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY"),
    )
    aws_session_token: str = Field(
        default="",
        validation_alias=AliasChoices("BALLAST_AWS_SESSION_TOKEN", "AWS_SESSION_TOKEN"),
    )
    hub_account_id: str = ""
    role_prefix: str = "ballast-"
    organization_id: str = ""

    # Strands Investigation Agent (AWS Bedrock + pinned AWS Labs MCP servers)
    bedrock_region: str = ""
    strands_model_id: str = DEFAULT_INVESTIGATION_MODEL_ID
    bedrock_models_json: str = ""
    aws_mcp_enabled: bool = True
    # Change-source attribution: CloudTrail write events for a finding, looked up from this long before it was created.
    change_source_enabled: bool = True
    change_source_lookback_hours: int = 168
    # Unmanaged-resource discovery: an account is scanned only while every target in it has a managed inventory
    # from a trusted scan no older than this. ``discovery_exclude_patterns`` are fnmatch patterns on a resource ARN.
    discovery_max_inventory_age_hours: int = 48
    discovery_exclude_patterns: list[str] = Field(default_factory=list)
    # Where discovery lists live resources. "cloud-control" lists the supported types live (Resource Explorer indexes in the
    # background, so a deleted resource can stay listed for about an hour). "resource-explorer" and "auto" use the local index
    # of the region when there is one and Cloud Control otherwise; what Resource Explorer lists is verified with GetResource.
    discovery_source: Literal["cloud-control", "resource-explorer", "auto"] = "cloud-control"
    # CloudTrail delivers events 5 to 15 minutes late: an open finding younger than this whose attribution came back "none" or
    # "unavailable" is attributed again on later discovery runs (unmanaged resources) and syncs (drift).
    attribution_retry_hours: int = 24
    aws_api_mcp_version: str = "1.6.1"
    cloudtrail_mcp_version: str = "0.1.2"

    # OpenAI Agents SDK Patcher (Bedrock Chat Completions)
    patcher_model_id: str = DEFAULT_PATCHER_MODEL_ID
    patcher_bedrock_region: str = ""
    patcher_models_json: str = ""
    patcher_sandbox_backend: Literal["disabled", "docker"] = "disabled"
    patcher_sandbox_image: str = "ballast-terraform-sandbox:1.10.5"

    def available_bedrock_models(self) -> dict[str, tuple[str, str]]:
        return _merge_model_catalog(BEDROCK_MODELS, self.bedrock_models_json)

    def available_patcher_models(self) -> dict[str, tuple[str, str]]:
        return _merge_model_catalog(PATCHER_MODELS, self.patcher_models_json)

    def resolve_bedrock_model(self, selected_id: str | None = None) -> tuple[str, str]:
        catalog = self.available_bedrock_models()
        if selected_id and selected_id in catalog:
            region = catalog[selected_id][1]
            if selected_id == self.strands_model_id and self.bedrock_region:
                region = self.bedrock_region
            return selected_id, region
        default_id = self.strands_model_id
        if default_id in catalog:
            return default_id, self.bedrock_region or catalog[default_id][1]
        return DEFAULT_INVESTIGATION_MODEL_ID, catalog[DEFAULT_INVESTIGATION_MODEL_ID][1]

    def resolve_patcher_model(self, selected_id: str | None = None) -> tuple[str, str]:
        catalog = self.available_patcher_models()
        default_id = self.patcher_model_id
        region_override = self.patcher_bedrock_region
        if default_id not in catalog:
            default_id = DEFAULT_PATCHER_MODEL_ID
            region_override = ""
        model_id = selected_id if selected_id in catalog else default_id
        return model_id, region_override or catalog[model_id][1]

    @property
    def resolved_central_runner_repo(self) -> str:
        return (self.central_runner_repo or self.github_repo).strip().lower()

    @property
    def github_configured(self) -> bool:
        return bool(self.github_repo and self.github_token and not self.dry_run_github)

    @property
    def registered_repositories(self) -> dict[str, str]:
        repos = {repo.lower(): branch for repo, branch in self.terraform_repositories.items()}
        if self.github_repo:
            repos.setdefault(self.github_repo.strip().lower(), self.github_default_branch)
        return repos

    @property
    def resolved_local_infra_path(self) -> Path | None:
        raw = self.local_infra_repo_path.strip()
        if not raw:
            return None
        base = Path(__file__).resolve().parent.parent
        return (base / raw).resolve()

    def sync_aws_env(self) -> None:
        """Propagate configured AWS credentials into os.environ for SDKs and subprocesses."""
        if self.aws_region:
            os.environ["AWS_REGION"] = self.aws_region
            os.environ["AWS_DEFAULT_REGION"] = self.aws_region
        if self.aws_access_key_id and self.aws_secret_access_key:
            os.environ["AWS_ACCESS_KEY_ID"] = self.aws_access_key_id.strip()
            os.environ["AWS_SECRET_ACCESS_KEY"] = self.aws_secret_access_key.strip()
            if self.aws_session_token.strip():
                os.environ["AWS_SESSION_TOKEN"] = self.aws_session_token.strip()
            else:
                # When using a permanent IAM Access Key + Secret without a session token,
                # make sure any stale AWS_SESSION_TOKEN is removed.
                os.environ.pop("AWS_SESSION_TOKEN", None)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.sync_aws_env()
    return s
