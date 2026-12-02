"""Application configuration via environment variables (.env) and runtime updates."""

from __future__ import annotations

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


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MSP_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    database_url: str = "sqlite:///./msp.db"
    operation_table: str = ""  # Shared DynamoDB registry on Fargate; SQLite for local use.

    # Target IaC repository (GitHub + local path fallback)
    github_repo: str = "TumblerWarren/AWS-MSP"  # owner/repo
    github_token: str = ""
    github_default_branch: str = "master"
    terraform_repositories: dict[str, str] = Field(default_factory=dict)
    terraform_roots: list[str] = Field(default_factory=list)
    local_infra_repo_path: str = "../../msp-sandbox-infra"
    dry_run_github: bool = False
    drift_report_bucket: str = ""
    api_token: str = ""  # Operator password and automation bearer secret (MSP_API_TOKEN)
    login_username: str = "admin"

    # AWS credentials (supports static IAM key+secret OR temporary key+secret+session_token)
    aws_region: str = Field(
        default="ap-south-1",
        validation_alias=AliasChoices("MSP_AWS_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"),
    )
    aws_access_key_id: str = Field(
        default="",
        validation_alias=AliasChoices("MSP_AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID"),
    )
    aws_secret_access_key: str = Field(
        default="",
        validation_alias=AliasChoices("MSP_AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY"),
    )
    aws_session_token: str = Field(
        default="",
        validation_alias=AliasChoices("MSP_AWS_SESSION_TOKEN", "AWS_SESSION_TOKEN"),
    )
    investigator_role_arn: str = ""

    # Strands Investigation Agent (AWS Bedrock + pinned AWS Labs MCP servers)
    bedrock_region: str = ""
    strands_model_id: str = DEFAULT_INVESTIGATION_MODEL_ID
    aws_mcp_enabled: bool = True
    aws_api_mcp_version: str = "1.6.1"
    cloudtrail_mcp_version: str = "0.1.2"

    # OpenAI Agents SDK Patcher (Bedrock Chat Completions)
    patcher_model_id: str = DEFAULT_PATCHER_MODEL_ID
    patcher_bedrock_region: str = ""
    patcher_sandbox_backend: Literal["disabled", "docker"] = "disabled"
    patcher_sandbox_image: str = "msp-terraform-sandbox:1.10.5"

    def resolve_bedrock_model(self, selected_id: str | None = None) -> tuple[str, str]:
        if selected_id and selected_id in BEDROCK_MODELS:
            return selected_id, BEDROCK_MODELS[selected_id][1]
        default_id = self.strands_model_id
        if default_id in BEDROCK_MODELS:
            return default_id, self.bedrock_region or BEDROCK_MODELS[default_id][1]
        return DEFAULT_INVESTIGATION_MODEL_ID, BEDROCK_MODELS[DEFAULT_INVESTIGATION_MODEL_ID][1]

    def resolve_patcher_model(self, selected_id: str | None = None) -> tuple[str, str]:
        default_id = self.patcher_model_id
        region_override = self.patcher_bedrock_region
        if default_id not in PATCHER_MODELS:
            default_id = DEFAULT_PATCHER_MODEL_ID
            region_override = ""
        model_id = selected_id if selected_id in PATCHER_MODELS else default_id
        return model_id, region_override or PATCHER_MODELS[model_id][1]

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
    def resolved_local_infra_path(self) -> Path:
        base = Path(__file__).resolve().parent.parent
        return (base / self.local_infra_repo_path).resolve()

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
