"""SQLModel database entities and Pydantic API/agent schemas."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field as PydanticField
from sqlalchemy import Integer, UniqueConstraint
from sqlmodel import Field, SQLModel

_TF_INDEX_RE = r'(?:\[(?:\d+|"(?:[^"\\]|\\.)*")\])?'
_TF_RESOURCE_ADDRESS_RE = re.compile(
    rf"^(?:module\.[A-Za-z_][A-Za-z0-9_-]*{_TF_INDEX_RE}\.)*"
    rf"(?!module\.)[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z_][A-Za-z0-9_-]*{_TF_INDEX_RE}\Z"
)


def normalize_terraform_addresses(values: list[str] | None, *, field_name: str = "addresses") -> list[str]:
    """Validate and deduplicate Terraform managed resource addresses."""
    if not values:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError(f"Invalid Terraform resource address in {field_name}: {raw!r}")
        addr = raw.strip()
        if not addr or not _TF_RESOURCE_ADDRESS_RE.match(addr):
            raise ValueError(f"Invalid Terraform resource address in {field_name}: {raw!r}")
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uid(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:10]}"


# ---------------------------------------------------------------------------
# Structured Agent Output Schemas
# ---------------------------------------------------------------------------


class EvidenceItem(BaseModel):
    source: str = PydanticField(description="Where this evidence came from (e.g. CloudTrail, AWS EC2 API, Terraform Plan, Git).")
    timestamp: str | None = PydanticField(default=None, description="ISO-8601 timestamp if applicable.")
    summary: str = PydanticField(description="Concise factual summary of what was observed.")
    raw_ref: str | None = PydanticField(default=None, description="Event ID, ARN, commit SHA, or API call reference.")


class ImpactedResource(BaseModel):
    resource_id: str = PydanticField(description="AWS resource ID or ARN.")
    resource_type: str = PydanticField(description="AWS resource type (e.g. EC2 Instance, RDS DB Instance, Security Group).")
    relationship: str = PydanticField(description="How this resource depends on or is affected by the drifted resource.")
    risk: Literal["low", "medium", "high", "critical"] = "medium"


class ProposedCreateSpec(BaseModel):
    resource_type: str = PydanticField(description="Terraform resource type proposed for creation (e.g. aws_volume_attachment).")
    address: str | None = PydanticField(default=None, description="Optional target Terraform address if known.")
    purpose: str = PydanticField(default="", description="Short reason why this companion creation is needed.")


class DecisionOptionInput(BaseModel):
    name: str = PydanticField(description="Short snake_case parameter key collected when this option is selected.")
    label: str = PydanticField(description="Human-readable form label shown to the engineer.")
    input_type: str = PydanticField(default="text", description="Widget kind: text, number, select, checkbox, or json.")
    required: bool = PydanticField(default=False, description="Whether this parameter must be provided before executing.")
    placeholder: str | None = PydanticField(default=None, description="Optional placeholder example.")
    default_value: str | int | float | bool | None = PydanticField(default=None, description="Optional pre-filled default value.")
    choices: list[str] = PydanticField(default_factory=list, description="Selectable options when input_type is select.")
    help_text: str | None = PydanticField(default=None, description="Optional short helper guidance.")


class DecisionOption(BaseModel):
    option_id: str = PydanticField(description="Stable slug identifier unique within this item.")
    label: str = PydanticField(description="Clear action label presented to the engineer.")
    description: str = PydanticField(description="What choosing this option will do in AWS or Terraform.")
    execution_kind: str = PydanticField(
        description="Execution lane: no_action, restore_aws, terraform_pr, defer, or manual_handoff."
    )
    risk: Literal["low", "medium", "high", "critical"] = "low"
    recommended: bool = PydanticField(default=False, description="Whether this is the recommended choice.")
    patch_guidance: str | None = PydanticField(
        default=None, description="Specific HCL/import instruction passed to Terraform patcher when terraform_pr."
    )
    manual_steps: list[str] = PydanticField(
        default_factory=list, description="Checklist items shown when manual_handoff is selected."
    )
    creates: list[ProposedCreateSpec] = PydanticField(
        default_factory=list, description="Explicitly proposed companion resources to create if selected."
    )
    inputs: list[DecisionOptionInput] = PydanticField(
        default_factory=list, description="Optional scenario-specific inputs needed from the engineer."
    )


class DecisionItem(BaseModel):
    item_id: str = PydanticField(description="Stable slug identifier unique within this investigation.")
    title: str = PydanticField(description="Short decision box title (rule, attribute, resource, or new component).")
    scope_kind: Literal["managed_resource", "sub_attribute", "unmanaged_component"] = "managed_resource"
    category: str = PydanticField(
        default="Managed Drift",
        description="Grouping category such as 'Managed Drift' or 'New Unmanaged Components'.",
    )
    terraform_address: str | None = PydanticField(
        default=None, description="Terraform resource address if managed, or optional target address if importing."
    )
    import_id: str | None = PydanticField(
        default=None, description="Exact provider-native Terraform import ID when scope_kind is unmanaged_component."
    )
    attribute_path: str | None = PydanticField(
        default=None, description="Specific attribute/rule path when scope_kind is sub_attribute."
    )
    aws_resource_id: str | None = PydanticField(default=None, description="Live AWS resource ID or ARN.")
    aws_resource_type: str | None = PydanticField(default=None, description="AWS/Terraform resource type.")
    summary: str = PydanticField(description="What drifted or was discovered out-of-band.")
    before_preview: str | None = PydanticField(default=None, description="Expected Terraform value summary.")
    after_preview: str | None = PydanticField(default=None, description="Observed live AWS value summary.")
    risk: Literal["low", "medium", "high", "critical"] = "medium"
    warning_banner: str | None = PydanticField(default=None, description="Optional security or blast-radius callout.")
    options: list[DecisionOption] = PydanticField(
        default_factory=list, description="Available resolution options presented for this item."
    )


class InvestigationReport(BaseModel):
    """Structured output returned by the Strands Investigation Agent."""

    headline: str = PydanticField(description="One-line executive summary of what drifted and why it matters.")
    severity: Literal["low", "medium", "high", "critical"] = PydanticField(
        description="Assessed operational/security severity."
    )
    summary: str = PydanticField(description="Clear explanation of what changed in AWS vs Terraform.")
    root_cause: str = PydanticField(description="Most likely cause based on CloudTrail, live AWS state, and Terraform context.")
    actor: str = PydanticField(default="Unknown", description="IAM principal / user / role that performed the out-of-band change, if found in CloudTrail.")
    event_time: str | None = PydanticField(default=None, description="UTC timestamp of the CloudTrail event if found.")
    event_name: str | None = PydanticField(default=None, description="AWS API action name from CloudTrail if found.")
    blast_radius_summary: str = PydanticField(description="What else in the account/VPC could be affected by this drift or its remediation.")
    impacted_resources: list[ImpactedResource] = PydanticField(default_factory=list)
    recommended_action: Literal["restore", "update_terraform", "update_iac", "needs_review"] = PydanticField(
        description="Recommended engineer direction: restore AWS to IaC, or update IaC to adopt the AWS change."
    )
    recommendation_rationale: str = PydanticField(description="Why this direction is recommended and what risks to watch for.")
    confidence: float = PydanticField(ge=0.0, le=1.0, description="Confidence score from 0.0 to 1.0 based on available evidence.")
    evidence_timeline: list[EvidenceItem] = PydanticField(default_factory=list)
    open_questions: list[str] = PydanticField(default_factory=list, description="Gaps or questions the engineer should verify before acting.")
    decision_items: list[DecisionItem] = PydanticField(
        default_factory=list,
        description="Dynamic granular keep/revert/import/defer choices presented to the engineer.",
    )


# ---------------------------------------------------------------------------
# Persistence Tables (SQLite now; clean repository boundary for DynamoDB later)
# ---------------------------------------------------------------------------


class Finding(SQLModel, table=True):
    id: str = Field(default_factory=lambda: _uid("fnd"), primary_key=True)
    address: str = Field(index=True)
    resource_type: str = Field(index=True)
    resource_name: str = ""
    resource_id: str | None = Field(default=None, index=True)
    aws_identity_key: str = Field(default="", index=True)  # Phase-2-ready: account:region:resource_id
    drift_kind: str = "modified"  # modified | deleted | unmanaged_created | state_ahead_of_code | unmanaged_resource
    severity: str = "medium"  # low | medium | high | critical
    status: str = Field(default="open", index=True)
    # open | investigating | investigated | remediating | resolved | blocked

    account_id: str = "sandbox"
    region: str = "us-east-1"
    engine: str = Field(default="terraform", index=True)
    repo: str = "ballast-sandbox-infra"
    root_dir: str = "infra"
    workspace: str = "default"
    target_id: str | None = Field(default=None, index=True)
    commit_sha: str | None = None
    state_serial: int | str | None = Field(default=None, sa_type=Integer)
    state_lineage: str | None = None
    state_digest: str | None = None
    reviewed_identity_json: str | None = None
    # A Restore/Update choice waiting for Ballast's own refresh scan (JSON).
    pending_decision_json: str | None = None
    # Who changed the resource, from CloudTrail (JSON, see services/change_source.py).
    change_attribution_json: str | None = None

    drift_hash: str
    fingerprint: str = Field(index=True)
    changes_json: str = "[]"
    restore_actions_json: str = "[]"
    redacted_plan_json: str = "{}"
    changeset_json: str = "{}"

    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)


class Investigation(SQLModel, table=True):
    id: str = Field(default_factory=lambda: _uid("inv"), primary_key=True)
    finding_id: str = Field(index=True)
    status: str = "completed"  # running | completed | failed
    engine: str = "strands-bedrock-mcp"
    model_id: str = ""
    bound_fingerprint: str = Field(default="")
    mcp_servers_json: str = "[]"
    report_json: str = "{}"
    error: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    completed_at: datetime | None = None


class Remediation(SQLModel, table=True):
    id: str = Field(default_factory=lambda: _uid("rem"), primary_key=True)
    finding_id: str = Field(index=True)
    direction: str  # restore | update_iac | update_terraform | defer | manual_handoff
    status: str = "pending"
    # pending | running | awaiting_approval | pr_open | blocked | succeeded | failed | deferred | manual_required
    decided_by: str = "engineer"
    rationale: str = ""
    bound_fingerprint: str
    bound_drift_hash: str
    correlation_id: str = Field(default_factory=lambda: _uid("cor"))
    head_sha: str | None = None
    base_sha: str | None = None
    decision_version: str | None = None
    approval_record_json: str | None = None

    github_run_id: int | None = None
    github_run_url: str | None = None
    pr_number: int | None = None
    pr_url: str | None = None
    branch_name: str | None = None

    patch_summary: str | None = None
    patch_diff: str | None = None
    edit_plan_json: str | None = None
    policy_result_json: str | None = None
    error: str | None = None

    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)


class AuditEvent(SQLModel, table=True):
    id: str = Field(default_factory=lambda: _uid("aud"), primary_key=True)
    finding_id: str = Field(index=True)
    event_type: str
    actor: str = "system"
    summary: str
    details_json: str = "{}"
    created_at: datetime = Field(default_factory=_utcnow)


class StateObservation(SQLModel, table=True):
    """One trusted scan's view of a target's state (lineage and serial), classified against the previous row."""

    id: str = Field(default_factory=lambda: _uid("sto"), primary_key=True)
    target_id: str = Field(index=True)
    repo: str = ""
    root_dir: str = ""
    workspace: str = "default"
    lineage: str | None = None
    serial: int | None = Field(default=None, sa_type=Integer)
    state_digest: str | None = None
    commit_sha: str | None = None
    run_id: str | None = None
    observed_at: datetime = Field(default_factory=_utcnow, index=True)
    # baseline | unchanged | state_replaced | pipeline | outside_pipeline | unknown
    classification: str = "baseline"
    evidence_json: str = "{}"


class ModelPreferences(SQLModel, table=True):
    id: int = Field(default=1, primary_key=True)
    investigation: str | None = None
    patcher: str | None = None


class OperationState(SQLModel, table=True):
    key: str = Field(primary_key=True)
    version: int = 0
    payload: str = "{}"


class OperationArtifact(SQLModel, table=True):
    key: str = Field(primary_key=True)
    payload: str  # Base64, local/offline journal only. Production uses private S3.


class ModelTrace(SQLModel, table=True):
    """Stores the exact prompt sent to and reply received from each AI model run."""

    id: str = Field(default_factory=lambda: _uid("trc"), primary_key=True)
    finding_id: str = Field(index=True)
    finding_address: str = ""
    kind: str = "investigation"  # investigation | patcher
    status: str = "running"  # running | completed | failed
    engine: str = ""
    model_id: str = ""
    bedrock_region: str = ""
    mcp_servers_json: str = "[]"
    system_prompt: str = ""
    user_prompt: str = ""
    reply_text: str = ""
    events_json: str = "[]"
    error: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    completed_at: datetime | None = None


# ---------------------------------------------------------------------------
# API Request / Response DTOs
# ---------------------------------------------------------------------------


class UpdateModelsRequest(BaseModel):
    investigation: str | None
    patcher: str | None


class IngestPlanRequest(BaseModel):
    plan: dict[str, Any]
    meta: dict[str, Any] = PydanticField(default_factory=dict)


class TriggerScanRequest(BaseModel):
    ref: str | None = None
    repo: str | None = None
    target_id: str | None = None


class DecisionRequest(BaseModel):
    request_id: str | None = PydanticField(default=None, min_length=1, max_length=128)
    engineer_prompt: str = PydanticField(default="", max_length=8000)
    decided_by: str = PydanticField(default="engineer", max_length=128)
    rationale: str = PydanticField(default="", max_length=8000)
    expected_fingerprint: str | None = None
    # Optional custom instruction for the Terraform patcher agent
    extra_instructions: str = PydanticField(default="", max_length=8000)
    adoption_paths: list[str] | None = None


class RestoreSelection(BaseModel):
    finding_id: str
    fingerprint: str


class RestoreBatchRequest(BaseModel):
    selections: list[RestoreSelection] = PydanticField(min_length=1, max_length=100)
    decided_by: str = PydanticField(default="engineer", max_length=128)
    rationale: str = ""
    targeted: bool = False


class SelectedItemDecision(BaseModel):
    item_id: str
    option_id: str
    inputs: dict[str, Any] = PydanticField(default_factory=dict)
    note: str = PydanticField(default="", max_length=4000)


class ExecuteDecisionSurfaceRequest(BaseModel):
    request_id: str | None = PydanticField(default=None, min_length=1, max_length=128)
    engineer_prompt: str = PydanticField(default="", max_length=8000)
    decided_by: str = PydanticField(default="engineer", max_length=128)
    rationale: str = PydanticField(default="", max_length=8000)
    expected_fingerprint: str
    decision_version: str | None = None
    confirm_full_resource_restore: bool = False
    approved_full_fields: list[str] = PydanticField(default_factory=list, max_length=50)
    selections: list[SelectedItemDecision] = PydanticField(min_length=1, max_length=50)


class RevisionRequest(BaseModel):
    feedback: str = PydanticField(min_length=1, max_length=8000)
    expected_head_sha: str = PydanticField(pattern=r"^[0-9a-f]{40}$")
    expected_base_sha: str = PydanticField(pattern=r"^[0-9a-f]{40}$")
    expected_fingerprint: str = PydanticField(min_length=1)
    decided_by: str = "engineer"


class VerifyRequest(BaseModel):
    # Optional redacted plan payload for offline/local verification testing
    plan: dict[str, Any] | None = None
    meta: dict[str, Any] = PydanticField(default_factory=dict)


ClearableCredentialField = Literal[
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "github_token",
]


class UpdateCredentialsRequest(BaseModel):
    aws_access_key_id: str | None = None
    aws_secret_access_key: str | None = None
    aws_session_token: str | None = None
    aws_region: str | None = None
    github_repo: str | None = None
    github_token: str | None = None
    clear: list[ClearableCredentialField] = PydanticField(default_factory=list)


class OnboardingRecord(SQLModel, table=True):
    id: str = Field(primary_key=True)
    payload: str


class RepositoryDecisionBatch(SQLModel, table=True):
    __table_args__ = (UniqueConstraint("repo", "request_id"),)
    id: str = Field(default_factory=lambda: uuid4().hex, primary_key=True)
    repo: str = Field(index=True)
    request_id: str
    # Unique while active; NULL permits historical terminal batches.
    active_repo: str | None = Field(default=None, unique=True)
    status: str = "running"
    request_json: str = "{}"
    evidence_json: str = "{}"
    lanes_json: str = "{}"
    audit_json: str = "[]"
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)


class ScanRecord(SQLModel, table=True):
    """Durable copy of a dispatched drift scan so polling survives an app restart."""

    id: str = Field(primary_key=True)
    status: str = "running"
    payload_json: str = "{}"
    started_at: datetime = Field(default_factory=_utcnow, index=True)
    updated_at: datetime = Field(default_factory=_utcnow)


class ManagedResource(SQLModel, table=True):
    """One resource a target's Terraform/OpenTofu state claims: identifiers only, no attributes.

    The rows of a target are replaced as a set on every trusted scan ingest (``Store.replace_managed_inventory``).
    ``account_id`` and ``region`` come from the ARN when it has them, else from the target.
    """

    id: int | None = Field(default=None, primary_key=True)
    target_id: str = Field(index=True)
    account_id: str = Field(index=True)
    region: str = ""
    address: str
    resource_type: str
    resource_id: str | None = Field(default=None, index=True)
    arn: str | None = Field(default=None, index=True)
    scan_run_id: str = ""
    observed_at: datetime = Field(default_factory=_utcnow)


class ManagedInventorySnapshot(SQLModel, table=True):
    """Metadata of the latest stored inventory per target; written in the same transaction as its ManagedResource rows.

    Discovery's coverage rule reads ``observed_at``, ``complete`` and ``truncated`` from here.
    """

    target_id: str = Field(primary_key=True)
    scan_run_id: str = ""
    observed_at: datetime = Field(default_factory=_utcnow)
    complete: bool = False
    truncated: bool = False
    resource_count: int = 0


class DiscoveryRun(SQLModel, table=True):
    """One unmanaged-resource discovery run. ``summary_json`` holds the scope, per account/region counts, skips and errors.

    ``active_key`` is ``"discovery"`` while the run is active and NULL afterwards. Its unique constraint is what
    allows one active run at a time, even across processes.
    """

    id: str = Field(default_factory=lambda: _uid("dsc"), primary_key=True)
    status: str = Field(default="running", index=True)  # running | completed | failed
    started_at: datetime = Field(default_factory=_utcnow, index=True)
    finished_at: datetime | None = None
    summary_json: str = "{}"
    error: str | None = None
    active_key: str | None = Field(default=None, unique=True)


class DiscoveryIgnore(SQLModel, table=True):
    """An engineer's decision to leave a live resource alone. Discovery skips it until ``expires_at`` (None: no expiry)."""

    id: str = Field(default_factory=lambda: _uid("ign"), primary_key=True)
    account_id: str = Field(index=True)
    region: str = ""
    arn: str | None = Field(default=None, index=True)
    identifier: str | None = Field(default=None, index=True)
    resource_type: str = ""
    reason: str = ""
    actor: str = "engineer"
    created_at: datetime = Field(default_factory=_utcnow)
    expires_at: datetime | None = None


class RepositoryFindingDecision(BaseModel):
    finding_id: str
    decision: ExecuteDecisionSurfaceRequest


class RepositoryDecisionRequest(BaseModel):
    request_id: str = PydanticField(min_length=1, max_length=128)
    findings: list[RepositoryFindingDecision] = PydanticField(default_factory=list, max_length=1000)

class DiscoveryRunRequest(BaseModel):
    account_id: str | None = PydanticField(default=None, pattern=r"^\d{12}$")
    region: str | None = PydanticField(default=None, pattern=r"^[a-z]{2}(?:-[a-z]+)+-\d$")


class UnmanagedDecisionRequest(BaseModel):
    """The engineer's choice for an unmanaged-resource finding: ``adopt`` into IaC, or ``ignore`` it."""

    decision: Literal["adopt", "ignore"]
    request_id: str = PydanticField(min_length=1, max_length=128)
    target_id: str | None = PydanticField(default=None, max_length=256)
    address: str | None = PydanticField(default=None, max_length=1024)
    reason: str = PydanticField(default="", max_length=2000)
    expires_at: datetime | None = None
