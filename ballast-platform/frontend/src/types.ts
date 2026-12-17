export interface AttrChange {
  path: string;
  before: unknown;
  after: unknown;
  added: unknown[];
  removed: unknown[];
}

export interface EvidenceItem {
  source: string;
  timestamp: string | null;
  summary: string;
  raw_ref: string | null;
}

export interface ImpactedResource {
  resource_id: string;
  resource_type: string;
  relationship: string;
  risk: "low" | "medium" | "high" | "critical";
}

export interface DecisionOptionInput {
  name: string;
  label: string;
  input_type: "text" | "number" | "select" | "checkbox" | "json" | string;
  required: boolean;
  placeholder: string | null;
  default_value: string | number | boolean | null;
  choices: string[];
  help_text: string | null;
  degraded_from?: string | null;
}

export interface ProposedCreateSpec {
  resource_type: string;
  address?: string | null;
  purpose?: string;
}

export interface DecisionOption {
  option_id: string;
  label: string;
  description: string;
  execution_kind: "no_action" | "restore_aws" | "terraform_pr" | "defer" | "manual_handoff" | string;
  lane_label: string;
  risk: "low" | "medium" | "high" | "critical";
  recommended: boolean;
  patch_guidance: string | null;
  manual_steps: string[];
  creates?: ProposedCreateSpec[];
  inputs: DecisionOptionInput[];
  downgraded_from?: string | null;
}

export interface DecisionItem {
  item_id: string;
  title: string;
  scope_kind: "managed_resource" | "sub_attribute" | "unmanaged_component";
  category: string;
  terraform_address: string | null;
  import_id?: string | null;
  attribute_path: string | null;
  aws_resource_id: string | null;
  aws_resource_type: string | null;
  summary: string;
  before_preview: string | null;
  after_preview: string | null;
  risk: "low" | "medium" | "high" | "critical";
  warning_banner: string | null;
  options: DecisionOption[];
}

export interface A2uiComponentNode {
  id: string;
  component: string;
  [key: string]: unknown;
}

export interface A2uiMessage {
  version: string;
  createSurface?: { surfaceId: string; catalogId: string };
  updateComponents?: { surfaceId: string; components: A2uiComponentNode[] };
  updateDataModel?: { surfaceId: string; path: string; value: Record<string, unknown> };
  deleteSurface?: { surfaceId: string };
}

export interface A2uiDecisionSurface {
  protocolVersion: string;
  catalogId: string;
  surfaceId: string;
  findingId: string;
  boundFingerprint: string;
  decisionVersion: string;
  source: "ai_investigation" | "deterministic_fallback";
  messages: A2uiMessage[];
  compiledItems: DecisionItem[];
}

export interface SelectedItemDecision {
  item_id: string;
  option_id: string;
  inputs: Record<string, unknown>;
  note: string;
}

export interface ReconcileResponse {
  finding: FindingDetail;
  executed_lanes: string[];
  split_sequence: boolean;
  next_steps: string[];
  submission_error?: string | null;
  summary: string;
}

export interface InvestigationReport {
  headline: string;
  severity: "low" | "medium" | "high" | "critical";
  summary: string;
  root_cause: string;
  actor: string;
  event_time: string | null;
  event_name: string | null;
  blast_radius_summary: string;
  impacted_resources: ImpactedResource[];
  recommended_action: "restore" | "update_terraform" | "update_iac" | "needs_review";
  recommendation_rationale: string;
  confidence: number;
  evidence_timeline: EvidenceItem[];
  open_questions: string[];
  decision_items?: DecisionItem[];
}

export interface Investigation {
  id: string;
  finding_id: string;
  status: string;
  engine: string;
  model_id: string;
  mcp_servers: string[];
  report: InvestigationReport | null;
  error: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface PolicyCheck {
  id: string;
  /** `review` never blocks. It marks a change to look at during the PR review. */
  status: "pass" | "fail" | "warn" | "review";
  message: string;
  addresses: string[];
}

export interface PolicyResult {
  restore_ci?: { phase: string; runner?: string; step?: string | null; revision_check?: { status: string } };
  decision: "allow" | "block";
  mode: string;
  allowed_addresses: string[];
  checks: PolicyCheck[];
  summary: Record<string, number>;
  evaluated_at: string;
}

export interface Remediation {
  id: string;
  finding_id: string;
  direction: "restore" | "update_terraform" | "update_iac" | "defer" | "manual_handoff";
  status: string;
  decided_by: string;
  rationale: string;
  bound_fingerprint: string;
  bound_drift_hash: string;
  correlation_id: string;
  head_sha?: string | null;
  base_sha?: string | null;
  decision_version?: string | null;
  github_run_id: number | null;
  github_run_url: string | null;
  pr_number: number | null;
  pr_url: string | null;
  branch_name: string | null;
  patch_summary: string | null;
  patch_diff: string | null;
  policy_result: PolicyResult | null;
  error: string | null;
  created_at: string;
  updated_at: string;
}

export interface RemediationPrStatus {
  remediation_id: string;
  pr_number: number;
  pr_url: string | null;
  state: string;
  branch: string;
  head_sha: string;
  base_sha: string;
  approved_head_sha?: string | null;
  approved_base_sha?: string | null;
  needs_gate_rerun: boolean;
  changed_files: { filename: string; status: string; additions: number; deletions: number }[];
}

export interface ConsumerPlannedChange {
  address: string;
  type: string;
  actions: string[];
  paths: string[];
  cleared_baseline: boolean;
}

export interface ConsumerRow {
  unit_key: string;
  role: "approved_target" | "collateral";
  environment: string;
  account_id: string;
  region: string;
  path: string;
  engine: string;
  plan_digest: string | null;
  planned_changes: ConsumerPlannedChange[];
  counts: Record<string, number>;
  gate: "allow" | "block" | "missing" | "pending" | "not planned" | string;
  /** Changes that need a look during the PR review. They never block the merge. */
  review: { id: string; message: string; addresses: string[] }[];
  failed_checks: string[];
}

export interface RemediationConsumers {
  remediation_id: string;
  pr_number?: number;
  run_url?: string | null;
  applicable: boolean;
  gate: string;
  consumers: ConsumerRow[];
  unregistered: { engine: string; path: string; howto: string }[];
  reasons: string[];
  head_sha: string | null;
  base_sha: string | null;
}
export interface AuditEvent {
  id: string;
  finding_id: string;
  event_type: string;
  actor: string;
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface FindingSummary {
  id: string;
  address: string;
  resource_type: string;
  resource_name: string;
  resource_id: string | null;
  drift_kind: string;
  severity: "low" | "medium" | "high" | "critical";
  status: string;
  account_id: string;
  region: string;
  engine?: string;
  repo: string;
  root_dir: string;
  workspace?: string;
  target_id?: string | null;
  commit_sha: string | null;
  state_serial: number | null;
  state_lineage: string | null;
  state_digest?: string | null;
  drift_hash: string;
  fingerprint: string;
  /** Attribute diff. Always a list here: `normalizeFinding` in api.ts moves an unmanaged finding's evidence to `unmanaged`. */
  changes: AttrChange[];
  /** Discovery evidence of a finding with `drift_kind` `unmanaged_resource`. */
  unmanaged?: UnmanagedEvidence | null;
  restore_actions: string[];
  created_at: string;
  updated_at: string;
  latest_investigation: Investigation | null;
  latest_remediation: Remediation | null;
}

export interface FindingDetail extends FindingSummary {
  redacted_plan: Record<string, unknown>;
  changeset?: Record<string, unknown>;
  investigations: Investigation[];
  remediations: Remediation[];
  audit_events: AuditEvent[];
  restore_unavailable_reason?: string;
  decision_surface?: A2uiDecisionSurface;
  change_attribution?: ChangeAttribution | null;
  state_notice?: StateNotice | null;
}

export interface ModelPreferences {
  investigation: string | null;
  patcher: string | null;
}

export interface ScanTargetProgress {
  repo: string;
  root_dir: string | null;
  workspace?: string;
  target_id?: string | null;
  label: string;
  status: "queued" | "in_progress" | "syncing" | "synced" | "failed";
  conclusion: string | null;
  run_id: number | null;
  run_number: number | null;
  run_url: string | null;
  findings_count: number;
  error: string | null;
}

export interface ScanStep {
  time: string;
  message: string;
}

export interface ScanProgress {
  correlation_id: string;
  started_at: string;
  updated_at: string;
  status: "running" | "completed" | "partial_failure" | "failed";
  progress_pct: number;
  completed_count: number;
  total_count: number;
  findings_ingested: number;
  message: string;
  steps: ScanStep[];
  targets: ScanTargetProgress[];
}

export interface ModelTraceEvent {
  stage: string;
  detail: string;
}

export interface ModelTrace {
  id: string;
  finding_id: string;
  finding_address: string;
  kind: "investigation" | "patcher";
  status: "running" | "completed" | "failed";
  engine: string;
  model_id: string;
  bedrock_region: string;
  mcp_servers: string[];
  system_prompt: string;
  user_prompt: string;
  reply_text: string;
  events: ModelTraceEvent[];
  error: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface PlatformConfig {
  github_configured: boolean;
  github_repo: string;
  aws_region: string;
  aws_credentials_detected: boolean;
  aws_credential_mode?: string;
  strands_model_id: string;
  patcher_model_id: string;
  model_preferences: ModelPreferences;
  bedrock_models: { id: string; label: string }[];
  patcher_models: { id: string; label: string }[];
  aws_mcp_enabled: boolean;
  auth_required?: boolean;
  demo_mode?: boolean;
}

export interface OnboardingBinding {
  pr_group?: "repo" | "root";
  environment: string;
  workspace: string;
  account_id: string;
  region: string;
  state_region?: string;
  state_account_id?: string;
  state_role_arn?: string;
  state_locator: string;
  plan_role_arn: string;
  apply_role_arn?: string;
  /** Sent only on approval: the engineer confirms an apply role Ballast inferred from the repository. */
  apply_role_confirmed?: boolean;
  terraform_version?: string;
  workspace_key_prefix?: string;
  variable_files: string[];
  runner: "existing" | "central";
  engine_config?: Record<string, unknown>;
}

export type OnboardingEngine = "terraform" | "opentofu" | "terragrunt" | "cloudformation" | "sam" | "cdk" | "pulumi";

export interface CompatibilityReport {
  schema_version: "1.0";
  engine: OnboardingEngine;
  unit_path: string;
  revision: string;
  evaluated_at: string;
  overall_status: "compatible" | "compatible_with_warnings" | "blocked";
  capabilities: Record<string, boolean>;
  prefill: Record<string, unknown>;
  rules: {
    rule_id: string;
    title: string;
    status: "pass" | "fail" | "warn" | "skip";
    message: string;
    fix_hint: string;
    locations?: { path: string; line?: number | null }[];
  }[];
}

export interface OnboardingPrerequisites {
  ready: boolean;
  checks: { id: string; title: string; status: "pass" | "warn" | "fail"; message: string; fix_hint: string; setup_url?: string; install_target_id?: string; workflow_install_url?: string }[];
}

export interface ManagedLockfile {
  sha256: string;
  providers: Record<string, string>;
  created_at: string;
}

export interface ApplyRoleSuggestion {
  value: string;
  source: string;
  references: string[];
}

export interface RepoVariableResult {
  name: string;
  status: "set" | "updated" | "unchanged" | "kept" | "conflict" | "failed" | "needs_input";
  value: string | null;
  existing?: string | null;
  message: string;
}

export type ChecklistStatus = "done" | "warning" | "in_progress" | "pending" | "action_needed" | "failed";

export interface ChecklistRetry {
  id: "refresh" | "install_workflows" | "set_variables" | "verify" | "scan";
  label: string;
  target_id?: string;
}

export interface ChecklistStep {
  id: string;
  title: string;
  status: ChecklistStatus;
  automatic: string[];
  action: string;
  detail: string;
  retry: ChecklistRetry | null;
  items: { name: string; status?: string; value?: string | null; existing?: string | null; message?: string }[];
}

export interface RepositoryChecklist {
  repo: string;
  branch?: string;
  steps: ChecklistStep[];
  complete: boolean;
  next_action: string;
}

export interface BindingProvenance {
  source: string;
  needs_input: boolean;
  references: string[];
}

export interface OnboardingTarget extends Partial<OnboardingBinding> {
  binding_fields?: { name: string; label: string; required?: boolean; type?: string; help?: string; enum?: string[] }[];
  provenance?: Record<string, BindingProvenance>;
  apply_role_suggestion?: ApplyRoleSuggestion;
  provider_apply_role_suggestions?: Record<string, { value: string; source: string }>;
  /** /ballast/iac-secrets/<owner>/<repo>/ for engines that can encrypt state with a passphrase. */
  passphrase_path_prefix?: string;
  repo_variables?: RepoVariableResult[];
  prefill?: { state_bucket?: string; state_key?: string; ci_role_arn?: string; hub_account_id?: string; role_prefix?: string };
  proposed_secret_vars?: (BindingProvenance & { name: string; fix_hint: string; required?: boolean })[];
  id: string;
  repo: string;
  branch: string;
  root_dir: string;
  revision: string;
  status: string;
  evidence: string[];
  engine?: OnboardingEngine;
  engine_supported?: boolean;
  unit_name?: string;
  compatibility?: CompatibilityReport;
  branch_moved?: boolean;
  latest_branch_revision?: string;
  rebind_target_id?: string | null;
  ai_note?: string;
  verification_url?: string;
  verification_message?: string;
  managed_lockfile?: ManagedLockfile | null;
}


export interface RepositoryDecisionView {
  repo: string;
  findings: {
    finding_id: string; target_id: string | null; root_dir: string; workspace: string;
    restore_unavailable_reason?: string; address: string; fingerprint: string; decision_version: string; items: DecisionItem[]; structured_fields: string[];
  }[];
  batches: RepositoryDecisionResult[];
}
export interface RepositoryDecisionResult {
  id: string; repo: string; status: string;
  lanes: {
    prs?: { group: string; url: string; number: number; remediation_id: string }[];
    pr?: { url: string; number: number };
    restore_runs?: { remediation_id: string; finding_ids: string[]; status?: string; url?: string }[];
    held_restores?: { finding_id: string }[];
    message?: string; error?: string;
  };
}

/** Who or what made a change, from CloudTrail. See `change_source.classify_event` in the backend. */
export type ChangeCategory = "repo_pipeline" | "ballast" | "console" | "local_iac" | "sdk_cli" | "aws_service" | "unknown";

export interface ChangeEvent {
  category: ChangeCategory;
  tool: string | null;
  principal_arn: string | null;
  principal_type?: string | null;
  role_arn: string | null;
  session_name: string | null;
  user_agent: string | null;
  source_ip: string | null;
  event_name: string | null;
  event_time: string | null;
  event_id?: string | null;
  event_source?: string | null;
  region?: string | null;
  reason: string;
}

export interface ChangeAttribution {
  status: "found" | "none" | "unavailable";
  window_start?: string;
  window_end?: string;
  events: ChangeEvent[];
  latest: ChangeEvent | null;
  out_of_band: boolean;
  summary: string;
  error: string | null;
  computed_at: string;
}

export type StateClassification =
  | "baseline" | "unchanged" | "state_replaced" | "pipeline" | "outside_pipeline" | "unknown";

export interface StateWriterRun {
  id: number | null;
  name: string | null;
  path?: string | null;
  event?: string | null;
  actor: string | null;
  head_branch?: string | null;
  status?: string | null;
  conclusion?: string | null;
  url: string | null;
}

export interface StateEvidence {
  previous?: { lineage: string | null; serial: number | null; run_id: string | number | null; observed_at: string | null };
  serial_delta?: number;
  serial_decreased?: boolean;
  window?: { start: string; end: string };
  runs?: StateWriterRun[];
  error?: string;
}

/** `state_notice` on a finding and `notice` of the state-history endpoint. */
export interface StateNotice {
  classification: "outside_pipeline" | "state_replaced";
  observed_at: string;
  serial: number | null;
  lineage: string | null;
  run_id: string | number | null;
  summary: string;
  evidence: StateEvidence;
}

export interface StateObservation {
  id: string;
  target_id: string;
  repo: string;
  root_dir: string;
  workspace: string;
  lineage: string | null;
  serial: number | null;
  state_digest: string | null;
  commit_sha: string | null;
  run_id: string | number | null;
  observed_at: string;
  classification: StateClassification;
  evidence: StateEvidence;
  summary: string;
}

export interface StateHistory {
  target_id: string;
  notice: StateNotice | null;
  history: StateObservation[];
}

export interface UnmanagedCandidate {
  target_id: string | null;
  repo: string | null;
  root_dir: string | null;
  workspace: string;
  engine: string;
  score: number;
  reasons: string[];
}

/** The discovery evidence that the backend stores in `changes` of an unmanaged-resource finding. */
export interface UnmanagedEvidence {
  arn: string;
  cfn_type: string;
  tags: Record<string, string>;
  name: string;
  candidates: UnmanagedCandidate[];
  source: "resource-explorer" | "cloud-control" | string;
}

export interface DiscoveryRegionRow {
  account_id: string;
  region: string;
  status: "scanned" | "error" | string;
  source?: string;
  listed?: number;
  managed?: number;
  excluded?: Record<string, number>;
  unmanaged?: number;
  created?: number;
  updated?: number;
  resolved?: Record<string, number>;
  failed_types?: string[];
  errors?: string[];
  notes?: string[];
}

export interface DiscoverySkippedAccount {
  account_id: string;
  reason: string;
  rescan_targets: {
    target_id: string | null;
    repo: string | null;
    root_dir: string | null;
    workspace: string;
    engine: string;
    reason: string;
  }[];
}

export interface DiscoverySummary {
  scope?: { account_id: string | null; region: string | null };
  regions?: DiscoveryRegionRow[];
  skipped_accounts?: DiscoverySkippedAccount[];
  errors?: { account_id: string; region: string; message: string }[];
  totals?: {
    accounts_scanned?: number;
    accounts_skipped?: number;
    unmanaged?: number;
    created?: number;
    updated?: number;
    resolved?: number;
  };
}

export interface DiscoveryRun {
  id: string;
  status: "running" | "completed" | "failed" | string;
  started_at: string;
  finished_at: string | null;
  summary: DiscoverySummary;
  error: string | null;
}

export interface DiscoveryIgnore {
  id: string;
  account_id: string;
  region: string;
  arn: string | null;
  identifier: string;
  resource_type: string;
  reason: string;
  actor: string;
  created_at: string;
  expires_at: string | null;
  active: boolean;
}

/** Response of the unmanaged decision. Ignore returns `finding` and `ignore`; Adopt returns a remediation summary. */
export interface UnmanagedDecisionResponse {
  finding?: FindingDetail;
  ignore?: DiscoveryIgnore;
  // Adopt into IaC
  task_kind?: string;
  target_id?: string;
  address?: string;
  import_id?: string;
  remediation_id?: string | null;
  remediation_status?: string | null;
  branch?: string | null;
  pr_number?: number | null;
  pr_url?: string | null;
  operation_phase?: string | null;
}