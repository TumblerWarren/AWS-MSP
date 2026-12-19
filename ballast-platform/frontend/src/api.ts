import type {
  DiscoveryIgnore,
  DiscoveryRun,
  FindingDetail,
  FindingSummary,
  ModelPreferences,
  ModelTrace,
  PlatformConfig,
  ReconcileResponse,
  Remediation,
  RemediationConsumers,
  RemediationPrStatus,
  ScanProgress,
  SelectedItemDecision,
  OnboardingBinding,
  OnboardingPrerequisites,
  OnboardingTarget,
  RepoVariableResult,
  RepositoryChecklist,
  StateHistory,
  UnmanagedDecisionResponse,
  UnmanagedEvidence,
} from "./types";

export interface SessionStatus {
  required: boolean;
  authenticated: boolean;
}

export function requestId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), value => value.toString(16).padStart(2, "0")).join("");
}

export class ApiError extends Error {
  status: number;
  fieldErrors: Record<string, string>;

  constructor(message: string, status: number, fieldErrors: Record<string, string> = {}, public code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.fieldErrors = fieldErrors;
  }
}

/** Extract a clean human-readable error message without a redundant "Error:" prefix. */
export function errorMessage(err: unknown, fallback = "An unexpected error occurred."): string {
  const raw = err instanceof Error ? err.message : typeof err === "string" ? err : String(err ?? "");
  const cleaned = raw.replace(/^(?:ApiError|Error):\s*/i, "").trim();
  return cleaned || fallback;
}

function parseDetailError(rawDetail: unknown, fallback: string): { message: string; fieldErrors: Record<string, string> } {
  const fieldErrors: Record<string, string> = {};
  if (typeof rawDetail === "string" && rawDetail.trim()) {
    return { message: rawDetail, fieldErrors };
  }
  if (Array.isArray(rawDetail)) {
    const messages: string[] = [];
    for (const item of rawDetail) {
      if (!item || typeof item !== "object") continue;
      const entry = item as { loc?: unknown; msg?: unknown };
      const rawLoc = Array.isArray(entry.loc) ? entry.loc : [];
      const locParts = rawLoc
        .filter((part, index) => !(index === 0 && ["body", "query", "path"].includes(String(part))))
        .map(part => String(part));
      const fieldKey = locParts[0] || "_form";
      const fieldLabel = locParts.join(".");
      const cleanMsg = String(entry.msg ?? "Invalid value").replace(/^Value error,\s*/i, "");
      fieldErrors[fieldKey] = fieldErrors[fieldKey] ? `${fieldErrors[fieldKey]}; ${cleanMsg}` : cleanMsg;
      messages.push(fieldLabel ? `${fieldLabel}: ${cleanMsg}` : cleanMsg);
    }
    if (messages.length > 0) {
      return { message: messages.join("; "), fieldErrors };
    }
  }
  if (rawDetail && typeof rawDetail === "object") {
    const maybeMessage = (rawDetail as { message?: unknown }).message;
    if (typeof maybeMessage === "string" && maybeMessage.trim()) {
      return { message: maybeMessage, fieldErrors };
    }
    return { message: JSON.stringify(rawDetail), fieldErrors };
  }
  return { message: fallback, fieldErrors };
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/api/auth/")) {
      window.dispatchEvent(new Event("ballast-session-expired"));
    }
    const fallback = `${res.status} ${res.statusText}`;
    let message = fallback;
    let code: string | undefined;
    let fieldErrors: Record<string, string> = {};
    try {
      const body = await res.json();
      if (body?.detail !== undefined) {
        const parsed = parseDetailError(body.detail, fallback);
        message = parsed.message;
        fieldErrors = parsed.fieldErrors;
        if (typeof body.detail?.code === "string") code = body.detail.code;
      }
    } catch {
      // ignore non-json
    }
    throw new ApiError(message, res.status, fieldErrors, code);
  }
  return res.json() as Promise<T>;
}

export interface HistoryRow {
  id: string; finding_id: string; repo: string; root: string; address: string;
  account: string; region: string; direction: string; status: string; time: string;
}

/**
 * The backend stores an unmanaged-resource finding's discovery evidence (a mapping) in `changes`, where every
 * other finding has an attribute diff (a list). Keep `changes` a list and expose the evidence as `unmanaged`.
 */
export function normalizeFinding<T extends FindingSummary>(finding: T): T {
  const raw = finding.changes as unknown;
  if (Array.isArray(raw)) return finding;
  const evidence = raw && typeof raw === "object" ? (raw as Partial<UnmanagedEvidence>) : null;
  return {
    ...finding,
    changes: [],
    unmanaged: evidence
      ? {
          arn: evidence.arn ?? "",
          cfn_type: evidence.cfn_type ?? "",
          tags: evidence.tags ?? {},
          name: evidence.name ?? "",
          candidates: evidence.candidates ?? [],
          source: evidence.source ?? "",
        }
      : null,
  };
}

function findingPath(id: string) {
  return `/api/findings/${encodeURIComponent(id)}`;
}

export const api = {
  history: () => req<HistoryRow[]>("/api/remediations/history"),
  onboardingTargets: () => req<OnboardingTarget[]>("/api/onboarding/targets?include_archived=true"),
  installWorkflows: (id: string) => req<{ workflow_install_url?: string }>(`/api/onboarding/workflow-install/${encodeURIComponent(id)}`, { method: "POST" }),
  onboardingPrerequisites: () => req<OnboardingPrerequisites>("/api/onboarding/prerequisites"),
  checkTargetRevisions: () => req<OnboardingTarget[]>("/api/onboarding/check-revisions", { method: "POST" }),
  rebindTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/rebind`, { method: "POST" }),
  archiveTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/archive`, { method: "POST" }),
  restoreTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/unarchive`, { method: "POST" }),
  editTargetBinding: (id: string, binding: OnboardingBinding, revision: string) =>
    req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/binding`, {
      // The apply-role confirmation applies to approval only.
      method: "PUT", body: JSON.stringify({ ...binding, apply_role_confirmed: undefined, revision }),
    }),
  onboardingChecklist: (repo: string) => req<RepositoryChecklist>(`/api/onboarding/checklist?repo=${encodeURIComponent(repo)}`),
  setRepositoryVariables: (repo: string) => req<RepoVariableResult[]>("/api/onboarding/variables", { method: "POST", body: JSON.stringify({ repo }) }),
  verifyAllTargets: (repo: string) => req<OnboardingTarget[]>("/api/onboarding/targets/verify-all", { method: "POST", body: JSON.stringify({ repo }) }),
  verifyTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/verify`, { method: "POST" }),
  refreshTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/refresh`, { method: "POST" }),
  repinTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/repin`, { method: "POST" }),
  discoverRepository: (repo: string, branch: string) => req<OnboardingTarget[]>("/api/onboarding/discover", {
    method: "POST", body: JSON.stringify({ repo, branch }),
  }),
  approveTarget: (id: string, binding: OnboardingBinding, revision: string) =>
    req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/approve`, {
      method: "POST", body: JSON.stringify({ ...binding, revision }),
    }),
  session: () => req<SessionStatus>("/api/auth/session"),
  login: (username: string, password: string) => req<SessionStatus>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  }),
  logout: () => req<SessionStatus>("/api/auth/logout", { method: "POST" }),
  config: () => req<PlatformConfig>("/api/config"),
  updateModels: (preferences: ModelPreferences) => req<PlatformConfig>("/api/config/models", {
    method: "PUT",
    body: JSON.stringify(preferences),
  }),
  updateCredentials: (payload: {
    aws_access_key_id?: string;
    aws_secret_access_key?: string;
    aws_session_token?: string;
    aws_region?: string;
    github_repo?: string;
    github_token?: string;
    clear?: string[];
  }) =>
    req<PlatformConfig>("/api/config/credentials", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listFindings: () => req<FindingSummary[]>("/api/findings").then(items => items.map(normalizeFinding)),
  getFinding: (id: string) => req<FindingDetail>(`/api/findings/${id}`).then(normalizeFinding),
  triggerScan: (options?: { ref?: string; repo?: string; target_id?: string }) =>
    req<{ mode: string; correlation_id: string; message: string; scan?: ScanProgress }>("/api/scans/trigger", {
      method: "POST",
      body: JSON.stringify(options ?? {}),
    }),
  listScans: () => req<ScanProgress[]>("/api/scans"),
  activeScan: () => req<ScanProgress | null>("/api/scans/active"),
  pollScan: (correlationId: string) => req<ScanProgress>(`/api/scans/${correlationId}`),
  listTraces: (findingId?: string) =>
    req<ModelTrace[]>(findingId ? `/api/traces?finding_id=${encodeURIComponent(findingId)}` : "/api/traces"),
  syncGitHub: () => req<{ synced: boolean; run_id: number | null; run_url?: string; message: string; findings: FindingSummary[] }>("/api/scans/sync", {
    method: "POST",
  }).then(result => ({ ...result, findings: (result.findings ?? []).map(normalizeFinding) })),
  investigate: (id: string) =>
    req<FindingDetail>(`/api/findings/${id}/investigate`, { method: "POST" }).then(normalizeFinding),
  restoreWorkspace: (payload: { rationale: string; selections: { finding_id: string; fingerprint: string }[]; targeted?: boolean; decided_by?: string }) =>
    req<{ remediation: Remediation }>("/api/remediations/restore-workspace", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  reconcileFinding: (
    id: string,
    payload: {
      decided_by: string;
      rationale: string;
      expected_fingerprint: string;
      engineer_prompt?: string;
      decision_version?: string;
      confirm_full_resource_restore?: boolean;
      approved_full_fields?: string[];
      selections: SelectedItemDecision[];
      request_id?: string;
    }
  ) =>
    req<ReconcileResponse>(`/api/findings/${id}/reconcile`, {
      method: "POST",
      body: JSON.stringify({ ...payload, request_id: payload.request_id ?? requestId() }),
    }).then(result => ({ ...result, finding: normalizeFinding(result.finding) })),
  getRemediationPrStatus: (remId: string) =>
    req<RemediationPrStatus>(`/api/remediations/${remId}/pr-status`),
  getRemediationConsumers: (remId: string) =>
    req<RemediationConsumers>(`/api/remediations/${remId}/consumers`),
  reviseRemediation: (id: string, payload: {
    feedback: string; expected_head_sha: string; expected_base_sha: string; expected_fingerprint: string; decided_by: string;
  }) => req<{ message: string; head_sha: string }>(`/api/remediations/${id}/revise`, {
    method: "POST", body: JSON.stringify(payload),
  }),
  rerunRemediationGate: (remId: string) =>
    req<{ remediation: Remediation; finding: FindingDetail | null; message: string }>(
      `/api/remediations/${remId}/rerun-gate`,
      { method: "POST" }
    ).then(result => ({ ...result, finding: result.finding ? normalizeFinding(result.finding) : null })),
  remediateUpdateTerraform: (
    id: string,
    payload: {
      decided_by: string;
      rationale: string;
      expected_fingerprint: string;
      engineer_prompt?: string;
      extra_instructions?: string;
      adoption_paths?: string[];
      request_id?: string;
    }
  ) =>
    req<FindingDetail>(`/api/findings/${id}/remediate/update-terraform`, {
      method: "POST",
      body: JSON.stringify({ ...payload, request_id: payload.request_id ?? requestId() }),
    }).then(normalizeFinding),
  verify: (id: string, simulateClean = false) =>
    req<FindingDetail>(`/api/findings/${id}/verify`, {
      method: "POST",
      body: JSON.stringify(
        simulateClean
          ? { plan: { format_version: "1.2", terraform_version: "1.10.5", resource_drift: [], resource_changes: [], errored: false } }
          : {}
      ),
    }).then(normalizeFinding),
  refreshRemediation: (remId: string) => req<Remediation>(`/api/remediations/${remId}/refresh`),
  /** Recompute who made the change from CloudTrail. */
  refreshAttribution: (id: string) =>
    req<FindingDetail>(`${findingPath(id)}/attribution`, { method: "POST" }).then(normalizeFinding),
  /** State observations of a target, newest first, and the notice of the latest one. */
  stateHistory: (targetId: string, limit = 50) =>
    req<StateHistory>(`/api/targets/${encodeURIComponent(targetId)}/state-history?limit=${limit}`),
  startDiscovery: (scope?: { account_id?: string; region?: string }) =>
    req<{ run_id: string }>("/api/discovery/run", { method: "POST", body: JSON.stringify(scope ?? {}) }),
  listDiscoveryRuns: () => req<DiscoveryRun[]>("/api/discovery/runs"),
  getDiscoveryRun: (id: string) => req<DiscoveryRun>(`/api/discovery/runs/${encodeURIComponent(id)}`),
  decideUnmanaged: (
    id: string,
    payload: {
      decision: "adopt" | "ignore";
      request_id?: string;
      target_id?: string;
      address?: string;
      reason?: string;
      expires_at?: string;
    },
  ) =>
    req<UnmanagedDecisionResponse>(`${findingPath(id)}/unmanaged-decision`, {
      method: "POST",
      body: JSON.stringify({ ...payload, request_id: payload.request_id ?? requestId() }),
    }).then(result => ({ ...result, finding: result.finding ? normalizeFinding(result.finding) : undefined })),
  listDiscoveryIgnores: (includeExpired = false) =>
    req<DiscoveryIgnore[]>(`/api/discovery/ignores?include_expired=${includeExpired}`),
  deleteDiscoveryIgnore: (id: string) =>
    req<{ deleted: string }>(`/api/discovery/ignores/${encodeURIComponent(id)}`, { method: "DELETE" }),
};


export function repositoryDecisions(repo: string) {
  return req<import("./types").RepositoryDecisionView>(`/api/repositories/${repo.split("/").map(encodeURIComponent).join("/")}/decisions`);
}
export function submitRepositoryDecisions(repo: string, body: unknown) {
  return req<import("./types").RepositoryDecisionResult>(`/api/repositories/${repo.split("/").map(encodeURIComponent).join("/")}/decisions`,
    { method: "POST", body: JSON.stringify(body) });
}

export function cancelRepositoryDecisions(repo: string, batchId: string) {
  return req<import("./types").RepositoryDecisionResult>(`/api/repositories/${repo.split("/").map(encodeURIComponent).join("/")}/decisions/${encodeURIComponent(batchId)}/cancel`, { method: "POST" });
}
