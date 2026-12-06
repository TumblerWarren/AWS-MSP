import type {
  FindingDetail,
  FindingSummary,
  ModelPreferences,
  ModelTrace,
  PlatformConfig,
  ReconcileResponse,
  Remediation,
  RemediationPrStatus,
  ScanProgress,
  SelectedItemDecision,
  OnboardingBinding,
  OnboardingTarget,
} from "./types";

export interface SessionStatus {
  required: boolean;
  authenticated: boolean;
}

function requestId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), value => value.toString(16).padStart(2, "0")).join("");
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/api/auth/")) {
      window.dispatchEvent(new Event("msp-session-expired"));
    }
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      // ignore non-json
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export interface HistoryRow {
  id: string; finding_id: string; repo: string; root: string; address: string;
  account: string; region: string; direction: string; status: string; time: string;
}

export const api = {
  history: () => req<HistoryRow[]>("/api/remediations/history"),
  onboardingTargets: () => req<OnboardingTarget[]>("/api/onboarding/targets"),
  verifyTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/verify`, { method: "POST" }),
  refreshTarget: (id: string) => req<OnboardingTarget>(`/api/onboarding/targets/${encodeURIComponent(id)}/refresh`, { method: "POST" }),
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
    investigator_role_arn?: string;
    github_repo?: string;
    github_token?: string;
  }) =>
    req<PlatformConfig>("/api/config/credentials", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listFindings: () => req<FindingSummary[]>("/api/findings"),
  getFinding: (id: string) => req<FindingDetail>(`/api/findings/${id}`),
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
  }),
  investigate: (id: string) =>
    req<FindingDetail>(`/api/findings/${id}/investigate`, { method: "POST" }),
  restoreWorkspace: (payload: { rationale: string; selections: { finding_id: string; fingerprint: string }[]; targeted?: boolean }) =>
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
    }),
  getRemediationPrStatus: (remId: string) =>
    req<RemediationPrStatus>(`/api/remediations/${remId}/pr-status`),
  reviseRemediation: (id: string, payload: {
    feedback: string; expected_head_sha: string; expected_base_sha: string; expected_fingerprint: string; decided_by: string;
  }) => req<{ message: string; head_sha: string }>(`/api/remediations/${id}/revise`, {
    method: "POST", body: JSON.stringify(payload),
  }),
  reapproveRemediation: (
    remId: string,
    payload: {
      decided_by?: string;
      rationale?: string;
      expected_head_sha?: string;
      expected_base_sha?: string;
    }
  ) =>
    req<{ remediation: Remediation; finding: FindingDetail | null; message: string }>(
      `/api/remediations/${remId}/reapprove`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),
  remediateUpdateTerraform: (
    id: string,
    payload: { decided_by: string; rationale: string; expected_fingerprint: string; engineer_prompt?: string; extra_instructions?: string; adoption_paths?: string[]; request_id?: string }
  ) =>
    req<FindingDetail>(`/api/findings/${id}/remediate/update-terraform`, {
      method: "POST",
      body: JSON.stringify({ ...payload, request_id: payload.request_id ?? requestId() }),
    }),
  verify: (id: string, simulateClean = false) =>
    req<FindingDetail>(`/api/findings/${id}/verify`, {
      method: "POST",
      body: JSON.stringify(
        simulateClean
          ? { plan: { format_version: "1.2", terraform_version: "1.10.5", resource_drift: [], resource_changes: [], errored: false } }
          : {}
      ),
    }),
  refreshRemediation: (remId: string) => req<Remediation>(`/api/remediations/${remId}/refresh`),
};
