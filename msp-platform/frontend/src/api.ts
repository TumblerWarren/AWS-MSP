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
} from "./types";

const TOKEN_KEY = "msp_api_token";

export function getApiToken(): string {
  try {
    return window.localStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setApiToken(token: string): void {
  try {
    if (token.trim()) window.localStorage.setItem(TOKEN_KEY, token.trim());
    else window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore storage errors
  }
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getApiToken();
  const authHeaders: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...authHeaders, ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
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

export const api = {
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
  triggerScan: () => req<{ mode: string; correlation_id: string; message: string; scan?: ScanProgress }>("/api/scans/trigger", {
    method: "POST",
    body: JSON.stringify({}),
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
      decision_version?: string;
      confirm_full_resource_restore?: boolean;
      selections: SelectedItemDecision[];
    }
  ) =>
    req<ReconcileResponse>(`/api/findings/${id}/reconcile`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getRemediationPrStatus: (remId: string) =>
    req<RemediationPrStatus>(`/api/remediations/${remId}/pr-status`),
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
    payload: { decided_by: string; rationale: string; expected_fingerprint: string; extra_instructions?: string; adoption_paths?: string[] }
  ) =>
    req<FindingDetail>(`/api/findings/${id}/remediate/update-terraform`, {
      method: "POST",
      body: JSON.stringify(payload),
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
