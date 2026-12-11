import type { FindingSummary } from "../types";

export interface InboxFilters {
  query: string;
  repo: string;
  severity: string;
  status: string;
  workspace: string;
  account: string;
  ascending: boolean;
}

/** One Terraform root and workspace. Multi-account roots report several accounts under one target. */
export function deploymentKey(finding: FindingSummary): string {
  return JSON.stringify([
    finding.repo,
    finding.root_dir,
    finding.workspace || "default",
    finding.target_id || finding.account_id,
    finding.target_id ? "" : finding.region,
  ]);
}

export function findingAccounts(findings: FindingSummary[]): string[] {
  return [...new Set(findings.map(f => f.account_id).filter(Boolean))].sort();
}

export function workspaceKey(finding: FindingSummary): string {
  return JSON.stringify([
    finding.repo,
    finding.root_dir,
    finding.workspace || "default",
    finding.target_id || finding.account_id,
    finding.target_id ? "" : finding.region,
    finding.state_lineage,
  ]);
}

export function filterAndSortFindings(findings: FindingSummary[], filters: InboxFilters): FindingSummary[] {
  const q = filters.query.trim().toLowerCase();
  return findings
    .filter(
      f =>
        (filters.repo === "all" || f.repo === filters.repo) &&
        (filters.severity === "all" || f.severity === filters.severity) &&
        (filters.status === "all" || f.status === filters.status) &&
        (filters.workspace === "all" ||
          deploymentKey(f) === filters.workspace) &&
        (filters.account === "all" || f.account_id === filters.account) &&
        (!q ||
          [f.address, f.resource_id, f.resource_type, f.repo, f.root_dir, f.workspace, f.account_id, f.region].some(value =>
            value?.toLowerCase().includes(q),
          )),
    )
    .sort((a, b) => (filters.ascending ? a.address.localeCompare(b.address) : b.address.localeCompare(a.address)));
}
