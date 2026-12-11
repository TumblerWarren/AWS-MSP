import type { FindingSummary } from "../types";

export interface InboxFilters {
  query: string;
  repo: string;
  severity: string;
  status: string;
  workspace: string;
  ascending: boolean;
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
          JSON.stringify([f.repo, f.root_dir, f.workspace || "default", f.account_id, f.region]) === filters.workspace) &&
        (!q ||
          [f.address, f.resource_id, f.resource_type, f.repo, f.root_dir, f.workspace, f.account_id, f.region].some(value =>
            value?.toLowerCase().includes(q),
          )),
    )
    .sort((a, b) => (filters.ascending ? a.address.localeCompare(b.address) : b.address.localeCompare(a.address)));
}
