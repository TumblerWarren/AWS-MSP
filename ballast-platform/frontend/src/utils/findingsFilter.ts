import type { FindingSummary } from "../types";

export interface InboxFilters {
  query: string;
  repo: string;
  severity: string;
  status: string;
  workspace: string;
  account: string;
  /** `all`, `drift` (changes to managed resources), `unmanaged_resource` or `state_ahead_of_code`. */
  kind: string;
  ascending: boolean;
}

export const UNMANAGED_KIND = "unmanaged_resource";
export const STATE_AHEAD_KIND = "state_ahead_of_code";

export const KIND_FILTERS: { value: string; label: string }[] = [
  { value: "all", label: "All kinds" },
  { value: "drift", label: "Drift" },
  { value: UNMANAGED_KIND, label: "Unmanaged" },
  { value: STATE_AHEAD_KIND, label: "State ahead of code" },
];

/** The badge text of a finding kind. Plain drift (modified, deleted) has no badge. */
export function kindBadge(kind: string): string | null {
  if (kind === UNMANAGED_KIND) return "Unmanaged";
  if (kind === STATE_AHEAD_KIND) return "State ahead of code";
  return null;
}

export function matchesKind(finding: FindingSummary, kind: string): boolean {
  if (kind === "all") return true;
  if (kind === "drift") return finding.drift_kind !== UNMANAGED_KIND && finding.drift_kind !== STATE_AHEAD_KIND;
  return finding.drift_kind === kind;
}

/** A finding that a repository target owns. Unmanaged resources that match no target have no repository. */
export function hasTarget(finding: FindingSummary): boolean {
  return finding.drift_kind !== UNMANAGED_KIND || Boolean(finding.repo);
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
        matchesKind(f, filters.kind) &&
        (filters.workspace === "all" ||
          deploymentKey(f) === filters.workspace) &&
        (filters.account === "all" || f.account_id === filters.account) &&
        (!q ||
          [f.address, f.resource_id, f.resource_name, f.resource_type, f.repo, f.root_dir, f.workspace, f.account_id, f.region].some(value =>
            value?.toLowerCase().includes(q),
          )),
    )
    .sort((a, b) => (filters.ascending ? a.address.localeCompare(b.address) : b.address.localeCompare(a.address)));
}
