import { ConsoleSelect } from "./ConsoleSelect";
import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Play, Radar, RefreshCw, Search } from "lucide-react";
import type { FindingSummary, ScanProgress } from "../types";
import type { DiscoveryRunState } from "../hooks/useDiscoveryRun";
import {
  KIND_FILTERS, deploymentKey, filterAndSortFindings, findingAccounts, hasTarget, type InboxFilters,
} from "../utils/findingsFilter";
import { Breadcrumbs, EmptyState, formatTime, PageHeader, Status } from "./ConsoleUI";
import { DiscoveryRunPanel } from "./discovery/DiscoveryRunPanel";
import { IgnoresList } from "./discovery/IgnoresList";
import { KindBadge } from "./finding/KindBadge";

export type { InboxFilters };
export { filterAndSortFindings };

export function FindingsPage({
  findings,
  loading,
  scan,
  busy,
  filters,
  onFiltersChange,
  onOpen,
  onScan,
  onSync,
  onRefresh,
  discovery,
  onScanTarget,
}: {
  findings: FindingSummary[];
  loading: boolean;
  scan: ScanProgress | null;
  busy: boolean;
  filters: InboxFilters;
  onFiltersChange: (next: InboxFilters) => void;
  onOpen: (id: string) => void;
  onScan: (repo?: string) => void;
  onSync: () => void;
  onRefresh: () => void;
  discovery: DiscoveryRunState;
  onScanTarget?: (targetId: string) => void;
}) {
  const [page, setPage] = useState(1);
  const pageSize = 20;
  const repos = useMemo(() => [...new Set(findings.map(f => f.repo).filter(Boolean))].sort(), [findings]);
  const accounts = useMemo(() => findingAccounts(findings), [findings]);
  // A filter on an account that is no longer listed (or with the select hidden) would silently hide findings.
  const accountFilter = accounts.length > 1 && accounts.includes(filters.account) ? filters.account : "all";
  const roots = useMemo(() => {
    const byKey = new Map<string, { label: string; accounts: Set<string> }>();
    for (const f of findings.filter(item => hasTarget(item) && (filters.repo === "all" || item.repo === filters.repo))) {
      const key = deploymentKey(f);
      const ws = f.workspace && f.workspace !== "default" ? ` [${f.workspace}]` : "";
      const entry = byKey.get(key) ?? { label: `${f.repo} / ${f.root_dir || "."}${ws}`, accounts: new Set<string>() };
      entry.accounts.add(f.account_id || "Not recorded");
      byKey.set(key, entry);
    }
    return [...byKey].map(([key, { label, accounts: ids }]) => ({ key, label: `${label} · ${[...ids].sort().join(", ")}` }));
  }, [findings, filters.repo]);
  const visible = useMemo(
    () => filterAndSortFindings(findings, { ...filters, account: accountFilter }), [findings, filters, accountFilter],
  );
  const pageCount = Math.max(1, Math.ceil(visible.length / pageSize));
  const current = Math.min(page, pageCount);
  const open = findings.filter(f => f.status !== "resolved");
  const high = open.filter(f => ["high", "critical"].includes(f.severity)).length;

  function patchFilters(partial: Partial<InboxFilters>) {
    onFiltersChange({ ...filters, ...partial });
    setPage(1);
  }

  return (
    <main className="console-page console-fade-in">
      <Breadcrumbs current="Drift Inbox" />
      <PageHeader
        title="Drift Inbox"
        count={open.length}
        description="Review configuration differences between your IaC and live AWS resources across all connected repositories."
        actions={
          <>
            <button type="button" className="console-button" onClick={onSync} disabled={busy}>
              <RefreshCw aria-hidden="true" />
              Sync GitHub
            </button>
            <button
              type="button"
              className="console-button"
              onClick={() => void discovery.start()}
              disabled={busy || discovery.active}
              title="List live AWS resources and report the ones that no Terraform state manages"
            >
              <Radar aria-hidden="true" />
              {discovery.active ? "Discovering…" : "Run discovery"}
            </button>
            <button
              type="button"
              className="console-button console-primary"
              onClick={() => onScan(filters.repo !== "all" ? filters.repo : undefined)}
              disabled={busy || scan?.status === "running"}
            >
              <Play aria-hidden="true" />
              {scan?.status === "running"
                ? "Scanning…"
                : filters.repo !== "all"
                  ? `Scan ${filters.repo.split("/")[1] || filters.repo}`
                  : "Run drift scan"}
            </button>
          </>
        }
      />
      <dl className="console-summary-strip">
        <div>
          <dt>Open findings</dt>
          <dd>{open.length}</dd>
        </div>
        <div>
          <dt>High / critical severity</dt>
          <dd className={high ? "console-error-text" : undefined}>{high}</dd>
        </div>
        <div>
          <dt>Deployment targets</dt>
          <dd>
            {new Set(findings.filter(hasTarget).map(deploymentKey)).size}
          </dd>
        </div>
        <div>
          <dt>Last scan</dt>
          <dd className="console-summary-status">
            {scan ? <Status value={scan.status} /> : <span className="console-secondary">Not run</span>}
          </dd>
          {scan && <small>{formatTime(scan.updated_at || scan.started_at)}</small>}
        </div>
      </dl>
      <DiscoveryRunPanel
        run={discovery.run}
        error={discovery.error}
        onDismissError={discovery.dismissError}
        onScanTarget={onScanTarget}
        scanBusy={busy || scan?.status === "running"}
      />
      <section className="console-container">
        <div className="console-container-header">
          <div>
            <h2>
              Findings <span className="console-secondary">({visible.length})</span>
            </h2>
            <p>Select a resource to investigate its drift and review remediation options.</p>
          </div>
          <button type="button" className="console-button" onClick={onRefresh} disabled={busy || loading}>
            <RefreshCw aria-hidden="true" />
            Refresh
          </button>
        </div>
        <div className="console-filter-bar">
          <label className="console-search">
            <Search aria-hidden="true" />
            <input
              aria-label="Find resources"
              placeholder="Find by resource, repository, root, workspace or account"
              value={filters.query}
              onChange={e => patchFilters({ query: e.target.value })}
            />
          </label>
          {repos.length > 1 && (
            <ConsoleSelect
              aria-label="Filter by repository"
              value={filters.repo}
              onChange={e => patchFilters({ repo: e.target.value, workspace: "all" })}
            >
              <option value="all">All repositories ({repos.length})</option>
              {repos.map(r => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </ConsoleSelect>
          )}
          <ConsoleSelect
            aria-label="Filter by severity"
            value={filters.severity}
            onChange={e => patchFilters({ severity: e.target.value })}
          >
            <option value="all">All severities</option>
            {["critical", "high", "medium", "low"].map(s => (
              <option key={s} value={s}>
                {s[0].toUpperCase() + s.slice(1)}
              </option>
            ))}
          </ConsoleSelect>
          <ConsoleSelect
            aria-label="Filter by finding kind"
            value={filters.kind}
            onChange={e => patchFilters({ kind: e.target.value })}
          >
            {KIND_FILTERS.map(option => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </ConsoleSelect>
          <ConsoleSelect
            aria-label="Filter by finding status"
            value={filters.status}
            onChange={e => patchFilters({ status: e.target.value })}
          >
            <option value="all">All statuses</option>
            {["open", "investigating", "investigated", "remediating", "blocked", "deferred", "resolved"].map(s => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </ConsoleSelect>
          <ConsoleSelect
            aria-label="Filter by deployment target"
            value={filters.workspace}
            onChange={e => patchFilters({ workspace: e.target.value })}
          >
            <option value="all">All deployment targets</option>
            {roots.map(root => (
              <option key={root.key} value={root.key}>
                {root.label}
              </option>
            ))}
          </ConsoleSelect>
          {accounts.length > 1 && (
            <ConsoleSelect
              aria-label="Filter by AWS account"
              value={accountFilter}
              onChange={e => patchFilters({ account: e.target.value })}
            >
              <option value="all">All accounts ({accounts.length})</option>
              {accounts.map(account => (
                <option key={account} value={account}>
                  {account}
                </option>
              ))}
            </ConsoleSelect>
          )}
        </div>
        {loading ? (
          <EmptyState loading title="Loading findings…" />
        ) : visible.length === 0 ? (
          <EmptyState
            title={findings.length ? "No matching findings" : "No drift findings"}
            description={
              findings.length
                ? "Try another search or clear your filters."
                : "Run a drift scan or sync GitHub to import the latest report."
            }
            action={
              findings.length ? (
                <button
                  type="button"
                  className="console-button"
                  onClick={() => patchFilters({ query: "", repo: "all", severity: "all", status: "all", workspace: "all", account: "all", kind: "all" })}
                >
                  Clear filters
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Drift findings">
            <table className="console-table">
              <thead>
                <tr>
                  <th scope="col" aria-sort={filters.ascending ? "ascending" : "descending"}>
                    <button type="button" className="console-sort" onClick={() => patchFilters({ ascending: !filters.ascending })}>
                      Resource
                      {filters.ascending ? <ArrowDown aria-hidden="true" /> : <ArrowUp aria-hidden="true" />}
                    </button>
                  </th>
                  <th scope="col">Severity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Repository / Target root</th>
                  <th scope="col">Account / Region</th>
                </tr>
              </thead>
              <tbody>
                {visible.slice((current - 1) * pageSize, current * pageSize).map(f => (
                  <tr key={f.id}>
                    <td>
                      <div className="console-kind-cell">
                        <button type="button" className="console-resource-link" onClick={() => onOpen(f.id)}>
                          <code className="break-all">{f.address}</code>
                        </button>
                        <KindBadge kind={f.drift_kind} />
                      </div>
                      <span className="console-table-secondary break-all">{f.resource_id || f.resource_type}</span>
                    </td>
                    <td>
                      <Status value={f.severity} severity />
                    </td>
                    <td>
                      <Status value={f.status} />
                    </td>
                    <td>
                      {hasTarget(f) ? (
                        <>
                          <span className="break-all">{f.repo}</span>
                          <code className="console-table-secondary break-all">
                            {f.root_dir || "."}
                            {f.workspace && f.workspace !== "default" ? ` · ws:${f.workspace}` : ""}
                          </code>
                        </>
                      ) : (
                        <span className="console-secondary">No matching target</span>
                      )}
                    </td>
                    <td>
                      <code>{f.account_id || "Not recorded"}</code>
                      <span className="console-table-secondary">{f.region || "Not recorded"}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="console-container-footer">
          <span>
            {visible.length
              ? `${(current - 1) * pageSize + 1}–${Math.min(current * pageSize, visible.length)} of ${visible.length} findings`
              : "No findings displayed"}
          </span>
          <div className="console-pagination">
            <button type="button" className="console-button" disabled={current <= 1} onClick={() => setPage(current - 1)}>
              Previous
            </button>
            <span aria-current="page">{current}</span>
            <button type="button" className="console-button" disabled={current >= pageCount} onClick={() => setPage(current + 1)}>
              Next
            </button>
          </div>
        </div>
      </section>
      <IgnoresList reloadKey={discovery.run?.id ? `${discovery.run.id}:${discovery.run.status}` : undefined} />
    </main>
  );
}

export default FindingsPage;
