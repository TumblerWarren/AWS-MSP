import { ConsoleSelect } from "./ConsoleSelect";
import { useEffect, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { api, errorMessage, type HistoryRow } from "../api";
import { Breadcrumbs, EmptyState, FormErrorBanner, formatDirection, formatTime, PageHeader, Status } from "./ConsoleUI";

function workspace(row: HistoryRow) {
  return [row.repo, row.root || ".", row.account, row.region].filter(Boolean).join(" / ");
}

export function HistoryPage({ onOpen }: { onOpen: (id: string) => void }) {
  const [rows, setRows] = useState<HistoryRow[]>([]);
  const [filter, setFilter] = useState("");
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .history()
      .then(data => {
        if (active) setRows(data);
      })
      .catch(err => {
        if (active) setError(errorMessage(err, "Could not load remediation history."));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [revision]);

  const visible = rows.filter(
    row =>
      (!filter || workspace(row) === filter) &&
      [workspace(row), row.address, row.direction, formatDirection(row.direction), row.status]
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase()),
  );

  return (
    <main className="console-page console-fade-in">
      <Breadcrumbs current="Remediation history" />
      <PageHeader
        title="Remediation history"
        description="Review recorded decisions, policy results and independent verification."
        actions={
          <button type="button" disabled={loading} className="console-button" onClick={() => setRevision(n => n + 1)}>
            <RefreshCw aria-hidden="true" />
            Refresh
          </button>
        }
      />
      <FormErrorBanner message={error} onDismiss={() => setError(null)} />
      <section className="console-container">
        <div className="console-container-header">
          <div>
            <h2>
              Remediation attempts <span className="console-secondary">({visible.length})</span>
            </h2>
            <p>Each record is one attempt, including pending, blocked and failed changes.</p>
          </div>
        </div>
        <div className="console-filter-bar">
          <label className="console-search">
            <Search aria-hidden="true" />
            <input
              aria-label="Find remediation attempts"
              placeholder="Find by resource, decision or result"
              value={query}
              onChange={event => setQuery(event.target.value)}
            />
          </label>
          <ConsoleSelect
            aria-label="Filter by deployment target"
            value={filter}
            onChange={event => setFilter(event.target.value)}
          >
            <option value="">All deployment targets</option>
            {[...new Set(rows.map(workspace))].sort().map(value => (
              <option key={value}>{value}</option>
            ))}
          </ConsoleSelect>
        </div>
        {loading ? (
          <EmptyState loading title="Loading attempts…" />
        ) : !visible.length ? (
          <EmptyState
            title={rows.length ? "No matching attempts" : "No recorded attempts"}
            description="Remediation attempts and their verification results will appear here."
          />
        ) : (
          <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Remediation attempts">
            <table className="console-table">
              <thead>
                <tr>
                  {["Time", "Deployment target", "Resource", "Decision", "Result"].map(label => (
                    <th scope="col" key={label}>
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {visible.map(row => (
                  <tr key={row.id}>
                    <td className="whitespace-nowrap">
                      <time dateTime={row.time}>{formatTime(row.time)}</time>
                    </td>
                    <td>
                      <span className="break-all">{row.repo}</span>
                      <code className="console-table-secondary break-all">{row.root || "."}</code>
                      <span className="console-table-secondary">
                        {row.account} · {row.region}
                      </span>
                    </td>
                    <td>
                      <button type="button" className="console-resource-link" onClick={() => onOpen(row.finding_id)}>
                        <code className="break-all">{row.address}</code>
                      </button>
                    </td>
                    <td>{formatDirection(row.direction)}</td>
                    <td>
                      <Status value={row.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="console-container-footer">
          <span>Times use your browser’s local time zone.</span>
          <span>{visible.length} attempts</span>
        </div>
      </section>
    </main>
  );
}

export default HistoryPage;
