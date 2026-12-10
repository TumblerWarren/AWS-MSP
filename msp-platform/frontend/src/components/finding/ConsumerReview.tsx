import { useCallback, useEffect, useState } from "react";
import { Layers, RefreshCw } from "lucide-react";
import type { ConsumerRow, RemediationConsumers } from "../../types";
import { api, errorMessage } from "../../api";
import { FormErrorBanner, Status } from "../ConsoleUI";

function plannedSummary(row: ConsumerRow): string {
  const parts = Object.entries(row.counts).map(([action, count]) => `${count} ${action}`);
  if (parts.length > 0) return parts.join(", ");
  return row.gate === "pending" ? "Waiting for plan" : "No change";
}

function gateStatus(row: ConsumerRow) {
  if (row.gate === "allow") return <Status value="allow" label="Allowed" />;
  if (row.gate === "pending") return <Status value="pending" label="Pending" />;
  return <Status value="blocked" label={row.gate === "missing" ? "No result" : "Blocked"} />;
}

/**
 * Read-only list of every onboarded environment a PR changes and what is planned in each.
 * Nothing here is an approval. The engineer reviews the same plans in the PR on GitHub before merging.
 */
export function ConsumerReview({ remediationId }: { remediationId: string; busy?: boolean }) {
  const [data, setData] = useState<RemediationConsumers | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.getRemediationConsumers(remediationId));
    } catch (err) {
      setError(errorMessage(err, "Failed to load the environments this PR affects."));
    } finally {
      setLoading(false);
    }
  }, [remediationId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!data) {
    return error ? <FormErrorBanner message={error} onDismiss={() => setError(null)} /> : null;
  }
  if (!data.applicable) return null;

  return (
    <section aria-label="Environments affected by this PR" className="rounded-console border border-console-border bg-console-surface">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-console-border px-4 py-3">
        <div className="flex items-center gap-2 text-sm font-medium text-console-text">
          <Layers className="w-4 h-4 text-console-accent" aria-hidden="true" />
          Environments affected by this PR
          <Status value={data.gate === "allow" ? "allow" : data.gate === "pending" ? "pending" : "blocked"} label={data.gate === "pending" ? "Gate pending" : data.gate === "allow" ? "Gate allowed" : "Gate blocked"} />
        </div>
        <div className="flex items-center gap-3 text-xs">
          {data.run_url && (
            <a href={data.run_url} target="_blank" rel="noreferrer" className="underline hover:text-console-accent">
              Gate run
            </a>
          )}
          <button type="button" className="console-button" disabled={loading} onClick={() => void load()}>
            <RefreshCw className={loading ? "animate-spin" : undefined} aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      <div className="space-y-3 p-4">
        <p className="text-xs text-console-secondary max-w-prose">
          This change reaches more than the selected environment. Each environment is planned with its own role and compared
          with its own baseline. Changes are listed under &quot;Needs your review&quot; in the pull request. They do not need a separate approval here.
        </p>
        <FormErrorBanner message={error} onDismiss={() => setError(null)} />
        {data.unregistered.length > 0 && (
          <div role="alert" className="rounded-console border border-console-error bg-console-error-bg px-3 py-2 text-xs text-console-error space-y-1">
            <p className="font-medium">Not onboarded. These consumers block the PR and cannot be bypassed.</p>
            <ul className="list-disc pl-4">
              {data.unregistered.map(item => (
                <li key={`${item.engine}:${item.path}`} className="break-words">
                  <span className="font-mono">{item.path}</span> ({item.engine}). {item.howto}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="console-table-scroll" role="region" aria-label="Environments affected by this PR" tabIndex={0}>
          <table className="console-table">
            <thead>
              <tr>
                <th scope="col">Environment</th>
                <th scope="col">Account</th>
                <th scope="col">Root</th>
                <th scope="col">Planned change</th>
                <th scope="col">Gate</th>
              </tr>
            </thead>
            <tbody>
              {data.consumers.map(row => (
                <tr key={row.unit_key}>
                  <td className="font-medium">
                    {row.environment || "unknown"}
                    {row.role === "approved_target" && <span className="block text-xs text-console-secondary">Selected</span>}
                  </td>
                  <td className="font-mono text-xs">
                    {row.account_id}
                    {row.region && <span className="block text-console-secondary">{row.region}</span>}
                  </td>
                  <td className="font-mono text-xs break-all">{row.path}</td>
                  <td>
                    <span className="block text-xs">{plannedSummary(row)}</span>
                    {row.planned_changes.length > 0 && (
                      <ul className="mt-1 space-y-0.5 font-mono text-xs text-console-secondary">
                        {row.planned_changes.map(change => (
                          <li key={change.address} className="break-all">
                            {change.actions.join("+")} {change.address}
                            {change.paths.length > 0 && ` (${change.paths.join(", ")})`}
                          </li>
                        ))}
                      </ul>
                    )}
                    {row.review.length > 0 && (
                      <ul className="mt-1 list-disc pl-4 text-xs text-console-warning">
                        {row.review.map(item => (
                          <li key={item.id} className="break-words">
                            {item.message}
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td>{gateStatus(row)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {data.reasons.length > 0 && data.gate !== "allow" && (
          <ul className="list-disc pl-4 text-xs text-console-secondary break-words">
            {data.reasons.map(reason => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
