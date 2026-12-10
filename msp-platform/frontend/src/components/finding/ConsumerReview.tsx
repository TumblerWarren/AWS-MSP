import { useCallback, useEffect, useId, useState } from "react";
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

function approvalLabel(row: ConsumerRow): string {
  if (row.approval === "approved_target") return "Approved target";
  if (row.approval === "approved") return "Change approved";
  return "Must be no change";
}

/**
 * Lists every onboarded environment a PR changes and asks the engineer to approve each
 * collateral change explicitly. CI re-checks each approval against that environment's own plan.
 */
export function ConsumerReview({ remediationId, busy, onApproved }: {
  remediationId: string;
  busy?: boolean;
  onApproved?: () => void;
}) {
  const [data, setData] = useState<RemediationConsumers | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [rationale, setRationale] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const rationaleId = useId();

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.getRemediationConsumers(remediationId));
      setSelected({});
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

  const pending = data.consumers.filter(row => row.needs_approval);
  const chosen = pending.filter(row => selected[row.unit_key]);

  async function submit() {
    if (!data?.head_sha || !data.base_sha) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.approveRemediationConsumers(remediationId, {
        rationale,
        expected_head_sha: data.head_sha,
        expected_base_sha: data.base_sha,
        approvals: chosen.map(row => ({
          unit_key: row.unit_key,
          approved_plan_digest: row.plan_digest ?? "",
          approved_addresses: Array.from(new Set(row.planned_changes.map(change => change.address))),
        })),
      });
      setData(res.consumers);
      setSelected({});
      setMessage(res.message);
      onApproved?.();
    } catch (err) {
      setError(errorMessage(err, "Failed to record the environment approvals."));
    } finally {
      setSubmitting(false);
    }
  }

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
          <button type="button" className="console-button" disabled={loading || submitting} onClick={() => void load()}>
            <RefreshCw className={loading ? "animate-spin" : undefined} aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      <div className="space-y-3 p-4">
        <p className="text-xs text-console-secondary max-w-prose">
          This change reaches more than the selected target. Each environment is planned with its own role and compared with its own
          baseline. A change is blocked unless you approve it here for that environment.
        </p>
        <FormErrorBanner message={error} onDismiss={() => setError(null)} />
        {message && (
          <p role="status" className="rounded-console border border-console-success bg-console-success-bg px-3 py-2 text-xs text-console-success">
            {message}
          </p>
        )}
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
                <th scope="col">Approval</th>
              </tr>
            </thead>
            <tbody>
              {data.consumers.map(row => (
                <tr key={row.unit_key}>
                  <td className="font-medium">{row.environment || "unknown"}</td>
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
                  </td>
                  <td>{gateStatus(row)}</td>
                  <td className="text-xs">
                    {row.needs_approval ? (
                      <label className="inline-flex items-start gap-2">
                        <input
                          type="checkbox"
                          checked={Boolean(selected[row.unit_key])}
                          disabled={busy || submitting}
                          onChange={event => setSelected(prev => ({ ...prev, [row.unit_key]: event.target.checked }))}
                        />
                        <span>
                          Approve this change in <strong>{row.environment}</strong>
                        </span>
                      </label>
                    ) : (
                      approvalLabel(row)
                    )}
                  </td>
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

        {pending.length > 0 && (
          <div className="flex flex-wrap items-end gap-3 border-t border-console-border pt-3">
            <div className="flex-1 min-w-[220px] space-y-1">
              <label htmlFor={rationaleId} className="block text-xs font-medium text-console-text">
                Why is this change acceptable in the selected environments?
              </label>
              <input
                id={rationaleId}
                type="text"
                value={rationale}
                onChange={event => setRationale(event.target.value)}
                className="w-full rounded border border-console-control-border bg-console-surface px-2.5 py-1 text-sm text-console-text"
              />
            </div>
            <button
              type="button"
              className="console-button console-primary"
              disabled={busy || submitting || chosen.length === 0 || !rationale.trim()}
              onClick={() => void submit()}
            >
              {submitting ? "Saving approvals..." : `Approve ${chosen.length} environment${chosen.length === 1 ? "" : "s"}`}
            </button>
          </div>
        )}
        {data.approvals_digest && (
          <p className="text-xs text-console-secondary">
            Approved by {data.approved_by ?? "an engineer"} · approvals <span className="font-mono">{data.approvals_digest.slice(0, 12)}</span>
          </p>
        )}
      </div>
    </section>
  );
}
