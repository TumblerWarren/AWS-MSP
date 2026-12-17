import type { DiscoveryRun, DiscoverySkippedAccount } from "../../types";
import { FormErrorBanner, Status, formatTime } from "../ConsoleUI";

type RescanTarget = DiscoverySkippedAccount["rescan_targets"][number];

function targetLabel(target: RescanTarget): string {
  const workspace = target.workspace && target.workspace !== "default" ? ` [${target.workspace}]` : "";
  return `${target.repo || "Unknown repository"} / ${target.root_dir || "."}${workspace}`;
}

/** The newest discovery run: counts, accounts that were skipped and why, errors, and a per-region table. */
export function DiscoveryRunPanel({
  run,
  error,
  onDismissError,
  onScanTarget,
  scanBusy,
}: {
  run: DiscoveryRun | null;
  error: string | null;
  onDismissError: () => void;
  onScanTarget?: (targetId: string) => void;
  scanBusy?: boolean;
}) {
  if (!run && !error) return null;
  const summary = run?.summary ?? {};
  const totals = summary.totals ?? {};
  const skipped = summary.skipped_accounts ?? [];
  const errors = summary.errors ?? [];
  const regions = summary.regions ?? [];
  const running = run?.status === "running";
  const scope = [summary.scope?.account_id, summary.scope?.region].filter(Boolean).join(" · ");

  return (
    <section className="console-container" aria-labelledby="discovery-run-heading">
      <div className="console-container-header">
        <div>
          <h2 id="discovery-run-heading">Unmanaged resource discovery</h2>
          {run && (
            <p>
              {running ? "Started" : "Finished"} {formatTime(running ? run.started_at : run.finished_at ?? run.started_at)}
              {scope ? ` · ${scope}` : " · all accounts and regions"}
            </p>
          )}
        </div>
        {run && <Status value={run.status} />}
      </div>
      <div className="console-container-body console-stack">
        <FormErrorBanner message={error} onDismiss={onDismissError} />
        {running && <p role="status" className="console-secondary">Discovery is listing live AWS resources. This page updates when it finishes.</p>}
        {run?.status === "failed" && <FormErrorBanner message={run.error || "The discovery run failed."} />}
        {run && !running && run.status !== "failed" && (
          <dl className="console-metadata">
            <div><dt>Accounts scanned</dt><dd>{totals.accounts_scanned ?? 0}</dd></div>
            <div><dt>Accounts skipped</dt><dd className={skipped.length ? "console-error-text" : undefined}>{totals.accounts_skipped ?? skipped.length}</dd></div>
            <div><dt>Unmanaged resources</dt><dd>{totals.unmanaged ?? 0}</dd></div>
            <div><dt>New / updated / resolved</dt><dd>{totals.created ?? 0} / {totals.updated ?? 0} / {totals.resolved ?? 0}</dd></div>
          </dl>
        )}

        {skipped.map(account => (
          <div key={account.account_id} className="console-alert warning tight" role="status">
            <div className="console-alert-body">
              <strong>Account <code>{account.account_id}</code> was not scanned</strong>
              <span>
                A missing or stale inventory of managed resources would report resources as unmanaged by mistake.
                Rescan these targets, then run discovery again.
              </span>
              <ul className="space-y-1 text-sm">
                {account.rescan_targets.map(target => (
                  <li key={target.target_id ?? targetLabel(target)} className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <span className="break-all">{targetLabel(target)}</span>
                    <span className="console-secondary">{target.reason}</span>
                    {onScanTarget && target.target_id && (
                      <button
                        type="button"
                        className="console-button"
                        disabled={scanBusy}
                        onClick={() => onScanTarget(target.target_id!)}
                      >
                        Rescan target
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        ))}

        {errors.length > 0 && (
          <div className="console-alert error tight" role="alert">
            <div className="console-alert-body">
              <strong>Some regions could not be listed ({errors.length})</strong>
              <ul className="space-y-1 text-sm">
                {errors.map((item, index) => (
                  <li key={`${item.account_id}-${item.region}-${index}`} className="break-words">
                    <code>{item.account_id}</code> · <code>{item.region}</code>: {item.message}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {regions.length > 0 && (
          <details className="console-disclosure">
            <summary>Accounts and regions ({regions.length})</summary>
            <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Discovery results by account and region">
              <table className="console-table">
                <thead>
                  <tr>
                    <th scope="col">Account / Region</th>
                    <th scope="col">Status</th>
                    <th scope="col">Listed</th>
                    <th scope="col">Managed</th>
                    <th scope="col">Unmanaged</th>
                    <th scope="col">Source</th>
                  </tr>
                </thead>
                <tbody>
                  {regions.map(row => (
                    <tr key={`${row.account_id}-${row.region}`}>
                      <td>
                        <code>{row.account_id}</code>
                        <span className="console-table-secondary">{row.region}</span>
                      </td>
                      <td><Status value={row.status === "scanned" ? "completed" : row.status} /></td>
                      <td>{row.listed ?? "-"}</td>
                      <td>{row.managed ?? "-"}</td>
                      <td>{row.unmanaged ?? "-"}</td>
                      <td>{row.source || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        )}
      </div>
    </section>
  );
}
