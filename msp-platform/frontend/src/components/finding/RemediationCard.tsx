import { useId, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  ExternalLink,
  GitPullRequest,
  PauseCircle,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type { PolicyResult, Remediation, RemediationPrStatus } from "../../types";
import { api, errorMessage } from "../../api";
import { CopyableCode, FormErrorBanner, Status, formatDirection } from "../ConsoleUI";
import { ConsumerReview } from "./ConsumerReview";

export function PolicyGateBox({ policy }: { policy: PolicyResult }) {
  const allowed = policy.decision === "allow";
  return (
    <div className={`rounded-console border p-3.5 ${allowed ? "border-console-success bg-console-success-bg" : "border-console-error bg-console-error-bg"}`}>
      <div className="flex items-center justify-between mb-2.5 gap-2 flex-wrap">
        <div className="flex items-center gap-2 text-xs font-medium">
          {allowed ? (
            <ShieldCheck className="w-4 h-4 text-console-success" aria-hidden="true" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-console-error" aria-hidden="true" />
          )}
          <span className={allowed ? "text-console-success" : "text-console-error"}>
            Deterministic policy gate: {allowed ? "ALLOWED" : "BLOCKED"}
          </span>
          <span className="font-mono text-xs text-console-secondary">mode={policy.mode}</span>
        </div>
        <span className="font-mono text-xs text-console-secondary">
          +{policy.summary.create ?? 0} ~{policy.summary.update ?? 0} ±{policy.summary.replace ?? 0} -{policy.summary.delete ?? 0}
        </span>
      </div>
      <div className="space-y-1.5">
        {policy.checks.map(chk => (
          <div key={chk.id} className="flex items-start gap-2 text-xs">
            {chk.status === "pass" && <CheckCircle2 className="w-3.5 h-3.5 text-console-success shrink-0 mt-0.5" aria-hidden="true" />}
            {chk.status === "fail" && <XCircle className="w-3.5 h-3.5 text-console-error shrink-0 mt-0.5" aria-hidden="true" />}
            {chk.status === "warn" && <AlertTriangle className="w-3.5 h-3.5 text-console-warning shrink-0 mt-0.5" aria-hidden="true" />}
            <span className="font-mono text-xs text-console-text shrink-0">{chk.id}</span>
            <span className="text-console-secondary break-words">{chk.message}</span>
            {chk.addresses.length > 0 && (
              <span className="font-mono text-xs text-console-text break-all">[{chk.addresses.join(", ")}]</span>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

export function RemediationCard({
  rem,
  onConfirmReapprove,
  busy,
}: {
  rem: Remediation;
  onConfirmReapprove?: (headSha: string, baseSha: string, rationale?: string) => void;
  busy?: boolean;
}) {
  const [prStatus, setPrStatus] = useState<RemediationPrStatus | null>(null);
  const [loadingPr, setLoadingPr] = useState(false);
  const [prError, setPrError] = useState<string | null>(null);
  const [reapproveRationale, setReapproveRationale] = useState("");
  const noteInputId = useId();
  const prPanelRef = useRef<HTMLDivElement>(null);

  async function inspectLivePr() {
    setLoadingPr(true);
    setPrError(null);
    try {
      const st = await api.getRemediationPrStatus(rem.id);
      setPrStatus(st);
      requestAnimationFrame(() => prPanelRef.current?.focus());
    } catch (err) {
      setPrError(errorMessage(err, "Failed to inspect pull request status."));
    } finally {
      setLoadingPr(false);
    }
  }

  const dirLabel =
    rem.direction === "update_terraform"
      ? "Update IaC (PR)"
      : formatDirection(rem.direction);

  return (
    <div className="rounded-console border border-console-border bg-console-surface p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          {rem.direction === "restore" ? (
            <RotateCcw className="w-4 h-4 text-console-warning" aria-hidden="true" />
          ) : rem.direction === "update_terraform" ? (
            <GitPullRequest className="w-4 h-4 text-console-accent" aria-hidden="true" />
          ) : rem.direction === "defer" ? (
            <PauseCircle className="w-4 h-4 text-console-secondary" aria-hidden="true" />
          ) : (
            <ClipboardCheck className="w-4 h-4 text-console-accent" aria-hidden="true" />
          )}
          <span className="text-sm font-medium text-console-text">{dirLabel}</span>
          <Status value={rem.status} />
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          {rem.pr_url && (
            <a
              href={rem.pr_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-console-accent hover:text-console-accent font-mono"
            >
              PR #{rem.pr_number} <ExternalLink className="w-3 h-3" aria-hidden="true" />
            </a>
          )}
          {rem.github_run_url && (
            <a
              href={rem.github_run_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-console-success hover:text-console-success font-mono"
            >
              Actions run <ExternalLink className="w-3 h-3" aria-hidden="true" />
            </a>
          )}
          {rem.branch_name && (
            <CopyableCode value={rem.branch_name} label="branch name" />
          )}
          {rem.head_sha && (
            <CopyableCode
              value={rem.head_sha}
              label="approved head commit SHA"
              display={`approved head:${rem.head_sha.slice(0, 7)}${rem.base_sha ? ` base:${rem.base_sha.slice(0, 7)}` : ""}`}
            />
          )}
        </div>
      </div>

      {rem.rationale && <p className="text-xs text-console-secondary break-words">Rationale: {rem.rationale}</p>}
      {rem.patch_summary && <p className="text-xs text-console-text whitespace-pre-line break-words">{rem.patch_summary}</p>}
      {rem.error && (
        <div role="alert" className="rounded border border-console-error bg-console-error-bg px-3 py-2 text-xs text-console-error font-mono break-words">
          {rem.error}
        </div>
      )}
      {rem.policy_result && <PolicyGateBox policy={rem.policy_result} />}
      {(rem.direction === "update_terraform" || rem.direction === "update_iac") && rem.pr_number && (rem.status === "pr_open" || rem.status === "blocked") && (
        <ConsumerReview remediationId={rem.id} busy={busy} />
      )}
      {rem.patch_diff && (
        <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
          <div className="border-b border-console-border bg-console-surface px-3 py-1.5 font-mono text-xs text-console-secondary">
            Initial IaC patch
          </div>
          <pre className="p-3 text-xs font-mono overflow-x-auto text-console-text leading-relaxed">
            {rem.patch_diff}
          </pre>
        </div>
      )}
      {rem.direction === "update_terraform" && rem.pr_number && rem.status === "pr_open" && onConfirmReapprove && (
        <div className="space-y-2 pt-2 border-t border-console-border">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-console-secondary">
              Inspect live PR diff and bind immutable S3 approval if head or base branch moved.
            </span>
            <button
              type="button"
              disabled={busy || loadingPr}
              onClick={() => void inspectLivePr()}
              className="inline-flex items-center gap-1.5 rounded-md border border-console-accent bg-console-accent-bg px-2.5 py-1 text-xs font-medium text-console-accent hover:bg-console-accent-bg disabled:opacity-50 cursor-pointer transition"
            >
              <RefreshCw className={`w-3 h-3 ${loadingPr ? "animate-spin" : ""}`} aria-hidden="true" />
              {loadingPr ? "Loading PR diff..." : prStatus ? "Refresh live PR diff" : "Inspect live PR & reapprove"}
            </button>
          </div>
          <FormErrorBanner message={prError} onDismiss={() => setPrError(null)} />
          {prStatus && (
            <div
              ref={prPanelRef}
              tabIndex={-1}
              className="rounded-md border border-console-accent bg-console-accent-bg p-3 space-y-2 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                <span className="text-console-text break-all">
                  Live PR #{prStatus.pr_number} ({prStatus.state}) · head: {prStatus.head_sha.slice(0, 8)} · base:{" "}
                  {prStatus.base_sha.slice(0, 8)}
                </span>
                <span className={prStatus.needs_reapproval ? "text-console-warning" : "text-console-success"}>
                  {prStatus.needs_reapproval ? "Revision moved — reapproval needed" : "Matches approved SHAs"}
                </span>
              </div>
              {prStatus.changed_files.length > 0 && (
                <ul className="space-y-0.5 font-mono text-xs text-console-text max-h-28 overflow-y-auto">
                  {prStatus.changed_files.map(f => (
                    <li key={f.filename} className="break-all">
                      [{f.status}] {f.filename} (+{f.additions}/-{f.deletions})
                    </li>
                  ))}
                </ul>
              )}
              <div className="flex flex-wrap items-end gap-2 pt-1">
                <div className="flex-1 min-w-[180px] space-y-1">
                  <label htmlFor={noteInputId} className="block text-xs font-medium text-console-text">
                    Reapproval note (optional)
                  </label>
                  <input
                    id={noteInputId}
                    type="text"
                    value={reapproveRationale}
                    onChange={e => setReapproveRationale(e.target.value)}
                    placeholder="Optional reapproval note..."
                    className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1 text-xs text-console-text"
                  />
                </div>
                <button
                  type="button"
                  disabled={busy || prStatus.state !== "open"}
                  onClick={() => {
                    onConfirmReapprove(prStatus.head_sha, prStatus.base_sha, reapproveRationale);
                    setPrStatus(null);
                  }}
                  className="rounded-md bg-console-primary px-3 py-1 text-xs font-semibold text-console-on-primary hover:bg-console-accent disabled:opacity-50 cursor-pointer transition"
                >
                  Confirm approval ({prStatus.head_sha.slice(0, 7)}/{prStatus.base_sha.slice(0, 7)})
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
