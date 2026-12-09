import { ConsoleSelect } from "./ConsoleSelect";
import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Clock,
  ExternalLink,
  GitPullRequest,
  History,
  Loader2,
  PauseCircle,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  User,
  XCircle,
} from "lucide-react";
import type {
  FindingDetail,
  ModelTrace,
  PolicyResult,
  Remediation,
  RemediationPrStatus,
  SelectedItemDecision,
} from "../types";
import { api } from "../api";
import { A2uiDecisionSurfaceView } from "./A2uiDecisionSurface";
import { DiffView } from "./DiffView";
import { ConsoleTabs, EmptyState, Status } from "./ConsoleUI";

interface Props {
  finding: FindingDetail;
  busyAction: string | null;
  activeTrace?: ModelTrace | null;
  prevFindingId?: string | null;
  nextFindingId?: string | null;
  positionLabel?: string | null;
  onNavigateFinding?: (id: string) => void;
  onPrStatusChanged?: () => Promise<void> | void;
  onInvestigate: () => void;
  onRestore: (rationale: string) => void;
  onUpdateTerraform: (rationale: string, adoptionPaths: string[], engineerPrompt: string) => void;
  onReconcile: (payload: {
    rationale: string;
    engineer_prompt?: string;
    decision_version: string;
    confirm_full_resource_restore: boolean;
    approved_full_fields: string[];
    selections: SelectedItemDecision[];
  }) => void;
  onRevisionSaved: () => Promise<void>;
  onReapproveRemediation: (remId: string, expectedHeadSha: string, expectedBaseSha: string, rationale?: string) => void;
  onVerify: (simulateClean: boolean) => void;
  onInspectTrace?: () => void;
  githubConfigured: boolean;
  demoMode?: boolean;
}

function PolicyGateBox({ policy }: { policy: PolicyResult }) {
  const allowed = policy.decision === "allow";
  return (
    <div className={`rounded-console border p-3.5 ${allowed ? "border-console-success bg-console-success-bg" : "border-console-error bg-console-error-bg"}`}>
      <div className="flex items-center justify-between mb-2.5">
        <div className="flex items-center gap-2 text-xs font-medium">
          {allowed ? (
            <ShieldCheck className="w-4 h-4 text-console-success" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-console-error" />
          )}
          <span className={allowed ? "text-console-success" : "text-console-error"}>
            Deterministic Policy Gate: {allowed ? "ALLOWED" : "BLOCKED"}
          </span>
          <span className="font-mono text-xs text-console-secondary">mode={policy.mode}</span>
        </div>
        <span className="font-mono text-xs text-console-secondary">
          +{policy.summary.create ?? 0} ~{policy.summary.update ?? 0} ±{policy.summary.replace ?? 0} -{policy.summary.delete ?? 0}
        </span>
      </div>
      <div className="space-y-1.5">
        {policy.checks.map((chk) => (
          <div key={chk.id} className="flex items-start gap-2 text-xs">
            {chk.status === "pass" && <CheckCircle2 className="w-3.5 h-3.5 text-console-success shrink-0 mt-0.5" />}
            {chk.status === "fail" && <XCircle className="w-3.5 h-3.5 text-console-error shrink-0 mt-0.5" />}
            {chk.status === "warn" && <AlertTriangle className="w-3.5 h-3.5 text-console-warning shrink-0 mt-0.5" />}
            <span className="font-mono text-xs text-console-text shrink-0">{chk.id}</span>
            <span className="text-console-secondary">{chk.message}</span>
            {chk.addresses.length > 0 && (
              <span className="font-mono text-xs text-console-text">[{chk.addresses.join(", ")}]</span>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function RemediationCard({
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

  async function inspectLivePr() {
    setLoadingPr(true);
    setPrError(null);
    try {
      const st = await api.getRemediationPrStatus(rem.id);
      setPrStatus(st);
    } catch (err) {
      setPrError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingPr(false);
    }
  }
  const dirLabel =
    rem.direction === "restore"
      ? "Restore AWS from Terraform"
      : rem.direction === "update_terraform"
      ? "Update Terraform (PR)"
      : rem.direction === "defer"
      ? "Deferred Drift"
      : "Manual Handoff Checklist";
  return (
    <div className="rounded-console border border-console-border bg-console-surface p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {rem.direction === "restore" ? (
            <RotateCcw className="w-4 h-4 text-console-warning" />
          ) : rem.direction === "update_terraform" ? (
            <GitPullRequest className="w-4 h-4 text-console-accent" />
          ) : rem.direction === "defer" ? (
            <PauseCircle className="w-4 h-4 text-console-secondary" />
          ) : (
            <ClipboardCheck className="w-4 h-4 text-console-accent" />
          )}
          <span className="text-sm font-medium text-console-text">{dirLabel}</span>
          <span className="rounded-full border border-console-border bg-console-surface px-2 py-0.5 font-mono text-xs text-console-text">
            {rem.status}
          </span>
        </div>
        <div className="flex items-center gap-3 text-xs">
          {rem.pr_url && (
            <a
              href={rem.pr_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-console-accent hover:text-console-accent font-mono"
            >
              PR #{rem.pr_number} <ExternalLink className="w-3 h-3" />
            </a>
          )}
          {rem.github_run_url && (
            <a
              href={rem.github_run_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-console-success hover:text-console-success font-mono"
            >
              Actions Run <ExternalLink className="w-3 h-3" />
            </a>
          )}
          {rem.branch_name && (
            <span className="font-mono text-xs text-console-secondary">{rem.branch_name}</span>
          )}
          {rem.head_sha && (
            <span className="font-mono text-xs text-console-secondary">
              approved head:{rem.head_sha.slice(0, 7)}
              {rem.base_sha ? ` base:${rem.base_sha.slice(0, 7)}` : ""}
            </span>
          )}
        </div>
      </div>

      {rem.rationale && <p className="text-xs text-console-secondary">Rationale: {rem.rationale}</p>}
      {rem.patch_summary && <p className="text-xs text-console-text whitespace-pre-line">{rem.patch_summary}</p>}
      {rem.error && (
        <div className="rounded border border-console-error bg-console-error-bg px-3 py-2 text-xs text-console-error font-mono">
          {rem.error}
        </div>
      )}
      {rem.policy_result && <PolicyGateBox policy={rem.policy_result} />}
      {rem.patch_diff && (
        <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
          <div className="border-b border-console-border bg-console-surface px-3 py-1.5 font-mono text-xs text-console-secondary">
            Initial Terraform patch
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
              <RefreshCw className={`w-3 h-3 ${loadingPr ? "animate-spin" : ""}`} />
              {loadingPr ? "Loading PR Diff..." : prStatus ? "Refresh Live PR Diff" : "Inspect Live PR & Reapprove"}
            </button>
          </div>
          {prError && (
            <div className="rounded border border-console-error bg-console-error-bg px-2.5 py-1.5 text-xs text-console-error font-mono">
              {prError}
            </div>
          )}
          {prStatus && (
            <div className="rounded-md border border-console-accent bg-console-accent-bg p-3 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                <span className="text-console-text">
                  Live PR #{prStatus.pr_number} ({prStatus.state}) · head: {prStatus.head_sha.slice(0, 8)} · base:{" "}
                  {prStatus.base_sha.slice(0, 8)}
                </span>
                <span className={prStatus.needs_reapproval ? "text-console-warning" : "text-console-success"}>
                  {prStatus.needs_reapproval ? "Revision moved — reapproval needed" : "Matches approved SHAs"}
                </span>
              </div>
              {prStatus.changed_files.length > 0 && (
                <ul className="space-y-0.5 font-mono text-xs text-console-text max-h-28 overflow-y-auto">
                  {prStatus.changed_files.map((f) => (
                    <li key={f.filename}>
                      [{f.status}] {f.filename} (+{f.additions}/-{f.deletions})
                    </li>
                  ))}
                </ul>
              )}
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <input
                  type="text"
                  value={reapproveRationale}
                  onChange={(e) => setReapproveRationale(e.target.value)}
                  placeholder="Optional reapproval note..."
                  className="flex-1 min-w-[180px] rounded border border-console-border bg-console-inset px-2.5 py-1 text-xs text-console-text"
                />
                <button
                  type="button"
                  disabled={busy || prStatus.state !== "open"}
                  onClick={() => {
                    onConfirmReapprove(prStatus.head_sha, prStatus.base_sha, reapproveRationale);
                    setPrStatus(null);
                  }}
                  className="rounded-md bg-console-primary px-3 py-1 text-xs font-semibold text-console-on-primary hover:bg-console-accent disabled:opacity-50 cursor-pointer transition"
                >
                  Confirm Approval ({prStatus.head_sha.slice(0, 7)}/{prStatus.base_sha.slice(0, 7)})
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function RevisionReview({ rem, fingerprint, disabled, onSaved }: {
  rem: Remediation;
  fingerprint: string;
  disabled: boolean;
  onSaved: () => Promise<void>;
}) {
  const [review, setReview] = useState<RemediationPrStatus | null>(null);
  const [feedback, setFeedback] = useState("");
  const [working, setWorking] = useState(false);
  const [message, setMessage] = useState("");
  async function inspect() {
    setWorking(true);
    setMessage("");
    try {
      const current = await api.getRemediationPrStatus(rem.id);
      setReview(current.state === "open" ? current : null);
      if (current.state !== "open") setMessage("This pull request has closed.");
    } catch (error) {
      setReview(null);
      setMessage(error instanceof Error ? error.message : String(error));
    } finally {
      setWorking(false);
    }
  }
  async function revise() {
    if (!review || !feedback.trim()) return;
    setWorking(true);
    try {
      const result = await api.reviseRemediation(rem.id, {
        expected_fingerprint: fingerprint, expected_head_sha: review.head_sha,
        expected_base_sha: review.base_sha, feedback: feedback.trim(), decided_by: "engineer",
      });
      setReview(null);
      setFeedback("");
      setMessage(result.message);
      await onSaved();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : String(error));
    } finally {
      setWorking(false);
    }
  }
  return <div className="space-y-3 text-sm">
    <button type="button" disabled={disabled || working} onClick={() => void inspect()}
      className="text-console-accent underline disabled:opacity-50">
      {working ? "Working…" : review ? "Refresh reviewed revision" : "Request AI changes"}
    </button>
    {review && <div className="space-y-2">
      <a href={rem.pr_url?.replace(/\/pull\/\d+\/?$/, `/compare/${review.base_sha}...${review.head_sha}`)}
        target="_blank" rel="noreferrer" className="text-console-accent underline">
        Review diff at {review.head_sha.slice(0, 8)}
      </a>
      <label className="block text-xs text-console-text">
        What should the agent change in this PR?
        <textarea rows={3} maxLength={8000} value={feedback} disabled={working}
          onChange={event => setFeedback(event.target.value)}
          className="mt-1 block w-full rounded border border-console-border bg-console-inset p-2 text-sm" />
      </label>
      <button type="button" disabled={disabled || working || !feedback.trim()} onClick={() => void revise()}
        className="rounded bg-console-primary px-3 py-2 font-medium text-console-on-primary disabled:opacity-50">
        Revise this PR
      </button>
    </div>}
    {message && <p role="status" className="text-xs text-console-text">{message}</p>}
  </div>;
}

export function FindingDetailView({
  finding,
  busyAction,
  activeTrace,
  prevFindingId,
  nextFindingId,
  positionLabel,
  onNavigateFinding,
  onPrStatusChanged,
  onInvestigate,
  onRestore,
  onUpdateTerraform,
  onReconcile,
  onRevisionSaved,
  onReapproveRemediation,
  onVerify,
  onInspectTrace,
  githubConfigured,
  demoMode = false,
}: Props) {
  const [rationale, setRationale] = useState("");
  const [fieldPrompt, setFieldPrompt] = useState("");
  const [fieldApproval, setFieldApproval] = useState({ fingerprint: "", paths: [] as string[] });
  const adoptionFields = finding.drift_kind === "modified" ? [...new Set(finding.changes.map(({ path }) => path))] : [];
  const selectableFields = finding.decision_surface ? adoptionFields.filter(path => {
    const change = finding.changes.find(item => item.path === path);
    return [change?.before, change?.after].some(value => {
      if (typeof value === "string") {
        try { value = JSON.parse(value); } catch { return false; }
      }
      return value !== null && typeof value === "object";
    });
  }) : adoptionFields;
  const selectedFields = fieldApproval.fingerprint === finding.fingerprint ? fieldApproval.paths : [];
  const [legacyChoice, setLegacyChoice] = useState("");
  const renderFieldApproval = (paths: string[]) => (
    <section key={finding.fingerprint} className="space-y-3 rounded-console border border-console-border p-3">
              <h4 className="text-sm font-medium">Approve full live field values</h4>
              <fieldset className="space-y-1.5" disabled={busyAction !== null}>
                <legend className="mb-1 text-xs font-medium text-console-text">
                  Adopt live values for this resource
                </legend>
                {paths.map((path) => (
                  <label key={path} className="flex items-start gap-2 rounded px-1 py-1 text-xs text-console-text">
                    <input
                      type="checkbox"
                      checked={selectedFields.includes(path)}
                      onChange={(event) => setFieldApproval({
                        fingerprint: finding.fingerprint,
                        paths: event.target.checked ? [...selectedFields, path] : selectedFields.filter((item) => item !== path),
                      })}
                      className="mt-0.5 accent-console-accent focus-visible:outline focus-visible:outline-console-accent"
                    />
                    <span className="min-w-0">
                      <code>{path}</code>
                      <span className="block text-console-secondary">Full live AWS value to adopt</span>
                      <code className="block whitespace-pre-wrap break-all">{JSON.stringify(finding.changes.find(change => change.path === path)?.after, null, 2)}</code>
                    </span>
                  </label>
                ))}
              </fieldset>
              <label className="block text-xs text-console-text">
                Instructions for the coding agent (optional)
                <textarea rows={3} maxLength={8000} placeholder="Describe how to implement the approved change."
                  value={fieldPrompt}
                  onChange={(event) => setFieldPrompt(event.target.value)}
                  className="mt-1 block w-full rounded-md border border-console-border bg-console-inset px-2.5 py-2"
                />
              </label>
              <details className="text-xs text-console-secondary">
                <summary className="cursor-pointer">Add an audit note</summary>
                <label className="mt-2 block">Reason for adopting these fields
                  <input value={rationale} onChange={e => setRationale(e.target.value)}
                    className="mt-1 block w-full rounded border border-console-border bg-console-inset p-2" />
                </label>
              </details>
              <button
                type="button"
                disabled={busyAction !== null || !paths.some(path => selectedFields.includes(path))}
                onClick={() => onUpdateTerraform(rationale, paths.filter(path => selectedFields.includes(path)), fieldPrompt.trim())}
                className="rounded-md border border-console-accent bg-console-accent-bg px-3 py-2 text-xs font-medium text-console-accent hover:bg-console-accent-bg disabled:opacity-50"
              >
                Update Terraform with selected fields
              </button>
            </section>
  );
  const [tab, setTab] = useState<"changes" | "evidence" | "plan" | "attempts">("changes");
  const [showAudit, setShowAudit] = useState(false);
  const [editingDecision, setEditingDecision] = useState("");
  const [livePr, setLivePr] = useState<RemediationPrStatus | null>(null);
  const activePr = finding.status !== "resolved" ? finding.remediations.find(
    rem => rem.pr_url && ["pr_open", "pr_merged"].includes(rem.status)
  ) : undefined;
  const activeRestore = finding.remediations.find(rem => rem.direction === "restore");
  const decisionKey = activePr ? finding.id + activePr.id : "";

  const inv = finding.latest_investigation;
  const report = inv?.report ?? null;

  // Auto-poll live PR status while a reconciliation PR is open on GitHub
  const openPrId = githubConfigured && activePr?.status === "pr_open" && activePr.pr_number ? activePr.id : null;
  useEffect(() => {
    setLivePr(null);
    if (!openPrId) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const st = await api.getRemediationPrStatus(openPrId);
        if (cancelled) return;
        setLivePr(st);
        if (st.state === "closed") {
          await onPrStatusChanged?.();
        }
      } catch {
        // transient GitHub API error; next interval will retry
      }
    };
    void poll();
    const timer = window.setInterval(() => { void poll(); }, 10000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [openPrId]);

  const isAiBusy = busyAction === "investigate" || busyAction === "update" || busyAction === "reconcile";
  const latestTraceEvent = activeTrace?.events?.length ? activeTrace.events[activeTrace.events.length - 1] : null;
  const latestRem = finding.remediations[0] ?? null;
  const invDone = inv?.status === "completed" || !!report;
  const remSucceededOrMerged = finding.remediations.some(r => ["succeeded", "pr_merged"].includes(r.status));
  const remInProgress = Boolean(activePr?.status === "pr_open" || finding.remediations.some(r => ["dispatching", "running", "awaiting_approval"].includes(r.status)));
  const remFailed = latestRem && ["blocked", "failed", "lost"].includes(latestRem.status) && !remSucceededOrMerged && !remInProgress;
  const lifecycleStages = [
    {
      id: "detected",
      label: "1. Drift detected",
      state: "done" as const,
      targetTab: "changes" as const,
    },
    {
      id: "investigate",
      label: "2. AI investigation",
      state: (busyAction === "investigate" ? "active" : invDone ? "done" : inv?.status === "failed" ? "error" : "pending") as "done" | "active" | "error" | "pending",
      targetTab: "evidence" as const,
    },
    {
      id: "remediate",
      label: "3. Decision & execution",
      state: (finding.status === "resolved" || remSucceededOrMerged ? "done" : (busyAction === "update" || busyAction === "reconcile" || remInProgress) ? "active" : remFailed ? "error" : "pending") as "done" | "active" | "error" | "pending",
      targetTab: finding.remediations.length ? ("attempts" as const) : ("changes" as const),
    },
    {
      id: "verify",
      label: "4. Verification",
      state: (finding.status === "resolved" ? "done" : (busyAction === "verify" || activePr?.status === "pr_merged") ? "active" : "pending") as "done" | "active" | "error" | "pending",
      targetTab: "changes" as const,
    },
    {
      id: "resolved",
      label: "5. Resolved",
      state: (finding.status === "resolved" ? "done" : "pending") as "done" | "active" | "error" | "pending",
      targetTab: "attempts" as const,
    },
  ];

  return (
    <div className="console-detail console-fade-in space-y-6">
      {/* Header */}
      <div className="console-detail-header flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2.5 flex-wrap">
            <Status value={finding.severity} severity /><Status value={finding.status} />
            <span className="font-mono text-xs text-console-secondary">
              {finding.account_id} · {finding.region}{finding.workspace && finding.workspace !== "default" ? ` · ws:${finding.workspace}` : ""}
            </span>
          </div>
          <h1 className="console-title">{finding.address}</h1><p className="console-secondary">{finding.resource_type}</p>

        </div>

        <div className="console-actions">
          {(prevFindingId || nextFindingId) && onNavigateFinding && (
            <div className="inline-flex items-center gap-1 mr-1" aria-label="Step between findings">
              <button
                type="button"
                disabled={!prevFindingId || busyAction !== null}
                onClick={() => prevFindingId && onNavigateFinding(prevFindingId)}
                className="console-button"
                title="Previous finding"
              >
                <ArrowLeft />Prev
              </button>
              {positionLabel && <span className="px-2 font-mono text-xs text-console-secondary">{positionLabel}</span>}
              <button
                type="button"
                disabled={!nextFindingId || busyAction !== null}
                onClick={() => nextFindingId && onNavigateFinding(nextFindingId)}
                className="console-button"
                title="Next finding"
              >
                Next<ArrowRight />
              </button>
            </div>
          )}
          {onInspectTrace && (
            <button
              type="button"
              onClick={onInspectTrace}
              className="inline-flex items-center gap-1.5 rounded-md border border-console-border bg-console-surface px-2.5 py-1.5 text-xs font-medium text-console-text hover:bg-console-selected cursor-pointer transition"
            >
              View activity
            </button>
          )}
          <button
            onClick={onInvestigate}
            disabled={busyAction !== null}
            className="inline-flex items-center gap-1.5 rounded-md border border-console-success bg-console-success-bg px-3 py-1.5 text-xs font-medium text-console-success hover:bg-console-success-bg disabled:opacity-50 cursor-pointer transition"
          >
            {busyAction === "investigate" ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Sparkles className="w-3.5 h-3.5" />
            )}
            {inv ? "Re-run Investigation" : "Investigate with AI"}
          </button>
          {finding.status !== "resolved" && (!activePr || activePr.status !== "pr_merged") && (githubConfigured || demoMode) && (
            <button
              onClick={() => onVerify(!githubConfigured)}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-console-border bg-console-surface px-3 py-1.5 text-xs font-medium text-console-text hover:bg-console-selected disabled:opacity-50 cursor-pointer transition"
              title={githubConfigured ? "Dispatch fresh drift verification run" : "Verify against a clean plan (local preview)"}
            >
              {busyAction === "verify" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <CheckCircle2 className="w-3.5 h-3.5 text-console-success" />
              )}
              {githubConfigured ? "Verify" : "Local preview"}
            </button>
          )}
        </div>
      </div>

      {/* Continuous Finding Lifecycle Stepper */}
      <ol className="console-lifecycle-stepper" aria-label="Finding remediation progress">
        {lifecycleStages.map(stage => (
          <li key={stage.id} className={`console-step-item is-${stage.state}`}>
            <button type="button" onClick={() => setTab(stage.targetTab)} className="console-step-button">
              {stage.state === "done" && <CheckCircle2 className="w-3.5 h-3.5 text-console-success shrink-0" />}
              {stage.state === "active" && <Loader2 className="w-3.5 h-3.5 text-console-accent animate-spin shrink-0" />}
              {stage.state === "error" && <XCircle className="w-3.5 h-3.5 text-console-error shrink-0" />}
              {stage.state === "pending" && <Clock className="w-3.5 h-3.5 text-console-secondary shrink-0" />}
              <span>{stage.label}</span>
            </button>
          </li>
        ))}
      </ol>

      {/* Live Inline AI Progress Ticker */}
      {isAiBusy && (
        <div role="status" aria-live="polite" className="console-ai-live-bar">
          <div className="flex items-center gap-2.5 min-w-0">
            <Loader2 className="w-4 h-4 text-console-accent animate-spin shrink-0" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-console-text">
                {busyAction === "investigate"
                  ? "AI Investigator inspecting AWS CloudTrail, live resource state, and Terraform configuration…"
                  : "Terraform Patcher generating and sandbox-validating HCL changes…"}
              </div>
              <div className="font-mono text-xs text-console-secondary truncate">
                {activeTrace ? `${activeTrace.model_id} · ${latestTraceEvent ? `[${latestTraceEvent.stage}] ${latestTraceEvent.detail}` : activeTrace.status}` : "Starting Bedrock agent session…"}
              </div>
            </div>
          </div>
          {onInspectTrace && (
            <button type="button" onClick={onInspectTrace} className="console-button shrink-0">
              Inspect trace
            </button>
          )}
        </div>
      )}

      <section className="console-container"><div className="console-container-header"><h2>Resource overview</h2></div><dl className="console-metadata console-container-body">
        <div><dt>AWS account</dt><dd><code>{finding.account_id || "Not recorded"}</code></dd></div><div><dt>Region</dt><dd><code>{finding.region || "Not recorded"}</code></dd></div>
        <div><dt>Repository</dt><dd>{finding.repo}</dd></div><div><dt>Terraform root / workspace</dt><dd><code>{finding.root_dir || "."}</code> <span className="text-console-secondary">({finding.workspace || "default"})</span></dd></div>
        <div><dt>Resource ID</dt><dd><code>{finding.resource_id || "Not recorded"}</code></dd></div><div><dt>Reviewed revision</dt><dd><code>{finding.commit_sha?.slice(0, 12) || "Not recorded"}</code></dd></div>
        <div><dt>State lineage</dt><dd><code>{finding.state_lineage || "Not recorded"}</code></dd></div><div><dt>State serial</dt><dd><code>{finding.state_serial ?? "Not recorded"}</code></dd></div>
      </dl></section>
      <ConsoleTabs id="finding-details" label="Finding details" value={tab} onChange={setTab} tabs={[
        { value: "changes", label: "Configuration changes" }, { value: "evidence", label: "Investigation & evidence" },
        { value: "plan", label: "Terraform plan" }, { value: "attempts", label: `Remediation attempts (${finding.remediations.length})` },
      ]} />
      <div id="finding-details-panel" role="tabpanel" aria-labelledby={`finding-details-${tab}`} className="console-stack">
      {tab === "changes" && <>
        <DiffView changes={finding.changes} />
        {report && (
          <section className="console-ai-callout">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <Sparkles className="w-4 h-4 text-console-success shrink-0" />
                <strong className="text-sm text-console-text truncate">{report.headline}</strong>
                <span className="font-mono text-xs text-console-success shrink-0">
                  {report.recommended_action === "restore" ? "Recommended: Restore AWS" : report.recommended_action === "update_terraform" ? "Recommended: Update Terraform" : "Needs review"} · {Math.round(report.confidence * 100)}%
                </span>
              </div>
              <button type="button" onClick={() => setTab("evidence")} className="text-xs text-console-accent underline cursor-pointer shrink-0">
                Full evidence & blast radius →
              </button>
            </div>
            <p className="text-xs text-console-secondary mt-1.5">
              Actor: <code className="text-console-text">{report.actor}</code> — {report.recommendation_rationale}
            </p>
          </section>
        )}
      {/* Dynamic A2UI 1.0 Choose how to resolve this drift Surface */}
      {finding.status !== "resolved" && (!activePr || editingDecision === decisionKey) && (
        <section className="console-review">
          <div hidden={!!finding.decision_surface}>
            <div>
              <h3>Detected changes</h3>

            </div>

          </div>

          {finding.decision_surface ? (
            <A2uiDecisionSurfaceView
              surface={finding.decision_surface}
              resourceAddress={finding.address}
              repository={finding.repo}
              rootDir={finding.root_dir}
              changes={finding.changes}
              busyAction={busyAction}
              onWorkspaceRestore={() => onRestore(rationale)}
              structuredPaths={selectableFields}
              onSubmit={onReconcile}
            />
          ) : (
            <>
              <ConsoleSelect aria-label="Choose an outcome" value={legacyChoice} onChange={e => {
                setLegacyChoice(e.target.value);
                setFieldApproval({fingerprint: "", paths: []});
              }} className="rounded border border-console-border bg-console-inset p-2">
                <option value="">Choose an outcome</option>
                <option value="restore">Restore AWS</option>
                {adoptionFields.length > 0 && <option value="adopt">Keep live AWS values</option>}
              </ConsoleSelect>
              {legacyChoice === "adopt" && renderFieldApproval(adoptionFields)}

            </>
          )}
          {!finding.decision_surface && legacyChoice === "restore" && <details open className="text-xs text-console-secondary">
            <summary className="cursor-pointer">Workspace actions</summary>
            <button
              type="button"
              onClick={() => onRestore(rationale)}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-console-warning bg-console-warning-bg px-2.5 py-1.5 text-xs font-medium text-console-warning hover:bg-console-warning-bg disabled:opacity-50 cursor-pointer transition"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Batch Workspace Restore…
            </button>
          </details>}
        </section>
      )}

      {activePr && (
        <section className="rounded-console border border-console-accent bg-console-accent-bg p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-console-text">{activePr.status === "pr_merged" ? "Pull request merged. Awaiting drift verification" : "Terraform pull request awaiting review"}</h2>
            {livePr && (
              <span className={`font-mono text-xs ${livePr.needs_reapproval ? "text-console-warning" : "text-console-success"}`}>
                Live PR #{livePr.pr_number} ({livePr.state}) · {livePr.changed_files.length} file(s) · {livePr.needs_reapproval ? "Reapproval needed" : "SHA aligned"}
              </span>
            )}
          </div>
          {activeRestore && activeRestore.status !== "superseded" && (
            <div className="console-split-lane-strip text-xs">
              <span><strong>Split reconciliation:</strong> Lane 1 Terraform PR (<code>{activePr.status}</code>)</span>
              <span>→ Lane 2 AWS Restore (<code>{activeRestore.policy_result?.restore_ci?.phase || activeRestore.status}</code>)</span>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-4 text-sm">
            {activePr.status === "pr_merged" && (githubConfigured || demoMode) && <button
              onClick={() => onVerify(!githubConfigured)}
              disabled={busyAction !== null}
              className="rounded bg-console-primary px-3 py-2 font-medium text-console-on-primary disabled:opacity-50">
              {githubConfigured ? "Verify drift resolution" : "Local preview"}
            </button>}
            <a href={activePr.pr_url!} target="_blank" rel="noreferrer" className={activePr.status === "pr_open" ? "rounded bg-console-primary px-3 py-2 font-medium text-console-on-primary" : "text-console-accent underline"}>{activePr.status === "pr_open" ? "Review" : "View"} PR #{activePr.pr_number}</a>
            {livePr && livePr.needs_reapproval && activePr.status === "pr_open" && livePr.state === "open" && (
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => onReapproveRemediation(activePr.id, livePr.head_sha, livePr.base_sha, "Approved latest PR revision")}
                className="console-button"
              >
                Approve latest commit ({livePr.head_sha.slice(0, 7)})
              </button>
            )}
            <button onClick={() => setEditingDecision(editingDecision === decisionKey ? "" : decisionKey)} className="text-console-text underline">
              {editingDecision === decisionKey ? "Hide decision options" : "Change decision"}
            </button>
          </div>
          {activePr.status === "pr_open" && <RevisionReview key={activePr.id} rem={activePr}
            fingerprint={finding.fingerprint} disabled={busyAction !== null} onSaved={onRevisionSaved} />}
        </section>
      )}

      </>}
      {tab === "evidence" && <>
      {/* AI Investigation Report */}
      {report ? (
        <section className="rounded-console border border-console-border bg-console-surface p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-console-success" />
              <h2 className="text-sm font-semibold text-console-text">{report.headline}</h2>
            </div>
            <div className="flex items-center gap-2 font-mono text-xs text-console-secondary">
              <span>{inv?.engine}</span>
              <span>·</span>
              <span>confidence {Math.round(report.confidence * 100)}%</span>
            </div>
          </div>

          <p className="text-sm text-console-text leading-relaxed">{report.summary}</p>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="rounded-console border border-console-border bg-console-inset p-3">
              <div className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-console-secondary mb-1">
                <User className="w-3 h-3" /> Actor (CloudTrail)
              </div>
              <div className="font-mono text-xs text-console-text break-all">{report.actor}</div>
              {report.event_name && (
                <div className="font-mono text-xs text-console-secondary mt-1">{report.event_name}</div>
              )}
              {report.event_time && (
                <div className="flex items-center gap-1 font-mono text-xs text-console-secondary mt-0.5">
                  <Clock className="w-3 h-3" /> {report.event_time}
                </div>
              )}
            </div>

            <div className="rounded-console border border-console-border bg-console-inset p-3">
              <div className="text-xs uppercase tracking-wider text-console-secondary mb-1">Root Cause</div>
              <div className="text-xs text-console-text leading-relaxed">{report.root_cause}</div>
            </div>

            <div className="rounded-console border border-console-border bg-console-inset p-3">
              <div className="text-xs uppercase tracking-wider text-console-secondary mb-1">AI Recommendation</div>
              <div className="font-mono text-xs text-console-success font-medium mb-1">
                {report.recommended_action === "restore"
                  ? "Restore AWS"
                  : report.recommended_action === "update_terraform"
                  ? "Update Terraform"
                  : "Needs Review"}
              </div>
              <div className="text-xs text-console-secondary leading-relaxed">{report.recommendation_rationale}</div>
            </div>
          </div>

          <div className="rounded-console border border-console-border bg-console-inset p-3.5 space-y-2">
            <div className="text-xs uppercase tracking-wider text-console-secondary">Blast Radius & Impacted Resources</div>
            <p className="text-xs text-console-text">{report.blast_radius_summary}</p>
            {report.impacted_resources.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1">
                {report.impacted_resources.map((r, i) => (
                  <div
                    key={i}
                    className="rounded border border-console-border bg-console-surface px-2.5 py-1 text-xs flex items-center gap-2"
                  >
                    <span className="font-mono text-console-text">{r.resource_id}</span>
                    <span className="text-console-secondary">{r.resource_type}</span>
                    <span className="text-console-secondary">· {r.relationship}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {report.evidence_timeline.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs uppercase tracking-wider text-console-secondary">Evidence Collected</div>
              <div className="space-y-1">
                {report.evidence_timeline.map((e, i) => (
                  <div key={i} className="console-evidence-event flex items-start gap-2.5 text-xs text-console-text bg-console-inset rounded px-3 py-1.5 border border-console-border">
                    <span className="font-mono text-xs text-console-success shrink-0">[{e.source}]</span>
                    <span className="flex-1">{e.summary}</span>
                    {e.timestamp && <span className="font-mono text-xs text-console-secondary shrink-0">{e.timestamp}</span>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      ) : null}

        {!report && <EmptyState title="No investigation yet" description="Investigate this finding to review its change context and supporting evidence." />}
      {/* Progressive Disclosure: Audit Timeline & Raw Redacted Plan */}
      <section className="space-y-3 pt-2">
        <div className="rounded-console border border-console-border bg-console-surface">
          <button
            onClick={() => setShowAudit(!showAudit)}
            className="w-full flex items-center justify-between px-4 py-2.5 text-xs font-medium text-console-text hover:bg-console-surface cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <History className="w-3.5 h-3.5 text-console-secondary" />
              Audit Trail ({finding.audit_events.length})
            </span>
            {showAudit ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
          </button>
          {showAudit && (
            <div className="border-t border-console-border divide-y divide-console-border">
              {finding.audit_events.map((ev) => (
                <div key={ev.id} className="px-4 py-2.5 flex items-start justify-between gap-3 text-xs">
                  <div>
                    <span className="font-mono text-xs text-console-secondary mr-2">{ev.event_type}</span>
                    <span className="text-console-text">{ev.summary}</span>
                    <span className="text-console-secondary ml-2">by {ev.actor}</span>
                  </div>
                  <span className="font-mono text-xs text-console-secondary shrink-0">
                    {new Date(ev.created_at).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

      </section>

      </>}
      {tab === "plan" && <section className="console-container"><div className="console-container-header"><h2>Redacted Terraform plan</h2></div><pre className="console-container-body overflow-x-auto whitespace-pre-wrap break-words">{JSON.stringify(finding.redacted_plan, null, 2)}</pre></section>}
      {tab === "attempts" && <>
      {/* Remediation Runs */}
      {finding.remediations.length > 0 && (
        <section className="space-y-3">
          <h2 className="text-lg font-semibold">Recent attempts</h2>
          <div className="space-y-3">
            {finding.remediations.map((rem) => (
              <details key={rem.id} className="rounded-md border border-console-border bg-console-surface">
              <summary className="cursor-pointer px-4 py-3 text-sm">
                <strong>{rem.direction.replaceAll("_", " ")}</strong>
                <span className="mx-3 text-console-text">{rem.status.replaceAll("_", " ")}</span>
                <time className="text-xs text-console-secondary">{new Date(rem.created_at).toLocaleString()}</time>
              </summary>
              <RemediationCard
                rem={rem}
                onConfirmReapprove={(headSha, baseSha, note) =>
                  onReapproveRemediation(rem.id, headSha, baseSha, note)
                }
                busy={busyAction !== null}
              />
              </details>
            ))}
          </div>
        </section>
      )}

        {!finding.remediations.length && <EmptyState title="No remediation attempts" description="Recorded attempts and their policy checks appear here after a remediation is requested." />}
      </>}
      </div>
    </div>
  );
}
