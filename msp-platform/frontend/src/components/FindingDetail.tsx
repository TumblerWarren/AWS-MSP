import { useState } from "react";
import {
  AlertTriangle,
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
  PolicyResult,
  Remediation,
  RemediationPrStatus,
  SelectedItemDecision,
} from "../types";
import { api } from "../api";
import { A2uiDecisionSurfaceView } from "./A2uiDecisionSurface";
import { DiffView } from "./DiffView";

interface Props {
  finding: FindingDetail;
  busyAction: string | null;
  onInvestigate: () => void;
  onRestore: (rationale: string) => void;
  onUpdateTerraform: (rationale: string, adoptionPaths: string[], engineerPrompt: string) => void;
  onReconcile: (payload: {
    rationale: string;
    engineer_prompt?: string;
    decision_version: string;
    confirm_full_resource_restore: boolean;
    selections: SelectedItemDecision[];
  }) => void;
  onRevisionSaved: () => Promise<void>;
  onReapproveRemediation: (remId: string, expectedHeadSha: string, expectedBaseSha: string, rationale?: string) => void;
  onVerify: (simulateClean: boolean) => void;
  onInspectTrace?: () => void;
  githubConfigured: boolean;
}

const sevStyle: Record<string, string> = {
  critical: "border-red-500/40 bg-red-500/10 text-red-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  low: "border-zinc-700 bg-zinc-800/60 text-zinc-300",
};

function PolicyGateBox({ policy }: { policy: PolicyResult }) {
  const allowed = policy.decision === "allow";
  return (
    <div className={`rounded-lg border p-3.5 ${allowed ? "border-emerald-500/30 bg-emerald-950/15" : "border-red-500/40 bg-red-950/20"}`}>
      <div className="flex items-center justify-between mb-2.5">
        <div className="flex items-center gap-2 text-xs font-medium">
          {allowed ? (
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-red-400" />
          )}
          <span className={allowed ? "text-emerald-300" : "text-red-300"}>
            Deterministic Policy Gate: {allowed ? "ALLOWED" : "BLOCKED"}
          </span>
          <span className="font-mono text-[11px] text-zinc-400">mode={policy.mode}</span>
        </div>
        <span className="font-mono text-[11px] text-zinc-500">
          +{policy.summary.create ?? 0} ~{policy.summary.update ?? 0} ±{policy.summary.replace ?? 0} -{policy.summary.delete ?? 0}
        </span>
      </div>
      <div className="space-y-1.5">
        {policy.checks.map((chk) => (
          <div key={chk.id} className="flex items-start gap-2 text-xs">
            {chk.status === "pass" && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />}
            {chk.status === "fail" && <XCircle className="w-3.5 h-3.5 text-red-400 shrink-0 mt-0.5" />}
            {chk.status === "warn" && <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />}
            <span className="font-mono text-[11px] text-zinc-300 shrink-0">{chk.id}</span>
            <span className="text-zinc-400">{chk.message}</span>
            {chk.addresses.length > 0 && (
              <span className="font-mono text-[11px] text-zinc-300">[{chk.addresses.join(", ")}]</span>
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
    <div className="rounded-lg border border-zinc-800 bg-[#111114] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {rem.direction === "restore" ? (
            <RotateCcw className="w-4 h-4 text-amber-400" />
          ) : rem.direction === "update_terraform" ? (
            <GitPullRequest className="w-4 h-4 text-sky-400" />
          ) : rem.direction === "defer" ? (
            <PauseCircle className="w-4 h-4 text-zinc-400" />
          ) : (
            <ClipboardCheck className="w-4 h-4 text-violet-400" />
          )}
          <span className="text-sm font-medium text-zinc-100">{dirLabel}</span>
          <span className="rounded-full border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
            {rem.status}
          </span>
        </div>
        <div className="flex items-center gap-3 text-xs">
          {rem.pr_url && (
            <a
              href={rem.pr_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300 font-mono"
            >
              PR #{rem.pr_number} <ExternalLink className="w-3 h-3" />
            </a>
          )}
          {rem.github_run_url && (
            <a
              href={rem.github_run_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300 font-mono"
            >
              Actions Run <ExternalLink className="w-3 h-3" />
            </a>
          )}
          {rem.branch_name && (
            <span className="font-mono text-[11px] text-zinc-400">{rem.branch_name}</span>
          )}
          {rem.head_sha && (
            <span className="font-mono text-[11px] text-zinc-500">
              approved head:{rem.head_sha.slice(0, 7)}
              {rem.base_sha ? ` base:${rem.base_sha.slice(0, 7)}` : ""}
            </span>
          )}
        </div>
      </div>

      {rem.rationale && <p className="text-xs text-zinc-400">Rationale: {rem.rationale}</p>}
      {rem.patch_summary && <p className="text-xs text-zinc-300 whitespace-pre-line">{rem.patch_summary}</p>}
      {rem.error && (
        <div className="rounded border border-red-500/30 bg-red-950/25 px-3 py-2 text-xs text-red-300 font-mono">
          {rem.error}
        </div>
      )}
      {rem.policy_result && <PolicyGateBox policy={rem.policy_result} />}
      {rem.patch_diff && (
        <div className="rounded-lg border border-zinc-800 bg-[#09090b] overflow-hidden">
          <div className="border-b border-zinc-800 bg-zinc-900/50 px-3 py-1.5 font-mono text-[11px] text-zinc-400">
            Initial Terraform patch
          </div>
          <pre className="p-3 text-xs font-mono overflow-x-auto text-zinc-300 leading-relaxed">
            {rem.patch_diff}
          </pre>
        </div>
      )}
      {rem.direction === "update_terraform" && rem.pr_number && rem.status === "pr_open" && onConfirmReapprove && (
        <div className="space-y-2 pt-2 border-t border-zinc-800/70">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] text-zinc-400">
              Inspect live PR diff and bind immutable S3 approval if head or base branch moved.
            </span>
            <button
              type="button"
              disabled={busy || loadingPr}
              onClick={() => void inspectLivePr()}
              className="inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-300 hover:bg-sky-500/20 disabled:opacity-50 cursor-pointer transition"
            >
              <RefreshCw className={`w-3 h-3 ${loadingPr ? "animate-spin" : ""}`} />
              {loadingPr ? "Loading PR Diff..." : prStatus ? "Refresh Live PR Diff" : "Inspect Live PR & Reapprove"}
            </button>
          </div>
          {prError && (
            <div className="rounded border border-red-500/30 bg-red-950/25 px-2.5 py-1.5 text-[11px] text-red-300 font-mono">
              {prError}
            </div>
          )}
          {prStatus && (
            <div className="rounded-md border border-sky-500/30 bg-sky-950/20 p-3 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                <span className="text-zinc-200">
                  Live PR #{prStatus.pr_number} ({prStatus.state}) · head: {prStatus.head_sha.slice(0, 8)} · base:{" "}
                  {prStatus.base_sha.slice(0, 8)}
                </span>
                <span className={prStatus.needs_reapproval ? "text-amber-300" : "text-emerald-300"}>
                  {prStatus.needs_reapproval ? "Revision moved — reapproval needed" : "Matches approved SHAs"}
                </span>
              </div>
              {prStatus.changed_files.length > 0 && (
                <ul className="space-y-0.5 font-mono text-[11px] text-zinc-300 max-h-28 overflow-y-auto">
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
                  className="flex-1 min-w-[180px] rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200"
                />
                <button
                  type="button"
                  disabled={busy || prStatus.state !== "open"}
                  onClick={() => {
                    onConfirmReapprove(prStatus.head_sha, prStatus.base_sha, reapproveRationale);
                    setPrStatus(null);
                  }}
                  className="rounded-md bg-sky-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50 cursor-pointer transition"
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
      className="text-sky-300 underline disabled:opacity-50">
      {working ? "Working…" : review ? "Refresh reviewed revision" : "Request AI changes"}
    </button>
    {review && <div className="space-y-2">
      <a href={rem.pr_url?.replace(/\/pull\/\d+\/?$/, `/compare/${review.base_sha}...${review.head_sha}`)}
        target="_blank" rel="noreferrer" className="text-sky-300 underline">
        Review diff at {review.head_sha.slice(0, 8)}
      </a>
      <label className="block text-xs text-zinc-300">
        What should the agent change in this PR?
        <textarea rows={3} maxLength={8000} value={feedback} disabled={working}
          onChange={event => setFeedback(event.target.value)}
          className="mt-1 block w-full rounded border border-zinc-700 bg-zinc-950 p-2 text-sm" />
      </label>
      <button type="button" disabled={disabled || working || !feedback.trim()} onClick={() => void revise()}
        className="rounded bg-sky-300 px-3 py-2 font-medium text-zinc-950 disabled:opacity-50">
        Revise this PR
      </button>
    </div>}
    {message && <p role="status" className="text-xs text-zinc-300">{message}</p>}
  </div>;
}

export function FindingDetailView({
  finding,
  busyAction,
  onInvestigate,
  onRestore,
  onUpdateTerraform,
  onReconcile,
  onRevisionSaved,
  onReapproveRemediation,
  onVerify,
  onInspectTrace,
  githubConfigured,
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
    <section key={finding.fingerprint} className="space-y-3 rounded-lg border border-zinc-800 p-3">
              <h4 className="text-sm font-medium">Approve full live field values</h4>
              <fieldset className="space-y-1.5" disabled={busyAction !== null}>
                <legend className="mb-1 text-xs font-medium text-zinc-200">
                  Adopt live values for this resource
                </legend>
                {paths.map((path) => (
                  <label key={path} className="flex items-start gap-2 rounded px-1 py-1 text-xs text-zinc-200">
                    <input
                      type="checkbox"
                      checked={selectedFields.includes(path)}
                      onChange={(event) => setFieldApproval({
                        fingerprint: finding.fingerprint,
                        paths: event.target.checked ? [...selectedFields, path] : selectedFields.filter((item) => item !== path),
                      })}
                      className="mt-0.5 accent-sky-400 focus-visible:outline focus-visible:outline-sky-300"
                    />
                    <span className="min-w-0">
                      <code>{path}</code>
                      <span className="block text-zinc-400">Full live AWS value to adopt</span>
                      <code className="block whitespace-pre-wrap break-all">{JSON.stringify(finding.changes.find(change => change.path === path)?.after, null, 2)}</code>
                    </span>
                  </label>
                ))}
              </fieldset>
              <label className="block text-xs text-zinc-300">
                Instructions for the coding agent (optional)
                <textarea rows={3} maxLength={8000} placeholder="Describe how to implement the approved change."
                  value={fieldPrompt}
                  onChange={(event) => setFieldPrompt(event.target.value)}
                  className="mt-1 block w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-2"
                />
              </label>
              <details className="text-xs text-zinc-400">
                <summary className="cursor-pointer">Add an audit note</summary>
                <label className="mt-2 block">Reason for adopting these fields
                  <input value={rationale} onChange={e => setRationale(e.target.value)}
                    className="mt-1 block w-full rounded border border-zinc-700 bg-zinc-950 p-2" />
                </label>
              </details>
              <button
                type="button"
                disabled={busyAction !== null || !paths.some(path => selectedFields.includes(path))}
                onClick={() => onUpdateTerraform(rationale, paths.filter(path => selectedFields.includes(path)), fieldPrompt.trim())}
                className="rounded-md border border-sky-500/35 bg-sky-500/10 px-3 py-2 text-xs font-medium text-sky-300 hover:bg-sky-500/20 disabled:opacity-50"
              >
                Update Terraform with selected fields
              </button>
            </section>
  );
  const [showRaw, setShowRaw] = useState(false);
  const [showAudit, setShowAudit] = useState(false);
  const [editingDecision, setEditingDecision] = useState("");
  const activePr = finding.status !== "resolved" && finding.remediations.find(
    rem => rem.pr_url && ["pr_open", "pr_merged"].includes(rem.status)
  );
  const decisionKey = activePr ? finding.id + activePr.id : "";

  const inv = finding.latest_investigation;
  const report = inv?.report ?? null;

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-800/80 pb-5">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className={`rounded border px-2 py-0.5 font-mono text-[11px] uppercase ${sevStyle[finding.severity] ?? sevStyle.medium}`}>
              {finding.severity}
            </span>
            <span className="rounded border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
              {finding.status}
            </span>
            <span className="font-mono text-xs text-zinc-500">
              {finding.account_id} · {finding.region}
            </span>
          </div>
          <h1 className="font-mono text-lg font-semibold text-zinc-100 tracking-tight">{finding.address}</h1>
          <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-zinc-400">
            {finding.resource_id && <span>id: {finding.resource_id}</span>}
            {finding.commit_sha && <span>commit: {finding.commit_sha.slice(0, 8)}</span>}
            <span>fp: {finding.fingerprint.slice(0, 12)}</span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {onInspectTrace && (
            <button
              type="button"
              onClick={onInspectTrace}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer transition"
            >
              Prompt & Reply
            </button>
          )}
          <button
            onClick={onInvestigate}
            disabled={busyAction !== null}
            className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer transition"
          >
            {busyAction === "investigate" ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Sparkles className="w-3.5 h-3.5" />
            )}
            {inv ? "Re-run Investigation" : "Investigate with AI"}
          </button>
          {finding.status !== "resolved" && (!activePr || activePr.status !== "pr_merged") && (
            <button
              onClick={() => onVerify(!githubConfigured)}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50 cursor-pointer transition"
              title={githubConfigured ? "Dispatch fresh drift-check.yml to verify" : "Verify against a clean plan (local preview)"}
            >
              {busyAction === "verify" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              )}
              Verify
            </button>
          )}
        </div>
      </div>

      {/* Diff */}
      <section className="space-y-2">
        <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">Configuration Drift</h3>
        <DiffView changes={finding.changes} />
      </section>

      {activePr && (
        <section className="rounded-xl border border-sky-500/35 bg-sky-500/5 p-5 space-y-3">
          <h2 className="text-sm font-semibold text-zinc-100">{activePr.status === "pr_merged" ? "Pull request merged. Awaiting drift verification" : "Terraform pull request awaiting review"}</h2>
          <div className="flex flex-wrap items-center gap-4 text-sm">
            {activePr.status === "pr_merged" && <button
              onClick={() => onVerify(!githubConfigured)}
              disabled={busyAction !== null}
              className="rounded bg-sky-300 px-3 py-2 font-medium text-zinc-950 disabled:opacity-50">
              Verify drift resolution
            </button>}
            <a href={activePr.pr_url!} target="_blank" rel="noreferrer" className={activePr.status === "pr_open" ? "rounded bg-sky-300 px-3 py-2 font-medium text-zinc-950" : "text-sky-300 underline"}>{activePr.status === "pr_open" ? "Review" : "View"} PR #{activePr.pr_number}</a>
            <button onClick={() => setEditingDecision(editingDecision === decisionKey ? "" : decisionKey)} className="text-zinc-300 underline">
              {editingDecision === decisionKey ? "Hide decision options" : "Change decision"}
            </button>
          </div>
          {activePr.status === "pr_open" && <RevisionReview key={activePr.id} rem={activePr}
            fingerprint={finding.fingerprint} disabled={busyAction !== null} onSaved={onRevisionSaved} />}
        </section>
      )}
      {/* AI Investigation Report */}
      {report ? (
        <section className="rounded-xl border border-zinc-800 bg-[#111114] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-zinc-100">{report.headline}</h2>
            </div>
            <div className="flex items-center gap-2 font-mono text-[11px] text-zinc-400">
              <span>{inv?.engine}</span>
              <span>·</span>
              <span>confidence {Math.round(report.confidence * 100)}%</span>
            </div>
          </div>

          <p className="text-sm text-zinc-300 leading-relaxed">{report.summary}</p>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3">
              <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
                <User className="w-3 h-3" /> Actor (CloudTrail)
              </div>
              <div className="font-mono text-xs text-zinc-200 break-all">{report.actor}</div>
              {report.event_name && (
                <div className="font-mono text-[11px] text-zinc-400 mt-1">{report.event_name}</div>
              )}
              {report.event_time && (
                <div className="flex items-center gap-1 font-mono text-[11px] text-zinc-500 mt-0.5">
                  <Clock className="w-3 h-3" /> {report.event_time}
                </div>
              )}
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3">
              <div className="text-[11px] uppercase tracking-wider text-zinc-500 mb-1">Root Cause</div>
              <div className="text-xs text-zinc-300 leading-relaxed">{report.root_cause}</div>
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3">
              <div className="text-[11px] uppercase tracking-wider text-zinc-500 mb-1">AI Recommendation</div>
              <div className="font-mono text-xs text-emerald-300 font-medium mb-1">
                {report.recommended_action === "restore"
                  ? "Restore AWS"
                  : report.recommended_action === "update_terraform"
                  ? "Update Terraform"
                  : "Needs Review"}
              </div>
              <div className="text-xs text-zinc-400 leading-relaxed">{report.recommendation_rationale}</div>
            </div>
          </div>

          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/50 p-3.5 space-y-2">
            <div className="text-[11px] uppercase tracking-wider text-zinc-500">Blast Radius & Impacted Resources</div>
            <p className="text-xs text-zinc-300">{report.blast_radius_summary}</p>
            {report.impacted_resources.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1">
                {report.impacted_resources.map((r, i) => (
                  <div
                    key={i}
                    className="rounded border border-zinc-800 bg-zinc-900/70 px-2.5 py-1 text-xs flex items-center gap-2"
                  >
                    <span className="font-mono text-zinc-200">{r.resource_id}</span>
                    <span className="text-zinc-500">{r.resource_type}</span>
                    <span className="text-zinc-400">· {r.relationship}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {report.evidence_timeline.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] uppercase tracking-wider text-zinc-500">Evidence Collected</div>
              <div className="space-y-1">
                {report.evidence_timeline.map((e, i) => (
                  <div key={i} className="flex items-start gap-2.5 text-xs text-zinc-300 bg-zinc-950/40 rounded px-3 py-1.5 border border-zinc-800/50">
                    <span className="font-mono text-[11px] text-emerald-400 shrink-0">[{e.source}]</span>
                    <span className="flex-1">{e.summary}</span>
                    {e.timestamp && <span className="font-mono text-[11px] text-zinc-500 shrink-0">{e.timestamp}</span>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      ) : null}

      {/* Dynamic A2UI 1.0 Choose how to resolve this drift Surface */}
      {finding.status !== "resolved" && (!activePr || editingDecision === decisionKey) && (
        <section className="rounded-xl border border-zinc-800 bg-[#111114] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-100">Choose how to resolve this drift</h3>

            </div>

          </div>

          {finding.decision_surface ? (
            <A2uiDecisionSurfaceView
              surface={finding.decision_surface}
              resourceAddress={finding.address}
              changes={finding.changes}
              busyAction={busyAction}
              onWorkspaceRestore={() => onRestore(rationale)}
              structuredPaths={selectableFields}
              renderFieldApproval={renderFieldApproval}
              onSubmit={onReconcile}
            />
          ) : (
            <>
              <select aria-label="Choose an outcome" value={legacyChoice} onChange={e => {
                setLegacyChoice(e.target.value);
                setFieldApproval({fingerprint: "", paths: []});
              }} className="rounded border border-zinc-700 bg-zinc-950 p-2">
                <option value="">Choose an outcome</option>
                <option value="restore">Restore AWS</option>
                {adoptionFields.length > 0 && <option value="adopt">Keep live AWS values</option>}
              </select>
              {legacyChoice === "adopt" && renderFieldApproval(adoptionFields)}

            </>
          )}
          {!finding.decision_surface && legacyChoice === "restore" && <details open className="text-xs text-zinc-400">
            <summary className="cursor-pointer">Workspace actions</summary>
            <button
              type="button"
              onClick={() => onRestore(rationale)}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/20 disabled:opacity-50 cursor-pointer transition"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Batch Workspace Restore…
            </button>
          </details>}
        </section>
      )}

      {/* Remediation Runs */}
      {finding.remediations.length > 0 && (
        <details className="space-y-2.5">
          <summary className="cursor-pointer text-sm text-zinc-300">Remediation history ({finding.remediations.length})</summary>
          <div className="space-y-3">
            {finding.remediations.map((rem) => (
              <RemediationCard
                key={rem.id}
                rem={rem}
                onConfirmReapprove={(headSha, baseSha, note) =>
                  onReapproveRemediation(rem.id, headSha, baseSha, note)
                }
                busy={busyAction !== null}
              />
            ))}
          </div>
        </details>
      )}

      {/* Progressive Disclosure: Audit Timeline & Raw Redacted Plan */}
      <section className="space-y-3 pt-2">
        <div className="rounded-lg border border-zinc-800/80 bg-[#111114]">
          <button
            onClick={() => setShowAudit(!showAudit)}
            className="w-full flex items-center justify-between px-4 py-2.5 text-xs font-medium text-zinc-300 hover:bg-zinc-900/50 cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <History className="w-3.5 h-3.5 text-zinc-400" />
              Audit Trail ({finding.audit_events.length})
            </span>
            {showAudit ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
          </button>
          {showAudit && (
            <div className="border-t border-zinc-800/70 divide-y divide-zinc-800/50">
              {finding.audit_events.map((ev) => (
                <div key={ev.id} className="px-4 py-2.5 flex items-start justify-between gap-3 text-xs">
                  <div>
                    <span className="font-mono text-[11px] text-zinc-400 mr-2">{ev.event_type}</span>
                    <span className="text-zinc-200">{ev.summary}</span>
                    <span className="text-zinc-500 ml-2">by {ev.actor}</span>
                  </div>
                  <span className="font-mono text-[11px] text-zinc-500 shrink-0">
                    {new Date(ev.created_at).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-zinc-800/80 bg-[#111114]">
          <button
            onClick={() => setShowRaw(!showRaw)}
            className="w-full flex items-center justify-between px-4 py-2.5 text-xs font-medium text-zinc-400 hover:bg-zinc-900/50 cursor-pointer"
          >
            <span>Redacted Terraform Plan Evidence (JSON)</span>
            {showRaw ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
          </button>
          {showRaw && (
            <pre className="border-t border-zinc-800/70 p-4 text-[11px] font-mono text-zinc-400 overflow-x-auto max-h-96">
              {JSON.stringify(finding.redacted_plan, null, 2)}
            </pre>
          )}
        </div>
      </section>
    </div>
  );
}
