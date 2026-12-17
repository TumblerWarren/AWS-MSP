import { RepositoryDecisions } from "./RepositoryDecisions";
import { ConsoleSelect } from "./ConsoleSelect";
import { useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Loader2,
  RotateCcw,
  Sparkles,
} from "lucide-react";
import type {
  FindingDetail,
  ModelTrace,
  RemediationPrStatus,
  UnmanagedDecisionResponse,
} from "../types";
import { STATE_AHEAD_KIND, UNMANAGED_KIND } from "../utils/findingsFilter";
import { api } from "../api";
import { A2uiDecisionSurfaceView, type ReconcileSubmitPayload } from "./A2uiDecisionSurface";
import { DiffView } from "./DiffView";
import { ConsoleTabs, CopyButton, CopyableCode, EmptyState, Status, formatDirection } from "./ConsoleUI";
import { ChangeSourceCard } from "./finding/ChangeSourceCard";
import { EvidenceTab } from "./finding/EvidenceTab";
import { KindBadge } from "./finding/KindBadge";
import { StateNoticeBanner } from "./finding/StateNoticeBanner";
import { UnmanagedPanel } from "./finding/UnmanagedPanel";
import { FindingLifecycleStepper, type FindingTab } from "./finding/FindingLifecycleStepper";
import { LegacyFieldApproval } from "./finding/LegacyFieldApproval";
import { RemediationCard } from "./finding/RemediationCard";
import { RevisionReview } from "./finding/RevisionReview";

interface Props {
  finding: FindingDetail;
  busyAction: string | null;
  activeTrace?: ModelTrace | null;
  prevFindingId?: string | null;
  nextFindingId?: string | null;
  positionLabel?: string | null;
  decisionError?: string | null;
  onClearDecisionError?: () => void;
  onNavigateFinding?: (id: string) => void;
  onPrStatusChanged?: () => Promise<void> | void;
  onInvestigate: () => void;
  onRefreshAttribution: () => void;
  onUnmanagedDecided: (response: UnmanagedDecisionResponse, decision: "adopt" | "ignore") => Promise<void> | void;
  onRestore: (rationale: string) => void;
  onUpdateTerraform: (rationale: string, adoptionPaths: string[], engineerPrompt: string) => void;
  onReconcile: (payload: ReconcileSubmitPayload) => void;
  onRevisionSaved: () => Promise<void>;
  onRerunGate: (remId: string) => void;
  onVerify: (simulateClean: boolean) => void;
  onInspectTrace?: () => void;
  githubConfigured: boolean;
  demoMode?: boolean;
}

export function FindingDetailView({
  finding,
  busyAction,
  activeTrace,
  prevFindingId,
  nextFindingId,
  positionLabel,
  decisionError,
  onClearDecisionError,
  onNavigateFinding,
  onPrStatusChanged,
  onInvestigate,
  onRefreshAttribution,
  onUnmanagedDecided,
  onRestore,
  onUpdateTerraform,
  onReconcile,
  onRevisionSaved,
  onRerunGate,
  onVerify,
  onInspectTrace,
  githubConfigured,
  demoMode = false,
}: Props) {
  const [reviewRepository, setReviewRepository] = useState(false);
  const [rationale, setRationale] = useState("");
  const [legacyChoice, setLegacyChoice] = useState("");
  const [tab, setTab] = useState<FindingTab>("changes");
  const [editingDecision, setEditingDecision] = useState("");
  const [livePr, setLivePr] = useState<RemediationPrStatus | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const onPrStatusChangedRef = useRef(onPrStatusChanged);

  useEffect(() => {
    onPrStatusChangedRef.current = onPrStatusChanged;
  }, [onPrStatusChanged]);

  const isUnmanaged = finding.drift_kind === UNMANAGED_KIND;
  const isStateAhead = finding.drift_kind === STATE_AHEAD_KIND;
  const adoptionFields = finding.drift_kind === "modified" ? [...new Set(finding.changes.map(({ path }) => path))] : [];
  const selectableFields = finding.decision_surface
    ? adoptionFields.filter(path => {
        const change = finding.changes.find(item => item.path === path);
        return [change?.before, change?.after].some(value => {
          if (typeof value === "string") {
            try {
              value = JSON.parse(value);
            } catch {
              return false;
            }
          }
          return value !== null && typeof value === "object";
        });
      })
    : adoptionFields;

  const activePr =
    finding.status !== "resolved"
      ? finding.remediations.find(rem => rem.pr_url && ["pr_open", "pr_merged"].includes(rem.status))
      : undefined;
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
          await onPrStatusChangedRef.current?.();
        }
      } catch {
        // transient GitHub API error; next interval will retry
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 10000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [openPrId]);

  const isAiBusy = busyAction === "investigate" || busyAction === "update" || busyAction === "reconcile";
  const latestTraceEvent = activeTrace?.events?.length ? activeTrace.events[activeTrace.events.length - 1] : null;

  if (reviewRepository) return <RepositoryDecisions repo={finding.repo} onBack={() => setReviewRepository(false)} />;

  return (
    <div className="console-detail console-fade-in space-y-6">
      {/* Header */}
      <div className="console-detail-header flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5 min-w-0">
          <div className="flex items-center gap-2.5 flex-wrap">
            <Status value={finding.severity} severity />
            <Status value={finding.status} />
            <KindBadge kind={finding.drift_kind} />
            <span className="font-mono text-xs text-console-secondary">
              {finding.account_id} · {finding.region}
              {finding.workspace && finding.workspace !== "default" ? ` · ws:${finding.workspace}` : ""}
            </span>
          </div>
          <div className="flex items-start gap-2 min-w-0">
            <h1 ref={headingRef} tabIndex={-1} className="console-title break-all">
              {finding.address}
            </h1>
            <CopyButton value={finding.address} label="resource address" />
          </div>
          <p className="console-secondary">{finding.resource_type}</p>
        </div>

        <div className="console-actions">
          {(prevFindingId || nextFindingId) && onNavigateFinding && (
            <div className="inline-flex items-center gap-1 mr-1" aria-label="Step between findings">
              <button
                type="button"
                disabled={!prevFindingId || busyAction !== null}
                onClick={() => {
                  if (prevFindingId) {
                    onNavigateFinding(prevFindingId);
                    requestAnimationFrame(() => headingRef.current?.focus());
                  }
                }}
                className="console-button"
                title="Previous finding"
              >
                <ArrowLeft aria-hidden="true" />
                Prev
              </button>
              {positionLabel && <span className="px-2 font-mono text-xs text-console-secondary">{positionLabel}</span>}
              <button
                type="button"
                disabled={!nextFindingId || busyAction !== null}
                onClick={() => {
                  if (nextFindingId) {
                    onNavigateFinding(nextFindingId);
                    requestAnimationFrame(() => headingRef.current?.focus());
                  }
                }}
                className="console-button"
                title="Next finding"
              >
                Next
                <ArrowRight aria-hidden="true" />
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
            type="button"
            onClick={onInvestigate}
            disabled={busyAction !== null}
            className="inline-flex items-center gap-1.5 rounded-md border border-console-success bg-console-success-bg px-3 py-1.5 text-xs font-medium text-console-success hover:bg-console-success-bg disabled:opacity-50 cursor-pointer transition"
          >
            {busyAction === "investigate" ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            {inv ? "Re-run investigation" : "Investigate with AI"}
          </button>
          {!isUnmanaged && finding.status !== "resolved" && (!activePr || activePr.status !== "pr_merged") && (githubConfigured || demoMode) && (
            <button
              type="button"
              onClick={() => onVerify(!githubConfigured)}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-console-border bg-console-surface px-3 py-1.5 text-xs font-medium text-console-text hover:bg-console-selected disabled:opacity-50 cursor-pointer transition"
              title={githubConfigured ? "Dispatch fresh drift verification run" : "Verify against a clean plan (local preview)"}
            >
              {busyAction === "verify" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="w-3.5 h-3.5 text-console-success" aria-hidden="true" />
              )}
              {githubConfigured ? "Verify drift" : "Local preview"}
            </button>
          )}
        </div>
      </div>

      {/* Continuous Finding Lifecycle Stepper */}
      <FindingLifecycleStepper
        finding={finding}
        activePr={activePr}
        busyAction={busyAction}
        onSelectTab={setTab}
      />

      {/* Live Inline AI Progress Ticker */}
      {isAiBusy && (
        <div role="status" aria-live="polite" className="console-ai-live-bar">
          <div className="flex items-center gap-2.5 min-w-0">
            <Loader2 className="w-4 h-4 text-console-accent animate-spin shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-console-text">
                {busyAction === "investigate"
                  ? "AI Investigator inspecting AWS CloudTrail, live resource state, and IaC configuration…"
                  : "IaC Patcher generating and sandbox-validating configuration changes…"}
              </div>
              <div className="font-mono text-xs text-console-secondary truncate">
                {activeTrace
                  ? `${activeTrace.model_id} · ${latestTraceEvent ? `[${latestTraceEvent.stage}] ${latestTraceEvent.detail}` : activeTrace.status}`
                  : "Starting Bedrock agent session…"}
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

      {finding.state_notice && <StateNoticeBanner notice={finding.state_notice} />}

      <section className="console-container">
        <div className="console-container-header">
          <h2>Resource overview</h2>
        </div>
        <dl className="console-metadata console-container-body">
          <div>
            <dt>AWS account</dt>
            <dd><CopyableCode value={finding.account_id} label="AWS account ID" /></dd>
          </div>
          <div>
            <dt>Region</dt>
            <dd><code>{finding.region || "Not recorded"}</code></dd>
          </div>
          {(!isUnmanaged || finding.repo) && (
            <>
              <div>
                <dt>Repository</dt>
                <dd><CopyableCode value={finding.repo} label="repository" /></dd>
              </div>
              <div>
                <dt>Terraform root / workspace</dt>
                <dd>
                  <CopyableCode value={finding.root_dir || "."} label="Terraform root path" />{" "}
                  <span className="text-console-secondary">({finding.workspace || "default"})</span>
                </dd>
              </div>
            </>
          )}
          <div>
            <dt>Resource ID</dt>
            <dd><CopyableCode value={finding.resource_id} label="resource ID" /></dd>
          </div>
          {!isUnmanaged && (
            <>
          <div>
            <dt>Reviewed revision</dt>
            <dd>
              <CopyableCode
                value={finding.commit_sha}
                label="reviewed commit SHA"
                display={finding.commit_sha ? finding.commit_sha.slice(0, 12) : undefined}
              />
            </dd>
          </div>
          <div>
            <dt>State lineage</dt>
            <dd><CopyableCode value={finding.state_lineage} label="state lineage" /></dd>
          </div>
          <div>
            <dt>State serial</dt>
            <dd><code>{finding.state_serial ?? "Not recorded"}</code></dd>
          </div>
            </>
          )}
        </dl>
      </section>

      <ChangeSourceCard
        attribution={finding.change_attribution}
        busy={busyAction !== null}
        onRefresh={onRefreshAttribution}
      />

      <ConsoleTabs
        id="finding-details"
        label="Finding details"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "changes", label: isUnmanaged ? "Resource & decision" : "Configuration changes" },
          { value: "evidence", label: "Investigation & evidence" },
          ...(isUnmanaged ? [] : [{ value: "plan" as const, label: "Terraform plan" }]),
          { value: "attempts", label: `Remediation attempts (${finding.remediations.length})` },
        ]}
      />

      <div id="finding-details-panel" role="tabpanel" aria-labelledby={`finding-details-${tab}`} className="console-stack">
        {tab === "changes" && (
          <>
            {isUnmanaged ? (
              <UnmanagedPanel
                finding={finding}
                disabled={busyAction !== null}
                adoptPending={Boolean(activePr)}
                onDecided={onUnmanagedDecided}
              />
            ) : (
              <DiffView changes={finding.changes} />
            )}
            {isStateAhead && (
              <div className="console-alert tight" role="note">
                <div className="console-alert-body">
                  <strong>State ahead of code</strong>
                  <span>
                    The Terraform state and AWS both have this resource, but the default branch no longer declares it.
                    A resource added from an unmerged branch looks like this. Restore AWS is not offered because it would delete a live resource.
                    Choose Update IaC to add the missing block, or Defer.
                  </span>
                </div>
              </div>
            )}
            {report && (
              <section className="console-ai-callout">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Sparkles className="w-4 h-4 text-console-success shrink-0" aria-hidden="true" />
                    <strong className="text-sm text-console-text truncate">{report.headline}</strong>
                    <span className="font-mono text-xs text-console-success shrink-0">
                      {report.recommended_action === "restore"
                        ? "Recommended: Restore AWS"
                        : report.recommended_action === "update_terraform"
                          ? "Recommended: Update IaC"
                          : "Needs review"}{" "}
                      · {Math.round(report.confidence * 100)}%
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setTab("evidence")}
                    className="text-xs text-console-accent underline cursor-pointer shrink-0"
                  >
                    Full evidence & blast radius →
                  </button>
                </div>
                <p className="text-xs text-console-secondary mt-1.5 break-words">
                  Actor: <code className="text-console-text break-all">{report.actor}</code> — {report.recommendation_rationale}
                </p>
              </section>
            )}

            {/* Dynamic A2UI 1.0 Reconciliation Decision Surface */}
            {!isUnmanaged && finding.status !== "resolved" && (!activePr || editingDecision === decisionKey) && (
              <section className="console-review">
                <div hidden={!!finding.decision_surface}>
                  <h3>Detected changes</h3>
                </div>

                {finding.repo.includes("/") ? (
                  <div className="space-y-3">
                    <h3>Decide this repository's drift together</h3>
                    <p>Review every open item across all targets before any fix runs.</p>
                    <button type="button" className="console-btn" onClick={() => setReviewRepository(true)}>Review repository decisions</button>
                  </div>
                ) : finding.decision_surface ? (
                  <A2uiDecisionSurfaceView
                    surface={finding.decision_surface}
                    restoreUnavailableReason={finding.restore_unavailable_reason}
                    resourceAddress={finding.address}
                    resourceType={finding.resource_type}
                    repository={finding.repo}
                    rootDir={finding.root_dir}
                    changes={finding.changes}
                    busyAction={busyAction}
                    submitError={decisionError}
                    onClearSubmitError={onClearDecisionError}
                    onWorkspaceRestore={() => onRestore(rationale)}
                    structuredPaths={selectableFields}
                    onSubmit={onReconcile}
                  />
                ) : (
                  <>
                    <ConsoleSelect
                      aria-label="Choose an outcome"
                      value={legacyChoice}
                      onChange={e => {
                        setLegacyChoice(e.target.value);
                        onClearDecisionError?.();
                      }}
                      className="rounded border border-console-border bg-console-inset p-2"
                    >
                      <option value="">Choose an outcome</option>
                      {!isStateAhead && (
                        <option value="restore" disabled={!!finding.restore_unavailable_reason}>Restore AWS</option>
                      )}
                      {adoptionFields.length > 0 && <option value="adopt">Update IaC (keep live AWS values)</option>}
                    </ConsoleSelect>
                    {legacyChoice === "adopt" && (
                      <LegacyFieldApproval
                        finding={finding}
                        paths={adoptionFields}
                        busyAction={busyAction}
                        rationale={rationale}
                        onRationaleChange={setRationale}
                        submitError={decisionError}
                        onClearSubmitError={onClearDecisionError}
                        onSubmit={onUpdateTerraform}
                      />
                    )}
                  </>
                )}

                {!finding.decision_surface && legacyChoice === "restore" && (
                  <details open className="text-xs text-console-secondary">
                    <summary className="cursor-pointer">Workspace actions</summary>
                    <button
                      type="button"
                      onClick={() => onRestore(rationale)}
                      disabled={busyAction !== null || !!finding.restore_unavailable_reason}
                      className="inline-flex items-center gap-1.5 rounded-md border border-console-warning bg-console-warning-bg px-2.5 py-1.5 text-xs font-medium text-console-warning hover:bg-console-warning-bg disabled:opacity-50 cursor-pointer transition"
                    >
                      <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                      Batch workspace restore…
                    </button>
                  </details>
                )}
              </section>
            )}

            {activePr && (
              <section className="rounded-console border border-console-accent bg-console-accent-bg p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-console-text">
                    {activePr.status === "pr_merged"
                      ? "Pull request merged — awaiting drift verification"
                      : "IaC pull request awaiting your review in GitHub"}
                  </h2>
                  {livePr && (
                    <span className={`font-mono text-xs ${livePr.needs_gate_rerun ? "text-console-warning" : "text-console-success"}`}>
                      Live PR #{livePr.pr_number} ({livePr.state}) · {livePr.changed_files.length} file(s) ·{" "}
                      {livePr.needs_gate_rerun ? "Gate out of date" : "SHA aligned"}
                    </span>
                  )}
                </div>
                {activeRestore && activeRestore.status !== "superseded" && (
                  <div className="console-split-lane-strip text-xs">
                    <span>
                      <strong>Split reconciliation:</strong> Lane 1 IaC PR (<code>{activePr.status}</code>)
                    </span>
                    <span>
                      → Lane 2 AWS Restore (<code>{activeRestore.policy_result?.restore_ci?.phase || activeRestore.status}</code>)
                    </span>
                  </div>
                )}
                <div className="flex flex-wrap items-center gap-4 text-sm">
                  {!isUnmanaged && activePr.status === "pr_merged" && (githubConfigured || demoMode) && (
                    <button
                      type="button"
                      onClick={() => onVerify(!githubConfigured)}
                      disabled={busyAction !== null}
                      className="rounded bg-console-primary px-3 py-2 font-medium text-console-on-primary disabled:opacity-50"
                    >
                      {githubConfigured ? "Verify drift resolution" : "Local preview"}
                    </button>
                  )}
                  <a
                    href={activePr.pr_url!}
                    target="_blank"
                    rel="noreferrer"
                    className={
                      activePr.status === "pr_open"
                        ? "rounded bg-console-primary px-3 py-2 font-medium text-console-on-primary"
                        : "text-console-accent underline"
                    }
                  >
                    {activePr.status === "pr_open" ? "Review" : "View"} PR #{activePr.pr_number}
                  </a>
                  {livePr && livePr.needs_gate_rerun && activePr.status === "pr_open" && livePr.state === "open" && (
                    <button
                      type="button"
                      disabled={busyAction !== null}
                      onClick={() => onRerunGate(activePr.id)}
                      className="console-button"
                    >
                      Re-run policy gate ({livePr.head_sha.slice(0, 7)})
                    </button>
                  )}
                  {!isUnmanaged && (
                    <button
                      type="button"
                      onClick={() => setEditingDecision(editingDecision === decisionKey ? "" : decisionKey)}
                      className="text-console-text underline"
                    >
                      {editingDecision === decisionKey ? "Hide decision options" : "Change decision"}
                    </button>
                  )}
                </div>
                {activePr.status === "pr_open" && (
                  <RevisionReview
                    key={activePr.id}
                    rem={activePr}
                    fingerprint={finding.fingerprint}
                    disabled={busyAction !== null}
                    onSaved={onRevisionSaved}
                  />
                )}
              </section>
            )}
          </>
        )}

        {tab === "evidence" && <EvidenceTab finding={finding} />}

        {tab === "plan" && (
          <section className="console-container">
            <div className="console-container-header">
              <h2>Redacted Terraform plan</h2>
            </div>
            <pre className="console-container-body overflow-x-auto whitespace-pre-wrap break-words">
              {JSON.stringify(finding.redacted_plan, null, 2)}
            </pre>
          </section>
        )}

        {tab === "attempts" && (
          <>
            {finding.remediations.length > 0 ? (
              <section className="space-y-3">
                <h2 className="text-lg font-semibold">Recent attempts</h2>
                <div className="space-y-3">
                  {finding.remediations.map(rem => (
                    <details key={rem.id} className="rounded-md border border-console-border bg-console-surface">
                      <summary className="cursor-pointer px-4 py-3 text-sm flex flex-wrap items-center gap-3">
                        <strong>{formatDirection(rem.direction)}</strong>
                        <Status value={rem.status} />
                        <time className="text-xs text-console-secondary">{new Date(rem.created_at).toLocaleString()}</time>
                      </summary>
                      <RemediationCard
                        rem={rem}
                        onRerunGate={() => onRerunGate(rem.id)}
                        busy={busyAction !== null}
                      />
                    </details>
                  ))}
                </div>
              </section>
            ) : (
              <EmptyState
                title="No remediation attempts"
                description="Recorded attempts and their policy checks appear here after a remediation is requested."
              />
            )}
          </>
        )}
      </div>
    </div>
  );
}

export default FindingDetailView;
