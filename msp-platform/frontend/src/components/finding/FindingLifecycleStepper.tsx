import { CheckCircle2, Circle, CircleDot, Loader2, XCircle } from "lucide-react";
import type { FindingDetail, Remediation } from "../../types";

export type FindingTab = "changes" | "evidence" | "plan" | "attempts";

interface Stage {
  id: string;
  label: string;
  state: "done" | "running" | "current" | "error" | "pending";
  targetTab: FindingTab;
}

export function FindingLifecycleStepper({
  finding,
  activePr,
  busyAction,
  onSelectTab,
}: {
  finding: FindingDetail;
  activePr?: Remediation;
  busyAction: string | null;
  onSelectTab: (tab: FindingTab) => void;
}) {
  const inv = finding.latest_investigation;
  const report = inv?.report ?? null;
  const latestRem = finding.remediations[0] ?? null;
  const invDone = inv?.status === "completed" || !!report;
  const remSucceededOrMerged = finding.remediations.some(r => ["succeeded", "pr_merged"].includes(r.status));
  const remRunning = Boolean(
    busyAction === "update" ||
    busyAction === "reconcile" ||
    finding.remediations.some(r => ["dispatching", "running"].includes(r.status)),
  );
  const remWaitingHuman = Boolean(
    !remRunning &&
    (activePr?.status === "pr_open" || finding.remediations.some(r => r.status === "awaiting_approval")),
  );
  const remFailed = Boolean(
    latestRem &&
    ["blocked", "failed", "lost"].includes(latestRem.status) &&
    !remSucceededOrMerged &&
    !remRunning &&
    !remWaitingHuman,
  );

  const stages: Stage[] = [
    {
      id: "detected",
      label: "1. Drift detected",
      state: "done",
      targetTab: "changes",
    },
    {
      id: "investigate",
      label: "2. AI investigation",
      state:
        busyAction === "investigate"
          ? "running"
          : invDone
            ? "done"
            : inv?.status === "failed"
              ? "error"
              : "pending",
      targetTab: "evidence",
    },
    {
      id: "remediate",
      label: "3. Decision & execution",
      state:
        finding.status === "resolved" || remSucceededOrMerged
          ? "done"
          : remRunning
            ? "running"
            : remWaitingHuman
              ? "current"
              : remFailed
                ? "error"
                : "pending",
      targetTab: finding.remediations.length ? "attempts" : "changes",
    },
    {
      id: "verify",
      label: "4. Drift verification",
      state:
        finding.status === "resolved"
          ? "done"
          : busyAction === "verify"
            ? "running"
            : activePr?.status === "pr_merged"
              ? "current"
              : "pending",
      targetTab: "changes",
    },
    {
      id: "resolved",
      label: "5. Resolved",
      state: finding.status === "resolved" ? "done" : "pending",
      targetTab: "attempts",
    },
  ];

  // Exactly one step carries aria-current="step".
  const currentStageId =
    stages.find(s => s.state === "running" || s.state === "current")?.id ??
    stages.find(s => s.state === "error")?.id ??
    (finding.status === "resolved"
      ? "resolved"
      : stages.find(s => s.state === "pending")?.id ?? "detected");

  const stateHint: Record<Stage["state"], string> = {
    done: "Completed",
    running: "In progress",
    current: "Current step",
    error: "Needs attention",
    pending: "Pending",
  };

  return (
    <ol className="console-lifecycle-stepper" aria-label="Finding remediation progress">
      {stages.map(stage => {
        const isCurrent = stage.id === currentStageId;
        const visualClass =
          stage.state === "done"
            ? "is-done"
            : stage.state === "running" || stage.state === "current"
              ? "is-active"
              : stage.state === "error"
                ? "is-error"
                : "is-pending";
        return (
          <li
            key={stage.id}
            className={`console-step-item ${visualClass}${isCurrent ? " is-current" : ""}`}
          >
            <button
              type="button"
              aria-current={isCurrent ? "step" : undefined}
              onClick={() => onSelectTab(stage.targetTab)}
              className="console-step-button"
            >
              {stage.state === "done" && <CheckCircle2 className="w-3.5 h-3.5 text-console-success shrink-0" aria-hidden="true" />}
              {stage.state === "running" && <Loader2 className="w-3.5 h-3.5 text-console-accent animate-spin shrink-0" aria-hidden="true" />}
              {(stage.state === "current" || (stage.state === "pending" && isCurrent)) && (
                <CircleDot className="w-3.5 h-3.5 text-console-accent shrink-0" aria-hidden="true" />
              )}
              {stage.state === "error" && <XCircle className="w-3.5 h-3.5 text-console-error shrink-0" aria-hidden="true" />}
              {stage.state === "pending" && !isCurrent && (
                <Circle className="w-3.5 h-3.5 text-console-secondary shrink-0" aria-hidden="true" />
              )}
              <span className="min-w-0">
                <span className="block">{stage.label}</span>
                <span className="console-step-hint block">{isCurrent && stage.state === "pending" ? "Next step" : stateHint[stage.state]}</span>
              </span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}
