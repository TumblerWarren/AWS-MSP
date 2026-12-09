import { useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Clock, ExternalLink, Loader2, Radio, X, XCircle } from "lucide-react";
import type { ScanProgress } from "../types";

interface Props {
  scan: ScanProgress;
  compact?: boolean;
  onOpenActivity: () => void;
  onDismiss: () => void;
}

export function ScanProgressBar({ scan, compact = false, onOpenActivity, onDismiss }: Props) {
  const [expanded, setExpanded] = useState(false);
  const isRunning = scan.status === "running";
  const isFailed = scan.status === "failed";
  const isPartial = scan.status === "partial_failure";
  const latestStep = scan.steps.length > 0 ? scan.steps[scan.steps.length - 1] : null;
  const showDetails = !compact || expanded;

  const barColor = isFailed
    ? "bg-console-error"
    : isPartial
      ? "bg-console-warning"
      : "bg-console-accent";

  return (
    <div className={`console-scan-progress border-b border-console-border bg-console-surface px-4 ${compact ? "py-2" : "py-3"}`}>
      <div className="max-w-7xl mx-auto space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            {isRunning ? (
              <Loader2 className="w-4 h-4 text-console-success animate-spin shrink-0" aria-hidden="true" />
            ) : isFailed ? (
              <XCircle className="w-4 h-4 text-console-error shrink-0" aria-hidden="true" />
            ) : isPartial ? (
              <AlertTriangle className="w-4 h-4 text-console-warning shrink-0" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-console-success shrink-0" aria-hidden="true" />
            )}
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-semibold text-console-text">{scan.message}</span>
                <span className="font-mono text-xs text-console-secondary">{scan.progress_pct}%</span>
                {isRunning && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-console-success bg-console-success-bg px-2 py-0.5 font-mono text-xs text-console-success">
                    <Radio className="w-2.5 h-2.5 animate-pulse" aria-hidden="true" />
                    auto-syncing
                  </span>
                )}
              </div>
              {showDetails && latestStep && (
                <p className="text-xs font-mono text-console-secondary truncate mt-0.5">
                  {latestStep.message}
                </p>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {compact && (
              <button
                type="button"
                aria-expanded={expanded}
                onClick={() => setExpanded(prev => !prev)}
                className="inline-flex items-center gap-1 rounded-md border border-console-border bg-console-surface px-2 py-1 text-xs font-medium text-console-secondary hover:text-console-text cursor-pointer"
              >
                {expanded ? <ChevronDown className="w-3 h-3" aria-hidden="true" /> : <ChevronRight className="w-3 h-3" aria-hidden="true" />}
                {scan.targets.length} target(s)
              </button>
            )}
            <button
              type="button"
              onClick={onOpenActivity}
              className="rounded-md border border-console-border bg-console-surface px-2.5 py-1 text-xs font-medium text-console-text hover:bg-console-selected cursor-pointer"
            >
              View scan activity
            </button>
            {!isRunning && (
              <button
                type="button"
                onClick={onDismiss}
                className="rounded p-1 text-console-secondary hover:text-console-text cursor-pointer"
                aria-label="Dismiss scan progress"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>

        {/* Progress Bar */}
        <div
          className="h-1.5 w-full rounded-full bg-console-selected overflow-hidden"
          role="progressbar"
          aria-label="Drift scan progress"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={scan.progress_pct}
        >
          <div
            className={`h-full rounded-full transition-all duration-500 ${barColor} ${isRunning ? "animate-pulse" : ""}`}
            style={{ width: `${Math.max(5, Math.min(100, scan.progress_pct))}%` }}
          />
        </div>

        {/* Per-target live pills */}
        {showDetails && (
          <div className="flex flex-wrap items-center gap-2">
            {scan.targets.map((t, idx) => {
              const key = `${t.repo}:${t.root_dir ?? "default"}:${t.workspace ?? "default"}:${t.target_id ?? idx}`;
              const pillStyle =
                t.status === "synced"
                  ? "border-console-success bg-console-success-bg text-console-success"
                  : t.status === "failed"
                    ? "border-console-error bg-console-error-bg text-console-error"
                    : t.status === "in_progress" || t.status === "syncing"
                      ? "border-console-accent bg-console-accent-bg text-console-accent"
                      : "border-console-border bg-console-surface text-console-secondary";
              return (
                <div
                  key={key}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-xs ${pillStyle}`}
                >
                  {t.status === "synced" && <CheckCircle2 className="w-3 h-3 shrink-0" aria-hidden="true" />}
                  {t.status === "failed" && <XCircle className="w-3 h-3 shrink-0" aria-hidden="true" />}
                  {(t.status === "in_progress" || t.status === "syncing") && (
                    <Loader2 className="w-3 h-3 animate-spin shrink-0" aria-hidden="true" />
                  )}
                  {t.status === "queued" && <Clock className="w-3 h-3 shrink-0" aria-hidden="true" />}
                  <span>{t.label}</span>
                  {t.workspace && t.workspace !== "default" && <span className="opacity-75">[{t.workspace}]</span>}
                  <span className="opacity-75">
                    {t.status === "synced"
                      ? `${t.findings_count} drift`
                      : t.status === "in_progress"
                        ? "planning..."
                        : t.status === "syncing"
                          ? "syncing S3..."
                          : t.status}
                  </span>
                  {t.run_url && (
                    <a
                      href={t.run_url}
                      target="_blank"
                      rel="noreferrer"
                      aria-label={`Open GitHub Actions run #${t.run_number ?? ""}`}
                      className="opacity-75 hover:opacity-100 ml-0.5"
                      title={`Open GitHub Actions run #${t.run_number ?? ""}`}
                    >
                      <ExternalLink className="w-3 h-3" aria-hidden="true" />
                    </a>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
