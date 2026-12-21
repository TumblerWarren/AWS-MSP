import type { StateClassification, StateEvidence } from "../../types";
import { formatTime } from "../ConsoleUI";

export const STATE_CLASS_LABELS: Record<StateClassification, string> = {
  baseline: "First observation",
  unchanged: "Unchanged",
  pipeline: "Written by the pipeline",
  outside_pipeline: "Written outside the pipeline",
  state_replaced: "State replaced",
  unknown: "Could not be classified",
};

export function stateClassLabel(value: string): string {
  return STATE_CLASS_LABELS[value as StateClassification] ?? value.replaceAll("_", " ");
}

/** Facts behind a state observation. Collapsed by default. */
export function StateEvidenceDetails({ evidence, label = "Evidence" }: { evidence: StateEvidence; label?: string }) {
  const previous = evidence.previous;
  const runs = evidence.runs ?? [];
  const hasAny = previous || runs.length || evidence.window || evidence.error;
  if (!hasAny) return null;
  return (
    <details className="console-disclosure">
      <summary>{label}</summary>
      <dl className="console-metadata">
        {previous && (
          <div>
            <dt>Previous state</dt>
            <dd>
              serial <code>{previous.serial ?? "unknown"}</code>
              {previous.lineage ? <> · lineage <code className="break-all">{previous.lineage}</code></> : null}
            </dd>
          </div>
        )}
        {evidence.serial_delta !== undefined && (
          <div>
            <dt>Serial change</dt>
            <dd>
              {evidence.serial_delta > 0 ? "+" : ""}{evidence.serial_delta}
              {evidence.serial_decreased ? " (the serial went down: a copy of the state was restored)" : ""}
            </dd>
          </div>
        )}
        {evidence.window && (
          <div>
            <dt>Pipeline runs checked between</dt>
            <dd>{formatTime(evidence.window.start)} and {formatTime(evidence.window.end)}</dd>
          </div>
        )}
        {evidence.error && (
          <div>
            <dt>Lookup problem</dt>
            <dd>{evidence.error}</dd>
          </div>
        )}
      </dl>
      {runs.length > 0 && (
        <ul className="mt-3 space-y-1 text-sm">
          {runs.map((run, index) => (
            <li key={run.id ?? index} className="break-words">
              {run.url ? <a className="text-console-accent underline" href={run.url} target="_blank" rel="noreferrer">{run.name || `Run ${run.id}`}</a> : run.name || `Run ${run.id}`}
              {run.actor ? <span className="console-secondary"> · {run.actor}</span> : null}
              {run.head_branch ? <span className="console-secondary"> · {run.head_branch}</span> : null}
            </li>
          ))}
        </ul>
      )}
    </details>
  );
}

/**
 * A notice, not a finding: the Terraform state of the target moved with no pipeline run to explain it, or was replaced.
 * It has no decision of its own. `summary` is the sentence the backend wrote.
 */
export function StateNoticeBanner({ notice, title }: {
  notice: { classification: string; observed_at: string; serial: number | null; summary: string; evidence: StateEvidence };
  title?: string;
}) {
  return (
    <div className="console-alert warning tight" role="status">
      <div className="console-alert-body">
        <strong>{title ?? stateClassLabel(notice.classification)}</strong>
        <span>{notice.summary}</span>
        <span className="console-secondary text-xs">
          Seen {formatTime(notice.observed_at)}
          {notice.serial !== null ? ` · state serial ${notice.serial}` : ""}
        </span>
        <StateEvidenceDetails evidence={notice.evidence} />
      </div>
    </div>
  );
}
