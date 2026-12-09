import { useState } from "react";
import { ChevronDown, ChevronRight, Clock, History, Sparkles, User } from "lucide-react";
import type { FindingDetail } from "../../types";
import { CopyableCode, EmptyState } from "../ConsoleUI";

export function EvidenceTab({ finding }: { finding: FindingDetail }) {
  const [showAudit, setShowAudit] = useState(false);
  const inv = finding.latest_investigation;
  const report = inv?.report ?? null;

  return (
    <>
      {report ? (
        <section className="rounded-console border border-console-border bg-console-surface p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-console-success" aria-hidden="true" />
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
                <User className="w-3 h-3" aria-hidden="true" /> Actor (CloudTrail)
              </div>
              <div className="font-mono text-xs text-console-text">
                <CopyableCode value={report.actor} label="actor principal" />
              </div>
              {report.event_name && (
                <div className="font-mono text-xs text-console-secondary mt-1 break-all">{report.event_name}</div>
              )}
              {report.event_time && (
                <div className="flex items-center gap-1 font-mono text-xs text-console-secondary mt-0.5">
                  <Clock className="w-3 h-3" aria-hidden="true" /> {report.event_time}
                </div>
              )}
            </div>

            <div className="rounded-console border border-console-border bg-console-inset p-3">
              <div className="text-xs uppercase tracking-wider text-console-secondary mb-1">Root cause</div>
              <div className="text-xs text-console-text leading-relaxed">{report.root_cause}</div>
            </div>

            <div className="rounded-console border border-console-border bg-console-inset p-3">
              <div className="text-xs uppercase tracking-wider text-console-secondary mb-1">AI recommendation</div>
              <div className="font-mono text-xs text-console-success font-medium mb-1">
                {report.recommended_action === "restore"
                  ? "Restore AWS"
                  : report.recommended_action === "update_terraform"
                    ? "Update IaC"
                    : "Needs review"}
              </div>
              <div className="text-xs text-console-secondary leading-relaxed">{report.recommendation_rationale}</div>
            </div>
          </div>

          <div className="rounded-console border border-console-border bg-console-inset p-3.5 space-y-2">
            <div className="text-xs uppercase tracking-wider text-console-secondary">Blast radius & impacted resources</div>
            <p className="text-xs text-console-text">{report.blast_radius_summary}</p>
            {report.impacted_resources.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1">
                {report.impacted_resources.map((r, i) => (
                  <div
                    key={i}
                    className="rounded border border-console-border bg-console-surface px-2.5 py-1 text-xs flex flex-wrap items-center gap-2 max-w-full"
                  >
                    <CopyableCode value={r.resource_id} label={`impacted resource ${r.resource_type}`} />
                    <span className="text-console-secondary">{r.resource_type}</span>
                    <span className="text-console-secondary">· {r.relationship}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {report.evidence_timeline.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs uppercase tracking-wider text-console-secondary">Evidence collected</div>
              <div className="space-y-1">
                {report.evidence_timeline.map((e, i) => (
                  <div
                    key={i}
                    className="console-evidence-event flex items-start gap-2.5 text-xs text-console-text bg-console-inset rounded px-3 py-1.5 border border-console-border"
                  >
                    <span className="font-mono text-xs text-console-success shrink-0">[{e.source}]</span>
                    <span className="flex-1 break-words">{e.summary}</span>
                    {e.timestamp && <span className="font-mono text-xs text-console-secondary shrink-0">{e.timestamp}</span>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      ) : (
        <EmptyState
          title="No investigation yet"
          description="Investigate this finding to review its change context and supporting evidence."
        />
      )}

      <section className="space-y-3 pt-2">
        <div className="rounded-console border border-console-border bg-console-surface">
          <button
            type="button"
            aria-expanded={showAudit}
            onClick={() => setShowAudit(prev => !prev)}
            className="w-full flex items-center justify-between px-4 py-2.5 text-xs font-medium text-console-text hover:bg-console-surface cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <History className="w-3.5 h-3.5 text-console-secondary" aria-hidden="true" />
              Audit trail ({finding.audit_events.length})
            </span>
            {showAudit ? (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>
          {showAudit && (
            <div className="border-t border-console-border divide-y divide-console-border">
              {finding.audit_events.map(ev => (
                <div key={ev.id} className="px-4 py-2.5 flex items-start justify-between gap-3 text-xs">
                  <div className="min-w-0 break-words">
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
    </>
  );
}
