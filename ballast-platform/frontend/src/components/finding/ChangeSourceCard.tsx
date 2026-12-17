import { AlertTriangle, CheckCircle2, Loader2, RefreshCw } from "lucide-react";
import type { ChangeAttribution, ChangeCategory, ChangeEvent } from "../../types";
import { CopyableCode, formatTime } from "../ConsoleUI";

const CATEGORY_LABELS: Record<ChangeCategory, { label: string; explanation: string }> = {
  repo_pipeline: { label: "Repository pipeline", explanation: "The change came from one of the repository's own pipeline roles." },
  ballast: { label: "Ballast", explanation: "Ballast made the change through a pull request or a dispatched pipeline run." },
  console: { label: "AWS Management Console", explanation: "Someone signed in to the console and made the change by hand." },
  local_iac: { label: "Local infrastructure-as-code run", explanation: "Terraform, OpenTofu, CDK or a similar tool ran outside the repository pipeline." },
  sdk_cli: { label: "AWS CLI or SDK script", explanation: "A script or command line call changed the resource outside the pipeline." },
  aws_service: { label: "AWS service", explanation: "An AWS service made the change on its own, for example an automatic scaling or lifecycle action." },
  unknown: { label: "Unknown source", explanation: "No rule matched the caller, so the source cannot be named." },
};

export function categoryLabel(category: string | null | undefined): string {
  return CATEGORY_LABELS[category as ChangeCategory]?.label ?? (category ? category.replaceAll("_", " ") : "Unknown source");
}

function EventFields({ event }: { event: ChangeEvent }) {
  return (
    <dl className="console-metadata">
      <div>
        <dt>Principal</dt>
        <dd><CopyableCode value={event.principal_arn} label="principal ARN" fallback="Not recorded" /></dd>
      </div>
      <div>
        <dt>Tool</dt>
        <dd>{event.tool ? <code>{event.tool}</code> : <span className="console-secondary">Not recorded</span>}</dd>
      </div>
      <div>
        <dt>Event</dt>
        <dd>{event.event_name ? <code>{event.event_name}</code> : <span className="console-secondary">Not recorded</span>}</dd>
      </div>
      <div>
        <dt>Time</dt>
        <dd>{event.event_time ? formatTime(event.event_time) : <span className="console-secondary">Not recorded</span>}</dd>
      </div>
      {event.role_arn && event.role_arn !== event.principal_arn && (
        <div>
          <dt>Role</dt>
          <dd><CopyableCode value={event.role_arn} label="role ARN" /></dd>
        </div>
      )}
      {event.session_name && (
        <div>
          <dt>Session name</dt>
          <dd><code className="break-all">{event.session_name}</code></dd>
        </div>
      )}
    </dl>
  );
}

/** Who changed the resource, from CloudTrail and the deterministic classifier. All values are shown as plain text. */
export function ChangeSourceCard({
  attribution,
  busy,
  onRefresh,
}: {
  attribution: ChangeAttribution | null | undefined;
  busy: boolean;
  onRefresh: () => void;
}) {
  const latest = attribution?.latest ?? null;
  const events = attribution?.events ?? [];
  const latestIndex = latest
    ? events.findIndex(event => (latest.event_id ? event.event_id === latest.event_id : event.event_time === latest.event_time && event.event_name === latest.event_name))
    : -1;
  const others = events.filter((_, index) => index !== latestIndex);
  return (
    <section className="console-container" aria-labelledby="change-source-heading">
      <div className="console-container-header">
        <div>
          <h2 id="change-source-heading">Change source</h2>
          <p>Who made the change, from CloudTrail write events.</p>
        </div>
        <button type="button" className="console-button" onClick={onRefresh} disabled={busy}>
          {busy ? <Loader2 className="animate-spin" aria-hidden="true" /> : <RefreshCw aria-hidden="true" />}
          Refresh
        </button>
      </div>
      <div className="console-container-body console-stack">
        {!attribution && (
          <p className="console-secondary">The change source has not been looked up yet. Refresh to search CloudTrail.</p>
        )}
        {attribution && attribution.status === "unavailable" && (
          <div className="console-alert warning tight" role="status">
            <div className="console-alert-body">
              <strong>Change source unavailable</strong>
              <span>{attribution.error || attribution.summary}</span>
            </div>
          </div>
        )}
        {attribution && attribution.status === "none" && <p>{attribution.summary}</p>}
        {attribution && attribution.status === "found" && latest && (
          <>
            <div className="flex flex-wrap items-center gap-3">
              <strong>{categoryLabel(latest.category)}</strong>
              {attribution.out_of_band ? (
                <span className="console-status warning normal-case">
                  <AlertTriangle size={16} aria-hidden="true" />
                  Outside the pipeline
                </span>
              ) : (
                <span className="console-status success normal-case">
                  <CheckCircle2 size={16} aria-hidden="true" />
                  Expected source
                </span>
              )}
            </div>
            <p className="break-words">{attribution.summary}</p>
            <EventFields event={latest} />
            <p className="console-secondary break-words">
              {CATEGORY_LABELS[latest.category]?.explanation} {latest.reason}
            </p>
            {(others.length > 0 || latest.source_ip || latest.user_agent) && (
              <details className="console-disclosure">
                <summary>Details and other events ({attribution.events.length})</summary>
                <dl className="console-metadata">
                  <div>
                    <dt>Source IP</dt>
                    <dd><code>{latest.source_ip || "Not recorded"}</code></dd>
                  </div>
                  <div>
                    <dt>User agent</dt>
                    <dd className="break-all">{latest.user_agent || "Not recorded"}</dd>
                  </div>
                </dl>
                {others.length > 0 && (
                  <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Other CloudTrail events">
                    <table className="console-table">
                      <thead>
                        <tr>
                          <th scope="col">Time</th>
                          <th scope="col">Event</th>
                          <th scope="col">Source</th>
                          <th scope="col">Principal</th>
                        </tr>
                      </thead>
                      <tbody>
                        {others.map((event, index) => (
                          <tr key={event.event_id ?? `${event.event_time}-${index}`}>
                            <td>{formatTime(event.event_time)}</td>
                            <td><code>{event.event_name || "Not recorded"}</code></td>
                            <td>{categoryLabel(event.category)}</td>
                            <td><code className="break-all">{event.principal_arn || "Not recorded"}</code></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </details>
            )}
          </>
        )}
        {attribution && (
          <small className="console-secondary">Looked up {formatTime(attribution.computed_at)}</small>
        )}
      </div>
    </section>
  );
}
