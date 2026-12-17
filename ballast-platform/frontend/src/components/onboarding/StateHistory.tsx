import { useEffect, useState } from "react";
import { api, errorMessage } from "../../api";
import type { OnboardingTarget, StateHistory } from "../../types";
import { EmptyState, FormErrorBanner, formatTime } from "../ConsoleUI";
import { StateEvidenceDetails, StateNoticeBanner, stateClassLabel } from "../finding/StateNoticeBanner";

type TargetRef = Pick<OnboardingTarget, "id" | "repo" | "root_dir" | "workspace">;

function targetLabel(target: Pick<OnboardingTarget, "repo" | "root_dir" | "workspace">): string {
  const workspace = target.workspace && target.workspace !== "default" ? ` [${target.workspace}]` : "";
  return `${target.repo} / ${target.root_dir || "."}${workspace}`;
}

function ClassBadge({ value }: { value: string }) {
  const notice = value === "outside_pipeline" || value === "state_replaced";
  return <span className={`console-status ${notice ? "warning" : "neutral"} normal-case`}>{stateClassLabel(value)}</span>;
}

/** Observations of one target's Terraform state. The notice is the latest one when it needs attention. */
export function StateHistoryPanel({ targetId }: { targetId: string }) {
  const [data, setData] = useState<StateHistory | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api.stateHistory(targetId)
      .then(result => { if (active) { setData(result); setError(null); } })
      .catch(err => { if (active) setError(errorMessage(err, "Could not load the state history.")); });
    return () => { active = false; };
  }, [targetId]);

  return (
    <section className="console-container" aria-labelledby={`state-history-${targetId}`}>
      <div className="console-container-header">
        <div>
          <h2 id={`state-history-${targetId}`}>State history</h2>
          <p>Ballast records the state serial and lineage at every trusted scan, and checks whether a pipeline run could have written it.</p>
        </div>
      </div>
      <div className="console-container-body console-stack">
        <FormErrorBanner message={error} />
        {!data && !error && <EmptyState loading title="Loading state history…" />}
        {data?.notice && <StateNoticeBanner notice={data.notice} />}
        {data && data.history.length === 0 && (
          <EmptyState title="No state observations yet" description="They are recorded after the next trusted scan of this target." />
        )}
        {data && data.history.length > 0 && (
          <details className="console-disclosure" open={Boolean(data.notice)}>
            <summary>Observations ({data.history.length})</summary>
            <div className="console-table-scroll" tabIndex={0} role="region" aria-label="State observations">
              <table className="console-table">
                <thead>
                  <tr>
                    <th scope="col">Observed</th>
                    <th scope="col">Result</th>
                    <th scope="col">Serial</th>
                    <th scope="col">Lineage</th>
                    <th scope="col">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {data.history.map(item => (
                    <tr key={item.id}>
                      <td>{formatTime(item.observed_at)}</td>
                      <td><ClassBadge value={item.classification} /></td>
                      <td><code>{item.serial ?? "-"}</code></td>
                      <td><code className="break-all">{item.lineage ? item.lineage.slice(0, 13) : "-"}</code></td>
                      <td>
                        {item.summary ? <span className="break-words">{item.summary}</span> : <span className="console-secondary">-</span>}
                        <StateEvidenceDetails evidence={item.evidence} />
                      </td>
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

/**
 * Targets whose latest state observation needs attention. Only verified targets scan, so only they are asked.
 * A target without a notice, or whose lookup fails, is left out.
 */
export function StateNotices({ targets, onReview }: { targets: OnboardingTarget[]; onReview: (id: string) => void }) {
  // Keyed by value, so that the polling of unrelated targets does not ask again.
  const verifiedKey = JSON.stringify(
    targets.filter(item => item.status === "verified")
      .map(({ id, repo, root_dir, workspace }) => ({ id, repo, root_dir, workspace }))
      .sort((a, b) => a.id.localeCompare(b.id)),
  );
  const [notices, setNotices] = useState<{ target: TargetRef; history: StateHistory }[]>([]);

  useEffect(() => {
    const verified = JSON.parse(verifiedKey) as TargetRef[];
    let active = true;
    void Promise.allSettled(verified.map(async target => ({ target, history: await api.stateHistory(target.id, 1) })))
      .then(results => {
        if (!active) return;
        setNotices(results.flatMap(result => (result.status === "fulfilled" && result.value.history.notice ? [result.value] : [])));
      });
    return () => { active = false; };
  }, [verifiedKey]);

  if (!notices.length) return null;
  return (
    <section className="console-container" aria-labelledby="state-notices-heading">
      <div className="console-container-header">
        <div>
          <h2 id="state-notices-heading">State notices ({notices.length})</h2>
          <p>The Terraform state of these targets changed in a way the repository pipeline does not explain.</p>
        </div>
      </div>
      <div className="console-container-body console-stack">
        {notices.map(({ target, history }) => history.notice && (
          <div key={target.id} className="console-stack">
            <StateNoticeBanner notice={history.notice} title={`${targetLabel(target)} · ${stateClassLabel(history.notice.classification)}`} />
            <div className="console-actions">
              <button type="button" className="console-button" onClick={() => onReview(target.id)}>Review target</button>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
