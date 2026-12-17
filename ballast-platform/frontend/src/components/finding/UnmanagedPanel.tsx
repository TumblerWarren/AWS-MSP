import { useId, useMemo, useState, type FormEvent } from "react";
import { Loader2 } from "lucide-react";
import { api, errorMessage, requestId } from "../../api";
import type { FindingDetail, UnmanagedCandidate, UnmanagedDecisionResponse } from "../../types";
import { ConsoleSelect } from "../ConsoleSelect";
import { ConsoleTabs, CopyableCode, FormErrorBanner } from "../ConsoleUI";

/** Engines the Adopt flow writes `resource` and `import` blocks for. */
const ADOPT_ENGINES = new Set(["terraform", "opentofu"]);
const ADDRESS_PATTERN = /^[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*$/;

const SOURCE_LABELS: Record<string, string> = {
  "resource-explorer": "AWS Resource Explorer",
  "cloud-control": "AWS Cloud Control API",
};

/** `<terraform type>.<name>`, where the name is the sanitized resource name or, without one, its identifier. */
export function suggestAddress(terraformType: string, name: string | null | undefined, identifier: string | null | undefined): string {
  let slug = (name || identifier || "").toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
  if (!slug) slug = "resource";
  if (/^[0-9]/.test(slug)) slug = `r_${slug}`;
  return `${terraformType}.${slug}`;
}

function candidateLabel(candidate: UnmanagedCandidate): string {
  const workspace = candidate.workspace && candidate.workspace !== "default" ? ` [${candidate.workspace}]` : "";
  return `${candidate.repo || "Unknown repository"} / ${candidate.root_dir || "."}${workspace} · score ${candidate.score}`;
}

function endOfLocalDay(date: string): Date {
  return new Date(`${date}T23:59:59`);
}

function todayInputValue(): string {
  const now = new Date();
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${now.getFullYear()}-${month}-${day}`;
}

/** Evidence of an unmanaged resource and the two ways to decide it: Adopt into IaC or Ignore. */
export function UnmanagedPanel({
  finding,
  disabled,
  adoptPending = false,
  onDecided,
}: {
  finding: FindingDetail;
  disabled: boolean;
  /** An Adopt pull request is already open for this finding. */
  adoptPending?: boolean;
  onDecided: (response: UnmanagedDecisionResponse, decision: "adopt" | "ignore") => Promise<void> | void;
}) {
  const evidence = finding.unmanaged;
  const candidates = useMemo(() => (evidence?.candidates ?? []).filter(item => item.target_id), [evidence]);
  const supported = (candidate: UnmanagedCandidate) => ADOPT_ENGINES.has((candidate.engine || "terraform").toLowerCase());
  const defaultTarget =
    candidates.find(item => item.target_id === finding.target_id && supported(item)) ?? candidates.find(supported);

  const [mode, setMode] = useState<"adopt" | "ignore">("adopt");
  const [targetId, setTargetId] = useState(defaultTarget?.target_id ?? "");
  const [address, setAddress] = useState(() =>
    suggestAddress(finding.resource_type, finding.resource_name, finding.resource_id));
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState("");
  const [submitting, setSubmitting] = useState<"adopt" | "ignore" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<UnmanagedDecisionResponse | null>(null);
  const ids = useId();

  const resolved = finding.status === "resolved";
  const busy = disabled || submitting !== null;
  const addressValid = ADDRESS_PATTERN.test(address.trim());
  const expiryValid = !expiry || endOfLocalDay(expiry).getTime() > Date.now();
  const sourceLabel = evidence ? SOURCE_LABELS[evidence.source] ?? evidence.source : "";
  const tags = Object.entries(evidence?.tags ?? {}).sort(([a], [b]) => a.localeCompare(b));

  async function decide(event: FormEvent, decision: "adopt" | "ignore") {
    event.preventDefault();
    setSubmitting(decision);
    setError(null);
    try {
      const response = await api.decideUnmanaged(finding.id, decision === "adopt"
        ? { decision, request_id: requestId(), target_id: targetId, address: address.trim() }
        : {
          decision, request_id: requestId(), reason: reason.trim(),
          expires_at: expiry ? endOfLocalDay(expiry).toISOString() : undefined,
        });
      setOutcome(response);
      await onDecided(response, decision);
    } catch (err) {
      // 501 (adopt not available), 409 (engine or state refuses) and 422 (invalid input) carry the backend's reason.
      setError(errorMessage(err, "The decision could not be saved."));
    } finally {
      setSubmitting(null);
    }
  }

  return (
    <section className="console-container" aria-labelledby={`${ids}-heading`}>
      <div className="console-container-header">
        <div>
          <h2 id={`${ids}-heading`}>Unmanaged resource</h2>
          <p>This AWS resource exists in the account, but no deployment target&apos;s Terraform state manages it.</p>
        </div>
      </div>
      <div className="console-container-body console-stack">
        <dl className="console-metadata">
          <div>
            <dt>ARN</dt>
            <dd><CopyableCode value={evidence?.arn} label="resource ARN" /></dd>
          </div>
          <div>
            <dt>CloudFormation type</dt>
            <dd><code>{evidence?.cfn_type || "Not recorded"}</code></dd>
          </div>
          <div>
            <dt>Terraform type</dt>
            <dd><code>{finding.resource_type}</code></dd>
          </div>
          <div>
            <dt>Found with</dt>
            <dd>{sourceLabel || "Not recorded"}</dd>
          </div>
        </dl>

        <details className="console-disclosure">
          <summary>Tags ({tags.length})</summary>
          {tags.length ? (
            <dl className="console-metadata">
              {tags.map(([key, value]) => (
                <div key={key}>
                  <dt className="break-all">{key}</dt>
                  <dd className="break-all">{value || <span className="console-secondary">(empty)</span>}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="console-secondary">The resource has no tags.</p>
          )}
        </details>

        <details className="console-disclosure">
          <summary>Candidate deployment targets ({candidates.length})</summary>
          {candidates.length ? (
            <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Candidate deployment targets">
              <table className="console-table">
                <thead>
                  <tr>
                    <th scope="col">Target</th>
                    <th scope="col">Engine</th>
                    <th scope="col">Score</th>
                    <th scope="col">Why</th>
                  </tr>
                </thead>
                <tbody>
                  {candidates.map(candidate => (
                    <tr key={candidate.target_id}>
                      <td className="break-all">{candidateLabel(candidate)}</td>
                      <td>{candidate.engine}</td>
                      <td>{candidate.score}</td>
                      <td>{candidate.reasons.length ? candidate.reasons.join("; ") : <span className="console-secondary">Same account and region only</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="console-secondary">No active deployment target deploys into this account and region.</p>
          )}
        </details>

        {resolved ? (
          <p role="status" className="console-alert success tight">This finding is resolved. Open the ignore list on the Drift Inbox to review or remove an ignore.</p>
        ) : adoptPending ? (
          <p role="status" className="console-alert tight">
            An Adopt pull request is open for this resource. Merge it and let the repository&apos;s pipeline apply it. The next discovery run resolves this finding.
          </p>
        ) : (
          <>
            <ConsoleTabs
              id="unmanaged-decision"
              label="Decide this unmanaged resource"
              value={mode}
              onChange={value => { setMode(value); setError(null); }}
              tabs={[{ value: "adopt", label: "Adopt into IaC" }, { value: "ignore", label: "Ignore" }]}
            />
            <div id="unmanaged-decision-panel" role="tabpanel" aria-labelledby={`unmanaged-decision-${mode}`} className="console-stack">
              <FormErrorBanner message={error} onDismiss={() => setError(null)} />
              {mode === "adopt" ? (
                <form className="console-inline-form" onSubmit={event => void decide(event, "adopt")}>
                  <p className="console-secondary">
                    Adopt opens a pull request that adds a <code>resource</code> block and an <code>import</code> block for this
                    resource. AWS changes only when the repository&apos;s own pipeline applies the merged pull request.
                  </p>
                  {candidates.length === 0 ? (
                    <p role="status" className="console-alert warning tight">
                      No deployment target matches this account and region, so there is nowhere to adopt it. Onboard a target for this account first, or ignore the resource.
                    </p>
                  ) : (
                    <>
                      <div>
                        <label htmlFor={`${ids}-target`}>Deployment target</label>
                        <ConsoleSelect id={`${ids}-target`} value={targetId} onChange={event => setTargetId(event.target.value)} disabled={busy}>
                          <option value="" disabled>Choose a target</option>
                          {candidates.map(candidate => (
                            <option key={candidate.target_id} value={candidate.target_id ?? ""} disabled={!supported(candidate)}>
                              {candidateLabel(candidate)}{supported(candidate) ? "" : ` (${candidate.engine} is not supported)`}
                            </option>
                          ))}
                        </ConsoleSelect>
                        <p className="console-hint console-secondary text-xs mt-1">Only Terraform and OpenTofu targets can adopt a resource.</p>
                      </div>
                      <div>
                        <label htmlFor={`${ids}-address`}>Terraform address</label>
                        <input
                          id={`${ids}-address`}
                          value={address}
                          onChange={event => setAddress(event.target.value)}
                          disabled={busy}
                          spellCheck={false}
                          autoComplete="off"
                          aria-invalid={!addressValid || undefined}
                          aria-describedby={`${ids}-address-hint`}
                        />
                        <p id={`${ids}-address-hint`} className={addressValid ? "console-secondary text-xs mt-1" : "console-field-error mt-1"}>
                          {addressValid
                            ? "A root-module address that the target's state does not already use."
                            : "Use the form <resource type>.<name>, for example aws_s3_bucket.logs."}
                        </p>
                      </div>
                    </>
                  )}
                  <div className="console-actions">
                    <button
                      type="submit"
                      className="console-button console-primary"
                      disabled={busy || !targetId || !addressValid || !candidates.some(item => item.target_id === targetId && supported(item))}
                    >
                      {submitting === "adopt" && <Loader2 className="animate-spin" aria-hidden="true" />}
                      Adopt into IaC
                    </button>
                  </div>
                </form>
              ) : (
                <form className="console-inline-form" onSubmit={event => void decide(event, "ignore")}>
                  <p className="console-secondary">
                    Ignoring resolves this finding and keeps discovery from reporting the resource again until the ignore expires.
                  </p>
                  <div>
                    <label htmlFor={`${ids}-reason`}>Reason</label>
                    <textarea
                      id={`${ids}-reason`}
                      rows={3}
                      required
                      maxLength={2000}
                      value={reason}
                      onChange={event => setReason(event.target.value)}
                      disabled={busy}
                    />
                  </div>
                  <div>
                    <label htmlFor={`${ids}-expiry`}>Ignore until (optional)</label>
                    <input
                      id={`${ids}-expiry`}
                      type="date"
                      min={todayInputValue()}
                      value={expiry}
                      onChange={event => setExpiry(event.target.value)}
                      disabled={busy}
                      aria-invalid={!expiryValid || undefined}
                    />
                    <p className={expiryValid ? "console-secondary text-xs mt-1" : "console-field-error mt-1"}>
                      {expiryValid ? "Without a date the resource stays ignored until you remove the ignore." : "Choose a date in the future."}
                    </p>
                  </div>
                  <div className="console-actions">
                    <button type="submit" className="console-button console-primary" disabled={busy || !reason.trim() || !expiryValid}>
                      {submitting === "ignore" && <Loader2 className="animate-spin" aria-hidden="true" />}
                      Ignore resource
                    </button>
                  </div>
                </form>
              )}
            </div>
          </>
        )}

        {outcome && (outcome.summary || outcome.message || outcome.remediation?.pr_url) && (
          <div role="status" className="console-alert success tight">
            <div className="console-alert-body">
              <span>{outcome.summary || outcome.message}</span>
              {outcome.remediation?.pr_url && (
                <a className="text-console-accent underline" href={outcome.remediation.pr_url} target="_blank" rel="noreferrer">
                  Review PR #{outcome.remediation.pr_number}
                </a>
              )}
              {outcome.next_steps?.length ? <span>{outcome.next_steps.join(" ")}</span> : null}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
