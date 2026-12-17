import { useEffect, useRef, useState } from "react";
import { api, errorMessage } from "../api";
import type { FindingDetail, FindingSummary } from "../types";
import { findingAccounts, workspaceKey } from "../utils/findingsFilter";
import { CopyableCode, FormErrorBanner } from "./ConsoleUI";

export interface RestoreReviewState {
  anchor: string;
  rationale: string;
  fingerprints: Record<string, string>;
  targeted: boolean;
}

export function RestoreReview({
  detail,
  findings,
  reviewing,
  githubConfigured,
  busy,
  onChange,
  onCancel,
  onSubmitted,
}: {
  detail: FindingDetail;
  findings: FindingSummary[];
  reviewing: RestoreReviewState;
  githubConfigured: boolean;
  busy: boolean;
  onChange: (next: RestoreReviewState) => void;
  onCancel: () => void;
  onSubmitted: (targeted: boolean) => Promise<void>;
}) {
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    headingRef.current?.focus();
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape" && !submitting) {
        event.preventDefault();
        onCancel();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onCancel, submitting]);

  const workspaceFindings = findings.filter(
    finding =>
      workspaceKey(finding) === workspaceKey(detail) &&
      finding.status !== "resolved" &&
      // Restoring AWS would delete a live resource that only the code lacks, and an unmanaged resource is in no state.
      finding.drift_kind !== "state_ahead_of_code" &&
      finding.drift_kind !== "unmanaged_resource" &&
      finding.commit_sha === detail.commit_sha &&
      finding.state_serial === detail.state_serial,
  );
  const checkedFindings = workspaceFindings.filter(({ id }) => reviewing.fingerprints[id]);
  const selectedAccounts = findingAccounts(checkedFindings.length ? checkedFindings : [detail]);
  const staleSelections = Object.keys(reviewing.fingerprints).some(
    id => !checkedFindings.some(finding => finding.id === id && finding.fingerprint === reviewing.fingerprints[id]),
  );
  const plannedChanges = (detail.redacted_plan.resource_changes ?? []) as {
    address: string;
    change?: { actions?: string[] };
  }[];
  const unselectedChanges = plannedChanges.filter(
    ({ address, change }) =>
      change?.actions?.some(action => action !== "no-op" && action !== "read") &&
      !checkedFindings.some(finding => finding.address === address),
  );

  async function handleSubmit() {
    if (busy || submitting) return;
    setSubmitting(true);
    setFormError(null);
    try {
      await api.restoreWorkspace({
        rationale: reviewing.rationale,
        selections: checkedFindings.map(({ id }) => ({ finding_id: id, fingerprint: reviewing.fingerprints[id] })),
        targeted: reviewing.targeted,
      });
      await onSubmitted(reviewing.targeted);
    } catch (err) {
      setFormError(errorMessage(err, "Could not start the restore."));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section aria-labelledby="restore-review-title" className="console-restore-review console-container p-5 space-y-4">
      <h1 id="restore-review-title" ref={headingRef} tabIndex={-1}>
        Restore AWS
      </h1>
      <p className="text-xs text-console-secondary max-w-prose">
        Selecting Restore AWS is the approval. Ballast plans the restore, runs the deterministic policy gate, applies the plan and
        verifies it, with no further approval step. The gate still blocks plans that touch anything you did not select.
      </p>
      <dl className="console-metadata">
        <div>
          <dt>Repository</dt>
          <dd><CopyableCode value={detail.repo} label="repository" /></dd>
        </div>
        <div>
          <dt>Terraform root</dt>
          <dd><CopyableCode value={detail.root_dir || "."} label="Terraform root path" /></dd>
        </div>
        <div>
          <dt>{selectedAccounts.length > 1 ? "AWS accounts" : "AWS account"}</dt>
          <dd>
            {selectedAccounts.map(account => (
              <div key={account}><CopyableCode value={account} label="AWS account ID" /></div>
            ))}
          </dd>
        </div>
        <div>
          <dt>Region</dt>
          <dd><code>{[...new Set((checkedFindings.length ? checkedFindings : [detail]).map(item => item.region))].join(", ")}</code></dd>
        </div>
        <div>
          <dt>Reviewed revision</dt>
          <dd><CopyableCode value={detail.commit_sha} label="reviewed commit SHA" /></dd>
        </div>
        <div>
          <dt>State lineage</dt>
          <dd><CopyableCode value={detail.state_lineage} label="state lineage" /></dd>
        </div>
        <div>
          <dt>State serial</dt>
          <dd><code>{detail.state_serial ?? "Not recorded"}</code></dd>
        </div>
        <div>
          <dt>Selected resources</dt>
          <dd>{checkedFindings.length}</dd>
        </div>
      </dl>

      <label className="block space-y-2">
        <span className="font-semibold">Review rationale</span>
        <textarea
          rows={3}
          value={reviewing.rationale}
          onChange={event => onChange({ ...reviewing, rationale: event.target.value })}
          placeholder="Explain why the reviewed IaC configuration should be restored."
          className="w-full"
        />
      </label>

      <fieldset className="divide-y divide-console-border">
        <legend className="mb-2 text-xs text-console-text">Choose resources to restore</legend>
        {workspaceFindings.map(finding => (
          <label key={finding.id} className="flex items-start gap-2 py-2 text-xs text-console-text">
            <input
              type="checkbox"
              className="accent-console-accent"
              checked={Boolean(reviewing.fingerprints[finding.id])}
              disabled={busy || submitting}
              onChange={event => {
                const fingerprints = { ...reviewing.fingerprints };
                if (event.target.checked) fingerprints[finding.id] = finding.fingerprint;
                else delete fingerprints[finding.id];
                onChange({ ...reviewing, fingerprints });
              }}
            />
            <span className="min-w-0 break-all font-mono">{finding.address}</span>
          </label>
        ))}
      </fieldset>

      {unselectedChanges.length > 0 && (
        <div className="space-y-2 text-xs text-console-warning">
          <div>
            <p>The workspace plan would also change these unselected resources, so the gate would block a full restore:</p>
            <ul className="mt-1 list-disc space-y-1 pl-4">
              {unselectedChanges.map(({ address }) => (
                <li key={address} className="break-all font-mono">
                  {address}
                </li>
              ))}
            </ul>
          </div>
          <label className="flex items-center gap-2 text-xs text-console-text cursor-pointer">
            <input
              type="checkbox"
              className="accent-console-accent"
              checked={reviewing.targeted}
              disabled={busy || submitting}
              onChange={event => onChange({ ...reviewing, targeted: event.target.checked })}
            />
            <span>Restore only the selected resource(s) and leave other target drift untouched</span>
          </label>
        </div>
      )}

      {!detail.state_lineage && (
        <p className="text-xs text-console-warning">Sync a new scan to capture this workspace’s state identity.</p>
      )}
      {staleSelections && (
        <p role="alert" className="text-xs text-console-warning">
          The evidence changed. Reopen this review to see the latest findings.
        </p>
      )}

      <FormErrorBanner message={formError} onDismiss={() => setFormError(null)} />

      <div className="flex flex-wrap justify-end gap-2">
        <button
          type="button"
          onClick={onCancel}
          disabled={busy || submitting}
          className="rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text cursor-pointer"
        >
          Cancel
        </button>
        <button
          type="button"
          disabled={
            busy ||
            submitting ||
            !githubConfigured ||
            !detail.state_lineage ||
            checkedFindings.length === 0 ||
            (unselectedChanges.length > 0 && !reviewing.targeted) ||
            staleSelections
          }
          className="rounded-md bg-console-primary px-3 py-1.5 text-xs font-semibold text-console-on-primary disabled:opacity-50 cursor-pointer"
          onClick={() => void handleSubmit()}
        >
          {submitting
            ? "Starting restore…"
            : `Restore AWS${reviewing.targeted ? " (targeted)" : ""}: ${checkedFindings.length} resource${checkedFindings.length === 1 ? "" : "s"}`}
        </button>
      </div>
    </section>
  );
}

export default RestoreReview;
