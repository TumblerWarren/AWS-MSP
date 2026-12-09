import { useId, useMemo, useState } from "react";
import { ShieldAlert } from "lucide-react";
import type { FindingDetail } from "../../types";
import { detectHighRiskForAttr } from "../../hooks/useDecisionPreview";
import { FormErrorBanner } from "../ConsoleUI";

export function LegacyFieldApproval({
  finding,
  paths,
  busyAction,
  rationale,
  onRationaleChange,
  submitError,
  onClearSubmitError,
  onSubmit,
}: {
  finding: FindingDetail;
  paths: string[];
  busyAction: string | null;
  rationale: string;
  onRationaleChange: (next: string) => void;
  submitError?: string | null;
  onClearSubmitError?: () => void;
  onSubmit: (
    rationale: string,
    adoptionPaths: string[],
    engineerPrompt: string,
    acknowledgedHighRisk?: string[],
  ) => void;
}) {
  const [fieldPrompt, setFieldPrompt] = useState("");
  const [fieldApproval, setFieldApproval] = useState({ fingerprint: "", paths: [] as string[] });
  const [highRiskAck, setHighRiskAck] = useState({ key: "", checked: false });
  const rationaleId = useId();

  const selectedFields = useMemo(
    () => (fieldApproval.fingerprint === finding.fingerprint ? fieldApproval.paths : []),
    [fieldApproval, finding.fingerprint],
  );
  const selectionKey = `${finding.fingerprint}:${[...selectedFields].sort().join(",")}`;
  const highRiskAcknowledged = highRiskAck.key === selectionKey && highRiskAck.checked;

  const highRiskReasons = useMemo(() => {
    const out: string[] = [];
    for (const path of selectedFields) {
      const ch = finding.changes.find(item => item.path === path);
      if (!ch) continue;
      out.push(...detectHighRiskForAttr(finding.address, finding.resource_type, ch.path, ch.before, ch.after, ch.added));
    }
    return [...new Set(out)];
  }, [selectedFields, finding.changes, finding.address, finding.resource_type]);

  const requiresHighRiskAck = highRiskReasons.length > 0;
  const highRiskBlocked = requiresHighRiskAck && (!highRiskAcknowledged || !rationale.trim());

  return (
    <section key={finding.fingerprint} className="space-y-3 rounded-console border border-console-border p-3">
      <h4 className="text-sm font-medium">Approve full live field values</h4>
      <fieldset className="space-y-1.5" disabled={busyAction !== null}>
        <legend className="mb-1 text-xs font-medium text-console-text">Adopt live values for this resource</legend>
        {paths.map(path => (
          <label key={path} className="flex items-start gap-2 rounded px-1 py-1 text-xs text-console-text">
            <input
              type="checkbox"
              checked={selectedFields.includes(path)}
              onChange={event => {
                onClearSubmitError?.();
                setFieldApproval({
                  fingerprint: finding.fingerprint,
                  paths: event.target.checked ? [...selectedFields, path] : selectedFields.filter(item => item !== path),
                });
              }}
              className="mt-0.5 accent-console-accent"
            />
            <span className="min-w-0">
              <code className="break-all">{path}</code>
              <span className="block text-console-secondary">Full live AWS value to adopt</span>
              <code className="block whitespace-pre-wrap break-all">
                {JSON.stringify(finding.changes.find(change => change.path === path)?.after, null, 2)}
              </code>
            </span>
          </label>
        ))}
      </fieldset>

      {requiresHighRiskAck && (
        <section className="console-high-risk-box space-y-2 text-xs">
          <div className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-1">
              <strong>High-risk change acknowledgement required</strong>
              <ul className="list-disc pl-4 space-y-0.5 text-console-text">
                {highRiskReasons.map(reason => (
                  <li key={reason} className="break-words">{reason}</li>
                ))}
              </ul>
            </div>
          </div>
          <label className="flex items-start gap-2 cursor-pointer text-console-text">
            <input
              type="checkbox"
              checked={highRiskAcknowledged}
              disabled={busyAction !== null}
              onChange={e => setHighRiskAck({ key: selectionKey, checked: e.target.checked })}
              className="mt-0.5 accent-console-accent"
            />
            <span>
              I acknowledge the high-risk change(s) above and approve updating IaC for{" "}
              <code className="break-all">{finding.address}</code>.
            </span>
          </label>
          <div className="space-y-1 text-console-text">
            <label htmlFor={rationaleId} className="block font-semibold">
              Audit rationale <span className="text-console-error">*</span>
            </label>
            <input
              id={rationaleId}
              required
              value={rationale}
              onChange={e => onRationaleChange(e.target.value)}
              placeholder="Explain why this high-risk change is intentionally approved."
              className="block w-full rounded border border-console-border bg-console-surface p-2"
            />
          </div>
        </section>
      )}

      <label className="block text-xs text-console-text">
        Instructions for the coding agent (optional)
        <textarea
          rows={3}
          maxLength={8000}
          placeholder="Describe how to implement the approved change."
          value={fieldPrompt}
          onChange={event => setFieldPrompt(event.target.value)}
          className="mt-1 block w-full rounded-md border border-console-border bg-console-inset px-2.5 py-2"
        />
      </label>

      {!requiresHighRiskAck && (
        <details className="text-xs text-console-secondary">
          <summary className="cursor-pointer">Add an audit note</summary>
          <label className="mt-2 block">
            Reason for adopting these fields
            <input
              value={rationale}
              onChange={e => onRationaleChange(e.target.value)}
              className="mt-1 block w-full rounded border border-console-border bg-console-inset p-2"
            />
          </label>
        </details>
      )}

      <FormErrorBanner message={submitError ?? null} onDismiss={onClearSubmitError} />

      <button
        type="button"
        disabled={busyAction !== null || !paths.some(path => selectedFields.includes(path)) || highRiskBlocked}
        onClick={() =>
          onSubmit(
            rationale,
            paths.filter(path => selectedFields.includes(path)),
            fieldPrompt.trim(),
            requiresHighRiskAck ? [finding.address] : undefined,
          )
        }
        className="rounded-md border border-console-accent bg-console-accent-bg px-3 py-2 text-xs font-medium text-console-accent hover:bg-console-accent-bg disabled:opacity-50"
      >
        Update IaC with selected fields
      </button>
    </section>
  );
}
