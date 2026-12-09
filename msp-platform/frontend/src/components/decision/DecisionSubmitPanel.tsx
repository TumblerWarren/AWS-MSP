import type { ReactNode, RefObject } from "react";
import { CheckCircle2, Loader2, ShieldAlert } from "lucide-react";
import type { A2uiDecisionSurface, AttrChange } from "../../types";
import type { A2uiItemState, DecisionPreviewStats } from "../../hooks/useDecisionPreview";
import { FormErrorBanner } from "../ConsoleUI";

function fieldTitle(title: string, address: string, path?: string | null) {
  if (title !== address || !path) return title;
  const words = path.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function DecisionSubmitPanel({
  surface,
  resourceAddress,
  changes,
  itemsState,
  previewStats,
  fullFields,
  approvedFullFields,
  conflictingFullFields,
  pendingFullFields,
  fullFieldBlocked,
  requiresHighRiskAck,
  highRiskAcknowledged,
  highRiskMissingRationale,
  highRiskBlocked,
  rationaleText,
  engineerPrompt,
  companionsText,
  confirmFullRestore,
  isReviewed,
  confirmBoxRef,
  busyAction,
  submitError,
  globalRationaleNode,
  onToggleFullField,
  onToggleHighRiskAck,
  onChangeRationale,
  onChangeEngineerPrompt,
  onChangeCompanionsText,
  onChangeConfirmFullRestore,
  onClearSubmitError,
  onWorkspaceRestore,
  onPrimaryClick,
}: {
  surface: A2uiDecisionSurface;
  resourceAddress: string;
  changes: AttrChange[];
  itemsState: Record<string, A2uiItemState | undefined>;
  previewStats: DecisionPreviewStats;
  fullFields: string[];
  approvedFullFields: string[];
  conflictingFullFields: string[];
  pendingFullFields: string[];
  fullFieldBlocked: boolean;
  requiresHighRiskAck: boolean;
  highRiskAcknowledged: boolean;
  highRiskMissingRationale: boolean;
  highRiskBlocked: boolean;
  rationaleText: string;
  engineerPrompt: string;
  companionsText: string;
  confirmFullRestore: boolean;
  isReviewed: boolean;
  confirmBoxRef: RefObject<HTMLDivElement | null>;
  busyAction: string | null;
  submitError?: string | null;
  globalRationaleNode: ReactNode;
  onToggleFullField: (field: string, checked: boolean) => void;
  onToggleHighRiskAck: (checked: boolean) => void;
  onChangeRationale: (next: string) => void;
  onChangeEngineerPrompt: (next: string) => void;
  onChangeCompanionsText: (next: string) => void;
  onChangeConfirmFullRestore: (checked: boolean) => void;
  onClearSubmitError?: () => void;
  onWorkspaceRestore: () => void;
  onPrimaryClick: () => void;
}) {
  const {
    byKind,
    activeCount,
    splitAddrs,
    siblingRestoreConflicts,
    missingRequired,
    invalidJson,
    importPreview,
    createPreview,
    highRiskItems,
    highRiskAddresses,
  } = previewStats;

  if (!activeCount) return null;

  const blocked =
    busyAction !== null ||
    fullFieldBlocked ||
    highRiskBlocked ||
    activeCount === 0 ||
    missingRequired.length > 0 ||
    invalidJson.length > 0 ||
    (siblingRestoreConflicts.length > 0 && !confirmFullRestore);

  return (
    <div className="space-y-2.5 pt-1">
      {fullFields.length > 0 && (
        <fieldset disabled={busyAction !== null} className="space-y-3 rounded-console border border-console-border p-3">
          <legend className="px-1 text-sm font-medium">Approve full live field values</legend>
          <p className="text-xs text-console-secondary">
            IaC adopts the complete field value shown below. Other selected fields keep their chosen decisions.
          </p>
          {fullFields.map(field => (
            <label key={field} className="flex items-start gap-2 text-xs text-console-text">
              <input
                type="checkbox"
                className="mt-0.5 accent-console-accent"
                checked={approvedFullFields.includes(field)}
                disabled={conflictingFullFields.includes(field)}
                onChange={event => onToggleFullField(field, event.target.checked)}
              />
              <span className="min-w-0">
                <strong>
                  Adopt the full live value of <code>{field}</code>
                </strong>
                <code className="block whitespace-pre-wrap break-all">
                  {JSON.stringify(changes.find(change => change.path === field)?.after, null, 2)}
                </code>
                {conflictingFullFields.includes(field) && (
                  <span className="block text-console-warning">
                    Choose Update IaC for every decision in this field to approve its full value.
                  </span>
                )}
              </span>
            </label>
          ))}
          {pendingFullFields.length > 0 && (
            <p role="status" className="text-xs text-console-secondary">
              Approve the full field value to review these decisions.
            </p>
          )}
        </fieldset>
      )}

      {requiresHighRiskAck && (
        <section aria-labelledby="high-risk-ack-heading" className="console-high-risk-box space-y-2.5 text-xs">
          <div className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="min-w-0 space-y-1">
              <h4 id="high-risk-ack-heading" className="text-xs font-semibold">
                High-risk change acknowledgement required
              </h4>
              <p className="text-console-text">
                The policy gate blocks high-risk IaC changes unless you explicitly acknowledge the risk and provide an audit rationale:
              </p>
              <ul className="list-disc pl-4 space-y-1 text-console-text">
                {highRiskItems.flatMap(entry =>
                  entry.reasons.map(reason => (
                    <li key={`${entry.address}:${reason}`} className="break-words">
                      {reason}
                    </li>
                  )),
                )}
              </ul>
            </div>
          </div>
          <label className="flex items-start gap-2 cursor-pointer text-console-text">
            <input
              type="checkbox"
              checked={highRiskAcknowledged}
              disabled={busyAction !== null}
              onChange={e => onToggleHighRiskAck(e.target.checked)}
              className="mt-0.5 accent-console-accent"
            />
            <span>
              I have reviewed the high-risk change(s) above and explicitly approve updating IaC for{" "}
              <code className="break-all">{highRiskAddresses.join(", ")}</code>.
            </span>
          </label>
          <div className="space-y-1 text-console-text">
            <label htmlFor="high-risk-rationale" className="block font-semibold">
              Audit rationale <span className="text-console-error">*</span>
            </label>
            <input
              id="high-risk-rationale"
              type="text"
              required
              value={rationaleText}
              disabled={busyAction !== null}
              placeholder="Explain why this high-risk change is intentionally approved (e.g. incident or ticket reference)."
              onChange={e => onChangeRationale(e.target.value)}
              className="w-full rounded border border-console-border bg-console-surface px-2.5 py-1.5 text-xs text-console-text"
            />
            {highRiskMissingRationale && (
              <p role="status" className="text-xs text-console-error">
                Enter a non-empty rationale to acknowledge high-risk changes.
              </p>
            )}
          </div>
        </section>
      )}

      <FormErrorBanner message={submitError ?? null} onDismiss={onClearSubmitError} />

      <div className="decision-actions">
        {isReviewed && (
          <div ref={confirmBoxRef} tabIndex={-1} role="status" className="basis-full">
            <strong>Confirm these decisions</strong>
            <ul>
              {surface.compiledItems.flatMap(item => {
                const choice = item.options.find(o => o.option_id === itemsState[item.item_id]?.selectedOptionId);
                return choice && choice.execution_kind !== "no_action"
                  ? [
                      <li key={item.item_id}>
                        {fieldTitle(item.title, item.terraform_address || resourceAddress, item.attribute_path)}
                        <br />
                        {choice.label}
                      </li>,
                    ]
                  : [];
              })}
            </ul>
          </div>
        )}
        <button
          type="button"
          disabled={blocked}
          onClick={onPrimaryClick}
          className="console-primary inline-flex items-center gap-1.5 rounded-md bg-console-primary px-4 py-2 text-xs font-semibold text-console-on-primary hover:bg-console-accent disabled:opacity-50 cursor-pointer transition"
        >
          {busyAction === "reconcile" ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
          )}
          {busyAction === "reconcile"
            ? "Submitting..."
            : isReviewed
              ? "Confirm and submit"
              : `Review ${activeCount} decision${activeCount === 1 ? "" : "s"}`}
        </button>
      </div>

      {(importPreview.length > 0 || createPreview.length > 0) && (
        <p className="text-sm break-all">
          {importPreview.length > 0 && (
            <span>
              Import <code>{importPreview.join(", ")}</code>
            </span>
          )}
          {createPreview.length > 0 && (
            <span>
              {" "}Create <code>{createPreview.join(", ")}</code>
            </span>
          )}
        </p>
      )}

      <details className="decision-notes">
        <summary>Add instructions, rationale or companion addresses</summary>
        {!requiresHighRiskAck && globalRationaleNode}
        {byKind.terraform_pr > 0 && (
          <>
            <label className="block text-xs text-console-text">
              Instructions for the coding agent (optional)
              <textarea
                value={engineerPrompt}
                rows={3}
                maxLength={8000}
                disabled={busyAction !== null}
                placeholder="Describe how to implement the approved change."
                onChange={event => onChangeEngineerPrompt(event.target.value)}
                className="mt-1 block w-full rounded border border-console-border bg-console-inset p-2 text-sm"
              />
            </label>
            <label className="block text-xs text-console-text">
              Approved companion resource addresses (optional, one Terraform address per line)
              <textarea
                value={companionsText}
                rows={2}
                maxLength={2000}
                disabled={busyAction !== null}
                placeholder="e.g. aws_security_group_rule.companion"
                onChange={event => onChangeCompanionsText(event.target.value)}
                className="mt-1 block w-full rounded border border-console-border bg-console-inset p-2 font-mono text-xs"
              />
            </label>
          </>
        )}
      </details>

      {byKind.restore_aws > 0 && (
        <button
          type="button"
          disabled={busyAction !== null}
          onClick={onWorkspaceRestore}
          className="text-xs text-console-warning underline"
        >
          Review workspace restore
        </button>
      )}

      {splitAddrs.length > 0 && (
        <div className="rounded-md border border-console-warning bg-console-warning-bg px-3 py-2 text-xs text-console-warning">
          <strong>Split sequence active ({splitAddrs.join(", ")}):</strong> Step 1 opens the scoped IaC PR
          for kept/customized changes; Step 2 AWS restore stays held until PR merge + fresh scan so adopted
          attributes are preserved.
        </div>
      )}

      {siblingRestoreConflicts.length > 0 && (
        <div className="rounded-md border border-console-warning bg-console-warning-bg px-3 py-2.5 space-y-2 text-xs text-console-warning">
          <p>
            <strong>Full-resource restore notice:</strong> IaC restores whole resource instances. Reverting{" "}
            {siblingRestoreConflicts.map(c => `${c.addr} (also reverts: ${c.untouched.join(", ")})`).join("; ")}.
          </p>
          <label className="flex items-center gap-2 cursor-pointer text-console-text">
            <input
              type="checkbox"
              checked={confirmFullRestore}
              disabled={busyAction !== null}
              onChange={e => onChangeConfirmFullRestore(e.target.checked)}
              className="accent-console-accent"
            />
            <span>Confirm full-resource restore (I want all listed attributes reverted to IaC)</span>
          </label>
        </div>
      )}

      {missingRequired.length > 0 && (
        <div role="alert" className="rounded-md border border-console-error bg-console-error-bg px-3 py-2 text-xs text-console-error">
          Missing required input(s): {missingRequired.join(" · ")}
        </div>
      )}
      {invalidJson.length > 0 && (
        <div role="alert" className="rounded-md border border-console-error bg-console-error-bg px-3 py-2 text-xs text-console-error">
          Invalid JSON input: {invalidJson.join(" · ")}
        </div>
      )}
    </div>
  );
}
