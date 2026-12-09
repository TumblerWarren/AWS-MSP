import { useId, useRef, useState } from "react";
import type { Remediation, RemediationPrStatus } from "../../types";
import { api, errorMessage } from "../../api";
import { FormErrorBanner } from "../ConsoleUI";

export function RevisionReview({
  rem,
  fingerprint,
  disabled,
  onSaved,
}: {
  rem: Remediation;
  fingerprint: string;
  disabled: boolean;
  onSaved: () => Promise<void>;
}) {
  const [review, setReview] = useState<RemediationPrStatus | null>(null);
  const [feedback, setFeedback] = useState("");
  const [working, setWorking] = useState(false);
  const [statusMessage, setStatusMessage] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const feedbackId = useId();
  const feedbackRef = useRef<HTMLTextAreaElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  async function inspect() {
    setWorking(true);
    setStatusMessage("");
    setErrorMsg(null);
    try {
      const current = await api.getRemediationPrStatus(rem.id);
      if (current.state === "open") {
        setReview(current);
        requestAnimationFrame(() => feedbackRef.current?.focus());
      } else {
        setReview(null);
        setStatusMessage("This pull request has closed.");
      }
    } catch (error) {
      setReview(null);
      setErrorMsg(errorMessage(error, "Could not inspect pull request."));
    } finally {
      setWorking(false);
    }
  }

  async function revise() {
    if (!review || !feedback.trim()) return;
    setWorking(true);
    setErrorMsg(null);
    setStatusMessage("");
    try {
      const result = await api.reviseRemediation(rem.id, {
        expected_fingerprint: fingerprint,
        expected_head_sha: review.head_sha,
        expected_base_sha: review.base_sha,
        feedback: feedback.trim(),
        decided_by: "engineer",
      });
      setReview(null);
      setFeedback("");
      setStatusMessage(result.message);
      await onSaved();
      requestAnimationFrame(() => triggerRef.current?.focus());
    } catch (error) {
      setErrorMsg(errorMessage(error, "Could not submit pull request revision."));
    } finally {
      setWorking(false);
    }
  }

  return (
    <div className="space-y-3 text-sm">
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled || working}
        onClick={() => void inspect()}
        className="text-console-accent underline disabled:opacity-50"
      >
        {working ? "Working…" : review ? "Refresh reviewed revision" : "Request AI changes"}
      </button>
      <FormErrorBanner message={errorMsg} onDismiss={() => setErrorMsg(null)} />
      {review && (
        <div className="space-y-2">
          <a
            href={rem.pr_url?.replace(/\/pull\/\d+\/?$/, `/compare/${review.base_sha}...${review.head_sha}`)}
            target="_blank"
            rel="noreferrer"
            className="text-console-accent underline"
          >
            Review diff at {review.head_sha.slice(0, 8)}
          </a>
          <div className="space-y-1">
            <label htmlFor={feedbackId} className="block text-xs text-console-text font-medium">
              What should the agent change in this PR?
            </label>
            <textarea
              id={feedbackId}
              ref={feedbackRef}
              rows={3}
              maxLength={8000}
              value={feedback}
              disabled={working}
              onChange={event => setFeedback(event.target.value)}
              className="block w-full rounded border border-console-border bg-console-inset p-2 text-sm"
            />
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={disabled || working || !feedback.trim()}
              onClick={() => void revise()}
              className="rounded bg-console-primary px-3 py-2 font-medium text-console-on-primary disabled:opacity-50"
            >
              Revise this PR
            </button>
            <button
              type="button"
              disabled={working}
              onClick={() => {
                setReview(null);
                setErrorMsg(null);
                requestAnimationFrame(() => triggerRef.current?.focus());
              }}
              className="console-button"
            >
              Cancel
            </button>
          </div>
        </div>
      )}
      {statusMessage && (
        <p role="status" className="text-xs text-console-text">
          {statusMessage}
        </p>
      )}
    </div>
  );
}
