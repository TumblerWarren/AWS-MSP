import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../../api";
import type { ChecklistRetry, ChecklistStatus, ChecklistStep, RepositoryChecklist } from "../../types";
import { CopyableCode, Status } from "../ConsoleUI";

const visual: Record<ChecklistStatus, { value: string; label: string }> = {
  done: { value: "pass", label: "Done" },
  warning: { value: "warn", label: "Done, with a warning" },
  in_progress: { value: "in_progress", label: "In progress" },
  pending: { value: "pending", label: "Waiting" },
  action_needed: { value: "warn", label: "Needs you" },
  failed: { value: "fail", label: "Failed" },
};

export function ChecklistStepView({ step, busy, onRetry }: {
  step: ChecklistStep; busy: boolean; onRetry: (retry: ChecklistRetry) => void;
}) {
  const state = visual[step.status];
  return <li className="border-b border-console-border pb-3 last:border-0">
    <div className="flex flex-wrap items-center gap-3">
      <h3>{step.title}</h3>
      <Status value={state.value} label={state.label} />
      {step.retry && <button type="button" className="console-button" disabled={busy}
        onClick={() => onRetry(step.retry as ChecklistRetry)}>{step.retry.label}</button>}
    </div>
    {step.automatic.length > 0 && <ul aria-label={`${step.title}: done by Ballast`} className="console-secondary text-sm">
      {step.automatic.map(line => <li key={line}>Ballast did: {line}</li>)}
    </ul>}
    {step.detail && <p className="text-sm">{step.detail}</p>}
    {step.items.length > 0 && <ul className="text-sm">
      {step.items.map(item => <li key={`${item.name}:${item.status ?? ""}`}>
        <code>{item.name}</code>{item.status && <> ({item.status.replaceAll("_", " ")})</>}
        {item.value && <> <CopyableCode value={item.value} label={`${item.name} value`} /></>}
        {item.existing && item.status === "conflict" && <p className="console-secondary break-all">Currently set to <code>{item.existing}</code>.</p>}
        {item.message && <p className="console-secondary">{item.message}</p>}
      </li>)}
    </ul>}
    {step.action && ["action_needed", "failed", "pending"].includes(step.status) && <p className="text-sm font-medium">Your action: {step.action}</p>}
  </li>;
}

/** One checklist for a repository. Each failed or blocked step carries its own retry. */
export function OnboardingChecklist({ repo, reloadKey, onChanged, onScan }: {
  repo: string; reloadKey?: unknown; onChanged?: () => void; onScan?: (targetId: string) => void;
}) {
  const [checklist, setChecklist] = useState<RepositoryChecklist | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setChecklist(await api.onboardingChecklist(repo));
      setError("");
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [repo]);

  useEffect(() => { void load(); }, [load, reloadKey]);

  async function retry(action: ChecklistRetry) {
    setBusy(true);
    setError("");
    try {
      if (action.id === "install_workflows" && action.target_id) await api.installWorkflows(action.target_id);
      else if (action.id === "set_variables") await api.setRepositoryVariables(repo);
      else if (action.id === "verify") await api.verifyAllTargets(repo);
      else if (action.id === "scan" && action.target_id) onScan?.(action.target_id);
      onChanged?.();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      await load();
      setBusy(false);
    }
  }

  return <section className="console-container" aria-label={`Onboarding checklist for ${repo}`}>
    <div className="console-container-header">
      <div><h2>Onboarding checklist: {repo}</h2>
        {checklist && <p>{checklist.complete ? "Onboarding is complete." : checklist.next_action ? `Next: ${checklist.next_action}` : "Ballast is working through the steps."}</p>}
      </div>
    </div>
    <div className="console-container-body">
      {error && <p role="alert">{error}</p>}
      {!checklist && !error && <p role="status">Checking the repository…</p>}
      {checklist && <ol className="space-y-4">
        {checklist.steps.map(step => <ChecklistStepView key={step.id} step={step} busy={busy} onRetry={action => void retry(action)} />)}
      </ol>}
    </div>
  </section>;
}
