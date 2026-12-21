import { useEffect, useState, type FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import { ApiError, api, errorMessage } from "../api";
import type { OnboardingBinding, OnboardingPrerequisites, OnboardingTarget, PlatformConfig } from "../types";
import { Breadcrumbs, FormErrorBanner, PageHeader } from "./ConsoleUI";
import { BindingForm, Field, GenericBindingForm } from "./onboarding/BindingForm";
import { OnboardingChecklist } from "./onboarding/OnboardingChecklist";
import { OnboardingSteps, Prerequisites } from "./onboarding/OnboardingPanels";
import { BindingSummary, DiscoveryEvidence, TargetActions, TargetDetails, TargetsTable, VerificationResult } from "./onboarding/TargetReview";
import { StateHistoryPanel, StateNotices } from "./onboarding/StateHistory";
import { editableStatuses, isHclTarget } from "./onboarding/targets";

export interface OnboardingFiltersProps {
  config: PlatformConfig | null;
  onScanTarget?: (targetId: string) => void;
  scanBusy?: boolean;
}

function stage(status?: string) {
  if (status === "verified") return 3;
  if (status && ["approved", "verifying", "verification_failed"].includes(status)) return 2;
  if (status && !["archived", "superseded"].includes(status)) return 1;
  return 0;
}

export function RepositoryPage({ config, onScanTarget, scanBusy }: OnboardingFiltersProps) {
  const [targets, setTargets] = useState<OnboardingTarget[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [showArchived, setShowArchived] = useState(false);
  const [busy, setBusy] = useState(true);
  const [prerequisites, setPrerequisites] = useState<OnboardingPrerequisites | null>(null);
  const [prerequisiteError, setPrerequisiteError] = useState("");
  const [error, setError] = useState("");
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState("");
  const [needsRebind, setNeedsRebind] = useState(false);
  const [draft, setDraft] = useState<OnboardingBinding>();
  const [checklistRepos, setChecklistRepos] = useState<string[]>([]);

  useEffect(() => {
    let active = true;
    void api.onboardingTargets().then(items => {
      if (active) setTargets(items);
      return api.checkTargetRevisions();
    }).then(items => { if (active) setTargets(items); })
      .catch(err => { if (active) setError(errorMessage(err)); })
      .finally(() => { if (active) setBusy(false); });
    void api.onboardingPrerequisites().then(value => { if (active) setPrerequisites(value); })
      .catch(err => { if (active) setPrerequisiteError(errorMessage(err)); });
    return () => { active = false; };
  }, []);

  const verifyingKey = JSON.stringify([...new Set(targets.filter(item => item.status === "verifying").map(item => item.repo))].sort());
  useEffect(() => {
    const repositories = JSON.parse(verifyingKey) as string[];
    if (!repositories.length) return;
    let stopped = false;
    let timer: number;
    let delay = 5000;
    async function poll() {
      const refreshed = await Promise.allSettled(repositories.map(async repo => {
        const response = await fetch("/api/onboarding/targets/refresh-repository", {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ repo }),
        });
        if (!response.ok) throw new Error("Verification status is temporarily unavailable.");
        return await response.json() as OnboardingTarget[];
      }));
      if (stopped) return;
      const updates = new Map(refreshed.flatMap(result => result.status === "fulfilled" ? result.value.map(item => [item.id, item] as const) : []));
      setTargets(items => items.map(item => item.status === "verifying" ? updates.get(item.id) ?? item : item));
      delay = Math.min(delay * 2, 30000);
      timer = window.setTimeout(() => void poll(), delay);
    }
    timer = window.setTimeout(() => void poll(), 5000);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [verifyingKey]);

  async function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    setMessage("");
    setFieldErrors({});
    try {
      await action();
    } catch (err) {
      const apiError = err instanceof ApiError ? err : undefined;
      if (apiError?.code === "branch_revision_changed") setNeedsRebind(true);
      setFieldErrors(apiError?.fieldErrors ?? {});
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function select(id: string | null) {
    setSelected(id);
    setEditing(false);
    setNeedsRebind(false);
    setDraft(undefined);
    setFieldErrors({});
    setError("");
    setMessage("");
  }

  function discover(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    void run(async () => {
      const items = await api.discoverRepository(String(data.get("repo")).trim(), String(data.get("branch")).trim());
      setTargets(await api.onboardingTargets());
      setMessage(items.length ? `${items.length} deployment units ready for review.` : "No new deployment units found at this revision.");
    });
  }

  function rediscover(target: OnboardingTarget) {
    void run(async () => {
      const candidates = await api.discoverRepository(target.repo, target.branch);
      const match = candidates.find(item =>
        item.engine === target.engine && item.root_dir === target.root_dir && item.unit_name === target.unit_name);
      setTargets(await api.onboardingTargets());
      select(match?.id ?? null);
      setMessage("Repository discovery updated.");
    });
  }

  async function refresh() {
    const results = await Promise.allSettled([api.checkTargetRevisions(), api.onboardingPrerequisites()] as const);
    const [items, checks] = results;
    if (checks.status === "fulfilled") {
      setPrerequisites(checks.value);
      setPrerequisiteError("");
    } else setPrerequisiteError(errorMessage(checks.reason));
    if (items.status === "rejected") throw items.reason;
    setTargets(items.value);
  }

  function verify(target: OnboardingTarget) {
    void run(async () => {
      const updated = await (target.status === "verifying" ? api.refreshTarget(target.id) : api.verifyTarget(target.id));
      setTargets(items => items.map(item => item.id === updated.id ? updated : item));
      select(updated.id);
    });
  }

  function verifyAll(repo: string) {
    void run(async () => {
      const results = await api.verifyAllTargets(repo);
      const updates = new Map(results.map(item => [item.id, item]));
      setTargets(items => items.map(item => updates.get(item.id) ?? item));
    });
  }

  function repin(target: OnboardingTarget) {
    void run(async () => {
      const updated = await api.repinTarget(target.id);
      setTargets(items => items.map(item => item.id === updated.id ? updated : item));
      select(updated.id);
    });
  }

  function rebind(target: OnboardingTarget, values?: OnboardingBinding) {
    void run(async () => {
      const candidate = await api.rebindTarget(target.id);
      setTargets(await api.onboardingTargets());
      select(candidate.id);
      setDraft(values);
      setMessage("Review the configuration at the current revision and approve it to continue.");
    });
  }

  function save(target: OnboardingTarget, binding: OnboardingBinding) {
    void run(async () => {
      const updated = await (editing
        ? api.editTargetBinding(target.id, binding, target.revision)
        : api.approveTarget(target.id, binding, target.revision));
      setTargets(await api.onboardingTargets());
      select(updated.id);
      setMessage("Binding approved. Verify read-only AWS access with the Ballast worker.");
    });
  }

  function toggleArchive(target: OnboardingTarget) {
    void run(async () => {
      const archived = target.status !== "archived";
      const updated = await (archived ? api.archiveTarget(target.id) : api.restoreTarget(target.id));
      setTargets(items => items.map(item => item.id === updated.id ? updated : item));
      select(archived ? null : updated.id);
      setMessage(archived ? "Deployment target archived." : "Deployment target restored.");
    });
  }

  const reloadTargets = () => { void api.onboardingTargets().then(setTargets).catch(err => setError(errorMessage(err))); };
  const checklistKey = (repo: string) => targets.filter(item => item.repo === repo).map(item => `${item.id}:${item.status}`).join();
  const target = targets.find(item => item.id === selected);
  const visible = targets.filter(item => item.status !== "archived" || showArchived);
  const currentStage = target ? stage(target.status) : Math.max(0, ...visible.map(item => stage(item.status)));
  const showBinding = target && target.engine_supported !== false
    && (target.status === "needs_input" || (editing && editableStatuses.includes(target.status)));
  const formError = fieldErrors._form || error;

  return <main className="console-page repository-console console-fade-in">
    <Breadcrumbs current={target ? "Review deployment target" : "Repositories"} />
    <PageHeader title={target ? "Review deployment target" : "Repository onboarding"}
      description={target ? `${target.repo} · ${target.branch}` : "Discover infrastructure in GitHub, verify read-only AWS access, and set up drift scanning."}
      actions={<button className="console-button" disabled={busy} onClick={() => void run(refresh)}><RefreshCw aria-hidden="true" />Refresh</button>} />
    <div className="console-stack">
      {!target && <Prerequisites data={prerequisites} error={prerequisiteError} />}
      <OnboardingSteps current={currentStage} />
      <FormErrorBanner message={formError || null} />
      {message && <p role="status" className="console-alert success">{message}</p>}
      {target ? <>
        <div className="console-actions"><button className="console-button" onClick={() => select(null)}>Back to repositories</button></div>
        {target.status === "verified" && <p>Continuous scanning compares deployed AWS resources with the approved infrastructure configuration and sends detected changes to the Drift Inbox.</p>}
        {!["archived", "superseded"].includes(target.status) && <OnboardingChecklist repo={target.repo}
          reloadKey={checklistKey(target.repo)} onChanged={reloadTargets} onScan={onScanTarget} />}
        {!showBinding && <TargetActions target={target} busy={busy} scanBusy={scanBusy}
          onVerify={() => verify(target)} onEdit={() => setEditing(true)} onRepin={() => repin(target)}
          onArchive={() => toggleArchive(target)} onRestore={() => toggleArchive(target)}
          onRebind={() => rebind(target)} onScan={onScanTarget && (() => onScanTarget(target.id))} />}
        <VerificationResult target={target} />
        {(["discovered_blocked", "detected_unsupported"].includes(target.status)
          || (target.status === "needs_input" && !target.compatibility)) && <div className="console-actions">
          <button className="console-button" disabled={busy} onClick={() => rediscover(target)}>Re-discover branch</button>
        </div>}
        {!["needs_input", "discovered_blocked", "detected_unsupported"].includes(target.status) && <StateHistoryPanel key={target.id} targetId={target.id} />}
        <TargetDetails target={target} />
        {showBinding ? (isHclTarget(target) ? <BindingForm key={target.id} target={target} region={config?.aws_region} busy={busy} errors={fieldErrors} draft={draft}
          editing={editing} canRebind={needsRebind} onSave={binding => save(target, binding)} onRebind={binding => rebind(target, binding)}
          onCancel={() => select(editing ? target.id : null)} /> : <GenericBindingForm key={target.id} target={target} busy={busy} errors={fieldErrors} draft={draft}
          canRebind={needsRebind} onSave={binding => save(target, binding)} onRebind={binding => rebind(target, binding)}
          onCancel={() => select(editing ? target.id : null)} />) : <BindingSummary target={target} />}
        {showBinding && !editing && <div className="console-actions">
          <button className="console-button" disabled={busy} onClick={() => toggleArchive(target)}>Archive</button>
        </div>}
        <DiscoveryEvidence target={target} />
      </> : <>
        <section className="console-container">
          <div className="console-container-header"><h2>Discover repository</h2></div>
          <form onSubmit={discover} className="console-container-body">
            <fieldset disabled={busy || prerequisites?.checks.some(check => check.id === "auth_enabled" && check.status === "fail")} className="console-form-grid">
              <Field name="repo" label="GitHub repository" error={fieldErrors.repo}>
                {props => <input {...props} required defaultValue={config?.github_repo} placeholder="owner/repository" />}
              </Field>
              <Field name="branch" label="Branch" error={fieldErrors.branch}>
                {props => <input {...props} required defaultValue="main" />}
              </Field>
              <div><button className="console-button console-primary">Discover deployment units</button></div>
            </fieldset>
          </form>
        </section>
        <section className="console-container">
          <div className="console-container-header">
            <div><h2>Deployment targets ({visible.length})</h2><p>Verified deployment targets are eligible for drift scans.</p></div>
            {[...new Set(targets.filter(target => ["approved", "verification_failed"].includes(target.status)).map(target => target.repo))].map(repo =>
              <button key={repo} className="console-button console-primary" disabled={busy} onClick={() => verifyAll(repo)}>Verify all ({repo})</button>)}
            <label className="flex items-center gap-2"><input type="checkbox" checked={showArchived} onChange={event => setShowArchived(event.target.checked)} />Show archived</label>
          </div>
          <TargetsTable targets={visible} loading={busy} onSelect={select} onVerify={verify} onScan={onScanTarget} scanBusy={scanBusy} />
        </section>
        <StateNotices targets={targets} onReview={select} />
        {[...new Set(visible.filter(item => !["needs_input", "discovered_blocked", "detected_unsupported", "archived"].includes(item.status)).map(item => item.repo))].map(repo =>
          checklistRepos.includes(repo)
            ? <OnboardingChecklist key={repo} repo={repo} reloadKey={checklistKey(repo)} onChanged={reloadTargets} onScan={onScanTarget} />
            : <div key={repo} className="console-actions">
              <button className="console-button" onClick={() => setChecklistRepos(items => [...items, repo])}>Show onboarding checklist ({repo})</button>
            </div>)}
      </>}
    </div>
  </main>;
}
