import { ConsoleSelect } from "./ConsoleSelect";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, api } from "../api";
import { RefreshCw } from "lucide-react";
import { Breadcrumbs, EmptyState, PageHeader, Status } from "./ConsoleUI";
import type { OnboardingBinding, OnboardingTarget, PlatformConfig } from "../types";

const input = "mt-1 block w-full rounded-md border border-console-border bg-console-inset px-3 py-2 text-sm text-console-text";
const primary = "rounded-md bg-console-primary px-3 py-2 text-sm font-semibold text-console-on-primary hover:bg-console-accent disabled:opacity-50";

function Field({ label, error, children }: { label: string; error?: string; children: ReactNode }) {
  return (
    <label className="block text-xs text-console-text">
      {label}
      {children}
      {error && <span role="alert" className="mt-1 block text-xs text-console-error">{error}</span>}
    </label>
  );
}

function ApprovalForm({ target, region, busy, fieldErrors = {}, onApprove, onCancel }: {
  target: OnboardingTarget; region?: string; busy: boolean; fieldErrors?: Record<string, string>;
  onApprove: (binding: OnboardingBinding) => Promise<void>; onCancel: () => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const value = (key: string) => String(data.get(key) ?? "").trim();
    void onApprove({
      environment: value("environment"), workspace: value("workspace"), region: value("region"),
      account_id: value("account_id"), state_locator: value("state_locator"), plan_role_arn: value("plan_role_arn"),
      apply_role_arn: value("apply_role_arn") || undefined,
      terraform_version: value("terraform_version") || "1.10.5",
      workspace_key_prefix: value("workspace_key_prefix") || "env:",
      variable_files: value("variable_files").split(/\r?\n/).map(path => path.trim()).filter(Boolean),
      runner: value("runner") as OnboardingBinding["runner"],
    });
  }
  return <form onSubmit={submit} className="space-y-4 border-t border-console-border pt-4">
    {fieldErrors._form && <p role="alert" className="text-xs text-console-error">{fieldErrors._form}</p>}
    <fieldset disabled={busy} className="grid gap-3 sm:grid-cols-2">
      <legend className="mb-3 text-sm font-semibold">Approve deployment target</legend>
      <Field label="Environment" error={fieldErrors.environment}><input name="environment" required defaultValue={target.environment} aria-invalid={Boolean(fieldErrors.environment)} className={input} /></Field>
      <Field label="Terraform workspace" error={fieldErrors.workspace}><input name="workspace" required defaultValue={target.workspace || "default"} aria-invalid={Boolean(fieldErrors.workspace)} className={input} /></Field>
      <Field label="AWS account ID" error={fieldErrors.account_id}><input name="account_id" defaultValue={target.account_id} required pattern="[0-9]{12}" inputMode="numeric" maxLength={12} aria-invalid={Boolean(fieldErrors.account_id)} className={input} /></Field>
      <Field label="AWS region" error={fieldErrors.region}><input name="region" required defaultValue={target.region ?? region} aria-invalid={Boolean(fieldErrors.region)} className={input} /></Field>
      <Field label="S3 state location" error={fieldErrors.state_locator}><input name="state_locator" defaultValue={target.state_locator} required placeholder="s3://bucket/key" aria-invalid={Boolean(fieldErrors.state_locator)} className={input} /></Field>
      <Field label="Read-only plan role ARN" error={fieldErrors.plan_role_arn}><input name="plan_role_arn" defaultValue={target.plan_role_arn} required aria-invalid={Boolean(fieldErrors.plan_role_arn)} className={input} /></Field>
      <Field label="Restore apply role ARN (optional, required for central Restore AWS)" error={fieldErrors.apply_role_arn}><input name="apply_role_arn" defaultValue={target.apply_role_arn} placeholder="arn:aws:iam::123456789012:role/..." aria-invalid={Boolean(fieldErrors.apply_role_arn)} className={input} /></Field>
      <Field label="Terraform version" error={fieldErrors.terraform_version}><input name="terraform_version" defaultValue={target.terraform_version || "1.10.5"} required pattern="[0-9]+\.[0-9]+\.[0-9]+" aria-invalid={Boolean(fieldErrors.terraform_version)} className={input} /></Field>
      <Field label="Workspace key prefix (backend workspace_key_prefix; default env:)" error={fieldErrors.workspace_key_prefix}><input name="workspace_key_prefix" defaultValue={target.workspace_key_prefix || "env:"} pattern="[A-Za-z0-9_./:\-]+" aria-invalid={Boolean(fieldErrors.workspace_key_prefix)} className={input} /></Field>
      <Field label="Variable files relative to Terraform root (optional, one per line)" error={fieldErrors.variable_files}><textarea name="variable_files" defaultValue={target.variable_files?.join("\n")} rows={2} aria-invalid={Boolean(fieldErrors.variable_files)} className={input} /></Field>
      <Field label="Plan runner" error={fieldErrors.runner}><ConsoleSelect name="runner" required defaultValue={target.runner || ""} aria-invalid={Boolean(fieldErrors.runner)} className={input}>
        <option disabled value="">Select runner</option><option value="existing">Existing CI workflow</option><option value="central">MSP worker</option>
      </ConsoleSelect></Field>
    </fieldset>
    <button disabled={busy} className={primary}>{busy ? "Saving…" : "Approve target"}</button>
    <button type="button" disabled={busy} onClick={onCancel} className="ml-3 text-sm text-console-text">Cancel</button>
  </form>;
}

export interface OnboardingFiltersProps {
  config: PlatformConfig | null;
  onScanTarget?: (targetId: string) => void;
  scanBusy?: boolean;
}

const ONBOARDING_STEPS = [
  { key: "discover", label: "1. Discover repository", hint: "Scan Terraform roots on GitHub" },
  { key: "approve", label: "2. Approve binding", hint: "Bind AWS account, region, state & IAM roles" },
  { key: "verify", label: "3. Verify access", hint: "Automated read-only plan check" },
  { key: "ready", label: "4. Continuous scanning", hint: "Drift scan, PR gate & restore enabled" },
] as const;

export function RepositoryPage({ config, onScanTarget, scanBusy }: OnboardingFiltersProps) {
  const [targets, setTargets] = useState<OnboardingTarget[]>([]);
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState("");

  useEffect(() => {
    let active = true;
    api.onboardingTargets().then(list => { if (active) setTargets(list); })
      .catch(err => { if (active) setError(String(err.message ?? err)); })
      .finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, []);

  // Auto-poll verifying targets every 5 seconds until verified or failed
  const verifyingKey = targets
    .filter(item => item.status === "verifying")
    .map(item => item.id)
    .sort()
    .join(",");

  useEffect(() => {
    if (!verifyingKey) return;
    let cancelled = false;
    const poll = async () => {
      const ids = verifyingKey.split(",").filter(Boolean);
      const refreshed = await Promise.allSettled(ids.map(id => api.refreshTarget(id)));
      if (cancelled) return;
      const updates = new Map<string, OnboardingTarget>();
      for (const res of refreshed) {
        if (res.status === "fulfilled") {
          updates.set(res.value.id, res.value);
        }
      }
      if (updates.size > 0) {
        setTargets(prev => prev.map(item => updates.get(item.id) ?? item));
      }
    };
    const timer = window.setInterval(() => { void poll(); }, 5000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [verifyingKey]);

  async function run(action: () => Promise<string>) {
    if (busy) return;
    setBusy(true); setError(""); setFieldErrors({}); setMessage("");
    try {
      const result = await action();
      setMessage(result);
      setTargets(await api.onboardingTargets());
    } catch (err) {
      if (err instanceof ApiError) {
        setFieldErrors(err.fieldErrors);
      }
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }
  function discover(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    void run(async () => {
      const candidates = await api.discoverRepository(String(data.get("repo")).trim(), String(data.get("branch")).trim());
      setEditing(null);
      return candidates.length ? `Discovered ${candidates.length} Terraform root candidate(s).` : "No Terraform root candidates found at this revision.";
    });
  }
  const target = targets.find(item => item.id === editing);
  const hasVerified = targets.some(item => item.status === "verified");
  const hasVerifying = targets.some(item => item.status === "verifying");
  const hasApprovedOrDraft = targets.some(item => ["needs_input", "approved"].includes(item.status));
  const activeStepIdx = target
    ? target.status === "verified" ? 3 : target.status === "verifying" ? 2 : 1
    : hasVerified ? 3 : hasVerifying ? 2 : hasApprovedOrDraft ? 1 : 0;

  return <main className="console-page repository-console console-fade-in">
    <Breadcrumbs current={target ? "Review deployment target" : "Repositories"} />
    <PageHeader title={target ? "Review deployment target" : "Repository onboarding"}
      description={target ? "Review the account, Terraform state and runner binding for this target." : "Connect any AWS Terraform GitHub repository, verify read-only access, and run continuous drift detection."}
      actions={<button className="console-button" disabled={busy} onClick={() => void run(async () => "")}><RefreshCw />Refresh</button>} />
    <ol className="console-onboarding-steps" aria-label="Onboarding stages">
      {ONBOARDING_STEPS.map((step, idx) => {
        const state = idx < activeStepIdx ? "done" : idx === activeStepIdx ? "active" : "pending";
        return (
          <li key={step.key} className={`console-step-item is-${state}`}>
            <span className="console-step-title">{step.label}</span>
            <span className="console-step-hint">{step.hint}</span>
          </li>
        );
      })}
    </ol>
    {error && <p role="alert" className="console-alert error">{error}</p>}
    {message && <p role="status" className="console-alert success">{message}</p>}
    {target ? <div className="console-stack console-form-width">
      <section className="console-container"><div className="console-container-header"><h2>Discovered target</h2><Status value={target.status} /></div><dl className="console-metadata console-container-body">
        <div><dt>Repository</dt><dd>{target.repo}</dd></div><div><dt>Terraform root</dt><dd><code>{target.root_dir || "."}</code></dd></div>
        <div><dt>Branch</dt><dd>{target.branch}</dd></div><div><dt>Revision</dt><dd><code>{target.revision}</code></dd></div>
      </dl></section>
      {target.status === "needs_input" ? <section className="console-container console-container-body"><h2>Environment binding</h2><ApprovalForm key={target.id} target={target} region={config?.aws_region} busy={busy} fieldErrors={fieldErrors} onCancel={() => { setEditing(null); setFieldErrors({}); }} onApprove={binding => run(async () => { await api.approveTarget(target.id, binding, target.revision); setEditing(null); return `Approved ${binding.environment} for ${target.root_dir || "."}. Click Verify target to validate read-only AWS access.`; })} /></section> : <section className="console-container"><div className="console-container-header"><h2>Environment binding</h2></div><dl className="console-metadata console-container-body">{[["Environment",target.environment],["Workspace",target.workspace],["AWS account",target.account_id],["Region",target.region],["S3 state location",target.state_locator],["Read-only plan role",target.plan_role_arn],["Restore apply role",target.apply_role_arn],["Terraform version",target.terraform_version || "1.10.5"],["Plan runner",target.runner],["Variable files",target.variable_files?.join(", ")]].map(([label,value]) => <div key={label}><dt>{label}</dt><dd><code>{value || "Not configured"}</code></dd></div>)}</dl></section>}
      <section className="console-container"><div className="console-container-header"><h2>Discovery and verification evidence</h2></div><div className="console-container-body space-y-3">
        {target.verification_message && <p>{target.verification_message}</p>}{target.ai_note && <p><strong>AI review</strong> · {target.ai_note}</p>}
        {!!target.evidence?.length && <ul className="list-disc space-y-2 pl-5">{target.evidence.map((item,index) => <li className="break-words" key={index}>{item}</li>)}</ul>}
        {target.verification_url?.startsWith("https://") && <a href={target.verification_url} target="_blank" rel="noreferrer">View verification run</a>}
      </div></section>
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="console-button" onClick={() => setEditing(null)}>Back to repositories</button>
        {target.status === "verified" && onScanTarget && (
          <button type="button" className="console-button console-primary" disabled={scanBusy} onClick={() => onScanTarget(target.id)}>Run drift scan</button>
        )}
      </div>
    </div> : <div className="console-stack">
      <section className="console-container"><div className="console-container-header"><h2>Discover repository</h2></div><form onSubmit={discover} className="console-container-body"><fieldset disabled={busy} className="console-form-grid">
        <Field label="GitHub repository"><input name="repo" required defaultValue={config?.github_repo} placeholder="owner/repository" className={input} /></Field>
        <Field label="Branch"><input name="branch" required defaultValue="main" placeholder="main" className={input} /></Field>
      </fieldset><div className="console-form-actions"><button className="console-button console-primary" disabled={busy}>{busy ? "Loading…" : "Discover targets"}</button></div></form></section>
      <section className="console-container"><div className="console-container-header"><div><h2>Deployment targets <span className="console-secondary">({targets.length})</span></h2><p>Only approved and verified targets participate in drift scans. Verifying targets update automatically.</p></div></div>
      {!targets.length ? <EmptyState loading={busy} title={busy ? "Loading targets…" : "No deployment targets"} description="Discover a repository to review its Terraform roots." /> : <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Deployment targets"><table className="console-table"><thead><tr>{["Terraform root", "Environment / Workspace", "Account / Region", "Status", "Actions"].map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead><tbody>{targets.map(item => <tr key={item.id}>
        <td><button className="console-resource-link" onClick={() => setEditing(item.id)}><code>{item.root_dir || "."}</code></button><span className="console-table-secondary">{item.repo} · {item.branch}</span></td><td>{item.environment || "Not configured"}<code className="console-table-secondary">{item.workspace || "—"}</code></td><td><code>{item.account_id || "—"}</code><span className="console-table-secondary">{item.region || "—"}</span></td><td><Status value={item.status} /></td>
        <td><div className="console-actions"><button disabled={busy} className="console-button" onClick={() => { setFieldErrors({}); setEditing(item.id); }}>{item.status === "needs_input" ? "Review target" : "View binding"}</button>{["approved", "verification_failed", "verifying"].includes(item.status) && <button className="console-button" disabled={busy} onClick={() => void run(async () => { const updated = item.status === "verifying" ? await api.refreshTarget(item.id) : await api.verifyTarget(item.id); return updated.verification_message || `Verification status: ${updated.status.replaceAll("_", " ")}.`; })}>{item.status === "verifying" ? "Check verification" : item.status === "verification_failed" ? "Retry verification" : "Verify target"}</button>}{item.status === "verified" && onScanTarget && <button className="console-button console-primary" disabled={busy || scanBusy} onClick={() => onScanTarget(item.id)}>Scan now</button>}</div></td>
      </tr>)}</tbody></table></div>}</section></div>}
  </main>;
}
