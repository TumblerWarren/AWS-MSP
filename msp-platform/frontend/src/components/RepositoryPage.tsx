import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api } from "../api";
import type { OnboardingBinding, OnboardingTarget, PlatformConfig } from "../types";

const input = "mt-1 block w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100";
const primary = "rounded-md bg-emerald-500 px-3 py-2 text-sm font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50";

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="block text-xs text-zinc-300">{label}{children}</label>;
}

function ApprovalForm({ target, region, busy, onApprove, onCancel }: {
  target: OnboardingTarget; region?: string; busy: boolean;
  onApprove: (binding: OnboardingBinding) => Promise<void>; onCancel: () => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const value = (key: string) => String(data.get(key) ?? "").trim();
    void onApprove({
      environment: value("environment"), workspace: value("workspace"), region: value("region"),
      account_id: value("account_id"), state_locator: value("state_locator"), plan_role_arn: value("plan_role_arn"),
      variable_files: value("variable_files").split(/\r?\n/).map(path => path.trim()).filter(Boolean),
      runner: value("runner") as OnboardingBinding["runner"],
    });
  }
  return <form onSubmit={submit} className="space-y-4 border-t border-zinc-800 pt-4">
    <fieldset disabled={busy} className="grid gap-3 sm:grid-cols-2">
      <legend className="mb-3 text-sm font-semibold">Approve deployment target</legend>
      <Field label="Environment"><input name="environment" required className={input} /></Field>
      <Field label="Terraform workspace"><input name="workspace" required defaultValue={target.workspace} className={input} /></Field>
      <Field label="AWS account ID"><input name="account_id" required pattern="[0-9]{12}" inputMode="numeric" maxLength={12} className={input} /></Field>
      <Field label="AWS region"><input name="region" required defaultValue={target.region ?? region} className={input} /></Field>
      <Field label="S3 state location"><input name="state_locator" required placeholder="s3://bucket/key" className={input} /></Field>
      <Field label="Read-only plan role ARN"><input name="plan_role_arn" required className={input} /></Field>
      <Field label="Variable files relative to Terraform root (optional, one per line)"><textarea name="variable_files" rows={2} className={input} /></Field>
      <Field label="Plan runner"><select name="runner" required defaultValue="" className={input}>
        <option disabled value="">Select runner</option><option value="existing">Existing CI workflow</option><option value="central">MSP worker</option>
      </select></Field>
    </fieldset>
    <button disabled={busy} className={primary}>{busy ? "Saving…" : "Approve target"}</button>
    <button type="button" disabled={busy} onClick={onCancel} className="ml-3 text-sm text-zinc-300">Cancel</button>
  </form>;
}

export function RepositoryPage({ config }: { config: PlatformConfig | null }) {
  const [targets, setTargets] = useState<OnboardingTarget[]>([]);
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    let active = true;
    api.onboardingTargets().then(list => { if (active) setTargets(list); })
      .catch(err => { if (active) setError(String(err.message ?? err)); })
      .finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, []);

  async function run(action: () => Promise<string>) {
    if (busy) return;
    setBusy(true); setError(""); setMessage("");
    try {
      const result = await action();
      setMessage(result);
      setTargets(await api.onboardingTargets());
    } catch (err) {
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
  return <main className="mx-auto w-full max-w-4xl space-y-6 p-5 sm:p-8">
    <h1 className="text-xl font-semibold">Repository onboarding</h1>
    <form onSubmit={discover} className="flex flex-wrap items-end gap-3">
      <div className="min-w-48 grow"><Field label="GitHub repository"><input name="repo" required defaultValue={config?.github_repo}
        placeholder="owner/repository" className={input} /></Field></div>
      <Field label="Branch"><input name="branch" required placeholder="main" className={input} /></Field>
      <button className={primary} disabled={busy}>Discover targets</button>
    </form>
    {busy && <p role="status" className="text-sm text-zinc-300">Loading target information…</p>}
    {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
    {message && <p role="status" className="text-sm text-emerald-300">{message}</p>}
    <div className="flex items-center justify-between">
      <h2 className="text-base font-semibold">Deployment targets</h2>
      <button disabled={busy} onClick={() => void run(async () => "")} className="text-sm text-zinc-300 hover:text-white">Refresh</button>
    </div>
    {!targets.length && !busy && !error && <p className="text-sm text-zinc-400">Discover a repository to review its Terraform roots.</p>}
    {targets.map(target => <article key={target.id} className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/50 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="break-all font-semibold">{target.repo} <span className="text-zinc-400">/</span> {target.root_dir || "."}</h3>
        <span className="text-xs text-emerald-300">{target.status.replace(/_/g, " ")}</span>
      </div>
      <div className="break-all font-mono text-xs text-zinc-400">{target.branch} · {target.revision.slice(0, 12)}</div>
      {target.environment && <p className="text-sm">{[target.environment, target.workspace, target.account_id, target.region].filter(Boolean).join(" · ")}</p>}
      {target.verification_message && <p className="text-sm text-zinc-300">{target.verification_message}</p>}
      {target.verification_url?.startsWith("https://") && <a href={target.verification_url} target="_blank" rel="noreferrer"
        className="inline-block text-xs text-emerald-300 underline">View verification run</a>}
      {!!target.evidence?.length && <details className="text-xs text-zinc-300"><summary className="cursor-pointer">Discovery evidence</summary>
        <ul className="mt-2 list-disc space-y-1 pl-5">{target.evidence.map((item, i) => <li className="break-all" key={i}>{item}</li>)}</ul>
      </details>}
      {target.ai_note && <p className="text-sm text-zinc-300"><strong>AI review</strong> · {target.ai_note}</p>}
      {["approved", "verification_failed", "verifying"].includes(target.status) &&
        <div><button className={primary} disabled={busy} onClick={() => void run(async () => {
          const updated = target.status === "verifying" ? await api.refreshTarget(target.id) : await api.verifyTarget(target.id);
          return updated.verification_message || `Verification status: ${updated.status.replace(/_/g, " ")}.`;
        })}>{target.status === "verifying" ? "Check verification" : target.status === "verification_failed" ? "Retry verification" : "Verify target"}</button></div>}
      {target.status === "needs_input" && (editing === target.id
        ? <ApprovalForm target={target} region={config?.aws_region} busy={busy} onCancel={() => setEditing(null)}
            onApprove={binding => run(async () => {
              await api.approveTarget(target.id, binding, target.revision);
              setEditing(null);
              return `Approved ${binding.environment} for ${target.root_dir || "."}.`;
            })} />
        : <button disabled={busy} onClick={() => setEditing(target.id)} className="text-sm font-semibold text-emerald-300">Review target</button>)}
    </article>)}
  </main>;
}
