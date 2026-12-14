import { useState } from "react";
import { api } from "../../api";
import { Check, Circle, CircleDot, GitBranch } from "lucide-react";
import type { CompatibilityReport, OnboardingPrerequisites, OnboardingTarget } from "../../types";
import { CopyButton, CopyableCode, Status } from "../ConsoleUI";

const steps = [
  ["Discover", "Find deployment units"],
  ["Approve", "Review the AWS binding"],
  ["Verify", "Check access with the Ballast worker"],
  ["Scan", "Detect drift in AWS"],
];

const statusLabels: Record<string, string> = {
  discovered_blocked: "Blocked", detected_unsupported: "Engine not yet enabled", needs_input: "Needs binding",
};

export function TargetStatus({ target }: { target: OnboardingTarget }) {
  return <Status value={target.status} label={statusLabels[target.status]} />;
}

export function BranchMoved({ target }: { target: OnboardingTarget }) {
  if (!target.branch_moved) return null;
  return <span className="console-status warning"><GitBranch size={16} aria-hidden="true" />Branch moved</span>;
}

export function OnboardingSteps({ current }: { current: number }) {
  return <ol className="console-onboarding-steps" aria-label="Onboarding stages">
    {steps.map(([label, hint], index) => {
      const done = index < current;
      const active = index === current;
      const Icon = done ? Check : active ? CircleDot : Circle;
      return <li key={label} className={`console-step-item is-${done ? "done" : active ? "active" : "pending"}`} aria-current={active ? "step" : undefined}>
        <span className="console-step-title flex items-center gap-2">
          <Icon size={16} aria-hidden="true" />
          {label}{done && <span className="sr-only"> complete</span>}
        </span>
        <span className="console-step-hint">{hint}</span>
      </li>;
    })}
  </ol>;
}

function WorkflowInstall({ targetId, installUrl }: { targetId: string; installUrl?: string }) {
  const [busy, setBusy] = useState(false);
  const [url, setUrl] = useState("");
  const prUrl = url || installUrl;
  const [error, setError] = useState("");
  async function install() {
    setBusy(true);
    setError("");
    try {
      const result = await api.installWorkflows(targetId);
      setUrl(result.workflow_install_url || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open installation PR.");
    } finally {
      setBusy(false);
    }
  }
  return <div>
    <button type="button" className="console-btn" disabled={busy} onClick={() => void install()}>{busy ? "Opening PR?" : "Install or update workflows"}</button>
    {prUrl && <a href={prUrl} target="_blank" rel="noreferrer">Review workflow PR</a>}
    {error && <p role="alert">{error}</p>}
  </div>;
}

export function Prerequisites({ data, error }: { data: OnboardingPrerequisites | null; error: string }) {
  return <section className="console-container">
    <div className="console-container-header"><h2>Onboarding prerequisites</h2></div>
    <div className="console-container-body">
      {error ? <p role="alert">{error}</p> : !data ? <p role="status">Checking prerequisites…</p> :
        <ul className="grid gap-4 sm:grid-cols-2">
          {data.checks.map(check => <li key={check.id}>
            <Status value={check.status} label={check.title} />
            <p>{check.message}</p>
            {check.install_target_id && <WorkflowInstall key={check.install_target_id} targetId={check.install_target_id} installUrl={check.workflow_install_url} />}
            {check.setup_url && <a href={check.setup_url} target="_blank" rel="noreferrer">Set up AWS account roles</a>}
            {check.fix_hint && <p className="console-secondary">{check.fix_hint}</p>}
          </li>)}
        </ul>}
    </div>
  </section>;
}

export function CompatibilityPanel({ report }: { report: CompatibilityReport }) {
  const blockers = report.rules.filter(rule => rule.status === "fail").length;
  const status = report.overall_status === "blocked" ? "fail" : report.overall_status === "compatible" ? "pass" : "warn";
  return <section className="console-container">
    <div className="console-container-header">
      <h2>Compatibility report</h2>
      <Status value={status} label={blockers > 0 ? `${blockers} blocking ${blockers === 1 ? "rule" : "rules"}` : report.overall_status.replaceAll("_", " ")} />
    </div>
    <ul className="console-container-body space-y-4">
      {report.rules.map(rule => <li key={rule.rule_id} className="border-b border-console-border pb-3 last:border-0 last:pb-0">
        <Status value={rule.status} label={`${rule.title} (${rule.status === "fail" ? "blocked" : rule.status})`} />
        <p>{rule.message}</p>
        <p className="console-secondary"><code>{rule.rule_id}</code></p>
        {rule.locations?.map(({ path, line }) => {
          const location = line == null ? path : `${path}:${line}`;
          return <div key={location}><CopyableCode value={location} label="rule location" /></div>;
        })}
        {rule.status !== "pass" && rule.fix_hint && <p className="mt-2 flex items-start gap-2">
          <span>{rule.fix_hint}</span><CopyButton value={rule.fix_hint} label={`${rule.title} fix`} />
        </p>}
      </li>)}
    </ul>
  </section>;
}
