import type { OnboardingTarget } from "../../types";
import { CopyableCode, EmptyState } from "../ConsoleUI";
import { BranchMoved, CompatibilityPanel, TargetStatus } from "./OnboardingPanels";
import { editableStatuses, engineLabel, isHclTarget, pinnedProviders } from "./targets";

export function TargetDetails({ target }: { target: OnboardingTarget }) {
  const version = engineLabel(target);
  return <>
    <section className="console-container">
      <div className="console-container-header">
        <h2>Deployment unit</h2>
        <div className="console-actions"><TargetStatus target={target} /><BranchMoved target={target} /></div>
      </div>
      <dl className="console-metadata console-container-body">
        <div><dt>Repository</dt><dd>{target.repo}</dd></div>
        <div><dt>Engine</dt><dd>{version}</dd></div>
        <div><dt>Unit path</dt><dd><CopyableCode value={target.root_dir || "."} label="unit path" /></dd></div>
        {target.unit_name && target.unit_name !== "default" && <div><dt>Unit name</dt><dd>{target.unit_name}</dd></div>}
        <div><dt>Branch</dt><dd>{target.branch}</dd></div>
        <div><dt>Revision</dt><dd><CopyableCode value={target.revision} label="pinned revision" display={target.revision.slice(0, 12)} /></dd></div>
        {target.branch_moved && <div><dt>Current branch revision</dt><dd>
          <CopyableCode value={target.latest_branch_revision} label="current branch revision" display={target.latest_branch_revision?.slice(0, 12)} />
        </dd></div>}
      </dl>
    </section>
    {target.compatibility && <CompatibilityPanel report={target.compatibility} />}
  </>;
}

export function BindingSummary({ target }: { target: OnboardingTarget }) {
  const pairs = [
    ["Environment", target.environment], ["AWS account", target.account_id], ["AWS region", target.region],
    ["Workspace", target.workspace], ["S3 state location", target.state_locator],
    [`${engineLabel(target)} version`, target.terraform_version],
    ["Read-only plan role", target.plan_role_arn], ["Restore apply role", target.apply_role_arn],
    ["Variable files", target.variable_files?.join(", ")],
    ["Ballast-pinned providers", pinnedProviders(target)],
    ["Pinned on", target.managed_lockfile?.created_at ? new Date(target.managed_lockfile.created_at).toLocaleString() : ""],
  ];
  return <section className="console-container">
    <div className="console-container-header"><h2>{target.account_id ? "Environment binding" : "Detected configuration"}</h2></div>
    {target.account_id ?
      <dl className="console-metadata console-container-body">
        {pairs.filter(([label, value]) => (isHclTarget(target) || !["Workspace", "S3 state location", "Variable files", `${engineLabel(target)} version`].includes(label ?? ""))
          && (value || !["Ballast-pinned providers", "Pinned on"].includes(label ?? ""))).map(([label, value]) => <div key={label}>
          <dt>{label}</dt><dd><CopyableCode value={value} label={label ?? "binding value"} /></dd>
        </div>)}
      </dl> : null}
    {(!isHclTarget(target) || !target.account_id) &&
      <dl className="console-metadata console-container-body">
        {Object.entries(target.engine_config ?? target.compatibility?.prefill ?? {}).map(([key, value]) => <div key={key}>
          <dt>{key.replaceAll("_", " ")}</dt>
          <dd><CopyableCode value={typeof value === "string" ? value : JSON.stringify(value)} label={key.replaceAll("_", " ")} /></dd>
        </div>)}
      </dl>}
  </section>;
}

export function VerificationResult({ target }: { target: OnboardingTarget }) {
  if (!target.verification_message && !target.verification_url) return null;
  const setupPath = target.verification_message?.match(/Setup: (\/api\/onboarding\/account-setup\?[A-Za-z0-9_=&%+.-]+)/)?.[1];
  const tone = target.status === "verification_failed" ? "error" : target.status === "verified" ? "success" : "info";
  return <div className={`console-alert ${tone}`} role="status">
    <p>{target.verification_message}</p>
    {setupPath && <a className="console-resource-link" href={setupPath} target="_blank" rel="noreferrer">Set up missing account role</a>}
    {target.verification_url?.startsWith("https://github.com/") && <a className="console-resource-link" href={target.verification_url} target="_blank" rel="noreferrer">View verification run</a>}
  </div>;
}

export function DiscoveryEvidence({ target }: { target: OnboardingTarget }) {
  if (!target.ai_note && !target.evidence?.length) return null;
  return <section className="console-container">
    <div className="console-container-header"><h2>Discovery evidence</h2></div>
    <div className="console-container-body space-y-3">
      {target.ai_note && <p><strong>AI review</strong> {target.ai_note}</p>}
      {!!target.evidence?.length && <ul className="list-disc space-y-1 pl-5">
        {target.evidence.map(path => <li key={path}><code className="break-all">{path}</code></li>)}
      </ul>}
    </div>
  </section>;
}

export function TargetActions({ target, busy, scanBusy, onVerify, onScan, onEdit, onArchive, onRestore, onRebind, onRepin }: {
  target: OnboardingTarget; busy: boolean; scanBusy?: boolean;
  onVerify: () => void; onScan?: () => void; onEdit: () => void;
  onArchive: () => void; onRestore: () => void; onRebind: () => void; onRepin?: () => void;
}) {
  if (target.status === "archived") return <button className="console-button" disabled={busy} onClick={onRestore}>Restore</button>;
  const editable = editableStatuses.includes(target.status) && target.engine_supported !== false;
  const canRepin = editable && onRepin && isHclTarget(target) && !!target.managed_lockfile;
  return <div className="console-actions">
    {target.status === "verified" && onScan && (
      <button className="console-button console-primary" disabled={busy || scanBusy} onClick={onScan}>Run first drift scan</button>
    )}
    {["approved", "verification_failed", "verifying"].includes(target.status) && <button
      className="console-button console-primary" disabled={busy} onClick={onVerify}>
      {target.status === "verifying" ? "Check verification" : target.status === "verification_failed" ? "Retry verification" : "Verify deployment target"}
    </button>}
    {editable && <button className="console-button" disabled={busy} onClick={onEdit}>Edit binding</button>}
    {canRepin && <button className="console-button" disabled={busy} onClick={onRepin}>Re-pin providers</button>}
    {editable && target.branch_moved && <button className="console-button" disabled={busy} onClick={onRebind}>Rebind to current revision</button>}
    {target.status !== "verifying" && <button className="console-button" disabled={busy} onClick={onArchive}>Archive</button>}
  </div>;
}

export function TargetsTable({ targets, loading, onSelect, onVerify, onScan, scanBusy }: {
  targets: OnboardingTarget[]; loading: boolean;
  onSelect: (id: string) => void; onVerify: (target: OnboardingTarget) => void;
  onScan?: (id: string) => void; scanBusy?: boolean;
}) {
  if (!targets.length) return <EmptyState loading={loading} title={loading ? "Loading deployment targets…" : "No deployment targets"}
    description="Discover a repository to review its deployment units." />;
  return <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Deployment targets">
    <table className="console-table">
      <thead><tr>{["Deployment unit", "Environment", "AWS account and region", "Status", "Actions"].map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
      <tbody>{targets.map(target => <tr key={target.id}>
        <td>
          <button className="console-resource-link" onClick={() => onSelect(target.id)}><code>{target.root_dir || "."}</code></button>
          <span className="console-table-secondary">{engineLabel(target)}{target.unit_name && target.unit_name !== "default" ? ` · ${target.unit_name}` : ""}</span>
          <span className="console-table-secondary">{target.repo} · {target.branch}</span>
        </td>
        <td>{target.environment || "—"}{isHclTarget(target) && <code className="console-table-secondary">{target.workspace}</code>}</td>
        <td><code>{target.account_id || "—"}</code><span className="console-table-secondary">{target.region}</span></td>
        <td><TargetStatus target={target} /><VerificationResult target={target} />{target.branch_moved && <div><BranchMoved target={target} /></div>}</td>
        <td><div className="console-actions">
          <button className="console-button" disabled={loading} onClick={() => onSelect(target.id)}>Review</button>
          {["approved", "verification_failed"].includes(target.status) && (
            <button className="console-button" disabled={loading} onClick={() => onVerify(target)}>Verify</button>
          )}
          {target.status === "verified" && onScan && <button className="console-button" disabled={loading || scanBusy} onClick={() => onScan(target.id)}>Scan now</button>}
        </div></td>
      </tr>)}</tbody>
    </table>
  </div>;
}
