import { CheckCircle2, CircleAlert, Clock3, Info, Loader2 } from "lucide-react";
import type { ReactNode } from "react";

export function PageHeader({ title, description, actions, count }: { title: string; description?: string; actions?: ReactNode; count?: number }) {
  return <div className="console-page-header"><div><div className="console-heading-line"><h1>{title}</h1>{count !== undefined && <span className="console-heading-count">({count})</span>}</div>{description && <p>{description}</p>}</div>{actions && <div className="console-actions">{actions}</div>}</div>;
}

export function Breadcrumbs({ current, onInbox, parent }: { current: string; onInbox?: () => void; parent?: string }) {
  return <nav className="console-breadcrumbs" aria-label="Breadcrumbs">{onInbox ? <button onClick={onInbox}>MSP</button> : <span>MSP</span>}<span aria-hidden="true">/</span>{parent && <><button onClick={onInbox}>{parent}</button><span aria-hidden="true">/</span></>}<span aria-current="page">{current}</span></nav>;
}

export function Status({ value, severity = false }: { value: string; severity?: boolean }) {
  const text = value.replaceAll("_", " ");
  const kind = ["resolved", "verified", "succeeded", "completed", "synced", "investigated", "allow", "pass"].includes(value) ? "success"
    : ["critical", "high", "blocked", "failed", "lost", "verification_failed", "deny", "fail"].includes(value) ? "error"
    : ["medium", "needs_input", "awaiting_approval", "partial_failure"].includes(value) ? "warning"
    : ["dispatching", "running", "remediating", "investigating", "in_progress", "syncing", "verifying", "pr_open", "pr_merged"].includes(value) ? "info" : "neutral";
  const active = ["dispatching", "running", "remediating", "investigating", "in_progress", "syncing", "verifying"].includes(value);
  const Icon = kind === "success" ? CheckCircle2 : kind === "error" || kind === "warning" ? CircleAlert : active ? Loader2 : kind === "info" ? Clock3 : severity ? Info : Clock3;
  return <span className={`console-status ${kind}`}><Icon size={16} className={active ? "animate-spin" : undefined} />{text}</span>;
}

export function EmptyState({ title, description, action, loading = false }: { title: string; description?: string; action?: ReactNode; loading?: boolean }) {
  return <div className="console-empty" role={loading ? "status" : undefined}>{loading ? <Loader2 className="animate-spin" /> : <Info />}<h3>{title}</h3>{description && <p>{description}</p>}{action}</div>;
}

export function formatTime(value: string | null | undefined) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "—" : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function ConsoleTabs<T extends string>({ id, label, value, tabs, onChange }: {
  id: string; label: string; value: T; tabs: { value: T; label: string }[]; onChange: (value: T) => void;
}) {
  return <div className="console-tabs" role="tablist" aria-label={label}>{tabs.map(tab => <button
    key={tab.value} id={`${id}-${tab.value}`} type="button" role="tab" aria-selected={value === tab.value}
    aria-controls={`${id}-panel`} tabIndex={value === tab.value ? 0 : -1} onClick={() => onChange(tab.value)}
    onKeyDown={event => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      const index = tabs.findIndex(item => item.value === tab.value);
      const next = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : (index + (event.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length;
      onChange(tabs[next].value);
      document.getElementById(`${id}-${tabs[next].value}`)?.focus();
    }}>{tab.label}</button>)}</div>;
}
