import {
  AlertTriangle,
  Check,
  CheckCircle2,
  CircleDot,
  ClipboardCheck,
  Clock3,
  Copy,
  GitMerge,
  GitPullRequest,
  Info,
  Loader2,
  MinusCircle,
  OctagonAlert,
  PauseCircle,
  ShieldAlert,
  ShieldBan,
  Sparkles,
  WifiOff,
  X,
  XCircle,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";

export function formatDirection(direction: string): string {
  switch (direction) {
    case "update_terraform":
      return "Update IaC";
    case "restore":
      return "Restore AWS";
    case "defer":
      return "Defer";
    case "manual_handoff":
      return "Manual handoff";
    default:
      return direction.replaceAll("_", " ");
  }
}

export function PageHeader({ title, description, actions, count }: { title: string; description?: string; actions?: ReactNode; count?: number }) {
  return (
    <div className="console-page-header">
      <div>
        <div className="console-heading-line">
          <h1>{title}</h1>
          {count !== undefined && <span className="console-heading-count">({count})</span>}
        </div>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="console-actions">{actions}</div>}
    </div>
  );
}

export function Breadcrumbs({ current, onInbox, parent }: { current: string; onInbox?: () => void; parent?: string }) {
  return (
    <nav className="console-breadcrumbs" aria-label="Breadcrumbs">
      {onInbox ? <button type="button" onClick={onInbox}>Ballast</button> : <span>Ballast</span>}
      <span aria-hidden="true">/</span>
      {parent && (
        <>
          <button type="button" onClick={onInbox}>{parent}</button>
          <span aria-hidden="true">/</span>
        </>
      )}
      <span aria-current="page" className="break-all">{current}</span>
    </nav>
  );
}

const ACTIVE_STATES = new Set([
  "dispatching",
  "running",
  "remediating",
  "investigating",
  "in_progress",
  "syncing",
  "verifying",
]);

interface StatusVisual {
  kind: "success" | "error" | "warning" | "info" | "neutral";
  Icon: LucideIcon;
  active: boolean;
}

function resolveStatusVisual(value: string, severity: boolean): StatusVisual {
  if (severity) {
    switch (value) {
      case "critical":
        return { kind: "error", Icon: OctagonAlert, active: false };
      case "high":
        return { kind: "error", Icon: ShieldAlert, active: false };
      case "medium":
        return { kind: "warning", Icon: AlertTriangle, active: false };
      default:
        return { kind: "neutral", Icon: Info, active: false };
    }
  }

  if (ACTIVE_STATES.has(value)) {
    return { kind: "info", Icon: Loader2, active: true };
  }

  switch (value) {
    case "resolved":
    case "verified":
    case "succeeded":
    case "completed":
    case "synced":
    case "allow":
    case "pass":
      return { kind: "success", Icon: CheckCircle2, active: false };
    case "investigated":
      return { kind: "success", Icon: Sparkles, active: false };
    case "pr_open":
      return { kind: "info", Icon: GitPullRequest, active: false };
    case "pr_merged":
      return { kind: "success", Icon: GitMerge, active: false };
    case "discovered_blocked":
    case "blocked":
      return { kind: "error", Icon: ShieldBan, active: false };
    case "lost":
      return { kind: "error", Icon: WifiOff, active: false };
    case "failed":
    case "verification_failed":
    case "deny":
    case "fail":
      return { kind: "error", Icon: XCircle, active: false };
    case "needs_input":
    case "awaiting_approval": // written by earlier releases only
    case "partial_failure":
    case "detected_unsupported":
    case "warn":
      return { kind: "warning", Icon: AlertTriangle, active: false };
    case "manual_required":
      return { kind: "warning", Icon: ClipboardCheck, active: false };
    case "deferred":
      return { kind: "neutral", Icon: PauseCircle, active: false };
    case "archived":
    case "superseded":
    case "cancelled":
      return { kind: "neutral", Icon: MinusCircle, active: false };
    case "open":
      return { kind: "neutral", Icon: CircleDot, active: false };
    case "queued":
    case "pending":
    default:
      return { kind: "neutral", Icon: Clock3, active: false };
  }
}

export function Status({ value, label, severity = false }: { value: string; label?: string; severity?: boolean }) {
  const text = value.replaceAll("_", " ");
  const { kind, Icon, active } = resolveStatusVisual(value, severity);
  return (
    <span className={`console-status ${kind}`}>
      <Icon size={16} aria-hidden="true" className={active ? "animate-spin" : undefined} />
      {label ?? text}
    </span>
  );
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  async function handleCopy() {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const el = document.createElement("textarea");
        el.value = value;
        el.setAttribute("readonly", "");
        el.style.position = "fixed";
        el.style.opacity = "0";
        document.body.appendChild(el);
        el.select();
        document.execCommand("copy");
        document.body.removeChild(el);
      }
      setCopied(true);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard write may be blocked in restricted contexts.
    }
  }

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      className="console-copy-button"
      aria-label={copied ? `Copied ${label}` : `Copy ${label}`}
      title={copied ? "Copied" : `Copy ${label}`}
    >
      {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
      <span className="sr-only" aria-live="polite">{copied ? `${label} copied` : ""}</span>
    </button>
  );
}

export function CopyableCode({
  value,
  label,
  fallback = "Not recorded",
  display,
}: {
  value?: string | null;
  label: string;
  fallback?: string;
  display?: string;
}) {
  if (!value) return <code>{fallback}</code>;
  return (
    <span className="console-copyable">
      <code className="break-all">{display ?? value}</code>
      <CopyButton value={value} label={label} />
    </span>
  );
}

export function FormErrorBanner({ message, onDismiss }: { message: string | null; onDismiss?: () => void }) {
  if (!message) return null;
  return (
    <div role="alert" className="console-alert error">
      <span className="break-words">{message}</span>
      {onDismiss && (
        <button type="button" className="console-icon-button" aria-label="Dismiss error" onClick={onDismiss}>
          <X aria-hidden="true" />
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, description, action, loading = false }: { title: string; description?: string; action?: ReactNode; loading?: boolean }) {
  return (
    <div className="console-empty" role={loading ? "status" : undefined}>
      {loading ? <Loader2 aria-hidden="true" className="animate-spin" /> : <Info aria-hidden="true" />}
      <h3>{title}</h3>
      {description && <p>{description}</p>}
      {action}
    </div>
  );
}

export function formatTime(value: string | null | undefined) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "—" : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function ConsoleTabs<T extends string>({ id, label, value, tabs, onChange }: {
  id: string; label: string; value: T; tabs: { value: T; label: string }[]; onChange: (value: T) => void;
}) {
  return (
    <div className="console-tabs" role="tablist" aria-label={label}>
      {tabs.map(tab => (
        <button
          key={tab.value}
          id={`${id}-${tab.value}`}
          type="button"
          role="tab"
          aria-selected={value === tab.value}
          aria-controls={`${id}-panel`}
          tabIndex={value === tab.value ? 0 : -1}
          onClick={() => onChange(tab.value)}
          onKeyDown={event => {
            if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
            event.preventDefault();
            const index = tabs.findIndex(item => item.value === tab.value);
            const next = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : (index + (event.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length;
            onChange(tabs[next].value);
            document.getElementById(`${id}-${tabs[next].value}`)?.focus();
          }}
        >
          {tab.label}
        </button>
      ))}
    </div>
  );
}
