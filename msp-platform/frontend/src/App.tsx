import { ConsoleSelect } from "./components/ConsoleSelect";
import { useEffect, useMemo, useRef, useState } from "react";
import { Shield, X } from "lucide-react";
import { api, type SessionStatus } from "./api";
import { HistoryPage } from "./components/HistoryPage";
import { ActivityPage } from "./components/ActivityPage";
import { RepositoryPage } from "./components/RepositoryPage";
import { FindingDetailView } from "./components/FindingDetail";
import { ScanProgressBar } from "./components/ScanProgressBar";
import { ConsoleShell, type ConsolePage } from "./components/ConsoleShell";
import { Breadcrumbs, EmptyState, PageHeader } from "./components/ConsoleUI";
import { FindingsPage, filterAndSortFindings, type InboxFilters } from "./components/FindingsPage";
import type {
  FindingDetail,
  FindingSummary,
  ModelPreferences,
  ModelTrace,
  PlatformConfig,
  ScanProgress,
} from "./types";

const modelFields = [
  { key: "investigation", label: "Investigation model" },
  { key: "patcher", label: "Terraform patch model" },
] as const;

const CONSOLE_PAGES: readonly ConsolePage[] = ["inbox", "activity", "repositories", "history", "models", "credentials"];

function parseLocationHash(): { page: ConsolePage; findingId: string | null } {
  const raw = (typeof window !== "undefined" ? window.location.hash : "").replace(/^#\/?/, "");
  if (raw.startsWith("findings/")) {
    try {
      const id = decodeURIComponent(raw.slice("findings/".length));
      if (id) return { page: "inbox", findingId: id };
    } catch {
      return { page: "inbox", findingId: null };
    }
  }
  const candidate = raw as ConsolePage;
  if (CONSOLE_PAGES.includes(candidate)) {
    return { page: candidate, findingId: null };
  }
  return { page: "inbox", findingId: null };
}

function buildLocationHash(page: ConsolePage, findingId: string | null): string {
  if (page === "inbox" && findingId) {
    return `#/findings/${encodeURIComponent(findingId)}`;
  }
  return `#/${page}`;
}

function workspaceKey(finding: FindingSummary) {
  return JSON.stringify([finding.repo, finding.root_dir, finding.workspace || "default", finding.account_id, finding.region, finding.state_lineage]);
}

export function App() {
  const [session, setSession] = useState<SessionStatus | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const sessionCheck = useRef(0);

  async function checkSession() {
    const check = ++sessionCheck.current;
    setError("");
    try {
      const currentSession = await api.session();
      if (check === sessionCheck.current) setSession(currentSession);
    } catch {
      if (check === sessionCheck.current) setError("Could not reach MSP. Try again.");
    }
  }

  useEffect(() => {
    function expireSession() {
      setSession({ required: true, authenticated: false });
    }
    try {
      window.localStorage.removeItem("msp_api_token");
    } catch {
      // Browser storage may be unavailable.
    }
    window.addEventListener("msp-session-expired", expireSession);
    void checkSession();
    return () => {
      sessionCheck.current++;
      window.removeEventListener("msp-session-expired", expireSession);
    };
  }, []);

  if (session?.authenticated) {
    return <Dashboard onLogout={session.required ? async () => {
      setSession(await api.logout());
    } : undefined} />;
  }

  return (
    <main className="console-login">
      <section className="login-panel"><div className="console-login-brand"><Shield aria-hidden="true" /><strong>MSP</strong><span>Terraform drift management</span></div>
        <h1>Sign in to MSP</h1><p className="console-login-description">Use your platform credentials to continue.</p>
        {session ? (
          <form className="space-y-4" onSubmit={async (event) => {
            event.preventDefault();
            if (busy) return;
            setBusy(true);
            setError("");
            try {
              await api.login(username, password);
              const signedIn = await api.session();
              if (!signedIn.authenticated) {
                setError("Allow cookies for this site and sign in again.");
                return;
              }
              setSession(signedIn);
              setPassword("");
            } catch (err) {
              setError(err instanceof Error ? err.message : "Sign-in failed. Try again.");
            } finally {
              setBusy(false);
            }
          }}>
            <label className="block text-sm font-medium">
              Username
              <input name="username" autoComplete="username" required value={username}
                onChange={(event) => setUsername(event.target.value)}
                className="mt-2 w-full rounded-md border border-console-border bg-console-surface px-3 py-2 focus-visible:outline-2 focus-visible:outline-console-accent" />
            </label>
            <label className="block text-sm font-medium">
              Password
              <input name="password" type="password" autoComplete="current-password" required value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="mt-2 w-full rounded-md border border-console-border bg-console-surface px-3 py-2 focus-visible:outline-2 focus-visible:outline-console-accent" />
            </label>
            {error && <p role="alert" className="text-sm text-console-error">{error}</p>}
            <button type="submit" disabled={busy}
              className="w-full rounded-md bg-console-primary px-4 py-2 font-semibold text-console-on-primary hover:bg-console-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-console-accent disabled:opacity-60">
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>
        ) : error ? (
          <>
            <p role="alert" className="mb-3 text-sm text-console-error">{error}</p>
            <button className="text-sm font-medium text-console-success underline" onClick={() => void checkSession()}>Try again</button>
          </>
        ) : <p role="status" className="text-sm text-console-text">Checking session…</p>}
      </section>
    </main>
  );
}

function Dashboard({ onLogout }: { onLogout?: () => Promise<void> }) {
  const initialRoute = useMemo(() => parseLocationHash(), []);
  const [config, setConfig] = useState<PlatformConfig | null>(null);
  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(initialRoute.findingId);
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: "info" | "error"; text: string } | null>(null);
  const [modelForm, setModelForm] = useState<ModelPreferences | null>(null);
  const [restoreReview, setRestoreReview] = useState<{
    anchor: string;
    rationale: string;
    fingerprints: Record<string, string>;
    targeted: boolean;
  } | null>(null);
  const [activePage, setActivePage] = useState<ConsolePage>(initialRoute.page);
  const [inboxFilters, setInboxFilters] = useState<InboxFilters>({
    query: "",
    repo: "all",
    severity: "all",
    status: "all",
    workspace: "all",
    ascending: true,
  });
  const [activeScan, setActiveScan] = useState<ScanProgress | null>(null);
  const [scanDismissed, setScanDismissed] = useState(false);
  const [allScans, setAllScans] = useState<ScanProgress[]>([]);
  const [modelTraces, setModelTraces] = useState<ModelTrace[]>([]);
  const [traceFindingFilter, setTraceFindingFilter] = useState<string | null>(null);
  const prevSyncedCount = useRef(0);
  const [credForm, setCredForm] = useState({
    aws_access_key_id: "",
    aws_secret_access_key: "",
    aws_session_token: "",
    aws_region: "",
    investigator_role_arn: "",
    github_token: "",
  });
  const [credClear, setCredClear] = useState<{
    aws_keys: boolean;
    aws_session_token: boolean;
    investigator_role_arn: boolean;
    github_token: boolean;
  }>({
    aws_keys: false,
    aws_session_token: false,
    investigator_role_arn: false,
    github_token: false,
  });

  // Sync URL hash with current page & open finding for fluid Back/Forward navigation
  useEffect(() => {
    const nextHash = buildLocationHash(activePage, selectedId);
    if (window.location.hash !== nextHash) {
      window.location.hash = nextHash;
    }
  }, [activePage, selectedId]);

  useEffect(() => {
    const onHashChange = () => {
      const parsed = parseLocationHash();
      setActivePage(parsed.page);
      setSelectedId(parsed.findingId);
      setRestoreReview(null);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  // Auto-dismiss transient info banners while keeping errors visible
  useEffect(() => {
    if (!banner || banner.kind !== "info") return;
    const timer = window.setTimeout(() => setBanner(null), 6000);
    return () => window.clearTimeout(timer);
  }, [banner]);

  async function refreshList(preserveSelection = true) {
    const [cfg, list] = await Promise.all([api.config(), api.listFindings()]);
    setConfig(cfg);
    setFindings(list);
    setCredForm(prev => ({
      ...prev,
      aws_region: prev.aws_region || cfg.aws_region,
      investigator_role_arn: prev.investigator_role_arn || cfg.investigator_role_arn || "",
    }));
    if (cfg.model_preferences) {
      setModelForm(prev => prev ?? cfg.model_preferences);
    }
    if (!preserveSelection || (selectedId && !list.some(f => f.id === selectedId))) setSelectedId(null);
  }

  async function loadDetail(id: string) {
    const d = await api.getFinding(id);
    setDetail(d);
  }

  async function refreshActivity() {
    const [scans, traces] = await Promise.all([api.listScans(), api.listTraces()]);
    setAllScans(scans);
    setModelTraces(traces);
    if (scans.length > 0) {
      setActiveScan(scans[0]);
    }
  }

  useEffect(() => {
    refreshList(true).catch((err) => setBanner({ kind: "error", text: String(err) })).finally(() => setLoading(false));
    refreshActivity().catch(() => {});
  }, []);

  // Auto-poll active drift scan every 3 seconds and auto-refresh Drift Inbox as stacks finish syncing
  useEffect(() => {
    if (!activeScan || activeScan.status !== "running") return;
    let cancelled = false;
    const poll = async () => {
      try {
        const updated = await api.pollScan(activeScan.correlation_id);
        if (cancelled) return;
        setActiveScan(updated);
        setAllScans((prev) => [updated, ...prev.filter((s) => s.correlation_id !== updated.correlation_id)]);
        const syncedNow = updated.targets.filter((t) => t.status === "synced").length;
        if (syncedNow > prevSyncedCount.current || updated.status !== "running") {
          prevSyncedCount.current = syncedNow;
          await refreshList();
          if (selectedId) {
            await loadDetail(selectedId).catch(() => {});
          }
        }
      } catch {
        // transient poll error; next interval will retry
      }
    };
    const timer = window.setInterval(() => {
      void poll();
    }, 3000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeScan?.correlation_id, activeScan?.status, selectedId]);

  // Refresh AI model traces automatically while on the Activity page or when an AI action is busy
  const aiBusy = busyAction === "investigate" || busyAction === "update" || busyAction === "reconcile";
  useEffect(() => {
    if (activePage !== "activity" && !aiBusy) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const [scans, traces] = await Promise.all([api.listScans(), api.listTraces()]);
        if (cancelled) return;
        setAllScans(scans);
        setModelTraces(traces);
        if (scans.length > 0) {
          const latest = scans[0];
          const wasRunning = activeScan?.correlation_id === latest.correlation_id && activeScan.status === "running";
          setActiveScan(latest);
          if (wasRunning && latest.status !== "running") {
            await refreshList();
          }
        }
      } catch {
        // ignore transient polling failures
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 2500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activePage, aiBusy]);

  useEffect(() => {
    if (selectedId) {
      let current = true;
      api.getFinding(selectedId).then(result => {
        if (current) setDetail(result);
      }).catch(err => {
        if (current) setBanner({ kind: "error", text: String(err) });
      });
      return () => { current = false; };
    } else {
      setDetail(null);
    }
  }, [selectedId]);

  // Auto-poll active workspace restore status every 6 seconds
  const activeRestoreId = detail?.remediations.find((remediation) =>
    remediation.direction === "restore" && remediation.correlation_id.startsWith("restore-") &&
    ["dispatching", "running", "awaiting_approval"].includes(remediation.status),
  )?.id;

  useEffect(() => {
    if (!activeRestoreId || !detail?.id) return;
    const fid = detail.id;
    let cancelled = false;
    let timer: number;
    const poll = async () => {
      try {
        const updatedRem = await api.refreshRemediation(activeRestoreId);
        if (cancelled) return;
        setDetail(current => current?.id === fid ? {
          ...current, remediations: current.remediations.map(r => r.id === updatedRem.id ? updatedRem : r),
        } : current);
        if (!["dispatching", "running", "awaiting_approval"].includes(updatedRem.status)) {
          const failed = ["blocked", "failed", "lost"].includes(updatedRem.status);
          setBanner({ kind: failed ? "error" : "info", text: updatedRem.error ||
            (updatedRem.status === "succeeded" ? "Restore applied and verified." : "Restore plan ready.") });
          await loadDetail(fid);
          await refreshList();
          return;
        }
      } catch {
        if (!cancelled) setBanner({ kind: "error", text: "Restore status unavailable. Retrying GitHub Actions." });
      }
      if (!cancelled) timer = window.setTimeout(poll, 6000);
    };
    void poll();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [activeRestoreId, detail?.id]);

  async function runAction(name: string, fn: () => Promise<void>) {
    setBusyAction(name);
    setBanner(null);
    try {
      await fn();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setBanner({ kind: "error", text: msg });
    } finally {
      setBusyAction(null);
    }
  }

  function navigate(page: ConsolePage) {
    setActivePage(page);
    if (page === "inbox") { setSelectedId(null); setRestoreReview(null); }
    if (page === "activity") { setTraceFindingFilter(null); void refreshActivity().catch(() => {}); }
    if (page === "models") setModelForm(config?.model_preferences ?? null);
    if (page === "credentials") {
      setCredClear({ aws_keys: false, aws_session_token: false, investigator_role_arn: false, github_token: false });
      setCredForm(previous => ({
        ...previous,
        aws_region: config?.aws_region ?? previous.aws_region,
        investigator_role_arn: config?.investigator_role_arn ?? previous.investigator_role_arn,
      }));
    }
  }

  async function triggerScan(options?: { repo?: string; target_id?: string }) {
    await runAction("scan", async () => {
      const result = await api.triggerScan(options);
      prevSyncedCount.current = 0;
      if (result.scan) {
        setActiveScan(result.scan);
        setScanDismissed(false);
        setAllScans(previous => [result.scan!, ...previous.filter(scan => scan.correlation_id !== result.scan!.correlation_id)]);
      }
      await refreshList();
      setBanner({ kind: "info", text: result.message });
    });
  }

  const orderedVisibleFindings = useMemo(() => filterAndSortFindings(findings, inboxFilters), [findings, inboxFilters]);
  const selectedIndex = selectedId ? orderedVisibleFindings.findIndex(f => f.id === selectedId) : -1;
  const prevFindingId = selectedIndex > 0 ? orderedVisibleFindings[selectedIndex - 1].id : null;
  const nextFindingId = selectedIndex >= 0 && selectedIndex + 1 < orderedVisibleFindings.length ? orderedVisibleFindings[selectedIndex + 1].id : null;
  const positionLabel = selectedIndex >= 0 && orderedVisibleFindings.length > 1 ? `${selectedIndex + 1} / ${orderedVisibleFindings.length}` : null;
  const activeTrace = selectedId ? (modelTraces.find(t => t.finding_id === selectedId) ?? null) : null;

  const modelsChanged = config && modelForm && modelFields.some(
    ({ key }) => modelForm[key] !== config.model_preferences[key],
  );
  const reviewing = restoreReview?.anchor === detail?.id ? restoreReview : null;
  const workspaceFindings = detail && reviewing ? findings.filter((finding) => (
    workspaceKey(finding) === workspaceKey(detail) && finding.status !== "resolved" &&
    finding.commit_sha === detail.commit_sha && finding.state_serial === detail.state_serial
  )) : [];
  const checkedFindings = workspaceFindings.filter(({ id }) => reviewing?.fingerprints[id]);
  const staleSelections = reviewing && Object.keys(reviewing.fingerprints).some((id) =>
    !checkedFindings.some((finding) => finding.id === id && finding.fingerprint === reviewing.fingerprints[id]),
  );
  const plannedChanges = (detail?.redacted_plan.resource_changes ?? []) as { address: string; change?: { actions?: string[] } }[];
  const unselectedChanges = plannedChanges.filter(({ address, change }) => (
    change?.actions?.some((action) => action !== "no-op" && action !== "read") &&
    !checkedFindings.some((finding) => finding.address === address)
  ));

  return (
    <ConsoleShell page={activePage} onNavigate={navigate} region={config?.aws_region}
      findingCount={findings.filter(f => f.status !== "resolved").length}
      activityRunning={activeScan?.status === "running" || modelTraces.some(t => t.status === "running")}
      busy={busyAction !== null} onLogout={onLogout ? () => void runAction("logout", onLogout) : undefined}>
      {banner && <div role={banner.kind === "error" ? "alert" : "status"} className={`console-flashbar ${banner.kind}`}><span>{banner.text}</span><button className="console-icon-button" aria-label="Dismiss notification" onClick={() => setBanner(null)}><X /></button></div>}
      {activePage === "models" && config && modelForm && (
        <main id="model-settings" aria-label="AI model settings" className="console-settings-page">
          <form
            className="mx-auto max-w-4xl space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (!modelsChanged || busyAction !== null) return;
              void runAction("models", async () => {
                const updated = await api.updateModels(modelForm);
                setConfig(updated);
                setActivePage("inbox");
                setModelForm(null);
                setBanner({ kind: "info", text: "Model choices saved for new investigations and Terraform patches." });
              });
            }}
          >
            <Breadcrumbs current="AI model settings" /><PageHeader title="AI model settings" description="Choose models for new investigations and Terraform patches." />
            <div className="grid gap-4 sm:grid-cols-2">
              {modelFields.map(({ key, label }) => {
                const models = key === "investigation" ? config.bedrock_models : config.patcher_models;
                const activeId = key === "investigation" ? config.strands_model_id : config.patcher_model_id;
                const activeLabel = models.find((model) => model.id === activeId)?.label ?? activeId;
                return (
                  <div key={key} className="min-w-0 space-y-1.5">
                    <label htmlFor={`model-${key}`} className="block text-xs font-medium text-console-text">{label}</label>
                    <ConsoleSelect
                      id={`model-${key}`}
                      aria-describedby={`model-${key}-active`}
                      value={modelForm[key] ?? ""}
                      disabled={busyAction === "models"}
                      onChange={(event) => setModelForm({ ...modelForm, [key]: event.target.value || null })}
                      className="w-full rounded-md border border-console-border bg-console-inset px-3 py-2 text-sm text-console-text  focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-console-accent disabled:opacity-60"
                    >
                      <option value="">Deployment default</option>
                      {models.map((model) => <option key={model.id} value={model.id}>{model.label}</option>)}
                    </ConsoleSelect>
                    <p id={`model-${key}-active`} className="break-words text-xs text-console-secondary">
                      Active model · {activeLabel}
                    </p>
                  </div>
                );
              })}
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" disabled={busyAction === "models"} onClick={() => { setModelForm(null); setActivePage("inbox"); }} className="rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text hover:bg-console-surface focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-console-accent disabled:opacity-60 cursor-pointer">
                Cancel
              </button>
              <button type="submit" disabled={!modelsChanged || busyAction !== null} className="rounded-md bg-console-primary px-3.5 py-1.5 text-xs font-semibold text-console-on-primary hover:bg-console-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-console-accent disabled:opacity-50 cursor-pointer">
                {busyAction === "models" ? "Saving…" : "Save models"}
              </button>
            </div>
          </form>
        </main>
      )}

      {activePage === "models" && (!config || !modelForm) && <main className="console-page"><Breadcrumbs current="AI model settings" /><PageHeader title="AI model settings" /><EmptyState loading={loading} title={loading ? "Loading model configuration…" : "Model configuration unavailable"} description="Refresh the workspace and try again." /></main>}
      {activePage === "credentials" && (
        <main className="console-settings-page">
          <Breadcrumbs current="AWS & GitHub credentials" />
          <PageHeader title="AWS & GitHub credentials" description="Configure the connections used by investigations and repository workflows." />
          <div className="credentials-panel console-container p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2>AWS and GitHub connection</h2>
                <p className="text-xs text-console-secondary mt-0.5">
                  Supports static IAM Access Key + Secret Key, or Temporary Session Credentials (+ Session Token).
                </p>
              </div>
              <button aria-label="Close credentials" onClick={() => setActivePage("inbox")} className="text-console-secondary hover:text-console-text cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block mb-1 font-semibold" htmlFor="credential-aws_access_key_id">Access key ID</label>
                <input id="credential-aws_access_key_id" autoComplete="off"
                  type="text"
                  value={credForm.aws_access_key_id}
                  onChange={(e) => setCredForm({ ...credForm, aws_access_key_id: e.target.value })}
                  placeholder="AKIA... (permanent) or ASIA... (temporary)"
                  className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
                />
              </div>

              <div>
                <label className="block mb-1 font-semibold" htmlFor="credential-aws_secret_access_key">Secret access key</label>
                <input id="credential-aws_secret_access_key" autoComplete="off"
                  type="password"
                  value={credForm.aws_secret_access_key}
                  onChange={(e) => setCredForm({ ...credForm, aws_secret_access_key: e.target.value })}
                  placeholder="Secret access key"
                  className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
                />
              </div>

              <div>
                <label className="block mb-1 font-semibold" htmlFor="credential-aws_session_token">
                  Session token <span className="text-console-secondary">(optional — leave empty for static IAM keys)</span>
                </label>
                <input id="credential-aws_session_token" autoComplete="off"
                  type="password"
                  value={credForm.aws_session_token}
                  onChange={(e) => setCredForm({ ...credForm, aws_session_token: e.target.value })}
                  placeholder="Only required for temporary ASIA... credentials"
                  className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
                <div>
                  <label className="block mb-1 font-semibold" htmlFor="credential-aws_region">AWS region</label>
                  <input id="credential-aws_region" autoComplete="off"
                    type="text"
                    value={credForm.aws_region}
                    onChange={(e) => setCredForm({ ...credForm, aws_region: e.target.value })}
                    className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
                  />
                </div>
                <div>
                  <label className="block mb-1 font-semibold" htmlFor="credential-github_token">GitHub personal access token (optional)</label>
                  <input id="credential-github_token" autoComplete="off"
                    type="password"
                    value={credForm.github_token}
                    onChange={(e) => setCredForm({ ...credForm, github_token: e.target.value })}
                    placeholder="ghp_... or github_pat_..."
                    className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
                  />
                </div>
              </div>

              <div className="space-y-2">
                <label className="block mb-1 font-semibold" htmlFor="credential-investigator_role_arn">
                  Investigator role ARN <span className="text-console-secondary">(optional)</span>
                </label>
                <input id="credential-investigator_role_arn" autoComplete="off"
                  type="text"
                  value={credForm.investigator_role_arn}
                  onChange={(e) => setCredForm({ ...credForm, investigator_role_arn: e.target.value })}
                  placeholder="arn:aws:iam::<account>:role/msp-investigator-readonly"
                  className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
                />
              </div>

              <div className="flex flex-wrap gap-4 pt-1 text-xs text-console-secondary">
                {config?.aws_credentials_detected && (
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" className="accent-console-accent" checked={credClear.aws_keys}
                      onChange={(e) => setCredClear({ ...credClear, aws_keys: e.target.checked })} />
                    <span>Clear saved AWS keys</span>
                  </label>
                )}
                {config?.aws_credential_mode === "temporary_session" && (
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" className="accent-console-accent" checked={credClear.aws_session_token}
                      onChange={(e) => setCredClear({ ...credClear, aws_session_token: e.target.checked })} />
                    <span>Clear session token</span>
                  </label>
                )}
                {config?.investigator_role_configured && (
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" className="accent-console-accent" checked={credClear.investigator_role_arn}
                      onChange={(e) => setCredClear({ ...credClear, investigator_role_arn: e.target.checked })} />
                    <span>Clear investigator role</span>
                  </label>
                )}
                {config?.github_configured && (
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" className="accent-console-accent" checked={credClear.github_token}
                      onChange={(e) => setCredClear({ ...credClear, github_token: e.target.checked })} />
                    <span>Clear GitHub token</span>
                  </label>
                )}
              </div>

            </div>

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                onClick={() => setActivePage("inbox")}
                className="rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text hover:bg-console-surface cursor-pointer"
              >
                Cancel
              </button>
              <button disabled={busyAction !== null}
                onClick={() =>
                  runAction("creds", async () => {
                    const payload: Parameters<typeof api.updateCredentials>[0] = {};
                    const ak = credForm.aws_access_key_id.trim();
                    const sk = credForm.aws_secret_access_key.trim();
                    const st = credForm.aws_session_token.trim();
                    const gt = credForm.github_token.trim();
                    const roleArn = credForm.investigator_role_arn.trim();
                    const region = credForm.aws_region.trim();

                    if (ak) payload.aws_access_key_id = ak;
                    if (sk) payload.aws_secret_access_key = sk;
                    if (st) payload.aws_session_token = st;
                    if (gt) payload.github_token = gt;
                    if (roleArn && roleArn !== (config?.investigator_role_arn ?? "")) {
                      payload.investigator_role_arn = roleArn;
                    }
                    if (region && region !== (config?.aws_region ?? "")) {
                      payload.aws_region = region;
                    }

                    const clearList: string[] = [];
                    if (credClear.aws_keys && !ak && !sk) {
                      clearList.push("aws_access_key_id", "aws_secret_access_key", "aws_session_token");
                    } else if (credClear.aws_session_token && !st) {
                      clearList.push("aws_session_token");
                    }
                    if ((credClear.investigator_role_arn || (config?.investigator_role_arn && !roleArn)) && !payload.investigator_role_arn) {
                      clearList.push("investigator_role_arn");
                    }
                    if (credClear.github_token && !gt) {
                      clearList.push("github_token");
                    }
                    if (clearList.length > 0) {
                      payload.clear = [...new Set(clearList)];
                    }

                    const hasChanges = Object.keys(payload).length > 0;
                    const updated = hasChanges
                      ? await api.updateCredentials(payload)
                      : await api.config();
                    setConfig(updated);
                    setCredClear({ aws_keys: false, aws_session_token: false, investigator_role_arn: false, github_token: false });
                    setCredForm({
                      aws_access_key_id: "",
                      aws_secret_access_key: "",
                      aws_session_token: "",
                      aws_region: updated.aws_region,
                      investigator_role_arn: updated.investigator_role_arn ?? "",
                      github_token: "",
                    });
                    setActivePage("inbox");
                    setBanner({
                      kind: "info",
                      text: hasChanges
                        ? `Updated AWS credentials (mode=${updated.aws_credential_mode ?? "configured"}, region=${updated.aws_region}).`
                        : "AWS credentials refreshed.",
                    });
                  })
                }
                className="rounded-md bg-console-primary px-3.5 py-1.5 text-xs font-semibold text-console-on-primary hover:bg-console-accent cursor-pointer"
              >
                Save credentials
              </button>
            </div>
          </div>
        </main>
      )}
      {activeScan && !scanDismissed && <ScanProgressBar scan={activeScan} compact={activePage !== "inbox"}
        onOpenActivity={() => navigate("activity")} onDismiss={() => setScanDismissed(true)} />}
      {activePage === "history" && <HistoryPage onOpen={id => { setSelectedId(id); setActivePage("inbox"); }} />}
      {activePage === "repositories" && <RepositoryPage config={config} scanBusy={busyAction !== null || activeScan?.status === "running"} onScanTarget={targetId => void triggerScan({ target_id: targetId })} />}
      {activePage === "activity" && (
        <ActivityPage
          scans={allScans}
          traces={modelTraces}
          initialFindingFilter={traceFindingFilter}
          busyAction={busyAction}
          onRefresh={() => {
            void refreshActivity().catch(() => {});
          }}
          onTriggerScan={() => void triggerScan()}
        />

      )}
      {activePage === "inbox" && (!selectedId ? <FindingsPage findings={findings} loading={loading} scan={activeScan}
        busy={busyAction !== null} filters={inboxFilters} onFiltersChange={setInboxFilters} onOpen={setSelectedId}
        onScan={(repo) => void triggerScan(repo ? { repo } : undefined)}
        onSync={() => void runAction("sync", async () => { const result = await api.syncGitHub(); await refreshList(); await refreshActivity(); setBanner({ kind: "info", text: result.message }); })}
        onRefresh={() => void runAction("refresh", () => refreshList())} /> :
        <main className="console-finding-page">
          <Breadcrumbs current={reviewing ? "Review workspace restore" : detail?.address ?? "Finding details"} parent="Drift Inbox" onInbox={() => { setSelectedId(null); setRestoreReview(null); }} />
          {detail?.id === selectedId ? <>
            {reviewing && (
              <section aria-labelledby="restore-review-title" className="console-restore-review console-container p-5 space-y-4">
                <h1 id="restore-review-title" tabIndex={-1}>Review workspace restore</h1>
                <dl className="console-metadata">
                  <div><dt>Repository</dt><dd>{detail.repo}</dd></div><div><dt>Terraform root</dt><dd><code>{detail.root_dir || "."}</code></dd></div>
                  <div><dt>AWS account</dt><dd><code>{detail.account_id}</code></dd></div><div><dt>Region</dt><dd><code>{detail.region}</code></dd></div>
                  <div><dt>Reviewed revision</dt><dd><code>{detail.commit_sha || "Not recorded"}</code></dd></div><div><dt>State lineage</dt><dd><code>{detail.state_lineage || "Not recorded"}</code></dd></div>
                  <div><dt>State serial</dt><dd><code>{detail.state_serial ?? "Not recorded"}</code></dd></div><div><dt>Selected resources</dt><dd>{checkedFindings.length}</dd></div>
                </dl>
                <label className="block space-y-2"><span className="font-semibold">Review rationale</span><textarea rows={3} value={reviewing.rationale} onChange={event => setRestoreReview({ ...reviewing, rationale: event.target.value })} placeholder="Explain why the reviewed Terraform configuration should be restored." className="w-full" /></label>
                <fieldset className="divide-y divide-console-border">
                  <legend className="mb-2 text-xs text-console-text">Choose resources to restore in this plan</legend>
                  {workspaceFindings.map((finding) => (
                    <label key={finding.id} className="flex items-start gap-2 py-2 text-xs text-console-text">
                      <input type="checkbox" className="accent-console-accent" checked={Boolean(reviewing.fingerprints[finding.id])}
                        disabled={busyAction !== null}
                        onChange={(event) => {
                          const fingerprints = { ...reviewing.fingerprints };
                          if (event.target.checked) fingerprints[finding.id] = finding.fingerprint;
                          else delete fingerprints[finding.id];
                          setRestoreReview({ ...reviewing, fingerprints });
                        }} />
                      <span className="min-w-0 break-all font-mono">{finding.address}</span>
                    </label>
                  ))}
                </fieldset>
                {unselectedChanges.length > 0 && (
                  <div className="space-y-2 text-xs text-console-warning">
                    <div>
                      <p>The workspace plan would also change these unselected resources:</p>
                      <ul className="mt-1 list-disc space-y-1 pl-4">
                        {unselectedChanges.map(({ address }) => <li key={address} className="break-all font-mono">{address}</li>)}
                      </ul>
                    </div>
                    <label className="flex items-center gap-2 text-xs text-console-text cursor-pointer">
                      <input
                        type="checkbox"
                        className="accent-console-accent"
                        checked={reviewing.targeted}
                        disabled={busyAction !== null}
                        onChange={(event) => setRestoreReview({ ...reviewing, targeted: event.target.checked })}
                      />
                      <span>Restore only the selected resource(s) and leave other stack drift untouched</span>
                    </label>
                  </div>
                )}
                {!detail.state_lineage && <p className="text-xs text-console-warning">Sync a new scan to capture this workspace’s state identity.</p>}
                {staleSelections && <p role="alert" className="text-xs text-console-warning">The evidence changed. Reopen this review to see the latest findings.</p>}
                <div className="flex flex-wrap justify-end gap-2">
                  <button type="button" onClick={() => setRestoreReview(null)} disabled={busyAction !== null} className="rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text cursor-pointer">Cancel</button>
                  <button type="button" disabled={busyAction !== null || !config?.github_configured || !detail.state_lineage || checkedFindings.length === 0 || (unselectedChanges.length > 0 && !reviewing.targeted) || !!staleSelections}
                    className="rounded-md bg-console-primary px-3 py-1.5 text-xs font-semibold text-console-on-primary disabled:opacity-50 cursor-pointer"
                    onClick={() => void runAction("restore", async () => {
                      await api.restoreWorkspace({
                        rationale: reviewing.rationale,
                        selections: checkedFindings.map(({ id }) => ({ finding_id: id, fingerprint: reviewing.fingerprints[id] })),
                        targeted: reviewing.targeted,
                      });
                      setRestoreReview(null);
                      await loadDetail(detail.id);
                      await refreshList();
                      setBanner({
                        kind: "info",
                        text: reviewing.targeted
                          ? "Guarded targeted restore plan requested. Review in GitHub Actions before authorizing apply."
                          : "Workspace plan requested. Review the plan in GitHub Actions before authorizing apply.",
                      });
                    })}>
                    {busyAction === "restore"
                      ? "Requesting plan…"
                      : `Prepare ${reviewing.targeted ? "targeted " : ""}plan (${checkedFindings.length})`}
                  </button>
                </div>
              </section>
            )}
            {detail.remediations.filter(r => r.direction === "restore").slice(0, 1).map(rem => {
              const ci = rem.policy_result?.restore_ci;
              const phase = ci?.phase || rem.status;
              const labels: Record<string, string> = {
                dispatching: "Dispatching restore", queued: "Restore queued", running: "Restore in progress", awaiting_approval: "Restore awaiting approval",
                succeeded: "Restore applied and verified", failed: "Restore failed", blocked: "Restore blocked", lost: "Restore lost",
                plan_ready: "Restore plan ready",
              };
              return <section key={rem.id} aria-live="polite" className="mx-4 mt-4 rounded-md border border-console-border p-3 text-sm">
                <strong>{labels[phase] || phase}</strong>
                {rem.error && <p className="text-console-error">{rem.error}</p>}
                {ci?.step && !rem.error && <p>{ci.step}</p>}
                {ci?.revision_check && <p>Approved revision check: {ci.revision_check.status}</p>}
                {rem.github_run_url && <a className="underline" href={rem.github_run_url} target="_blank" rel="noreferrer">View GitHub Actions run</a>}
              </section>;
            })}
            {activeRestoreId && (
                <button type="button" disabled={busyAction !== null} className="mx-4 mt-4 rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text"
                  onClick={() => void runAction("restore-status", async () => {
                    await api.refreshRemediation(activeRestoreId);
                    await loadDetail(detail.id);
                    await refreshList();
                  })}>Refresh restore status</button>
            )}

          {!reviewing && <>
            <FindingDetailView key={detail.id}
              finding={detail}
              busyAction={busyAction}
              activeTrace={activeTrace}
              prevFindingId={prevFindingId}
              nextFindingId={nextFindingId}
              positionLabel={positionLabel}
              onNavigateFinding={(id) => { setSelectedId(id); setRestoreReview(null); }}
              onPrStatusChanged={async () => { await api.syncGitHub().catch(() => {}); await loadDetail(detail.id); await refreshList(); await refreshActivity().catch(() => {}); }}
              githubConfigured={config?.github_configured ?? false}
              demoMode={config?.demo_mode ?? false}
              onInvestigate={() =>
                runAction("investigate", async () => {
                  const updated = await api.investigate(detail.id);
                  setDetail(updated);
                  await refreshList();
                })
              }
              onRestore={(rationale) => {
                setRestoreReview({ anchor: detail.id, rationale, fingerprints: { [detail.id]: detail.fingerprint }, targeted: false });
                requestAnimationFrame(() => document.getElementById("restore-review-title")?.focus());
              }}
              onUpdateTerraform={(rationale, adoptionPaths, engineerPrompt) =>
                runAction("update", async () => {
                  const updated = await api.remediateUpdateTerraform(detail.id, {
                    decided_by: "engineer",
                    rationale,
                    expected_fingerprint: detail.fingerprint,
                    adoption_paths: adoptionPaths,
                    engineer_prompt: engineerPrompt,
                  });
                  setDetail(updated);
                  await refreshList();
                })
              }
              onReconcile={(payload) =>
                runAction("reconcile", async () => {
                  const res = await api.reconcileFinding(detail.id, {
                    decided_by: "engineer",
                    rationale: payload.rationale,
                    expected_fingerprint: detail.fingerprint,
                    decision_version: payload.decision_version,
                    engineer_prompt: payload.engineer_prompt,
                    confirm_full_resource_restore: payload.confirm_full_resource_restore,
                    approved_full_fields: payload.approved_full_fields,
                    selections: payload.selections,
                  });
                  setDetail(res.finding);
                  await refreshList();
                  const extra = res.next_steps.length ? ` Next: ${res.next_steps.join(" ")}` : "";
                  const queued = res.executed_lanes.includes("restore_aws") &&
                    res.finding.remediations.some(r => r.policy_result?.restore_ci?.phase === "queued");
                  const message = [res.summary, res.submission_error, queued && "Waiting for GitHub Actions.", extra.trim()].filter(Boolean).join(" ");
                  setBanner({ kind: res.submission_error ? "error" : "info", text: message });
                })
              }
              onRevisionSaved={async () => { await loadDetail(detail.id); await refreshList(); }}
              onReapproveRemediation={(remId, headSha, baseSha, note) =>
                runAction("reapprove", async () => {
                  const res = await api.reapproveRemediation(remId, {
                    decided_by: "engineer",
                    rationale: note ?? "",
                    expected_head_sha: headSha,
                    expected_base_sha: baseSha,
                  });
                  if (res.finding) {
                    setDetail(res.finding);
                  } else {
                    await loadDetail(detail.id);
                  }
                  await refreshList();
                  setBanner({ kind: "info", text: res.message });
                })
              }
              onVerify={(simulateClean) =>
                runAction("verify", async () => {
                  const updated = await api.verify(detail.id, simulateClean);
                  setDetail(updated);
                  if (!simulateClean) {
                    await refreshActivity();
                  }
                  await refreshList();
                  setBanner({
                    kind: "info",
                    text: simulateClean
                      ? (updated.status === "resolved"
                        ? "Local preview verified clean (demo mode)."
                        : "Local preview verification still sees drift.")
                      : "Verification run dispatched to GitHub Actions.",
                  });
                })
              }
              onInspectTrace={() => {
                setTraceFindingFilter(detail.id);
                setActivePage("activity");
                void refreshActivity().catch(() => {});
              }}
            />

          </>}
          </> : <EmptyState loading title="Loading finding…" />}
        </main>)}
    </ConsoleShell>
  );
}

export default App;
