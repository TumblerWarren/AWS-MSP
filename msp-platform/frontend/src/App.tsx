import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { X } from "lucide-react";
import { api, errorMessage, type SessionStatus } from "./api";
import { ConsoleShell, type ConsolePage } from "./components/ConsoleShell";
import { Breadcrumbs, EmptyState } from "./components/ConsoleUI";
import { LoginPage } from "./components/LoginPage";
import { ScanProgressBar } from "./components/ScanProgressBar";
import type { RestoreReviewState } from "./components/RestoreReview";
import { useActivityPolling } from "./hooks/useActivityPolling";
import { filterAndSortFindings, type InboxFilters } from "./utils/findingsFilter";
import type {
  FindingDetail,
  FindingSummary,
  ModelTrace,
  PlatformConfig,
  ScanProgress,
} from "./types";

const FindingsPage = lazy(() => import("./components/FindingsPage"));
const FindingDetailView = lazy(() => import("./components/FindingDetail"));
const ActivityPage = lazy(() => import("./components/ActivityPage"));
const HistoryPage = lazy(() => import("./components/HistoryPage"));
const RepositoryPage = lazy(() =>
  import("./components/RepositoryPage").then(mod => ({ default: mod.RepositoryPage })),
);
const ModelSettingsPage = lazy(() => import("./components/ModelSettingsPage"));
const CredentialsPage = lazy(() => import("./components/CredentialsPage"));
const RestoreReview = lazy(() => import("./components/RestoreReview"));

const CONSOLE_PAGES: readonly ConsolePage[] = [
  "inbox",
  "activity",
  "repositories",
  "history",
  "models",
  "credentials",
];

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
  const pageCandidate = raw as ConsolePage;
  if (CONSOLE_PAGES.includes(pageCandidate)) {
    return { page: pageCandidate, findingId: null };
  }
  return { page: "inbox", findingId: null };
}

function buildLocationHash(page: ConsolePage, findingId: string | null): string {
  if (page === "inbox" && findingId) {
    return `#/findings/${encodeURIComponent(findingId)}`;
  }
  return `#/${page}`;
}

export function App() {
  const [session, setSession] = useState<SessionStatus | null>(null);
  const [sessionError, setSessionError] = useState("");
  const [checkNonce, setCheckNonce] = useState(0);

  useEffect(() => {
    let active = true;
    function expireSession() {
      setSession({ required: true, authenticated: false });
    }
    try {
      window.localStorage.removeItem("msp_api_token");
    } catch {
      // Browser storage may be unavailable.
    }
    window.addEventListener("msp-session-expired", expireSession);
    setSessionError("");
    api
      .session()
      .then(currentSession => {
        if (active) setSession(currentSession);
      })
      .catch(() => {
        if (active) setSessionError("Could not reach MSP. Try again.");
      });
    return () => {
      active = false;
      window.removeEventListener("msp-session-expired", expireSession);
    };
  }, [checkNonce]);

  if (session?.authenticated) {
    return (
      <Dashboard
        onLogout={
          session.required
            ? async () => {
                setSession(await api.logout());
              }
            : undefined
        }
      />
    );
  }

  return (
    <LoginPage
      session={session}
      sessionError={sessionError}
      onRetrySession={() => setCheckNonce(n => n + 1)}
      onSignedIn={setSession}
    />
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
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [restoreReview, setRestoreReview] = useState<RestoreReviewState | null>(null);
  const [applyReview, setApplyReview] = useState<{
    id: string;
    result: Awaited<ReturnType<typeof api.restoreApplyReview>>;
  } | null>(null);
  const [approvedRestoreIds, setApprovedRestoreIds] = useState<string[]>([]);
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
  const selectedIdRef = useRef<string | null>(selectedId);

  useEffect(() => {
    selectedIdRef.current = selectedId;
  }, [selectedId]);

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
      setDecisionError(null);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  // Auto-dismiss transient info banners; persist errors and info banners containing "Next:"
  useEffect(() => {
    if (!banner || banner.kind !== "info" || banner.text.includes("Next:")) return;
    const timer = window.setTimeout(() => setBanner(null), 6000);
    return () => window.clearTimeout(timer);
  }, [banner]);

  const refreshList = useCallback(async (preserveSelection = true) => {
    const [cfg, list] = await Promise.all([api.config(), api.listFindings()]);
    setConfig(cfg);
    setFindings(list);
    const currentSelected = selectedIdRef.current;
    if (!preserveSelection || (currentSelected && !list.some(f => f.id === currentSelected))) {
      setSelectedId(null);
    }
  }, []);

  const loadDetail = useCallback(async (id: string) => {
    const d = await api.getFinding(id);
    setDetail(d);
  }, []);

  const refreshActivity = useCallback(async () => {
    const [scans, traces] = await Promise.all([api.listScans(), api.listTraces()]);
    setAllScans(scans);
    setModelTraces(traces);
    if (scans.length > 0) {
      setActiveScan(scans[0]);
    }
  }, []);

  useEffect(() => {
    refreshList(true)
      .catch(err => setBanner({ kind: "error", text: errorMessage(err, "Could not load workspace data.") }))
      .finally(() => setLoading(false));
    refreshActivity().catch(() => {});
  }, [refreshList, refreshActivity]);

  const { activeRestoreId } = useActivityPolling({
    activePage,
    busyAction,
    selectedId,
    detail,
    activeScan,
    setActiveScan,
    setAllScans,
    setModelTraces,
    setDetail,
    setBanner,
    refreshList,
    loadDetail,
    prevSyncedCountRef: prevSyncedCount,
  });

  useEffect(() => {
    setDecisionError(null);
    if (selectedId) {
      let current = true;
      api
        .getFinding(selectedId)
        .then(result => {
          if (current) setDetail(result);
        })
        .catch(err => {
          if (current) setBanner({ kind: "error", text: errorMessage(err, "Could not load finding details.") });
        });
      return () => {
        current = false;
      };
    } else {
      setDetail(null);
    }
  }, [selectedId]);

  async function runAction(name: string, fn: () => Promise<void>, options?: { onError?: (msg: string) => void }) {
    setBusyAction(name);
    if (!options?.onError) setBanner(null);
    try {
      await fn();
    } catch (err) {
      const msg = errorMessage(err);
      if (options?.onError) options.onError(msg);
      else setBanner({ kind: "error", text: msg });
    } finally {
      setBusyAction(null);
    }
  }

  function navigate(page: ConsolePage) {
    setActivePage(page);
    if (page === "inbox") {
      setSelectedId(null);
      setRestoreReview(null);
      setDecisionError(null);
    }
    if (page === "activity") {
      setTraceFindingFilter(null);
      void refreshActivity().catch(() => {});
    }
  }

  async function triggerScan(options?: { repo?: string; target_id?: string }) {
    await runAction("scan", async () => {
      const result = await api.triggerScan(options);
      prevSyncedCount.current = 0;
      if (result.scan) {
        setActiveScan(result.scan);
        setScanDismissed(false);
        setAllScans(previous => [
          result.scan!,
          ...previous.filter(scan => scan.correlation_id !== result.scan!.correlation_id),
        ]);
      }
      await refreshList(true);
      setBanner({ kind: "info", text: result.message });
    });
  }

  const orderedVisibleFindings = useMemo(() => filterAndSortFindings(findings, inboxFilters), [findings, inboxFilters]);
  const selectedIndex = selectedId ? orderedVisibleFindings.findIndex(f => f.id === selectedId) : -1;
  const prevFindingId = selectedIndex > 0 ? orderedVisibleFindings[selectedIndex - 1].id : null;
  const nextFindingId =
    selectedIndex >= 0 && selectedIndex + 1 < orderedVisibleFindings.length
      ? orderedVisibleFindings[selectedIndex + 1].id
      : null;
  const positionLabel =
    selectedIndex >= 0 && orderedVisibleFindings.length > 1
      ? `${selectedIndex + 1} / ${orderedVisibleFindings.length}`
      : null;
  const activeTrace = selectedId ? modelTraces.find(t => t.finding_id === selectedId) ?? null : null;
  const reviewing = restoreReview?.anchor === detail?.id ? restoreReview : null;

  const pageFallback = (
    <main className="console-page">
      <EmptyState loading title="Loading view…" />
    </main>
  );

  return (
    <ConsoleShell
      page={activePage}
      onNavigate={navigate}
      region={config?.aws_region}
      findingCount={findings.filter(f => f.status !== "resolved").length}
      activityRunning={activeScan?.status === "running" || modelTraces.some(t => t.status === "running")}
      busy={busyAction !== null}
      onLogout={onLogout ? () => void runAction("logout", onLogout) : undefined}
    >
      {banner && (
        <div role={banner.kind === "error" ? "alert" : "status"} className={`console-flashbar ${banner.kind}`}>
          <span>{banner.text}</span>
          <button
            type="button"
            className="console-icon-button"
            aria-label="Dismiss notification"
            onClick={() => {
              setBanner(null);
              document.getElementById("console-content")?.focus();
            }}
          >
            <X aria-hidden="true" />
          </button>
        </div>
      )}

      {activeScan && !scanDismissed && (
        <ScanProgressBar
          scan={activeScan}
          compact={activePage !== "inbox"}
          onOpenActivity={() => navigate("activity")}
          onDismiss={() => setScanDismissed(true)}
        />
      )}

      <Suspense fallback={pageFallback}>
        {activePage === "models" && (
          <ModelSettingsPage
            key={config ? `${config.strands_model_id}:${config.patcher_model_id}` : "models-empty"}
            config={config}
            loading={loading}
            busy={busyAction !== null}
            onCancel={() => navigate("inbox")}
            onSaved={updated => {
              setConfig(updated);
              navigate("inbox");
              setBanner({ kind: "info", text: "Model choices saved for new investigations and IaC patches." });
            }}
          />
        )}

        {activePage === "credentials" && (
          <CredentialsPage
            key={config ? `${config.aws_region}:${config.investigator_role_arn ?? ""}` : "creds-empty"}
            config={config}
            busy={busyAction !== null}
            onCancel={() => navigate("inbox")}
            onSaved={(updated, message) => {
              setConfig(updated);
              navigate("inbox");
              setBanner({ kind: "info", text: message });
            }}
          />
        )}

        {activePage === "history" && (
          <HistoryPage
            onOpen={id => {
              setSelectedId(id);
              setActivePage("inbox");
            }}
          />
        )}

        {activePage === "repositories" && (
          <RepositoryPage
            config={config}
            scanBusy={busyAction !== null || activeScan?.status === "running"}
            onScanTarget={targetId => void triggerScan({ target_id: targetId })}
          />
        )}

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

        {activePage === "inbox" &&
          (!selectedId ? (
            <FindingsPage
              findings={findings}
              loading={loading}
              scan={activeScan}
              busy={busyAction !== null}
              filters={inboxFilters}
              onFiltersChange={setInboxFilters}
              onOpen={setSelectedId}
              onScan={repo => void triggerScan(repo ? { repo } : undefined)}
              onSync={() =>
                void runAction("sync", async () => {
                  const result = await api.syncGitHub();
                  await refreshList(true);
                  await refreshActivity();
                  setBanner({ kind: "info", text: result.message });
                })
              }
              onRefresh={() => void runAction("refresh", () => refreshList(true))}
            />
          ) : (
            <main className="console-finding-page">
              <Breadcrumbs
                current={reviewing ? "Review workspace restore" : detail?.address ?? "Finding details"}
                parent="Drift Inbox"
                onInbox={() => {
                  setSelectedId(null);
                  setRestoreReview(null);
                  setDecisionError(null);
                }}
              />
              {detail?.id === selectedId ? (
                <>
                  {reviewing && (
                    <RestoreReview
                      detail={detail}
                      findings={findings}
                      reviewing={reviewing}
                      githubConfigured={Boolean(config?.github_configured)}
                      busy={busyAction !== null}
                      onChange={setRestoreReview}
                      onCancel={() => {
                        setRestoreReview(null);
                        requestAnimationFrame(() => document.getElementById("console-content")?.focus());
                      }}
                      onSubmitted={async targeted => {
                        setRestoreReview(null);
                        await loadDetail(detail.id);
                        await refreshList(true);
                        setBanner({
                          kind: "info",
                          text: targeted
                            ? "Guarded targeted restore plan requested. Next: review the plan in GitHub Actions before authorizing apply."
                            : "Workspace plan requested. Next: review the plan in GitHub Actions before authorizing apply.",
                        });
                        requestAnimationFrame(() => document.getElementById("console-content")?.focus());
                      }}
                    />
                  )}

                  {detail.remediations
                    .filter(r => r.direction === "restore")
                    .slice(0, 1)
                    .map(rem => {
                      const ci = rem.policy_result?.restore_ci;
                      const phase = ci?.phase || rem.status;
                      const labels: Record<string, string> = {
                        dispatching: "Dispatching restore",
                        queued: "Restore queued",
                        running: "Restore in progress",
                        awaiting_approval: "Restore apply requires engineer approval",
                        succeeded: "Restore applied and verified",
                        failed: "Restore failed",
                        blocked: "Restore blocked",
                        lost: "Restore lost",
                        plan_ready: "Restore plan ready",
                      };
                      const review = applyReview?.id === rem.id ? applyReview.result : null;
                      const approved = approvedRestoreIds.includes(rem.id);
                      return (
                        <section
                          key={rem.id}
                          aria-live="polite"
                          className="mx-4 mt-4 rounded-md border border-console-border p-3 text-sm"
                        >
                          <strong>{labels[phase] || phase}</strong>
                          {rem.error && <p className="text-console-error">{rem.error}</p>}
                          {ci?.step && !rem.error && <p>{ci.step}</p>}
                          {ci?.revision_check && <p>Approved revision check: {ci.revision_check.status}</p>}
                          {rem.github_run_url && (
                            <a className="underline" href={rem.github_run_url} target="_blank" rel="noreferrer">
                              View GitHub Actions run
                            </a>
                          )}
                          {phase === "awaiting_approval" && ci?.runner === "central" && (
                            <div className="mt-2 space-y-2">
                              {approved ? (
                                <p>MSP approval recorded. Complete the sandbox deployment review in GitHub Actions.</p>
                              ) : review ? (
                                <>
                                  <p>Review the gated plan in GitHub Actions before approving this workflow attempt.</p>
                                  <p>Attempt {review.review.run_attempt} at revision <code>{review.review.revision}</code></p>
                                  <p className="break-all">Plan SHA-256 <code>{review.review.artifact_sha}</code></p>
                                  <button
                                    type="button"
                                    disabled={busyAction !== null}
                                    className="rounded-md bg-console-primary px-3 py-1.5 text-console-on-primary"
                                    onClick={() => void runAction("restore-approve", async () => {
                                      await api.approveRestoreApply(rem.id, review.reviewed_manifest_sha);
                                      setApplyReview(null);
                                      setApprovedRestoreIds(ids => [...ids, rem.id]);
                                    })}
                                  >
                                    Approve apply
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  disabled={busyAction !== null}
                                  className="rounded-md border border-console-border px-3 py-1.5"
                                  onClick={() => void runAction("restore-apply-review", async () => {
                                    setApplyReview({ id: rem.id, result: await api.restoreApplyReview(rem.id) });
                                  })}
                                >
                                  Load apply review
                                </button>
                              )}
                            </div>
                          )}
                        </section>
                      );
                    })}

                  {activeRestoreId && (
                    <button
                      type="button"
                      disabled={busyAction !== null}
                      className="mx-4 mt-4 rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text"
                      onClick={() =>
                        void runAction("restore-status", async () => {
                          await api.refreshRemediation(activeRestoreId);
                          await loadDetail(detail.id);
                          await refreshList(true);
                        })
                      }
                    >
                      Refresh restore status
                    </button>
                  )}

                  {!reviewing && (
                    <FindingDetailView
                      key={detail.id}
                      finding={detail}
                      busyAction={busyAction}
                      activeTrace={activeTrace}
                      prevFindingId={prevFindingId}
                      nextFindingId={nextFindingId}
                      positionLabel={positionLabel}
                      decisionError={decisionError}
                      onClearDecisionError={() => setDecisionError(null)}
                      onNavigateFinding={id => {
                        setSelectedId(id);
                        setRestoreReview(null);
                        setDecisionError(null);
                      }}
                      onPrStatusChanged={async () => {
                        await api.syncGitHub().catch(() => {});
                        await loadDetail(detail.id);
                        await refreshList(true);
                        await refreshActivity().catch(() => {});
                      }}
                      githubConfigured={config?.github_configured ?? false}
                      demoMode={config?.demo_mode ?? false}
                      onInvestigate={() =>
                        void runAction("investigate", async () => {
                          const updated = await api.investigate(detail.id);
                          setDetail(updated);
                          await refreshList(true);
                        })
                      }
                      onRestore={rationale => {
                        setRestoreReview({
                          anchor: detail.id,
                          rationale,
                          fingerprints: { [detail.id]: detail.fingerprint },
                          targeted: false,
                        });
                      }}
                      onUpdateTerraform={(rationale, adoptionPaths, engineerPrompt, acknowledgedHighRisk) =>
                        void runAction(
                          "update",
                          async () => {
                            setDecisionError(null);
                            const updated = await api.remediateUpdateTerraform(detail.id, {
                              decided_by: "engineer",
                              rationale,
                              expected_fingerprint: detail.fingerprint,
                              adoption_paths: adoptionPaths,
                              engineer_prompt: engineerPrompt,
                              acknowledged_high_risk: acknowledgedHighRisk,
                            });
                            setDetail(updated);
                            await refreshList(true);
                          },
                          { onError: setDecisionError },
                        )
                      }
                      onReconcile={payload =>
                        void runAction(
                          "reconcile",
                          async () => {
                            setDecisionError(null);
                            const res = await api.reconcileFinding(detail.id, {
                              decided_by: "engineer",
                              rationale: payload.rationale,
                              expected_fingerprint: detail.fingerprint,
                              decision_version: payload.decision_version,
                              engineer_prompt: payload.engineer_prompt,
                              confirm_full_resource_restore: payload.confirm_full_resource_restore,
                              approved_full_fields: payload.approved_full_fields,
                              approved_companions: payload.approved_companions,
                              acknowledged_high_risk: payload.acknowledged_high_risk,
                              selections: payload.selections,
                            });
                            setDetail(res.finding);
                            await refreshList(true);
                            const extra = res.next_steps.length ? ` Next: ${res.next_steps.join(" ")}` : "";
                            const queued =
                              res.executed_lanes.includes("restore_aws") &&
                              res.finding.remediations.some(r => r.policy_result?.restore_ci?.phase === "queued");
                            const message = [
                              res.summary,
                              res.submission_error,
                              queued && "Waiting for GitHub Actions.",
                              extra.trim(),
                            ]
                              .filter(Boolean)
                              .join(" ");
                            setBanner({ kind: res.submission_error ? "error" : "info", text: message });
                          },
                          { onError: setDecisionError },
                        )
                      }
                      onRevisionSaved={async () => {
                        await loadDetail(detail.id);
                        await refreshList(true);
                      }}
                      onReapproveRemediation={(remId, headSha, baseSha, note) =>
                        void runAction("reapprove", async () => {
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
                          await refreshList(true);
                          setBanner({ kind: "info", text: res.message });
                        })
                      }
                      onVerify={simulateClean =>
                        void runAction("verify", async () => {
                          const updated = await api.verify(detail.id, simulateClean);
                          setDetail(updated);
                          if (!simulateClean) {
                            await refreshActivity();
                          }
                          await refreshList(true);
                          setBanner({
                            kind: "info",
                            text: simulateClean
                              ? updated.status === "resolved"
                                ? "Local preview verified clean (demo mode)."
                                : "Local preview verification still sees drift."
                              : "Drift verification run dispatched to GitHub Actions.",
                          });
                        })
                      }
                      onInspectTrace={() => {
                        setTraceFindingFilter(detail.id);
                        setActivePage("activity");
                        void refreshActivity().catch(() => {});
                      }}
                    />
                  )}
                </>
              ) : (
                <EmptyState loading title="Loading finding…" />
              )}
            </main>
          ))}
      </Suspense>
    </ConsoleShell>
  );
}

export default App;
