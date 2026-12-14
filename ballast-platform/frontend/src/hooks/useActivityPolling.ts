import { useEffect, useRef } from "react";
import { api } from "../api";
import type { ConsolePage } from "../components/ConsoleShell";
import type { FindingDetail, ModelTrace, ScanProgress } from "../types";

interface BannerState {
  kind: "info" | "error";
  text: string;
}

interface UseActivityPollingOptions {
  activePage: ConsolePage;
  busyAction: string | null;
  selectedId: string | null;
  detail: FindingDetail | null;
  activeScan: ScanProgress | null;
  setActiveScan: React.Dispatch<React.SetStateAction<ScanProgress | null>>;
  setAllScans: React.Dispatch<React.SetStateAction<ScanProgress[]>>;
  setModelTraces: React.Dispatch<React.SetStateAction<ModelTrace[]>>;
  setDetail: React.Dispatch<React.SetStateAction<FindingDetail | null>>;
  setBanner: React.Dispatch<React.SetStateAction<BannerState | null>>;
  refreshList: (preserveSelection?: boolean) => Promise<void>;
  loadDetail: (id: string) => Promise<void>;
  prevSyncedCountRef: React.MutableRefObject<number>;
}

/**
 * Coordinates background polling for active drift scans, Activity traces, and
 * active workspace restores without stale closures.
 */
export function useActivityPolling({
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
  prevSyncedCountRef,
}: UseActivityPollingOptions) {
  // Keep latest activeScan in a ref so the Activity poller always observes
  // up-to-date scan state without restarting its interval on every poll tick.
  const activeScanRef = useRef<ScanProgress | null>(activeScan);
  useEffect(() => {
    activeScanRef.current = activeScan;
  }, [activeScan]);

  // 1. Poll active drift scan every 3s and auto-refresh Drift Inbox as targets finish syncing.
  const activeScanId = activeScan?.status === "running" ? activeScan.correlation_id : null;
  useEffect(() => {
    if (!activeScanId) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const updated = await api.pollScan(activeScanId);
        if (cancelled) return;
        setActiveScan(updated);
        setAllScans(prev => [updated, ...prev.filter(s => s.correlation_id !== updated.correlation_id)]);
        const syncedNow = updated.targets.filter(t => t.status === "synced").length;
        if (syncedNow > prevSyncedCountRef.current || updated.status !== "running") {
          prevSyncedCountRef.current = syncedNow;
          await refreshList(true);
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
  }, [activeScanId, selectedId, refreshList, loadDetail, setActiveScan, setAllScans, prevSyncedCountRef]);

  // 2. Refresh AI model traces & scan list while on the Activity page or when an AI action is busy.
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
          const prevScan = activeScanRef.current;
          const wasRunning =
            prevScan?.correlation_id === latest.correlation_id && prevScan.status === "running";
          setActiveScan(latest);
          if (wasRunning && latest.status !== "running") {
            await refreshList(true);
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
  }, [activePage, aiBusy, refreshList, setActiveScan, setAllScans, setModelTraces]);

  // 3. Auto-poll active workspace restore status every 6 seconds.
  const activeRestoreId = detail?.remediations.find(
    remediation =>
      remediation.direction === "restore" &&
      remediation.correlation_id.startsWith("restore-") &&
      ["dispatching", "running", "awaiting_approval"].includes(remediation.status),
  )?.id;
  const detailId = detail?.id;

  useEffect(() => {
    if (!activeRestoreId || !detailId) return;
    let cancelled = false;
    let timer: number | undefined;
    const poll = async () => {
      try {
        const updatedRem = await api.refreshRemediation(activeRestoreId);
        if (cancelled) return;
        setDetail(current =>
          current?.id === detailId
            ? {
                ...current,
                remediations: current.remediations.map(r => (r.id === updatedRem.id ? updatedRem : r)),
              }
            : current,
        );
        if (!["dispatching", "running", "awaiting_approval"].includes(updatedRem.status)) {
          const failed = ["blocked", "failed", "lost"].includes(updatedRem.status);
          setBanner({
            kind: failed ? "error" : "info",
            text:
              updatedRem.error ||
              (updatedRem.status === "succeeded" ? "Restore applied and verified." : "Restore plan ready."),
          });
          await loadDetail(detailId);
          await refreshList(true);
          return;
        }
      } catch {
        if (!cancelled) {
          setBanner({ kind: "error", text: "Restore status unavailable. Retrying GitHub Actions." });
        }
      }
      if (!cancelled) timer = window.setTimeout(() => void poll(), 6000);
    };
    void poll();
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [activeRestoreId, detailId, loadDetail, refreshList, setBanner, setDetail]);

  return { activeRestoreId };
}
