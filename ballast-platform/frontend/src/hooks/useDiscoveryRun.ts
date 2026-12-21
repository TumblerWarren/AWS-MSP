import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, errorMessage } from "../api";
import type { DiscoveryRun } from "../types";

const POLL_MS = 3000;

export interface DiscoveryRunState {
  /** The newest run, running or finished. Null until one exists. */
  run: DiscoveryRun | null;
  /** True while the start request is in flight or the newest run is still running. */
  active: boolean;
  error: string | null;
  start: (scope?: { account_id?: string; region?: string }) => Promise<void>;
  dismissError: () => void;
}

/**
 * Starts unmanaged-resource discovery and follows the newest run. While a run is active it is polled every 3 seconds,
 * and `onFinished` runs once it ends so that the caller can reload the findings it created or resolved.
 */
export function useDiscoveryRun(onFinished: () => Promise<void> | void): DiscoveryRunState {
  const [run, setRun] = useState<DiscoveryRun | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const onFinishedRef = useRef(onFinished);

  useEffect(() => {
    onFinishedRef.current = onFinished;
  }, [onFinished]);

  const loadLatest = useCallback(async () => {
    const runs = await api.listDiscoveryRuns();
    const newest = [...runs].sort((a, b) => b.started_at.localeCompare(a.started_at))[0] ?? null;
    setRun(newest);
  }, []);

  useEffect(() => {
    loadLatest().catch(() => {
      // The inbox works without the run summary.
    });
  }, [loadLatest]);

  const runningId = run?.status === "running" ? run.id : null;
  useEffect(() => {
    if (!runningId) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const updated = await api.getDiscoveryRun(runningId);
        if (cancelled) return;
        setRun(updated);
        if (updated.status !== "running") await onFinishedRef.current();
      } catch {
        // transient poll error; next interval will retry
      }
    };
    const timer = window.setInterval(() => void poll(), POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [runningId]);

  const start = useCallback(async (scope?: { account_id?: string; region?: string }) => {
    setStarting(true);
    setError(null);
    try {
      const { run_id } = await api.startDiscovery(scope);
      setRun(await api.getDiscoveryRun(run_id));
    } catch (err) {
      setError(errorMessage(err, "Could not start discovery."));
      // 409: a run is already active. Follow it instead of showing a stale summary.
      if (err instanceof ApiError && err.status === 409) await loadLatest().catch(() => {});
    } finally {
      setStarting(false);
    }
  }, [loadLatest]);

  return { run, active: starting || runningId !== null, error, start, dismissError: () => setError(null) };
}
