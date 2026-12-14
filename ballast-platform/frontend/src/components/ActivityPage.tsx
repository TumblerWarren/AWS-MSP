import { useEffect, useState } from "react";
import {
  Bot,
  ExternalLink,
  MessageSquareCode,
  Play,
  RefreshCw,
  Terminal,
  Wrench,
} from "lucide-react";
import type { ModelTrace, ScanProgress } from "../types";
import { Breadcrumbs, ConsoleTabs, CopyableCode, Status } from "./ConsoleUI";

interface Props {
  scans: ScanProgress[];
  traces: ModelTrace[];
  initialFindingFilter?: string | null;
  onRefresh: () => void;
  onTriggerScan: () => void;
  busyAction: string | null;
}

export function ActivityPage({
  scans,
  traces,
  initialFindingFilter,
  onRefresh,
  onTriggerScan,
  busyAction,
}: Props) {
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [traceTab, setTraceTab] = useState<"prompt" | "reply" | "steps">("prompt");
  const [findingFilter, setFindingFilter] = useState<string>(initialFindingFilter ?? "");

  useEffect(() => {
    setFindingFilter(initialFindingFilter ?? "");
  }, [initialFindingFilter]);

  const filteredTraces = findingFilter
    ? traces.filter(
        t =>
          t.finding_id === findingFilter ||
          t.finding_address.toLowerCase().includes(findingFilter.toLowerCase()),
      )
    : traces;

  const selectedTrace = filteredTraces.find(t => t.id === selectedTraceId) ?? filteredTraces[0] ?? null;
  const activeScan = scans[0] ?? null;

  return (
    <main className="console-page console-fade-in">
      <Breadcrumbs current="Activity and model traces" />
      <div className="activity-console">
        {/* Page Header */}
        <header className="console-page-header">
          <div>
            <h1 className="text-base font-semibold text-console-text flex items-center gap-2">
              Activity and model traces
            </h1>
            <p className="text-console-secondary mt-2">
              Track deployment target scans and inspect the model requests behind each investigation.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onTriggerScan}
              disabled={busyAction !== null}
              className="console-button console-primary"
            >
              <Play className="w-3 h-3" aria-hidden="true" />
              Run drift scan
            </button>
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex items-center gap-1.5 rounded-md border border-console-border bg-console-surface px-2.5 py-1.5 text-xs font-medium text-console-text hover:bg-console-selected cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              Refresh
            </button>
          </div>
        </header>

        {/* Section 1: Drift Scan Live Progress */}
        <section className="rounded-console border border-console-border bg-console-surface p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-console-success" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-console-text">Drift scan activity</h2>
            </div>
            {activeScan && (
              <span className="inline-flex items-center gap-2 font-mono text-xs text-console-secondary">
                <CopyableCode value={activeScan.correlation_id} label="scan correlation ID" />
                <span>· {activeScan.progress_pct}%</span>
              </span>
            )}
          </div>

          {!activeScan ? (
            <div className="rounded-console border border-dashed border-console-border bg-console-inset p-6 text-center text-xs text-console-secondary">
              No drift scan has run in this session yet. Click{" "}
              <span className="text-console-text font-medium">Run drift scan</span> above to scan and sync all verified deployment targets.
            </div>
          ) : (
            <div className="space-y-4">
              {/* Progress Bar */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="text-console-text font-medium">{activeScan.message}</span>
                  <span className="font-mono text-console-secondary shrink-0">
                    {activeScan.completed_count}/{activeScan.total_count} target(s) · {activeScan.findings_ingested} finding(s)
                  </span>
                </div>
                <div
                  className="h-2 w-full rounded-full bg-console-selected overflow-hidden"
                  role="progressbar"
                  aria-label="Drift scan progress"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={activeScan.progress_pct}
                >
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${
                      activeScan.status === "failed"
                        ? "bg-console-error"
                        : activeScan.status === "partial_failure"
                          ? "bg-console-warning"
                          : "bg-console-accent"
                    }`}
                    style={{ width: `${Math.max(5, Math.min(100, activeScan.progress_pct))}%` }}
                  />
                </div>
              </div>

              {/* Per-target cards */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {activeScan.targets.map((t, idx) => (
                  <div
                    key={`${t.repo}:${t.root_dir ?? "default"}:${t.workspace ?? "default"}:${t.target_id ?? idx}`}
                    className="rounded-console border border-console-border bg-console-inset p-3.5 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-console-text break-all">{t.label}</span>
                      <Status value={t.status} />
                    </div>
                    <div className="font-mono text-xs text-console-secondary break-all">
                      {t.repo} / {t.root_dir ?? "."}
                      {t.workspace && t.workspace !== "default" ? ` · ${t.workspace}` : ""}
                    </div>
                    <div className="flex items-center justify-between gap-2 text-xs font-mono">
                      <span className="text-console-secondary break-words">
                        {t.status === "synced"
                          ? `${t.findings_count} drift finding(s)`
                          : t.error ?? "Waiting for Ballast worker / GitHub Actions..."}
                      </span>
                      {t.run_url && (
                        <a
                          href={t.run_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-console-accent hover:text-console-accent shrink-0"
                        >
                          #{t.run_number ?? "run"} <ExternalLink className="w-3 h-3" aria-hidden="true" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* Live Step-by-step Log */}
              <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
                <div className="border-b border-console-border bg-console-surface px-3.5 py-2 text-xs font-mono text-console-secondary">
                  Live scan step log
                </div>
                <div className="max-h-48 overflow-y-auto divide-y divide-console-border font-mono text-xs">
                  {activeScan.steps.map((step, idx) => (
                    <div key={idx} className="px-3.5 py-1.5 flex items-start gap-3">
                      <span className="text-console-secondary shrink-0">
                        {new Date(step.time).toLocaleTimeString()}
                      </span>
                      <span className="text-console-text break-words">{step.message}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Section 2: AI Model Analysis Inspector */}
        <section className="rounded-console border border-console-border bg-console-surface overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-console-border px-5 py-3.5">
            <div className="flex items-center gap-2">
              <MessageSquareCode className="w-4 h-4 text-console-accent" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-console-text">Model traces</h2>
              <span className="font-mono text-xs text-console-secondary">({filteredTraces.length})</span>
            </div>
            <div className="flex items-center gap-2">
              <label htmlFor="trace-filter-input" className="sr-only">
                Filter model traces by finding ID or address
              </label>
              <input
                id="trace-filter-input"
                type="text"
                value={findingFilter}
                onChange={e => setFindingFilter(e.target.value)}
                placeholder="Filter by finding ID or address…"
                className="rounded-md border border-console-border bg-console-inset px-2.5 py-1 text-xs font-mono text-console-text placeholder:text-console-secondary"
              />
              {findingFilter && (
                <button
                  type="button"
                  onClick={() => setFindingFilter("")}
                  className="text-xs text-console-secondary hover:text-console-text cursor-pointer"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          {filteredTraces.length === 0 ? (
            <div className="p-8 text-center text-xs text-console-secondary">
              No model analysis runs recorded yet. Open a finding in the Drift Inbox and click{" "}
              <span className="text-console-text font-medium">Investigate with AI</span> or{" "}
              <span className="text-console-text font-medium">Update IaC</span> to inspect the exact prompt sent and reply received.
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[460px]">
              {/* Trace List */}
              <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-console-border divide-y divide-console-border max-h-[600px] overflow-y-auto">
                {filteredTraces.map(tr => {
                  const active = selectedTrace?.id === tr.id;
                  return (
                    <button
                      key={tr.id}
                      type="button"
                      onClick={() => setSelectedTraceId(tr.id)}
                      aria-pressed={active}
                      className={`w-full text-left px-4 py-3 space-y-1 transition cursor-pointer ${
                        active ? "bg-console-surface border-l-2 border-l-console-accent" : "hover:bg-console-surface"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-console-text">
                          {tr.kind === "investigation" ? (
                            <Bot className="w-3.5 h-3.5 text-console-success" aria-hidden="true" />
                          ) : (
                            <Wrench className="w-3.5 h-3.5 text-console-accent" aria-hidden="true" />
                          )}
                          {tr.kind === "investigation" ? "Investigation" : "IaC Patcher"}
                        </span>
                        <Status value={tr.status} />
                      </div>
                      <div className="font-mono text-xs text-console-text break-all">{tr.finding_address || tr.finding_id}</div>
                      <div className="flex items-center justify-between font-mono text-xs text-console-secondary gap-2">
                        <span className="truncate">{tr.model_id}</span>
                        <span className="shrink-0">{new Date(tr.created_at).toLocaleTimeString()}</span>
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Trace Detail Inspector */}
              {selectedTrace && (
                <div className="lg:col-span-8 flex flex-col">
                  <div className="border-b border-console-border px-5 py-3 flex flex-wrap items-center justify-between gap-2 bg-console-inset">
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-mono text-xs font-semibold text-console-text flex flex-wrap items-center gap-1.5">
                        <CopyableCode value={selectedTrace.finding_address || selectedTrace.finding_id} label="finding address" />
                        <span className="text-console-secondary">· {selectedTrace.model_id}</span>
                      </div>
                      <div className="font-mono text-xs text-console-secondary break-all">
                        engine={selectedTrace.engine} · region={selectedTrace.bedrock_region}
                        {selectedTrace.mcp_servers.length > 0 && ` · mcp=[${selectedTrace.mcp_servers.join(", ")}]`}
                      </div>
                    </div>

                    <ConsoleTabs
                      id="model-trace"
                      label="Model trace content"
                      value={traceTab}
                      onChange={setTraceTab}
                      tabs={[
                        { value: "prompt", label: "Request" },
                        { value: "reply", label: "Response" },
                        { value: "steps", label: `Tool calls (${selectedTrace.events.length})` },
                      ]}
                    />
                  </div>

                  <div id="model-trace-panel" role="tabpanel" aria-labelledby={`model-trace-${traceTab}`} className="p-5 overflow-y-auto max-h-[540px] space-y-4">
                    {selectedTrace.error && (
                      <div role="alert" className="rounded-console border border-console-error bg-console-error-bg p-3 font-mono text-xs text-console-error break-words">
                        {selectedTrace.error.replace(/^Error:\s*/i, "")}
                      </div>
                    )}

                    {traceTab === "prompt" && (
                      <div className="space-y-4">
                        <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
                          <div className="border-b border-console-border bg-console-surface px-3.5 py-1.5 font-mono text-xs text-console-secondary">
                            System prompt sent to model
                          </div>
                          <pre className="p-3.5 text-xs font-mono text-console-text whitespace-pre-wrap overflow-x-auto leading-relaxed">
                            {selectedTrace.system_prompt || "(empty)"}
                          </pre>
                        </div>

                        <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
                          <div className="border-b border-console-border bg-console-surface px-3.5 py-1.5 font-mono text-xs text-console-secondary">
                            User prompt sent to model
                          </div>
                          <pre className="p-3.5 text-xs font-mono text-console-text whitespace-pre-wrap overflow-x-auto leading-relaxed">
                            {selectedTrace.user_prompt || "(empty)"}
                          </pre>
                        </div>
                      </div>
                    )}

                    {traceTab === "reply" && (
                      <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
                        <div className="border-b border-console-border bg-console-surface px-3.5 py-1.5 font-mono text-xs text-console-success">
                          Model reply received ({selectedTrace.status})
                        </div>
                        <pre className="p-3.5 text-xs font-mono text-console-text whitespace-pre-wrap overflow-x-auto leading-relaxed">
                          {selectedTrace.reply_text ||
                            (selectedTrace.status === "running" ? "Waiting for model reply..." : "(no reply captured)")}
                        </pre>
                      </div>
                    )}

                    {traceTab === "steps" && (
                      <div className="space-y-2">
                        {selectedTrace.events.length === 0 ? (
                          <div className="text-xs text-console-secondary font-mono">No intermediate tool/step events recorded.</div>
                        ) : (
                          selectedTrace.events.map((ev, idx) => (
                            <div
                              key={idx}
                              className="rounded-console border border-console-border bg-console-surface p-3 font-mono text-xs space-y-1"
                            >
                              <span className="inline-block rounded bg-console-selected px-1.5 py-0.5 text-xs uppercase text-console-accent">
                                {ev.stage}
                              </span>
                              <pre className="text-console-text whitespace-pre-wrap break-words leading-relaxed">
                                {ev.detail}
                              </pre>
                            </div>
                          ))
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}

export default ActivityPage;
