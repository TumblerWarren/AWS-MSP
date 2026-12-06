import { useEffect, useState } from "react";
import {
  Bot,
  CheckCircle2,
  Clock,
  ExternalLink,
  Loader2,
  MessageSquareCode,
  Play,
  RefreshCw,
  Terminal,
  Wrench,
  XCircle,
} from "lucide-react";
import type { ModelTrace, ScanProgress } from "../types";
import { Breadcrumbs, ConsoleTabs } from "./ConsoleUI";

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
    ? traces.filter((t) => t.finding_id === findingFilter || t.finding_address.toLowerCase().includes(findingFilter.toLowerCase()))
    : traces;

  const selectedTrace =
    filteredTraces.find((t) => t.id === selectedTraceId) ?? filteredTraces[0] ?? null;

  const activeScan = scans[0] ?? null;

  return (
    <main className="console-page">
      <Breadcrumbs current="Activity and model traces" />
      <div className="activity-console">
        {/* Page Header */}
        <header className="console-page-header">
          <div>
            <h1 className="text-base font-semibold text-console-text flex items-center gap-2">
              Activity and model traces
            </h1>
            <p className="text-console-secondary mt-2">
              Track scans and inspect the model requests behind each investigation.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onTriggerScan}
              disabled={busyAction !== null}
              className="console-button console-primary"
            >
              <Play className="w-3 h-3" />
              Run drift scan
            </button>
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex items-center gap-1.5 rounded-md border border-console-border bg-console-surface px-2.5 py-1.5 text-xs font-medium text-console-text hover:bg-console-selected cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>
        </header>

        {/* Section 1: Drift Scan Live Progress & What Is Being Done */}
        <section className="rounded-console border border-console-border bg-console-surface p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-console-success" />
              <h2 className="text-sm font-semibold text-console-text">Drift scan activity</h2>
            </div>
            {activeScan && (
              <span className="font-mono text-xs text-console-secondary">
                {activeScan.correlation_id} · {activeScan.progress_pct}%
              </span>
            )}
          </div>

          {!activeScan ? (
            <div className="rounded-console border border-dashed border-console-border bg-console-inset p-6 text-center text-xs text-console-secondary">
              No drift scan has run in this session yet. Click <span className="text-console-text font-medium">Run drift scan</span> above to auto-scan and auto-sync all configured Terraform stack folders.
            </div>
          ) : (
            <div className="space-y-4">
              {/* Progress Bar */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-console-text font-medium">{activeScan.message}</span>
                  <span className="font-mono text-console-secondary">
                    {activeScan.completed_count}/{activeScan.total_count} stacks · {activeScan.findings_ingested} finding(s)
                  </span>
                </div>
                <div className="h-2 w-full rounded-full bg-console-selected overflow-hidden">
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

              {/* Per-stack cards */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {activeScan.targets.map((t, idx) => (
                  <div
                    key={`${t.repo}:${t.root_dir ?? "default"}:${t.workspace ?? "default"}:${t.target_id ?? idx}`}
                    className="rounded-console border border-console-border bg-console-inset p-3.5 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-console-text">{t.label}</span>
                      <span className="inline-flex items-center gap-1 font-mono text-xs text-console-text">
                        {t.status === "synced" && <CheckCircle2 className="w-3.5 h-3.5 text-console-success" />}
                        {t.status === "failed" && <XCircle className="w-3.5 h-3.5 text-console-error" />}
                        {(t.status === "in_progress" || t.status === "syncing") && (
                          <Loader2 className="w-3.5 h-3.5 text-console-accent animate-spin" />
                        )}
                        {t.status === "queued" && <Clock className="w-3.5 h-3.5 text-console-secondary" />}
                        {t.status}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-console-secondary truncate">
                      {t.repo} / {t.root_dir ?? "."}{t.workspace && t.workspace !== "default" ? ` · ${t.workspace}` : ""}
                    </div>
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-console-secondary">
                        {t.status === "synced" ? `${t.findings_count} drift finding(s)` : t.error ?? "Waiting for GitHub Actions..."}
                      </span>
                      {t.run_url && (
                        <a
                          href={t.run_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-console-accent hover:text-console-accent shrink-0"
                        >
                          #{t.run_number ?? "run"} <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* Live Step-by-step Log */}
              <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
                <div className="border-b border-console-border bg-console-surface px-3.5 py-2 text-xs font-mono text-console-secondary">
                  Live Scan Step Log (what is being done)
                </div>
                <div className="max-h-48 overflow-y-auto divide-y divide-console-border font-mono text-xs">
                  {activeScan.steps.map((step, idx) => (
                    <div key={idx} className="px-3.5 py-1.5 flex items-start gap-3">
                      <span className="text-console-secondary shrink-0">
                        {new Date(step.time).toLocaleTimeString()}
                      </span>
                      <span className="text-console-text">{step.message}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Section 2: AI Model Analysis Inspector (Prompt Sent vs Reply Received) */}
        <section className="rounded-console border border-console-border bg-console-surface overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-console-border px-5 py-3.5">
            <div className="flex items-center gap-2">
              <MessageSquareCode className="w-4 h-4 text-console-accent" />
              <h2 className="text-sm font-semibold text-console-text">
                Model traces
              </h2>
              <span className="font-mono text-xs text-console-secondary">({filteredTraces.length})</span>
            </div>
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={findingFilter}
                onChange={(e) => setFindingFilter(e.target.value)}
                aria-label="Filter model traces" placeholder="Filter by finding ID or address…"
                className="rounded-md border border-console-border bg-console-inset px-2.5 py-1 text-xs font-mono text-console-text placeholder:text-console-secondary focus:border-console-border focus:outline-none"
              />
              {findingFilter && (
                <button
                  type="button"
                  onClick={() => setFindingFilter("")}
                  className="text-xs text-console-secondary hover:text-console-text cursor-pointer"
                >
                  clear
                </button>
              )}
            </div>
          </div>

          {filteredTraces.length === 0 ? (
            <div className="p-8 text-center text-xs text-console-secondary">
              No model analysis runs recorded yet. Open a finding in the Drift Inbox and click <span className="text-console-text font-medium">Investigate with AI</span> or <span className="text-console-text font-medium">Update Terraform</span> to inspect the exact prompt sent and reply received.
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[460px]">
              {/* Trace List */}
              <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-console-border divide-y divide-console-border max-h-[600px] overflow-y-auto">
                {filteredTraces.map((tr) => {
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
                            <Bot className="w-3.5 h-3.5 text-console-success" />
                          ) : (
                            <Wrench className="w-3.5 h-3.5 text-console-accent" />
                          )}
                          {tr.kind === "investigation" ? "Investigation" : "TF Patcher"}
                        </span>
                        <span
                          className={`font-mono text-xs rounded px-1.5 py-0.5 ${
                            tr.status === "completed"
                              ? "bg-console-success-bg text-console-success"
                              : tr.status === "failed"
                                ? "bg-console-error-bg text-console-error"
                                : "bg-console-accent-bg text-console-accent"
                          }`}
                        >
                          {tr.status}
                        </span>
                      </div>
                      <div className="font-mono text-xs text-console-text truncate">{tr.finding_address || tr.finding_id}</div>
                      <div className="flex items-center justify-between font-mono text-xs text-console-secondary">
                        <span className="truncate">{tr.model_id}</span>
                        <span>{new Date(tr.created_at).toLocaleTimeString()}</span>
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Trace Detail Inspector */}
              {selectedTrace && (
                <div className="lg:col-span-8 flex flex-col">
                  <div className="border-b border-console-border px-5 py-3 flex flex-wrap items-center justify-between gap-2 bg-console-inset">
                    <div className="space-y-0.5">
                      <div className="font-mono text-xs font-semibold text-console-text">
                        {selectedTrace.finding_address} · <span className="text-console-secondary">{selectedTrace.model_id}</span>
                      </div>
                      <div className="font-mono text-xs text-console-secondary">
                        engine={selectedTrace.engine} · region={selectedTrace.bedrock_region}
                        {selectedTrace.mcp_servers.length > 0 && ` · mcp=[${selectedTrace.mcp_servers.join(", ")}]`}
                      </div>
                    </div>

                    <ConsoleTabs id="model-trace" label="Model trace content" value={traceTab} onChange={setTraceTab} tabs={[
                      { value: "prompt", label: "Request" }, { value: "reply", label: "Response" }, { value: "steps", label: `Tool calls (${selectedTrace.events.length})` },
                    ]} />
                  </div>

                  <div id="model-trace-panel" role="tabpanel" aria-labelledby={`model-trace-${traceTab}`} className="p-5 overflow-y-auto max-h-[540px] space-y-4">
                    {selectedTrace.error && (
                      <div className="rounded-console border border-console-error bg-console-error-bg p-3 font-mono text-xs text-console-error">
                        Error: {selectedTrace.error}
                      </div>
                    )}

                    {traceTab === "prompt" && (
                      <div className="space-y-4">
                        <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
                          <div className="border-b border-console-border bg-console-surface px-3.5 py-1.5 font-mono text-xs text-console-secondary">
                            System Prompt Sent to Model
                          </div>
                          <pre className="p-3.5 text-xs font-mono text-console-text whitespace-pre-wrap overflow-x-auto leading-relaxed">
                            {selectedTrace.system_prompt || "(empty)"}
                          </pre>
                        </div>

                        <div className="rounded-console border border-console-border bg-console-surface overflow-hidden">
                          <div className="border-b border-console-border bg-console-surface px-3.5 py-1.5 font-mono text-xs text-console-secondary">
                            User Prompt Sent to Model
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
                          Model Reply Received ({selectedTrace.status})
                        </div>
                        <pre className="p-3.5 text-xs font-mono text-console-text whitespace-pre-wrap overflow-x-auto leading-relaxed">
                          {selectedTrace.reply_text ||
                            (selectedTrace.status === "running"
                              ? "Waiting for model reply..."
                              : "(no reply captured)")}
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
