import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Code2,
  GitPullRequest,
  Layers,
  Loader2,
  PauseCircle,
  RotateCcw,
  Sparkles,
  Wand2,
} from "lucide-react";
import type {
  A2uiComponentNode,
  A2uiDecisionSurface,
  AttrChange,
  DecisionOption,
  DecisionOptionInput,
  SelectedItemDecision,
} from "../types";

interface Props {
  surface: A2uiDecisionSurface;
  resourceAddress: string;
  changes: AttrChange[];
  busyAction: string | null;
  structuredPaths: string[];
  renderFieldApproval: (paths: string[]) => ReactNode;
  onWorkspaceRestore: () => void;
  onSubmit: (payload: {
    rationale: string;
    engineer_prompt?: string;
    decision_version: string;
    confirm_full_resource_restore: boolean;
    selections: SelectedItemDecision[];
  }) => void;
}

const SEV_STYLE: Record<string, string> = {
  critical: "border-red-500/40 bg-red-500/10 text-red-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  low: "border-zinc-700 bg-zinc-800/70 text-zinc-300",
};

function resolvePointer(bound: unknown): string | null {
  if (typeof bound === "string" && bound.startsWith("/")) return bound;
  if (bound && typeof bound === "object" && "path" in bound) {
    const p = (bound as { path?: unknown }).path;
    return typeof p === "string" ? p : null;
  }
  return null;
}

function getByPath(root: Record<string, unknown>, pathOrBound: unknown): unknown {
  const pointer = resolvePointer(pathOrBound);
  if (!pointer) return pathOrBound;
  const parts = pointer.split("/").filter(Boolean);
  let cur: unknown = root;
  for (const seg of parts) {
    if (!cur || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[seg];
  }
  return cur;
}

function setByPath(root: Record<string, unknown>, pointer: string, value: unknown): Record<string, unknown> {
  const parts = pointer.split("/").filter(Boolean);
  if (parts.length === 0 && value && typeof value === "object") {
    return structuredClone(value as Record<string, unknown>);
  }
  const next = structuredClone(root);
  let cur: Record<string, unknown> = next;
  for (let i = 0; i < parts.length - 1; i++) {
    const seg = parts[i];
    if (!cur[seg] || typeof cur[seg] !== "object") {
      cur[seg] = {};
    }
    cur = cur[seg] as Record<string, unknown>;
  }
  cur[parts[parts.length - 1]] = value;
  return next;
}

function parseSurfaceMessages(surface: A2uiDecisionSurface): {
  components: Map<string, A2uiComponentNode>;
  initialData: Record<string, unknown>;
} {
  const components = new Map<string, A2uiComponentNode>();
  let initialData: Record<string, unknown> = { rationale: "", items: {} };
  for (const msg of surface.messages) {
    if (msg.updateComponents?.components) {
      for (const node of msg.updateComponents.components) {
        components.set(node.id, node);
      }
    }
    if (msg.updateDataModel) {
      initialData = setByPath(initialData, msg.updateDataModel.path || "/", msg.updateDataModel.value);
    }
  }
  return { components, initialData };
}

export function A2uiDecisionSurfaceView({ surface, resourceAddress, changes, busyAction, onSubmit, structuredPaths, renderFieldApproval, onWorkspaceRestore }: Props) {
  const parsed = useMemo(() => parseSurfaceMessages(surface), [surface]);
  const [dataModel, setDataModel] = useState<Record<string, unknown>>(parsed.initialData);
  const [activeTab, setActiveTab] = useState(0);
  const [showProtocol, setShowProtocol] = useState(false);
  const [engineerPrompt, setEngineerPrompt] = useState("");
  const [confirmFullRestore, setConfirmFullRestore] = useState(false);

  // Reset form state ONLY when surface identity / decisionVersion actually changes (prevents refresh wipes).
  const versionKey = `${surface.surfaceId}:${surface.decisionVersion || surface.boundFingerprint}:${surface.source}`;
  const lastVersionRef = useRef<string>(versionKey);
  useEffect(() => {
    if (lastVersionRef.current !== versionKey) {
      lastVersionRef.current = versionKey;
      setEngineerPrompt("");
      setDataModel(parsed.initialData);
      setActiveTab(0);
      setConfirmFullRestore(false);
    }
  }, [versionKey, parsed.initialData]);

  const itemsState = (dataModel.items ?? {}) as Record<
    string,
    { selectedOptionId?: string; inputs?: Record<string, Record<string, unknown>>; note?: string } | undefined
  >;

  const previewStats = useMemo(() => {
    const byKind = { no_action: 0, terraform_pr: 0, restore_aws: 0, defer: 0, manual_handoff: 0 };
    const prAddrs = new Set<string>();
    const restoreAddrs = new Set<string>();
    const wholeResourceRestores = new Set<string>();
    const restoredPaths = new Set<string>();
    const untouchedByAddr = new Map<string, string[]>();
    const missingRequired: string[] = [];
    const invalidJson: string[] = [];
    const importPreview: string[] = [];
    const createPreview: string[] = [];

    for (const item of surface.compiledItems) {
      const state = itemsState[item.item_id];
      const selectedId = state?.selectedOptionId ?? "no_action";
      const opt: DecisionOption | undefined =
        item.options.find((o) => o.option_id === selectedId) ?? item.options[0];
      if (!opt) continue;

      if (opt.execution_kind in byKind) {
        byKind[opt.execution_kind as keyof typeof byKind] += 1;
      } else {
        byKind.manual_handoff += 1;
      }

      if (opt.execution_kind === "terraform_pr") {
        if (item.terraform_address) prAddrs.add(item.terraform_address);
        const optInputs = state?.inputs?.[opt.option_id] ?? {};
        const impVal = optInputs.import_id ?? item.import_id;
        if (impVal && (item.scope_kind === "unmanaged_component" || "import_id" in optInputs)) {
          importPreview.push(String(impVal));
        }
        for (const c of opt.creates ?? []) {
          createPreview.push(c.address ? `${c.address} (${c.resource_type})` : c.resource_type);
        }
      } else if (opt.execution_kind === "restore_aws") {
        if (item.terraform_address) restoreAddrs.add(item.terraform_address);
        const address = item.terraform_address || resourceAddress;
        if (!item.attribute_path) wholeResourceRestores.add(address);
        else if (address === resourceAddress) restoredPaths.add(item.attribute_path);
      } else if (
        (opt.execution_kind === "no_action" || opt.execution_kind === "defer" || opt.execution_kind === "manual_handoff") &&
        item.scope_kind !== "unmanaged_component"
      ) {
        const address = item.terraform_address || resourceAddress;
        const list = untouchedByAddr.get(address) ?? [];
        list.push(item.title);
        untouchedByAddr.set(address, list);
      }

      const optInputs = state?.inputs?.[opt.option_id] ?? {};
      for (const inp of opt.inputs) {
        const val = optInputs[inp.name];
        if (inp.input_type === "json" && typeof val === "string" && val.trim() !== "") {
          try {
            JSON.parse(val);
          } catch {
            invalidJson.push(`${item.title}: ${inp.label}`);
          }
        }
        if (!inp.required) continue;
        if (inp.input_type === "checkbox") {
          if (val !== true) missingRequired.push(`${item.title}: ${inp.label}`);
        } else if (val === undefined || val === null || String(val).trim() === "") {
          missingRequired.push(`${item.title}: ${inp.label}`);
        }
      }
    }

    if (restoreAddrs.has(resourceAddress) && !wholeResourceRestores.has(resourceAddress)) {
      const siblings = new Set(untouchedByAddr.get(resourceAddress));
      for (const change of changes) {
        const path = change.path.trim();
        if (path && !restoredPaths.has(path)) siblings.add(`attribute:${path}`);
      }
      untouchedByAddr.set(resourceAddress, [...siblings]);
    }

    const splitAddrs = Array.from(prAddrs).filter((a) => restoreAddrs.has(a));
    const immediateRestoreAddrs = Array.from(restoreAddrs).filter((a) => !splitAddrs.includes(a));
    const siblingRestoreConflicts = immediateRestoreAddrs
      .filter((addr) => (untouchedByAddr.get(addr)?.length ?? 0) > 0)
      .map((addr) => ({ addr, untouched: untouchedByAddr.get(addr)! }));

    const activeCount = byKind.terraform_pr + byKind.restore_aws + byKind.defer + byKind.manual_handoff;
    return {
      byKind,
      activeCount,
      splitAddrs,
      siblingRestoreConflicts,
      missingRequired,
      invalidJson,
      importPreview,
      createPreview,
    };
  }, [surface.compiledItems, itemsState, resourceAddress, changes]);

  function applyRecommendations() {
    setConfirmFullRestore(false);
    setDataModel((prev) => {
      const next = structuredClone(prev);
      const itemsObj = ((next.items as Record<string, unknown>) ?? {}) as Record<
        string,
        { selectedOptionId?: string }
      >;
      for (const item of surface.compiledItems) {
        const rec = item.options.find((o) => o.recommended);
        if (!rec || rec.execution_kind === "no_action") continue;
        // Opt-in rule: never auto-select options that create new resources without explicit user selection
        if ((rec.creates?.length ?? 0) > 0) continue;
        if (!itemsObj[item.item_id]) itemsObj[item.item_id] = {};
        itemsObj[item.item_id].selectedOptionId = rec.option_id;
      }
      next.items = itemsObj;
      return next;
    });
  }

  function handleExecute() {
    if (
      previewStats.activeCount === 0 ||
      previewStats.missingRequired.length > 0 ||
      previewStats.invalidJson.length > 0 ||
      (previewStats.siblingRestoreConflicts.length > 0 && !confirmFullRestore) ||
      busyAction !== null
    ) {
      return;
    }

    const selections: SelectedItemDecision[] = [];
    for (const item of surface.compiledItems) {
      const st = itemsState[item.item_id];
      const opt = item.options.find((o) => o.option_id === st?.selectedOptionId) ?? item.options[0];
      if (!opt || opt.execution_kind === "no_action") continue;
      const allowedInputNames = new Set(opt.inputs.map((i) => i.name));
      const cleanInputs: Record<string, unknown> = {};
      const activeOptInputs = st?.inputs?.[opt.option_id] ?? {};
      for (const inp of opt.inputs) {
        if (!allowedInputNames.has(inp.name)) continue;
        const rawVal = activeOptInputs[inp.name];
        if (rawVal === undefined) continue;
        if (inp.input_type === "number" && typeof rawVal === "string") {
          const trimmed = rawVal.trim();
          if (trimmed !== "" && !Number.isNaN(Number(trimmed))) {
            cleanInputs[inp.name] = Number(trimmed);
          }
        } else {
          cleanInputs[inp.name] = rawVal;
        }
      }
      selections.push({
        item_id: item.item_id,
        option_id: opt.option_id,
        inputs: cleanInputs,
        note: typeof st?.note === "string" ? st.note : "",
      });
    }

    onSubmit({
      rationale: typeof dataModel.rationale === "string" ? dataModel.rationale : "",
      engineer_prompt: previewStats.byKind.terraform_pr ? engineerPrompt.trim() : undefined,
      decision_version: surface.decisionVersion,
      confirm_full_resource_restore: confirmFullRestore,
      selections,
    });
  }

  function renderNode(nodeId: string): ReactNode {
    const node = parsed.components.get(nodeId);
    if (!node) return null;

    switch (node.component) {
      case "Column": {
        const children = (node.children as string[] | undefined) ?? [];
        return (
          <div key={node.id} className="space-y-3">
            {children.map((cid) => renderNode(cid))}
          </div>
        );
      }
      case "Row": {
        const children = (node.children as string[] | undefined) ?? [];
        return (
          <div key={node.id} className="flex flex-wrap items-center gap-2">
            {children.map((cid) => renderNode(cid))}
          </div>
        );
      }
      case "Card": {
        const child = node.child as string | undefined;
        return (
          <div key={node.id} className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-4">
            {child ? renderNode(child) : null}
          </div>
        );
      }
      case "Tabs": {
        const tabs = (node.tabs as { title: string; child: string }[] | undefined) ?? [];
        if (tabs.length === 0) return null;
        const clamped = Math.min(activeTab, tabs.length - 1);
        return (
          <div key={node.id} className="space-y-3">
            <div className="flex flex-wrap items-center gap-1.5 border-b border-zinc-800 pb-2">
              {tabs.map((tab, idx) => (
                <button
                  key={tab.title}
                  type="button"
                  onClick={() => setActiveTab(idx)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer transition ${
                    clamped === idx
                      ? "bg-zinc-800 text-zinc-100 border border-zinc-700"
                      : "text-zinc-400 hover:text-zinc-200 border border-transparent"
                  }`}
                >
                  <Layers className="w-3 h-3" />
                  {tab.title}
                </button>
              ))}
            </div>
            {renderNode(tabs[clamped].child)}
          </div>
        );
      }
      case "Text": {
        const txt = String(getByPath(dataModel, node.text) ?? "");
        const variant = String(node.variant ?? "body");
        if (variant === "caption") {
          return (
            <div key={node.id} className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-400">
              <span className="inline-flex items-center gap-1.5">
                <Sparkles className="w-3.5 h-3.5 text-emerald-400" />
                Select the outcome for each change
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={applyRecommendations}
                  disabled={busyAction !== null}
                  className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
                >
                  <Wand2 className="w-3 h-3" />
                  Select recommended options
                </button>

              </div>
            </div>
          );
        }
        return (
          <p key={node.id} className="text-xs text-zinc-300">
            {txt}
          </p>
        );
      }
      case "ResourceBadge": {
        const title = String(node.title ?? "");
        const scopeKind = String(node.scopeKind ?? "managed_resource");
        const tfAddr = node.terraformAddress ? String(node.terraformAddress) : null;
        const impId = node.importId ? String(node.importId) : null;
        const awsId = node.awsResourceId ? String(node.awsResourceId) : null;
        const awsType = node.awsResourceType ? String(node.awsResourceType) : null;
        const risk = String(node.risk ?? "medium");
        const summary = String(node.summary ?? "");
        return (
          <div key={node.id} className="space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="text-sm font-semibold text-zinc-100 break-all">{title}</span>
                {scopeKind === "unmanaged_component" ? (
                  <span className="rounded border border-violet-500/40 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-violet-300">
                    New Unmanaged
                  </span>
                ) : scopeKind === "sub_attribute" ? (
                  <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-sky-300">
                    Parameter / Rule
                  </span>
                ) : (
                  <span className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-zinc-300">
                    Managed
                  </span>
                )}
              </div>
              <span className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${SEV_STYLE[risk] ?? SEV_STYLE.medium}`}>
                {risk}
              </span>
            </div>
            <p className="text-xs text-zinc-300">{summary}</p>
            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-zinc-500">
              {tfAddr && <span>tf: {tfAddr}</span>}
              {impId && <span>import_id: {impId}</span>}
              {awsId && <span>aws: {awsId}</span>}
              {awsType && <span>type: {awsType}</span>}
            </div>
          </div>
        );
      }
      case "RiskBanner": {
        const severity = String(node.severity ?? "high");
        const text = String(node.text ?? "");
        const critical = severity === "critical";
        return (
          <div
            key={node.id}
            className={`flex items-start gap-2 rounded-md border px-3 py-2 text-xs ${
              critical
                ? "border-red-500/40 bg-red-950/25 text-red-300"
                : "border-amber-500/35 bg-amber-950/20 text-amber-300"
            }`}
          >
            <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
            <span>{text}</span>
          </div>
        );
      }
      case "DiffBlock": {
        const before = node.before ? String(node.before) : null;
        const after = node.after ? String(node.after) : null;
        return (
          <div key={node.id} className="rounded-md border border-zinc-800 bg-[#09090b] overflow-hidden font-mono text-[11px]">
            {before !== null && (
              <pre className="bg-red-950/20 text-red-300 px-3 py-1.5 overflow-x-auto whitespace-pre-wrap border-b border-zinc-800/70">
                - Expected: {before}
              </pre>
            )}
            {after !== null && (
              <pre className="bg-emerald-950/20 text-emerald-300 px-3 py-1.5 overflow-x-auto whitespace-pre-wrap">
                + Live AWS: {after}
              </pre>
            )}
          </div>
        );
      }
      case "ChoicePicker": {
        const pointer = resolvePointer(node.value);
        const currentVal = String(getByPath(dataModel, node.value) ?? "no_action");
        const options =
          (node.options as {
            value: string;
            label: string;
            description: string;
            executionKind: string;
            laneLabel: string;
            risk: string;
            recommended: boolean;
            downgradedFrom?: string | null;
            creates?: { resource_type: string; address?: string | null }[];
          }[]) ?? [];

        const selected = options.find(option => option.value === currentVal);
        return (
          <div key={node.id} className="space-y-2">
            <label className="block text-xs font-medium text-zinc-200">
              What should happen to this change?
              <select
                value={currentVal}
                disabled={busyAction !== null}
                onChange={event => {
                  const value = event.target.value;
                  setConfirmFullRestore(false);
                  if (pointer) setDataModel(prev => setByPath(prev, pointer, value));
                }}
                className="mt-2 block w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm"
              >
                {options.map(option => (
                  <option key={option.value} value={option.value}>
                    {option.executionKind === "no_action" ? "Choose an outcome" : option.label}
                    {option.recommended && option.executionKind !== "no_action" ? " (recommended)" : ""}
                  </option>
                ))}
              </select>
            </label>
            {selected && selected.executionKind !== "no_action" && (
              <p className="text-xs text-zinc-300">{selected.description}</p>
            )}
          </div>
        );
      }
      case "OptionInputGroup": {
        const selectedId = String(getByPath(dataModel, node.selectedOptionPath) ?? "");
        const inputsBasePath = String(node.inputsBasePath ?? "");
        const inputsByOption = (node.inputsByOption as Record<string, DecisionOptionInput[]> | undefined) ?? {};
        const activeInputs = inputsByOption[selectedId] ?? [];
        if (activeInputs.length === 0) return null;

        return (
          <div key={node.id} className="rounded-md border border-sky-500/30 bg-sky-950/15 p-3 space-y-2.5">
            <div className="text-[11px] font-medium uppercase tracking-wider text-sky-300">
              Option Parameters
            </div>
            {activeInputs.map((inp) => {
              // Key inputs per option_id so switching options never leaks values
              const path = `${inputsBasePath}/${selectedId}/${inp.name}`;
              const val = getByPath(dataModel, { path });
              return (
                <div key={inp.name} className="space-y-1">
                  {inp.input_type === "checkbox" ? (
                    <label className="flex items-center gap-2 text-xs text-zinc-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(val)}
                        disabled={busyAction !== null}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.checked))}
                        className="accent-emerald-500"
                      />
                      <span>
                        {inp.label}
                        {inp.required && <span className="text-red-400 ml-1">*</span>}
                      </span>
                    </label>
                  ) : inp.input_type === "select" ? (
                    <>
                      <label className="block text-xs text-zinc-200">
                        {inp.label}
                        {inp.required && <span className="text-red-400 ml-1">*</span>}
                      </label>
                      <select
                        value={val !== undefined && val !== null ? String(val) : ""}
                        disabled={busyAction !== null}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 [color-scheme:dark]"
                      >
                        <option value="">Select value...</option>
                        {inp.choices.map((ch) => (
                          <option key={ch} value={ch}>
                            {ch}
                          </option>
                        ))}
                      </select>
                    </>
                  ) : inp.input_type === "number" ? (
                    <>
                      <label className="block text-xs text-zinc-200">
                        {inp.label}
                        {inp.required && <span className="text-red-400 ml-1">*</span>}
                      </label>
                      <input
                        type="number"
                        step="any"
                        value={val === undefined || val === null ? "" : String(val)}
                        disabled={busyAction !== null}
                        placeholder={inp.placeholder ?? ""}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500/60 focus:outline-none"
                      />
                    </>
                  ) : inp.input_type === "json" ? (
                    <>
                      <label className="block text-xs text-zinc-200">
                        {inp.label}
                        {inp.required && <span className="text-red-400 ml-1">*</span>}
                      </label>
                      <textarea
                        rows={3}
                        value={val === undefined ? "" : typeof val === "string" ? val : JSON.stringify(val, null, 2)}
                        disabled={busyAction !== null}
                        placeholder={inp.placeholder ?? "{}"}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500/60 focus:outline-none"
                      />
                    </>
                  ) : (
                    <>
                      <label className="block text-xs text-zinc-200">
                        {inp.label}
                        {inp.required && <span className="text-red-400 ml-1">*</span>}
                        {inp.degraded_from && (
                          <span className="ml-2 font-mono text-[10px] text-zinc-500">
                            ({inp.degraded_from} → text)
                          </span>
                        )}
                      </label>
                      <input
                        type="text"
                        value={val === undefined || val === null ? "" : String(val)}
                        disabled={busyAction !== null}
                        placeholder={inp.placeholder ?? ""}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500/60 focus:outline-none"
                      />
                    </>
                  )}
                  {inp.help_text && <p className="text-[11px] text-zinc-400">{inp.help_text}</p>}
                </div>
              );
            })}
          </div>
        );
      }
      case "ManualChecklist": {
        const selectedId = String(getByPath(dataModel, node.selectedOptionPath) ?? "");
        const stepsByOption = (node.stepsByOption as Record<string, string[]> | undefined) ?? {};
        const steps = stepsByOption[selectedId] ?? [];
        if (steps.length === 0) return null;
        return (
          <div key={node.id} className="rounded-md border border-violet-500/35 bg-violet-950/15 p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-violet-300">
              <ClipboardCheck className="w-3.5 h-3.5" />
              Manual Handoff Checklist (Recorded for Audit Only)
            </div>
            <ul className="list-disc pl-4 space-y-1 text-xs text-zinc-300">
              {steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ul>
          </div>
        );
      }
      case "TextField": {
        const pointer = resolvePointer(node.value);
        const val = String(getByPath(dataModel, node.value) ?? "");
        const label = String(node.label ?? "");
        const itemNote = pointer && /^\/items\/([^/]+)\/note$/.exec(pointer);
        if (!previewStats.activeCount || (itemNote && (!itemsState[itemNote[1]]?.selectedOptionId ||
            itemsState[itemNote[1]]?.selectedOptionId === "no_action"))) return null;
        const placeholder = String(node.placeholder ?? "");
        return (
          <div key={node.id} className="space-y-1">
            {label && <label className="block text-[11px] text-zinc-400">{label}</label>}
            <input
              type="text"
              value={val}
              disabled={busyAction !== null}
              placeholder={placeholder}
              onChange={(e) => {
                if (pointer) setDataModel((prev) => setByPath(prev, pointer, e.target.value));
              }}
              className="w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-200 placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none"
            />
          </div>
        );
      }
      case "Button": {
        const labelNode = node.child ? parsed.components.get(String(node.child)) : undefined;
        const btnLabel = labelNode?.text ? String(labelNode.text) : "Execute Selected Plan";
        const {
          byKind,
          activeCount,
          splitAddrs,
          siblingRestoreConflicts,
          missingRequired,
          invalidJson,
          importPreview,
          createPreview,
        } = previewStats;
        if (!activeCount) return null;
        const fullFields = new Set<string>();
        let adoptionCount = 0;
        for (const item of surface.compiledItems) {
          const opt = item.options.find(o => o.option_id === itemsState[item.item_id]?.selectedOptionId);
          if (opt?.execution_kind !== "terraform_pr" || opt.inputs.length || opt.creates?.length ||
              item.scope_kind === "unmanaged_component" || item.terraform_address !== resourceAddress) continue;
          const path = item.attribute_path;
          const field = structuredPaths.find(field => path === field || path?.startsWith(field + ".") || path?.startsWith(field + "["));
          if (field) { fullFields.add(field); adoptionCount++; }
        }
        if (fullFields.size) {
          if (adoptionCount !== activeCount) return <p key={node.id} className="text-xs text-amber-300">Submit full-field adoption separately. Clear the other selections to review these fields.</p>;
          return <div key={node.id}>{renderFieldApproval([...fullFields])}</div>;
        }
        const blocked =
          busyAction !== null ||
          activeCount === 0 ||
          missingRequired.length > 0 ||
          invalidJson.length > 0 ||
          (siblingRestoreConflicts.length > 0 && !confirmFullRestore);

        return (
          <div key={node.id} className="space-y-2.5 pt-1">
            {byKind.terraform_pr > 0 && <label className="block text-xs text-zinc-300">
              Instructions for the coding agent (optional)
              <textarea value={engineerPrompt} rows={3} maxLength={8000} disabled={busyAction !== null}
                placeholder="Describe how to implement the approved change."
                onChange={event => setEngineerPrompt(event.target.value)}
                className="mt-1 block w-full rounded border border-zinc-700 bg-zinc-950 p-2 text-sm" />
            </label>}
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/80 p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-zinc-400 font-medium">Execution Plan:</span>
                {activeCount === 0 && (
                  <span className="font-mono text-[11px] text-zinc-500">
                    Select one or more options above (or click Select recommended options)
                  </span>
                )}
                {byKind.terraform_pr > 0 && (
                  <span className="inline-flex items-center gap-1 rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                    <GitPullRequest className="w-3 h-3" /> {byKind.terraform_pr} Scoped TF PR
                  </span>
                )}
                {byKind.restore_aws > 0 && (
                  <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                    <RotateCcw className="w-3 h-3" /> {byKind.restore_aws} AWS Restore
                  </span>
                )}
                {byKind.defer > 0 && (
                  <span className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
                    <PauseCircle className="w-3 h-3" /> {byKind.defer} Defer
                  </span>
                )}
                {byKind.manual_handoff > 0 && (
                  <span className="inline-flex items-center gap-1 rounded border border-violet-500/35 bg-violet-500/10 px-2 py-0.5 font-mono text-[11px] text-violet-300">
                    <ClipboardCheck className="w-3 h-3" /> {byKind.manual_handoff} Manual
                  </span>
                )}
                {importPreview.length > 0 && (
                  <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                    import: {importPreview.join(", ")}
                  </span>
                )}
                {createPreview.length > 0 && (
                  <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] text-amber-300">
                    create: {createPreview.join(", ")}
                  </span>
                )}
              </div>

              <button
                type="button"
                disabled={blocked}
                onClick={handleExecute}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer transition"
              >
                {busyAction === "reconcile" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                )}
                {busyAction === "reconcile" ? "Executing Plan..." : btnLabel}
              </button>
            </div>

            {byKind.restore_aws > 0 && <button type="button" disabled={busyAction !== null} onClick={onWorkspaceRestore} className="text-xs text-amber-300 underline">Review workspace restore</button>}
            {splitAddrs.length > 0 && (
              <div className="rounded-md border border-amber-500/35 bg-amber-950/20 px-3 py-2 text-xs text-amber-300">
                <strong>Split Sequence Active ({splitAddrs.join(", ")}):</strong> Step 1 opens the Scoped Terraform PR
                for kept/customized changes; Step 2 AWS restore stays held until PR merge + fresh scan so adopted
                attributes are preserved.
              </div>
            )}

            {siblingRestoreConflicts.length > 0 && (
              <div className="rounded-md border border-amber-500/40 bg-amber-950/25 px-3 py-2.5 space-y-2 text-xs text-amber-200">
                <p>
                  <strong>Full-Resource Restore Notice:</strong> Terraform restores whole resource instances. Reverting{" "}
                  {siblingRestoreConflicts.map((c) => `${c.addr} (also reverts: ${c.untouched.join(", ")})`).join("; ")}.
                </p>
                <label className="flex items-center gap-2 cursor-pointer text-zinc-100">
                  <input
                    type="checkbox"
                    checked={confirmFullRestore}
                    disabled={busyAction !== null}
                    onChange={(e) => setConfirmFullRestore(e.target.checked)}
                    className="accent-amber-400"
                  />
                  <span>Confirm full-resource restore (I want all listed attributes reverted to Terraform)</span>
                </label>
              </div>
            )}

            {missingRequired.length > 0 && (
              <div className="rounded-md border border-red-500/35 bg-red-950/20 px-3 py-2 text-xs text-red-300">
                Missing required input(s): {missingRequired.join(" · ")}
              </div>
            )}
            {invalidJson.length > 0 && (
              <div className="rounded-md border border-red-500/35 bg-red-950/20 px-3 py-2 text-xs text-red-300">
                Invalid JSON input: {invalidJson.join(" · ")}
              </div>
            )}
          </div>
        );
      }
      default:
        return null;
    }
  }

  return (
    <div className="space-y-3">
      {renderNode("root")}

      <div className="rounded-md border border-zinc-800/80 bg-zinc-950/40">
        <button
          type="button"
          onClick={() => setShowProtocol((s) => !s)}
          className="w-full flex items-center justify-between px-3 py-1.5 text-[11px] font-mono text-zinc-400 hover:text-zinc-200 cursor-pointer"
        >
          <span className="inline-flex items-center gap-1.5">
            <Code2 className="w-3.5 h-3.5" />
            Decision details
          </span>
          {showProtocol ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
        </button>
        {showProtocol && (
          <pre className="border-t border-zinc-800/70 p-3 text-[11px] font-mono text-zinc-400 overflow-x-auto max-h-72">
            {JSON.stringify({ messages: surface.messages, liveDataModel: dataModel }, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
}
