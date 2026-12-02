import { ConsoleSelect } from "./ConsoleSelect";
import catalog from "../awsServiceCatalog.json";
import { useEffect, useMemo, useRef, useState, Fragment, type ReactNode } from "react";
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
  repository: string;
  rootDir: string;
  changes: AttrChange[];
  busyAction: string | null;
  structuredPaths: string[];
  onWorkspaceRestore: () => void;
  onSubmit: (payload: {
    rationale: string;
    engineer_prompt?: string;
    decision_version: string;
    confirm_full_resource_restore: boolean;
    approved_full_fields: string[];
    selections: SelectedItemDecision[];
  }) => void;
}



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

const resources: Record<string, string> = catalog.resources;
const serviceIcons: Record<string, string | null> = catalog.services;
const iconNames: Record<string, string> = catalog.icons;

function fieldTitle(title: string, address: string, path?: string | null) {
  if (title !== address || !path) return title;
  const words = path.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function displayValue(value: unknown) {
  return value == null ? "Absent" : value === "" ? '""' : String(value);
}

function serviceArtwork(resourceType: string, address: string) {
  const tfType = address.match(/(?:^|\.)(aws_[a-z0-9_]+)\./)?.[1] || "";
  const service = resources[resourceType] || resources[tfType];
  const namespace = resourceType.match(/^AWS::([^:]+)::/)?.[1];
  const icon = (service && serviceIcons[service]) || namespace?.toLowerCase();
  return { icon: icon && Object.hasOwn(iconNames, icon) ? icon : null, label: service || namespace || resourceType || tfType };
}

export function A2uiDecisionSurfaceView({ surface, resourceAddress, repository, rootDir, changes, busyAction, onSubmit, structuredPaths, onWorkspaceRestore }: Props) {
  const parsed = useMemo(() => parseSurfaceMessages(surface), [surface]);
  const [dataModel, setDataModel] = useState<Record<string, unknown>>(parsed.initialData);
  const [activeTab, setActiveTab] = useState(0);
  const [reviewed, setReviewed] = useState("");
  const [showProtocol, setShowProtocol] = useState(false);
  const [engineerPrompt, setEngineerPrompt] = useState("");
  const [confirmFullRestore, setConfirmFullRestore] = useState(false);
  const [fullFieldApproval, setFullFieldApproval] = useState({ key: "", paths: [] as string[] });

  // Reset form state ONLY when surface identity / decisionVersion actually changes (prevents refresh wipes).
  const versionKey = `${surface.surfaceId}:${surface.decisionVersion || surface.boundFingerprint}:${surface.source}`;
  const reviewKey = JSON.stringify([versionKey, dataModel, engineerPrompt, confirmFullRestore]);
  const lastVersionRef = useRef<string>(versionKey);
  useEffect(() => {
    if (lastVersionRef.current !== versionKey) {
      lastVersionRef.current = versionKey;
      setEngineerPrompt("");
      setDataModel(parsed.initialData);
      setActiveTab(0);
      setConfirmFullRestore(false);
      setFullFieldApproval({ key: "", paths: [] });
    }
  }, [versionKey, parsed.initialData]);

  const itemsState = (dataModel.items ?? {}) as Record<
    string,
    { selectedOptionId?: string; inputs?: Record<string, Record<string, unknown>>; note?: string } | undefined
  >;

  const selectionKey = JSON.stringify([versionKey, surface.compiledItems.map(item =>
    [item.item_id, itemsState[item.item_id]?.selectedOptionId, itemsState[item.item_id]?.inputs])]);
  const approvedFullFields = fullFieldApproval.key === selectionKey ? fullFieldApproval.paths : [];
  const fullFields = structuredPaths.filter(field => surface.compiledItems.some(item => {
    const option = item.options.find(opt => opt.option_id === itemsState[item.item_id]?.selectedOptionId);
    const path = item.attribute_path;
    return option?.execution_kind === "terraform_pr" && !option.inputs.length && !option.creates?.length &&
      item.scope_kind !== "unmanaged_component" && item.terraform_address === resourceAddress &&
      (path === field || path?.startsWith(field + ".") || path?.startsWith(field + "["));
  }));
  const conflictingFullFields = fullFields.filter(field => surface.compiledItems.some(item => {
    const path = item.attribute_path;
    if (item.scope_kind === "unmanaged_component" || (item.terraform_address || resourceAddress) !== resourceAddress ||
        !(path === field || path?.startsWith(field + ".") || path?.startsWith(field + "["))) return false;
    const option = item.options.find(opt => opt.option_id === itemsState[item.item_id]?.selectedOptionId);
    return option?.execution_kind !== "terraform_pr" || !!option.inputs.length || !!option.creates?.length;
  }));
  const pendingFullFields = fullFields.filter(field => !approvedFullFields.includes(field));
  const fullFieldBlocked = pendingFullFields.length > 0 || conflictingFullFields.length > 0;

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
    setFullFieldApproval({ key: "", paths: [] });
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
      busyAction !== null || fullFieldBlocked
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
      approved_full_fields: approvedFullFields.filter(field => fullFields.includes(field)),
      selections,
    });
  }

  function renderNode(nodeId: string): ReactNode {
    const node = parsed.components.get(nodeId);
    if (!node) return null;

    switch (node.component) {
      case "Column": {
        const children = (node.children as string[] | undefined) ?? [];
        if (node.id === "root" && children.includes("submit_btn")) {
          const decisions = surface.compiledItems.flatMap(item => {
            const option = item.options.find(o => o.option_id === itemsState[item.item_id]?.selectedOptionId);
            return option
              ? [{ item, option }] : [];
          });
          return <div className="review-layout">
            <div className="changes-panel min-w-0 space-y-3"><h2>Choose remediation decisions ({surface.compiledItems.length})</h2>{children.filter(id => id !== "submit_btn" && id !== "global_rationale").map(renderNode)}</div>
            <aside className="review-summary">
              <h3>Decision summary</h3>
              {previewStats.activeCount === 0 ? <p>No decisions selected.</p> :
                <figure className="decision-route" aria-label="Selected reconciliation destinations">
                  <figcaption>{repository} / {rootDir || "."}</figcaption>
                  <ul>{decisions.filter(({ option }) => option.execution_kind !== "no_action").map(({ item, option }) => {
                    const address = item.terraform_address || resourceAddress;
                    const artwork = serviceArtwork(item.aws_resource_type || "", address);
                    const restore = option.execution_kind === "restore_aws";
                    const pullRequest = option.execution_kind === "terraform_pr";
                    const field = fieldTitle(item.title, address, item.attribute_path);
                    const fullField = fullFields.find(field => item.attribute_path === field ||
                      item.attribute_path?.startsWith(field + ".") || item.attribute_path?.startsWith(field + "["));
                    const target = restore ? item.before_preview : pullRequest && !option.inputs.length && !option.creates?.length
                      ? fullField ? JSON.stringify(changes.find(change => change.path === fullField)?.after) : item.after_preview : null;
                    const held = restore && previewStats.splitAddrs.includes(address);
                    return <li key={item.item_id} className="flex items-start gap-2">
                      {pullRequest ? <GitPullRequest aria-hidden="true" size={24} /> : artwork.icon &&
                        <img width="24" height="24" alt={iconNames[artwork.icon]} src={`/aws-icons/catalog/${artwork.icon}.svg`} />}
                      <div className="min-w-0">
                        <strong>{restore ? "AWS restore" : pullRequest ? "Terraform pull request" : option.label}</strong>
                        <div>{fullField && pullRequest ? `${fullField} (full field)` : field}{target != null && <> to <code>{displayValue(target)}</code></>}</div>
                        {target == null && (restore || pullRequest) && <small>{option.label}</small>}
                        {held && <small>After the pull request merges and a fresh scan completes</small>}
                      </div>
                    </li>;
                  })}</ul>
                </figure>}

              {renderNode("submit_btn")}
            </aside>
          </div>;
        }
        if (children.length && children.every(id => parsed.components.get(id)?.component === "Card")) {
          return <table key={node.id} className="changes-table" aria-label="Detected changes">
            <thead><tr>
              <th scope="col">Resource and field</th>
              <th scope="col">Terraform</th>
              <th scope="col">Live AWS</th>
              <th scope="col">Decision</th>
            </tr></thead>
            <tbody>{children.map(renderNode)}</tbody>
          </table>;
        }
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
        const content = parsed.components.get(String(node.child))?.children as string[] | undefined;
        if (!content) return null;
        const field = content.find(id => parsed.components.get(id)?.component === "ResourceBadge");
        const diff = content.map(id => parsed.components.get(id)).find(part => part?.component === "DiffBlock");
        const picker = content.find(id => parsed.components.get(id)?.component === "ChoicePicker");
        const risk = content.find(id => parsed.components.get(id)?.component === "RiskBanner");
        const supplemental = content.filter(id => {
          const component = parsed.components.get(id)?.component;
          return component === "ManualChecklist" || component === "TextField" || component === "OptionInputGroup";
        }).map(id => {
          const rendered = renderNode(id);
          if (!rendered || parsed.components.get(id)?.component !== "TextField") return rendered;
          return <details key={id} className="decision-notes"><summary>Add item note</summary>{rendered}</details>;
        }).filter(Boolean);
        return <Fragment key={node.id}>
          <tr className={supplemental.length ? "change-row has-details" : "change-row"}>
            <th scope="row">{field && renderNode(field)}{risk && renderNode(risk)}</th>
            <td><span className="cell-label">Terraform</span><code className="change-value">{diff ? displayValue(diff.before) : "Unavailable"}</code></td>
            <td><span className="cell-label">Live AWS</span><code className="change-value">{diff ? displayValue(diff.after) : "Unavailable"}</code></td>
            <td>{picker && renderNode(picker)}</td>
          </tr>
          {supplemental.length > 0 && <tr className="change-details"><td colSpan={4}>{supplemental}</td></tr>}
        </Fragment>;
      }
      case "Tabs": {
        const tabs = (node.tabs as { title: string; child: string }[] | undefined) ?? [];
        if (tabs.length === 0) return null;
        const clamped = Math.min(activeTab, tabs.length - 1);
        return (
          <div key={node.id} className="space-y-3">
            <div className="flex flex-wrap items-center gap-1.5 border-b border-console-border pb-2">
              {tabs.map((tab, idx) => (
                <button
                  key={tab.title}
                  type="button"
                  onClick={() => setActiveTab(idx)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer transition ${
                    clamped === idx
                      ? "bg-console-selected text-console-text border border-console-border"
                      : "text-console-secondary hover:text-console-text border border-transparent"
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
            <div key={node.id} className="flex flex-wrap items-center justify-end gap-2 text-xs text-console-secondary">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={applyRecommendations}
                  disabled={busyAction !== null}
                  className="inline-flex items-center gap-1 rounded border border-console-success bg-console-success-bg px-2 py-0.5 text-xs font-medium text-console-success hover:bg-console-success-bg disabled:opacity-50 cursor-pointer"
                >
                  <Wand2 className="w-3 h-3" />
                  Select recommended options
                </button>

              </div>
            </div>
          );
        }
        return (
          <p key={node.id} className="text-xs text-console-text">
            {txt}
          </p>
        );
      }
      case "ResourceBadge": {
        const title = String(node.title ?? "");
        const address = String(node.terraformAddress || resourceAddress);
        const path = String(node.attributePath || "");
        const heading = fieldTitle(title, address, path);
        const artwork = serviceArtwork(String(node.awsResourceType || ""), address);
        return <header key={node.id} className="field-heading">
          {artwork.icon && <img src={`/aws-icons/catalog/${artwork.icon}.svg`} width="36" height="36" alt={iconNames[artwork.icon]} />}
          <div><h3>{heading}</h3><code>{address}</code></div>
          {node.scopeKind === "unmanaged_component" && <small>Unmanaged</small>}
        </header>;
      }
      case "RiskBanner": {
        const severity = String(node.severity ?? "high");
        const text = String(node.text ?? "");
        const critical = severity === "critical";
        return (
          <div
            key={node.id}
            className={`flex items-start gap-2 change-risk rounded-md px-2 py-1 text-xs ${
              critical
                ? "bg-console-error-bg text-console-error"
                : "bg-console-warning-bg text-console-warning"
            }`}
          >
            <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
            <span>{text}</span>
          </div>
        );
      }
      case "DiffBlock": {
        return <dl key={node.id} className="drift-comparison">
          {([["Terraform", node.before], ["Live AWS", node.after]] as const).map(([label, value]) =>
            <div key={label}><dt>{label}</dt><dd><code>{value == null || value === "" ? "Absent" : String(value)}</code></dd></div>)}
        </dl>;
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
        const item = surface.compiledItems.find(item => node.id === `picker_${item.item_id}`);
        const field = item && fieldTitle(item.title, item.terraform_address || resourceAddress, item.attribute_path);
        const labels: Record<string, string> = {
          no_action: "Choose an outcome",
          keep_in_terraform: "Update Terraform",
          restore_aws: "Restore AWS",
          customize_value: "Set custom value",
        };
        return (
          <div key={node.id} className="change-choice space-y-2">
            <label className="block text-xs font-medium text-console-text">
              <span className="cell-label">Decision</span>
              <ConsoleSelect aria-label={field ? `Decision for ${field}` : "Decision"}
                value={currentVal}
                disabled={busyAction !== null}
                onChange={event => {
                  const value = event.target.value;
                  setConfirmFullRestore(false);
                  setFullFieldApproval({ key: "", paths: [] });
                  if (pointer) setDataModel(prev => setByPath(prev, pointer, value));
                }}
                className="block w-full rounded-md border border-console-border bg-console-inset px-3 py-2 text-sm"
              >
                {options.map(option => (
                  <option key={option.value} value={option.value}>
                    {labels[option.value] ?? option.label}
                    {option.recommended && option.executionKind !== "no_action" ? " (recommended)" : ""}
                  </option>
                ))}
              </ConsoleSelect>
            </label>
            {selected && selected.executionKind !== "no_action" && (
              <p className="text-xs text-console-text">{selected.description}</p>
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
          <div key={node.id} className="rounded-md border border-console-accent bg-console-accent-bg p-3 space-y-2.5">
            <div className="text-xs font-medium uppercase tracking-wider text-console-accent">
              Option Parameters
            </div>
            {activeInputs.map((inp) => {
              // Key inputs per option_id so switching options never leaks values
              const path = `${inputsBasePath}/${selectedId}/${inp.name}`;
              const val = getByPath(dataModel, { path });
              return (
                <div key={inp.name} className="space-y-1">
                  {inp.input_type === "checkbox" ? (
                    <label className="flex items-center gap-2 text-xs text-console-text cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(val)}
                        disabled={busyAction !== null}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.checked))}
                        className="accent-console-accent"
                      />
                      <span>
                        {inp.label}
                        {inp.required && <span className="text-console-error ml-1">*</span>}
                      </span>
                    </label>
                  ) : inp.input_type === "select" ? (
                    <>
                      <label htmlFor={`parameter-${node.id}-${selectedId}-${inp.name}`} className="block text-xs text-console-text">
                        {inp.label}
                        {inp.required && <span className="text-console-error ml-1">*</span>}
                      </label>
                      <ConsoleSelect
                        id={`parameter-${node.id}-${selectedId}-${inp.name}`}
                        value={val !== undefined && val !== null ? String(val) : ""}
                        disabled={busyAction !== null}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs text-console-text "
                      >
                        <option value="">Select value...</option>
                        {inp.choices.map((ch) => (
                          <option key={ch} value={ch}>
                            {ch}
                          </option>
                        ))}
                      </ConsoleSelect>
                    </>
                  ) : inp.input_type === "number" ? (
                    <>
                      <label htmlFor={`parameter-${node.id}-${selectedId}-${inp.name}`} className="block text-xs text-console-text">
                        {inp.label}
                        {inp.required && <span className="text-console-error ml-1">*</span>}
                      </label>
                      <input
                        id={`parameter-${node.id}-${selectedId}-${inp.name}`}
                        type="number"
                        step="any"
                        value={val === undefined || val === null ? "" : String(val)}
                        disabled={busyAction !== null}
                        placeholder={inp.placeholder ?? ""}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs font-mono text-console-text placeholder:text-console-secondary focus:border-console-success focus:outline-none"
                      />
                    </>
                  ) : inp.input_type === "json" ? (
                    <>
                      <label htmlFor={`parameter-${node.id}-${selectedId}-${inp.name}`} className="block text-xs text-console-text">
                        {inp.label}
                        {inp.required && <span className="text-console-error ml-1">*</span>}
                      </label>
                      <textarea
                        id={`parameter-${node.id}-${selectedId}-${inp.name}`}
                        rows={3}
                        value={val === undefined ? "" : typeof val === "string" ? val : JSON.stringify(val, null, 2)}
                        disabled={busyAction !== null}
                        placeholder={inp.placeholder ?? "{}"}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs font-mono text-console-text placeholder:text-console-secondary focus:border-console-success focus:outline-none"
                      />
                    </>
                  ) : (
                    <>
                      <label htmlFor={`parameter-${node.id}-${selectedId}-${inp.name}`} className="block text-xs text-console-text">
                        {inp.label}
                        {inp.required && <span className="text-console-error ml-1">*</span>}
                        {inp.degraded_from && (
                          <span className="ml-2 font-mono text-xs text-console-secondary">
                            ({inp.degraded_from} → text)
                          </span>
                        )}
                      </label>
                      <input
                        id={`parameter-${node.id}-${selectedId}-${inp.name}`}
                        type="text"
                        value={val === undefined || val === null ? "" : String(val)}
                        disabled={busyAction !== null}
                        placeholder={inp.placeholder ?? ""}
                        onChange={(e) => setDataModel((prev) => setByPath(prev, path, e.target.value))}
                        className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs font-mono text-console-text placeholder:text-console-secondary focus:border-console-success focus:outline-none"
                      />
                    </>
                  )}
                  {inp.help_text && <p className="text-xs text-console-secondary">{inp.help_text}</p>}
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
          <div key={node.id} className="rounded-md border border-console-accent bg-console-accent-bg p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-console-accent">
              <ClipboardCheck className="w-3.5 h-3.5" />
              Manual Handoff Checklist (Recorded for Audit Only)
            </div>
            <ul className="list-disc pl-4 space-y-1 text-xs text-console-text">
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
            {label && <label htmlFor={`decision-${node.id}`} className="block text-xs text-console-secondary">{label}</label>}
            <input
              id={`decision-${node.id}`}
              type="text"
              value={val}
              disabled={busyAction !== null}
              placeholder={placeholder}
              onChange={(e) => {
                if (pointer) setDataModel((prev) => setByPath(prev, pointer, e.target.value));
              }}
              className="w-full rounded-md border border-console-border bg-console-inset px-3 py-1.5 text-xs text-console-text placeholder:text-console-secondary focus:border-console-border focus:outline-none"
            />
          </div>
        );
      }
      case "Button": {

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
        const blocked =
          busyAction !== null ||
          fullFieldBlocked ||
          activeCount === 0 ||
          missingRequired.length > 0 ||
          invalidJson.length > 0 ||
          (siblingRestoreConflicts.length > 0 && !confirmFullRestore);

        return (
          <div key={node.id} className="space-y-2.5 pt-1">
            {fullFields.length > 0 && <fieldset disabled={busyAction !== null} className="space-y-3 rounded-console border border-console-border p-3">
              <legend className="px-1 text-sm font-medium">Approve full live field values</legend>
              <p className="text-xs text-console-secondary">Terraform adopts the complete field value shown below. Other selected fields keep their chosen decisions.</p>
              {fullFields.map(field => <label key={field} className="flex items-start gap-2 text-xs text-console-text">
                <input type="checkbox" className="mt-0.5 accent-console-accent"
                  checked={approvedFullFields.includes(field)} disabled={conflictingFullFields.includes(field)}
                  onChange={event => { setReviewed(""); setFullFieldApproval({ key: selectionKey,
                    paths: event.target.checked ? [...approvedFullFields, field] : approvedFullFields.filter(path => path !== field) }); }} />
                <span className="min-w-0"><strong>Adopt the full live value of <code>{field}</code></strong>
                  <code className="block whitespace-pre-wrap break-all">{JSON.stringify(changes.find(change => change.path === field)?.after, null, 2)}</code>
                  {conflictingFullFields.includes(field) && <span className="block text-console-warning">Choose Update Terraform for every decision in this field to approve its full value.</span>}
                </span>
              </label>)}
              {pendingFullFields.length > 0 && <p role="status" className="text-xs text-console-secondary">Approve the full field value to review these decisions.</p>}
            </fieldset>}
            <div className="decision-actions">
              {reviewed === reviewKey && <div role="status" className="basis-full"><strong>Confirm these decisions</strong><ul>{surface.compiledItems.flatMap(item => {
                const choice = item.options.find(o => o.option_id === itemsState[item.item_id]?.selectedOptionId);
                return choice && choice.execution_kind !== "no_action" ? <li key={item.item_id}>{fieldTitle(item.title, item.terraform_address || resourceAddress, item.attribute_path)}<br />{choice.label}</li> : [];
              })}</ul></div>}
              <button
                type="button"
                disabled={blocked}
                onClick={() => {
                  if (reviewed !== reviewKey) setReviewed(reviewKey);
                  else { setReviewed(""); handleExecute(); }
                }}
                className="console-primary inline-flex items-center gap-1.5 rounded-md bg-console-primary px-4 py-2 text-xs font-semibold text-console-on-primary hover:bg-console-accent disabled:opacity-50 cursor-pointer transition"
              >
                {busyAction === "reconcile" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                )}
                {busyAction === "reconcile" ? "Submitting..." : reviewed === reviewKey ? "Confirm and submit" : `Review ${activeCount} decision${activeCount === 1 ? "" : "s"}`}
              </button>
            </div>

            {(importPreview.length > 0 || createPreview.length > 0) && <p className="text-sm">
              {importPreview.length > 0 && <span>Import <code>{importPreview.join(", ")}</code></span>}
              {createPreview.length > 0 && <span> Create <code>{createPreview.join(", ")}</code></span>}
            </p>}
            <details className="decision-notes">
              <summary>Add instructions or rationale</summary>
              {renderNode("global_rationale")}
              {byKind.terraform_pr > 0 && <label className="block text-xs text-console-text">
              Instructions for the coding agent (optional)
              <textarea value={engineerPrompt} rows={3} maxLength={8000} disabled={busyAction !== null}
                placeholder="Describe how to implement the approved change."
                onChange={event => setEngineerPrompt(event.target.value)}
                className="mt-1 block w-full rounded border border-console-border bg-console-inset p-2 text-sm" />
            </label>}
            </details>

            {byKind.restore_aws > 0 && <button type="button" disabled={busyAction !== null} onClick={onWorkspaceRestore} className="text-xs text-console-warning underline">Review workspace restore</button>}
            {splitAddrs.length > 0 && (
              <div className="rounded-md border border-console-warning bg-console-warning-bg px-3 py-2 text-xs text-console-warning">
                <strong>Split Sequence Active ({splitAddrs.join(", ")}):</strong> Step 1 opens the Scoped Terraform PR
                for kept/customized changes; Step 2 AWS restore stays held until PR merge + fresh scan so adopted
                attributes are preserved.
              </div>
            )}

            {siblingRestoreConflicts.length > 0 && (
              <div className="rounded-md border border-console-warning bg-console-warning-bg px-3 py-2.5 space-y-2 text-xs text-console-warning">
                <p>
                  <strong>Full-Resource Restore Notice:</strong> Terraform restores whole resource instances. Reverting{" "}
                  {siblingRestoreConflicts.map((c) => `${c.addr} (also reverts: ${c.untouched.join(", ")})`).join("; ")}.
                </p>
                <label className="flex items-center gap-2 cursor-pointer text-console-text">
                  <input
                    type="checkbox"
                    checked={confirmFullRestore}
                    disabled={busyAction !== null}
                    onChange={(e) => setConfirmFullRestore(e.target.checked)}
                    className="accent-console-accent"
                  />
                  <span>Confirm full-resource restore (I want all listed attributes reverted to Terraform)</span>
                </label>
              </div>
            )}

            {missingRequired.length > 0 && (
              <div className="rounded-md border border-console-error bg-console-error-bg px-3 py-2 text-xs text-console-error">
                Missing required input(s): {missingRequired.join(" · ")}
              </div>
            )}
            {invalidJson.length > 0 && (
              <div className="rounded-md border border-console-error bg-console-error-bg px-3 py-2 text-xs text-console-error">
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

      <div className="rounded-md border border-console-border bg-console-inset">
        <button
          type="button"
          onClick={() => setShowProtocol((s) => !s)}
          className="w-full flex items-center justify-between px-3 py-1.5 text-xs font-mono text-console-secondary hover:text-console-text cursor-pointer"
        >
          <span className="inline-flex items-center gap-1.5">
            <Code2 className="w-3.5 h-3.5" />
            Decision details
          </span>
          {showProtocol ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
        </button>
        {showProtocol && (
          <pre className="border-t border-console-border p-3 text-xs font-mono text-console-secondary overflow-x-auto max-h-72">
            {JSON.stringify({ messages: surface.messages, liveDataModel: dataModel }, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
}
