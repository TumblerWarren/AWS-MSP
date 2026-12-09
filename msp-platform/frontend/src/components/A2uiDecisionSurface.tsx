import { ConsoleSelect } from "./ConsoleSelect";
import { DecisionOptionInputs } from "./decision/DecisionOptionInputs";
import { DecisionSubmitPanel } from "./decision/DecisionSubmitPanel";
import catalog from "../awsServiceCatalog.json";
import { useEffect, useMemo, useRef, useState, Fragment, type ReactNode } from "react";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Code2,
  GitPullRequest,
  Layers,
  Wand2,
} from "lucide-react";
import type {
  A2uiDecisionSurface,
  AttrChange,
  DecisionOptionInput,
  SelectedItemDecision,
} from "../types";
import {
  getByPath,
  parseSurfaceMessages,
  resolvePointer,
  setByPath,
  useDecisionPreview,
} from "../hooks/useDecisionPreview";

export interface ReconcileSubmitPayload {
  rationale: string;
  engineer_prompt?: string;
  decision_version: string;
  confirm_full_resource_restore: boolean;
  approved_full_fields: string[];
  approved_companions?: string[];
  acknowledged_high_risk?: string[];
  selections: SelectedItemDecision[];
}

interface Props {
  surface: A2uiDecisionSurface;
  resourceAddress: string;
  resourceType: string;
  repository: string;
  rootDir: string;
  changes: AttrChange[];
  busyAction: string | null;
  structuredPaths: string[];
  submitError?: string | null;
  onClearSubmitError?: () => void;
  onWorkspaceRestore: () => void;
  onSubmit: (payload: ReconcileSubmitPayload) => void;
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

export function A2uiDecisionSurfaceView({
  surface,
  resourceAddress,
  resourceType,
  repository,
  rootDir,
  changes,
  busyAction,
  onSubmit,
  structuredPaths,
  submitError,
  onClearSubmitError,
  onWorkspaceRestore,
}: Props) {
  const parsed = useMemo(() => parseSurfaceMessages(surface), [surface]);
  const [dataModel, setDataModel] = useState<Record<string, unknown>>(parsed.initialData);
  const [activeTab, setActiveTab] = useState(0);
  const [reviewed, setReviewed] = useState("");
  const [showProtocol, setShowProtocol] = useState(false);
  const [engineerPrompt, setEngineerPrompt] = useState("");
  const [companionsText, setCompanionsText] = useState("");
  const [confirmFullRestore, setConfirmFullRestore] = useState(false);
  const [fullFieldApproval, setFullFieldApproval] = useState({ key: "", paths: [] as string[] });
  const [highRiskAck, setHighRiskAck] = useState({ key: "", checked: false });
  const confirmBoxRef = useRef<HTMLDivElement>(null);

  const versionKey = `${surface.surfaceId}:${surface.decisionVersion || surface.boundFingerprint}:${surface.source}`;
  const lastVersionRef = useRef<string>(versionKey);
  useEffect(() => {
    if (lastVersionRef.current !== versionKey) {
      lastVersionRef.current = versionKey;
      setEngineerPrompt("");
      setCompanionsText("");
      setDataModel(parsed.initialData);
      setActiveTab(0);
      setConfirmFullRestore(false);
      setFullFieldApproval({ key: "", paths: [] });
      setHighRiskAck({ key: "", checked: false });
      setReviewed("");
    }
  }, [versionKey, parsed.initialData]);

  const rawItems = (dataModel.items ?? {}) as Record<
    string,
    { selectedOptionId?: string; inputs?: Record<string, Record<string, unknown>>; note?: string } | undefined
  >;
  const selectionKey = JSON.stringify([
    versionKey,
    surface.compiledItems.map(item => [
      item.item_id,
      rawItems[item.item_id]?.selectedOptionId,
      rawItems[item.item_id]?.inputs,
    ]),
  ]);

  const approvedFullFields = useMemo(
    () => (fullFieldApproval.key === selectionKey ? fullFieldApproval.paths : []),
    [fullFieldApproval, selectionKey],
  );
  const highRiskAcknowledged = highRiskAck.key === selectionKey && highRiskAck.checked;

  const {
    itemsState,
    previewStats,
    fullFields,
    conflictingFullFields,
    pendingFullFields,
    fullFieldBlocked,
  } = useDecisionPreview({
    surface,
    dataModel,
    resourceAddress,
    resourceType,
    changes,
    structuredPaths,
    approvedFullFields,
  });

  const rationaleText = typeof dataModel.rationale === "string" ? dataModel.rationale : "";
  const requiresHighRiskAck = previewStats.highRiskItems.length > 0;
  const highRiskMissingRationale = requiresHighRiskAck && !rationaleText.trim();
  const highRiskBlocked = requiresHighRiskAck && (!highRiskAcknowledged || highRiskMissingRationale);

  const reviewKey = JSON.stringify([
    versionKey,
    dataModel,
    engineerPrompt,
    companionsText,
    confirmFullRestore,
    highRiskAcknowledged,
  ]);

  useEffect(() => {
    if (reviewed === reviewKey) {
      confirmBoxRef.current?.focus();
    }
  }, [reviewed, reviewKey]);

  function applyRecommendations() {
    setConfirmFullRestore(false);
    setFullFieldApproval({ key: "", paths: [] });
    setHighRiskAck({ key: "", checked: false });
    onClearSubmitError?.();
    setDataModel(prev => {
      const next = structuredClone(prev);
      const itemsObj = ((next.items as Record<string, unknown>) ?? {}) as Record<
        string,
        { selectedOptionId?: string }
      >;
      for (const item of surface.compiledItems) {
        const rec = item.options.find(o => o.recommended);
        if (!rec || rec.execution_kind === "no_action" || (rec.creates?.length ?? 0) > 0) continue;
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
      busyAction !== null ||
      fullFieldBlocked ||
      highRiskBlocked
    ) {
      return;
    }

    const selections: SelectedItemDecision[] = [];
    for (const item of surface.compiledItems) {
      const st = itemsState[item.item_id];
      const opt = item.options.find(o => o.option_id === st?.selectedOptionId) ?? item.options[0];
      if (!opt || opt.execution_kind === "no_action") continue;
      const allowedInputNames = new Set(opt.inputs.map(i => i.name));
      const cleanInputs: Record<string, unknown> = {};
      const activeOptInputs = st?.inputs?.[opt.option_id] ?? {};
      for (const inp of opt.inputs) {
        if (!allowedInputNames.has(inp.name)) continue;
        const rawVal = activeOptInputs[inp.name];
        if (rawVal === undefined) continue;
        if (inp.input_type === "number" && typeof rawVal === "string") {
          const trimmed = rawVal.trim();
          if (trimmed !== "" && !Number.isNaN(Number(trimmed))) cleanInputs[inp.name] = Number(trimmed);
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

    const approvedCompanions = companionsText.split(/\r?\n/).map(line => line.trim()).filter(Boolean);

    onSubmit({
      rationale: rationaleText,
      engineer_prompt: previewStats.byKind.terraform_pr ? engineerPrompt.trim() : undefined,
      decision_version: surface.decisionVersion,
      confirm_full_resource_restore: confirmFullRestore,
      approved_full_fields: approvedFullFields.filter(field => fullFields.includes(field)),
      approved_companions: approvedCompanions.length > 0 ? approvedCompanions : undefined,
      acknowledged_high_risk: requiresHighRiskAck ? previewStats.highRiskAddresses : undefined,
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
            return option ? [{ item, option }] : [];
          });
          return (
            <div className="review-layout">
              <div className="changes-panel min-w-0 space-y-3">
                <h2>Choose remediation decisions ({surface.compiledItems.length})</h2>
                {children.filter(id => id !== "submit_btn" && id !== "global_rationale").map(renderNode)}
              </div>
              <aside className="review-summary">
                <h3>Decision summary</h3>
                {previewStats.activeCount === 0 ? (
                  <p>No decisions selected.</p>
                ) : (
                  <figure className="decision-route" aria-label="Selected reconciliation destinations">
                    <figcaption className="break-all">{repository} / {rootDir || "."}</figcaption>
                    <ul>
                      {decisions
                        .filter(({ option }) => option.execution_kind !== "no_action")
                        .map(({ item, option }) => {
                          const address = item.terraform_address || resourceAddress;
                          const artwork = serviceArtwork(item.aws_resource_type || "", address);
                          const restore = option.execution_kind === "restore_aws";
                          const pullRequest = option.execution_kind === "terraform_pr";
                          const field = fieldTitle(item.title, address, item.attribute_path);
                          const fullField = fullFields.find(
                            f =>
                              item.attribute_path === f ||
                              item.attribute_path?.startsWith(f + ".") ||
                              item.attribute_path?.startsWith(f + "["),
                          );
                          const target = restore
                            ? item.before_preview
                            : pullRequest && !option.inputs.length && !option.creates?.length
                              ? fullField
                                ? JSON.stringify(changes.find(change => change.path === fullField)?.after)
                                : item.after_preview
                              : null;
                          const held = restore && previewStats.splitAddrs.includes(address);
                          return (
                            <li key={item.item_id} className="flex items-start gap-2">
                              {pullRequest ? (
                                <GitPullRequest aria-hidden="true" size={24} />
                              ) : (
                                artwork.icon && (
                                  <img
                                    width="24"
                                    height="24"
                                    alt={iconNames[artwork.icon]}
                                    src={`/aws-icons/catalog/${artwork.icon}.svg`}
                                  />
                                )
                              )}
                              <div className="min-w-0">
                                <strong>{restore ? "Restore AWS" : pullRequest ? "Update IaC pull request" : option.label}</strong>
                                <div>
                                  {fullField && pullRequest ? `${fullField} (full field)` : field}
                                  {target != null && (
                                    <>
                                      {" "}to <code className="break-all">{displayValue(target)}</code>
                                    </>
                                  )}
                                </div>
                                {target == null && (restore || pullRequest) && <small>{option.label}</small>}
                                {held && <small>After the pull request merges and a fresh scan completes</small>}
                              </div>
                            </li>
                          );
                        })}
                    </ul>
                  </figure>
                )}
                {renderNode("submit_btn")}
              </aside>
            </div>
          );
        }
        if (children.length && children.every(id => parsed.components.get(id)?.component === "Card")) {
          return (
            <table key={node.id} className="changes-table" aria-label="Detected changes">
              <thead>
                <tr>
                  <th scope="col">Resource and field</th>
                  <th scope="col">Expected (IaC)</th>
                  <th scope="col">Observed (AWS)</th>
                  <th scope="col">Decision</th>
                </tr>
              </thead>
              <tbody>{children.map(renderNode)}</tbody>
            </table>
          );
        }
        return <div key={node.id} className="space-y-3">{children.map(renderNode)}</div>;
      }
      case "Row": {
        const children = (node.children as string[] | undefined) ?? [];
        return <div key={node.id} className="flex flex-wrap items-center gap-2">{children.map(renderNode)}</div>;
      }
      case "Card": {
        const content = parsed.components.get(String(node.child))?.children as string[] | undefined;
        if (!content) return null;
        const field = content.find(id => parsed.components.get(id)?.component === "ResourceBadge");
        const diff = content.map(id => parsed.components.get(id)).find(part => part?.component === "DiffBlock");
        const picker = content.find(id => parsed.components.get(id)?.component === "ChoicePicker");
        const risk = content.find(id => parsed.components.get(id)?.component === "RiskBanner");
        const supplemental = content
          .filter(id => ["ManualChecklist", "TextField", "OptionInputGroup"].includes(String(parsed.components.get(id)?.component)))
          .map(id => {
            const rendered = renderNode(id);
            if (!rendered || parsed.components.get(id)?.component !== "TextField") return rendered;
            return <details key={id} className="decision-notes"><summary>Add item note</summary>{rendered}</details>;
          })
          .filter(Boolean);
        return (
          <Fragment key={node.id}>
            <tr className={supplemental.length ? "change-row has-details" : "change-row"}>
              <th scope="row">{field && renderNode(field)}{risk && renderNode(risk)}</th>
              <td><span className="cell-label">Expected (IaC)</span><code className="change-value break-all">{diff ? displayValue(diff.before) : "Unavailable"}</code></td>
              <td><span className="cell-label">Observed (AWS)</span><code className="change-value break-all">{diff ? displayValue(diff.after) : "Unavailable"}</code></td>
              <td>{picker && renderNode(picker)}</td>
            </tr>
            {supplemental.length > 0 && <tr className="change-details"><td colSpan={4}>{supplemental}</td></tr>}
          </Fragment>
        );
      }
      case "Tabs": {
        const tabs = (node.tabs as { title: string; child: string }[] | undefined) ?? [];
        if (tabs.length === 0) return null;
        const clamped = Math.min(activeTab, tabs.length - 1);
        return (
          <div key={node.id} className="space-y-3">
            <div className="flex flex-wrap items-center gap-1.5 border-b border-console-border pb-2" role="tablist" aria-label="Decision categories">
              {tabs.map((tab, idx) => (
                <button
                  key={tab.title}
                  type="button"
                  role="tab"
                  aria-selected={clamped === idx}
                  onClick={() => setActiveTab(idx)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer transition ${
                    clamped === idx ? "bg-console-selected text-console-text border border-console-border" : "text-console-secondary hover:text-console-text border border-transparent"
                  }`}
                >
                  <Layers className="w-3 h-3" aria-hidden="true" />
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
        if (String(node.variant ?? "body") === "caption") {
          return (
            <div key={node.id} className="flex flex-wrap items-center justify-end gap-2 text-xs text-console-secondary">
              <button
                type="button"
                onClick={applyRecommendations}
                disabled={busyAction !== null}
                className="inline-flex items-center gap-1 rounded border border-console-success bg-console-success-bg px-2 py-0.5 text-xs font-medium text-console-success hover:bg-console-success-bg disabled:opacity-50 cursor-pointer"
              >
                <Wand2 className="w-3 h-3" aria-hidden="true" />
                Select recommended options
              </button>
            </div>
          );
        }
        return <p key={node.id} className="text-xs text-console-text">{txt}</p>;
      }
      case "ResourceBadge": {
        const address = String(node.terraformAddress || resourceAddress);
        const heading = fieldTitle(String(node.title ?? ""), address, String(node.attributePath || ""));
        const artwork = serviceArtwork(String(node.awsResourceType || ""), address);
        return (
          <header key={node.id} className="field-heading">
            {artwork.icon && <img src={`/aws-icons/catalog/${artwork.icon}.svg`} width="36" height="36" alt={iconNames[artwork.icon]} />}
            <div className="min-w-0"><h3>{heading}</h3><code className="break-all">{address}</code></div>
            {node.scopeKind === "unmanaged_component" && <small>Unmanaged</small>}
          </header>
        );
      }
      case "RiskBanner": {
        const critical = String(node.severity ?? "high") === "critical";
        return (
          <div key={node.id} className={`flex items-start gap-2 change-risk rounded-md px-2 py-1 text-xs ${critical ? "bg-console-error-bg text-console-error" : "bg-console-warning-bg text-console-warning"}`}>
            <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{String(node.text ?? "")}</span>
          </div>
        );
      }
      case "DiffBlock":
        return (
          <dl key={node.id} className="drift-comparison">
            {([["Expected (IaC)", node.before], ["Observed (AWS)", node.after]] as const).map(([label, value]) => (
              <div key={label}><dt>{label}</dt><dd><code className="break-all">{value == null || value === "" ? "Absent" : String(value)}</code></dd></div>
            ))}
          </dl>
        );
      case "ChoicePicker": {
        const pointer = resolvePointer(node.value);
        const currentVal = String(getByPath(dataModel, node.value) ?? "no_action");
        const options = (node.options as { value: string; label: string; description: string; executionKind: string; recommended: boolean }[]) ?? [];
        const selected = options.find(option => option.value === currentVal);
        const item = surface.compiledItems.find(it => node.id === `picker_${it.item_id}`);
        const field = item && fieldTitle(item.title, item.terraform_address || resourceAddress, item.attribute_path);
        const labels: Record<string, string> = {
          no_action: "Choose an outcome",
          keep_in_terraform: "Update IaC",
          restore_aws: "Restore AWS",
          customize_value: "Set custom value",
        };
        return (
          <div key={node.id} className="change-choice space-y-2">
            <label className="block text-xs font-medium text-console-text">
              <span className="cell-label">Decision</span>
              <ConsoleSelect
                aria-label={field ? `Decision for ${field}` : "Decision"}
                value={currentVal}
                disabled={busyAction !== null}
                onChange={event => {
                  setConfirmFullRestore(false);
                  setFullFieldApproval({ key: "", paths: [] });
                  setHighRiskAck({ key: "", checked: false });
                  onClearSubmitError?.();
                  if (pointer) setDataModel(prev => setByPath(prev, pointer, event.target.value));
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
            {selected && selected.executionKind !== "no_action" && <p className="text-xs text-console-text">{selected.description}</p>}
          </div>
        );
      }
      case "OptionInputGroup":
        return (
          <DecisionOptionInputs
            key={node.id}
            nodeId={node.id}
            selectedId={String(getByPath(dataModel, node.selectedOptionPath) ?? "")}
            inputsBasePath={String(node.inputsBasePath ?? "")}
            inputsByOption={(node.inputsByOption as Record<string, DecisionOptionInput[]> | undefined) ?? {}}
            dataModel={dataModel}
            disabled={busyAction !== null}
            onChangeValue={(path, val) => setDataModel(prev => setByPath(prev, path, val))}
          />
        );
      case "ManualChecklist": {
        const selectedId = String(getByPath(dataModel, node.selectedOptionPath) ?? "");
        const steps = ((node.stepsByOption as Record<string, string[]> | undefined) ?? {})[selectedId] ?? [];
        if (steps.length === 0) return null;
        return (
          <div key={node.id} className="rounded-md border border-console-accent bg-console-accent-bg p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-console-accent">
              <ClipboardCheck className="w-3.5 h-3.5" aria-hidden="true" />
              Manual handoff checklist (recorded for audit only)
            </div>
            <ul className="list-disc pl-4 space-y-1 text-xs text-console-text">
              {steps.map((step, i) => <li key={i}>{step}</li>)}
            </ul>
          </div>
        );
      }
      case "TextField": {
        const pointer = resolvePointer(node.value);
        const val = String(getByPath(dataModel, node.value) ?? "");
        const label = String(node.label ?? "");
        const itemNote = pointer && /^\/items\/([^/]+)\/note$/.exec(pointer);
        if (!previewStats.activeCount || (itemNote && (!itemsState[itemNote[1]]?.selectedOptionId || itemsState[itemNote[1]]?.selectedOptionId === "no_action"))) {
          return null;
        }
        const placeholder = String(node.placeholder ?? "");
        const inputId = `decision-${node.id}`;
        return (
          <div key={node.id} className="space-y-1">
            {label && <label htmlFor={inputId} className="block text-xs text-console-secondary">{label}</label>}
            <input
              id={inputId}
              type="text"
              aria-label={label ? undefined : placeholder || "Decision note"}
              value={val}
              disabled={busyAction !== null}
              placeholder={placeholder}
              onChange={e => { if (pointer) setDataModel(prev => setByPath(prev, pointer, e.target.value)); }}
              className="w-full rounded-md border border-console-border bg-console-inset px-3 py-1.5 text-xs text-console-text placeholder:text-console-secondary"
            />
          </div>
        );
      }
      case "Button":
        return (
          <DecisionSubmitPanel
            key={node.id}
            surface={surface}
            resourceAddress={resourceAddress}
            changes={changes}
            itemsState={itemsState}
            previewStats={previewStats}
            fullFields={fullFields}
            approvedFullFields={approvedFullFields}
            conflictingFullFields={conflictingFullFields}
            pendingFullFields={pendingFullFields}
            fullFieldBlocked={fullFieldBlocked}
            requiresHighRiskAck={requiresHighRiskAck}
            highRiskAcknowledged={highRiskAcknowledged}
            highRiskMissingRationale={highRiskMissingRationale}
            highRiskBlocked={highRiskBlocked}
            rationaleText={rationaleText}
            engineerPrompt={engineerPrompt}
            companionsText={companionsText}
            confirmFullRestore={confirmFullRestore}
            isReviewed={reviewed === reviewKey}
            confirmBoxRef={confirmBoxRef}
            busyAction={busyAction}
            submitError={submitError}
            globalRationaleNode={renderNode("global_rationale")}
            onToggleFullField={(field, checked) => {
              setReviewed("");
              setFullFieldApproval({
                key: selectionKey,
                paths: checked ? [...approvedFullFields, field] : approvedFullFields.filter(path => path !== field),
              });
            }}
            onToggleHighRiskAck={checked => {
              setReviewed("");
              setHighRiskAck({ key: selectionKey, checked });
            }}
            onChangeRationale={next => setDataModel(prev => setByPath(prev, "/rationale", next))}
            onChangeEngineerPrompt={setEngineerPrompt}
            onChangeCompanionsText={setCompanionsText}
            onChangeConfirmFullRestore={setConfirmFullRestore}
            onClearSubmitError={onClearSubmitError}
            onWorkspaceRestore={onWorkspaceRestore}
            onPrimaryClick={() => {
              onClearSubmitError?.();
              if (reviewed !== reviewKey) setReviewed(reviewKey);
              else {
                setReviewed("");
                handleExecute();
              }
            }}
          />
        );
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
          aria-expanded={showProtocol}
          onClick={() => setShowProtocol(s => !s)}
          className="w-full flex items-center justify-between px-3 py-1.5 text-xs font-mono text-console-secondary hover:text-console-text cursor-pointer"
        >
          <span className="inline-flex items-center gap-1.5">
            <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
            Decision details
          </span>
          {showProtocol ? <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" /> : <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />}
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
