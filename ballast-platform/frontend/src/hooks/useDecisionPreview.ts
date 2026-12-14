import { useMemo } from "react";
import type {
  A2uiComponentNode,
  A2uiDecisionSurface,
  AttrChange,
  DecisionOption,
} from "../types";

export interface A2uiItemState {
  selectedOptionId?: string;
  inputs?: Record<string, Record<string, unknown>>;
  note?: string;
}

export interface HighRiskMatch {
  address: string;
  reasons: string[];
}

export interface DecisionPreviewStats {
  byKind: {
    no_action: number;
    terraform_pr: number;
    restore_aws: number;
    defer: number;
    manual_handoff: number;
  };
  activeCount: number;
  splitAddrs: string[];
  siblingRestoreConflicts: { addr: string; untouched: string[] }[];
  missingRequired: string[];
  invalidJson: string[];
  importPreview: string[];
  createPreview: string[];
  highRiskItems: HighRiskMatch[];
  highRiskAddresses: string[];
}

export function resolvePointer(bound: unknown): string | null {
  if (typeof bound === "string" && bound.startsWith("/")) return bound;
  if (bound && typeof bound === "object" && "path" in bound) {
    const p = (bound as { path?: unknown }).path;
    return typeof p === "string" ? p : null;
  }
  return null;
}

export function getByPath(root: Record<string, unknown>, pathOrBound: unknown): unknown {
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

export function setByPath(root: Record<string, unknown>, pointer: string, value: unknown): Record<string, unknown> {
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

export function parseSurfaceMessages(surface: A2uiDecisionSurface): {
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

const PUBLIC_CIDR_PATHS = new Set(["ingress", "cidr_ipv4", "cidr_ipv6", "cidr_blocks", "ipv6_cidr_blocks"]);
const IAM_SENSITIVE_PATHS = new Set(["assume_role_policy", "policy", "policy_arn", "managed_policy_arns"]);
const DELETION_GUARD_PATHS = new Set(["deletion_protection", "disable_api_termination"]);

function rootPathSegment(path: string): string {
  return path.split(/[.[]/)[0] || path;
}

function toNumber(val: unknown): number | null {
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string" && val.trim() !== "") {
    const parsed = Number(val);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function toBool(val: unknown): boolean | null {
  if (typeof val === "boolean") return val;
  if (val === "true") return true;
  if (val === "false") return false;
  return null;
}

/** Deterministic client-side mirror of ballast_policy.gate._high_risk_reasons. */
export function detectHighRiskForAttr(
  resourceAddress: string,
  resourceType: string,
  path: string | null | undefined,
  before: unknown,
  after: unknown,
  added?: unknown[],
): string[] {
  const reasons: string[] = [];
  if (!path) return reasons;
  const root = rootPathSegment(path);
  const leaf = path.split(".").pop() ?? path;

  if (PUBLIC_CIDR_PATHS.has(root) || PUBLIC_CIDR_PATHS.has(leaf)) {
    const candidate = added && added.length > 0 ? added : after;
    const blob = typeof candidate === "string" ? candidate : JSON.stringify(candidate ?? "");
    if (blob.includes("0.0.0.0/0") || blob.includes("::/0")) {
      reasons.push(`${resourceAddress}: introduces open public CIDR (0.0.0.0/0 or ::/0) on ${path}`);
    }
  }

  const isIam = resourceType.startsWith("aws_iam_") || /(?:^|\.)aws_iam_[a-z0-9_]+\./.test(resourceAddress);
  if (isIam && (IAM_SENSITIVE_PATHS.has(root) || IAM_SENSITIVE_PATHS.has(leaf))) {
    reasons.push(`${resourceAddress}: modifies IAM permissions or trust policy (${path})`);
  }

  if (root === "backup_retention_period" || leaf === "backup_retention_period") {
    const bNum = toNumber(before);
    const aNum = toNumber(after);
    if (bNum !== null && aNum !== null && aNum < bNum) {
      reasons.push(`${resourceAddress}: lowers backup_retention_period (${bNum} → ${aNum})`);
    }
  }

  if (DELETION_GUARD_PATHS.has(root) || DELETION_GUARD_PATHS.has(leaf)) {
    const bBool = toBool(before);
    const aBool = toBool(after);
    if (bBool === true && aBool === false) {
      reasons.push(`${resourceAddress}: disables ${leaf}`);
    }
  }

  return reasons;
}

export function useDecisionPreview({
  surface,
  dataModel,
  resourceAddress,
  resourceType,
  changes,
  structuredPaths,
  approvedFullFields,
}: {
  surface: A2uiDecisionSurface;
  dataModel: Record<string, unknown>;
  resourceAddress: string;
  resourceType: string;
  changes: AttrChange[];
  structuredPaths: string[];
  approvedFullFields: string[];
}) {
  const itemsState = useMemo(
    () => (dataModel.items ?? {}) as Record<string, A2uiItemState | undefined>,
    [dataModel.items],
  );

  const fullFieldState = useMemo(() => {
    const fullFields = structuredPaths.filter(field =>
      surface.compiledItems.some(item => {
        const option = item.options.find(opt => opt.option_id === itemsState[item.item_id]?.selectedOptionId);
        const path = item.attribute_path;
        return (
          option?.execution_kind === "terraform_pr" &&
          !option.inputs.length &&
          !option.creates?.length &&
          item.scope_kind !== "unmanaged_component" &&
          item.terraform_address === resourceAddress &&
          (path === field || path?.startsWith(field + ".") || path?.startsWith(field + "["))
        );
      }),
    );

    const conflictingFullFields = fullFields.filter(field =>
      surface.compiledItems.some(item => {
        const path = item.attribute_path;
        if (
          item.scope_kind === "unmanaged_component" ||
          (item.terraform_address || resourceAddress) !== resourceAddress ||
          !(path === field || path?.startsWith(field + ".") || path?.startsWith(field + "["))
        ) {
          return false;
        }
        const option = item.options.find(opt => opt.option_id === itemsState[item.item_id]?.selectedOptionId);
        return option?.execution_kind !== "terraform_pr" || !!option.inputs.length || !!option.creates?.length;
      }),
    );

    const pendingFullFields = fullFields.filter(field => !approvedFullFields.includes(field));
    const fullFieldBlocked = pendingFullFields.length > 0 || conflictingFullFields.length > 0;

    return { fullFields, conflictingFullFields, pendingFullFields, fullFieldBlocked };
  }, [structuredPaths, surface.compiledItems, itemsState, resourceAddress, approvedFullFields]);

  const previewStats = useMemo<DecisionPreviewStats>(() => {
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
    const highRiskByAddr = new Map<string, Set<string>>();

    function addHighRisk(address: string, reason: string) {
      const cleaned = reason.trim();
      if (!cleaned) return;
      let bucket = highRiskByAddr.get(address);
      if (!bucket) {
        bucket = new Set<string>();
        highRiskByAddr.set(address, bucket);
      }
      bucket.add(cleaned);
    }

    for (const item of surface.compiledItems) {
      const state = itemsState[item.item_id];
      const selectedId = state?.selectedOptionId ?? "no_action";
      const opt: DecisionOption | undefined =
        item.options.find(o => o.option_id === selectedId) ?? item.options[0];
      if (!opt) continue;

      if (opt.execution_kind in byKind) {
        byKind[opt.execution_kind as keyof typeof byKind] += 1;
      } else {
        byKind.manual_handoff += 1;
      }

      if (opt.execution_kind === "terraform_pr") {
        const address = item.terraform_address || resourceAddress;
        if (item.terraform_address) prAddrs.add(item.terraform_address);
        const optInputs = state?.inputs?.[opt.option_id] ?? {};
        const impVal = optInputs.import_id ?? item.import_id;
        if (impVal && (item.scope_kind === "unmanaged_component" || "import_id" in optInputs)) {
          importPreview.push(String(impVal));
        }
        for (const c of opt.creates ?? []) {
          createPreview.push(c.address ? `${c.address} (${c.resource_type})` : c.resource_type);
        }

        // High-risk checks for Update IaC selections
        const hasCustomInput = "desired_value" in optInputs || "allowed_cidr" in optInputs;
        const matchedChanges = item.attribute_path
          ? changes.filter(
              c =>
                c.path === item.attribute_path ||
                item.attribute_path?.startsWith(c.path + ".") ||
                item.attribute_path?.startsWith(c.path + "["),
            )
          : changes;

        const rType = item.aws_resource_type || resourceType;
        if (hasCustomInput) {
          const customVal = optInputs.allowed_cidr ?? optInputs.desired_value;
          const baseChange = matchedChanges[0];
          for (const reason of detectHighRiskForAttr(
            address,
            rType,
            item.attribute_path ?? baseChange?.path,
            baseChange?.before ?? item.before_preview,
            customVal,
          )) {
            addHighRisk(address, reason);
          }
        } else {
          for (const ch of matchedChanges) {
            for (const reason of detectHighRiskForAttr(address, rType, ch.path, ch.before, ch.after, ch.added)) {
              addHighRisk(address, reason);
            }
          }
          if (item.after_preview && (item.after_preview.includes("0.0.0.0/0") || item.after_preview.includes("::/0"))) {
            addHighRisk(address, `${address}: adopts open public CIDR (${item.after_preview})`);
          }
        }

        const optIsHighRisk = opt.risk === "high" || opt.risk === "critical";
        const itemIsHighRisk = item.risk === "high" || item.risk === "critical";
        if (item.warning_banner && (!hasCustomInput || optIsHighRisk)) {
          addHighRisk(address, `${address}: ${item.warning_banner}`);
        } else if (optIsHighRisk || (itemIsHighRisk && !hasCustomInput)) {
          const existing = highRiskByAddr.get(address);
          if (!existing || existing.size === 0) {
            addHighRisk(address, `${address}: ${item.title} is flagged as ${optIsHighRisk ? opt.risk : item.risk} risk`);
          }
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

    const splitAddrs = Array.from(prAddrs).filter(a => restoreAddrs.has(a));
    const immediateRestoreAddrs = Array.from(restoreAddrs).filter(a => !splitAddrs.includes(a));
    const siblingRestoreConflicts = immediateRestoreAddrs
      .filter(addr => (untouchedByAddr.get(addr)?.length ?? 0) > 0)
      .map(addr => ({ addr, untouched: untouchedByAddr.get(addr)! }));

    const highRiskItems: HighRiskMatch[] = Array.from(highRiskByAddr.entries()).map(([address, reasons]) => ({
      address,
      reasons: Array.from(reasons),
    }));
    const highRiskAddresses = highRiskItems.map(item => item.address);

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
      highRiskItems,
      highRiskAddresses,
    };
  }, [surface.compiledItems, itemsState, resourceAddress, resourceType, changes]);

  return {
    itemsState,
    previewStats,
    ...fullFieldState,
  };
}
