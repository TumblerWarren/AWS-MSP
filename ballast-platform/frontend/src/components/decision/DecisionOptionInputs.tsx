import { ConsoleSelect } from "../ConsoleSelect";
import type { DecisionOptionInput } from "../../types";
import { getByPath } from "../../hooks/useDecisionPreview";

export function DecisionOptionInputs({
  nodeId,
  selectedId,
  inputsBasePath,
  inputsByOption,
  dataModel,
  disabled,
  onChangeValue,
}: {
  nodeId: string;
  selectedId: string;
  inputsBasePath: string;
  inputsByOption: Record<string, DecisionOptionInput[]>;
  dataModel: Record<string, unknown>;
  disabled: boolean;
  onChangeValue: (path: string, value: unknown) => void;
}) {
  const activeInputs = inputsByOption[selectedId] ?? [];
  if (activeInputs.length === 0) return null;

  return (
    <div className="rounded-md border border-console-accent bg-console-accent-bg p-3 space-y-2.5">
      <div className="text-xs font-medium uppercase tracking-wider text-console-accent">
        Option parameters
      </div>
      {activeInputs.map(inp => {
        const path = `${inputsBasePath}/${selectedId}/${inp.name}`;
        const val = getByPath(dataModel, { path });
        const inputId = `parameter-${nodeId}-${selectedId}-${inp.name}`;
        return (
          <div key={inp.name} className="space-y-1">
            {inp.input_type === "checkbox" ? (
              <label className="flex items-center gap-2 text-xs text-console-text cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(val)}
                  disabled={disabled}
                  onChange={e => onChangeValue(path, e.target.checked)}
                  className="accent-console-accent"
                />
                <span>
                  {inp.label}
                  {inp.required && <span className="text-console-error ml-1">*</span>}
                </span>
              </label>
            ) : inp.input_type === "select" ? (
              <>
                <label htmlFor={inputId} className="block text-xs text-console-text">
                  {inp.label}
                  {inp.required && <span className="text-console-error ml-1">*</span>}
                </label>
                <ConsoleSelect
                  id={inputId}
                  value={val !== undefined && val !== null ? String(val) : ""}
                  disabled={disabled}
                  onChange={e => onChangeValue(path, e.target.value)}
                  className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs text-console-text"
                >
                  <option value="">Select value...</option>
                  {inp.choices.map(ch => (
                    <option key={ch} value={ch}>
                      {ch}
                    </option>
                  ))}
                </ConsoleSelect>
              </>
            ) : inp.input_type === "number" ? (
              <>
                <label htmlFor={inputId} className="block text-xs text-console-text">
                  {inp.label}
                  {inp.required && <span className="text-console-error ml-1">*</span>}
                </label>
                <input
                  id={inputId}
                  type="number"
                  step="any"
                  value={val === undefined || val === null ? "" : String(val)}
                  disabled={disabled}
                  placeholder={inp.placeholder ?? ""}
                  onChange={e => onChangeValue(path, e.target.value)}
                  className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs font-mono text-console-text placeholder:text-console-secondary"
                />
              </>
            ) : inp.input_type === "json" ? (
              <>
                <label htmlFor={inputId} className="block text-xs text-console-text">
                  {inp.label}
                  {inp.required && <span className="text-console-error ml-1">*</span>}
                </label>
                <textarea
                  id={inputId}
                  rows={3}
                  value={val === undefined ? "" : typeof val === "string" ? val : JSON.stringify(val, null, 2)}
                  disabled={disabled}
                  placeholder={inp.placeholder ?? "{}"}
                  onChange={e => onChangeValue(path, e.target.value)}
                  className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs font-mono text-console-text placeholder:text-console-secondary"
                />
              </>
            ) : (
              <>
                <label htmlFor={inputId} className="block text-xs text-console-text">
                  {inp.label}
                  {inp.required && <span className="text-console-error ml-1">*</span>}
                  {inp.degraded_from && (
                    <span className="ml-2 font-mono text-xs text-console-secondary">
                      ({inp.degraded_from} → text)
                    </span>
                  )}
                </label>
                <input
                  id={inputId}
                  type="text"
                  value={val === undefined || val === null ? "" : String(val)}
                  disabled={disabled}
                  placeholder={inp.placeholder ?? ""}
                  onChange={e => onChangeValue(path, e.target.value)}
                  className="w-full rounded border border-console-border bg-console-inset px-2.5 py-1.5 text-xs font-mono text-console-text placeholder:text-console-secondary"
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
