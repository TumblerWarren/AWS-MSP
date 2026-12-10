import { useId, useState, type FormEvent, type ReactNode } from "react";
import type { OnboardingBinding, OnboardingTarget } from "../../types";
import { CopyableCode } from "../ConsoleUI";
import { engineLabel } from "./targets";

type ControlProps = {
  id: string;
  name: string;
  "aria-invalid"?: true;
  "aria-describedby"?: string;
};

export function Field({ name, label, error, children }: {
  name: string; label: string; error?: string; children: (props: ControlProps) => ReactNode;
}) {
  const id = useId();
  return <div>
    <label htmlFor={id}>{label}</label>
    {children({
      id, name,
      "aria-invalid": error ? true : undefined,
      "aria-describedby": error ? `${id}-error` : undefined,
    })}
    {error && <p id={`${id}-error`} className="mt-1 text-sm text-console-error">{error}</p>}
  </div>;
}

export function BindingForm({ target, region, busy, errors, draft, editing, canRebind, onSave, onRebind, onCancel }: {
  target: OnboardingTarget;
  region?: string;
  busy: boolean;
  errors: Record<string, string>;
  draft?: OnboardingBinding;
  editing: boolean;
  canRebind: boolean;
  onSave: (binding: OnboardingBinding) => void;
  onRebind: (binding: OnboardingBinding) => void;
  onCancel: () => void;
}) {
  const initial = draft ?? target;
  const engine = engineLabel(target);
  const [workspace, setWorkspace] = useState(initial.workspace ?? "default");
  const [prefix, setPrefix] = useState(initial.workspace_key_prefix ?? "env:");
  const [locator, setLocator] = useState(initial.state_locator ?? "");
  const workspaceName = workspace.trim() || "default";
  const hasPrefix = workspaceName !== "default";
  const baseKey = /^s3:\/\/[^/]+\/(.+)$/.exec(locator.trim())?.[1];
  const effectiveKey = baseKey && (hasPrefix
    ? `${(prefix.trim() || "env:").replace(/\/+$/, "")}/${workspaceName}/${baseKey}`
    : baseKey);
  const isOpenTofu = target.engine === "opentofu";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const value = (key: string) => String(data.get(key) ?? "").trim();
    const binding: OnboardingBinding = {
      environment: value("environment"),
      workspace: workspaceName,
      region: value("region"),
      account_id: value("account_id"),
      state_locator: value("state_locator"),
      plan_role_arn: value("plan_role_arn"),
      apply_role_arn: value("apply_role_arn"),
      terraform_version: value("terraform_version"),
      workspace_key_prefix: prefix.trim() || "env:",
      variable_files: value("variable_files").split(/\r?\n/).map(path => path.trim()).filter(Boolean),
      runner: "central",
      engine_config: Object.fromEntries(Object.entries(initial.engine_config ?? {}).filter(([key]) =>
        !["state_bucket", "state_key", "var_files", "engine_version", "workspace", "workspace_key_prefix", "encryption_kms_key_arn", "encryption_passphrase_secret_ref"].includes(key))),
    };
    if (isOpenTofu) {
      binding.engine_config = { ...binding.engine_config, ...Object.fromEntries(
        ["encryption_kms_key_arn", "encryption_passphrase_secret_ref"]
          .map(key => [key, value(key)])
          .filter(([, content]) => content),
      ) };
    }
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    if (submitter?.getAttribute("value") === "rebind") onRebind(binding);
    else onSave(binding);
  }

  return <section className="console-container">
    <div className="console-container-header"><div>
      <h2>{editing ? "Edit binding" : "Review binding"}</h2>
      <p>{editing ? "Saving requires the MSP worker to verify this deployment target again." : "Confirm the state location and AWS roles the MSP worker will use."}</p>
    </div></div>
    <form className="console-container-body" onSubmit={submit}>
      <fieldset disabled={busy} className="console-form-grid">
        <legend className="sr-only">{engine} deployment target binding</legend>
        <Field name="environment" label="Environment" error={errors.environment}>
          {props => <input {...props} required defaultValue={initial.environment} />}
        </Field>
        <Field name="workspace" label={`${engine} workspace`} error={errors.workspace}>
          {props => <input {...props} required value={workspace} onChange={event => setWorkspace(event.target.value)} />}
        </Field>
        <Field name="account_id" label="AWS account ID" error={errors.account_id}>
          {props => <input {...props} required pattern="[0-9]{12}" inputMode="numeric" maxLength={12} defaultValue={initial.account_id} />}
        </Field>
        <Field name="region" label="AWS region" error={errors.region}>
          {props => <input {...props} required defaultValue={initial.region ?? region} />}
        </Field>
        <Field name="state_locator" label="S3 state location" error={errors.state_locator}>
          {props => <input {...props} required placeholder="s3://bucket/key" value={locator} onChange={event => setLocator(event.target.value)} />}
        </Field>
        {hasPrefix && <Field name="workspace_key_prefix" label="Workspace key prefix" error={errors.workspace_key_prefix}>
          {props => <input {...props} placeholder="env:" value={prefix} onChange={event => setPrefix(event.target.value)} />}
        </Field>}
        <Field name="plan_role_arn" label="Read-only plan role ARN" error={errors.plan_role_arn}>
          {props => <input {...props} required defaultValue={initial.plan_role_arn} />}
        </Field>
        <Field name="apply_role_arn" label="Restore apply role ARN (optional)" error={errors.apply_role_arn}>
          {props => <input {...props} defaultValue={initial.apply_role_arn} />}
        </Field>
        <Field name="terraform_version" label={`${engine} version`} error={errors.terraform_version}>
          {props => <input {...props} defaultValue={initial.terraform_version} placeholder="Worker default" />}
        </Field>
        <Field name="variable_files" label="Variable files (optional, one per line)" error={errors.variable_files}>
          {props => <textarea {...props} rows={2} defaultValue={initial.variable_files?.join("\n")} />}
        </Field>
        {isOpenTofu && <>
          <Field name="encryption_kms_key_arn" label="State encryption KMS key ARN (optional)" error={errors.encryption_kms_key_arn}>
            {props => <input {...props} defaultValue={String(initial.engine_config?.encryption_kms_key_arn ?? "")} />}
          </Field>
          <Field name="encryption_passphrase_secret_ref" label="State encryption secret reference (optional)" error={errors.encryption_passphrase_secret_ref}>
            {props => <input {...props} defaultValue={String(initial.engine_config?.encryption_passphrase_secret_ref ?? "")} />}
          </Field>
        </>}
      </fieldset>
      <div className="mt-4">
        <p className="console-secondary">Effective S3 state key</p>
        <CopyableCode value={effectiveKey} label="effective S3 state key" fallback="Enter the S3 state location" />
      </div>
      <div className="console-form-actions flex flex-wrap gap-2">
        {canRebind
          ? <button type="submit" value="rebind" formNoValidate className="console-button console-primary" disabled={busy}>Rebind to current revision</button>
          : <button type="submit" className="console-button console-primary" disabled={busy}>{editing ? "Save binding" : "Approve deployment target"}</button>}
        <button type="button" className="console-button" onClick={onCancel} disabled={busy}>Cancel</button>
      </div>
    </form>
  </section>;
}

export function GenericBindingForm({ target, busy, errors, draft, canRebind, onSave, onRebind, onCancel }: {
  target: OnboardingTarget; busy: boolean; errors: Record<string, string>; draft?: OnboardingBinding;
  canRebind: boolean; onSave: (binding: OnboardingBinding) => void;
  onRebind: (binding: OnboardingBinding) => void; onCancel: () => void;
}) {
  const initial = draft ?? target;
  const [config, setConfig] = useState(JSON.stringify(initial.engine_config ?? {}, null, 2));
  const [localError, setLocalError] = useState("");
  const specs = target.binding_fields ?? [];
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const value = (key: string) => String(data.get(key) ?? "").trim();
    let engineConfig: Record<string, unknown>;
    try {
      if (specs.length) {
        engineConfig = { ...Object.fromEntries(Object.entries(initial.engine_config ?? {}).filter(([key]) => !specs.some(spec => spec.name === key))), ...Object.fromEntries(specs.filter(spec => value(`config.${spec.name}`) !== "").map(spec => {
          const raw = value(`config.${spec.name}`);
          return [spec.name, ["object", "array", "boolean", "number"].includes(spec.type ?? "") ? JSON.parse(raw) : raw];
        })) };
      } else {
        const parsed: unknown = JSON.parse(config);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error();
        engineConfig = parsed as Record<string, unknown>;
      }
    } catch {
      setLocalError("Enter a JSON object, using valid JSON for structured field values.");
      return;
    }
    setLocalError("");
    const binding: OnboardingBinding = {
      environment: value("environment"), account_id: value("account_id"), region: value("region"),
      plan_role_arn: value("plan_role_arn"), apply_role_arn: value("apply_role_arn"),
      runner: "central", workspace: "default", state_locator: "", variable_files: [], engine_config: engineConfig,
    };
    if ((event.nativeEvent as SubmitEvent).submitter?.getAttribute("value") === "rebind") onRebind(binding);
    else onSave(binding);
  }
  return <section className="console-container">
    <div className="console-container-header"><h2>{engineLabel(target)} deployment target binding</h2></div>
    <form className="console-container-body" onSubmit={submit}>
      <fieldset disabled={busy} className="console-form-grid">
        <legend className="sr-only">AWS binding and engine configuration</legend>
        {[
          ["environment", "Environment"], ["account_id", "AWS account ID"], ["region", "AWS region"],
          ["plan_role_arn", "Read-only plan role ARN"], ["apply_role_arn", "Restore apply role ARN (optional)"],
        ].map(([name, label]) => <Field key={name} name={name} label={label} error={errors[name]}>
          {props => <input {...props} required={name !== "apply_role_arn"} defaultValue={String(initial[name as keyof typeof initial] ?? "")} />}
        </Field>)}
        {specs.length ? specs.map(spec => {
          const raw = initial.engine_config?.[spec.name];
          const value = raw == null ? "" : typeof raw === "string" ? raw : JSON.stringify(raw);
          return <Field key={spec.name} name={`config.${spec.name}`} label={spec.label} error={errors[spec.name] ?? errors[`engine_config.${spec.name}`]}>
            {props => <div>
              {spec.enum ? <select {...props} required={spec.required} defaultValue={value}>
                <option value="">Select a value</option>{spec.enum.map(option => <option key={option}>{option}</option>)}
              </select> : <input {...props} required={spec.required} defaultValue={value} />}
              {spec.help && <p className="console-secondary">{spec.help}</p>}
            </div>}
          </Field>;
        }) : <Field name="engine_config" label="Engine configuration (JSON object)" error={localError || errors.engine_config || errors._form}>
          {props => <textarea {...props} rows={12} value={config} onChange={event => setConfig(event.target.value)} spellCheck={false} />}
        </Field>}
      </fieldset>
      {specs.length > 0 && (localError || errors.engine_config) && <p role="alert">{localError || errors.engine_config}</p>}
      <div className="console-form-actions flex flex-wrap gap-2">
        <button type="submit" value={canRebind ? "rebind" : "save"} formNoValidate={canRebind} disabled={busy} className="console-button console-primary">
          {canRebind ? "Rebind to current revision" : "Approve deployment target"}
        </button>
        <button type="button" disabled={busy} onClick={onCancel} className="console-button">Cancel</button>
      </div>
    </form>
  </section>;
}
