import { useId, useState, type FormEvent, type ReactNode } from "react";
import type { ApplyRoleSuggestion, BindingProvenance, OnboardingBinding, OnboardingTarget } from "../../types";
import { CopyableCode } from "../ConsoleUI";
import { engineLabel } from "./targets";
import { ProviderRolesEditor, derivedRoles, providerRolesError, rolesFromRows, rowsFromRoles, type ProviderRoles } from "./ProviderRolesEditor";

type ControlProps = {
  id: string;
  name: string;
  "aria-invalid"?: true;
  "aria-describedby"?: string;
};

export function Field({ name, label, error, provenance, children }: {
  name: string; label: string; error?: string; provenance?: BindingProvenance;
  children: (props: ControlProps) => ReactNode;
}) {
  const id = useId();
  const note = provenance && [
    provenance.needs_input ? "Needs input" : "",
    provenance.references.join(", "),
    provenance.source ? `from ${provenance.source}` : "",
  ].filter(Boolean).join("; ");
  return <div>
    <label htmlFor={id}>{label}</label>
    {children({
      id, name,
      "aria-invalid": error ? true : undefined,
      "aria-describedby": [error && `${id}-error`, note && `${id}-source`].filter(Boolean).join(" ") || undefined,
    })}
    {note && <p id={`${id}-source`} className={`mt-1 break-words text-xs ${provenance?.needs_input
      ? "text-console-warning bg-console-warning-bg px-1" : "console-secondary"}`}>{note}</p>}
    {error && <p id={`${id}-error`} className="mt-1 text-sm text-console-error">{error}</p>}
  </div>;
}

/** Apply roles Ballast found in the repository. They bind only after the engineer ticks the confirmation. */
export function InferredApplyRoles({ suggestion, providerSuggestions, inferred }: {
  suggestion?: ApplyRoleSuggestion; providerSuggestions: Record<string, { value: string; source: string }>; inferred: boolean;
}) {
  const unresolved = suggestion && !suggestion.value && suggestion.references.length > 0;
  const providers = Object.entries(providerSuggestions);
  if (!suggestion?.value && !unresolved && !providers.length) return null;
  return <div className="console-form-wide" role="note">
    {suggestion?.value && <p className="console-secondary break-all text-xs">
      Inferred apply role <code>{suggestion.value}</code> from {suggestion.source}.
    </p>}
    {unresolved && <p className="console-secondary text-xs">
      The repository's deploy workflow assumes a role from {suggestion.references.join(", ")}, which Ballast could not read. Enter the role yourself.
    </p>}
    {providers.map(([key, found]) => <p key={key} className="console-secondary break-all text-xs">
      Inferred apply role for {key}: <code>{found.value}</code> from {found.source}.
    </p>)}
    {inferred && <label className="flex items-center gap-2">
      <input type="checkbox" name="apply_role_confirmed" required />
      I confirm the inferred apply role(s) above are what my repository's pipeline uses to apply.
    </label>}
  </div>;
}

/** Where an encrypted-state passphrase must live for this repository. */
export function PassphrasePath({ prefix }: { prefix?: string }) {
  if (!prefix) return null;
  return <div className="console-secondary text-xs">
    <p>Store the passphrase as an SSM SecureString at this path. Ballast reads only parameters under your repository's own path:</p>
    <CopyableCode value={`${prefix}<name>`} label="passphrase parameter path" />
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
  const rolePrefix = target.prefill?.role_prefix || "ballast-";
  const [setupAccount, setSetupAccount] = useState(initial.account_id ?? "");
  const [providerError, setProviderError] = useState("");
  const [setupRegion, setSetupRegion] = useState(initial.region || region || "us-east-1");
  const providerSuggestions = !editing && !draft ? target.provider_apply_role_suggestions ?? {} : {};
  const [providerRows, setProviderRows] = useState(() => rowsFromRoles(initial.engine_config?.provider_roles as ProviderRoles | undefined)
    .map(row => row.apply_role_arn || !providerSuggestions[row.key] ? row : { ...row, apply_role_arn: providerSuggestions[row.key].value }));
  const extra = initial as unknown as { state_account_id?: string; state_region?: string };
  const otherAccounts = [
    ...(extra.state_account_id ? [{ account: extra.state_account_id, region: extra.state_region || setupRegion, state: true }] : []),
    ...providerRows.filter(row => /^[0-9]{12}$/.test(row.account_id)).map(row => ({ account: row.account_id, region: row.region || setupRegion, state: false })),
  ].filter((value, index, values) => values.findIndex(other => other.account === value.account && other.state === value.state) === index);
  const [workspace, setWorkspace] = useState(initial.workspace ?? "default");
  const prefixNeedsInput = !initial.workspace_key_prefix && target.provenance?.workspace_key_prefix?.needs_input;
  const [prefix, setPrefix] = useState(initial.workspace_key_prefix ?? (prefixNeedsInput ? "" : "env:"));
  const [roleEdits, setRoleEdits] = useState({ plan: false, apply: false, reader: false });
  const [planRole, setPlanRole] = useState<string | null>(initial.plan_role_arn || null);
  const preserveEmptyApply = editing || initial.apply_role_arn === "";
  const [applyRole, setApplyRole] = useState<string | null>(initial.apply_role_arn ?? (editing ? "" : null));
  const defaults = derivedRoles(setupAccount, target.prefill?.hub_account_id || setupAccount, undefined, rolePrefix);
  const currentPlanRole = planRole ?? (/^[0-9]{12}$/.test(setupAccount) ? defaults.plan : "");
  const suggestion = !editing && !draft ? target.apply_role_suggestion : undefined;
  const currentApplyRole = applyRole ?? (suggestion?.value || (/^[0-9]{12}$/.test(setupAccount) ? defaults.apply : ""));
  const inferredApply = (!!suggestion?.value && currentApplyRole === suggestion.value)
    || providerRows.some(row => !!row.apply_role_arn && providerSuggestions[row.key]?.value === row.apply_role_arn);
  const sessionAccount = currentPlanRole.split(":")[4] || setupAccount;
  const [stateAccount, setStateAccount] = useState(initial.state_account_id ?? "");
  const [stateConfirmed, setStateConfirmed] = useState(editing || !target.provenance?.state_account_id?.needs_input);
  const derivedStateRole = () => stateConfirmed && stateAccount && stateAccount !== sessionAccount
    ? `arn:aws:iam::${stateAccount}:role/${rolePrefix}state-reader` : "";
  const [stateReader, setStateReader] = useState<string | null>(initial.state_role_arn || null);
  const bucket = target.prefill?.state_bucket ?? "";
  const key = target.prefill?.state_key ?? "";
  const [locator, setLocator] = useState(initial.state_locator ?? (bucket || key ? `s3://${bucket}/${key}` : ""));
  const workspaceName = workspace.trim() || "default";
  const hasPrefix = workspaceName !== "default";
  const baseKey = /^s3:\/\/[^/]+\/(.+)$/.exec(locator.trim())?.[1];
  const effectiveKey = baseKey && (hasPrefix
    ? `${(prefix.trim() || "env:").replace(/\/+$/, "")}/${workspaceName}/${baseKey}`
    : baseKey);
  const isOpenTofu = target.engine === "opentofu";
  const provenance = editing || draft ? undefined : target.provenance;
  const inputs = target.proposed_secret_vars ?? [];
  const existingSecrets = (initial.engine_config?.secret_vars ?? []) as { name: string; source: string; ref: string }[];

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const value = (key: string) => String(data.get(key) ?? "").trim();
    const binding: OnboardingBinding = {
      pr_group: data.get("pr_group") === "on" ? "root" : "repo",
      environment: value("environment"),
      workspace: workspaceName,
      region: value("region"),
      account_id: value("account_id"),
      state_locator: value("state_locator"),
      state_region: value("state_region"),
      state_account_id: value("state_account_id"),
      state_role_arn: value("state_role_arn"),
      plan_role_arn: value("plan_role_arn"),
      apply_role_arn: value("apply_role_arn"),
      apply_role_confirmed: data.get("apply_role_confirmed") === "on",
      terraform_version: value("terraform_version"),
      workspace_key_prefix: prefix.trim() || "env:",
      variable_files: value("variable_files").split(/\r?\n/).map(path => path.trim()).filter(Boolean),
      runner: "central",
      engine_config: Object.fromEntries(Object.entries(initial.engine_config ?? {}).filter(([key]) =>
        !["provider_roles", "state_bucket", "state_key", "var_files", "engine_version", "workspace", "workspace_key_prefix", "encryption_kms_key_arn", "encryption_passphrase_secret_ref"].includes(key))),
    };
    if (inputs.length) {
      const mappings = inputs.flatMap(({ name }) => {
        const ref = value(`secret.${name}`);
        return ref ? [{ name, ref, source: ref.startsWith("arn:aws:secretsmanager:") ? "secretsmanager" : "ssm" }] : [];
      });
      binding.engine_config = { ...binding.engine_config, secret_vars: [
        ...existingSecrets.filter(entry => !inputs.some(input => input.name === entry.name)), ...mappings,
      ] };
    }
    if (isOpenTofu) {
      binding.engine_config = { ...binding.engine_config, ...Object.fromEntries(
        ["encryption_kms_key_arn", "encryption_passphrase_secret_ref"]
          .map(key => [key, value(key)])
          .filter(([, content]) => content),
      ) };
    }
    if (providerRows.length) {
      // The hub is BALLAST_HUB_ACCOUNT_ID when set, otherwise the target account.
      const problem = providerRolesError(providerRows);
      if (problem) {
        setProviderError(problem);
        return;
      }
      setProviderError("");
      const roles = rolesFromRows(providerRows, target.prefill?.hub_account_id || value("account_id"), {
        account: value("account_id"), plan: value("plan_role_arn"), apply: value("apply_role_arn"),
      }, rolePrefix);
      if (Object.keys(roles).length) binding.engine_config = { ...binding.engine_config, provider_roles: roles };
    }
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    if (submitter?.getAttribute("value") === "rebind") onRebind(binding);
    else onSave(binding);
  }

  return <section className="console-container">
    <div className="console-container-header"><div>
      <h2>{editing ? "Edit binding" : "Review binding"}</h2>
      <p>{editing ? "Saving requires the Ballast worker to verify this deployment target again." : "Confirm the state location and AWS roles the Ballast worker will use."}</p>
    </div></div>
    <form className="console-container-body" onSubmit={submit}>
      <fieldset disabled={busy} className="console-form-grid">
        <legend className="sr-only">{engine} deployment target binding</legend>
        <Field name="environment" label="Environment" error={errors.environment} provenance={provenance?.environment}>
          {props => <input {...props} required defaultValue={initial.environment} />}
        </Field>
        <Field name="pr_group" label="Open a separate PR for this root (it has its own deploy action)" error={errors.pr_group} provenance={target.provenance?.pr_group}>
          {props => <input {...props} type="checkbox" defaultChecked={initial.pr_group === "root"} />}
        </Field>
        <Field name="workspace" label={`${engine} workspace`} error={errors.workspace} provenance={provenance?.workspace}>
          {props => <input {...props} required value={workspace} onChange={event => setWorkspace(event.target.value)} />}
        </Field>
        <Field name="account_id" label="AWS account ID" error={errors.account_id} provenance={provenance?.account_id}>
          {props => <input {...props} required pattern="[0-9]{12}" inputMode="numeric" maxLength={12} defaultValue={initial.account_id} onChange={event => {
            setSetupAccount(event.target.value);
            if (!roleEdits.plan) setPlanRole(null);
            if (!roleEdits.apply) setApplyRole(preserveEmptyApply && !initial.apply_role_arn ? "" : null);
            if (!roleEdits.reader) setStateReader(null);
          }} />}
        </Field>
        {/^[0-9]{12}$/.test(setupAccount) && <div className="console-secondary">
          <a href={`/api/onboarding/account-setup?${new URLSearchParams({ account_id: setupAccount, region: setupRegion, is_state_account: "true", redirect: "true" })}`} target="_blank" rel="noreferrer">Set up roles in account {setupAccount}</a>
          <p>Sign into this account first. For Organizations, deploy bootstrap/org to its OU.</p>
        </div>}
        {otherAccounts.map(value => <a key={`${value.account}:${value.state}`} href={`/api/onboarding/account-setup?${new URLSearchParams({ account_id: value.account, region: value.region, is_state_account: String(value.state), redirect: "true" })}`} target="_blank" rel="noreferrer">Set up {value.state ? "state" : "provider"} account {value.account}</a>)}
        <Field name="region" label="AWS region" error={errors.region} provenance={provenance?.region}>
          {props => <input {...props} required defaultValue={initial.region ?? region} onChange={event => setSetupRegion(event.target.value)} />}
        </Field>
        <Field name="state_locator" label="S3 state location" error={errors.state_locator} provenance={provenance?.state_locator}>
          {props => <input {...props} required pattern="s3://[^/]+/.+" placeholder="s3://bucket/key" value={locator} onChange={event => setLocator(event.target.value)} />}
        </Field>
        {!editing && !draft && !bucket && key && /^s3:\/\/\//.test(locator) && (
          <p className="console-secondary text-xs" role="note">
            The repository sets the state key (<code>{key}</code>) but not the bucket. Type the bucket between{" "}
            <code>s3://</code> and the key, for example <code>s3://my-state-bucket/{key}</code>. To skip this next time, add{" "}
            <code>bucket = "my-state-bucket"</code> to this root&apos;s <code>backend.hcl</code> and Ballast will read it.
          </p>
        )}
        <Field name="state_region" label="State bucket region (optional)" error={errors.state_region} provenance={provenance?.state_region}>
          {props => <input {...props} pattern="[a-z]{2}(-[a-z]+)+-[0-9]+" defaultValue={initial.state_region} placeholder="Defaults to AWS region" />}
        </Field>
        <Field name="state_account_id" label="State account ID (optional)" error={errors.state_account_id} provenance={provenance?.state_account_id}>
          {props => <input {...props} pattern="[0-9]{12}" maxLength={12} value={stateAccount} onChange={event => {
            setStateAccount(event.target.value);
            setStateConfirmed(true);
            if (!roleEdits.reader) setStateReader(null);
          }} placeholder="Defaults to AWS account" />}
        </Field>
        <Field name="state_role_arn" label="State reader role ARN (optional)" error={errors.state_role_arn}>
          {props => <input {...props} value={stateReader ?? derivedStateRole()} onChange={event => { setStateReader(event.target.value); setRoleEdits(edits => ({ ...edits, reader: true })); }} />}
        </Field>
        {hasPrefix && <Field name="workspace_key_prefix" label="Workspace key prefix" error={errors.workspace_key_prefix} provenance={provenance?.workspace_key_prefix}>
          {props => <input {...props} required={prefixNeedsInput} placeholder="env:" value={prefix} onChange={event => setPrefix(event.target.value)} />}
        </Field>}
        <Field name="plan_role_arn" label="Read-only plan role ARN" error={errors.plan_role_arn} provenance={provenance?.plan_role_arn}>
          {props => <>
            <input {...props} required value={currentPlanRole} onChange={event => { setPlanRole(event.target.value); setRoleEdits(edits => ({ ...edits, plan: true })); }} />
            {target.prefill?.ci_role_arn && <p className="console-secondary break-all text-xs">
              CI role <code>{target.prefill.ci_role_arn}</code> from {target.provenance?.ci_role_arn?.source}
            </p>}
          </>}
        </Field>
        <Field name="apply_role_arn" label="The role your repository's own pipeline uses to apply (needed only for Restore AWS)" error={errors.apply_role_arn}>
          {props => <input {...props} value={currentApplyRole} onChange={event => { setApplyRole(event.target.value); setRoleEdits(edits => ({ ...edits, apply: true })); }} />}
        </Field>
        <InferredApplyRoles suggestion={suggestion} providerSuggestions={providerSuggestions} inferred={inferredApply} />
        <Field name="terraform_version" label={`${engine} version`} error={errors.terraform_version} provenance={provenance?.terraform_version}>
          {props => <input {...props} defaultValue={initial.terraform_version} placeholder="Worker default" />}
        </Field>
        <Field name="variable_files" label="Variable files (optional, one per line)" error={errors.variable_files} provenance={provenance?.variable_files}>
          {props => <textarea {...props} rows={2} defaultValue={initial.variable_files?.join("\n")} />}
        </Field>
        {["terraform", "opentofu"].includes(target.engine ?? "terraform") &&
          <ProviderRolesEditor rows={providerRows} prefix={rolePrefix} hub={target.prefill?.hub_account_id || setupAccount}
            own={{ account: setupAccount, plan: initial.plan_role_arn ?? "", apply: initial.apply_role_arn ?? "" }}
            error={providerError || errors.provider_roles} onChange={setProviderRows} />}
        {inputs.map(input => {
          const ref = existingSecrets.find(entry => entry.name === input.name)?.ref;
          return <Field key={input.name} name={`secret.${input.name}`} label={`TF_VAR_${input.name}`}
            provenance={{ ...input, needs_input: !ref && (input.required ?? input.references.length > 0) }}>
            {props => <>
              <input {...props} required={input.required ?? input.references.length > 0} defaultValue={ref} placeholder="/parameter/path or secret ARN" />
              <p className="console-secondary text-xs">{input.fix_hint}</p>
            </>}
          </Field>;
        })}
        {isOpenTofu && <>
          <Field name="encryption_kms_key_arn" label="State encryption KMS key ARN (optional)" error={errors.encryption_kms_key_arn}>
            {props => <input {...props} defaultValue={String(initial.engine_config?.encryption_kms_key_arn ?? "")} />}
          </Field>
          <Field name="encryption_passphrase_secret_ref" label="State encryption secret reference (optional)" error={errors.encryption_passphrase_secret_ref}>
            {props => <>
              <input {...props} defaultValue={String(initial.engine_config?.encryption_passphrase_secret_ref ?? "")}
                placeholder={target.passphrase_path_prefix ? `${target.passphrase_path_prefix}<name>` : undefined} />
              <PassphrasePath prefix={target.passphrase_path_prefix} />
            </>}
          </Field>
        </>}
      </fieldset>
      {errors.secret_vars && <p role="alert" className="mt-2 text-sm text-console-error">{errors.secret_vars}</p>}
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
  const suggestion = !draft && target.status === "needs_input" ? target.apply_role_suggestion : undefined;
  const [applyRole, setApplyRole] = useState(String(initial.apply_role_arn ?? suggestion?.value ?? ""));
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
      pr_group: data.get("pr_group") === "on" ? "root" : "repo",
      environment: value("environment"), account_id: value("account_id"), region: value("region"),
      plan_role_arn: value("plan_role_arn"), apply_role_arn: value("apply_role_arn"),
      apply_role_confirmed: data.get("apply_role_confirmed") === "on",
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
        <Field name="pr_group" label="Open a separate PR for this root (it has its own deploy action)" error={errors.pr_group} provenance={target.provenance?.pr_group}>
          {props => <input {...props} type="checkbox" defaultChecked={initial.pr_group === "root"} />}
        </Field>

        {[
          ["environment", "Environment"], ["account_id", "AWS account ID"], ["region", "AWS region"],
          ["plan_role_arn", "Read-only plan role ARN"],
        ].map(([name, label]) => <Field key={name} name={name} label={label} error={errors[name]} provenance={target.provenance?.[name]}>
          {props => <input {...props} required defaultValue={String(initial[name as keyof typeof initial] ?? "")} />}
        </Field>)}
        <Field name="apply_role_arn" label="The role your repository's own pipeline uses to apply (needed only for Restore AWS)" error={errors.apply_role_arn}>
          {props => <input {...props} value={applyRole} onChange={event => setApplyRole(event.target.value)} />}
        </Field>
        <InferredApplyRoles suggestion={suggestion} providerSuggestions={{}} inferred={!!suggestion?.value && applyRole === suggestion.value} />
        {target.prefill?.ci_role_arn && <p className="console-secondary break-all text-xs">
          CI role <code>{target.prefill.ci_role_arn}</code> from {target.provenance?.ci_role_arn?.source}
        </p>}
        {(target.proposed_secret_vars ?? []).map(input => <p key={input.name}
          className={`text-xs ${input.required ? "text-console-warning" : "console-secondary"}`}>
          TF_VAR_{input.name}: {input.references.join(", ") || "value omitted"} from {input.source}.
          Map this input in Secret variable references.
        </p>)}
        {specs.length ? specs.map(spec => {
          const raw = initial.engine_config?.[spec.name];
          const value = raw == null ? "" : typeof raw === "string" ? raw : JSON.stringify(raw);
          return <Field key={spec.name} name={`config.${spec.name}`} label={spec.label} error={errors[spec.name] ?? errors[`engine_config.${spec.name}`]} provenance={target.provenance?.[spec.name]}>
            {props => <div>
              {spec.enum ? <select {...props} required={spec.required} defaultValue={value}>
                <option value="">Select a value</option>{spec.enum.map(option => <option key={option}>{option}</option>)}
              </select> : <input {...props} required={spec.required} defaultValue={value} />}
              {spec.help && <p className="console-secondary">{spec.help}</p>}
              {spec.name.endsWith("passphrase_secret_ref") && <PassphrasePath prefix={target.passphrase_path_prefix} />}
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
