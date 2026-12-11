import { useId } from "react";

export interface ProviderRoleRow {
  key: string;
  account_id: string;
  region: string;
  plan_role_arn: string;
  apply_role_arn: string;
}

export type ProviderRoles = Record<string, { account_id: string; region?: string; plan_role_arn: string; apply_role_arn: string }>;

/** Standard role ARNs for an account: the hub's CI roles in the hub account, the member roles elsewhere. */
export function derivedRoles(account: string, hub: string, prefix = "msp-"): { plan: string; apply: string } {
  const [plan, apply] = account === hub ? [`${prefix}ci-plan-readonly`, `${prefix}ci-apply`] : [`${prefix}member-plan`, `${prefix}member-apply`];
  return { plan: `arn:aws:iam::${account}:role/${plan}`, apply: `arn:aws:iam::${account}:role/${apply}` };
}

export function rowsFromRoles(roles?: ProviderRoles): ProviderRoleRow[] {
  return Object.entries(roles ?? {}).map(([key, role]) => ({
    key, account_id: role.account_id, region: role.region ?? "",
    plan_role_arn: role.plan_role_arn, apply_role_arn: role.apply_role_arn,
  }));
}

/** Rows to the binding field. Empty role ARNs take the derived defaults. Fully empty rows are dropped. */
export function rolesFromRows(rows: ProviderRoleRow[], hub: string, prefix = "msp-"): ProviderRoles {
  return Object.fromEntries(rows.filter(row => row.key.trim() || row.account_id.trim()).map(row => {
    const account = row.account_id.trim();
    const defaults = derivedRoles(account, hub, prefix);
    return [row.key.trim(), {
      account_id: account,
      ...(row.region.trim() ? { region: row.region.trim() } : {}),
      plan_role_arn: row.plan_role_arn.trim() || defaults.plan,
      apply_role_arn: row.apply_role_arn.trim() || defaults.apply,
    }];
  }));
}

export function ProviderRolesEditor({ rows, hub, prefix = "msp-", error, onChange }: {
  rows: ProviderRoleRow[]; hub: string; prefix?: string; error?: string; onChange: (rows: ProviderRoleRow[]) => void;
}) {
  const id = useId();
  const update = (index: number, patch: Partial<ProviderRoleRow>) =>
    onChange(rows.map((row, i) => i === index ? { ...row, ...patch } : row));
  return <fieldset className="console-form-wide" aria-describedby={`${id}-help`}>
    <legend>Provider accounts (optional)</legend>
    <p id={`${id}-help`} className="console-secondary text-xs">
      For roots that deploy into several accounts. Name each Terraform provider configuration (aws, aws.shared) and its account.
      Role fields left empty use the standard roles: the MSP hub roles in the hub account, msp-member-plan and msp-member-apply elsewhere.
    </p>
    {rows.map((row, index) => {
      const defaults = derivedRoles(row.account_id, hub, prefix);
      const valid = /^[0-9]{12}$/.test(row.account_id);
      return <div key={index} className="console-form-grid">
        <label>Provider configuration
          <input value={row.key} placeholder="aws.shared" pattern="(aws|awscc)(\.[A-Za-z_][A-Za-z0-9_]*)?" onChange={event => update(index, { key: event.target.value })} />
        </label>
        <label>Account ID
          <input value={row.account_id} inputMode="numeric" maxLength={12} pattern="[0-9]{12}" placeholder="222222222222" onChange={event => update(index, { account_id: event.target.value })} />
        </label>
        <label>Region (optional)
          <input value={row.region} placeholder="eu-west-1" onChange={event => update(index, { region: event.target.value })} />
        </label>
        <label>Plan role ARN
          <input value={row.plan_role_arn} placeholder={valid ? defaults.plan : "Derived from the account"} onChange={event => update(index, { plan_role_arn: event.target.value })} />
        </label>
        <label>Apply role ARN
          <input value={row.apply_role_arn} placeholder={valid ? defaults.apply : "Derived from the account"} onChange={event => update(index, { apply_role_arn: event.target.value })} />
        </label>
        <button type="button" className="console-button" onClick={() => onChange(rows.filter((_, i) => i !== index))}>Remove</button>
      </div>;
    })}
    <button type="button" className="console-button" onClick={() => onChange([...rows, { key: "", account_id: "", region: "", plan_role_arn: "", apply_role_arn: "" }])}>
      Add provider account
    </button>
    {error && <p className="mt-1 text-sm text-console-error">{error}</p>}
  </fieldset>;
}
