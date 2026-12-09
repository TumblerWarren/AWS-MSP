import { useState } from "react";
import { X } from "lucide-react";
import { api, errorMessage } from "../api";
import type { PlatformConfig } from "../types";
import { Breadcrumbs, CopyableCode, FormErrorBanner, PageHeader } from "./ConsoleUI";

export function CredentialsPage({
  config,
  busy,
  onSaved,
  onCancel,
}: {
  config: PlatformConfig | null;
  busy: boolean;
  onSaved: (updated: PlatformConfig, message: string) => void;
  onCancel: () => void;
}) {
  const [credForm, setCredForm] = useState({
    aws_access_key_id: "",
    aws_secret_access_key: "",
    aws_session_token: "",
    aws_region: config?.aws_region ?? "",
    investigator_role_arn: config?.investigator_role_arn ?? "",
    github_token: "",
  });
  const [credClear, setCredClear] = useState({
    aws_keys: false,
    aws_session_token: false,
    investigator_role_arn: false,
    github_token: false,
  });
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || saving) return;
    setSaving(true);
    setFormError(null);
    try {
      const payload: Parameters<typeof api.updateCredentials>[0] = {};
      const ak = credForm.aws_access_key_id.trim();
      const sk = credForm.aws_secret_access_key.trim();
      const st = credForm.aws_session_token.trim();
      const gt = credForm.github_token.trim();
      const roleArn = credForm.investigator_role_arn.trim();
      const region = credForm.aws_region.trim();

      if (ak) payload.aws_access_key_id = ak;
      if (sk) payload.aws_secret_access_key = sk;
      if (st) payload.aws_session_token = st;
      if (gt) payload.github_token = gt;
      if (roleArn && roleArn !== (config?.investigator_role_arn ?? "")) {
        payload.investigator_role_arn = roleArn;
      }
      if (region && region !== (config?.aws_region ?? "")) {
        payload.aws_region = region;
      }

      const clearList: string[] = [];
      if (credClear.aws_keys && !ak && !sk) {
        clearList.push("aws_access_key_id", "aws_secret_access_key", "aws_session_token");
      } else if (credClear.aws_session_token && !st) {
        clearList.push("aws_session_token");
      }
      if ((credClear.investigator_role_arn || (config?.investigator_role_arn && !roleArn)) && !payload.investigator_role_arn) {
        clearList.push("investigator_role_arn");
      }
      if (credClear.github_token && !gt) {
        clearList.push("github_token");
      }
      if (clearList.length > 0) {
        payload.clear = [...new Set(clearList)];
      }

      const hasChanges = Object.keys(payload).length > 0;
      const updated = hasChanges ? await api.updateCredentials(payload) : await api.config();
      onSaved(
        updated,
        hasChanges
          ? `Updated AWS credentials (mode=${updated.aws_credential_mode ?? "configured"}, region=${updated.aws_region}).`
          : "AWS credentials refreshed.",
      );
    } catch (err) {
      setFormError(errorMessage(err, "Could not update credentials."));
    } finally {
      setSaving(false);
    }
  }

  return (
    <main className="console-settings-page console-fade-in">
      <Breadcrumbs current="AWS & GitHub credentials" />
      <PageHeader
        title="AWS & GitHub credentials"
        description="Configure the connections used by investigations and repository workflows."
      />
      <form onSubmit={event => void handleSubmit(event)} className="credentials-panel console-container p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2>AWS and GitHub connection</h2>
            <p className="text-xs text-console-secondary mt-0.5">
              Supports static IAM Access Key + Secret Key, or Temporary Session Credentials (+ Session Token).
            </p>
          </div>
          <button
            type="button"
            aria-label="Close credentials"
            onClick={onCancel}
            className="text-console-secondary hover:text-console-text cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <FormErrorBanner message={formError} onDismiss={() => setFormError(null)} />

        <div className="space-y-3 text-xs">
          <div>
            <label className="block mb-1 font-semibold" htmlFor="credential-aws_access_key_id">
              Access key ID
            </label>
            <input
              id="credential-aws_access_key_id"
              autoComplete="off"
              type="text"
              value={credForm.aws_access_key_id}
              onChange={e => setCredForm({ ...credForm, aws_access_key_id: e.target.value })}
              placeholder="AKIA... (permanent) or ASIA... (temporary)"
              className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
            />
          </div>

          <div>
            <label className="block mb-1 font-semibold" htmlFor="credential-aws_secret_access_key">
              Secret access key
            </label>
            <input
              id="credential-aws_secret_access_key"
              autoComplete="off"
              type="password"
              value={credForm.aws_secret_access_key}
              onChange={e => setCredForm({ ...credForm, aws_secret_access_key: e.target.value })}
              placeholder="Secret access key"
              className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
            />
          </div>

          <div>
            <label className="block mb-1 font-semibold" htmlFor="credential-aws_session_token">
              Session token <span className="text-console-secondary">(optional — leave empty for static IAM keys)</span>
            </label>
            <input
              id="credential-aws_session_token"
              autoComplete="off"
              type="password"
              value={credForm.aws_session_token}
              onChange={e => setCredForm({ ...credForm, aws_session_token: e.target.value })}
              placeholder="Only required for temporary ASIA... credentials"
              className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
            <div>
              <label className="block mb-1 font-semibold" htmlFor="credential-aws_region">
                AWS region
              </label>
              <input
                id="credential-aws_region"
                autoComplete="off"
                type="text"
                value={credForm.aws_region}
                onChange={e => setCredForm({ ...credForm, aws_region: e.target.value })}
                className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
              />
            </div>
            <div>
              <label className="block mb-1 font-semibold" htmlFor="credential-github_token">
                GitHub personal access token (optional)
              </label>
              <input
                id="credential-github_token"
                autoComplete="off"
                type="password"
                value={credForm.github_token}
                onChange={e => setCredForm({ ...credForm, github_token: e.target.value })}
                placeholder="ghp_... or github_pat_..."
                className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
              />
            </div>
          </div>

          <div className="space-y-2">
            <label className="block mb-1 font-semibold" htmlFor="credential-investigator_role_arn">
              Investigator role ARN <span className="text-console-secondary">(optional)</span>
            </label>
            <input
              id="credential-investigator_role_arn"
              autoComplete="off"
              type="text"
              value={credForm.investigator_role_arn}
              onChange={e => setCredForm({ ...credForm, investigator_role_arn: e.target.value })}
              placeholder="arn:aws:iam::<account>:role/msp-investigator-readonly"
              className="w-full rounded border border-console-border bg-console-inset px-3 py-1.5 font-mono text-console-text"
            />
            {config?.investigator_role_arn && (
              <div className="text-console-secondary flex items-center gap-1.5 flex-wrap">
                <span>Configured role:</span>
                <CopyableCode value={config.investigator_role_arn} label="investigator role ARN" />
              </div>
            )}
          </div>

          <div className="flex flex-wrap gap-4 pt-1 text-xs text-console-secondary">
            {config?.aws_credentials_detected && (
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  className="accent-console-accent"
                  checked={credClear.aws_keys}
                  onChange={e => setCredClear({ ...credClear, aws_keys: e.target.checked })}
                />
                <span>Clear saved AWS keys</span>
              </label>
            )}
            {config?.aws_credential_mode === "temporary_session" && (
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  className="accent-console-accent"
                  checked={credClear.aws_session_token}
                  onChange={e => setCredClear({ ...credClear, aws_session_token: e.target.checked })}
                />
                <span>Clear session token</span>
              </label>
            )}
            {config?.investigator_role_configured && (
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  className="accent-console-accent"
                  checked={credClear.investigator_role_arn}
                  onChange={e => setCredClear({ ...credClear, investigator_role_arn: e.target.checked })}
                />
                <span>Clear investigator role</span>
              </label>
            )}
            {config?.github_configured && (
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  className="accent-console-accent"
                  checked={credClear.github_token}
                  onChange={e => setCredClear({ ...credClear, github_token: e.target.checked })}
                />
                <span>Clear GitHub token</span>
              </label>
            )}
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 pt-2">
          <button
            type="button"
            disabled={saving}
            onClick={onCancel}
            className="rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text hover:bg-console-surface cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy || saving}
            className="rounded-md bg-console-primary px-3.5 py-1.5 text-xs font-semibold text-console-on-primary hover:bg-console-accent cursor-pointer"
          >
            {saving ? "Saving…" : "Save credentials"}
          </button>
        </div>
      </form>
    </main>
  );
}

export default CredentialsPage;
