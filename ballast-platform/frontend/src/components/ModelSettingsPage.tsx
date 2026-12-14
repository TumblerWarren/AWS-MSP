import { useState } from "react";
import { api, errorMessage } from "../api";
import type { ModelPreferences, PlatformConfig } from "../types";
import { ConsoleSelect } from "./ConsoleSelect";
import { Breadcrumbs, EmptyState, FormErrorBanner, PageHeader } from "./ConsoleUI";

const modelFields = [
  { key: "investigation", label: "Investigation model" },
  { key: "patcher", label: "IaC patch model" },
] as const;

export function ModelSettingsPage({
  config,
  loading,
  busy,
  onSaved,
  onCancel,
}: {
  config: PlatformConfig | null;
  loading: boolean;
  busy: boolean;
  onSaved: (updated: PlatformConfig) => void;
  onCancel: () => void;
}) {
  const [modelForm, setModelForm] = useState<ModelPreferences>(
    () => config?.model_preferences ?? { investigation: null, patcher: null },
  );
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  if (!config) {
    return (
      <main className="console-page">
        <Breadcrumbs current="AI model settings" />
        <PageHeader title="AI model settings" />
        <EmptyState
          loading={loading}
          title={loading ? "Loading model configuration…" : "Model configuration unavailable"}
          description="Refresh the workspace and try again."
        />
      </main>
    );
  }

  const modelsChanged = modelFields.some(({ key }) => modelForm[key] !== config.model_preferences[key]);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!modelsChanged || busy || saving) return;
    setSaving(true);
    setFormError(null);
    try {
      const updated = await api.updateModels(modelForm);
      onSaved(updated);
    } catch (err) {
      setFormError(errorMessage(err, "Could not save model settings."));
    } finally {
      setSaving(false);
    }
  }

  return (
    <main id="model-settings" aria-label="AI model settings" className="console-settings-page console-fade-in">
      <form className="mx-auto max-w-4xl space-y-4" onSubmit={event => void handleSubmit(event)}>
        <Breadcrumbs current="AI model settings" />
        <PageHeader
          title="AI model settings"
          description="Choose models for new investigations and IaC patches."
        />
        <FormErrorBanner message={formError} onDismiss={() => setFormError(null)} />
        <div className="grid gap-4 sm:grid-cols-2">
          {modelFields.map(({ key, label }) => {
            const models = key === "investigation" ? config.bedrock_models : config.patcher_models;
            const activeId = key === "investigation" ? config.strands_model_id : config.patcher_model_id;
            const activeLabel = models.find(model => model.id === activeId)?.label ?? activeId;
            return (
              <div key={key} className="min-w-0 space-y-1.5">
                <label htmlFor={`model-${key}`} className="block text-xs font-medium text-console-text">
                  {label}
                </label>
                <ConsoleSelect
                  id={`model-${key}`}
                  aria-describedby={`model-${key}-active`}
                  value={modelForm[key] ?? ""}
                  disabled={saving}
                  onChange={event => {
                    setFormError(null);
                    setModelForm({ ...modelForm, [key]: event.target.value || null });
                  }}
                  className="w-full rounded-md border border-console-border bg-console-inset px-3 py-2 text-sm text-console-text disabled:opacity-60"
                >
                  <option value="">Deployment default</option>
                  {models.map(model => (
                    <option key={model.id} value={model.id}>
                      {model.label}
                    </option>
                  ))}
                </ConsoleSelect>
                <p id={`model-${key}-active`} className="break-words text-xs text-console-secondary">
                  Active model · {activeLabel}
                </p>
              </div>
            );
          })}
        </div>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            disabled={saving}
            onClick={onCancel}
            className="rounded-md border border-console-border px-3 py-1.5 text-xs text-console-text hover:bg-console-surface disabled:opacity-60 cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={!modelsChanged || busy || saving}
            className="rounded-md bg-console-primary px-3.5 py-1.5 text-xs font-semibold text-console-on-primary hover:bg-console-accent disabled:opacity-50 cursor-pointer"
          >
            {saving ? "Saving…" : "Save models"}
          </button>
        </div>
      </form>
    </main>
  );
}

export default ModelSettingsPage;
