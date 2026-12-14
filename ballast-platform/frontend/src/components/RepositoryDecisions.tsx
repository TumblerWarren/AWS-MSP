import { useEffect, useState } from "react";
import { cancelRepositoryDecisions, errorMessage, repositoryDecisions, submitRepositoryDecisions } from "../api";
import type { RepositoryDecisionResult, RepositoryDecisionView, SelectedItemDecision } from "../types";

type Lane = "restore_aws" | "terraform_pr" | "defer";
const lanes: [Lane, string][] = [["restore_aws", "Restore AWS"], ["terraform_pr", "Update IaC"], ["defer", "Defer"]];

export function RepositoryDecisions({ repo, onBack }: { repo: string; onBack: () => void }) {
  const [view, setView] = useState<RepositoryDecisionView | null>(null);
  const [choices, setChoices] = useState<Record<string, SelectedItemDecision>>({});
  const [result, setResult] = useState<RepositoryDecisionResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [approvedFields, setApprovedFields] = useState<Record<string, string[]>>({});
  const [requestId, setRequestId] = useState(() => crypto.randomUUID());
  useEffect(() => {
    let active = true;
    repositoryDecisions(repo).then(data => { if (active) {
      setView(data);
      setResult(data.batches.find(b => !["completed", "needs_decisions", "failed", "cancelled"].includes(b.status)) ?? null);
    } }).catch(e => { if (active) setError(errorMessage(e)); });
    return () => { active = false; };
  }, [repo]);
  useEffect(() => {
    if (!result || ["completed", "needs_decisions", "failed", "cancelled"].includes(result.status)) return;
    const timer = window.setInterval(() => {
      repositoryDecisions(repo).then(data => {
        const current = data.batches.find(b => b.id === result.id);
        if (current) setResult(current);
      }).catch(e => setError(errorMessage(e)));
    }, 5000);
    return () => window.clearInterval(timer);
  }, [repo, result]);
  const key = (id: string, itemId: string) => `${id}/${itemId}`;
  const counts = { restore_aws: 0, terraform_pr: 0, defer: 0, undecided: 0 };
  for (const f of view?.findings ?? []) for (const item of f.items) {
    const selected = choices[key(f.finding_id, item.item_id)];
    const lane = item.options.find(o => o.option_id === selected?.option_id)?.execution_kind;
    if (lane && lane in counts) counts[lane as Lane]++; else counts.undecided++;
  }
  function setGroup(target: string, address: string | null, lane: Lane) {
    setChoices(previous => {
      const next = { ...previous };
      for (const f of view?.findings ?? []) {
        if ((f.target_id ?? `${f.root_dir}/${f.workspace}`) !== target) continue;
        for (const item of f.items) {
          if (address && (item.terraform_address ?? f.address) !== address) continue;
          const option = item.options.find(o => o.execution_kind === lane && !o.inputs.some(i => i.required && i.default_value == null));
          if (option && !(lane === "restore_aws" && f.restore_unavailable_reason)) next[key(f.finding_id, item.item_id)] = { item_id: item.item_id, option_id: option.option_id,
            inputs: Object.fromEntries(option.inputs.filter(i => i.default_value != null).map(i => [i.name, i.default_value])), note: "" };
        }
      }
      return next;
    });
  }
  async function submit() {
    if (!view) return;
    setBusy(true); setError("");
    try {
      setResult(await submitRepositoryDecisions(repo, { request_id: requestId,
        findings: view.findings.map(f => ({ finding_id: f.finding_id, decision: {
          expected_fingerprint: f.fingerprint, decision_version: f.decision_version,
          approved_full_fields: approvedFields[f.finding_id] ?? [],
          selections: f.items.map(item => choices[key(f.finding_id, item.item_id)]),
        } })),
      }));
    } catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  }
  return <section className="space-y-4">
    <button type="button" className="console-btn" onClick={onBack}>Back to finding</button>
    <h2 className="text-xl font-semibold">Repository decisions · {repo}</h2>
    <p>Choose an outcome for every open drift item. All updates share one PR. Restores on the same resource wait for merge and a fresh scan.</p>
    {error && <p role="alert">{error}</p>}
    {!view && !error && <p>Loading repository drift…</p>}
    {result ? <div role="status" className="console-review space-y-3">
      {!["completed", "needs_decisions", "failed", "cancelled"].includes(result.status) && <button type="button" className="console-btn" disabled={busy} onClick={async () => {
        setBusy(true); setError("");
        try { setResult(await cancelRepositoryDecisions(repo, result.id)); }
        catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
      }}>Cancel batch</button>}
      <h3>Batch {result.id}: {result.status}</h3>
      {(result.lanes.prs ?? (result.lanes.pr ? [{ ...result.lanes.pr, group: "repo" }] : [])).map(pr => <p key={pr.number}><a href={pr.url} target="_blank" rel="noreferrer">Review {pr.group} PR #{pr.number}</a></p>)}
      {result.lanes.restore_runs?.map(run => <p key={run.remediation_id}>Restore run {run.remediation_id} · {run.finding_ids.length} resources · {run.status ?? "dispatched"} {run.url && <a href={run.url} target="_blank" rel="noreferrer">View run</a>}</p>)}
      {!!result.lanes.held_restores?.length && <p>{result.lanes.held_restores.length} restore items held until PR merge, then Ballast rescans and runs them automatically if the selected drift still matches.</p>}
      {result.status === "refreshing" && <p>Ballast is refreshing evidence. Unchanged choices continue automatically; new or changed drift needs a decision.</p>}
      <p>{result.lanes.message ?? result.lanes.error}</p>
      {["needs_decisions", "completed", "failed", "cancelled"].includes(result.status) && <button type="button" className="console-btn" onClick={() => {
        repositoryDecisions(repo).then(data => { setView(data); setResult(null); setChoices({}); setApprovedFields({}); setRequestId(crypto.randomUUID()); }).catch(e => setError(errorMessage(e)));
      }}>Review current repository drift</button>}
    </div> : <>
      {view?.findings.map((f, index, all) => {
        const target = f.target_id ?? `${f.root_dir}/${f.workspace}`;
        const first = all.findIndex(other => (other.target_id ?? `${other.root_dir}/${other.workspace}`) === target) === index;
        return <section key={f.finding_id} className="console-review space-y-3">
          {first && <div><h3>Target {target} · {f.root_dir} · {f.workspace}</h3>
            {lanes.map(([lane, label]) => <button type="button" className="console-btn mr-2" key={lane} onClick={() => setGroup(target, null, lane)}>Set target: {label}</button>)}
          </div>}
          <h4 className="font-semibold">{f.address}</h4>
          {f.structured_fields.map(field => <label className="block" key={field}>
            <input type="checkbox" checked={(approvedFields[f.finding_id] ?? []).includes(field)} onChange={e => {
              const checked = e.target.checked;
              setApprovedFields(previous => ({ ...previous, [f.finding_id]: checked
                ? [...(previous[f.finding_id] ?? []), field] : (previous[f.finding_id] ?? []).filter(p => p !== field) }));
            }} /> Adopt the full reviewed live value of {field} (requires Update for every item in this field)
          </label>)}
          <div>{lanes.map(([lane, label]) => <button type="button" className="console-btn mr-2" key={lane} onClick={() => setGroup(target, f.address, lane)}>Set resource: {label}</button>)}</div>
          {f.items.map(item => {
            const itemKey = key(f.finding_id, item.item_id);
            const selected = choices[itemKey];
            const option = item.options.find(o => o.option_id === selected?.option_id);
            return <div key={item.item_id} className="border-t border-console-border pt-3 space-y-2">
              {f.restore_unavailable_reason && <p>{f.restore_unavailable_reason}</p>}
                <p className="font-medium">{item.title}</p><p>{item.summary}</p>
              <p className="text-xs break-all">Intended: {item.before_preview} · Live: {item.after_preview}</p>
              <select aria-label={`Decision for ${f.address}: ${item.title}`} className="bg-console-inset border border-console-border rounded p-2"
                value={selected?.option_id ?? ""} onChange={e => {
                  const opt = item.options.find(o => o.option_id === e.target.value);
                  setChoices(previous => ({ ...previous, [itemKey]: { item_id: item.item_id,
                    option_id: e.target.value, note: "", inputs: Object.fromEntries((opt?.inputs ?? []).filter(i => i.default_value != null).map(i => [i.name, i.default_value])) } }));
                }}>
                <option value="">Choose Restore, Update or Defer</option>
                {item.options.filter(o => lanes.some(([lane]) => lane === o.execution_kind)).map(o => <option key={o.option_id} value={o.option_id} disabled={o.execution_kind === "restore_aws" && !!f.restore_unavailable_reason}>{o.label}</option>)}
              </select>
              {option?.inputs.map(input => <label key={input.name} className="block">{input.label}
                <input className="bg-console-inset border border-console-border rounded p-2 ml-2" required={input.required}
                  value={String(selected?.inputs[input.name] ?? "")} onChange={e => setChoices(previous => ({ ...previous,
                    [itemKey]: { ...previous[itemKey], inputs: { ...previous[itemKey].inputs, [input.name]: e.target.value } } }))} />
              </label>)}
            </div>;
          })}
        </section>;
      })}
      <div className="console-review sticky bottom-0 flex flex-wrap items-center gap-4" role="status">
        <span>{counts.restore_aws} restore, {counts.terraform_pr} update, {counts.defer} defer, {counts.undecided} undecided</span>
        <button type="button" className="console-btn" disabled={!view?.findings.length || counts.undecided > 0 || busy} onClick={() => void submit()}>{busy ? "Submitting…" : "Submit repository decisions"}</button>
      </div>
    </>}
  </section>;
}
