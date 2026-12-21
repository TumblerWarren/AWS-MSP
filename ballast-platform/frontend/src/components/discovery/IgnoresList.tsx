import { useCallback, useEffect, useState } from "react";
import { Trash2 } from "lucide-react";
import { api, errorMessage } from "../../api";
import type { DiscoveryIgnore } from "../../types";
import { EmptyState, FormErrorBanner, formatTime } from "../ConsoleUI";

/**
 * Resources that discovery skips because an engineer ignored them. Removing an ignore does not reopen the finding:
 * the resource comes back with the next discovery run.
 */
export function IgnoresList({ reloadKey }: { reloadKey?: string | number }) {
  const [ignores, setIgnores] = useState<DiscoveryIgnore[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    try {
      setIgnores(await api.listDiscoveryIgnores());
      setError(null);
    } catch (err) {
      setError(errorMessage(err, "Could not load the ignore list."));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, reloadKey]);

  async function remove(ignore: DiscoveryIgnore) {
    setRemoving(ignore.id);
    setError(null);
    setNotice("");
    try {
      await api.deleteDiscoveryIgnore(ignore.id);
      setIgnores(items => (items ?? []).filter(item => item.id !== ignore.id));
      setNotice(`${ignore.identifier} is no longer ignored. The next discovery run reports it again if it is still unmanaged.`);
    } catch (err) {
      setError(errorMessage(err, "Could not remove the ignore."));
      // A 404 means it is already gone: show the current list.
      await load();
    } finally {
      setRemoving(null);
    }
  }

  const count = ignores?.length ?? 0;
  return (
    <section className="console-container" aria-labelledby="ignores-heading">
      <details className="console-disclosure console-section-disclosure">
        <summary>
          <h2 id="ignores-heading">Ignored resources{ignores ? ` (${count})` : ""}</h2>
        </summary>
        <div className="console-container-body console-stack">
          <p className="console-secondary">Discovery skips these unmanaged resources until the ignore expires or you remove it.</p>
          <FormErrorBanner message={error} onDismiss={() => setError(null)} />
          {notice && <p role="status" className="console-alert success tight">{notice}</p>}
          {ignores === null && !error ? (
            <EmptyState loading title="Loading ignored resources…" />
          ) : count === 0 ? (
            <EmptyState title="No ignored resources" description="Resources you ignore from a finding appear here." />
          ) : (
            <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Ignored resources">
              <table className="console-table">
                <thead>
                  <tr>
                    <th scope="col">Resource</th>
                    <th scope="col">Account / Region</th>
                    <th scope="col">Reason</th>
                    <th scope="col">Ignored</th>
                    <th scope="col">Expires</th>
                    <th scope="col"><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {(ignores ?? []).map(ignore => (
                    <tr key={ignore.id}>
                      <td>
                        <code className="break-all">{ignore.identifier}</code>
                        <span className="console-table-secondary break-all">{ignore.resource_type}</span>
                      </td>
                      <td>
                        <code>{ignore.account_id}</code>
                        <span className="console-table-secondary">{ignore.region}</span>
                      </td>
                      <td className="break-words">{ignore.reason || <span className="console-secondary">No reason given</span>}</td>
                      <td>
                        {formatTime(ignore.created_at)}
                        <span className="console-table-secondary break-all">{ignore.actor}</span>
                      </td>
                      <td>
                        {ignore.expires_at ? formatTime(ignore.expires_at) : <span className="console-secondary">Never</span>}
                        {!ignore.active && <span className="console-table-secondary">Expired</span>}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="console-button"
                          disabled={removing !== null}
                          aria-label={`Remove ignore for ${ignore.identifier}`}
                          onClick={() => void remove(ignore)}
                        >
                          <Trash2 aria-hidden="true" />
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </details>
    </section>
  );
}
