import type { AttrChange } from "../types";

function formatValue(value: unknown): string {
  if (value === undefined || value === null) return "null";
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

export function DiffView({ changes }: { changes: AttrChange[] }) {
  return (
    <section className="console-container">
      <div className="console-container-header">
        <div>
          <h2>
            Configuration changes <span className="console-secondary">({changes.length})</span>
          </h2>
          <p>Compare the declared IaC configuration with the observed AWS values.</p>
        </div>
      </div>
      {changes.length ? (
        <div className="console-table-scroll" tabIndex={0} role="region" aria-label="Configuration comparison">
          <table className="console-table console-comparison-table">
            <thead>
              <tr>
                <th scope="col">Attribute</th>
                <th scope="col">Expected · IaC</th>
                <th scope="col">Observed · AWS</th>
              </tr>
            </thead>
            <tbody>
              {changes.map(change => (
                <tr key={change.path}>
                  <th scope="row">
                    <code className="break-all">{change.path}</code>
                    {(change.added.length > 0 || change.removed.length > 0) && (
                      <span className="console-table-secondary">
                        {change.added.length} added · {change.removed.length} removed
                      </span>
                    )}
                  </th>
                  <td data-label="Expected · IaC">
                    <pre className="console-value expected">{formatValue(change.before)}</pre>
                  </td>
                  <td data-label="Observed · AWS">
                    <pre className="console-value observed">{formatValue(change.after)}</pre>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="console-container-body console-secondary">
          The resource was deleted outside IaC, or no attribute-level differences were reported.
        </p>
      )}
    </section>
  );
}
