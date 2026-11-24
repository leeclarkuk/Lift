import { api, severities } from "../api";
import { useLoad } from "../hooks";
import { href } from "../router";
import { Empty, Loaded, Ref, SeverityBadge } from "../components/common";

export function Overview() {
  const load = useLoad(api.overview, []);
  return (
    <Loaded load={load}>
      {(o) => (
        <div className="page">
          <h1>Overview</h1>
          {o.lastError && (
            <div className="error">
              The last reload failed ({new Date(o.lastError.at).toLocaleString()}): {o.lastError.message}. Showing the
              previous analysis.
            </div>
          )}
          <div className="cards" role="list" aria-label="Findings by severity">
            {severities.map((s) => (
              <a key={s} role="listitem" className={"card card-" + s} href={href("findings", undefined, { severity: s })}>
                <span className="card-count">{o.summary.bySeverity[s] ?? 0}</span>
                <span className="card-label">{s}</span>
              </a>
            ))}
          </div>
          <p className="muted">
            {o.summary.total} findings
            {o.summary.suppressed > 0 && `, ${o.summary.suppressed} suppressed`} from {o.counts.rules} rules over{" "}
            {o.counts.subjects} subjects, {o.counts.roles} roles, {o.counts.bindings} bindings and {o.counts.workloads}{" "}
            workloads in {o.counts.namespaces} namespaces.
          </p>

          <div className="columns">
            <section>
              <h2>Top rules</h2>
              {o.topRules.length === 0 ? (
                <Empty>No findings.</Empty>
              ) : (
                <table className="table compact">
                  <tbody>
                    {o.topRules.map((r) => (
                      <tr key={r.id}>
                        <td>
                          <SeverityBadge severity={r.severity} />
                        </td>
                        <td>
                          <a href={href("findings", undefined, { rule: r.id })}>
                            <code>{r.id}</code> {r.title}
                          </a>
                        </td>
                        <td className="num">{r.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
            <section>
              <h2>Riskiest targets</h2>
              {o.topTargets.length === 0 ? (
                <Empty>No findings.</Empty>
              ) : (
                <table className="table compact">
                  <tbody>
                    {o.topTargets.map((t) => (
                      <tr key={t.target}>
                        <td>
                          <SeverityBadge severity={t.severity} />
                        </td>
                        <td>
                          <Ref value={t.target} />
                        </td>
                        <td className="num">
                          <a href={href("findings", undefined, { target: t.target })}>{t.count}</a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          </div>

          {o.warnings.length > 0 && (
            <section>
              <h2>Warnings</h2>
              <ul className="warnings">
                {o.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}
    </Loaded>
  );
}
