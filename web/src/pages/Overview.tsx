import { api, severities, type Follow, type HistoryEntry } from "../api";
import { useLoad } from "../hooks";
import { href } from "../router";
import { Empty, Loaded, Ref, SeverityBadge } from "../components/common";
import { Trend } from "../components/Trend";

function duration(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

function FollowLine({ follow }: { follow: Follow }) {
  const parts: string[] = [];
  if (follow.watch) {
    parts.push(
      "Watching the cluster: it is analysed again shortly after it changes" +
        (follow.lastChange ? ` (last change ${new Date(follow.lastChange).toLocaleString()})` : ""),
    );
  }
  if (follow.interval) parts.push(`read again every ${duration(follow.interval)}`);
  if (parts.length === 0) return <p className="muted">Analysed when Lift started; Reload reads the input again.</p>;
  const s = parts.join("; ");
  return <p className="muted follow">{s.charAt(0).toUpperCase() + s.slice(1)}.</p>;
}

function History() {
  const load = useLoad(api.history, []);
  return (
    <Loaded load={load}>
      {(entries: HistoryEntry[]) => {
        if (entries.length < 2) return null;
        const changes = entries.filter((e) => e.new > 0 || e.resolved > 0).slice(-8).reverse();
        return (
          <section>
            <h2>Findings over time</h2>
            <Trend entries={entries} />
            {changes.length > 0 && (
              <table className="table compact changes">
                <caption className="muted">Recent changes</caption>
                <thead>
                  <tr>
                    <th>Analysed</th>
                    <th className="num">New</th>
                    <th className="num">Resolved</th>
                    <th className="num">Findings</th>
                  </tr>
                </thead>
                <tbody>
                  {changes.map((e) => (
                    <tr key={e.at}>
                      <td>{new Date(e.at).toLocaleString()}</td>
                      <td className="num">{e.new > 0 ? `+${e.new}` : ""}</td>
                      <td className="num">{e.resolved > 0 ? e.resolved : ""}</td>
                      <td className="num">{e.total}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        );
      }}
    </Loaded>
  );
}

export function Overview() {
  const load = useLoad(api.overview, []);
  return (
    <Loaded load={load}>
      {(o) => (
        <div className="page">
          <h1>Overview</h1>
          <FollowLine follow={o.follow} />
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

          <History />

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
