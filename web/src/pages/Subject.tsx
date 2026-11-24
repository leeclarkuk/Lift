import { useState } from "react";
import { api, severityRank } from "../api";
import { useLoad } from "../hooks";
import { href } from "../router";
import { Empty, FindingDetail, Loaded, PathView, Ref, SeverityBadge } from "../components/common";
import { PermissionMatrix } from "../components/Matrix";
import { AccessGraph } from "../components/Graph";

const tabs = ["Permissions", "Can act as", "Bindings", "Workloads", "Access graph"] as const;
type Tab = (typeof tabs)[number];

export function Subject({ subject }: { subject: string }) {
  const load = useLoad(() => api.subject(subject), [subject]);
  const [tab, setTab] = useState<Tab>("Permissions");
  return (
    <Loaded load={load}>
      {(d) => {
        const findings = [...d.findings].sort((a, b) => severityRank[b.severity] - severityRank[a.severity]);
        return (
          <div className="page">
            <p className="crumbs">
              <a href={href("subjects")}>Subjects</a> /
            </p>
            <h1>
              {d.key} {d.system && <span className="tag">Kubernetes</span>}
            </h1>
            {!d.known && (
              <div className="note">
                No binding names this subject and no workload runs as it; what it can do comes from the groups every
                such subject is in.
              </div>
            )}

            <section>
              <h2>Findings ({findings.length})</h2>
              {findings.length === 0 ? (
                <Empty>No findings about this subject.</Empty>
              ) : (
                findings.map((f) => (
                  <details key={f.fingerprint} className="finding">
                    <summary>
                      <SeverityBadge severity={f.severity} /> <code>{f.ruleID}</code> {f.title}
                      {f.namespace && <span className="muted"> in {f.namespace}</span>}
                    </summary>
                    <FindingDetail f={f} />
                  </details>
                ))
              )}
            </section>

            <div className="tabs" role="tablist">
              {tabs.map((t) => (
                <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
                  {t}
                  {t === "Can act as" && ` (${d.reaches.length})`}
                  {t === "Bindings" && ` (${d.bindings.length})`}
                  {t === "Workloads" && ` (${d.workloads.length})`}
                </button>
              ))}
            </div>
            <div role="tabpanel">
              {tab === "Permissions" && <PermissionMatrix grants={d.grants} />}
              {tab === "Can act as" &&
                (d.reaches.length === 0 ? (
                  <Empty>It cannot act as any other identity.</Empty>
                ) : (
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Identity</th>
                        <th>How</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.reaches.map((r, i) => (
                        <tr key={i}>
                          <td>
                            <Ref value={r.subject.kind + "/" + (r.subject.namespace ? r.subject.namespace + "/" : "") + r.subject.name} />
                          </td>
                          <td>
                            <PathView path={r.path} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ))}
              {tab === "Bindings" &&
                (d.bindings.length === 0 ? (
                  <Empty>No binding names it directly; any access comes through its groups.</Empty>
                ) : (
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Binding</th>
                        <th>Role</th>
                        <th>Defined in</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.bindings.map((b) => (
                        <tr key={b.key}>
                          <td>{b.key}</td>
                          <td>
                            <Ref value={b.role} />
                          </td>
                          <td>{b.source && <code>{b.source.file + (b.source.line ? ":" + b.source.line : "")}</code>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ))}
              {tab === "Workloads" &&
                (d.workloads.length === 0 ? (
                  <Empty>Nothing runs as it.</Empty>
                ) : (
                  <ul>
                    {d.workloads.map((w) => (
                      <li key={w.kind + w.namespace + w.name}>
                        <code>
                          {w.kind}/{w.namespace}/{w.name}
                        </code>
                      </li>
                    ))}
                  </ul>
                ))}
              {tab === "Access graph" && <GraphTab subject={d.key} />}
            </div>
          </div>
        );
      }}
    </Loaded>
  );
}

function GraphTab({ subject }: { subject: string }) {
  const [all, setAll] = useState<boolean | undefined>(undefined); // undefined: the server decides
  const load = useLoad(() => api.graph(subject, all), [subject, all]);
  return (
    <Loaded load={load}>
      {(g) => (
        <>
          <p className="muted">
            How {subject} holds its roles and reaches the identities it can act as. Dashed red edges are escalations.
            Click a subject or role to open it.
            {g.truncated && " Only the shortest paths are drawn."}
          </p>
          {(g.all || g.escalatedGrantsHidden > 0) && (
            <label className="check filters">
              <input type="checkbox" checked={g.all} onChange={(e) => setAll(e.target.checked)} />
              also draw the roles of the identities it can act as
            </label>
          )}
          <AccessGraph data={g} />
        </>
      )}
    </Loaded>
  );
}
