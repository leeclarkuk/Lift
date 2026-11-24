import { useEffect, useState } from "react";
import { createColumnHelper } from "@tanstack/react-table";
import { api, severityRank, type PolicyRule, type RoleSummary } from "../api";
import { useDebounced, useLoad } from "../hooks";
import { href, setParams, type Route } from "../router";
import { Empty, FindingDetail, Loaded, Ref, SeverityBadge } from "../components/common";
import { Table } from "../components/Table";

const col = createColumnHelper<RoleSummary>();
const columns = [
  col.accessor("severity", {
    header: "Worst",
    cell: (c) => <SeverityBadge severity={c.getValue()} />,
    sortingFn: (a, b) => (a.original.severity ? severityRank[a.original.severity] : -1) - (b.original.severity ? severityRank[b.original.severity] : -1),
  }),
  col.accessor("key", {
    header: "Role",
    cell: (c) => (
      <>
        <Ref value={c.getValue()} />
        {c.row.original.aggregates && <span className="tag">aggregates</span>}
        {c.row.original.aggregated && <span className="tag">aggregated</span>}
        {c.row.original.default && <span className="tag">Kubernetes</span>}
        {c.row.original.vendor && <span className="tag">vendor</span>}
      </>
    ),
  }),
  col.accessor("rules", { header: "Rules" }),
  col.accessor("bindings", { header: "Bindings", cell: (c) => c.getValue() || <span className="muted">unused</span> }),
  col.accessor("findings", { header: "Findings", cell: (c) => c.getValue() || "" }),
];

export function Roles({ route }: { route: Route }) {
  const [q, setQ] = useState(route.params.get("q") ?? "");
  const [system, setSystem] = useState(route.params.get("system") === "true");
  const dq = useDebounced(q);
  useEffect(() => setParams(route, { q: dq, system: system ? "true" : undefined }));
  const load = useLoad(() => api.roles({ q: dq, system }), [dq, system]);
  return (
    <div className="page">
      <h1>Roles</h1>
      <div className="filters">
        <label>
          Search
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="name or namespace" />
        </label>
        <label className="check">
          <input type="checkbox" checked={system} onChange={(e) => setSystem(e.target.checked)} />
          include Kubernetes and vendor roles
        </label>
      </div>
      <Loaded load={load}>
        {(rows) => (rows.length === 0 ? <Empty>No roles match.</Empty> : <Table data={rows} columns={columns} rowKey={(r) => r.key} />)}
      </Loaded>
    </div>
  );
}

export function RuleList({ rules }: { rules: PolicyRule[] }) {
  if (rules.length === 0) return <Empty>No rules.</Empty>;
  return (
    <table className="table compact">
      <thead>
        <tr>
          <th>Verbs</th>
          <th>Resources</th>
          <th>API groups</th>
          <th>Names</th>
        </tr>
      </thead>
      <tbody>
        {rules.map((r, i) => (
          <tr key={i}>
            <td>
              <code>{r.verbs.join(", ")}</code>
            </td>
            <td>
              <code>{(r.nonResourceURLs?.length ? r.nonResourceURLs : (r.resources ?? [])).join(", ")}</code>
            </td>
            <td>
              <code>{r.nonResourceURLs?.length ? "" : (r.apiGroups ?? [""]).map((g) => g || "core").join(", ")}</code>
            </td>
            <td>
              <code>{(r.resourceNames ?? []).join(", ")}</code>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Role({ role }: { role: string }) {
  const load = useLoad(() => api.role(role), [role]);
  return (
    <Loaded load={load}>
      {(d) => {
        const own = d.role.rules ?? [];
        const aggregatedRules = d.effectiveRules.length > own.length;
        return (
          <div className="page">
            <p className="crumbs">
              <a href={href("roles")}>Roles</a> /
            </p>
            <h1>
              {d.key} {d.default && <span className="tag">Kubernetes</span>}
              {d.vendor && <span className="tag">vendor</span>}
            </h1>
            {d.role.source && (
              <p className="muted">
                Defined in <code>{d.role.source.file + (d.role.source.line ? ":" + d.role.source.line : "")}</code>
              </p>
            )}
            {d.aggregated && <div className="note">This role's rules are aggregated into another ClusterRole.</div>}

            {d.findings.length > 0 && (
              <section>
                <h2>Findings ({d.findings.length})</h2>
                {d.findings.map((f) => (
                  <details key={f.fingerprint} className="finding">
                    <summary>
                      <SeverityBadge severity={f.severity} /> <code>{f.ruleID}</code> {f.title}
                    </summary>
                    <FindingDetail f={f} />
                  </details>
                ))}
              </section>
            )}

            <section>
              <h2>{aggregatedRules ? "Rules, including aggregated ones" : "Rules"}</h2>
              <RuleList rules={d.effectiveRules} />
            </section>

            <section>
              <h2>Bound by ({d.bindings.length})</h2>
              {d.bindings.length === 0 ? (
                <Empty>No binding references this role.</Empty>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>Binding</th>
                      <th>Subjects</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.bindings.map((b) => (
                      <tr key={b.key}>
                        <td>{b.key}</td>
                        <td>
                          {(b.subjects ?? []).map((s, i) => (
                            <span key={i}>
                              {i > 0 && ", "}
                              <Ref value={s.kind + "/" + (s.kind === "ServiceAccount" ? s.namespace + "/" : "") + s.name} />
                            </span>
                          ))}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          </div>
        );
      }}
    </Loaded>
  );
}
