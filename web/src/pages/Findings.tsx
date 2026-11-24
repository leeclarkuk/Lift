import { useEffect, useMemo, useState } from "react";
import { createColumnHelper } from "@tanstack/react-table";
import { api, severities, severityRank, type Finding } from "../api";
import { useDebounced, useLoad } from "../hooks";
import { setParams, type Route } from "../router";
import { Empty, FindingDetail, Loaded, Ref, SeverityBadge } from "../components/common";
import { Table } from "../components/Table";

const col = createColumnHelper<Finding>();
const columns = [
  col.accessor("severity", {
    header: "Severity",
    cell: (c) => <SeverityBadge severity={c.getValue()} />,
    sortingFn: (a, b) => severityRank[a.original.severity] - severityRank[b.original.severity],
  }),
  col.accessor("ruleID", { header: "Rule", cell: (c) => <code>{c.getValue()}</code> }),
  col.accessor("target", { header: "Target", cell: (c) => <Ref value={c.getValue()} /> }),
  col.accessor((f) => f.namespace ?? "cluster", { id: "scope", header: "Scope" }),
  col.accessor("title", {
    header: "Finding",
    cell: (c) => (
      <>
        {c.getValue()}
        {c.row.original.escalated && <span className="tag tag-escalation">escalation</span>}
        {c.row.original.suppressed && <span className="tag">suppressed</span>}
      </>
    ),
  }),
];

export function Findings({ route }: { route: Route }) {
  const p = route.params;
  const [severity, setSeverity] = useState(p.get("severity") ?? "");
  const [rule, setRule] = useState(p.get("rule") ?? "");
  const [target] = useState(p.get("target") ?? "");
  const [q, setQ] = useState(p.get("q") ?? "");
  const [suppressed, setSuppressed] = useState(p.get("suppressed") ?? "exclude");
  const dq = useDebounced(q);

  const params = { severity, rule, target, q: dq, suppressed: suppressed === "exclude" ? undefined : suppressed };
  useEffect(() => setParams(route, params)); // keep the URL shareable
  const load = useLoad(() => api.findings(params), [severity, rule, target, dq, suppressed]);
  const rules = useLoad(api.rules, []);
  const ruleIDs = useMemo(() => (rules.data ?? []).map((r) => r.id), [rules.data]);

  return (
    <div className="page">
      <h1>Findings</h1>
      <div className="filters">
        <label>
          At least
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">any severity</option>
            {severities.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label>
          Rule
          <select value={rule} onChange={(e) => setRule(e.target.value)}>
            <option value="">all rules</option>
            {ruleIDs.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </select>
        </label>
        <label>
          Search
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="subject, role, path…" />
        </label>
        <label>
          Suppressed
          <select value={suppressed} onChange={(e) => setSuppressed(e.target.value)}>
            <option value="exclude">hide</option>
            <option value="include">show</option>
            <option value="only">only</option>
          </select>
        </label>
        {target && (
          <span className="chip">
            target {target}{" "}
            <a href="#/findings" aria-label="Clear target filter">
              ×
            </a>
          </span>
        )}
      </div>
      <Loaded load={load}>
        {(d) =>
          d.findings.length === 0 ? (
            <Empty>No findings match.</Empty>
          ) : (
            <>
              <p className="muted">
                {d.total} findings{d.total > d.findings.length && `, showing the first ${d.findings.length}`}. Click a row
                for details.
              </p>
              <Table
                data={d.findings}
                columns={columns}
                rowKey={(f) => f.fingerprint}
                detail={(f) => <FindingDetail f={f} />}
              />
            </>
          )
        }
      </Loaded>
    </div>
  );
}
