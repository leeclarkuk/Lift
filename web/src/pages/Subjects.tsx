import { useEffect, useState } from "react";
import { createColumnHelper } from "@tanstack/react-table";
import { api, severityRank, type SubjectSummary } from "../api";
import { useDebounced, useLoad } from "../hooks";
import { setParams, type Route } from "../router";
import { Empty, Loaded, Ref, SeverityBadge } from "../components/common";
import { Table } from "../components/Table";

const col = createColumnHelper<SubjectSummary>();
const columns = [
  col.accessor("severity", {
    header: "Worst",
    cell: (c) => <SeverityBadge severity={c.getValue()} />,
    sortingFn: (a, b) => (a.original.severity ? severityRank[a.original.severity] : -1) - (b.original.severity ? severityRank[b.original.severity] : -1),
  }),
  col.accessor("key", { header: "Subject", cell: (c) => <Ref value={c.getValue()} /> }),
  col.accessor("findings", { header: "Findings", cell: (c) => c.getValue() || "" }),
  col.accessor("bindings", { header: "Bound by", cell: (c) => c.getValue() || "" }),
  col.accessor("workloads", { header: "Workloads", cell: (c) => c.getValue() || "" }),
];

export function Subjects({ route }: { route: Route }) {
  const [kind, setKind] = useState(route.params.get("kind") ?? "");
  const [q, setQ] = useState(route.params.get("q") ?? "");
  const [system, setSystem] = useState(route.params.get("system") === "true");
  const dq = useDebounced(q);
  useEffect(() => setParams(route, { kind, q: dq, system: system ? "true" : undefined }));
  const load = useLoad(() => api.subjects({ kind, q: dq, system }), [kind, dq, system]);
  return (
    <div className="page">
      <h1>Subjects</h1>
      <div className="filters">
        <label>
          Kind
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">all</option>
            <option value="User">users</option>
            <option value="Group">groups</option>
            <option value="ServiceAccount">service accounts</option>
          </select>
        </label>
        <label>
          Search
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="name or namespace" />
        </label>
        <label className="check">
          <input type="checkbox" checked={system} onChange={(e) => setSystem(e.target.checked)} />
          include Kubernetes' own subjects
        </label>
      </div>
      <Loaded load={load}>
        {(rows) =>
          rows.length === 0 ? (
            <Empty>No subjects match.</Empty>
          ) : (
            <Table data={rows} columns={columns} rowKey={(r) => r.key} />
          )
        }
      </Loaded>
    </div>
  );
}
