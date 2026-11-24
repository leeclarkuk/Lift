import { createColumnHelper } from "@tanstack/react-table";
import { api, severityRank, type Rule } from "../api";
import { useLoad } from "../hooks";
import { href } from "../router";
import { Loaded, SeverityBadge } from "../components/common";
import { Table } from "../components/Table";

const col = createColumnHelper<Rule>();
const columns = [
  col.accessor("id", { header: "ID", cell: (c) => <code>{c.getValue()}</code> }),
  col.accessor("severity", {
    header: "Severity",
    cell: (c) => <SeverityBadge severity={c.getValue()} />,
    sortingFn: (a, b) => severityRank[a.original.severity] - severityRank[b.original.severity],
  }),
  col.accessor("title", { header: "Rule" }),
  col.accessor("category", { header: "Category" }),
  col.accessor("findings", {
    header: "Findings",
    cell: (c) =>
      c.getValue() ? (
        <a href={href("findings", undefined, { rule: c.row.original.id })} onClick={(e) => e.stopPropagation()}>
          {c.getValue()}
        </a>
      ) : (
        ""
      ),
  }),
];

function RuleDetail({ r }: { r: Rule }) {
  return (
    <div className="finding-detail">
      {r.description && <p>{r.description}</p>}
      {r.remediation && (
        <>
          <h4>Fix</h4>
          <p>{r.remediation}</p>
        </>
      )}
      <h4>Checks</h4>
      <ul>
        <li>
          Target: {r.target || "effective"} access{r.scope ? `, ${r.scope} scope` : ""}
          {r.includeSystem ? ", including Kubernetes' own subjects and roles" : ""}
        </li>
        {r.match?.map((m, i) => (
          <li key={i}>
            <code>
              {m.verbs.join(",")} {(m.nonResourceURLs ?? m.resources ?? []).join(",")}
              {m.apiGroups ? ` [${m.apiGroups.map((g) => g || "core").join(",")}]` : ""}
            </code>
          </li>
        ))}
        {r.when && (
          <li>
            when <code>{r.when}</code>
          </li>
        )}
      </ul>
    </div>
  );
}

export function Rules() {
  const load = useLoad(api.rules, []);
  return (
    <div className="page">
      <h1>Rules</h1>
      <p className="muted">
        The rules that ran, with their settings from <code>.lift.yaml</code>. Click a rule for what it checks.
      </p>
      <Loaded load={load}>
        {(rules) => (
          <Table
            data={rules}
            columns={columns}
            rowKey={(r) => r.id}
            detail={(r) => <RuleDetail r={r} />}
            initialSort={[{ id: "id", desc: false }]}
          />
        )}
      </Loaded>
    </div>
  );
}
