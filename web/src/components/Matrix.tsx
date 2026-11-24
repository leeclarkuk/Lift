import { useMemo, useState } from "react";
import type { Grant } from "../api";
import { escalated, pathText } from "./common";

const verbs = ["get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"];

interface Cell {
  full: boolean; // a direct grant covering every object
  direct: boolean; // any direct grant, perhaps only for named objects
  escalated: boolean;
  why: string[];
}

/**
 * A resource × verb grid of a subject's effective permissions in one
 * scope. Cluster-wide grants count in every namespace.
 */
export function PermissionMatrix({ grants }: { grants: Grant[] }) {
  const scopes = useMemo(() => {
    const s = new Set<string>();
    grants.forEach((g) => g.namespace && s.add(g.namespace));
    return [...s].sort();
  }, [grants]);
  const [scope, setScope] = useState<string>("");

  const { rows, urls, otherVerbs } = useMemo(() => {
    const rows = new Map<string, Map<string, Cell>>();
    const urls = new Map<string, Cell>();
    const otherVerbs = new Set<string>();
    const mark = (m: Map<string, Cell>, key: string, g: Grant) => {
      let c = m.get(key);
      if (!c) m.set(key, (c = { full: false, direct: false, escalated: false, why: [] }));
      if (escalated(g.path)) c.escalated = true;
      else {
        c.direct = true;
        if (!g.rule.resourceNames?.length) c.full = true;
      }
      if (c.why.length < 3) c.why.push((g.namespace ? `[${g.namespace}] ` : "[cluster] ") + pathText(g.path));
    };
    for (const g of grants) {
      // In a namespace view, cluster-wide grants apply too.
      if (scope === "" ? g.namespace : g.namespace && g.namespace !== scope) continue;
      if (g.rule.nonResourceURLs?.length) {
        for (const u of g.rule.nonResourceURLs) for (const v of g.rule.verbs) mark(urls, `${v} ${u}`, g);
        continue;
      }
      for (const grp of g.rule.apiGroups ?? [""]) {
        for (const res of g.rule.resources ?? []) {
          const name = res + (grp === "" ? "" : grp === "*" ? ".*" : "." + grp);
          let row = rows.get(name);
          if (!row) rows.set(name, (row = new Map()));
          for (const v of g.rule.verbs) {
            if (v === "*") verbs.concat("*").forEach((vv) => mark(row!, vv, g));
            else {
              if (!verbs.includes(v)) otherVerbs.add(v);
              mark(row, v, g);
            }
          }
        }
      }
    }
    return { rows, urls, otherVerbs: [...otherVerbs].sort() };
  }, [grants, scope]);

  const cols = [...verbs, ...otherVerbs, "*"];
  const names = [...rows.keys()].sort((a, b) => (a.startsWith("*") ? -1 : b.startsWith("*") ? 1 : a.localeCompare(b)));
  return (
    <div>
      <div className="filters">
        <label>
          Scope
          <select value={scope} onChange={(e) => setScope(e.target.value)}>
            <option value="">cluster-wide grants</option>
            {scopes.map((s) => (
              <option key={s} value={s}>
                namespace {s}
              </option>
            ))}
          </select>
        </label>
        <span className="legend">
          <span className="cell cell-direct">✓</span> direct <span className="cell cell-escalated">⚠</span> by
          escalation <span className="cell cell-limited">◐</span> named objects only
        </span>
      </div>
      {names.length === 0 && urls.size === 0 ? (
        <div className="empty">No permissions in this scope.</div>
      ) : (
        <div className="scroll">
          {names.length > 0 && (
          <table className="table matrix">
            <thead>
              <tr>
                <th>Resource</th>
                {cols.map((v) => (
                  <th key={v}>{v}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {names.map((n) => (
                <tr key={n}>
                  <th scope="row">
                    <code>{n}</code>
                  </th>
                  {cols.map((v) => {
                    const c = rows.get(n)!.get(v);
                    if (!c) return <td key={v} />;
                    const [cls, mark] = c.full
                      ? ["cell-direct", "✓"]
                      : c.direct
                        ? ["cell-limited", "◐"]
                        : ["cell-escalated", "⚠"];
                    return (
                      <td key={v} className={"cell " + cls} title={c.why.join("\n")}>
                        {mark}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
          )}
          {urls.size > 0 && (
            <>
              <h4>Non-resource URLs</h4>
              <ul>
                {[...urls.entries()].map(([k, c]) => (
                  <li key={k} title={c.why.join("\n")}>
                    <code>{k}</code> {c.direct ? "" : <span className="tag tag-escalation">escalation</span>}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </div>
  );
}
