import { useState, type FormEvent } from "react";
import { api } from "../api";
import { useLoad } from "../hooks";
import { href, type Route } from "../router";
import { AccessBadge, Empty, Loaded, PathView, Ref } from "../components/common";

interface Ask {
  verb: string;
  resource: string;
  namespace: string;
  name: string;
  url: boolean;
  direct: boolean;
}

function askFrom(p: URLSearchParams): Ask {
  return {
    verb: p.get("verb") ?? "",
    resource: p.get("resource") ?? "",
    namespace: p.get("namespace") ?? "",
    name: p.get("name") ?? "",
    url: p.get("url") === "true",
    direct: p.get("direct") === "true",
  };
}

const examples: [string, Partial<Ask>][] = [
  ["Cluster admins", { verb: "*", resource: "*" }],
  ["Read secrets anywhere", { verb: "get", resource: "secrets" }],
  ["Exec into pods", { verb: "create", resource: "pods/exec" }],
  ["Impersonate", { verb: "impersonate", resource: "users" }],
];

export function WhoCan({ route }: { route: Route }) {
  const asked = askFrom(route.params);
  const [form, setForm] = useState<Ask>(asked);
  const submit = (e?: FormEvent, a: Ask = form) => {
    e?.preventDefault();
    window.location.hash = href("who-can", undefined, {
      verb: a.verb,
      resource: a.resource,
      namespace: a.namespace,
      name: a.name,
      url: a.url ? "true" : undefined,
      direct: a.direct ? "true" : undefined,
    });
  };
  const set = (k: keyof Ask) => (e: { target: HTMLInputElement }) =>
    setForm({ ...form, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });

  return (
    <div className="page">
      <h1>Who can…?</h1>
      <p className="muted">
        Every subject that can make the request, including by escalating through other identities: impersonation,
        creating pods as a service account, reading tokens, binding roles.
      </p>
      <form className="filters" onSubmit={submit}>
        <label>
          Verb
          <input required value={form.verb} onChange={set("verb")} placeholder="get" size={10} />
        </label>
        <label>
          {form.url ? "URL" : "Resource"}
          <input
            required
            value={form.resource}
            onChange={set("resource")}
            placeholder={form.url ? "/metrics" : "secrets, pods/exec, deployments.apps"}
            size={28}
          />
        </label>
        {!form.url && (
          <>
            <label>
              Namespace
              <input value={form.namespace} onChange={set("namespace")} placeholder="all (cluster-wide)" size={16} />
            </label>
            <label>
              Name
              <input value={form.name} onChange={set("name")} placeholder="any object" size={14} />
            </label>
          </>
        )}
        <label className="check">
          <input type="checkbox" checked={form.url} onChange={set("url")} /> non-resource URL
        </label>
        <label className="check">
          <input type="checkbox" checked={form.direct} onChange={set("direct")} /> direct access only
        </label>
        <button type="submit">Ask</button>
      </form>
      <p className="examples">
        Try:{" "}
        {examples.map(([label, a]) => (
          <button key={label} className="link" onClick={() => submit(undefined, { ...askFrom(new URLSearchParams()), ...a })}>
            {label}
          </button>
        ))}
      </p>
      {asked.verb && asked.resource && <Answers ask={asked} />}
    </div>
  );
}

function Answers({ ask }: { ask: Ask }) {
  const [system, setSystem] = useState(false);
  const load = useLoad(
    () =>
      api.whoCan({
        verb: ask.verb,
        resource: ask.resource,
        namespace: ask.namespace,
        name: ask.name,
        url: ask.url,
        direct: ask.direct,
      }),
    [ask.verb, ask.resource, ask.namespace, ask.name, ask.url, ask.direct],
  );
  return (
    <Loaded load={load}>
      {(d) => {
        const shown = d.answers.filter((a) => system || !a.system);
        const hidden = d.answers.length - shown.length;
        return (
          <section>
            {d.warnings.map((w) => (
              <div key={w} className="note">
                {w}
              </div>
            ))}
            <p>
              {d.answers.length === 0
                ? "No subject can do that."
                : `${d.answers.length} subjects can; ${d.answers.filter((a) => a.direct).length} directly.`}
              {hidden > 0 && (
                <>
                  {" "}
                  <button className="link" onClick={() => setSystem(true)}>
                    Show {hidden} of Kubernetes' own
                  </button>
                </>
              )}
            </p>
            {shown.length === 0 ? (
              d.answers.length > 0 && <Empty>Only Kubernetes' own subjects can.</Empty>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Subject</th>
                    <th>Access</th>
                    <th>Shortest path</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((a, i) => {
                    const key = a.subject.kind + "/" + (a.subject.namespace ? a.subject.namespace + "/" : "") + a.subject.name;
                    return (
                      <tr key={i}>
                        <td>
                          <Ref value={key} />
                        </td>
                        <td>
                          <AccessBadge direct={a.direct} />
                        </td>
                        <td>
                          <PathView path={a.grants[0].path} />
                          {a.totalGrants > 1 && <span className="muted small"> (+{a.totalGrants - 1} more)</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </section>
        );
      }}
    </Loaded>
  );
}
