import type { ReactNode } from "react";
import type { Finding, Location, Severity, Step } from "../api";
import type { Load } from "../hooks";
import { refHref } from "../router";

export function SeverityBadge({ severity }: { severity?: Severity }) {
  if (!severity) return <span className="muted">—</span>;
  return <span className={"sev sev-" + severity}>{severity}</span>;
}

export function Ref({ value }: { value: string }) {
  const h = refHref(value);
  return h ? (
    <a className="ref" href={h}>
      {value}
    </a>
  ) : (
    <span className="ref">{value}</span>
  );
}

/** Renders an access path as linked hops, marking escalation steps. */
export function PathView({ path }: { path: Step[] }) {
  const parts: ReactNode[] = [];
  path.forEach((s, i) => {
    switch (s.kind) {
      case "aggregated-from":
        parts.push(
          <span key={i} className="muted">
            {" "}
            (aggregated from <Ref value={s.ref} />)
          </span>,
        );
        return;
      case "act-as":
      case "derived":
        parts.push(
          <span key={i + "t"} className="technique" title={s.via ? "possible because of: " + pathText(s.via) : undefined}>
            ⇒ {s.technique}
            {s.namespace ? " in " + s.namespace : ""}
          </span>,
        );
        break;
      case "member-of":
        if (i > 0) parts.push(<span key={i + "a"} className="arrow"> → </span>);
        parts.push(<span key={i + "m"} className="muted">member of </span>);
        break;
      default:
        if (i > 0) parts.push(<span key={i + "a"} className="arrow"> → </span>);
    }
    if (s.kind === "built-in") {
      parts.push(
        <span key={i} className="muted">
          {s.ref}
        </span>,
      );
    } else {
      parts.push(<Ref key={i} value={s.ref} />);
    }
  });
  return <span className="path">{parts}</span>;
}

export function pathText(path: Step[]): string {
  return path
    .map((s) => {
      switch (s.kind) {
        case "act-as":
        case "derived":
          return `⇒[${s.technique}${s.namespace ? " in " + s.namespace : ""}] ${s.ref}`;
        case "aggregated-from":
          return `(aggregated from ${s.ref})`;
        case "member-of":
          return "member of " + s.ref;
        default:
          return s.ref;
      }
    })
    .join(" → ");
}

export function escalated(path: Step[]): boolean {
  return path.some((s) => s.kind === "act-as" || s.kind === "derived");
}

export function AccessBadge({ direct }: { direct: boolean }) {
  return direct ? <span className="tag tag-direct">direct</span> : <span className="tag tag-escalation">escalation</span>;
}

export function LocationText({ loc }: { loc: Location }) {
  return (
    <code>
      {loc.file}
      {loc.line ? ":" + loc.line : ""}
    </code>
  );
}

/** Shows a load's error or a spinner, else its content. */
export function Loaded<T>({ load, children }: { load: Load<T>; children: (data: T) => ReactNode }) {
  if (load.error && !load.data) return <div className="error">{load.error}</div>;
  if (!load.data) return <div className="loading">Loading…</div>;
  return <>{children(load.data)}</>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

/** The detail of one finding: why it matters, how to fix it, and where. */
export function FindingDetail({ f }: { f: Finding }) {
  return (
    <div className="finding-detail">
      {f.description && <p>{f.description}</p>}
      {f.paths && f.paths.length > 0 && (
        <>
          <h4>Why</h4>
          <ul className="paths">
            {f.paths.map((p, i) => (
              <li key={i}>
                <code>{p}</code>
              </li>
            ))}
          </ul>
        </>
      )}
      {f.workloads && f.workloads.length > 0 && (
        <>
          <h4>Runs as it</h4>
          <ul>
            {f.workloads.map((w) => (
              <li key={w}>
                <code>{w}</code>
              </li>
            ))}
          </ul>
        </>
      )}
      {f.remediation && (
        <>
          <h4>Fix</h4>
          <p>{f.remediation}</p>
        </>
      )}
      {f.locations && f.locations.length > 0 && (
        <>
          <h4>Defined in</h4>
          <ul>
            {f.locations.map((l, i) => (
              <li key={i}>
                {l.object} — <LocationText loc={l} />
              </li>
            ))}
          </ul>
        </>
      )}
      {f.suppressed && (
        <p className="muted">
          Suppressed: {f.suppressed.reason}
          {f.suppressed.expires ? ` (until ${f.suppressed.expires})` : ""}
        </p>
      )}
      <p className="muted small">Fingerprint {f.fingerprint}</p>
    </div>
  );
}
