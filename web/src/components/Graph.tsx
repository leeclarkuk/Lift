import { useEffect, useRef } from "react";
import cytoscape from "cytoscape";
import type { GraphData } from "../api";
import { refHref } from "../router";

// Node colours by kind; read from CSS variables so they follow the theme.
const kindVar: Record<string, string> = {
  User: "--node-subject",
  Group: "--node-subject",
  ServiceAccount: "--node-sa",
  RoleBinding: "--node-binding",
  ClusterRoleBinding: "--node-binding",
  Role: "--node-role",
  ClusterRole: "--node-role",
};

function cssVar(el: HTMLElement, name: string): string {
  return getComputedStyle(el).getPropertyValue(name).trim() || "#888";
}

const columnGap = 280;
const rowGap = 38;

/**
 * Places nodes in columns by their distance from the subject, so paths
 * read left to right. A role that is aggregated into another goes one
 * column after it.
 */
export function columns(data: GraphData): { pos: Map<string, { x: number; y: number }>; tallest: number } {
  const level = new Map<string, number>();
  const out = new Map<string, string[]>();
  for (const e of data.edges) {
    if (e.kind === "aggregated-from") continue;
    out.set(e.source, [...(out.get(e.source) ?? []), e.target]);
  }
  let frontier = data.nodes.filter((n) => n.root).map((n) => n.id);
  frontier.forEach((id) => level.set(id, 0));
  for (let d = 1; frontier.length; d++) {
    const next: string[] = [];
    for (const id of frontier)
      for (const t of out.get(id) ?? [])
        if (!level.has(t)) {
          level.set(t, d);
          next.push(t);
        }
    frontier = next;
  }
  for (const e of data.edges)
    if (e.kind === "aggregated-from" && !level.has(e.source)) level.set(e.source, (level.get(e.target) ?? 0) + 1);
  const byLevel = new Map<number, string[]>();
  for (const n of data.nodes) {
    const l = level.get(n.id) ?? 1;
    byLevel.set(l, [...(byLevel.get(l) ?? []), n.id]);
  }
  const tallest = Math.max(1, ...[...byLevel.values()].map((c) => c.length));
  const pos = new Map<string, { x: number; y: number }>();
  for (const [l, ids] of byLevel) {
    ids.sort();
    const offset = ((tallest - ids.length) * rowGap) / 2; // centre each column
    ids.forEach((id, i) => pos.set(id, { x: l * columnGap, y: offset + i * rowGap }));
  }
  return { pos, tallest };
}

/** Draws a subject's access paths, left to right; click a node to open it. */
export function AccessGraph({ data }: { data: GraphData }) {
  const ref = useRef<HTMLDivElement>(null);
  const { pos, tallest } = columns(data);
  // Tall enough for the busiest column to stay legible, up to a limit.
  const height = Math.min(2000, Math.max(420, tallest * rowGap + 80));
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const color = (kind: string) => cssVar(el, kindVar[kind] ?? "--node-other");
    const cy = cytoscape({
      container: el,
      elements: [
        ...data.nodes.map((n) => ({
          data: { id: n.id, label: n.id, kind: n.kind, color: color(n.kind) },
          position: pos.get(n.id),
          classes: n.root ? "root" : "",
        })),
        ...data.edges.map((e, i) => ({
          data: { id: "e" + i, source: e.source, target: e.target, label: e.label ?? "" },
          classes: e.escalated ? "escalated" : e.kind === "aggregated-from" ? "aggregated" : "",
        })),
      ],
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            label: "data(label)",
            color: cssVar(el, "--fg"),
            "font-size": 11,
            "text-valign": "bottom",
            "text-margin-y": 4,
            "text-wrap": "ellipsis",
            "text-max-width": "180px",
            width: 18,
            height: 18,
          },
        },
        { selector: "node.root", style: { width: 28, height: 28, "border-width": 3, "border-color": cssVar(el, "--accent") } },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": cssVar(el, "--edge"),
            "target-arrow-color": cssVar(el, "--edge"),
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": 10,
            color: cssVar(el, "--muted"),
            "text-background-color": cssVar(el, "--bg"),
            "text-background-opacity": 1,
            "text-background-padding": "2px",
          },
        },
        {
          selector: "edge.escalated",
          style: {
            "line-color": cssVar(el, "--danger"),
            "target-arrow-color": cssVar(el, "--danger"),
            "line-style": "dashed",
            width: 2,
            color: cssVar(el, "--danger"),
          },
        },
        { selector: "edge.aggregated", style: { "line-style": "dotted" } },
      ],
      layout: { name: "preset", fit: true, padding: 30 },
      wheelSensitivity: 0.3,
      minZoom: 0.1,
      maxZoom: 3,
    });
    cy.on("tap", "node", (evt) => {
      const h = refHref(evt.target.id());
      if (h) window.location.hash = h;
    });
    cy.on("mouseover", "node", (evt) => {
      el.style.cursor = refHref(evt.target.id()) ? "pointer" : "default";
    });
    cy.on("mouseout", "node", () => {
      el.style.cursor = "default";
    });
    return () => cy.destroy();
    // pos is derived from data, so data alone is the dependency.
  }, [data]);
  return (
    <div ref={ref} className="graph" style={{ height }} role="img" aria-label={`Access paths of ${data.subject.name}`} />
  );
}
