import { useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { severities, type HistoryEntry } from "../api";

const W = 720;
const H = 180;
const PAD = { top: 12, right: 16, bottom: 26, left: 40 };

// niceMax rounds the axis top up to 1, 2 or 5 times a power of ten.
function niceMax(v: number): number {
  if (v <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

const time = (s: string) =>
  new Date(s).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

// Trend draws the number of findings after each analysis: one line, with a
// crosshair and tooltip on hover or arrow keys.
export function Trend({ entries }: { entries: HistoryEntry[] }) {
  const svg = useRef<SVGSVGElement>(null);
  const [active, setActive] = useState<number | null>(null);

  const geo = useMemo(() => {
    const t = entries.map((e) => new Date(e.at).getTime());
    const t0 = t[0];
    const t1 = t[t.length - 1];
    const span = Math.max(t1 - t0, 1);
    const top = niceMax(Math.max(...entries.map((e) => e.total), 1));
    const x = (i: number) => PAD.left + ((t[i] - t0) / span) * (W - PAD.left - PAD.right);
    const y = (v: number) => PAD.top + (1 - v / top) * (H - PAD.top - PAD.bottom);
    const points = entries.map((e, i) => [x(i), y(e.total)] as const);
    // Steps: the count holds until the next analysis changes it.
    let d = `M${points[0][0]},${points[0][1]}`;
    for (let i = 1; i < points.length; i++) d += `H${points[i][0]}V${points[i][1]}`;
    return { x, y, top, d, points };
  }, [entries]);

  const nearest = (clientX: number) => {
    const box = svg.current?.getBoundingClientRect();
    if (!box) return null;
    const px = ((clientX - box.left) / box.width) * W;
    let best = 0;
    for (let i = 1; i < geo.points.length; i++) {
      if (Math.abs(geo.points[i][0] - px) < Math.abs(geo.points[best][0] - px)) best = i;
    }
    return best;
  };
  const onMove = (e: PointerEvent<SVGSVGElement>) => setActive(nearest(e.clientX));
  const onKey = (e: KeyboardEvent<SVGSVGElement>) => {
    const last = entries.length - 1;
    if (e.key === "ArrowLeft") setActive((a) => Math.max((a ?? last + 1) - 1, 0));
    else if (e.key === "ArrowRight") setActive((a) => Math.min((a ?? -1) + 1, last));
    else if (e.key === "Escape") setActive(null);
    else return;
    e.preventDefault();
  };

  const ticks = [0, geo.top / 2, geo.top];
  const a = active === null ? null : entries[active];
  const [ax, ay] = active === null ? [0, 0] : geo.points[active];
  const latest = entries[entries.length - 1];
  const [lx, ly] = geo.points[geo.points.length - 1];

  return (
    <div className="trend">
      <svg
        ref={svg}
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={`Findings over ${entries.length} analyses, from ${entries[0].total} to ${latest.total}. Use the arrow keys for each analysis.`}
        tabIndex={0}
        onPointerMove={onMove}
        onPointerLeave={() => setActive(null)}
        onKeyDown={onKey}
        onBlur={() => setActive(null)}
      >
        {ticks.map((v) => (
          <g key={v}>
            <line className="trend-grid" x1={PAD.left} x2={W - PAD.right} y1={geo.y(v)} y2={geo.y(v)} />
            <text className="trend-axis" x={PAD.left - 8} y={geo.y(v)} dy="0.32em" textAnchor="end">
              {v}
            </text>
          </g>
        ))}
        <text className="trend-axis" x={PAD.left} y={H - 6}>
          {time(entries[0].at)}
        </text>
        <text className="trend-axis" x={W - PAD.right} y={H - 6} textAnchor="end">
          {time(latest.at)}
        </text>
        <path className="trend-line" d={geo.d} />
        <circle className="trend-dot" cx={lx} cy={ly} r={4} />
        <text className="trend-label" x={lx - 8} y={ly - 10} textAnchor="end">
          {latest.total}
        </text>
        {a && (
          <g className="trend-hover">
            <line x1={ax} x2={ax} y1={PAD.top} y2={H - PAD.bottom} />
            <circle className="trend-dot" cx={ax} cy={ay} r={4} />
          </g>
        )}
      </svg>
      {a && (
        <div
          className="trend-tip"
          role="status"
          style={{ left: `${(ax / W) * 100}%`, transform: ax > W * 0.6 ? "translateX(calc(-100% - 12px))" : "translateX(12px)" }}
        >
          <div className="muted">{time(a.at)}</div>
          <div>
            <strong>{a.total}</strong> findings
          </div>
          <div className="trend-tip-sev">
            {severities
              .filter((s) => a.bySeverity[s])
              .map((s) => (
                <span key={s}>
                  {a.bySeverity[s]} {s}
                </span>
              ))}
          </div>
          {(a.new > 0 || a.resolved > 0) && (
            <div>
              {a.new > 0 && `+${a.new} new`}
              {a.new > 0 && a.resolved > 0 && ", "}
              {a.resolved > 0 && `${a.resolved} resolved`}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
