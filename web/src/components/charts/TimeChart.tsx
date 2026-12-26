import { useEffect, useRef } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";

export interface ChartSeries {
  label: string;
  y: (number | null)[];
  color: string; // CSS var name without var(), e.g. "--primary"
  fill?: boolean;
  right?: boolean; // plot on the right-hand axis (different unit/magnitude)
}

const css = (name: string, fallback: string) =>
  (typeof document !== "undefined" && getComputedStyle(document.documentElement).getPropertyValue(name).trim()) || fallback;

/** Bundled uPlot line/area chart. null y-values render as gaps (never as zero). */
export function TimeChart({
  x,
  series,
  height = 220,
  unit = "",
  rightUnit = "",
  yMax,
  ariaLabel,
}: {
  x: number[];
  series: ChartSeries[];
  height?: number;
  unit?: string;
  rightUnit?: string;
  yMax?: number; // fixed left-axis ceiling, e.g. 100 for percentages
  ariaLabel: string;
}) {
  const host = useRef<HTMLDivElement | null>(null);
  const data = useRef({ x, series });
  data.current = { x, series };

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    let plot: uPlot | null = null;
    const build = () => {
      plot?.destroy();
      const text = css("--text-muted", "#667085");
      const grid = css("--border", "#e4e7ec");
      const { x: xs, series: ss } = data.current;
      const hasRight = ss.some((s) => s.right);
      plot = new uPlot(
        {
          width: Math.max(el.clientWidth, 200),
          height,
          legend: { show: true },
          cursor: { drag: { x: false, y: false } },
          scales: {
            // One sample (new install, cleared history): uPlot would otherwise span years.
            x: { time: true, range: (_u, min, max) => (xs.length === 1 ? [min - 1800, min + 1800] : [min, max]) },
            y: yMax === undefined ? {} : { range: [0, yMax] },
            ...(hasRight ? { r: {} } : {}),
          },
          axes: [
            { stroke: text, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid } },
            { stroke: text, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid }, size: 56, values: (_u, v) => v.map((n) => `${n}${unit}`) },
            ...(hasRight
              ? [{ scale: "r", side: 1, stroke: text, grid: { show: false }, ticks: { stroke: grid }, size: 76, values: (_u: uPlot, v: number[]) => v.map((n) => `${n}${rightUnit}`) }]
              : []),
          ],
          series: [
            {},
            ...ss.map((s) => {
              const c = css(s.color, "#0b5ea8");
              return { label: s.label, scale: s.right ? "r" : "y", stroke: c, width: 2, fill: s.fill ? `${c}33` : undefined, spanGaps: false, points: { show: xs.length === 1 } };
            }),
          ],
        },
        [xs, ...ss.map((s) => s.y)] as uPlot.AlignedData,
        el,
      );
    };
    build();
    const ro = new ResizeObserver(() => plot?.setSize({ width: Math.max(el.clientWidth, 200), height }));
    ro.observe(el);
    const mo = new MutationObserver(build); // theme toggle flips the html class
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => {
      ro.disconnect();
      mo.disconnect();
      plot?.destroy();
    };
  }, [x, series, height, unit, rightUnit, yMax]);

  return <div ref={host} className="time-chart" role="img" aria-label={ariaLabel} />;
}
