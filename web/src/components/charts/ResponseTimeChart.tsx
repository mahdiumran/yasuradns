import { useMemo } from "react";
import { toSeries, type MetricPoint } from "../../lib/monitor";
import { TimeChart } from "./TimeChart";

/** p50/p95/p99 in ms; explicit state instead of a flat zero line when extended statistics are off. */
export function ResponseTimeChart({ points, step, extendedOk }: { points: MetricPoint[]; step: number; extendedOk: boolean }) {
  const chart = useMemo(() => {
    const mk = (k: "p50_ms" | "p95_ms" | "p99_ms") => toSeries(points, (p) => p[k], step);
    const a = mk("p50_ms");
    return {
      x: a.x,
      series: [
        { label: "p50", y: a.y, color: "--primary" },
        { label: "p95", y: mk("p95_ms").y, color: "--warning" },
        { label: "p99", y: mk("p99_ms").y, color: "--critical" },
      ],
    };
  }, [points, step]);
  const hasPct = points.some((p) => p.unbound_ok && (p.p50_ms > 0 || p.p95_ms > 0 || p.p99_ms > 0));
  if (!extendedOk && !hasPct) {
    return (
      <div className="empty-state" data-testid="rt-unavailable">
        <strong>Extended-statistics tidak aktif</strong>
        <p>Waktu respons (p50/p95/p99) memerlukan <code>extended-statistics: yes</code>. Aktifkan di menu Opsi lalu terapkan.</p>
      </div>
    );
  }
  return <TimeChart x={chart.x} series={chart.series} unit=" ms" ariaLabel="Grafik waktu respons p50, p95, p99 dalam milidetik" />;
}
