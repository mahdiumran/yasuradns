import { useMemo } from "react";
import { TimeChart } from "../charts/TimeChart";
import { toSeries, type MetricPoint } from "../../lib/monitor";

export function EmptyRange({ message }: { message?: string }) {
  return (
    <div className="empty-state" data-testid="empty-range">
      <strong>Tidak ada data pada rentang ini</strong>
      <p>{message ?? "Sampler mengambil data tiap menit; menit pertama hanya menjadi baseline. Coba lagi beberapa menit lagi."}</p>
    </div>
  );
}

export function QueriesChart({ points, step, height }: { points: MetricPoint[]; step: number; height?: number }) {
  const c = useMemo(() => {
    const q = toSeries(points, (p) => p.queries, step);
    return {
      x: q.x,
      series: [
        { label: "Total", y: q.y, color: "--info", fill: true },
        { label: "Diizinkan", y: toSeries(points, (p) => p.allowed, step).y, color: "--primary" },
        { label: "Diblokir", y: toSeries(points, (p) => p.blocked, step).y, color: "--critical" },
      ],
    };
  }, [points, step]);
  return <TimeChart x={c.x} series={c.series} height={height} ariaLabel="Grafik total query, diizinkan, dan diblokir" />;
}

export function CachePerfChart({ points, step }: { points: MetricPoint[]; step: number }) {
  const c = useMemo(() => {
    const hit = toSeries(points, (p) => p.cache_hits, step);
    return {
      x: hit.x,
      series: [
        { label: "Cache hit", y: hit.y, color: "--primary", fill: true },
        { label: "Cache miss", y: toSeries(points, (p) => p.cache_miss, step).y, color: "--warning" },
        { label: "Rekursi", y: toSeries(points, (p) => p.recursion, step).y, color: "--info" },
      ],
    };
  }, [points, step]);
  return <TimeChart x={c.x} series={c.series} ariaLabel="Grafik performa cache: hit, miss, rekursi" />;
}

export function ResourceChart({ points, step, height }: { points: MetricPoint[]; step: number; height?: number }) {
  const c = useMemo(() => {
    const cpu = toSeries(points, (p) => p.cpu_pct, step);
    return {
      x: cpu.x,
      series: [
        { label: "CPU %", y: cpu.y, color: "--primary" },
        { label: "RSS (MB)", y: toSeries(points, (p) => Math.round(p.rss / 1048576), step).y, color: "--info", right: true },
      ],
    };
  }, [points, step]);
  // CPU (0-100 %) and RSS (MB) differ by orders of magnitude: separate axes so CPU stays readable.
  return <TimeChart x={c.x} series={c.series} height={height} unit="%" rightUnit=" MB" yMax={100} ariaLabel="Grafik penggunaan CPU dan memori" />;
}
