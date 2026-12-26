import { useEffect, useRef, useState } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "./api";
import { streamSSE } from "./sse";

export type Range = "1h" | "24h" | "7d" | "30d" | "1y";
export const RANGES: Range[] = ["1h", "24h", "7d", "30d", "1y"];

export interface MetricPoint {
  ts: string;
  queries: number;
  allowed: number;
  blocked: number;
  cache_hits: number;
  cache_miss: number;
  recursion: number;
  dnssec: number;
  tcp_queries: number;
  udp_queries: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  live_clients: number;
  rss: number;
  cpu_pct: number;
  load1: number;
  disk_used: number;
  disk_total: number;
  temp_c: number | null;
  blocklist_hits: number;
  unbound_ok: boolean;
}
export interface MetricsResponse {
  range: Range;
  step: number;
  source: string;
  empty: boolean;
  has_clients: boolean;
  points: MetricPoint[];
}
export interface Degraded {
  reason: string;
  message: string;
}
export interface LiveTotals {
  queries: number;
  blocked: number;
  allowed: number;
  cache_hits: number;
  cache_miss: number;
  cache_hit_ratio: number | null;
  recursion: number;
  dnssec: number;
  tcp: number;
  udp: number;
  uptime_s: number;
  elapsed_s: number;
  blocked_supported: boolean;
}
export interface StatsResponse {
  unbound_ok: boolean;
  degraded: Degraded | null;
  extended_ok: boolean;
  live: LiveTotals | null;
  groups: Record<string, Record<string, number>>;
}
export interface LiveEvent {
  ts: string;
  baseline: boolean;
  reset: boolean;
  qps: number | null;
  blocked_per_s: number | null;
  allowed_per_s: number | null;
  cache_hit_ratio: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  extended_ok: boolean;
  live_clients: number | null;
  active_requests: number | null;
  total_queries: number;
  total_blocked: number;
}
export interface StatsClients {
  unbound_ok: boolean;
  available: boolean;
  degraded: Degraded | null;
  clients: { addr: string; active: number }[];
  requests: number;
}
export interface RequestRow {
  thread: string;
  type: string;
  class: string;
  name: string;
  seconds: number;
  detail?: string;
}
export interface RequestSnapshot {
  collected_at: string;
  unbound_ok: boolean;
  degraded: Degraded | null;
  requests: RequestRow[];
  streaming: { enabled: boolean; reason?: string; message?: string };
}
export interface ActivityItem {
  id: string;
  kind: "event" | "audit" | "job";
  ts: string;
  actor?: string;
  title: string;
  summary?: string;
  status?: string;
  job_id?: string;
  severity?: string;
}
export interface ActivityPage {
  items: ActivityItem[];
  next: string;
}

/** x in epoch seconds; y is null where Unbound was unreadable or a time gap exists, so charts break the line. */
export function toSeries(
  points: MetricPoint[],
  pick: (p: MetricPoint) => number | null,
  step = 0,
): { x: number[]; y: (number | null)[] } {
  const x: number[] = [];
  const y: (number | null)[] = [];
  let prev: number | null = null;
  for (const p of points) {
    const t = Math.floor(new Date(p.ts).getTime() / 1000);
    if (prev !== null && step > 0 && t - prev > step * 1.5) {
      x.push(prev + step);
      y.push(null);
    }
    x.push(t);
    y.push(p.unbound_ok ? pick(p) : null);
    prev = t;
  }
  return { x, y };
}

export function hasData(points: MetricPoint[]): boolean {
  return points.some((p) => p.unbound_ok);
}

export function formatBytes(n: number | undefined | null): string {
  if (!n) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i > 1 ? 1 : 0)} ${u[i]}`;
}

export function formatUptime(s: number | undefined | null): string {
  if (!s) return "—";
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return d > 0 ? `${d}h ${h}j` : h > 0 ? `${h}j ${m}m` : `${m}m`;
}

export const fmtNum = (v: number | null | undefined, digits = 0): string =>
  v === null || v === undefined ? "—" : v.toLocaleString("id-ID", { maximumFractionDigits: digits });

export const fmtPct = (v: number | null | undefined): string =>
  v === null || v === undefined ? "tidak tersedia" : `${(v * 100).toFixed(1)}%`;

export function useStats(poll: number | false = 15_000) {
  return useQuery({ queryKey: ["stats"], queryFn: () => api<StatsResponse>("/api/stats"), refetchInterval: poll });
}

export function useMetrics(range: Range) {
  return useQuery({
    queryKey: ["metrics", range],
    queryFn: () => api<MetricsResponse>(`/api/metrics?range=${range}`),
    refetchInterval: 60_000,
  });
}

export function useStatsClients() {
  return useQuery({ queryKey: ["stats", "clients"], queryFn: () => api<StatsClients>("/api/stats/clients"), refetchInterval: 15_000 });
}

export function useRequestSnapshot(auto: boolean) {
  return useQuery({
    queryKey: ["requests", "snapshot"],
    queryFn: () => api<RequestSnapshot>("/api/requests/snapshot"),
    refetchInterval: auto ? 5_000 : false,
  });
}

export function useResetStats() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { confirm: string; history: boolean }) => api<unknown>("/api/stats/reset", { method: "POST", body: JSON.stringify(body) }),
    onSuccess: () => Promise.all([["stats"], ["metrics"], ["overview"]].map((queryKey) => qc.invalidateQueries({ queryKey }))),
  });
}

/** Activity needs meta.next_cursor, which api() strips, so GET it directly (no CSRF needed for GET). */
async function fetchActivity(kinds: string[], before: string): Promise<ActivityPage> {
  const q = new URLSearchParams({ limit: "25" });
  if (before) q.set("before", before);
  if (kinds.length) q.set("kind", kinds.join(","));
  let res: Response;
  try {
    res = await fetch(`/api/activity?${q}`, { credentials: "include" });
  } catch {
    throw new ApiError(0, "Tidak dapat terhubung ke server", "network_error");
  }
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, body?.detail ?? `Permintaan gagal (${res.status})`, body?.code);
  return { items: body?.data ?? [], next: body?.meta?.next_cursor ?? "" };
}

export function useActivity(kinds: string[]) {
  return useInfiniteQuery({
    queryKey: ["activity", kinds.join(",")],
    queryFn: ({ pageParam }) => fetchActivity(kinds, pageParam),
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
  });
}

/** Merge pages without duplicates (a new row can shift page boundaries). */
export function dedupeActivity(pages: ActivityPage[]): ActivityItem[] {
  const seen = new Set<string>();
  const out: ActivityItem[] = [];
  for (const pg of pages)
    for (const it of pg.items)
      if (!seen.has(it.id)) {
        seen.add(it.id);
        out.push(it);
      }
  return out;
}

/** Subscribe to an SSE endpoint with reconnect+backoff; aborts on unmount. */
export function useEventStream(
  url: string,
  onEvent: (event: string, data: unknown) => void,
  enabled = true,
): { connected: boolean } {
  const [connected, setConnected] = useState(false);
  const handler = useRef(onEvent);
  handler.current = onEvent;
  useEffect(() => {
    if (!enabled) return;
    const ctrl = new AbortController();
    let timer: number | undefined;
    let delay = 2000;
    const open = () => {
      void streamSSE(url, {
        signal: ctrl.signal,
        onEvent(ev) {
          setConnected(true);
          delay = 2000;
          try {
            handler.current(ev.event, JSON.parse(ev.data));
          } catch {
            // ignore malformed frame
          }
        },
        onError: () => setConnected(false),
        onClose() {
          setConnected(false);
          if (ctrl.signal.aborted) return;
          timer = window.setTimeout(open, delay);
          delay = Math.min(delay * 2, 30_000);
        },
      });
    };
    open();
    return () => {
      ctrl.abort();
      window.clearTimeout(timer);
    };
  }, [url, enabled]);
  return { connected };
}
