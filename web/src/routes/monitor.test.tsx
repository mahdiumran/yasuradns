import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactElement } from "react";
import * as monitor from "../lib/monitor";
import * as queries from "../lib/queries";
import * as api from "../lib/api";
import * as auth from "../lib/auth";
import { DashboardPage } from "./index";
import { StatisticsPage } from "./statistics";
import { ActivityPage } from "./activity";
import { StreamPanel, pushBounded } from "../components/requests/StreamPanel";
import { ResetStatsDialog } from "../components/stats/ResetStatsDialog";
import { DonutChart } from "../components/charts/DonutChart";
import { ResponseTimeChart } from "../components/charts/ResponseTimeChart";
import { EmptyRange } from "../components/stats/charts";

vi.mock("uplot", () => ({ default: class { destroy() {} setSize() {} } }));
vi.mock("uplot/dist/uPlot.min.css", () => ({}));
vi.mock("@tanstack/react-router", () => ({ Link: ({ to, children, ...r }: { to: string; children: unknown }) => <a href={to} {...r}>{children as never}</a> }));
vi.mock("../lib/queries");
vi.mock("../lib/auth");
vi.mock("../lib/api");
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), message: vi.fn() } }));
vi.mock("../components/jobs/JobLogDialog", () => ({ JobLogDialog: ({ jobId }: { jobId: string | null }) => (jobId ? <div>log {jobId}</div> : null) }));
vi.mock("../lib/monitor", async (orig) => {
  const actual = await orig<typeof import("../lib/monitor")>();
  return { ...actual, useMetrics: vi.fn(), useStats: vi.fn(), useStatsClients: vi.fn(), useEventStream: vi.fn(() => ({ connected: false })) };
});

const wrap = (ui: ReactElement) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>);
const pt = (ts: string, ok = true, over: Partial<monitor.MetricPoint> = {}): monitor.MetricPoint => ({
  ts, queries: 60, allowed: 50, blocked: 10, cache_hits: 30, cache_miss: 30, recursion: 5, dnssec: 0, tcp_queries: 0, udp_queries: 60,
  p50_ms: 0, p95_ms: 0, p99_ms: 0, live_clients: 0, rss: 1e6, cpu_pct: 1, load1: 0.1, disk_used: 1, disk_total: 2, temp_c: null, blocklist_hits: 0, unbound_ok: ok, ...over,
});
const overview = (over: object) => ({ version: "2", unbound: { status: "ok", supervised: true, uptime_s: 3700 }, stats_available: true, qps: 12.5, blocked_today: 99, blocklist_count: 5,
  draft_revision: 1, applied_revision: 1, pending: false, pending_count: 0, resources: { available: true, stale: false, cpu_pct: 3, rss: 5e7, disk_used: 1e9, disk_total: 2e9, load1: 0.2, temp_c: null }, ...over });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(auth.useAuth).mockReturnValue({ user: { role: "superuser", username: "admin" } } as never);
  vi.mocked(queries.useAudit).mockReturnValue({ isLoading: false, data: [] } as never);
  vi.mocked(monitor.useMetrics).mockReturnValue({ isLoading: false, data: { range: "24h", step: 60, source: "raw", empty: true, has_clients: false, points: [] } } as never);
  vi.mocked(monitor.useStats).mockReturnValue({ data: { unbound_ok: true, degraded: null, extended_ok: false, live: null, groups: {} } } as never);
  vi.mocked(monitor.useStatsClients).mockReturnValue({ isLoading: false, data: { unbound_ok: true, available: false, degraded: null, clients: [], requests: 0 } } as never);
});

describe("toSeries gaps", () => {
  it("renders unreadable samples and missing minutes as null, never zero", () => {
    const s = monitor.toSeries([pt("2026-01-01T00:00:00Z"), pt("2026-01-01T00:01:00Z", false), pt("2026-01-01T00:05:00Z")], (p) => p.queries, 60);
    expect(s.y).toEqual([60, null, null, 60]);
    expect(s.x).toHaveLength(4);
    expect(monitor.hasData([pt("2026-01-01T00:00:00Z", false)])).toBe(false);
  });
});

describe("Dashboard", () => {
  it("shows live numbers when Unbound is ok", () => {
    vi.mocked(queries.useOverview).mockReturnValue({ isLoading: false, data: overview({}) } as never);
    wrap(<DashboardPage />);
    expect(screen.getByTestId("card-qps")).toHaveTextContent("12,5");
    expect(screen.getByTestId("card-unbound")).toHaveTextContent("Uptime 1j 1m");
    expect(screen.queryByTestId("dash-degraded")).toBeNull();
  });
  it("shows tidak tersedia, not 0, when degraded", () => {
    vi.mocked(queries.useOverview).mockReturnValue({ isLoading: false, data: overview({ stats_available: false, qps: 0, blocked_today: 0, unbound: { status: "degraded", supervised: true, degraded: { reason: "timeout", message: "Unbound tidak merespons" } }, resources: { available: false, stale: true } }) } as never);
    wrap(<DashboardPage />);
    expect(screen.getByTestId("dash-degraded")).toHaveTextContent("Unbound tidak merespons");
    expect(screen.getByTestId("card-qps")).toHaveTextContent("tidak tersedia");
    expect(screen.getByTestId("card-blocked")).toHaveTextContent("tidak tersedia");
    expect(screen.getByTestId("card-qps")).not.toHaveTextContent(/\b0\b/);
    expect(screen.getByTestId("card-resources")).toHaveTextContent("tidak tersedia");
  });
});

describe("Statistik", () => {
  it("shows the honest empty state for a range without samples", () => {
    wrap(<StatisticsPage />);
    expect(screen.getByTestId("empty-range")).toHaveTextContent("Tidak ada data pada rentang ini");
    expect(screen.getByTestId("clients-unavailable")).toBeInTheDocument();
  });
  it("extended-statistics off shows explicit state instead of a zero line", () => {
    wrap(<ResponseTimeChart points={[pt("2026-01-01T00:00:00Z")]} step={60} extendedOk={false} />);
    expect(screen.getByTestId("rt-unavailable")).toHaveTextContent("Extended-statistics tidak aktif");
  });
  it("donut exposes accessible values and no external URLs are rendered", () => {
    const { container } = wrap(<><DonutChart ariaLabel="donat" slices={[{ label: "Diizinkan", value: 75, color: "--primary" }, { label: "Diblokir", value: 25, color: "--critical" }]} /><EmptyRange /></>);
    expect(screen.getByRole("img", { name: "donat" })).toBeInTheDocument();
    expect(screen.getByText("75 (75.0%)")).toBeInTheDocument();
    expect(container.innerHTML).not.toMatch(/https?:\/\//);
  });
});

describe("Reset statistik dialog", () => {
  it("requires the exact phrase and posts it", async () => {
    vi.mocked(api.api).mockResolvedValue({ ok: true } as never);
    wrap(<ResetStatsDialog open onClose={() => {}} canClearHistory={false} />);
    expect(screen.queryByRole("switch")).toBeNull();
    const go = screen.getByRole("button", { name: "Reset statistik" });
    expect(go).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Ketik RESET STATISTIK untuk konfirmasi"), { target: { value: "reset statistik" } });
    expect(go).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Ketik RESET STATISTIK untuk konfirmasi"), { target: { value: "RESET STATISTIK" } });
    fireEvent.click(go);
    await waitFor(() => expect(api.api).toHaveBeenCalledWith("/api/stats/reset", { method: "POST", body: JSON.stringify({ confirm: "RESET STATISTIK", history: false }) }));
  });
  it("superuser can also delete the chart history", async () => {
    vi.mocked(api.api).mockResolvedValue({ ok: true } as never);
    wrap(<ResetStatsDialog open onClose={() => {}} canClearHistory />);
    fireEvent.click(screen.getByRole("switch", { name: "Hapus juga riwayat grafik" }));
    expect(screen.getByText(/tidak dapat dikembalikan/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Ketik RESET STATISTIK untuk konfirmasi"), { target: { value: "RESET STATISTIK" } });
    fireEvent.click(screen.getByRole("button", { name: "Reset statistik" }));
    await waitFor(() => expect(api.api).toHaveBeenCalledWith("/api/stats/reset", { method: "POST", body: JSON.stringify({ confirm: "RESET STATISTIK", history: true }) }));
  });
});

describe("Permintaan streaming", () => {
  it("disabled shows the I/O cost explanation, links to Opsi and opens no stream", () => {
    wrap(<StreamPanel enabled={false} />);
    expect(screen.getByTestId("streaming-disabled")).toHaveTextContent("satu penulisan disk per query");
    expect(screen.getByRole("link", { name: "menu Opsi" })).toHaveAttribute("href", "/options");
    expect(monitor.useEventStream).not.toHaveBeenCalled();
    expect(screen.queryByTestId("stream-table")).toBeNull();
  });
  it("client-side list is bounded", () => {
    let l: number[] = [];
    for (let i = 0; i < 500; i++) l = pushBounded(l, i);
    expect(l).toHaveLength(200);
    expect(l[0]).toBe(499);
  });
});

describe("Aktivitas pagination", () => {
  it("loads the next page without duplicates and filters by kind", async () => {
    const item = (id: string) => ({ id, kind: "audit", ts: "2026-01-01T00:00:00Z", title: `Item ${id}` });
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ data: [item("audit:3"), item("audit:2")], meta: { next_cursor: "c1" } }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ data: [item("audit:2"), item("audit:1")], meta: { next_cursor: "" } }) })
      .mockResolvedValue({ ok: true, json: async () => ({ data: [], meta: { next_cursor: "" } }) });
    vi.stubGlobal("fetch", fetchMock);
    wrap(<ActivityPage />);
    expect(await screen.findByText("Item audit:3")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Muat lebih banyak" }));
    expect(await screen.findByText("Item audit:1")).toBeInTheDocument();
    expect(screen.getAllByText("Item audit:2")).toHaveLength(1);
    expect(fetchMock.mock.calls[1][0]).toContain("before=c1");
    expect(screen.queryByRole("button", { name: "Muat lebih banyak" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Job" }));
    await waitFor(() => expect(String(fetchMock.mock.calls.at(-1)![0])).toContain("kind=job"));
    expect(await screen.findByTestId("activity-empty")).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});
