import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { UpstreamTable } from "./smartdns-upstream";

describe("UpstreamTable", () => {
  it("shows availability and colours each slot", () => {
    const base = { checked_at: "2026-01-02T00:30:00Z", latency_ms: 12, avg_latency_ms: 15 };
    const { container } = render(<UpstreamTable data={{ slots_from: "2026-01-01T00:00:00Z", slot_seconds: 1800, upstreams: [
      { ...base, server: "1.1.1.1:53", status: "ok", ok: 3, total: 4, slots: [{ ok: 0, total: 0 }, { ok: 2, total: 2 }, { ok: 1, total: 2 }] },
      { ...base, server: "9.9.9.9:53", status: "error", error: "koneksi ditolak", ok: 0, total: 1, slots: [{ ok: 0, total: 1 }] },
    ] }} />);
    expect(screen.getByText("75.0%")).toBeTruthy();
    expect(screen.getByText("koneksi ditolak")).toBeTruthy();
    expect([...container.querySelectorAll(".uptime-bar > span")].map((e) => e.className)).toEqual(["", "up", "partial", "down"]);
  });
});
