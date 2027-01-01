import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SmartDNSCard } from "./SmartDNSCard";

const options = { dnssec: "yes", smartdns_enabled: "no", smartdns_mode: "domains", smartdns_domains: "", smartdns_servers: "1.1.1.1:53", smartdns_response_mode: "first-ping" };

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("SmartDNSCard", () => {
  it("shows its settings only when enabled and saves them together", () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(<SmartDNSCard options={options} running={false} disabled={false} onSave={onSave} />);
    const save = screen.getByRole("button", { name: "Simpan SmartDNS" }) as HTMLButtonElement;
    expect(screen.queryByLabelText("Domain (satu per baris)")).toBeNull();
    expect(save.disabled).toBe(true);

    fireEvent.click(screen.getByRole("switch", { name: "Aktifkan SmartDNS" }));
    fireEvent.change(screen.getByLabelText("Domain (satu per baris)"), { target: { value: "tiktok.com" } });
    fireEvent.click(save);
    expect(onSave).toHaveBeenCalledWith({ smartdns_enabled: "yes", smartdns_mode: "domains", smartdns_domains: "tiktok.com", smartdns_servers: "1.1.1.1:53", smartdns_response_mode: "first-ping" });
  });

  it("checks the typed upstreams and lists each result", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { upstreams: [
      { server: "1.1.1.1:53", status: "ok", latency_ms: 12 },
      { server: "tls://9.9.9.9", status: "error", latency_ms: 4000, error: "i/o timeout" },
    ] } }), { headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    render(<SmartDNSCard options={options} running={false} disabled={false} onSave={vi.fn()} />);
    fireEvent.click(screen.getByRole("switch", { name: "Aktifkan SmartDNS" }));
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("Server upstream (satu per baris)"), { target: { value: "1.1.1.1:53\ntls://9.9.9.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Cek upstream" }));
    expect(await screen.findByText("12 ms")).toBeTruthy();
    expect(screen.getByText("i/o timeout")).toBeTruthy();
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ servers: "1.1.1.1:53\ntls://9.9.9.9" });
  });

  it("warns about DNSSEC in all-domain mode", () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { upstreams: [] } }), { headers: { "Content-Type": "application/json" } })));
    render(<SmartDNSCard options={{ ...options, smartdns_enabled: "yes", smartdns_mode: "all" }} running disabled={false} onSave={vi.fn()} />);
    expect(screen.getByText(/Validasi DNSSEC mati/)).toBeTruthy();
    expect(screen.queryByLabelText("Domain (satu per baris)")).toBeNull();
  });
});
