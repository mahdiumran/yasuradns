import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SmartDNSCard } from "./SmartDNSCard";
import { checkConfig } from "./SmartDNSEditor";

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

  it("copies the form into the config editor and flags lines", async () => {
    const json = (data: unknown) => new Response(JSON.stringify({ data }), { headers: { "Content-Type": "application/json" } });
    vi.stubGlobal("fetch", vi.fn(async (path: string) => path.endsWith("/preview") ? json({ config: "server 1.1.1.1:53\n" })
      : json({ directives: [{ name: "server", syntax: "server 1.1.1.1:53" }, { name: "cache-size", syntax: "cache-size 32768" }], ignored: ["bind*", "user"] })));
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(<QueryClientProvider client={new QueryClient()}><SmartDNSCard options={{ ...options, smartdns_domains: "tiktok.com" }} running={false} disabled={false} onSave={onSave} /></QueryClientProvider>);
    fireEvent.click(screen.getByRole("switch", { name: "Aktifkan SmartDNS" }));
    fireEvent.click(screen.getByRole("button", { name: "Edit config langsung" }));
    const editor = await screen.findByLabelText("Isi smartdns.conf") as HTMLTextAreaElement;
    expect(editor.value).toBe("server 1.1.1.1:53\n");
    await screen.findByRole("option", { name: "cache-size" });
    fireEvent.change(screen.getByLabelText("Opsi SmartDNS"), { target: { value: "cache-size" } });
    fireEvent.click(screen.getByRole("button", { name: "Sisipkan" }));
    expect(editor.value).toBe("server 1.1.1.1:53\ncache-size 32768\n");
    fireEvent.change(editor, { target: { value: "bind [::]:53\nserver 1.1.1.1\nsalah 1\n" } });
    expect(screen.getByRole("alert").textContent).toContain("salah (baris 3)");
    expect(screen.getByText(/baris 1\./)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Simpan SmartDNS" }));
    expect(onSave.mock.calls[0][0]).toMatchObject({ smartdns_editor: "raw", smartdns_config: "bind [::]:53\nserver 1.1.1.1\nsalah 1\n" });
  });

  it("keeps a value without a preset and edits the no-alias list", () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(<SmartDNSCard options={{ ...options, smartdns_speed_check: "tcp:8443", smartdns_no_alias: "b.example.com" }} running={false} disabled={false} onSave={onSave} />);
    fireEvent.click(screen.getByRole("switch", { name: "Aktifkan SmartDNS" }));
    const speed = screen.getByLabelText("Cara ukur kecepatan") as HTMLSelectElement;
    expect(speed.value).toBe("tcp:8443");
    fireEvent.change(speed, { target: { value: "ping,tcp:443" } });
    const input = screen.getByRole("textbox", { name: "Domain tanpa penggantian IP" });
    fireEvent.change(input, { target: { value: "A.example.com salah_/x" } });
    fireEvent.click(screen.getByRole("button", { name: "Tambah domain" }));
    expect(screen.getByRole("alert").textContent).toContain("salah_/x");
    fireEvent.change(input, { target: { value: "A.example.com, b.example.com c.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Tambah domain" }));
    fireEvent.click(screen.getByRole("button", { name: "Hapus c.example.com" }));
    fireEvent.click(screen.getByRole("button", { name: "Simpan SmartDNS" }));
    expect(onSave.mock.calls[0][0]).toMatchObject({ smartdns_speed_check: "ping,tcp:443", smartdns_no_alias: "a.example.com\nb.example.com" });
  });

  it("does not mistake comments or similar names", () => {
    expect(checkConfig("#bind x\n\n users 1\nbind-tcp :53", { directives: [], ignored: ["bind*", "user"] })).toEqual({ ignored: [4], unknown: [{ line: 3, name: "users" }] });
  });

  it("warns about DNSSEC in all-domain mode", () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { upstreams: [] } }), { headers: { "Content-Type": "application/json" } })));
    render(<SmartDNSCard options={{ ...options, smartdns_enabled: "yes", smartdns_mode: "all" }} running disabled={false} onSave={vi.fn()} />);
    expect(screen.getByText(/Validasi DNSSEC mati/)).toBeTruthy();
    expect(screen.queryByLabelText("Domain (satu per baris)")).toBeNull();
  });
});
