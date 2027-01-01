import { ZoneTable } from "./ZoneTable";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { ClientTable } from "./ClientTable";
import { InspectorVerdict } from "./InspectorVerdict";
import { cidrOverlaps, operatorCoverage, parseCIDR, parseUpstream, parseResolverAddr, previewForwarderZone, previewHosts } from "./utils";
import { ClientsPage } from "../../routes/clients";
import { ForwarderPage } from "../../routes/forwarder";
import { ResolverPage } from "../../routes/resolver";
import { HostsPage } from "../../routes/hosts";
import { OptionsPage } from "../../routes/options";
import { InspectorPage } from "../../routes/inspector";
import type { InspectorInspection, SessionResponse } from "../../lib/types";
import { navGroups } from "../shell/nav";
import { AuthProvider } from "../../lib/auth";

function renderWithClient(ui: ReactNode) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(<QueryClientProvider client={queryClient}>{ui}</QueryClientProvider>);
}

function response(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, meta: {} }), { status, headers: { "content-type": "application/json" } });
}

function problem(code: string, detail: string, extra: Record<string, unknown> = {}, status = 409) {
  return new Response(JSON.stringify({ type: "about:blank", title: "Error", status, code, detail, ...extra }), { status, headers: { "content-type": "application/problem+json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("DNS validation helpers", () => {
  it("detects overlapping CIDRs and parses supported upstream forms", () => {
    expect(cidrOverlaps(parseCIDR("10.0.0.0/8")!, parseCIDR("10.2.0.0/16")!)).toBe(true);
    expect(parseUpstream("1.1.1.1#853").ok).toBe(true);
    expect(parseUpstream("1.1.1.1:53")).toMatchObject({ ok: true, addr: "1.1.1.1@53" });
    expect(parseUpstream("[2001:db8::1]:53")).toMatchObject({ ok: true, addr: "2001:db8::1@53" });
    expect(parseUpstream("[1.1.1.1:53").ok).toBe(false);
    expect(parseUpstream("tls://9.9.9.9:853").ok).toBe(true);
    expect(parseUpstream("not-an-ip").ok).toBe(false);
    expect(parseResolverAddr("8.8.8.8@53").ok).toBe(true);
    expect(previewForwarderZone({ name: "example.id", upstreams: ["tls://9.9.9.9"] }).join("\n")).toContain("forward-tls-upstream: yes");
    expect(previewHosts([{ ip: "192.0.2.1", names: ["nas.example.id"] }])).toContain("nas.example.id IN A 192.0.2.1");
  });

  it("matches server lockout coverage for loopback, high IPv4 and IPv6 operators", () => {
    expect(operatorCoverage([], "127.0.0.1").covered).toBe(true);
    expect(operatorCoverage([{ cidr: "192.168.0.0/16" }], "192.168.1.10").covered).toBe(true);
    expect(operatorCoverage([{ cidr: "10.0.0.0/8" }], "192.168.1.10").covered).toBe(false);
    expect(operatorCoverage([{ cidr: "2001:db8::/32" }], "2001:db9::1").covered).toBe(false);
  });

  it("keeps loopback rows visible and locked", () => {
    const onRemove = vi.fn();
    render(<ClientTable title="Loopback IPv4" clients={[{ cidr: "127.0.0.0/8", family: "v4" }]} loopback onRemove={onRemove} />);
    expect(screen.getByText("127.0.0.0/8")).toBeInTheDocument();
    expect(screen.getByText("Terkunci")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /hapus/i })).not.toBeInTheDocument();
    expect(onRemove).not.toHaveBeenCalled();
  });
});

describe("Clients page", () => {
  it("requires typed operator IP after lockout response then retries with confirmation", async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === "/api/session") return Promise.resolve(response({ user: { id: 1, username: "admin", role: "superuser", totp_enabled: false }, csrf_token: "test" }));
      if (path === "/api/clients" && (!init?.method || init.method === "GET")) return Promise.resolve(response({ clients: [], loopback: [{ cidr: "127.0.0.0/8", family: "v4" }, { cidr: "::1/128", family: "v6" }], operator_ip: "198.51.100.4", would_exclude: true, draft_revision: 1 }));
      if (path === "/api/clients" && init?.method === "PUT" && JSON.parse(String(init.body)).lockout_confirmation === "198.51.100.4") return Promise.resolve(response({ clients: [{ cidr: "198.51.100.0/24", family: "v4" }], loopback: [{ cidr: "127.0.0.0/8", family: "v4" }, { cidr: "::1/128", family: "v6" }], operator_ip: "198.51.100.4", would_exclude: false, draft_revision: 2 }));
      if (path === "/api/clients" && init?.method === "PUT") return Promise.resolve(problem("lockout_confirmation_required", "konfirmasi lockout", { operator_ip: "198.51.100.4", would_exclude: true }));
      return Promise.resolve(response({}));
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithClient(<AuthProvider><ClientsPage /></AuthProvider>);
    await screen.findByText("198.51.100.4");
    fireEvent.click(screen.getByRole("button", { name: "Tambah CIDR" }));
    fireEvent.change(screen.getByLabelText(/CIDR client-/), { target: { value: "198.51.100.0/24" } });
    fireEvent.click(screen.getByRole("button", { name: "Simpan draft" }));
    const dialog = await screen.findByRole("dialog", { name: "Konfirmasi risiko lockout" });
    const input = within(dialog).getByLabelText("Ketik alamat IP operator");
    fireEvent.change(input, { target: { value: "198.51.100.4" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Simpan dengan risiko lockout" }));
    await waitFor(() => expect(fetchMock.mock.calls.filter((call) => call[0] === "/api/clients" && call[1]?.method === "PUT")).toHaveLength(2));
    const mutationCalls = fetchMock.mock.calls.filter((call) => call[0] === "/api/clients" && call[1]?.method === "PUT");
    expect(JSON.parse(mutationCalls[0]?.[1]?.body as string)).not.toHaveProperty("lockout_confirmation");
    expect(JSON.parse(mutationCalls[1]?.[1]?.body as string).lockout_confirmation).toBe("198.51.100.4");
  });
});

describe("Forwarder page", () => {
  it("shows duplicate zone and invalid upstream validation", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response({ forwarders: [{ id: 1, name: "example.id.", upstreams: ["192.0.2.53"] }], draft_revision: 3 })));
    renderWithClient(<AuthProvider><ForwarderPage /></AuthProvider>);
    await screen.findByText("example.id.");
    fireEvent.change(screen.getByLabelText("Zone"), { target: { value: "example.id" } });
    fireEvent.change(screen.getByLabelText("Upstream (satu per baris atau koma)"), { target: { value: "invalid" } });
    expect(await screen.findByText("Zone duplikat sudah ada.")).toBeInTheDocument();
    expect(screen.getByText(/invalid: Alamat upstream tidak valid/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /simpan ke draft/i })).toBeDisabled();
  });
});

describe("Resolver page", () => {
  it("validates duplicate resolver addresses and preserves order in preview", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response({ resolvers: [{ id: 1, addr: "1.1.1.1", sort: 0 }, { id: 2, addr: "8.8.8.8", sort: 1 }], draft_revision: 4 })));
    renderWithClient(<AuthProvider><ResolverPage /></AuthProvider>);
    const first = await screen.findByLabelText("Resolver 1");
    const second = screen.getByLabelText("Resolver 2");
    fireEvent.change(second, { target: { value: "1.1.1.1" } });
    expect(await screen.findByText("Resolver duplikat")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /simpan draft/i })).toBeDisabled();
    fireEvent.change(second, { target: { value: "8.8.8.8" } });
    expect(screen.getByText(/forward-addr: "1\.1\.1\.1"/)).toBeInTheDocument();
    expect(first).toHaveValue("1.1.1.1");
  });
});

describe("Hosts page", () => {
  it("blocks duplicate hostname and previews A records", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response({ hosts: [{ id: 1, ip: "192.0.2.10", family: "v4", names: ["nas.example.id"] }], draft_revision: 2 })));
    renderWithClient(<AuthProvider><HostsPage /></AuthProvider>);
    await screen.findByText("nas.example.id");
    fireEvent.change(screen.getByLabelText("Alamat IP"), { target: { value: "192.0.2.11" } });
    fireEvent.change(screen.getByLabelText("Nama host (baris atau koma)"), { target: { value: "nas.example.id" } });
    expect(await screen.findByText(/nama sudah digunakan/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /simpan ke draft/i })).toBeDisabled();
    expect(screen.getByText(/nas\.example\.id IN A 192\.0\.2\.10/)).toBeInTheDocument();
  });
});

const inspectionFixture: InspectorInspection = {
  domain: "ads.example.id", verdict: "blocked",
  results: [{ domain: "ads.example.id", type: "A", rcode: "NOERROR", rcode_num: 0, answers: [{ name: "ads.example.id", type: "A", ttl: "300", value: "127.0.0.1" }], elapsed_ms: 7, verdict: "blocked" }],
  explanation: ["CDB Komdigi cocok: ads.example.id.", "Jawaban sinkhole terdeteksi."],
  context: { whitelist_matched: false, blacklist_matched: true, blacklist_entry: "ads.example.id", cdb_available: true, cdb_hit: true, cdb_match: "ads.example.id", local_data_matched: false, local_data_names: [], forwarder_matched: false, forwarder_upstreams: [], sinkhole_ips: ["127.0.0.1"], recursion: "configured resolver" },
};

describe("Inspector", () => {
  it("renders verdict, answers, explanation and context", () => {
    render(<InspectorVerdict inspection={inspectionFixture} />);
    expect(screen.getAllByText("Diblokir")).toHaveLength(2);
    expect(screen.getAllByText("127.0.0.1").length).toBeGreaterThan(0);
    expect(screen.getByText("CDB Komdigi cocok: ads.example.id.")).toBeInTheDocument();
    expect(screen.getAllByText(/Cocok · ads.example.id/)).toHaveLength(2);
    expect(screen.getByText(/127\.0\.0\.1:53/)).toBeInTheDocument();
  });

  it("sends selected types and supports test all types and favorites", async () => {
    const favorites = { favorites: [{ id: 4, domain: "ads.example.id", rrtype: "A", sort: 0 }] };
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === "/api/session") return Promise.resolve(response({ user: { id: 1, username: "admin", role: "superuser", totp_enabled: false }, csrf_token: "test" }));
      if (path === "/api/inspector/favorites" && init?.method === "POST") return Promise.resolve(response({ favorites: [...favorites.favorites, { id: 5, domain: "ads.example.id", rrtype: "ANY", sort: 1 }], favorite: { id: 5, domain: "ads.example.id", rrtype: "ANY", sort: 1 } }));
      if (path === "/api/inspector/favorites") return Promise.resolve(response(favorites));
      if (path === "/api/inspector") return Promise.resolve(response(inspectionFixture));
      return Promise.resolve(response({}));
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithClient(<AuthProvider><InspectorPage /></AuthProvider>);
    await screen.findByText("Record type A");
    fireEvent.change(screen.getByLabelText("Domain"), { target: { value: "ads.example.id" } });
    fireEvent.click(screen.getByRole("button", { name: "Uji semua tipe" }));
    fireEvent.click(screen.getByRole("button", { name: "Periksa DNS" }));
    await screen.findByText("Hasil ads.example.id");
    const inspectCall = fetchMock.mock.calls.find((call) => call[0] === "/api/inspector");
    expect(JSON.parse(inspectCall?.[1]?.body as string)).toEqual({ domain: "ads.example.id", types: ["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "SRV", "ANY"] });
    fireEvent.click(screen.getByRole("button", { name: "Simpan favorit" }));
    await waitFor(() => expect(fetchMock.mock.calls.some((call) => call[0] === "/api/inspector/favorites" && call[1]?.method === "POST")).toBe(true));
    const favoriteCall = fetchMock.mock.calls.find((call) => call[0] === "/api/inspector/favorites" && call[1]?.method === "POST");
    expect(JSON.parse(favoriteCall?.[1]?.body as string)).toEqual({ domain: "ads.example.id", rrtype: "ANY" });
  });
});

describe("ZoneTable", () => {
  it("shows five zones per page and removes the clicked one", () => {
    const remove = vi.fn();
    render(<ZoneTable label="Zona runtime otomatis" detailHeader="Jenis" disabled={false} zones={[1, 2, 3, 4, 5, 6].map((n) => ({ key: String(n), name: `z${n}.example`, detail: "otomatis", removeLabel: `Hapus runtime z${n}.example`, onRemove: () => remove(n) }))} />);
    expect(screen.getAllByRole("button", { name: /^Hapus runtime/ })).toHaveLength(5);
    fireEvent.click(screen.getByRole("button", { name: "Berikutnya" }));
    expect(screen.getByText("6–6 dari 6 zona")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Hapus runtime z6.example" }));
    expect(remove).toHaveBeenCalledWith(6);
  });
});

describe("Options TProxy switch", () => {
  it("sends a draft-revision options mutation when clicked despite adjacent status text", async () => {
    const calls: { path: string; init?: RequestInit }[] = [];
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input); calls.push({ path, init });
      if (path === "/api/session") return Promise.resolve(response({ user: { id: 1, username: "admin", role: "superuser", totp_enabled: false }, csrf_token: "csrf" }));
      if (path === "/api/options") return Promise.resolve(response({ options: { dnssec: "no", safesearch: "no", do_ip6: "yes", refuse_any: "no", query_streaming_enabled: "no", extended_statistics: "no", snmp_enabled: "no", tproxy_enabled: "no" }, draft_revision: 7, snmp_community_set: false, engine: { supported: true, version: "1", details: [], bloomfilter: true }, safesearch_supported: true, bloomfilter_supported: true, bloomfilter: {} }));
      if (path === "/api/bloomfilter/zones") return Promise.resolve(response({ zones: [], draft_revision: 7 }));
      if (path === "/api/bloomfilter/runtime") return Promise.resolve(response({ zones: [], available: true }));
      if (path === "/api/tproxy/status") return Promise.resolve(response({ draft_enabled: false, applied_enabled: false, drift: false, ok: true, available: true }));
      if (path === "/api/options" && init?.method === "PUT") return Promise.resolve(response({ options: { tproxy_enabled: "yes" }, draft_revision: 8, snmp_community_set: false, engine: { supported: true, version: "1", details: [], bloomfilter: true }, safesearch_supported: true, bloomfilter_supported: true, bloomfilter: {} }));
      return Promise.resolve(response({}));
    });
    renderWithClient(<AuthProvider><OptionsPage /></AuthProvider>);
    const toggle = await screen.findByRole("switch", { name: "Aktifkan TProxy" });
    fireEvent.click(toggle);
    await waitFor(() => expect(calls.some(call => call.path === "/api/options" && call.init?.method === "PUT")).toBe(true));
    const mutation = calls.find(call => call.path === "/api/options" && call.init?.method === "PUT");
    expect(mutation?.init?.headers).toMatchObject({ "X-Draft-Revision": "7" });
    expect(JSON.parse(String(mutation?.init?.body))).toEqual({ options: { tproxy_enabled: true } });
  });
});

describe("Navigation", () => {
  it("enables M4 DNS pages and Opsi", () => {
    const entries = navGroups.flatMap((group) => group.items);
    for (const [label, path] of [["Clients", "/clients"], ["Forwarder", "/forwarder"], ["Resolver", "/resolver"], ["Hosts", "/hosts"], ["Inspector", "/inspector"]]) {
      expect(entries.find((entry) => entry.label === label)).toMatchObject({ to: path });
      expect(entries.find((entry) => entry.label === label)?.disabled).not.toBe(true);
    }
    expect(entries.find((entry) => entry.label === "Opsi")).toMatchObject({ to: "/options", disabled: false });
  });
});
