import { isIPAddress } from "../../lib/types";

function ipv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  return (BigInt(parts[0]) << 24n) | (BigInt(parts[1]) << 16n) | (BigInt(parts[2]) << 8n) | BigInt(parts[3]);
}

function ipv6ToBigInt(ip: string): bigint | null {
  let addr = ip.toLowerCase();
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = ipv4ToBigInt(tail);
    if (v4 === null) return null;
    const hi = ((v4 >> 16n) & 0xffffn).toString(16);
    const lo = (v4 & 0xffffn).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const groups =
    halves.length === 2
      ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
      : left;
  if (groups.length !== 8) return null;
  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group || "0")) return null;
    result = (result << 16n) | BigInt(parseInt(group || "0", 16));
  }
  return result;
}

export function ipToBigInt(raw: string): { family: 4 | 6; value: bigint } | null {
  const ip = raw.trim();
  const family = isIPAddress(ip);
  if (family === 4) {
    const value = ipv4ToBigInt(ip);
    return value === null ? null : { family: 4, value };
  }
  if (family === 6) {
    const value = ipv6ToBigInt(ip);
    return value === null ? null : { family: 6, value };
  }
  return null;
}

export interface ParsedCIDR {
  family: 4 | 6;
  prefixLength: number;
  bits: number;
  network: bigint;
  key: string;
}

export function parseCIDR(raw: string): ParsedCIDR | null {
  const value = raw.trim();
  const slash = value.indexOf("/");
  if (slash <= 0 || slash !== value.lastIndexOf("/")) return null;
  const ipPart = value.slice(0, slash);
  const prefixPart = value.slice(slash + 1);
  if (!/^\d+$/.test(prefixPart)) return null;
  const parsedIP = ipToBigInt(ipPart);
  if (!parsedIP) return null;
  const bits = parsedIP.family === 4 ? 32 : 128;
  const prefixLength = Number(prefixPart);
  if (prefixLength < 0 || prefixLength > bits) return null;
  const hostBits = BigInt(bits - prefixLength);
  const all = (1n << BigInt(bits)) - 1n;
  const mask = prefixLength === 0 ? 0n : all ^ ((1n << hostBits) - 1n);
  const network = parsedIP.value & mask;
  return {
    family: parsedIP.family,
    prefixLength,
    bits,
    network,
    key: `${parsedIP.family}:${prefixLength}:${network.toString(16)}`,
  };
}

export function cidrOverlaps(a: ParsedCIDR, b: ParsedCIDR): boolean {
  if (a.family !== b.family) return false;
  const minPrefix = Math.min(a.prefixLength, b.prefixLength);
  const shift = BigInt(a.bits - minPrefix);
  return a.network >> shift === b.network >> shift;
}

export function cidrContainsIP(cidr: ParsedCIDR, rawIP: string): boolean {
  const ip = ipToBigInt(rawIP);
  if (!ip || ip.family !== cidr.family) return false;
  const shift = BigInt(cidr.bits - cidr.prefixLength);
  return cidr.network === ip.value >> shift << shift;
}

const LOOPBACK_V4 = parseCIDR("127.0.0.0/8") as ParsedCIDR;
const LOOPBACK_V6 = parseCIDR("::1/128") as ParsedCIDR;

export function isLoopbackCIDR(cidr: ParsedCIDR): boolean {
  return cidrOverlaps(cidr, LOOPBACK_V4) || cidrOverlaps(cidr, LOOPBACK_V6);
}

export function operatorCoverage(clients: { cidr: string }[], operatorIP: string): { loopback: boolean; covered: boolean } {
  const ip = ipToBigInt(operatorIP);
  if (!ip) return { loopback: false, covered: false };
  const isLoopback = ip.family === 4 ? (ip.value >> 24n) === 127n : ip.value === 1n;
  if (isLoopback) return { loopback: true, covered: true };
  for (const client of clients) {
    const parsed = parseCIDR(client.cidr);
    if (parsed && cidrContainsIP(parsed, operatorIP)) return { loopback: false, covered: true };
  }
  return { loopback: false, covered: false };
}

const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

export function isValidHostname(value: string): boolean {
  return value.length > 0 && value.length <= 253 && HOSTNAME_RE.test(value);
}

export function validPort(port: string): boolean {
  if (!/^\d+$/.test(port)) return false;
  const n = Number(port);
  return n >= 1 && n <= 65535;
}

export function normalizeZoneName(raw: string): string {
  const value = raw.trim().toLowerCase();
  if (value === ".") return ".";
  const stripped = value.replace(/\.$/, "");
  return stripped ? `${stripped}.` : "";
}

export function validateZoneName(raw: string): string {
  const value = raw.trim();
  if (!value) return "Nama zone wajib diisi";
  if (value === ".") return "";
  const stripped = value.toLowerCase().replace(/\.$/, "");
  if (!isValidHostname(stripped)) return "Nama zone tidak valid (contoh: example.com)";
  return "";
}

export type ParsedUpstream =
  | { ok: true; addr: string; tls: boolean; key: string }
  | { ok: false; error: string };

const UPSTREAM_HINT = "Gunakan ip, ip:port, atau tls://ip:port (contoh: 1.1.1.1:53)";

export function parseUpstream(raw: string): ParsedUpstream {
  const value = raw.trim();
  if (!value) return { ok: false, error: "Upstream wajib diisi" };

  if (/^tls:\/\//i.test(value)) {
    let rest = value.slice(6);
    let serverName = "";
    const hash = rest.indexOf("#");
    if (hash >= 0) {
      serverName = rest.slice(hash + 1);
      rest = rest.slice(0, hash);
      if (!isValidHostname(serverName)) return { ok: false, error: "Nama server TLS tidak valid" };
    }
    let host = rest;
    let port = "853";
    if (rest.startsWith("[")) {
      const end = rest.indexOf("]");
      if (end < 0) return { ok: false, error: "Format tls:// IPv6 tidak valid" };
      host = rest.slice(1, end);
      const tail = rest.slice(end + 1);
      if (tail) {
        if (!tail.startsWith(":")) return { ok: false, error: "Format port TLS tidak valid" };
        port = tail.slice(1);
      }
    } else {
      const firstColon = rest.indexOf(":");
      if (firstColon >= 0 && rest.indexOf(":", firstColon + 1) < 0) {
        host = rest.slice(0, firstColon);
        port = rest.slice(firstColon + 1);
      }
    }
    if (isIPAddress(host) === 0) return { ok: false, error: "Host DoT harus berupa alamat IP" };
    if (!validPort(port)) return { ok: false, error: "Port TLS tidak valid (1–65535)" };
    const addr = `${host}@${port}${serverName ? `#${serverName}` : ""}`;
    return { ok: true, addr, tls: true, key: addr };
  }

  for (const sep of ["#", "@"]) {
    if (value.includes(sep)) {
      const idx = value.lastIndexOf(sep);
      const host = value.slice(0, idx);
      const port = value.slice(idx + 1);
      if (isIPAddress(host) === 0) return { ok: false, error: `Alamat IP tidak valid. ${UPSTREAM_HINT}` };
      if (!validPort(port)) return { ok: false, error: "Port tidak valid (1–65535)" };
      const addr = `${host}@${port}`;
      return { ok: true, addr, tls: false, key: addr };
    }
  }

  const withPort = /^([0-9.]+|\[[^\]]+\]):(\d+)$/.exec(value);
  if (withPort) {
    const host = withPort[1].replace(/^\[|\]$/g, "");
    if (isIPAddress(host) === 0) return { ok: false, error: `Alamat IP tidak valid. ${UPSTREAM_HINT}` };
    if (!validPort(withPort[2])) return { ok: false, error: "Port tidak valid (1–65535)" };
    const addr = `${host}@${withPort[2]}`;
    return { ok: true, addr, tls: false, key: addr };
  }

  if (isIPAddress(value) === 0) return { ok: false, error: `Alamat upstream tidak valid. ${UPSTREAM_HINT}` };
  return { ok: true, addr: value, tls: false, key: value };
}

export type ParsedResolverAddr =
  | { ok: true; addr: string; key: string }
  | { ok: false; error: string };

export function parseResolverAddr(raw: string): ParsedResolverAddr {
  const value = raw.trim();
  if (!value) return { ok: false, error: "Alamat resolver wajib diisi" };
  if (/^tls:\/\//i.test(value)) {
    return { ok: false, error: "Resolver induk hanya mendukung ip atau ip:port" };
  }
  const parsed = parseUpstream(value);
  if (!parsed.ok) {
    return { ok: false, error: "Gunakan ip atau ip:port (contoh: 1.1.1.1:53)" };
  }
  const key = parsed.addr.includes("@") ? parsed.addr : `${parsed.addr}@53`;
  return { ok: true, addr: value, key };
}

export function previewForwarderZone(zone: { name: string; upstreams: string[] }): string[] {
  const name = normalizeZoneName(zone.name);
  if (!name) return [];
  const parsed = zone.upstreams.map(parseUpstream);
  if (parsed.length === 0 || parsed.some((p) => !p.ok)) return [];
  const ok = parsed.filter((p): p is Extract<ParsedUpstream, { ok: true }> => p.ok);
  const lines = ["forward-zone:", `    name: "${name}"`];
  if (ok.some((p) => p.tls)) lines.push("    forward-tls-upstream: yes");
  const addresses = Array.from(new Set(ok.map((p) => p.addr))).sort();
  for (const addr of addresses) lines.push(`    forward-addr: "${addr}"`);
  return lines;
}

export function previewForwarders(zones: { name: string; upstreams: string[] }[]): string {
  const items = [...zones].sort((a, b) => normalizeZoneName(a.name).localeCompare(normalizeZoneName(b.name)));
  const blocks = items.map(previewForwarderZone).filter((lines) => lines.length > 0);
  if (blocks.length === 0) return "# Belum ada forwarder zone.";
  return blocks.map((lines) => lines.join("\n")).join("\n");
}

export function previewResolvers(addrs: string[]): string {
  const parsed = addrs.map(parseResolverAddr).filter((p): p is Extract<ParsedResolverAddr, { ok: true }> => p.ok);
  const valid = parsed.map((p) => parseUpstream(p.addr)).filter((p): p is Extract<ParsedUpstream, { ok: true }> => p.ok);
  if (valid.length === 0) return "# Belum ada resolver induk.";
  const lines = ["forward-zone:", '    name: "."'];
  for (const item of valid) lines.push(`    forward-addr: "${item.addr}"`);
  return lines.join("\n");
}

export function normalizeHostName(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, "");
}

export function validateHostName(raw: string): string {
  const value = raw.trim();
  if (!value) return "Nama host wajib diisi";
  if (value.includes("://") || value.includes("/")) return "Nama host tidak boleh berupa URL";
  const name = normalizeHostName(value);
  if (!isValidHostname(name)) return "Nama host tidak valid";
  return "";
}

export function previewHosts(hosts: { ip: string; names: string[] }[]): string {
  const lines: string[] = [];
  for (const host of hosts) {
    const family = isIPAddress(host.ip);
    if (family === 0) continue;
    const rrtype = family === 4 ? "A" : "AAAA";
    const names = host.names
      .map(normalizeHostName)
      .filter((name) => isValidHostname(name))
      .sort();
    for (const name of names) {
      lines.push(`local-data: "${name} IN ${rrtype} ${host.ip.trim()}"`);
    }
  }
  return lines.length > 0 ? lines.join("\n") : "# Belum ada local-data.";
}
