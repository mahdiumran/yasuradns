import { normalizeZoneName } from "./utils";

// Same as SmartDNSAddr in internal/render/smartdns.go.
export const SMARTDNS_ADDR = "127.0.0.1:6053";

// Zones that Apply forwards to SmartDNS by itself; none while it is off or serves every domain.
export function smartDNSZones(options?: Record<string, string | undefined>): string[] {
  if (!isEnabled(options?.smartdns_enabled) || options?.smartdns_mode !== "domains") return [];
  return [...new Set((options.smartdns_domains ?? "").split(/[\s,]+/).map(normalizeZoneName).filter(Boolean))].sort();
}
export function isEnabled(value?: string): boolean { return value === "yes" || value === "true" || value === "1"; }
export function formatMemoryWarning(warning?: string, size?: string): string { return warning || `Perkiraan RAM: sekitar 2× ukuran bloomfilter${size ? ` (${size})` : ""}.`; }
export function getOptionError(error: unknown): string { return error instanceof Error ? error.message.replace(/^smartdns_\w+: /, "SmartDNS: ") : "Gagal menyimpan opsi"; }
