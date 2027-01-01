export function isEnabled(value?: string): boolean { return value === "yes" || value === "true" || value === "1"; }
export function formatMemoryWarning(warning?: string, size?: string): string { return warning || `Perkiraan RAM: sekitar 2× ukuran bloomfilter${size ? ` (${size})` : ""}.`; }
export function getOptionError(error: unknown): string { return error instanceof Error ? error.message.replace(/^smartdns_\w+: /, "SmartDNS: ") : "Gagal menyimpan opsi"; }
