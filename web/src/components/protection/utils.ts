import { ApiError } from "../../lib/api";
import type { BulkInvalidLine } from "../../lib/types";
import { formatDateTime as formatTimestamp } from "../../lib/types";

export function isStaleDraftError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 409 && err.code === "stale_draft";
}

export function isForbiddenError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 403;
}

export function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.message || fallback;
  if (err instanceof Error) return err.message || fallback;
  return fallback;
}

export function extractInvalidLines(err: unknown): BulkInvalidLine[] {
  if (!(err instanceof ApiError)) return [];
  const raw = err.extra.invalid;
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((item) => {
    if (!item || typeof item !== "object") return [];
    const rec = item as Record<string, unknown>;
    const line = typeof rec.line === "number" ? rec.line : Number(rec.line);
    const value = typeof rec.value === "string" ? rec.value : String(rec.value ?? "");
    const message =
      typeof rec.error === "string"
        ? rec.error
        : typeof rec.reason === "string"
          ? rec.reason
          : "nilai tidak valid";
    if (!Number.isFinite(line)) return [];
    return [{ line, value, error: message }];
  });
}

export function formatDateTime(value?: string): string {
  return formatTimestamp(value);
}

export function formatNumber(value: number | undefined): string {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  return value.toLocaleString("id-ID");
}

export function formatBytes(value: number | undefined): string {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toLocaleString("id-ID", { maximumFractionDigits: 1 })} KB`;
  return `${(value / 1024 / 1024).toLocaleString("id-ID", { maximumFractionDigits: 1 })} MB`;
}

export function formatDuration(ms: number | undefined): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toLocaleString("id-ID", { maximumFractionDigits: 2 })} s`;
}

function csvCell(value: string): string {
  if (/[",\r\n]/.test(value)) return `"${value.replace(/"/g, '""')}"`;
  return value;
}

export function downloadTextFile(filename: string, text: string, mime: string): void {
  if (typeof document === "undefined" || typeof URL.createObjectURL !== "function") return;
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

export function downloadCSV(filename: string, rows: string[][]): void {
  const csv = rows.map((row) => row.map(csvCell).join(",")).join("\r\n");
  downloadTextFile(filename, `${csv}\r\n`, "text/csv;charset=utf-8");
}

export function exportFilename(prefix: string): string {
  const stamp = new Date().toISOString().slice(0, 10);
  return `${prefix}-${stamp}.csv`;
}
