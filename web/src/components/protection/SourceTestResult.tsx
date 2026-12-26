import { Badge } from "../ui/badge";
import { formatBytes, formatDuration, formatNumber } from "./utils";
import type { SourceTestResult } from "../../lib/types";

export function SourceTestResultState({ result }: { result: SourceTestResult | null }) {
  if (!result) return <span className="hint">Belum diuji pada sesi ini.</span>;
  return (
    <section className={`source-test-result ${result.ok ? "source-test-ok" : "source-test-error"}`} aria-live="polite">
      <div className="source-test-result-heading">
        <Badge tone={result.ok ? "success" : "critical"}>{result.ok ? "Uji berhasil" : "Uji gagal"}</Badge>
        {result.ok && <span className="hint">HTTP {result.http_status ?? "—"}</span>}
      </div>
      {result.ok ? (
        <div className="source-test-metrics">
          <span><strong>{formatNumber(result.domains)}</strong> domain diterima</span>
          <span><strong>{formatBytes(result.bytes)}</strong> diunduh</span>
          <span><strong>{formatDuration(result.latency_ms)}</strong> latensi</span>
          <span><strong>{formatNumber(result.rejected_total)}</strong> ditolak</span>
        </div>
      ) : (
        <p className="source-test-error-text">{result.error || "Sumber tidak dapat divalidasi."}</p>
      )}
      {result.final_url && <p className="hint source-test-final-url">URL akhir: <code>{result.final_url}</code></p>}
      {result.rejected_total ? (
        <details className="source-rejected-details">
          <summary>Pratinjau baris yang ditolak ({formatNumber(result.rejected_total)})</summary>
          {result.rejected?.length ? (
            <ul>
              {result.rejected.slice(0, 100).map((item, index) => (
                <li key={`${item.line}-${index}`}><code>baris {item.line}: {item.value || "(kosong)"}</code> — {item.reason}</li>
              ))}
            </ul>
          ) : <p className="hint">Server tidak menyediakan pratinjau tambahan.</p>}
        </details>
      ) : null}
    </section>
  );
}

export function SourceStatusBadge({ status }: { status?: string }) {
  if (!status) return <Badge tone="neutral">Belum diperiksa</Badge>;
  const ok = status === "ok";
  return <Badge tone={ok ? "success" : "critical"}>{ok ? "OK" : status}</Badge>;
}
