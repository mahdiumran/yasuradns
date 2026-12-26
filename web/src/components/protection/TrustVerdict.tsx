import { Badge } from "../ui/badge";
import type { TrustLookupResult } from "../../lib/types";

export const TRUST_PRECEDENCE = [
  { key: "whitelist", label: "Whitelist" },
  { key: "local", label: "Blacklist lokal" },
  { key: "cdb", label: "CDB Komdigi" },
  { key: "allowed", label: "Diizinkan" },
] as const;

function matched(result: TrustLookupResult, key: (typeof TRUST_PRECEDENCE)[number]["key"]): boolean {
  if (key === "whitelist") return result.whitelisted ?? result.whitelist?.matched ?? false;
  if (key === "local") return result.blacklisted_local ?? result.local?.matched ?? false;
  if (key === "cdb") return result.blacklisted_cdb ?? result.cdb?.hit ?? false;
  return result.verdict === "allowed";
}

function verdictLabel(verdict: string): string {
  switch (verdict) {
    case "whitelisted": return "Diizinkan oleh whitelist";
    case "blacklisted_local": return "Diblokir blacklist lokal";
    case "blacklisted_cdb": return "Diblokir CDB Komdigi";
    case "allowed": return "Diizinkan";
    default: return verdict || "Tidak diketahui";
  }
}

export function TrustVerdict({ result }: { result: TrustLookupResult }) {
  const tone = result.verdict === "allowed" || result.verdict === "whitelisted" ? "success" : "critical";
  return (
    <section className="trust-verdict" aria-label={`Hasil lookup ${result.domain}`} data-testid="trust-verdict">
      <div className="trust-verdict-top">
        <div>
          <p className="eyebrow">Verdict domain</p>
          <h2 className="trust-domain mono">{result.domain}</h2>
        </div>
        <Badge tone={tone}>{verdictLabel(result.verdict)}</Badge>
      </div>
      <ol className="trust-chain" aria-label="Rantai precedence">
        {TRUST_PRECEDENCE.map((step, index) => {
          const hit = matched(result, step.key);
          return (
            <li className={hit ? "trust-chain-hit" : ""} key={step.key} data-testid="verdict-step">
              <span className="trust-chain-index">{index + 1}</span>
              <span className="trust-chain-label">{step.label}</span>
              <span className="trust-chain-state">{hit ? "Cocok / verdict" : "Tidak cocok"}</span>
            </li>
          );
        })}
      </ol>
      <div className="trust-detail-grid">
        <div><span className="kv-label">Whitelist cocok</span><code>{result.whitelist?.entry || "—"}</code></div>
        <div><span className="kv-label">Blacklist lokal cocok</span><code>{result.local?.entry || "—"}</code></div>
        <div><span className="kv-label">CDB cocok</span><code>{result.cdb?.match || result.cdb_hit || "—"}</code></div>
      </div>
      {!result.cdb?.available && result.cdb?.error && <div className="alert alert-warning">CDB tidak tersedia: {result.cdb.error}</div>}
      {result.chain?.length > 0 && (
        <details className="trust-explanation">
          <summary>Rincian pemeriksaan</summary>
          <ol>{result.chain.map((line, index) => <li key={`${index}-${line}`}>{line}</li>)}</ol>
        </details>
      )}
    </section>
  );
}
