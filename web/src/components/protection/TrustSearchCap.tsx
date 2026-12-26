import { Badge } from "../ui/badge";
import { formatNumber } from "./utils";

export function TrustSearchCap({ limit, truncated }: { limit: number; truncated: boolean }) {
  return (
    <div className="trust-search-cap" data-testid="trust-search-cap">
      <Badge tone={truncated ? "warning" : "neutral"}>{formatNumber(limit)} hasil maks.</Badge>
      <span>{truncated ? `Hasil mencapai batas ${formatNumber(limit)}; persempit kata kunci.` : `Pencarian dibatasi hingga ${formatNumber(limit)} hasil.`}</span>
    </div>
  );
}
