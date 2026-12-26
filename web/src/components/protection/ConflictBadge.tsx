import { TriangleAlert } from "lucide-react";
import { Badge } from "../ui/badge";

export function ConflictBadge({
  conflict,
  conflicts = [],
  context = "whitelist",
}: {
  conflict?: boolean;
  conflicts?: string[];
  context?: "whitelist" | "blacklist";
}) {
  if (!conflict) return null;
  const label = context === "whitelist" ? "Juga ada di blacklist" : "Bertabrakan dengan whitelist";
  const detail = conflicts.length > 0 ? `Konflik: ${conflicts.join(", ")}` : undefined;
  return (
    <span className="conflict-badge-wrap" title={detail} data-testid="conflict-badge">
      <Badge tone="warning" aria-label={detail ? `${label}. ${detail}` : label}>
        <TriangleAlert size={12} aria-hidden="true" /> {label}
      </Badge>
      {detail && <span className="conflict-detail">{detail}</span>}
    </span>
  );
}
