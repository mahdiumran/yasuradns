import { Badge } from "../ui/badge";
import { formatDateTime } from "../../lib/types";
import type { ActivityItem } from "../../lib/monitor";

export const kindLabel: Record<string, string> = { event: "Event", audit: "Audit", job: "Job" };

function tone(it: ActivityItem): "success" | "warning" | "critical" | "info" | "neutral" {
  const s = `${it.severity ?? ""} ${it.status ?? ""}`;
  if (/error|critical|failed|gagal|rolled_back/i.test(s)) return "critical";
  if (/warn/i.test(s)) return "warning";
  if (/success|succeeded|ok/i.test(s)) return "success";
  return it.kind === "job" ? "info" : "neutral";
}

export function Timeline({ items, onOpenJob }: { items: ActivityItem[]; onOpenJob: (id: string) => void }) {
  return (
    <ul className="timeline" data-testid="timeline">
      {items.map((it) => (
        <li key={it.id} data-kind={it.kind}>
          <div className="timeline-head">
            <Badge tone="neutral">{kindLabel[it.kind] ?? it.kind}</Badge>
            <strong>{it.title}</strong>
            {it.status && <Badge tone={tone(it)}>{it.status}</Badge>}
          </div>
          {it.summary && <p className="hint">{it.summary}</p>}
          <span className="hint">
            {formatDateTime(it.ts)}
            {it.actor ? ` · ${it.actor}` : ""}
            {it.job_id && (
              <>
                {" · "}
                <button type="button" className="link-btn" onClick={() => onOpenJob(it.job_id!)}>Lihat log job</button>
              </>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}
