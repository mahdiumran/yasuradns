import type { ImportSummary } from "../../lib/types";
import { Badge } from "../ui/badge";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Table } from "../ui/table";

export const countLabels: Record<string, string> = {
  whitelist: "Whitelist",
  blacklist: "Blacklist",
  blocklist_sources: "Sumber blocklist",
  clients: "Klien",
  lamanlabuh: "IP Lamanlabuh",
  forwarder_zones: "Zona forwarder",
  parent_resolvers: "Resolver induk",
  hosts: "Hosts",
  favorites: "Favorit inspector",
  users: "Pengguna",
  bloomfilter_zones: "Zona bloomfilter",
};

const statuses: Record<string, { label: string; tone: "success" | "warning" | "critical" | "neutral" }> = {
  imported: { label: "Terbaca", tone: "success" },
  partial: { label: "Sebagian", tone: "warning" },
  skipped: { label: "Dilewati", tone: "neutral" },
  invalid: { label: "Tidak valid", tone: "critical" },
};

export function ScanReport({ summary }: { summary: ImportSummary }) {
  return (
    <Card data-testid="import-report">
      <CardHeader title="Ringkasan pemindaian" description="Panel lama hanya dibaca; tidak ada file yang diubah." />
      <CardBody>
        <p data-testid="import-counts">
          {Object.entries(countLabels)
            .map(([key, label]) => `${label}: ${summary.counts[key] ?? 0}`)
            .join(" · ")}
        </p>
        <Table aria-label="Laporan per file">
          <thead>
            <tr>
              <th>File</th>
              <th>Status</th>
              <th>Entri</th>
              <th>Keterangan</th>
            </tr>
          </thead>
          <tbody>
            {(summary.files ?? []).map((f) => {
              const status = statuses[f.status] ?? { label: f.status, tone: "neutral" as const };
              return (
                <tr key={`${f.path}:${f.kind}`}>
                  <td><code>{f.path}</code></td>
                  <td><Badge tone={status.tone}>{status.label}</Badge></td>
                  <td>{f.count}</td>
                  <td>
                    {f.message}
                    {f.skipped?.map((s, i) => (
                      <div key={i}>Baris {s.line}: {s.reason} {s.value}</div>
                    ))}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </Table>
      </CardBody>
    </Card>
  );
}
