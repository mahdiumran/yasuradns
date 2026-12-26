import { useState } from "react";
import { Input } from "../ui/input";
import { Table } from "../ui/table";
import type { RequestRow } from "../../lib/monitor";

export function filterRequests(rows: RequestRow[], q: string): RequestRow[] {
  const n = q.trim().toLowerCase();
  if (!n) return rows;
  return rows.filter((r) => [r.name, r.type, r.class, r.thread, r.detail ?? ""].some((v) => v.toLowerCase().includes(n)));
}

export function RequestTable({ rows }: { rows: RequestRow[] }) {
  const [q, setQ] = useState("");
  const shown = filterRequests(rows, q);
  return (
    <div className="stack-sm">
      <Input aria-label="Filter permintaan" placeholder="Filter domain, tipe, thread..." value={q} onChange={(e) => setQ(e.target.value)} />
      {shown.length === 0 ? (
        <div className="empty-state" data-testid="requests-empty">
          <strong>{rows.length === 0 ? "Tidak ada permintaan sedang diproses" : "Tidak ada yang cocok dengan filter"}</strong>
          <p>Daftar ini adalah snapshot permintaan yang sedang menunggu jawaban di Unbound; kosong berarti resolver idle atau cepat.</p>
        </div>
      ) : (
        <Table data-testid="requests-table">
          <thead>
            <tr><th>Domain</th><th>Tipe</th><th>Kelas</th><th>Berjalan</th><th>Thread</th></tr>
          </thead>
          <tbody>
            {shown.map((r, i) => (
              <tr key={`${r.thread}-${r.name}-${i}`}>
                <td className="mono">{r.name}</td>
                <td>{r.type}</td>
                <td>{r.class}</td>
                <td className="num">{r.seconds.toLocaleString("id-ID", { maximumFractionDigits: 3 })} s</td>
                <td>{r.thread}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </div>
  );
}
