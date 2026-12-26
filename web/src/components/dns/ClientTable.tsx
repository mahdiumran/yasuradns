import { LockKeyhole, Trash2 } from "lucide-react";
import type { Client } from "../../lib/types";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Input } from "../ui/input";
import { Table } from "../ui/table";

export interface ClientDraftRow {
  key: string;
  cidr: string;
  note: string;
}

export function ClientTable({
  title,
  clients,
  loopback = false,
  rows = [],
  errors = new Map(),
  readOnly = false,
  onChange,
  onRemove,
}: {
  title: string;
  clients?: Client[];
  loopback?: boolean;
  rows?: ClientDraftRow[];
  errors?: Map<string, string>;
  readOnly?: boolean;
  onChange?: (key: string, patch: Partial<ClientDraftRow>) => void;
  onRemove?: (key: string) => void;
}) {
  const isDraft = !loopback;
  const displayed = isDraft ? rows : (clients ?? []).map((client, index) => ({
    key: `loopback-${index}`,
    cidr: client.cidr,
    note: "Selalu diizinkan",
  }));
  return (
    <Card>
      <CardHeader title={title} description={loopback ? "Dikelola otomatis; tidak dapat dihapus." : `${rows.length} entri IPv${title.endsWith("6") ? "6" : "4"}`} />
      <CardBody className="card-body-flush">
        {displayed.length === 0 ? (
          <div className="empty-state compact"><p>Tidak ada CIDR untuk keluarga ini.</p><span className="hint">Tambahkan CIDR atau gunakan tempel massal.</span></div>
        ) : (
          <Table aria-label={title}>
            <thead><tr><th>CIDR</th><th>Catatan</th><th style={{ width: 100 }}>Status / aksi</th></tr></thead>
            <tbody>
              {displayed.map((row) => {
                const error = errors.get(row.key);
                return (
                  <tr key={row.key}>
                    <td className="client-cidr-cell">
                      {isDraft ? (
                        <>
                          <Input aria-label={`CIDR ${row.key}`} mono placeholder="10.20.0.0/16" value={row.cidr} invalid={Boolean(error)} disabled={readOnly} onChange={(e) => onChange?.(row.key, { cidr: e.target.value })} />
                          {error && <div className="field-error">{error}</div>}
                        </>
                      ) : <code>{row.cidr}</code>}
                    </td>
                    <td>{isDraft ? <Input aria-label={`Catatan ${row.key}`} value={row.note} placeholder="Opsional" disabled={readOnly} onChange={(e) => onChange?.(row.key, { note: e.target.value })} /> : row.note}</td>
                    <td>
                      {loopback ? <span className="badge badge-info"><LockKeyhole size={12} aria-hidden="true" /> Terkunci</span> : (
                        <Button type="button" variant="danger" size="sm" disabled={readOnly} aria-label={`Hapus ${row.cidr || "CIDR"}`} onClick={() => onRemove?.(row.key)}>
                          <Trash2 size={14} aria-hidden="true" /> Hapus
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </CardBody>
    </Card>
  );
}
