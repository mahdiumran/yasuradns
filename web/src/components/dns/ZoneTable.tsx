import { Trash2 } from "lucide-react";
import { Pagination, usePagination } from "../ui/pagination";
import { Table } from "../ui/table";

export interface ZoneRow { key: string; name: string; detail: string; removeLabel: string; onRemove: () => void }

export function ZoneTable({ label, detailHeader, zones, disabled }: { label: string; detailHeader: string; zones: ZoneRow[]; disabled: boolean }) {
  const paged = usePagination(zones);
  return (
    <div>
      <Table aria-label={label}>
        <thead><tr><th>Zona</th><th>{detailHeader}</th><th style={{ width: 80 }}>Aksi</th></tr></thead>
        <tbody>
          {paged.rows.map((z) => (
            <tr key={z.key}>
              <td><div className="protection-domain-cell"><code className="protection-value">{z.name}</code></div></td>
              <td>{z.detail}</td>
              <td><button className="icon-btn danger" type="button" title="Hapus" aria-label={z.removeLabel} disabled={disabled} onClick={z.onRemove}><Trash2 size={15} aria-hidden="true" /></button></td>
            </tr>
          ))}
        </tbody>
      </Table>
      <Pagination label={label} unit="zona" {...paged} />
    </div>
  );
}
