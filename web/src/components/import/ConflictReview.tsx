import type { ImportSummary } from "../../lib/types";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Table } from "../ui/table";

export function ConflictReview({ summary }: { summary: ImportSummary }) {
  const conflicts = summary.conflicts ?? [];
  const users = summary.users ?? [];
  const remarks = [...(summary.warnings ?? []), ...(summary.notes ?? [])];
  return (
    <>
      <Card data-testid="import-conflicts">
        <CardHeader
          title="Konflik"
          description="Hanya untuk ditinjau: importer menyelesaikannya otomatis sesuai keterangan. Bila hasilnya tidak sesuai, ubah di halaman terkait setelah draft dibuat."
        />
        <CardBody>
          {conflicts.length === 0 ? (
            <div className="empty-state compact">Tidak ada konflik.</div>
          ) : (
            <Table aria-label="Daftar konflik">
              <thead>
                <tr><th>Jenis</th><th>Nilai</th><th>Penjelasan</th></tr>
              </thead>
              <tbody>
                {conflicts.map((c, i) => (
                  <tr key={i}><td>{c.kind}</td><td><code>{c.value}</code></td><td>{c.reason}</td></tr>
                ))}
              </tbody>
            </Table>
          )}
        </CardBody>
      </Card>
      <Card data-testid="import-roles">
        <CardHeader
          title="Pemetaan peran"
          description="Akun lama diimpor nonaktif tanpa kata sandi: reset kata sandi lalu aktifkan. Akun yang sudah ada dipertahankan."
        />
        <CardBody>
          {users.length === 0 ? (
            <div className="empty-state compact">Tidak ada pengguna untuk diimpor.</div>
          ) : (
            <Table aria-label="Pemetaan peran">
              <thead>
                <tr><th>Pengguna</th><th>Peran baru</th><th>Sumber</th></tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.username}><td>{u.username}</td><td>{u.role}</td><td>{u.source}</td></tr>
                ))}
              </tbody>
            </Table>
          )}
        </CardBody>
      </Card>
      {remarks.length > 0 && (
        <div className="alert alert-warning" data-testid="import-warnings">
          <div>
            <strong>Peringatan dan catatan</strong>
            {remarks.map((r, i) => <p key={i}>{r}</p>)}
          </div>
        </div>
      )}
    </>
  );
}
