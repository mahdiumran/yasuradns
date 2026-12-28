import { useState } from "react";
import { Button } from "./button";

/** Slices a list into pages; the page is clamped because polled lists can shrink. */
export function usePagination<T>(items: T[], pageSize = 5) {
  const [wanted, setPage] = useState(1);
  const pages = Math.max(1, Math.ceil(items.length / pageSize));
  const page = Math.min(wanted, pages);
  const start = (page - 1) * pageSize;
  return { rows: items.slice(start, start + pageSize), page, pages, start, total: items.length, setPage };
}

export function Pagination({ label, unit = "IP", page, pages, start, rows, total, setPage }: ReturnType<typeof usePagination<unknown>> & { label: string; unit?: string }) {
  if (pages <= 1) return null;
  return (
    <nav className="pagination" aria-label={`Halaman ${label}`}>
      <span className="hint" aria-live="polite">{start + 1}–{start + rows.length} dari {total} {unit}</span>
      <div className="inline-actions">
        <Button size="sm" disabled={page === 1} onClick={() => setPage(page - 1)}>Sebelumnya</Button>
        <span className="hint">{page} / {pages}</span>
        <Button size="sm" disabled={page === pages} onClick={() => setPage(page + 1)}>Berikutnya</Button>
      </div>
    </nav>
  );
}
