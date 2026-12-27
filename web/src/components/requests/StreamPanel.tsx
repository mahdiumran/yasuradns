import { useRef, useState } from "react";
import { Link } from "@tanstack/react-router";
import { Pause, Play } from "lucide-react";
import { Button } from "../ui/button";
import { Table } from "../ui/table";
import { useEventStream, type Degraded } from "../../lib/monitor";

export const MAX_STREAM_ROWS = 200;

interface QueryEvent {
  seq: number;
  ts?: string;
  client?: string;
  name?: string;
  type?: string;
  raw?: string;
}

/** Bounded newest-first list; exported for tests. */
export function pushBounded<T>(list: T[], item: T, max = MAX_STREAM_ROWS): T[] {
  const next = [item, ...list];
  return next.length > max ? next.slice(0, max) : next;
}

export function StreamingDisabled({ message }: { message?: string }) {
  return (
    <div className="empty-state" data-testid="streaming-disabled">
      <strong>Streaming query nonaktif</strong>
      <p>
        {message ? `${message} ` : ""}
        Streaming membaca log query Unbound secara langsung dan menambah <strong>satu penulisan disk per query</strong>{" "}
        (<code>/var/log/yasuradns-queries.log</code>). Pada resolver ramai ini dapat membebani I/O disk. Fitur ini opt-in:
        aktifkan <em>Log query DNS</em> di <Link to="/options">menu Opsi</Link>, terapkan, lalu restart Unbound.
      </p>
    </div>
  );
}

function Live() {
  const [rows, setRows] = useState<QueryEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [disabled, setDisabled] = useState<string | null>(null);
  const [degraded, setDegraded] = useState<Degraded | null>(null);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const { connected } = useEventStream("/api/requests/stream", (ev, data) => {
    if (ev === "status") {
      const s = data as { enabled: boolean; message?: string };
      setDisabled(s.enabled ? null : (s.message ?? ""));
    } else if (ev === "degraded") setDegraded(data as Degraded);
    else if (ev === "query") {
      setDegraded(null);
      if (!pausedRef.current) setRows((r) => pushBounded(r, data as QueryEvent));
    }
  });
  if (disabled !== null) return <StreamingDisabled message={disabled} />;
  return (
    <div className="stack-sm">
      <div className="toolbar">
        <Button type="button" size="sm" onClick={() => setPaused((p) => !p)}>
          {paused ? <Play size={14} aria-hidden="true" /> : <Pause size={14} aria-hidden="true" />} {paused ? "Lanjutkan" : "Jeda"}
        </Button>
        <Button type="button" size="sm" onClick={() => setRows([])}>Bersihkan</Button>
        <span className="hint">{connected ? "Tersambung" : "Menyambung..."} · maksimum {MAX_STREAM_ROWS} baris terbaru</span>
      </div>
      {degraded && (
        <div className="alert alert-warning" role="alert" data-testid="stream-degraded">
          <div><strong>Stream terbatas</strong><p>{degraded.message} <code>{degraded.reason}</code></p></div>
        </div>
      )}
      {rows.length === 0 ? (
        <span className="hint">Menunggu query berikutnya...</span>
      ) : (
        <Table data-testid="stream-table">
          <thead><tr><th>Waktu</th><th>Klien</th><th>Domain</th><th>Tipe</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.seq}>
                <td>{r.ts ? new Date(r.ts).toLocaleTimeString("id-ID") : "—"}</td>
                <td className="mono">{r.client ?? "—"}</td>
                <td className="mono">{r.name ?? r.raw ?? "—"}</td>
                <td>{r.type ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </div>
  );
}

export function StreamPanel({ enabled, message }: { enabled: boolean; message?: string }) {
  const [on, setOn] = useState(false);
  if (!enabled) return <StreamingDisabled message={message} />;
  if (!on)
    return (
      <div className="stack-sm">
        <p className="hint">Streaming aktif di konfigurasi. Menyalakan tampilan live membuka koneksi SSE selama halaman ini terbuka.</p>
        <div><Button type="button" variant="primary" onClick={() => setOn(true)}><Play size={14} aria-hidden="true" /> Mulai live</Button></div>
      </div>
    );
  return <Live />;
}
