import { useEffect, useState } from "react";
import { Activity } from "lucide-react";
import { api } from "../../lib/api";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Table } from "../ui/table";
import { getOptionError } from "./optionsUtils";

interface UpstreamStatus { server: string; status: "ok" | "error" | "unsupported"; latency_ms: number; error?: string; }

/** Checks the form servers, or the server lines of a full config, as typed; `auto` also checks once when the card opens. */
export function SmartDNSUpstreams({ source, auto, disabled }: { source: { servers: string } | { config: string }; auto: boolean; disabled: boolean }) {
  const [rows, setRows] = useState<UpstreamStatus[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const check = async () => {
    setBusy(true); setError("");
    try { setRows((await api<{ upstreams: UpstreamStatus[] }>("/api/smartdns/test", { method: "POST", body: JSON.stringify(source) })).upstreams); }
    catch (e) { setRows([]); setError(getOptionError(e)); }
    finally { setBusy(false); }
  };
  // Only on open: later edits are checked with the button.
  useEffect(() => { if (auto && !disabled) void check(); }, []);

  return (
    <div className="form-stack">
      <Button className="dns-form-actions" size="sm" disabled={disabled} loading={busy} onClick={() => void check()}><Activity size={14} aria-hidden="true" /> Cek upstream</Button>
      {error && <div className="field-error" role="alert">{error}</div>}
      {rows.length > 0 && <Table aria-label="Status upstream SmartDNS">
        <thead><tr><th>Server</th><th>Status</th><th>Latensi</th></tr></thead>
        <tbody>{rows.map((r, i) => <tr key={`${r.server}-${i}`}>
          <td className="mono">{r.server}</td>
          <td><Badge tone={r.status === "ok" ? "success" : r.status === "error" ? "critical" : "neutral"}>{r.status === "ok" ? "Tersedia" : r.status === "error" ? "Gagal" : "Tidak dicek"}</Badge>{r.error && <div className="hint">{r.error}</div>}</td>
          <td>{r.status === "ok" ? `${r.latency_ms} ms` : "—"}</td>
        </tr>)}</tbody>
      </Table>}
    </div>
  );
}
