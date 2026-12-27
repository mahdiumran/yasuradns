import { useState, type FormEvent } from "react";
import { AlertTriangle } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { Spinner } from "../ui/spinner";
import { useChangePort, usePorts } from "../../lib/queries";
import type { PortsResponse } from "../../lib/types";

function PortForm({ kind, title, current, managed, phrase, warnings, disabled }: {
  kind: "web" | "ssh";
  title: string;
  current: number;
  managed: boolean;
  phrase: string;
  warnings: string[];
  disabled: boolean;
}) {
  const change = useChangePort(kind);
  const [port, setPort] = useState("");
  const [confirm, setConfirm] = useState("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const res = await change.mutateAsync({ port: Number(port), confirm });
      setPort("");
      setConfirm("");
      toast.success(`Port ${title} diubah ke ${res.new_port}`);
      if (res.old_still_open) toast.message(`Port lama ${res.old_port} masih terbuka (didefinisikan di sshd_config utama).`);
      if (res.url) window.setTimeout(() => window.location.assign(res.url as string), 1500);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Perubahan port gagal");
    }
  };
  const id = `port-${kind}`;
  return (
    <Card>
      <CardHeader
        title={`Port ${title}`}
        description={kind === "web" ? "Panel HTTPS yang dilayani nginx." : "Akses SSH ke server."}
        action={<Badge tone={kind === "ssh" && !managed ? "neutral" : "info"}>{kind === "ssh" && !managed ? "bawaan sshd_config" : "dikelola yasuradns"}</Badge>}
      />
      <CardBody>
        <form onSubmit={(e) => void submit(e)} className="form-stack" aria-label={`Ubah port ${title}`}>
          <div className="sec-port-current">
            <span className="kv-label">Port saat ini</span>
            <strong>{current || "-"}</strong>
          </div>
          {warnings.length > 0 ? (
            <div className="alert alert-warning">
              <AlertTriangle size={16} aria-hidden="true" />
              <ul className="sec-warn-list">{warnings.map((w) => <li key={w}>{w}</li>)}</ul>
            </div>
          ) : null}
          <div className="sec-field-grid sec-field-grid-2">
            <div className="form-field"><Label htmlFor={`${id}-new`}>Port baru</Label><Input id={`${id}-new`} mono type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} disabled={disabled} required /></div>
            <div className="form-field"><Label htmlFor={`${id}-confirm`}>Ketik {phrase} untuk konfirmasi</Label><Input id={`${id}-confirm`} mono value={confirm} onChange={(e) => setConfirm(e.target.value)} disabled={disabled} autoComplete="off" placeholder={phrase} /></div>
          </div>
          <div className="form-actions">
            <Button type="submit" variant="danger" disabled={disabled || change.isPending || port.trim() === "" || confirm !== phrase}>Ubah port {title}</Button>
          </div>
        </form>
      </CardBody>
    </Card>
  );
}

export function PortSettings() {
  const q = usePorts();
  const head = (
    <div className="sec-section-head">
      <h2 id="port-title">Port layanan</h2>
      <p>
        Port yang sedang listening:{" "}
        {q.data?.listeners.length ? q.data.listeners.map((l) => <code key={l} className="sec-port-chip">{l}</code>) : "-"}
      </p>
    </div>
  );
  if (q.isPending) return <section className="sec-section" aria-labelledby="port-title">{head}<div role="status"><Spinner label="Memuat port..." /></div></section>;
  if (q.isError) return <section className="sec-section" aria-labelledby="port-title">{head}<div className="alert alert-critical" role="alert">Status port tidak dapat dimuat.</div></section>;
  const d: PortsResponse = q.data;
  return (
    <section className="sec-section" aria-labelledby="port-title">
      {head}
      {!d.available ? <div className="alert alert-info" role="status">Pengubahan port tidak tersedia{d.reason ? `: ${d.reason}` : ""}.</div> : null}
      <div className="sec-grid">
        <PortForm kind="web" title="Web" current={d.web} managed={d.web_managed} phrase={d.confirm_phrase} warnings={d.warnings.web} disabled={!d.available || !d.web_managed} />
        <PortForm kind="ssh" title="SSH" current={d.ssh} managed={d.ssh_managed} phrase={d.confirm_phrase} warnings={d.warnings.ssh} disabled={!d.available} />
      </div>
    </section>
  );
}
