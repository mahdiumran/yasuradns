import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { draftSavedMessage } from "../lib/queries";
import { Button } from "../components/ui/button";
import { Spinner } from "../components/ui/spinner";
import { SmartDNSCard } from "../components/dns/SmartDNSCard";
import type { OptionsResponse } from "../components/dns/optionsTypes";
import { getOptionError } from "../components/dns/optionsUtils";

export function SmartDNSPage() {
  const qc = useQueryClient();
  const { user } = useAuth();
  const [data, setData] = useState<OptionsResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    setError("");
    try { setData(await api<OptionsResponse>("/api/options")); } catch (e) { setError(getOptionError(e)); }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const save = async (patch: Record<string, string>) => {
    if (!data) return;
    setBusy(true); setError("");
    try {
      setData(await api<OptionsResponse>("/api/options", { method: "PUT", draftRevision: data.draft_revision, body: JSON.stringify({ options: patch }) }));
      toast.success(await draftSavedMessage(qc, "SmartDNS"));
    } catch (e) { setError(getOptionError(e)); } finally { setBusy(false); }
  };

  return (
    <div className="page-stack options-page">
      <div className="page-header">
        <div><p className="eyebrow">Jaringan</p><h1>SmartDNS</h1><p className="page-description">Pilih IP tercepat untuk domain tertentu atau semua domain. Perubahan disimpan ke draft, lalu diterapkan di Maintenance.</p></div>
        <Button size="sm" onClick={() => void load()}><RefreshCw size={14} aria-hidden="true" /> Muat ulang</Button>
      </div>
      {error && <div className="alert alert-critical" role="alert">{error}</div>}
      {data ? <SmartDNSCard options={data.options} running={Boolean(data.smartdns_running)} disabled={user?.role === "viewer" || busy} onSave={save} /> : !error && <Spinner label="Memuat SmartDNS..." />}
    </div>
  );
}
