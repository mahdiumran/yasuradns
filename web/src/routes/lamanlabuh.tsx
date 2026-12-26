import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "@tanstack/react-router";
import { History, Info, Plus, RefreshCw, Save, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api";
import {
  queryKeys,
  useLamanlabuh,
  useSaveLamanlabuh,
} from "../lib/queries";
import { isIPAddress, type LamanlabuhResponse } from "../lib/types";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Switch } from "../components/ui/switch";
import { Table } from "../components/ui/table";

interface DraftRow {
  key: string;
  ip: string;
  enabled: boolean;
}

let rowSeq = 0;
function nextKey(): string {
  rowSeq += 1;
  return `laman-${Date.now()}-${rowSeq}`;
}

function familyLabel(ip: string): string {
  const v = isIPAddress(ip);
  return v === 4 ? "IPv4" : v === 6 ? "IPv6" : "—";
}

export function LamanlabuhPage() {
  const qc = useQueryClient();
  const query = useLamanlabuh();
  const save = useSaveLamanlabuh();
  const [rows, setRows] = useState<DraftRow[]>([]);
  const [rev, setRev] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [stale, setStale] = useState(false);
  const [error, setError] = useState("");
  const [maxError, setMaxError] = useState("");
  const hydrated = useRef(false);

  const applyData = useCallback((data: LamanlabuhResponse) => {
    setRows(data.ips.map((x) => ({ key: nextKey(), ip: x.ip, enabled: x.enabled })));
    setRev(data.draft_revision);
    setDirty(false);
    setStale(false);
    setError("");
    setLoaded(true);
    hydrated.current = true;
  }, []);

  useEffect(() => {
    if (!loaded && query.data) applyData(query.data);
  }, [loaded, query.data, applyData]);

  const validation = useMemo(() => {
    const errors = new Map<string, string>();
    const seen = new Map<string, number>();
    const counts = { v4: 0, v6: 0 };
    for (const row of rows) {
      const value = row.ip.trim();
      const fam = isIPAddress(value);
      if (!value) {
        errors.set(row.key, "Alamat IP wajib diisi");
        continue;
      }
      if (fam === 0) {
        errors.set(row.key, "Alamat IP tidak valid");
        continue;
      }
      const norm = value.toLowerCase();
      if (seen.has(norm)) {
        errors.set(row.key, "Alamat IP duplikat");
      } else {
        seen.set(norm, 1);
      }
      if (row.enabled) {
        if (fam === 4) counts.v4 += 1;
        else counts.v6 += 1;
      }
    }
    let maxErr = "";
    if (counts.v4 > 6) maxErr = `Maksimal 6 IP aktif untuk IPv4 (saat ini ${counts.v4}).`;
    else if (counts.v6 > 6) maxErr = `Maksimal 6 IP aktif untuk IPv6 (saat ini ${counts.v6}).`;
    return { errors, invalid: errors.size > 0 || maxErr !== "", maxErr };
  }, [rows]);

  useEffect(() => {
    setMaxError(validation.maxErr);
  }, [validation.maxErr]);

  const markDirty = () => {
    setDirty(true);
    setStale(false);
    setError("");
  };

  const addRow = () => {
    setRows((prev) => [...prev, { key: nextKey(), ip: "", enabled: true }]);
    markDirty();
  };

  const updateRow = (key: string, patch: Partial<DraftRow>) => {
    setRows((prev) => prev.map((r) => (r.key === key ? { ...r, ...patch } : r)));
    markDirty();
  };

  const removeRow = (key: string) => {
    setRows((prev) => prev.filter((r) => r.key !== key));
    markDirty();
  };

  const reloadFresh = async () => {
    setError("");
    try {
      const fresh = await api<LamanlabuhResponse>("/api/lamanlabuh");
      qc.setQueryData(queryKeys.lamanlabuh, fresh);
      applyData(fresh);
      toast.info("Data terbaru dimuat");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat ulang data");
    }
  };

  const handleSave = async () => {
    if (validation.invalid) return;
    setError("");
    setStale(false);
    try {
      const payload = rows.map((r) => ({ ip: r.ip.trim(), enabled: r.enabled }));
      const res = await save.mutateAsync({ draftRevision: rev, ips: payload });
      applyData(res);
      toast.success("Perubahan disimpan ke draft");
    } catch (err) {
      if (err instanceof ApiError && err.code === "stale_draft") {
        setStale(true);
        setError("data berubah, muat ulang");
      } else if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Gagal menyimpan Lamanlabuh");
      }
    }
  };

  if (query.isLoading || !loaded) {
    return (
      <div className="page-stack">
        <div className="page-header">
          <div>
            <p className="eyebrow">Jaringan</p>
            <h1>Lamanlabuh</h1>
          </div>
        </div>
        {query.isError ? (
          <div className="alert alert-critical">Gagal memuat Lamanlabuh: {(query.error as Error).message}</div>
        ) : (
          <Spinner label="Memuat Lamanlabuh..." />
        )}
      </div>
    );
  }

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Jaringan</p>
          <h1>Lamanlabuh</h1>
          <p className="page-description">
            Kelola alamat IP sinkhole untuk domain <code>blacklist.</code>. Perubahan disimpan sebagai draft
            terlebih dahulu.
          </p>
        </div>
        <div className="page-header-actions">
          <Link to="/config/history" className="btn">
            <History size={16} aria-hidden="true" /> Riwayat konfigurasi
          </Link>
          <Button onClick={addRow}>
            <Plus size={16} aria-hidden="true" /> Tambah IP
          </Button>
          <Button
            variant="primary"
            onClick={() => void handleSave()}
            disabled={!dirty || validation.invalid || save.isPending}
            loading={save.isPending}
          >
            <Save size={16} aria-hidden="true" /> Simpan
          </Button>
        </div>
      </div>

      {stale && (
        <div className="alert alert-warning" role="alert">
          <RefreshCw size={18} aria-hidden="true" />
          <div className="alert-content-row">
            <div>
              <strong>data berubah, muat ulang</strong>
              <p>Draft telah diubah di sesi atau tab lain. Muat data terbaru sebelum menyimpan lagi.</p>
            </div>
            <Button size="sm" onClick={() => void reloadFresh()}>
              Muat ulang
            </Button>
          </div>
        </div>
      )}

      {error && !stale && <div className="alert alert-critical">{error}</div>}
      {maxError && <div className="alert alert-warning">{maxError}</div>}

      <Card>
        <CardHeader
          title="Daftar IP Lamanlabuh"
          description={`Draft revisi ${rev} · ${rows.length} alamat terdaftar`}
        />
        <CardBody className="card-body-flush">
          {rows.length === 0 ? (
            <div className="empty-state">
              <p>Belum ada alamat IP Lamanlabuh.</p>
              <span className="hint">Gunakan tombol Tambah IP untuk menambahkan alamat pertama.</span>
            </div>
          ) : (
            <Table>
              <thead>
                <tr>
                  <th style={{ width: 88 }}>Aktif</th>
                  <th>Alamat IP</th>
                  <th style={{ width: 110 }}>Family</th>
                  <th style={{ width: 70 }}>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const rowError = validation.errors.get(row.key);
                  const fam = familyLabel(row.ip);
                  const inputId = `laman-ip-${row.key}`;
                  return (
                    <tr key={row.key}>
                      <td>
                        <Switch
                          checked={row.enabled}
                          onChange={(enabled) => updateRow(row.key, { enabled })}
                          label={`Aktifkan ${row.ip || "IP baru"}`}
                        />
                      </td>
                      <td>
                        <label htmlFor={inputId} className="sr-only">
                          Alamat IP
                        </label>
                        <Input
                          id={inputId}
                          aria-label="Alamat IP"
                          mono
                          value={row.ip}
                          placeholder="mis. 10.10.10.10"
                          invalid={Boolean(rowError)}
                          onChange={(e) => updateRow(row.key, { ip: e.target.value })}
                        />
                        {rowError && <div className="field-error">{rowError}</div>}
                      </td>
                      <td>
                        <span className={`badge ${fam === "IPv6" ? "badge-info" : "badge-neutral"}`}>{fam}</span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="icon-btn danger"
                          onClick={() => removeRow(row.key)}
                          aria-label={`Hapus ${row.ip || "IP"}`}
                        >
                          <Trash2 size={16} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
          )}
        </CardBody>
      </Card>

      <div className="note-row">
        <Info size={16} aria-hidden="true" />
        <p>
          Maksimal 6 IP aktif untuk setiap family (IPv4 dan IPv6). Menyimpan hanya memperbarui draft; DNS baru
          berubah setelah perubahan diterapkan melalui tray atau dialog penerapan.
        </p>
      </div>
    </div>
  );
}
