import { useState, type FormEvent } from "react";
import { toast } from "sonner";
import { KeyRound, LogOut, MonitorSmartphone, ShieldCheck } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { queryKeys, useSessions } from "../lib/queries";
import { formatDateTime } from "../lib/types";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Label } from "../components/ui/label";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";
import { useNavigate } from "@tanstack/react-router";

const roleLabels: Record<string, string> = {
  superuser: "Superuser",
  noc: "NOC",
  viewer: "Viewer",
};

export function AccountPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const sessions = useSessions();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pwError, setPwError] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const [sessionError, setSessionError] = useState("");
  const [revoking, setRevoking] = useState<number | null>(null);

  const changePassword = async (e: FormEvent) => {
    e.preventDefault();
    setPwError("");
    if (next.length < 8) {
      setPwError("Kata sandi baru minimal 8 karakter");
      return;
    }
    if (next !== confirm) {
      setPwError("Konfirmasi kata sandi baru tidak cocok");
      return;
    }
    setPwBusy(true);
    try {
      await api("/api/account/password", {
        method: "POST",
        body: JSON.stringify({ current_password: current, new_password: next }),
      });
      setCurrent("");
      setNext("");
      setConfirm("");
      toast.success("Kata sandi diperbarui. Sesi lain telah dicabut.");
      void qc.invalidateQueries({ queryKey: queryKeys.sessions });
    } catch (err) {
      if (err instanceof ApiError) setPwError(err.message);
      else setPwError("Gagal mengubah kata sandi");
    } finally {
      setPwBusy(false);
    }
  };

  const revoke = async (id: number, isCurrent: boolean) => {
    setSessionError("");
    setRevoking(id);
    try {
      await api(`/api/sessions/${id}`, { method: "DELETE" });
      if (isCurrent) {
        await logout();
        void navigate({ to: "/login" });
        return;
      }
      toast.success("Sesi dicabut");
      void qc.invalidateQueries({ queryKey: queryKeys.sessions });
    } catch (err) {
      setSessionError(err instanceof Error ? err.message : "Gagal mencabut sesi");
    } finally {
      setRevoking(null);
    }
  };

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Sistem</p>
          <h1>Akun</h1>
          <p className="page-description">Kelola kata sandi dan sesi aktif untuk akun Anda.</p>
        </div>
        {user && (
          <div className="account-summary">
            <span className="avatar" aria-hidden="true">
              {user.username.slice(0, 2).toUpperCase()}
            </span>
            <div>
              <strong>{user.username}</strong>
              <span className="hint">{roleLabels[user.role] ?? user.role}</span>
            </div>
          </div>
        )}
      </div>

      <div className="account-grid">
        <Card>
          <CardHeader
            title="Ubah kata sandi"
            description="Kata sandi minimal 8 karakter. Sesi lain akan dicabut setelah perubahan."
            action={<KeyRound size={18} className="muted-icon" />}
          />
          <CardBody>
            <form className="form-stack" onSubmit={changePassword} noValidate>
              {pwError && (
                <div className="alert alert-critical" role="alert">
                  {pwError}
                </div>
              )}
              <div className="form-field">
                <Label htmlFor="current-password">Kata sandi saat ini</Label>
                <Input
                  id="current-password"
                  type="password"
                  autoComplete="current-password"
                  value={current}
                  onChange={(e) => setCurrent(e.target.value)}
                />
              </div>
              <div className="form-field">
                <Label htmlFor="new-password">Kata sandi baru</Label>
                <Input
                  id="new-password"
                  type="password"
                  autoComplete="new-password"
                  value={next}
                  onChange={(e) => setNext(e.target.value)}
                />
              </div>
              <div className="form-field">
                <Label htmlFor="confirm-password">Konfirmasi kata sandi baru</Label>
                <Input
                  id="confirm-password"
                  type="password"
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                />
              </div>
              <div className="form-actions">
                <Button variant="primary" type="submit" loading={pwBusy}>
                  Ubah kata sandi
                </Button>
              </div>
            </form>
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Keamanan akun"
            description="Ringkasan autentikasi akun saat ini."
            action={<ShieldCheck size={18} className="muted-icon" />}
          />
          <CardBody>
            <div className="kv-grid single">
              <div>
                <span className="kv-label">Nama pengguna</span>
                <strong className="kv-value">{user?.username ?? "—"}</strong>
              </div>
              <div>
                <span className="kv-label">Peran</span>
                <strong className="kv-value">{user ? roleLabels[user.role] ?? user.role : "—"}</strong>
              </div>
              <div>
                <span className="kv-label">Verifikasi dua langkah (TOTP)</span>
                <strong className="kv-value">{user?.totp_enabled ? "Aktif" : "Belum aktif"}</strong>
              </div>
            </div>
            <div className="note-row compact">
              <ShieldCheck size={16} aria-hidden="true" />
              <p>Kelola TOTP dan kode pemulihan akan tersedia pada layar Keamanan.</p>
            </div>
          </CardBody>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Sesi aktif"
          description="Sesi yang sedang masuk ke panel ini. Cabut sesi yang tidak dikenal."
          action={<MonitorSmartphone size={18} className="muted-icon" />}
        />
        <CardBody className="card-body-flush">
          {sessionError && <div className="alert alert-critical">{sessionError}</div>}
          {sessions.isLoading ? (
            <div className="empty-state compact">
              <Spinner label="Memuat sesi..." />
            </div>
          ) : sessions.isError ? (
            <div className="alert alert-critical">{(sessions.error as Error).message}</div>
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>Alamat IP</th>
                  <th>Perangkat</th>
                  <th>Masuk</th>
                  <th>Aktivitas terakhir</th>
                  <th>Kedaluwarsa</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {(sessions.data ?? []).map((s) => (
                  <tr key={s.id}>
                    <td className="mono">{s.ip}</td>
                    <td className="truncate-cell" title={s.user_agent}>
                      {s.user_agent || "—"}
                    </td>
                    <td>{formatDateTime(s.created_at)}</td>
                    <td>{formatDateTime(s.last_seen_at)}</td>
                    <td>{formatDateTime(s.expires_at)}</td>
                    <td>
                      <div className="inline-actions">
                        {s.current && <Badge tone="success">Sesi ini</Badge>}
                        <Button
                          size="sm"
                          variant="danger"
                          loading={revoking === s.id}
                          onClick={() => void revoke(s.id, s.current)}
                        >
                          <LogOut size={14} aria-hidden="true" /> Cabut
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
