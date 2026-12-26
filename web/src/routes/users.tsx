import { useState, type FormEvent } from "react";
import { Navigate } from "@tanstack/react-router";
import { KeyRound, LockKeyhole, Pencil, Plus, Shield, Trash2, UserRoundX } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardBody } from "../components/ui/card";
import { Dialog } from "../components/ui/dialog";
import { Input } from "../components/ui/input";
import { Label } from "../components/ui/label";
import { Spinner } from "../components/ui/spinner";
import { useAuth } from "../lib/auth";
import {
  useCreateUser,
  useDeleteUser,
  useResetUserPassword,
  useRevokeUserSessions,
  useUpdateUser,
  useUsers,
} from "../lib/queries";
import type { ManagedUser } from "../lib/types";

type Editor = { mode: "create" } | { mode: "edit"; user: ManagedUser };
type Action = { kind: "disable" | "enable" | "delete" | "reset" | "sessions"; user: ManagedUser };

const roles: { value: ManagedUser["role"]; label: string }[] = [
  { value: "superuser", label: "Superuser" },
  { value: "noc", label: "NOC" },
  { value: "viewer", label: "Viewer" },
];

export function UsersPage() {
  const { user: actor } = useAuth();
  const users = useUsers();
  const createUser = useCreateUser();
  const updateUser = useUpdateUser();
  const deleteUser = useDeleteUser();
  const resetPassword = useResetUserPassword();
  const revokeSessions = useRevokeUserSessions();
  const [editor, setEditor] = useState<Editor | null>(null);
  const [action, setAction] = useState<Action | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<ManagedUser["role"]>("viewer");

  if (actor?.role !== "superuser") return <Navigate to="/" replace />;

  const beginCreate = () => {
    setUsername(""); setPassword(""); setRole("viewer"); setEditor({ mode: "create" });
  };
  const beginEdit = (u: ManagedUser) => {
    setRole(u.role); setEditor({ mode: "edit", user: u });
  };
  const saveUser = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    try {
      if (editor?.mode === "create") {
        await createUser.mutateAsync({ username: username.trim(), password, role });
        toast.success("Pengguna berhasil dibuat");
      } else if (editor?.mode === "edit") {
        await updateUser.mutateAsync({ id: editor.user.id, role });
        toast.success("Peran pengguna diperbarui");
      }
      setEditor(null);
    } catch (error) { toast.error(error instanceof Error ? error.message : "Perubahan tidak dapat disimpan"); }
  };
  const saveReset = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!action) return;
    try {
      await resetPassword.mutateAsync({ id: action.user.id, password });
      toast.success("Kata sandi diperbarui. Semua sesi pengguna dicabut.");
      setAction(null); setPassword("");
    } catch (error) { toast.error(error instanceof Error ? error.message : "Kata sandi tidak dapat diperbarui"); }
  };
  const confirmAction = async () => {
    if (!action) return;
    const target = action.user;
    try {
      if (action.kind === "delete") {
        await deleteUser.mutateAsync(target.id);
        toast.success(`Akun ${target.username} dihapus`);
      } else if (action.kind === "disable" || action.kind === "enable") {
        await updateUser.mutateAsync({ id: target.id, disabled: action.kind === "disable" });
        toast.success(action.kind === "disable" ? "Akun dinonaktifkan dan sesinya dicabut" : "Akun diaktifkan");
      } else if (action.kind === "sessions") {
        await revokeSessions.mutateAsync(target.id);
        toast.success("Sesi pengguna dicabut");
      }
      setAction(null);
    } catch (error) { toast.error(error instanceof Error ? error.message : "Tindakan tidak dapat diselesaikan"); }
  };

  const list = users.data ?? [];
  return (
    <section className="page-section users-page" aria-labelledby="users-title">
      <header className="page-header">
        <div>
          <h1 id="users-title">Pengguna</h1>
          <p>Kelola akses panel, status akun, dan sesi masuk.</p>
        </div>
        <Button variant="primary" onClick={beginCreate}><Plus size={17} aria-hidden="true" /> Tambah pengguna</Button>
      </header>

      {users.isPending ? <div className="users-state" role="status"><Spinner label="Memuat daftar pengguna..." /></div> : null}
      {users.isError ? <Card><CardBody><div className="users-state" role="alert"><p>Daftar pengguna tidak dapat dimuat.</p><Button onClick={() => void users.refetch()}>Coba lagi</Button></div></CardBody></Card> : null}
      {users.isSuccess && list.length === 0 ? <Card><CardBody><div className="users-empty"><UserRoundX size={24} aria-hidden="true" /><h2>Belum ada pengguna lain</h2><p>Buat akun terpisah untuk memberi akses sesuai tanggung jawab.</p><Button variant="primary" onClick={beginCreate}>Buat pengguna</Button></div></CardBody></Card> : null}
      {users.isSuccess && list.length > 0 ? <Card className="users-table-card"><CardBody><div className="users-table-scroll"><table className="data-table users-table"><thead><tr><th scope="col">Akun</th><th scope="col">Peran</th><th scope="col">2FA</th><th scope="col">Status</th><th scope="col">Sesi</th><th scope="col"><span className="sr-only">Tindakan</span></th></tr></thead><tbody>{list.map((u) => <tr key={u.id}>
        <td data-label="Akun"><strong>{u.username}</strong>{u.id === actor.id && <span className="users-self">Anda</span>}</td>
        <td data-label="Peran">{roles.find((r) => r.value === u.role)?.label ?? u.role}</td>
        <td data-label="2FA"><Badge tone={u.totp_enabled ? "success" : "neutral"}>{u.totp_enabled ? "Aktif" : "Tidak aktif"}</Badge></td>
        <td data-label="Status"><Badge tone={u.disabled ? "critical" : "success"}>{u.disabled ? "Nonaktif" : "Aktif"}</Badge></td>
        <td data-label="Sesi">{u.sessions_count}</td>
        <td data-label="Tindakan"><div className="users-actions">
          <Button size="sm" variant="ghost" aria-label={`Ubah peran ${u.username}`} onClick={() => beginEdit(u)}><Pencil size={16} aria-hidden="true" /></Button>
          <Button size="sm" variant="ghost" aria-label={`Atur ulang kata sandi ${u.username}`} onClick={() => { setPassword(""); setAction({ kind: "reset", user: u }); }}><KeyRound size={16} aria-hidden="true" /></Button>
          <Button size="sm" variant="ghost" aria-label={`Cabut sesi ${u.username}`} disabled={!u.sessions_count} onClick={() => setAction({ kind: "sessions", user: u })}><LockKeyhole size={16} aria-hidden="true" /></Button>
          <Button size="sm" variant="ghost" aria-label={`${u.disabled ? "Aktifkan" : "Nonaktifkan"} ${u.username}`} disabled={u.id === actor.id} onClick={() => setAction({ kind: u.disabled ? "enable" : "disable", user: u })}><Shield size={16} aria-hidden="true" /></Button>
          <Button size="sm" variant="ghost" aria-label={`Hapus ${u.username}`} disabled={u.id === actor.id} onClick={() => setAction({ kind: "delete", user: u })}><Trash2 size={16} aria-hidden="true" /></Button>
        </div></td>
      </tr>)}</tbody></table></div></CardBody></Card> : null}

      <Dialog open={editor !== null} onClose={() => setEditor(null)} title={editor?.mode === "edit" ? `Ubah peran ${editor.user.username}` : "Tambah pengguna"} description={editor?.mode === "edit" ? "Perubahan peran berlaku pada akses berikutnya." : "Akun baru memerlukan kata sandi minimal 12 karakter."} footer={null}>
        <form className="users-form" onSubmit={saveUser}>
          {editor?.mode === "create" && <><div className="form-field"><Label htmlFor="new-username">Nama pengguna</Label><Input id="new-username" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" minLength={3} maxLength={64} pattern="[A-Za-z0-9._-]+" required /></div><div className="form-field"><Label htmlFor="new-password">Kata sandi sementara</Label><Input id="new-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" minLength={12} required /></div></>}
          <div className="form-field"><Label htmlFor="user-role">Peran akses</Label><select id="user-role" className="input" value={role} onChange={(e) => setRole(e.target.value as ManagedUser["role"])}>{roles.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}</select><p className="field-hint">Superuser mengelola seluruh akun. NOC mengoperasikan panel. Viewer hanya membaca.</p></div>
          <div className="dialog-footer"><Button type="button" variant="ghost" onClick={() => setEditor(null)}>Batal</Button><Button type="submit" variant="primary" loading={createUser.isPending || updateUser.isPending} disabled={editor?.mode === "create" && (username.trim().length < 3 || password.length < 12)}>Simpan</Button></div>
        </form>
      </Dialog>

      <Dialog open={action?.kind === "reset"} onClose={() => { setAction(null); setPassword(""); }} title={`Atur ulang kata sandi`} description={`Tetapkan kata sandi baru untuk ${action?.user.username}. Sesi aktif akan dicabut.`} footer={null}>
        <form className="users-form" onSubmit={saveReset}><div className="form-field"><Label htmlFor="reset-password">Kata sandi baru</Label><Input id="reset-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" minLength={12} required /></div><div className="dialog-footer"><Button type="button" variant="ghost" onClick={() => setAction(null)}>Batal</Button><Button type="submit" variant="primary" loading={resetPassword.isPending}>Simpan kata sandi</Button></div></form>
      </Dialog>

      <Dialog open={action !== null && action.kind !== "reset"} onClose={() => setAction(null)} title={action ? actionTitle(action.kind) : "Konfirmasi"} description={action ? actionDescription(action.kind, action.user) : undefined} footer={<><Button variant="ghost" onClick={() => setAction(null)}>Batal</Button><Button variant={action?.kind === "delete" ? "danger" : "primary"} onClick={() => void confirmAction()} loading={deleteUser.isPending || updateUser.isPending || revokeSessions.isPending}>{action?.kind === "delete" ? "Hapus pengguna" : action?.kind === "enable" ? "Aktifkan akun" : action?.kind === "sessions" ? "Cabut sesi" : "Nonaktifkan akun"}</Button></>}>
        {action?.kind === "delete" && <p className="users-warning">Akun dan sesi terkait akan dihapus. Tindakan ini tidak dapat dibatalkan.</p>}
      </Dialog>
    </section>
  );
}

function actionTitle(kind: Action["kind"]) {
  return ({ disable: "Nonaktifkan akun?", enable: "Aktifkan akun?", delete: "Hapus pengguna?", reset: "Atur ulang kata sandi", sessions: "Cabut semua sesi?" })[kind];
}
function actionDescription(kind: Action["kind"], user: ManagedUser) {
  return ({ disable: `Akun ${user.username} tidak dapat masuk lagi. Semua sesi aktifnya akan dicabut.`, enable: `Akun ${user.username} dapat masuk kembali.`, delete: `Akun ${user.username} akan dihapus dari panel.`, reset: `Kata sandi ${user.username} akan diganti.`, sessions: `Semua ${user.sessions_count} sesi milik ${user.username} akan berakhir.` })[kind];
}
