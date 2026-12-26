import { useState, type FormEvent } from "react";
import { toast } from "sonner";
import { ShieldCheck } from "lucide-react";
import { api, ApiError } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Input } from "../ui/input";
import { Label } from "../ui/label";

interface SetupData {
  secret: string;
  otpauth_uri: string;
  qr_png_base64: string;
}

const errMsg = (e: unknown, fallback: string) => (e instanceof ApiError ? e.message : fallback);

export function TwoFactorCard() {
  const { user, refresh } = useAuth();
  const enabled = !!user?.totp_enabled;
  const [setup, setSetup] = useState<SetupData | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [mode, setMode] = useState<"" | "disable" | "regen">("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<void>, fallback: string) => {
    setError("");
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setError(errMsg(e, fallback));
    } finally {
      setBusy(false);
    }
  };

  const start = () =>
    run(async () => {
      setCodes(null);
      setSetup(await api<SetupData>("/api/account/2fa/setup", { method: "POST", body: "{}" }));
    }, "Gagal memulai pengaturan 2FA");

  const copySecret = () => {
    (document.getElementById("totp-secret") as HTMLInputElement).select();
    // navigator.clipboard does not exist on plain HTTP, which the panel may be served over.
    if (document.execCommand("copy")) toast.success("Kunci disalin");
    else toast.error("Gagal menyalin; tekan Ctrl+C");
  };

  const verify = (e: FormEvent) => {
    e.preventDefault();
    return run(async () => {
      const r = await api<{ recovery_codes: string[] }>("/api/account/2fa/verify", {
        method: "POST",
        body: JSON.stringify({ code: code.trim() }),
      });
      setCodes(r.recovery_codes);
      setSetup(null);
      setCode("");
      toast.success("2FA diaktifkan");
      await refresh();
    }, "Kode tidak valid");
  };

  const confirmPassword = (e: FormEvent) => {
    e.preventDefault();
    return run(async () => {
      if (mode === "disable") {
        await api("/api/account/2fa/disable", { method: "POST", body: JSON.stringify({ password }) });
        toast.success("2FA dinonaktifkan");
        setCodes(null);
        await refresh();
      } else {
        const r = await api<{ recovery_codes: string[] }>("/api/account/2fa/recovery-codes", {
          method: "POST",
          body: JSON.stringify({ password }),
        });
        setCodes(r.recovery_codes);
      }
      setMode("");
      setPassword("");
    }, "Kata sandi salah");
  };

  return (
    <Card>
      <CardHeader
        title="Verifikasi dua langkah (TOTP)"
        description="Lindungi akun dengan kode dari aplikasi autentikator."
        action={<Badge tone={enabled ? "success" : "neutral"}>{enabled ? "Aktif" : "Belum aktif"}</Badge>}
      />
      <CardBody>
        {error && (
          <div className="alert alert-critical" role="alert">
            {error}
          </div>
        )}

        {codes && (
          <div className="alert alert-warning" role="status">
            <strong>Simpan kode pemulihan ini sekarang. Kode hanya ditampilkan sekali.</strong>
            <ul className="mono" aria-label="Kode pemulihan">
              {codes.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <Button size="sm" onClick={() => setCodes(null)}>
              Sudah disimpan
            </Button>
          </div>
        )}

        {!enabled && !setup && (
          <Button variant="primary" loading={busy} onClick={() => void start()}>
            <ShieldCheck size={14} aria-hidden="true" /> Aktifkan 2FA
          </Button>
        )}

        {setup && (
          <form className="form-stack" onSubmit={verify} noValidate>
            <img
              alt="Kode QR untuk aplikasi autentikator"
              width={200}
              height={200}
              src={`data:image/png;base64,${setup.qr_png_base64}`}
            />
            <div className="form-field">
              <Label htmlFor="totp-secret">Kunci manual (tidak ditampilkan lagi setelah 2FA aktif)</Label>
              <div className="totp-secret">
                <Input id="totp-secret" mono readOnly value={setup.secret} onFocus={(e) => e.target.select()} />
                <Button type="button" onClick={copySecret}>
                  Salin
                </Button>
              </div>
              <p className="page-description">Bitwarden: tempel di kolom "Kunci autentikator (TOTP)" pada item login, simpan, lalu masukkan 6 digit yang muncul.</p>
            </div>
            <div className="form-field">
              <Label htmlFor="totp-code">Kode 6 digit</Label>
              <Input id="totp-code" mono inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
            </div>
            <div className="form-actions">
              <Button variant="primary" type="submit" loading={busy}>
                Verifikasi dan aktifkan
              </Button>
              <Button type="button" onClick={() => setSetup(null)}>
                Batal
              </Button>
            </div>
          </form>
        )}

        {enabled && !mode && (
          <div className="form-actions">
            <Button onClick={() => setMode("regen")}>Buat ulang kode pemulihan</Button>
            <Button variant="danger" onClick={() => setMode("disable")}>
              Nonaktifkan 2FA
            </Button>
          </div>
        )}

        {enabled && mode && (
          <form className="form-stack" onSubmit={confirmPassword} noValidate>
            <div className="form-field">
              <Label htmlFor="twofa-password">Kata sandi saat ini</Label>
              <Input id="twofa-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <div className="form-actions">
              <Button variant={mode === "disable" ? "danger" : "primary"} type="submit" loading={busy}>
                {mode === "disable" ? "Nonaktifkan 2FA" : "Buat ulang kode"}
              </Button>
              <Button type="button" onClick={() => { setMode(""); setPassword(""); }}>
                Batal
              </Button>
            </div>
          </form>
        )}
      </CardBody>
    </Card>
  );
}
