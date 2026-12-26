import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Eye, EyeOff, LockKeyhole, ShieldCheck, UserRound } from "lucide-react";
import logo from "../assets/logo.png";
import { useAuth } from "../lib/auth";
import { ApiError } from "../lib/api";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { Label } from "../components/ui/label";

export function LoginPage() {
  const { user, login, login2fa } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [mfaToken, setMfaToken] = useState("");
  const [code, setCode] = useState("");

  useEffect(() => {
    if (user) void navigate({ to: "/" });
  }, [user, navigate]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    if (mfaToken) {
      if (!code.trim()) {
        setError("Masukkan kode verifikasi atau kode pemulihan");
        return;
      }
      setBusy(true);
      try {
        await login2fa(mfaToken, code.trim());
        void navigate({ to: "/" });
      } catch (err) {
        if (err instanceof ApiError && err.code === "locked") {
          setError("Terlalu banyak percobaan. Coba lagi dalam 15 menit.");
        } else if (err instanceof ApiError && err.status === 401) {
          setError("Kode tidak valid atau kedaluwarsa. Ulangi dari awal jika perlu.");
        } else {
          setError(err instanceof ApiError ? err.message : "Gagal masuk. Periksa koneksi ke server.");
        }
      } finally {
        setBusy(false);
      }
      return;
    }
    if (!username.trim() || !password) {
      setError("Nama pengguna dan kata sandi wajib diisi");
      return;
    }
    setBusy(true);
    try {
      const r = await login(username.trim(), password);
      if (r.mfaToken) {
        setMfaToken(r.mfaToken);
        setPassword("");
        return;
      }
      void navigate({ to: "/" });
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === "locked") {
          setError("Terlalu banyak percobaan. Coba lagi dalam 15 menit.");
        } else if (err.code === "invalid_credentials" || err.status === 401) {
          setError("Nama pengguna atau kata sandi salah");
        } else {
          setError(err.message || "Gagal masuk");
        }
      } else {
        setError("Gagal masuk. Periksa koneksi ke server.");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-page">
      <section className="login-brand-panel" aria-label="YasuraDNS">
        <div className="login-brand">
          <img className="login-brand-logo" src={logo} alt="YasuraDNS" />
          <div className="login-brand-sub">Control Plane</div>
        </div>
        <div className="login-hero">
          <h1>Panel kendali DNS yang bersih, aman, dan terkendali.</h1>
          <p>
            Kelola Unbound, proteksi domain, jaringan, dan keamanan dari satu tempat. Setiap perubahan
            melewati validasi, diff, dan penerapan yang dapat dikembalikan.
          </p>
          <ul className="login-features">
            <li>
              <ShieldCheck size={18} aria-hidden="true" /> Konfigurasi tervalidasi sebelum diterapkan
            </li>
            <li>
              <LockKeyhole size={18} aria-hidden="true" /> Sesi aman, CSRF, dan audit tindakan
            </li>
            <li>
              <UserRound size={18} aria-hidden="true" /> Peran superuser, NOC, dan viewer
            </li>
          </ul>
        </div>
        <div className="login-brand-footer">YasuraDNS v2 · Untuk operator jaringan</div>
      </section>

      <section className="login-form-panel">
        <form className="login-form card" onSubmit={submit} noValidate>
          <div className="login-form-heading">
            <h2>Masuk ke panel</h2>
            <p>Gunakan akun administrator yang diberikan untuk instance ini.</p>
          </div>
          {error && (
            <div className="alert alert-critical" role="alert">
              {error}
            </div>
          )}
          {mfaToken ? (
            <div className="form-field">
              <Label htmlFor="login-code">Kode verifikasi atau kode pemulihan</Label>
              <Input
                id="login-code"
                name="code"
                autoComplete="one-time-code"
                autoFocus
                mono
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="123456"
              />
              <span className="hint">Masukkan 6 digit dari aplikasi autentikator, atau satu kode pemulihan.</span>
            </div>
          ) : (
            <>
          <div className="form-field">
            <Label htmlFor="login-username">Nama pengguna</Label>
            <Input
              id="login-username"
              name="username"
              autoComplete="username"
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
            />
          </div>
          <div className="form-field">
            <Label htmlFor="login-password">Kata sandi</Label>
            <div className="input-with-icon">
              <Input
                id="login-password"
                name="password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
              />
              <button
                type="button"
                className="icon-btn input-icon-btn"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? "Sembunyikan isi" : "Perlihatkan isi"}
              >
                {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
              </button>
            </div>
          </div>
            </>
          )}
          <Button type="submit" variant="primary" loading={busy} className="login-submit">
            {mfaToken ? "Verifikasi" : "Masuk"}
          </Button>
          <p className="login-note">Semua upaya masuk dicatat. Lima percobaan gagal akan mengunci sementara.</p>
        </form>
      </section>
    </div>
  );
}
