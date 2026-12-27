import { Navigate } from "@tanstack/react-router";
import { Ban, Globe, KeyRound, Lock } from "lucide-react";
import type { ReactNode } from "react";
import { Fail2banPanel } from "../components/security/Fail2banPanel";
import { PortSettings } from "../components/security/PortSettings";
import { LockoutList } from "../components/security/LockoutList";
import { Card } from "../components/ui/card";
import { useAuth } from "../lib/auth";
import { useFail2banBanned, useLockouts, usePorts } from "../lib/queries";

function Summary({ icon, tone, label, value, hint, testId }: { icon: ReactNode; tone: string; label: string; value: ReactNode; hint: string; testId: string }) {
  return (
    <Card className="stat-card" data-testid={testId}>
      <div className="stat-card-top">
        <span className={`stat-icon ${tone}`}>{icon}</span>
        <span className="stat-label">{label}</span>
      </div>
      <div className="stat-value-row"><span className="stat-value">{value}</span></div>
      <p className="stat-hint">{hint}</p>
    </Card>
  );
}

export function SecurityPage() {
  const { user } = useAuth();
  if (user?.role !== "superuser") return <Navigate to="/" replace />;
  return <SecurityContent />;
}

// Separate component so the superuser-only queries never fire for other roles.
function SecurityContent() {
  const lockouts = useLockouts();
  const f2b = useFail2banBanned();
  const ports = usePorts();
  const locked = lockouts.data?.filter((r) => r.locked).length;
  const f = f2b.data;
  const p = ports.data;
  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Sistem</p>
          <h1>Keamanan</h1>
          <p className="page-description">Pantau lockout login, kelola fail2ban SSH, dan atur port layanan.</p>
        </div>
      </div>

      <div className="stat-grid">
        <Summary testId="sec-sum-lockout" icon={<Lock size={18} />} tone={locked ? "tone-amber" : "tone-green"} label="Lockout login" value={locked ?? "—"} hint="IP terkunci saat ini" />
        <Summary
          testId="sec-sum-f2b"
          icon={<Ban size={18} />}
          tone={f?.available && f.active ? "tone-green" : "tone-amber"}
          label="Fail2ban SSH"
          value={!f ? "—" : !f.available ? "Tidak terpasang" : !f.active ? "Nonaktif" : f.banned.length}
          hint={!f ? "Memuat status..." : f.available && f.active ? "IP diblokir jail sshd" : "Jail sshd tidak berjalan"}
        />
        <Summary testId="sec-sum-web" icon={<Globe size={18} />} tone="tone-blue" label="Port web" value={p?.web || "—"} hint="Panel HTTPS lewat nginx" />
        <Summary testId="sec-sum-ssh" icon={<KeyRound size={18} />} tone="tone-purple" label="Port SSH" value={p?.ssh || "—"} hint={p && !p.ssh_managed ? "Bawaan sshd_config" : "Drop-in yasuradns"} />
      </div>

      <LockoutList />
      <Fail2banPanel />
      <PortSettings />
    </div>
  );
}
