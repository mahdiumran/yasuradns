import { useState } from "react";
import { Plus } from "lucide-react";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { ZoneTable } from "./ZoneTable";
import { normalizeZoneName, validateZoneName } from "./utils";

/** Edits the newline-separated list of domains that keep their original CDN addresses. */
export function SmartDNSNoAlias({ value, disabled, onChange }: { value: string; disabled: boolean; onChange: (value: string) => void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const domains = value.split(/[\s,]+/).filter(Boolean);
  const add = () => {
    const names = text.split(/[\s,]+/).filter(Boolean);
    const bad = names.find((n) => n === "." || validateZoneName(n));
    if (bad) { setError(`Domain tidak valid: ${bad}`); return; }
    onChange([...new Set([...domains, ...names.map((n) => normalizeZoneName(n).replace(/\.$/, ""))])].sort().join("\n"));
    setText(""); setError("");
  };
  return (
    <div className="form-stack">
      <div><strong>Domain tanpa penggantian IP</strong><div className="hint">Domain di daftar ini dan subdomainnya tetap memakai IP aslinya, tidak diganti aturan IP CDN. Berlaku juga untuk Edit config langsung.</div></div>
      <div className="smartdns-inline">
        <Input aria-label="Domain tanpa penggantian IP" mono placeholder="example.com (bisa beberapa, pisahkan spasi)" value={text} invalid={Boolean(error)} disabled={disabled} onChange={(e) => { setText(e.target.value); setError(""); }} onKeyDown={(e) => { if (e.key === "Enter" && text.trim()) { e.preventDefault(); add(); } }} />
        <Button disabled={disabled || !text.trim()} onClick={add}><Plus size={15} aria-hidden="true" /> Tambah domain</Button>
      </div>
      {error && <div className="field-error" role="alert">{error}</div>}
      {domains.length === 0 ? <div className="empty-state">Belum ada domain yang dikecualikan.</div>
        : <ZoneTable label="Domain tanpa penggantian IP" detailHeader="Cakupan" disabled={disabled} zones={domains.map((d) => ({ key: d, name: d, detail: "Domain dan subdomain", removeLabel: `Hapus ${d}`, onRemove: () => onChange(domains.filter((x) => x !== d).join("\n")) }))} />}
    </div>
  );
}
