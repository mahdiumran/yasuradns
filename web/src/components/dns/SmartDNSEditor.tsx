import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Plus, RotateCcw } from "lucide-react";
import { api } from "../../lib/api";
import { Button } from "../ui/button";

interface Directives { directives: { name: string; syntax: string }[]; ignored: string[]; }

/** Finds the lines the panel leaves out and the ones SmartDNS would reject. */
export function checkConfig(text: string, known: Directives): { ignored: number[]; unknown: { line: number; name: string }[] } {
  const ignored: number[] = []; const unknown: { line: number; name: string }[] = [];
  text.split("\n").forEach((raw, i) => {
    const name = raw.trim().split(/\s+/)[0];
    if (!name || name.startsWith("#")) return;
    if (known.ignored.some((p) => p.endsWith("*") ? name.startsWith(p.slice(0, -1)) : p === name)) ignored.push(i + 1);
    else if (!known.directives.some((d) => d.name === name)) unknown.push({ line: i + 1, name });
  });
  return { ignored, unknown };
}

export function SmartDNSEditor({ value, disabled, onChange, onRefill }: { value: string; disabled: boolean; onChange: (value: string) => void; onRefill: () => void }) {
  const { data } = useQuery({ queryKey: ["smartdns-directives"], queryFn: () => api<Directives>("/api/smartdns/directives"), staleTime: Infinity });
  const [pick, setPick] = useState("");
  const found = data ? checkConfig(value, data) : { ignored: [], unknown: [] };
  const syntax = data?.directives.find((d) => d.name === pick)?.syntax;

  return (
    <div className="form-stack">
      <div>
        <label className="label" htmlFor="smartdns-config">Isi smartdns.conf</label>
        <textarea id="smartdns-config" className="input dns-textarea mono smartdns-config" rows={22} wrap="off" spellCheck={false} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} />
        <span className="hint">Config SmartDNS lama bisa ditempel utuh. Berkas yang dirujuk harus ada di /etc/smartdns/ di server.</span>
      </div>
      {found.unknown.length > 0 && <div className="field-error" role="alert">Opsi tidak dikenal SmartDNS: {found.unknown.map((u) => `${u.name} (baris ${u.line})`).join(", ")}</div>}
      {found.ignored.length > 0 && <div className="hint">Diabaikan karena diatur panel (alamat bind, log, audit, plugin, dan sejenisnya): baris {found.ignored.join(", ")}.</div>}
      <div className="smartdns-inline">
        <select className="input" aria-label="Opsi SmartDNS" value={pick} disabled={disabled} onChange={(e) => setPick(e.target.value)}>
          <option value="">Pilih opsi yang didukung…</option>
          {data?.directives.map((d) => <option key={d.name} value={d.name}>{d.name}</option>)}
        </select>
        <Button disabled={disabled || !syntax} onClick={() => onChange(`${value.replace(/\n*$/, value.trim() ? "\n" : "")}${syntax}\n`)}><Plus size={15} aria-hidden="true" /> Sisipkan</Button>
        <Button variant="ghost" disabled={disabled} onClick={onRefill}><RotateCcw size={15} aria-hidden="true" /> Isi dari formulir</Button>
      </div>
      {syntax && <pre className="dns-preview-code">{syntax}</pre>}
    </div>
  );
}
