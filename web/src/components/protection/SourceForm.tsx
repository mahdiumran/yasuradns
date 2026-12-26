import { useEffect, useState } from "react";
import { Link2, Save, X } from "lucide-react";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { Switch } from "../ui/switch";

export function SourceForm({
  onSubmit,
  onCancel,
  busy = false,
  disabled = false,
  error = "",
  initialURL = "",
  initialEnabled = true,
  submitLabel = "Tambah sumber",
}: {
  onSubmit: (input: { url: string; enabled: boolean }) => void;
  onCancel?: () => void;
  busy?: boolean;
  disabled?: boolean;
  error?: string;
  initialURL?: string;
  initialEnabled?: boolean;
  submitLabel?: string;
}) {
  const [url, setURL] = useState(initialURL);
  const [enabled, setEnabled] = useState(initialEnabled);
  useEffect(() => {
    setURL(initialURL);
    setEnabled(initialEnabled);
  }, [initialURL, initialEnabled]);
  return (
    <form
      className="source-form"
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit({ url: url.trim(), enabled });
      }}
    >
      <div className="form-field source-url-field">
        <Label htmlFor="source-url">URL HTTPS sumber</Label>
        <Input
          id="source-url"
          type="url"
          inputMode="url"
          autoComplete="url"
          mono
          placeholder="https://feeds.example/blocklist.txt"
          value={url}
          onChange={(event) => setURL(event.target.value)}
          disabled={busy || disabled}
          required
        />
        <span className="hint">Hanya host HTTPS yang diizinkan oleh fetcher server yang akan diterima.</span>
      </div>
      <div className="source-form-row">
        <div className="source-form-switch">
          <Switch checked={enabled} onChange={setEnabled} label="Aktifkan sumber ini" disabled={busy || disabled} />
          <span>Aktif digunakan pada pembaruan berikutnya</span>
        </div>
        <div className="inline-actions">
          {onCancel && (
            <Button type="button" variant="ghost" onClick={onCancel} disabled={busy}>
              <X size={15} aria-hidden="true" /> Batal
            </Button>
          )}
          <Button type="submit" variant="primary" loading={busy} disabled={disabled || !url.trim()}>
            {submitLabel === "Simpan perubahan" ? <Save size={15} aria-hidden="true" /> : <Link2 size={15} aria-hidden="true" />}
            {submitLabel}
          </Button>
        </div>
      </div>
      {error && <div className="alert alert-critical" role="alert">{error}</div>}
    </form>
  );
}
