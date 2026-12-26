import { useEffect, useMemo, useState } from "react";
import { ClipboardPaste, Info } from "lucide-react";
import type { BulkDuplicate, BulkInvalidLine } from "../../lib/types";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";

export interface BulkPreview {
  valid: Array<{ line: number; value: string }>;
  duplicates: BulkDuplicate[];
  invalid: BulkInvalidLine[];
  duplicateCount: number;
  invalidCount: number;
}

export function previewBulkPaste(text: string, existingValues: Iterable<string>): BulkPreview {
  const existing = new Set(Array.from(existingValues, (value) => value.trim().toLowerCase()));
  const seen = new Set<string>();
  const valid: Array<{ line: number; value: string }> = [];
  const duplicates: BulkDuplicate[] = [];
  const invalid: BulkInvalidLine[] = [];
  let duplicateCount = 0;
  let invalidCount = 0;
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    const value = lines[index].trim();
    if (!value || value.startsWith("#")) continue;
    const normalized = value.toLowerCase().replace(/\.$/, "");
    if (existing.has(normalized) || seen.has(normalized)) {
      duplicateCount += 1;
      if (duplicates.length < 20) duplicates.push({ line: index + 1, value });
      continue;
    }
    seen.add(normalized);
    if (value.length > 253 || /\s/.test(value) || /^(?:https?:\/\/)?\.(?:[/:?]|$)/i.test(value)) {
      invalidCount += 1;
      if (invalid.length < 20) {
        invalid.push({
          line: index + 1,
          value,
          error: "Format domain/URL tidak valid atau melebihi batas panjang.",
        });
      }
      continue;
    }
    valid.push({ line: index + 1, value });
  }
  return { valid, duplicates, invalid, duplicateCount, invalidCount };
}

export function BulkPasteDialog({
  open,
  onClose,
  onSubmit,
  title = "Tempel massal",
  description = "Satu domain atau URL per baris. Baris kosong dan komentar yang diawali # diabaikan.",
  existingValues = [],
  busy = false,
  initialError,
}: {
  open: boolean;
  onClose: () => void;
  onSubmit: (text: string) => void;
  title?: string;
  description?: string;
  existingValues?: Iterable<string>;
  busy?: boolean;
  initialError?: string;
}) {
  const [text, setText] = useState("");
  const [serverError, setServerError] = useState<BulkInvalidLine[]>([]);
  const preview = useMemo(() => previewBulkPaste(text, existingValues), [text, existingValues]);
  useEffect(() => {
    if (open) {
      setText("");
      setServerError([]);
    }
  }, [open]);
  useEffect(() => {
    setServerError([]);
  }, [text]);
  useEffect(() => {
    const listener = (event: Event) => {
      const detail = (event as CustomEvent<BulkInvalidLine[]>).detail;
      if (Array.isArray(detail)) setServerError(detail);
    };
    window.addEventListener("bulk-paste-errors", listener);
    return () => window.removeEventListener("bulk-paste-errors", listener);
  }, []);
  const lineErrors = [...preview.invalid, ...serverError];
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={title}
      description={description}
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>Batal</Button>
          <Button
            variant="primary"
            onClick={() => onSubmit(text)}
            disabled={busy || !text.trim() || preview.valid.length === 0 || lineErrors.length > 0}
            loading={busy}
          >
            <ClipboardPaste size={15} aria-hidden="true" /> Tambahkan {preview.valid.length > 0 ? `(${preview.valid.length})` : ""}
          </Button>
        </>
      }
    >
      <label className="label" htmlFor="bulk-paste-input">Daftar domain / URL</label>
      <textarea
        id="bulk-paste-input"
        className="input bulk-textarea mono"
        rows={9}
        placeholder={"contoh-buruk.id\nhttps://iklan.example/path"}
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
      <div className="bulk-summary" aria-live="polite">
        <span>{preview.valid.length} siap ditambahkan</span>
        <span>{preview.duplicateCount} duplikat dilewati</span>
        <span>{preview.invalidCount + serverError.length} baris bermasalah</span>
      </div>
      {(initialError || lineErrors.length > 0) && (
        <div className="bulk-line-errors" role="alert">
          {initialError && <p>{initialError}</p>}
          {lineErrors.map((item, index) => (
            <div key={`${item.line}-${item.value}-${index}`}>
              <strong>Baris {item.line}:</strong> <code>{item.value || "(kosong)"}</code> — {item.error}
            </div>
          ))}
        </div>
      )}
      {preview.duplicates.length > 0 && (
        <div className="bulk-duplicates" aria-label="Duplikat yang dilewati">
          <strong>{preview.duplicateCount} baris duplikat dilewati</strong>
          <span>{preview.duplicates.slice(0, 5).map((item) => `#${item.line} ${item.value}`).join(" · ")}</span>
        </div>
      )}
      <p className="note-row compact">
        <Info size={15} aria-hidden="true" />
        Baris invalid tidak dikirim. Server tetap melakukan normalisasi dan validasi ulang sebelum mengubah draft.
      </p>
    </Dialog>
  );
}
