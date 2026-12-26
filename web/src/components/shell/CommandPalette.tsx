import { useEffect, useMemo, useRef, useState, type ComponentType } from "react";
import { useNavigate } from "@tanstack/react-router";
import {
  BookOpen,
  BookOpenCheck,
  Database,
  GitCompareArrows,
  History,
  FileInput,
  Home,
  Globe2,
  ListFilter,
  Search,
  ShieldBan,
  UserRound,
  Zap,
} from "lucide-react";
import { useAuth } from "../../lib/auth";
import { useImportStatus } from "../../lib/queries";
import { useConfigActions } from "../config/ConfigActions";
import { Dialog } from "../ui/dialog";

interface Action {
  id: string;
  label: string;
  hint?: string;
  icon: ComponentType<{ size?: number }>;
  run: () => void;
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const actions = useConfigActions();
  const { user } = useAuth();
  const importVisible = useImportStatus(user?.role === "superuser").data?.visible;
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    const t = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(t);
  }, [open]);

  const items = useMemo<Action[]>(() => {
    const go = (to: string) => () => {
      onClose();
      void navigate({ to });
    };
    return [
      { id: "dashboard", label: "Dashboard", hint: "Ringkasan sistem", icon: Home, run: go("/") },
      {
        id: "whitelist",
        label: "Whitelist",
        hint: "Domain yang selalu diizinkan",
        icon: ListFilter,
        run: go("/whitelist"),
      },
      {
        id: "blacklist",
        label: "Blacklist",
        hint: "Domain dan URL yang diblokir",
        icon: ShieldBan,
        run: go("/blacklist"),
      },
      {
        id: "blocklist-sources",
        label: "Sumber Blocklist",
        hint: "Kelola sumber daftar blokir",
        icon: BookOpenCheck,
        run: go("/blocklist/sources"),
      },
      {
        id: "trust",
        label: "DB Trust+",
        hint: "Cek verdict dan cari domain",
        icon: Database,
        run: go("/trust"),
      },
      { id: "lamanlabuh", label: "Lamanlabuh", hint: "Kelola IP sinkhole", icon: Globe2, run: go("/lamanlabuh") },
      { id: "history", label: "Riwayat konfigurasi", hint: "Versi dan penerapan ulang", icon: History, run: go("/config/history") },
      ...(importVisible ? [{ id: "import", label: "Impor", hint: "Migrasi dari panel lama", icon: FileInput, run: go("/import") }] : []),
      { id: "account", label: "Akun", hint: "Kata sandi dan sesi", icon: UserRound, run: go("/account") },
      { id: "docs", label: "Dokumentasi", hint: "Panduan memakai panel", icon: BookOpen, run: go("/docs") },
      {
        id: "diff",
        label: "Lihat diff konfigurasi",
        hint: "Bandingkan draft dan konfigurasi aktif",
        icon: GitCompareArrows,
        run: () => {
          onClose();
          actions.openDiff();
        },
      },
      {
        id: "apply",
        label: "Terapkan perubahan",
        hint: "Tinjau diff dan terapkan di Maintenance",
        icon: Zap,
        run: go("/maintenance"),
      },
    ];
  }, [actions, navigate, onClose, importVisible]);

  const filtered = items.filter((item) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return `${item.label} ${item.hint ?? ""}`.toLowerCase().includes(q);
  });

  return (
    <Dialog open={open} onClose={onClose} title="Command palette" description="Lompat ke halaman atau jalankan tindakan.">
      <div className="palette-input-wrap">
        <Search size={16} aria-hidden="true" />
        <input
          ref={inputRef}
          className="input palette-input"
          placeholder="Ketik nama halaman atau tindakan..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && filtered[0]) {
              e.preventDefault();
              filtered[0].run();
            }
          }}
        />
      </div>
      <div className="palette-list" role="listbox" aria-label="Perintah">
        {filtered.length === 0 ? (
          <div className="empty-state compact">Tidak ada hasil.</div>
        ) : (
          filtered.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className="palette-item"
                role="option"
                aria-selected="false"
                onClick={item.run}
              >
                <Icon size={17} />
                <span className="palette-item-label">{item.label}</span>
                {item.hint && <span className="palette-item-hint">{item.hint}</span>}
              </button>
            );
          })
        )}
      </div>
    </Dialog>
  );
}
