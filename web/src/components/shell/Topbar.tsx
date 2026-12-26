import { Menu, Search } from "lucide-react";
import { useOverview } from "../../lib/queries";
import { ThemeToggle } from "./ThemeToggle";
import { UserMenu } from "./UserMenu";

export function Topbar({
  onOpenMobile,
  onOpenPalette,
}: {
  onOpenMobile: () => void;
  onOpenPalette: () => void;
}) {
  const { data: overview } = useOverview();
  const status = overview?.unbound?.status ?? "unknown";
  // /api/overview reports "ok" | "degraded" (M6); anything else means no answer yet.
  const tone = status === "ok" ? "success" : status === "degraded" ? "critical" : "neutral";
  const statusText = status === "ok" ? "Unbound aktif" : status === "degraded" ? "Unbound bermasalah" : "Unbound belum terhubung";
  return (
    <header className="topbar">
      <button
        type="button"
        className="icon-btn mobile-menu-btn"
        onClick={onOpenMobile}
        aria-label="Buka navigasi"
      >
        <Menu size={20} />
      </button>
      <div className="topbar-spacer" />
      <div className={`resolver-pill tone-${tone}`} title="Status resolver Unbound">
        <span className="status-dot" aria-hidden="true" />
        <span className="resolver-label">{statusText}</span>
        {overview?.unbound?.version && <span className="resolver-meta">v{overview.unbound.version}</span>}
        {overview && <span className="resolver-meta">{overview.qps.toFixed(0)} QPS</span>}
      </div>
      <button type="button" className="palette-trigger" onClick={onOpenPalette} aria-label="Buka command palette">
        <Search size={16} aria-hidden="true" />
        <span className="palette-label">Cari atau jalankan perintah</span>
        <kbd>Ctrl K</kbd>
      </button>
      <ThemeToggle />
      <UserMenu />
    </header>
  );
}
