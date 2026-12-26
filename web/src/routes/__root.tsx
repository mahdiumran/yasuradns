import { useCallback, useEffect, useState } from "react";
import { Link, Outlet, useNavigate } from "@tanstack/react-router";
import { BarChart3, Home, Search, Wrench } from "lucide-react";
import { useAuth } from "../lib/auth";
import { Spinner } from "../components/ui/spinner";
import { ConfigActionsProvider } from "../components/config/ConfigActions";
import { CommandPalette } from "../components/shell/CommandPalette";
import { PendingTray } from "../components/shell/PendingTray";
import { Sidebar } from "../components/shell/Sidebar";
import { Topbar } from "../components/shell/Topbar";

function MobileBottomNav() {
  return (
    <nav className="mobile-bottom-nav" aria-label="Navigasi bawah">
      <Link to="/" activeOptions={{ exact: true }} className="bottom-nav-item">
        <Home size={20} />
        <span>Dashboard</span>
      </Link>
      <Link to="/statistics" className="bottom-nav-item">
        <BarChart3 size={20} />
        <span>Statistik</span>
      </Link>
      <Link to="/inspector" className="bottom-nav-item">
        <Search size={20} />
        <span>Inspector</span>
      </Link>
      <Link to="/maintenance" className="bottom-nav-item">
        <Wrench size={20} />
        <span>Maintenance</span>
      </Link>
    </nav>
  );
}

export function AppShell() {
  const { user, loading } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const closeMobile = useCallback(() => setMobileOpen(false), []);
  const closePalette = useCallback(() => setPaletteOpen(false), []);

  useEffect(() => {
    if (!loading && !user) {
      void navigate({ to: "/login", replace: true });
    }
  }, [loading, user, navigate]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  if (loading) {
    return (
      <div className="app-loading">
        <Spinner label="Memuat sesi..." />
      </div>
    );
  }

  if (!user) return null;

  return (
    <ConfigActionsProvider>
      <div className="app-shell">
        <Sidebar mobileOpen={mobileOpen} onCloseMobile={closeMobile} />
        <div className="app-main">
          <Topbar onOpenMobile={() => setMobileOpen(true)} onOpenPalette={() => setPaletteOpen(true)} />
          <PendingTray />
          <main className="page-container">
            <Outlet />
          </main>
        </div>
        <MobileBottomNav />
        <CommandPalette open={paletteOpen} onClose={closePalette} />
      </div>
    </ConfigActionsProvider>
  );
}
