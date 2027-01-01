import { Link, useRouterState } from "@tanstack/react-router";
import { ChevronLeft, ChevronRight, PanelLeftClose, X } from "lucide-react";
import { useEffect, useState } from "react";
import favicon from "../../assets/favicon.png";
import logo from "../../assets/logo.png";
import { navGroups } from "./nav";
import { useAuth } from "../../lib/auth";
import { useImportStatus } from "../../lib/queries";

export function Sidebar({
  mobileOpen,
  onCloseMobile,
}: {
  mobileOpen: boolean;
  onCloseMobile: () => void;
}) {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const { user } = useAuth();
  const importStatus = useImportStatus(user?.role === "superuser");
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem("yasuradns.sidebar") === "collapsed";
    } catch {
      return false;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem("yasuradns.sidebar", collapsed ? "collapsed" : "expanded");
    } catch {
      // ignore storage failures
    }
  }, [collapsed]);

  useEffect(() => {
    onCloseMobile();
  }, [pathname, onCloseMobile]);

  return (
    <>
      {mobileOpen && <div className="drawer-scrim" onClick={onCloseMobile} aria-hidden="true" />}
      <aside
        className={`app-sidebar${collapsed ? " collapsed" : ""}${mobileOpen ? " mobile-open" : ""}`}
        aria-label="Navigasi utama"
      >
        <div className="sidebar-brand">
          {collapsed ? (
            <img className="brand-mark" src={favicon} alt="YasuraDNS" />
          ) : (
            <div className="brand-text">
              <img className="brand-logo" src={logo} alt="YasuraDNS" />
              <span>Control Plane</span>
            </div>
          )}
          <button
            type="button"
            className="icon-btn sidebar-close-mobile"
            onClick={onCloseMobile}
            aria-label="Tutup navigasi"
          >
            <X size={18} />
          </button>
        </div>
        <nav className="sidebar-nav">
          {navGroups.map((group) => (
            <div className="nav-group" key={group.label}>
              {!collapsed && <div className="nav-group-label">{group.label}</div>}
              <div className="nav-group-items">
                {group.items.filter((item) => (!["Pengguna", "Keamanan", "Audit"].includes(item.label) || user?.role === "superuser") && (item.label !== "Impor" || importStatus.data?.visible)).map((item) => {
                  const Icon = item.icon;
                  const active = item.to === "/" ? pathname === "/" : Boolean(item.to && (pathname === item.to || pathname.startsWith(`${item.to}/`)));
                  if (item.disabled || !item.to) {
                    return (
                      <span
                        key={item.label}
                        className="nav-item disabled"
                        title={`${item.label} — belum tersedia`}
                        aria-disabled="true"
                      >
                        <Icon size={17} aria-hidden="true" />
                        {!collapsed && (
                          <>
                            <span className="nav-label">{item.label}</span>
                            <span className="nav-soon">belum tersedia</span>
                          </>
                        )}
                      </span>
                    );
                  }
                  return (
                    <Link
                      key={item.label}
                      to={item.to}
                      className={`nav-item${active ? " active" : ""}`}
                      title={collapsed ? item.label : undefined}
                    >
                      <Icon size={17} aria-hidden="true" />
                      {!collapsed && <span className="nav-label">{item.label}</span>}
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <button
            type="button"
            className="btn btn-ghost btn-sm collapse-btn"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? "Perluas navigasi" : "Ciutkan navigasi"}
          >
            {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
            {!collapsed && <span>Ciutkan</span>}
          </button>
        </div>
      </aside>
    </>
  );
}

export function NavToggleIcon() {
  return <PanelLeftClose size={18} />;
}
