import { Link, useNavigate } from "@tanstack/react-router";
import { ChevronDown, LogOut, UserRound } from "lucide-react";
import { useAuth } from "../../lib/auth";

const roleLabel: Record<string, string> = {
  superuser: "Superuser",
  noc: "NOC",
  viewer: "Viewer",
};

export function UserMenu() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  if (!user) return null;
  const initials = user.username.slice(0, 2).toUpperCase();
  return (
    <details className="user-menu">
      <summary className="user-menu-trigger" aria-label="Menu pengguna">
        <span className="avatar" aria-hidden="true">
          {initials}
        </span>
        <span className="user-meta">
          <span className="user-name">{user.username}</span>
          <span className="user-role">{roleLabel[user.role] ?? user.role}</span>
        </span>
        <ChevronDown size={16} aria-hidden="true" />
      </summary>
      <div className="menu-popover">
        <div className="menu-user">
          <strong>{user.username}</strong>
          <span>{roleLabel[user.role] ?? user.role}</span>
        </div>
        <Link to="/account" className="menu-item">
          <UserRound size={16} /> Akun
        </Link>
        <button
          type="button"
          className="menu-item"
          onClick={async () => {
            await logout();
            void navigate({ to: "/login" });
          }}
        >
          <LogOut size={16} /> Keluar
        </button>
      </div>
    </details>
  );
}
