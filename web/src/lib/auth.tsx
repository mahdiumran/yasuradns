import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { api, ApiError, notifyUnauthorized, onUnauthorized, setCSRFToken } from "./api";
import type { SessionResponse, User } from "./types";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  /** Resolves with an mfa token when a second factor is required (no session yet). */
  login: (username: string, password: string) => Promise<{ mfaToken?: string }>;
  login2fa: (mfaToken: string, code: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
  setUser: (user: User | null) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  const applySession = useCallback((s: SessionResponse | null) => {
    if (s) {
      setCSRFToken(s.csrf_token);
      setUser(s.user);
    } else {
      setCSRFToken(null);
      setUser(null);
    }
  }, []);

  const refresh = useCallback(async () => {
    try {
      const s = await api<SessionResponse>("/api/session");
      applySession(s);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        applySession(null);
      }
    } finally {
      setLoading(false);
    }
  }, [applySession]);

  useEffect(() => {
    void refresh();
    const off = onUnauthorized(() => applySession(null));
    return off;
  }, [applySession, refresh]);

  const login = useCallback(
    async (username: string, password: string) => {
      const s = await api<SessionResponse | { mfa_required: true; mfa_token: string }>("/api/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      if ("mfa_required" in s) return { mfaToken: s.mfa_token };
      applySession(s);
      return {};
    },
    [applySession],
  );

  const login2fa = useCallback(
    async (mfaToken: string, code: string) => {
      const s = await api<SessionResponse>("/api/login/2fa", {
        method: "POST",
        body: JSON.stringify({ mfa_token: mfaToken, code }),
      });
      applySession(s);
    },
    [applySession],
  );

  const logout = useCallback(async () => {
    try {
      await api("/api/logout", { method: "POST" });
    } catch {
      // Clearing local state is still the right outcome.
    }
    applySession(null);
    notifyUnauthorized();
  }, [applySession]);

  const value = useMemo(
    () => ({ user, loading, login, login2fa, logout, refresh, setUser }),
    [user, loading, login, login2fa, logout, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
