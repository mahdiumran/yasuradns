import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { api } from "./api";
import type {
  AuditEntry,
  BlacklistResponse,
  BlocklistRunsResponse,
  BlocklistSourcesResponse,
  ClientsResponse,
  ConfigDiff,
  ConfigStatus,
  Fail2banSettings,
  Fail2banSettingsResponse,
  Fail2banStatus,
  Fail2banWhitelistRow,
  ForwarderTestResult,
  ForwardersResponse,
  HostsResponse,
  InspectorFavoriteDeleteResponse,
  InspectorFavoriteSaveResponse,
  InspectorFavoritesResponse,
  Job,
  LamanlabuhResponse,
  LockoutRow,
  ManagedUser,
  ManagedUsersResponse,
  Overview,
  PortChangeResult,
  PortsResponse,
  ResolversResponse,
  SessionRow,
  VersionRow,
  WhitelistResponse,
  ImportScan,
} from "./types";

export const queryKeys = {
  overview: ["overview"] as const,
  configStatus: ["config", "status"] as const,
  configDiff: ["config", "diff"] as const,
  versions: ["config", "versions"] as const,
  lamanlabuh: ["lamanlabuh"] as const,
  sessions: ["sessions"] as const,
  audit: ["audit"] as const,
  whitelist: ["protection", "whitelist"] as const,
  blacklist: ["protection", "blacklist"] as const,
  blocklistSources: ["protection", "blocklist", "sources"] as const,
  blocklistRuns: ["protection", "blocklist", "runs"] as const,
  clients: ["dns", "clients"] as const,
  forwarders: ["dns", "forwarders"] as const,
  resolvers: ["dns", "resolvers"] as const,
  hosts: ["dns", "hosts"] as const,
  inspectorFavorites: ["inspector", "favorites"] as const,
  users: ["users"] as const,
  lockouts: ["security", "lockouts"] as const,
  f2bBanned: ["security", "fail2ban", "banned"] as const,
  f2bWhitelist: ["security", "fail2ban", "whitelist"] as const,
  f2bSettings: ["security", "fail2ban", "settings"] as const,
};

export function useOverview() {
  return useQuery({
    queryKey: queryKeys.overview,
    queryFn: () => api<Overview>("/api/overview"),
    refetchInterval: 15_000,
  });
}

export function useConfigStatus(enabled = true) {
  return useQuery({
    queryKey: queryKeys.configStatus,
    queryFn: () => api<ConfigStatus>("/api/config/status"),
    refetchInterval: 15_000,
    enabled,
  });
}

export function useConfigDiff(enabled = true) {
  return useQuery({
    queryKey: queryKeys.configDiff,
    queryFn: () => api<ConfigDiff>("/api/config/diff"),
    enabled,
    staleTime: 0,
  });
}

export function useLamanlabuh() {
  return useQuery({
    queryKey: queryKeys.lamanlabuh,
    queryFn: () => api<LamanlabuhResponse>("/api/lamanlabuh"),
    staleTime: 0,
  });
}

export function useWhitelist() {
  return useQuery({
    queryKey: queryKeys.whitelist,
    queryFn: () => api<WhitelistResponse>("/api/whitelist"),
    staleTime: 0,
  });
}

export function useBlacklist() {
  return useQuery({
    queryKey: queryKeys.blacklist,
    queryFn: () => api<BlacklistResponse>("/api/blacklist"),
    staleTime: 0,
  });
}

export function useBlocklistSources() {
  return useQuery({
    queryKey: queryKeys.blocklistSources,
    queryFn: () => api<BlocklistSourcesResponse>("/api/blocklist/sources"),
    staleTime: 0,
  });
}

export function useBlocklistRuns(limit = 20) {
  return useQuery({
    queryKey: [...queryKeys.blocklistRuns, limit] as const,
    queryFn: () => api<BlocklistRunsResponse>(`/api/blocklist/runs?limit=${limit}`),
    staleTime: 0,
  });
}

export function useClients() {
  return useQuery({
    queryKey: queryKeys.clients,
    queryFn: () => api<ClientsResponse>("/api/clients"),
    staleTime: 0,
  });
}

export function useForwarders() {
  return useQuery({
    queryKey: queryKeys.forwarders,
    queryFn: () => api<ForwardersResponse>("/api/forwarders"),
    staleTime: 0,
  });
}

export function useResolvers() {
  return useQuery({
    queryKey: queryKeys.resolvers,
    queryFn: () => api<ResolversResponse>("/api/resolvers"),
    staleTime: 0,
  });
}

export function useHosts() {
  return useQuery({
    queryKey: queryKeys.hosts,
    queryFn: () => api<HostsResponse>("/api/hosts"),
    staleTime: 0,
  });
}

export function useInspectorFavorites() {
  return useQuery({
    queryKey: queryKeys.inspectorFavorites,
    queryFn: () => api<InspectorFavoritesResponse>("/api/inspector/favorites"),
    staleTime: 0,
  });
}

export function useVersions() {
  return useQuery({
    queryKey: queryKeys.versions,
    queryFn: () => api<VersionRow[]>("/api/config/versions"),
  });
}

export function useSessions() {
  return useQuery({
    queryKey: queryKeys.sessions,
    queryFn: () => api<SessionRow[]>("/api/account/sessions"),
  });
}

export function useAudit(limit = 100) {
  return useQuery({
    queryKey: [...queryKeys.audit, limit],
    queryFn: () => api<AuditEntry[]>(`/api/audit?limit=${limit}`),
  });
}

export function useDocs() {
  return useQuery({ queryKey: ["docs"], queryFn: () => api<{ markdown: string }>("/api/docs"), staleTime: Infinity });
}

export function useUsers() {
  return useQuery({
    queryKey: queryKeys.users,
    queryFn: () => api<ManagedUsersResponse>("/api/users"),
    staleTime: 0,
  });
}

export function useCreateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { username: string; password: string; role: ManagedUser["role"] }) =>
      api<ManagedUser>("/api/users", { method: "POST", body: JSON.stringify(input) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.users }),
  });
}

export function useUpdateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { id: number; role?: ManagedUser["role"]; disabled?: boolean }) => {
      const { id, ...body } = input;
      return api(`/api/users/${id}`, { method: "PATCH", body: JSON.stringify(body) });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.users }),
  });
}

export function useDeleteUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api(`/api/users/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.users }),
  });
}

export function useResetUserPassword() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { id: number; password: string }) =>
      api(`/api/users/${input.id}/reset-password`, {
        method: "POST",
        body: JSON.stringify({ password: input.password }),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.users }),
  });
}

export function useRevokeUserSessions() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api(`/api/users/${id}/sessions`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.users }),
  });
}

export function useSaveLamanlabuh() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { draftRevision: number; ips: { ip: string; enabled: boolean }[] }) =>
      api<LamanlabuhResponse>("/api/lamanlabuh", {
        method: "PUT",
        draftRevision: input.draftRevision,
        body: JSON.stringify({ ips: input.ips }),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.lamanlabuh, data);
      void invalidateConfig(qc);
    },
  });
}

export function useSaveClients() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      draftRevision: number;
      clients: { cidr: string; note?: string }[];
      lockoutConfirmation?: string;
    }) =>
      api<ClientsResponse>("/api/clients", {
        method: "PUT",
        draftRevision: input.draftRevision,
        body: JSON.stringify({
          clients: input.clients,
          ...(input.lockoutConfirmation ? { lockout_confirmation: input.lockoutConfirmation } : {}),
        }),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.clients, data);
      void invalidateConfig(qc);
    },
  });
}

export function useCreateForwarder() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      draftRevision: number;
      name: string;
      upstreams: string[];
      note?: string;
    }) =>
      api<ForwardersResponse>("/api/forwarders", {
        method: "POST",
        draftRevision: input.draftRevision,
        body: JSON.stringify({
          name: input.name,
          upstreams: input.upstreams,
          ...(input.note ? { note: input.note } : {}),
        }),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.forwarders, data);
      void invalidateConfig(qc);
    },
  });
}

export function useUpdateForwarder() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      id: number;
      draftRevision: number;
      name: string;
      upstreams: string[];
      note?: string;
    }) =>
      api<ForwardersResponse>(`/api/forwarders/${input.id}`, {
        method: "PATCH",
        draftRevision: input.draftRevision,
        body: JSON.stringify({
          name: input.name,
          upstreams: input.upstreams,
          note: input.note ?? "",
        }),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.forwarders, data);
      void invalidateConfig(qc);
    },
  });
}

export function useDeleteForwarder() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { id: number; draftRevision: number }) =>
      api<ForwardersResponse>(`/api/forwarders/${input.id}`, {
        method: "DELETE",
        draftRevision: input.draftRevision,
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.forwarders, data);
      void invalidateConfig(qc);
    },
  });
}

export function useTestUpstream() {
  return useMutation({
    mutationFn: (upstream: string) =>
      api<ForwarderTestResult>("/api/forwarders/test", {
        method: "POST",
        body: JSON.stringify({ upstream }),
      }),
  });
}

export function useSaveResolvers() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { draftRevision: number; resolvers: { addr: string }[] }) =>
      api<ResolversResponse>("/api/resolvers", {
        method: "PUT",
        draftRevision: input.draftRevision,
        body: JSON.stringify({ resolvers: input.resolvers }),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.resolvers, data);
      void invalidateConfig(qc);
    },
  });
}

export function useCreateHost() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      draftRevision: number;
      ip: string;
      names: string[];
      note?: string;
    }) =>
      api<HostsResponse>("/api/hosts", {
        method: "POST",
        draftRevision: input.draftRevision,
        body: JSON.stringify({
          ip: input.ip,
          names: input.names,
          ...(input.note ? { note: input.note } : {}),
        }),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.hosts, data);
      void invalidateConfig(qc);
    },
  });
}

export function useUpdateHost() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      id: number;
      draftRevision: number;
      ip: string;
      names: string[];
      note?: string;
    }) =>
      api<HostsResponse>(`/api/hosts/${input.id}`, {
        method: "PATCH",
        draftRevision: input.draftRevision,
        body: JSON.stringify({
          ip: input.ip,
          names: input.names,
          note: input.note ?? "",
        }),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.hosts, data);
      void invalidateConfig(qc);
    },
  });
}

export function useDeleteHost() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { id: number; draftRevision: number }) =>
      api<HostsResponse>(`/api/hosts/${input.id}`, {
        method: "DELETE",
        draftRevision: input.draftRevision,
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.hosts, data);
      void invalidateConfig(qc);
    },
  });
}

export function useSaveInspectorFavorite() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { domain: string; rrtype: string }) =>
      api<InspectorFavoriteSaveResponse>("/api/inspector/favorites", {
        method: "POST",
        body: JSON.stringify(input),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.inspectorFavorites, { favorites: data.favorites });
    },
  });
}

export function useDeleteInspectorFavorite() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) =>
      api<InspectorFavoriteDeleteResponse>(`/api/inspector/favorites/${id}`, {
        method: "DELETE",
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.inspectorFavorites, { favorites: data.favorites });
    },
  });
}

export async function invalidateProtection(qc: QueryClient) {
  await Promise.all([
    qc.invalidateQueries({ queryKey: queryKeys.whitelist }),
    qc.invalidateQueries({ queryKey: queryKeys.blacklist }),
    qc.invalidateQueries({ queryKey: queryKeys.blocklistSources }),
    qc.invalidateQueries({ queryKey: queryKeys.blocklistRuns }),
  ]);
}

export async function invalidateConfig(qc: QueryClient) {
  await Promise.all([
    qc.invalidateQueries({ queryKey: queryKeys.configStatus }),
    qc.invalidateQueries({ queryKey: queryKeys.configDiff }),
    qc.invalidateQueries({ queryKey: queryKeys.overview }),
    qc.invalidateQueries({ queryKey: queryKeys.versions }),
    qc.invalidateQueries({ queryKey: queryKeys.lamanlabuh }),
    qc.invalidateQueries({ queryKey: queryKeys.clients }),
    qc.invalidateQueries({ queryKey: queryKeys.forwarders }),
    qc.invalidateQueries({ queryKey: queryKeys.resolvers }),
    qc.invalidateQueries({ queryKey: queryKeys.hosts }),
    qc.invalidateQueries({ queryKey: queryKeys.audit }),
    invalidateProtection(qc),
  ]);
}

/** Refreshes the draft status and words the toast after saving: some settings change no file, so nothing is left to apply. */
export async function draftSavedMessage(qc: QueryClient, what: string): Promise<string> {
  await invalidateConfig(qc);
  return qc.getQueryData<ConfigStatus>(queryKeys.configStatus)?.pending === false
    ? `${what} tersimpan. Konfigurasi aktif tidak berubah, jadi tidak ada yang perlu diterapkan.`
    : `${what} disimpan ke draft`;
}

export function useJobPoll(jobId: string | null, enabled: boolean) {
  return useQuery({
    queryKey: ["job", jobId],
    queryFn: () => api<Job>(`/api/jobs/${jobId}`),
    enabled: Boolean(jobId) && enabled,
    refetchInterval: 1000,
  });
}

export function useLockouts() {
  return useQuery({
    queryKey: queryKeys.lockouts,
    queryFn: () => api<LockoutRow[]>("/api/security/lockouts"),
    refetchInterval: 15_000,
  });
}

export function useUnlockIP() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (ip: string) => api(`/api/security/lockouts/${encodeURIComponent(ip)}/unlock`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.lockouts }),
  });
}

export function useAddWhitelist() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { cidr: string; note?: string }) =>
      api("/api/security/fail2ban/whitelist", { method: "POST", body: JSON.stringify(input) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["security", "fail2ban"] }),
  });
}

export function useFail2banBanned() {
  return useQuery({
    queryKey: queryKeys.f2bBanned,
    queryFn: () => api<Fail2banStatus>("/api/security/fail2ban/banned"),
    refetchInterval: 15_000,
  });
}

export function useFail2banUnban() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (ip: string) => api("/api/security/fail2ban/unban", { method: "POST", body: JSON.stringify({ ip }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.f2bBanned }),
  });
}

export function useFail2banWhitelist() {
  return useQuery({
    queryKey: queryKeys.f2bWhitelist,
    queryFn: () => api<Fail2banWhitelistRow[]>("/api/security/fail2ban/whitelist"),
  });
}

export function useDeleteFail2banWhitelist() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api(`/api/security/fail2ban/whitelist/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.f2bWhitelist }),
  });
}

export function useFail2banSettings() {
  return useQuery({
    queryKey: queryKeys.f2bSettings,
    queryFn: () => api<Fail2banSettingsResponse>("/api/security/fail2ban/ssh-jail-settings"),
  });
}

export function useSaveFail2banSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: Fail2banSettings) =>
      api<Fail2banSettings>("/api/security/fail2ban/ssh-jail-settings", { method: "PUT", body: JSON.stringify(input) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["security", "fail2ban"] }),
  });
}

export function usePorts() {
  return useQuery({ queryKey: ["security", "ports"], queryFn: () => api<PortsResponse>("/api/security/ports") });
}

export function useChangePort(kind: "web" | "ssh") {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { port: number; confirm: string }) =>
      api<PortChangeResult>(`/api/security/${kind}-port`, { method: "PUT", body: JSON.stringify(input) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["security", "ports"] }),
  });
}

export interface MaintenanceActionResult {
  ok?: boolean;
  output?: string;
  job_id?: string;
  queued?: boolean;
  message?: string;
}

export function useMaintenanceAction() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ path, body }: { path: string; body?: unknown }) =>
      api<MaintenanceActionResult>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) }),
    onSuccess: () => qc.invalidateQueries(),
  });
}

export interface PanelUpdateInfo {
  current: string;
  configured: boolean;
  newer: boolean;
  latest?: { version: string; notes: string; published_at: string };
}

export interface PanelUpdateStatus {
  state?: "running" | "succeeded" | "failed";
  version?: string;
  message?: string;
  ts?: string;
}

export function usePanelUpdate(enabled: boolean) {
  return useQuery({
    queryKey: ["panel-update", "check"],
    queryFn: () => api<PanelUpdateInfo>("/api/update"),
    enabled,
    staleTime: 60 * 60 * 1000, // GitHub allows 60 anonymous requests per hour
    retry: false,
  });
}

// Keeps polling through the restart: a failed request leaves the last state ("running") in place.
export function usePanelUpdateStatus(enabled: boolean) {
  return useQuery({
    queryKey: ["panel-update", "status"],
    queryFn: () => api<PanelUpdateStatus>("/api/update/status"),
    enabled,
    retry: false,
    refetchInterval: (q) => (q.state.data?.state === "running" ? 3000 : false),
  });
}

export function useStartPanelUpdate() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (version: string) => api<PanelUpdateStatus>("/api/update", { method: "POST", body: JSON.stringify({ version, confirm: "UPDATE" }) }),
    onSuccess: (st) => qc.setQueryData(["panel-update", "status"], st),
  });
}

export function useImportStatus(enabled: boolean) {
  return useQuery({
    queryKey: ["import", "status"],
    queryFn: () => api<{ visible: boolean; imported: boolean }>("/api/import/status"),
    enabled,
    staleTime: 5 * 60_000,
  });
}

export function useImportScan() {
  // Every scan stores a report, so only scan on page entry or on request.
  return useQuery({
    queryKey: ["import", "scan"],
    queryFn: () => api<ImportScan>("/api/import/scan"),
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    retry: false,
  });
}

export function useStartImport() {
  return useMutation({
    mutationFn: ({ path, body }: { path: "apply" | "migrate"; body: Record<string, unknown> }) =>
      api<{ job_id: string }>(`/api/import/${path}`, { method: "POST", body: JSON.stringify(body) }),
  });
}
