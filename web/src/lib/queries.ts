import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { api } from "./api";
import type {
  AuditEntry,
  BlacklistResponse,
  BlocklistRunsResponse,
  BlocklistSourcesResponse,
  ConfigDiff,
  ConfigStatus,
  Job,
  LamanlabuhResponse,
  Overview,
  SessionRow,
  VersionRow,
  WhitelistResponse,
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

export function useVersions() {
  return useQuery({
    queryKey: queryKeys.versions,
    queryFn: () => api<VersionRow[]>("/api/config/versions"),
  });
}

export function useSessions() {
  return useQuery({
    queryKey: queryKeys.sessions,
    queryFn: () => api<SessionRow[]>("/api/sessions"),
  });
}

export function useAudit() {
  return useQuery({
    queryKey: queryKeys.audit,
    queryFn: () => api<AuditEntry[]>("/api/audit?limit=100"),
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
    qc.invalidateQueries({ queryKey: queryKeys.audit }),
    invalidateProtection(qc),
  ]);
}

export function useJobPoll(jobId: string | null, enabled: boolean) {
  return useQuery({
    queryKey: ["job", jobId],
    queryFn: () => api<Job>(`/api/jobs/${jobId}`),
    enabled: Boolean(jobId) && enabled,
    refetchInterval: 1000,
  });
}
