import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { api } from "./api";
import type {
  AuditEntry,
  ConfigDiff,
  ConfigStatus,
  Job,
  LamanlabuhResponse,
  Overview,
  SessionRow,
  VersionRow,
} from "./types";

export const queryKeys = {
  overview: ["overview"] as const,
  configStatus: ["config", "status"] as const,
  configDiff: ["config", "diff"] as const,
  versions: ["config", "versions"] as const,
  lamanlabuh: ["lamanlabuh"] as const,
  sessions: ["sessions"] as const,
  audit: ["audit"] as const,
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

export async function invalidateConfig(qc: QueryClient) {
  await Promise.all([
    qc.invalidateQueries({ queryKey: queryKeys.configStatus }),
    qc.invalidateQueries({ queryKey: queryKeys.configDiff }),
    qc.invalidateQueries({ queryKey: queryKeys.overview }),
    qc.invalidateQueries({ queryKey: queryKeys.versions }),
    qc.invalidateQueries({ queryKey: queryKeys.lamanlabuh }),
    qc.invalidateQueries({ queryKey: queryKeys.audit }),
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
