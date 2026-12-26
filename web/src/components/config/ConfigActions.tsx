import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { api } from "../../lib/api";
import { ApplyDialog } from "./ApplyDialog";
import { DiffDialog } from "./DiffDialog";
import { JobLogDialog } from "../jobs/JobLogDialog";

interface ConfigActionsValue {
  openDiff: () => void;
  openApply: () => void;
  watchJob: (jobId: string) => void;
  closeJob: () => void;
  startApply: (restartConfirmed: boolean) => Promise<void>;
  modalOpen: boolean;
}

const ConfigActionsContext = createContext<ConfigActionsValue | null>(null);

export function ConfigActionsProvider({ children }: { children: ReactNode }) {
  const [diffOpen, setDiffOpen] = useState(false);
  const [applyOpen, setApplyOpen] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);

  const openDiff = useCallback(() => setDiffOpen(true), []);
  const openApply = useCallback(() => {
    setDiffOpen(false);
    setApplyOpen(true);
  }, []);
  const closeDiff = useCallback(() => setDiffOpen(false), []);
  const closeApply = useCallback(() => setApplyOpen(false), []);
  const watchJob = useCallback((id: string) => {
    setDiffOpen(false);
    setApplyOpen(false);
    setJobId(id);
  }, []);
  const closeJob = useCallback(() => setJobId(null), []);

  const startApply = useCallback(
    async (restartConfirmed: boolean) => {
      const res = await api<{ job_id: string }>("/api/config/apply", {
        method: "POST",
        body: JSON.stringify({ restart_confirmed: restartConfirmed }),
      });
      watchJob(res.job_id);
    },
    [watchJob],
  );

  const value = useMemo(
    () => ({
      openDiff,
      openApply,
      watchJob,
      closeJob,
      startApply,
      modalOpen: diffOpen || applyOpen || Boolean(jobId),
    }),
    [openDiff, openApply, watchJob, closeJob, startApply, diffOpen, applyOpen, jobId],
  );

  return (
    <ConfigActionsContext.Provider value={value}>
      {children}
      <DiffDialog open={diffOpen} onClose={closeDiff} />
      <ApplyDialog open={applyOpen} onClose={closeApply} />
      <JobLogDialog jobId={jobId} onClose={closeJob} />
    </ConfigActionsContext.Provider>
  );
}

export function useConfigActions(): ConfigActionsValue {
  const ctx = useContext(ConfigActionsContext);
  if (!ctx) throw new Error("useConfigActions must be used inside ConfigActionsProvider");
  return ctx;
}
