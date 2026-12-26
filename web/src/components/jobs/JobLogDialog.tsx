import { useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { api, ApiError } from "../../lib/api";
import { invalidateConfig } from "../../lib/queries";
import { streamSSE } from "../../lib/sse";
import type { Job } from "../../lib/types";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";

interface LogLine {
  seq: number;
  stream: string;
  text: string;
  ts?: string;
}

const statusLabels: Record<string, string> = {
  queued: "Menunggu",
  running: "Berjalan",
  succeeded: "Berhasil",
  failed: "Gagal (dikembalikan)",
  cancelled: "Dibatalkan",
  rolled_back: "Gagal (dikembalikan)",
};

const statusTone: Record<string, string> = {
  queued: "badge-neutral",
  running: "badge-info",
  succeeded: "badge-success",
  failed: "badge-critical",
  cancelled: "badge-critical",
  rolled_back: "badge-critical",
};

export function JobLogDialog({
  jobId,
  onClose,
  title = "Log penerapan",
  successMessage = "Konfigurasi berhasil diterapkan",
  failureMessage = "Penerapan konfigurasi gagal",
  keepOpen = false,
}: {
  jobId: string | null;
  onClose: () => void;
  title?: string;
  successMessage?: string;
  failureMessage?: string;
  keepOpen?: boolean;
}) {
  const [job, setJob] = useState<Job | null>(null);
  const [status, setStatus] = useState("queued");
  const [error, setError] = useState("");
  const [lines, setLines] = useState<LogLine[]>([]);
  const [streamError, setStreamError] = useState("");
  const qc = useQueryClient();
  const seen = useRef(new Set<number>());
  const logRef = useRef<HTMLDivElement | null>(null);
  const invalidatedFor = useRef<string | null>(null);
  const closeTimer = useRef<number | null>(null);

  useEffect(() => {
    if (!jobId) return;
    setJob(null);
    setStatus("queued");
    setError("");
    setLines([]);
    setStreamError("");
    seen.current = new Set();
    invalidatedFor.current = null;
    if (closeTimer.current) window.clearTimeout(closeTimer.current);

    const ctrl = new AbortController();
    let finished = false;

    const ingest = (ln: LogLine) => {
      if (seen.current.has(ln.seq)) return;
      seen.current.add(ln.seq);
      setLines((prev) => [...prev, ln]);
    };

    const applyTerminal = (nextStatus: string, errMsg?: string) => {
      if (finished) return;
      finished = true;
      setStatus(nextStatus);
      if (errMsg) setError(errMsg);
      if (invalidatedFor.current !== jobId) {
        invalidatedFor.current = jobId;
        void invalidateConfig(qc);
      }
      if (nextStatus === "succeeded") {
        toast.success(successMessage);
        if (!keepOpen) closeTimer.current = window.setTimeout(() => onClose(), 2000);
      } else {
        toast.error(failureMessage);
      }
    };

    void api<Job>(`/api/jobs/${jobId}`)
      .then((j) => {
        setJob(j);
        if (["succeeded", "failed", "cancelled", "rolled_back"].includes(j.status)) {
          applyTerminal(j.status, j.error);
        } else {
          setStatus(j.status);
        }
      })
      .catch(() => {
        // SSE stream will surface errors too.
      });

    void streamSSE(`/api/jobs/${jobId}/stream`, {
      signal: ctrl.signal,
      onEvent(ev) {
        if (ev.event === "log") {
          try {
            const parsed = JSON.parse(ev.data) as LogLine;
            ingest(parsed);
          } catch {
            ingest({ seq: Date.now(), stream: "stdout", text: ev.data });
          }
        } else if (ev.event === "done") {
          try {
            const done = JSON.parse(ev.data) as { status?: string; error?: string };
            if (done.status) applyTerminal(done.status, done.error);
          } catch {
            // ignore malformed done frame
          }
        }
      },
      onError(err) {
        setStreamError(err instanceof Error ? err.message : "Stream log terputus");
      },
    });

    const interval = window.setInterval(() => {
      if (finished) return;
      void api<Job>(`/api/jobs/${jobId}`)
        .then((j) => {
          setJob(j);
          if (["succeeded", "failed", "cancelled", "rolled_back"].includes(j.status)) {
            applyTerminal(j.status, j.error);
          }
        })
        .catch(() => undefined);
    }, 1000);

    return () => {
      ctrl.abort();
      window.clearInterval(interval);
      if (closeTimer.current) window.clearTimeout(closeTimer.current);
    };
  }, [jobId, onClose, qc]);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [lines]);

  const label = statusLabels[status] ?? status;
  const result = job?.result as { rolled_back?: boolean; revision?: number; activation?: string } | undefined;
  const open = Boolean(jobId);

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={title}
      description={jobId ? `Job ${jobId}` : undefined}
      wide
      footer={
        <Button variant="ghost" onClick={onClose}>
          Tutup
        </Button>
      }
    >
      <div className="job-status-row">
        <span className="job-status-label">Status</span>
        <span data-testid="job-status" className={`badge ${statusTone[status] ?? "badge-neutral"}`}>
          {label}
        </span>
        {result?.rolled_back && <span className="hint">Perubahan telah dikembalikan ke konfigurasi sebelumnya.</span>}
      </div>
      {error && <div className="alert alert-critical">{error}</div>}
      {streamError && !error && <div className="alert alert-warning">{streamError}</div>}
      <div className="log-terminal" ref={logRef} aria-label="Log job">
        {lines.length === 0 ? (
          <span className="log-empty">Menunggu log dari server...</span>
        ) : (
          lines.map((ln) => (
            <div key={ln.seq} className={ln.stream === "stderr" ? "log-line log-stderr" : "log-line"}>
              <span className="log-seq">{String(ln.seq).padStart(3, "0")}</span> {ln.text}
            </div>
          ))
        )}
      </div>
    </Dialog>
  );
}
