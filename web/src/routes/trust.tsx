import { useEffect, useRef, useState } from "react";
import { Search, SearchCheck } from "lucide-react";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { streamSSE } from "../lib/sse";
import type { Job, TrustLookupResult, TrustSearchResult } from "../lib/types";
import { TrustVerdict } from "../components/protection/TrustVerdict";
import { TrustSearchCap } from "../components/protection/TrustSearchCap";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Badge } from "../components/ui/badge";
import { formatDuration, formatNumber, isForbiddenError, errorMessage } from "../components/protection/utils";

const SEARCH_LIMIT = 100;
const SEARCH_TIMEOUT_MS = 10_000;
const TERMINAL = ["succeeded", "failed", "cancelled", "rolled_back"];

interface LogLine { seq: number; stream: string; text: string; }

export function TrustPage() {
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [domain, setDomain] = useState("");
  const [lookup, setLookup] = useState<TrustLookupResult | null>(null);
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupError, setLookupError] = useState("");
  const [keyword, setKeyword] = useState("");
  const [searchBusy, setSearchBusy] = useState(false);
  const [searchError, setSearchError] = useState("");
  const [job, setJob] = useState<Job | null>(null);
  const [results, setResults] = useState<string[]>([]);
  const [lines, setLines] = useState<LogLine[]>([]);
  const [streamError, setStreamError] = useState("");
  const seen = useRef(new Set<number>());
  const activeJob = useRef<string | null>(null);
  const controllers = useRef<AbortController[]>([]);

  const exactLookup = async () => {
    const value = domain.trim();
    if (!value) return;
    setLookupBusy(true); setLookupError(""); setLookup(null);
    try {
      const data = await api<TrustLookupResult>(`/api/trust/lookup?domain=${encodeURIComponent(value)}`);
      setLookup(data);
    } catch (err) { setLookupError(errorMessage(err, "Lookup domain gagal.")); }
    finally { setLookupBusy(false); }
  };

  const startSearch = async () => {
    if (!keyword.trim()) return;
    controllers.current.forEach((controller) => controller.abort());
    controllers.current = [];
    setSearchBusy(true); setSearchError(""); setStreamError(""); setResults([]); setLines([]); seen.current = new Set(); setJob(null);
    try {
      const started = await api<{ job_id: string; params?: { limit?: number } }>("/api/trust/search", {
        method: "POST",
        body: JSON.stringify({ query: keyword.trim(), limit: SEARCH_LIMIT, timeout_ms: SEARCH_TIMEOUT_MS }),
      });
      activeJob.current = started.job_id;
      const controller = new AbortController();
      controllers.current.push(controller);
      void streamSSE(`/api/jobs/${started.job_id}/stream`, {
        signal: controller.signal,
        onEvent(event) {
          if (event.event === "log") {
            try {
              const line = JSON.parse(event.data) as LogLine;
              if (seen.current.has(line.seq)) return;
              seen.current.add(line.seq);
              setLines((current) => [...current, line]);
              if (line.stream !== "stderr" && !line.text.startsWith("pencarian ")) setResults((current) => current.length < SEARCH_LIMIT ? [...current, line.text] : current);
            } catch { /* malformed log line */ }
          }
        },
        onError(err) { setStreamError(errorMessage(err, "Stream pencarian terputus.")); },
      });
      void pollJob(started.job_id);
    } catch (err) {
      if (isForbiddenError(err)) setSearchError("Pencarian job tidak diizinkan untuk peran Anda.");
      else setSearchError(errorMessage(err, "Tidak dapat memulai pencarian."));
      setSearchBusy(false);
    }
  };

  const pollJob = async (id: string) => {
    try {
      const next = await api<Job>(`/api/jobs/${id}`);
      if (activeJob.current !== id) return;
      setJob(next);
      if (TERMINAL.includes(next.status)) {
        const result = next.result as TrustSearchResult | undefined;
        if (result) setResults(result.results ?? []);
        setSearchBusy(false);
        return;
      }
      window.setTimeout(() => void pollJob(id), 1000);
    } catch (err) {
      setStreamError(errorMessage(err, "Status pencarian tidak dapat diperbarui."));
      setSearchBusy(false);
    }
  };

  useEffect(() => () => {
    activeJob.current = null;
    controllers.current.forEach((controller) => controller.abort());
  }, []);
  const result = job?.result as TrustSearchResult | undefined;
  const limit = result?.limit ?? SEARCH_LIMIT;
  const capped = result?.truncated ?? (results.length >= limit && Boolean(job && TERMINAL.includes(job.status)));
  const timedOut = result?.timed_out ?? false;
  const running = Boolean(job && !TERMINAL.includes(job.status));

  return (
    <div className="page-stack">
      <div className="page-header"><div><p className="eyebrow">Proteksi</p><h1>DB Trust+</h1><p className="page-description">Cek verdict domain secara langsung terhadap whitelist, blacklist lokal, dan CDB Komdigi; atau cari pola dalam snapshot trust.txt.</p></div><Badge tone={readOnly ? "neutral" : "info"}>{readOnly ? "Hanya baca" : "Lookup & pencarian"}</Badge></div>
      <Card>
        <CardHeader title="Lookup domain tepat" description="Pemeriksaan CDB dilakukan langsung; hasil memuat detail kecocokan dan urutan precedence." action={<SearchCheck size={18} className="muted-icon" />} />
        <CardBody>
          <form className="trust-lookup-form" onSubmit={(event) => { event.preventDefault(); void exactLookup(); }}>
            <Input aria-label="Domain untuk lookup" placeholder="mis. ads.example.com" mono value={domain} onChange={(event) => setDomain(event.target.value)} />
            <Button type="submit" variant="primary" loading={lookupBusy} disabled={!domain.trim()}><Search size={15} /> Periksa</Button>
          </form>
          {lookupError && <div className="alert alert-critical" role="alert">{lookupError}</div>}
          {lookupBusy && <Spinner label="Memeriksa domain..." />}
          {lookup && <TrustVerdict result={lookup} />}
          {!lookup && !lookupBusy && !lookupError && <div className="empty-state compact"><p>Masukkan domain untuk melihat verdict.</p></div>}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Pencarian kata kunci" description="Pencarian case-insensitive berjalan sebagai job streaming, dibatasi 100 hasil dan 10 detik." />
        <CardBody>
          <form className="trust-lookup-form" onSubmit={(event) => { event.preventDefault(); void startSearch(); }}>
            <Input aria-label="Kata kunci trust database" placeholder="mis. tracker atau ads" value={keyword} onChange={(event) => setKeyword(event.target.value)} maxLength={256} />
            <Button type="submit" variant="primary" loading={searchBusy} disabled={!keyword.trim() || readOnly}><Search size={15} /> Cari trust.txt</Button>
          </form>
          {readOnly && <p className="hint">Peran viewer dapat melakukan lookup, tetapi pencarian yang membuat job memerlukan peran yang dapat menulis.</p>}
          {searchError && <div className="alert alert-critical" role="alert">{searchError}</div>}
          {streamError && <div className="alert alert-warning" role="status">{streamError} Status job tetap diperiksa melalui API.</div>}
          {job && <div className="trust-search-status"><Badge tone={job.status === "succeeded" ? "success" : job.status === "failed" ? "critical" : "info"}>{job.status}</Badge><span className="hint">{formatNumber(result?.scanned)} baris dipindai · {formatDuration(result?.elapsed_ms)} · batas {formatNumber(limit)} hasil</span></div>}
          <TrustSearchCap limit={limit} truncated={capped} />
          {capped && <div className="alert alert-warning" role="status"><strong>Hasil mencapai batas {formatNumber(limit)}.</strong> Gunakan kata kunci lebih spesifik untuk melihat hasil berikutnya.</div>}
          {timedOut && <div className="alert alert-warning" role="status">Pencarian mencapai batas waktu {formatDuration(result?.timeout_ms)}. Hasil parsial di bawah tetap dapat ditinjau.</div>}
          {running && <Spinner label="Mencari dan menerima hasil secara bertahap..." />}
          {job?.status === "failed" && <div className="alert alert-critical">{job.error || "Pencarian gagal."}</div>}
          {job && !running && !capped && !timedOut && results.length === 0 && job.status === "succeeded" && <div className="empty-state compact"><p>Tidak ditemukan baris yang cocok.</p></div>}
          {results.length > 0 && <div className="trust-search-results"><div className="trust-search-results-heading"><strong>{formatNumber(results.length)} hasil</strong><span className="hint">maksimal {formatNumber(limit)}</span></div><ul>{results.map((line, index) => <li key={`${index}-${line}`}><code>{line}</code></li>)}</ul></div>}
          {lines.length > 0 && <details className="trust-search-log"><summary>Log job ({lines.length} baris)</summary><div className="log-terminal">{lines.map((line) => <div className={line.stream === "stderr" ? "log-line log-stderr" : "log-line"} key={line.seq}>{line.text}</div>)}</div></details>}
        </CardBody>
      </Card>
      <div className="note-row"><span aria-hidden="true">ⓘ</span><p>Urutan pemeriksaan: Whitelist → blacklist lokal → CDB Komdigi → diizinkan. Hasil yang berasal dari stream ditampilkan progresif; ketika job selesai, respons lengkap menjadi sumber kebenaran jumlah, status timeout, dan truncation.</p></div>
    </div>
  );
}
