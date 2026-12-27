package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/authz"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
	"yasuradns/internal/metrics"
)

const statsResetPhrase = "RESET STATISTIK"

// liveTTL is how long one `stats_noreset` dump is shared between requests and
// SSE streams, so N open dashboards cost about one unbound-control exec/second.
const liveTTL = time.Second

type liveCache struct {
	mu   sync.Mutex
	at   time.Time
	dump metrics.StatsDump
	err  error
	cat  time.Time // clients snapshot
	cli  metrics.ClientsSnapshot
	cerr error
}

type degradedInfo struct {
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func asDegraded(err error) *degradedInfo {
	if err == nil {
		return nil
	}
	d := &degradedInfo{Reason: "unavailable", Message: err.Error()}
	var re *helper.RemoteError
	if errors.As(err, &re) && re.Code != "" {
		d.Reason, d.Message = re.Code, re.Message
	}
	return d
}

// liveDump returns a recent Unbound dump (<=1 s old) and when it was taken.
func (s *Server) liveDump(ctx context.Context) (metrics.StatsDump, time.Time, error) {
	c := &s.live
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && s.now().Sub(c.at) < liveTTL {
		return c.dump, c.at, c.err
	}
	if s.Helper == nil {
		c.dump, c.err = metrics.StatsDump{}, &helper.RemoteError{Code: "helper_unavailable", Message: "helper tidak tersedia"}
	} else {
		var d metrics.StatsDump
		if err := s.Helper.Call(ctx, helper.OpStatsDump, struct{}{}, &d); err != nil {
			c.dump, c.err = metrics.StatsDump{}, err
		} else {
			c.dump, c.err = d, nil
		}
	}
	c.at = s.now()
	return c.dump, c.at, c.err
}

func (s *Server) liveClients(ctx context.Context) (metrics.ClientsSnapshot, error) {
	c := &s.live
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cat.IsZero() && s.now().Sub(c.cat) < liveTTL {
		return c.cli, c.cerr
	}
	if s.Helper == nil {
		c.cli, c.cerr = metrics.ClientsSnapshot{}, &helper.RemoteError{Code: "helper_unavailable", Message: "helper tidak tersedia"}
	} else {
		var v metrics.ClientsSnapshot
		if err := s.Helper.Call(ctx, helper.OpStatsClients, struct{}{}, &v); err != nil {
			c.cli, c.cerr = metrics.ClientsSnapshot{}, err
		} else {
			c.cli, c.cerr = v, nil
		}
	}
	c.cat = s.now()
	return c.cli, c.cerr
}

func (s *Server) resetLive() {
	s.live.mu.Lock()
	s.live.at, s.live.cat = time.Time{}, time.Time{}
	s.live.mu.Unlock()
}

func ratio(num, den int64) *float64 {
	if den <= 0 {
		return nil
	}
	v := float64(num) / float64(den)
	return &v
}

// groupStats files Unbound counters into UI groups; per-thread keys are skipped.
func groupStats(rs metrics.RawStats) map[string]map[string]float64 {
	g := map[string]map[string]float64{}
	for k, v := range rs.Values {
		if strings.HasPrefix(k, "thread") {
			continue
		}
		name := "other"
		switch {
		case strings.HasPrefix(k, "total.num."):
			name = "queries"
		case strings.HasPrefix(k, "num.query.type."):
			name = "query_types"
		case strings.HasPrefix(k, "num.answer.rcode"):
			name = "rcodes"
		case strings.HasPrefix(k, "num.answer.") || strings.HasPrefix(k, "num.rrset.bogus"):
			name = "dnssec"
		case strings.HasPrefix(k, "num.query."):
			name = "transport"
		case strings.HasPrefix(k, "mem."):
			name = "memory"
		case strings.HasPrefix(k, "time.") || strings.HasPrefix(k, "total.recursion.") || strings.HasPrefix(k, "total.requestlist."):
			name = "time"
		}
		if g[name] == nil {
			g[name] = map[string]float64{}
		}
		g[name][k] = v
	}
	return g
}

type liveTotals struct {
	Queries    int64    `json:"queries"`
	Blocked    int64    `json:"blocked"`
	Allowed    int64    `json:"allowed"`
	CacheHits  int64    `json:"cache_hits"`
	CacheMiss  int64    `json:"cache_miss"`
	HitRatio   *float64 `json:"cache_hit_ratio"`
	Recursion  int64    `json:"recursion"`
	DNSSEC     int64    `json:"dnssec"`
	TCP        int64    `json:"tcp"`
	UDP        int64    `json:"udp"`
	UptimeS    float64  `json:"uptime_s"`
	ElapsedS   float64  `json:"elapsed_s"`
	BlacklistK bool     `json:"blocked_supported"`
}

func totalsFrom(rs metrics.RawStats) liveTotals {
	c := metrics.CountersFrom(rs)
	return liveTotals{Queries: c.Queries, Blocked: c.Blocked, Allowed: max(c.Queries-c.Blocked, 0), CacheHits: c.CacheHits,
		CacheMiss: c.CacheMiss, HitRatio: ratio(c.CacheHits, c.CacheHits+c.CacheMiss), Recursion: c.Recursion, DNSSEC: c.DNSSEC,
		TCP: c.TCP, UDP: c.UDP, UptimeS: rs.Get("time.up"), ElapsedS: c.Elapsed, BlacklistK: rs.Has("total.num.blacklist")}
}

// GET /api/stats
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	latest, err := metrics.Latest(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat statistik")
		return
	}
	out := map[string]any{"unbound_ok": false, "degraded": nil, "extended_ok": false, "live": nil, "groups": map[string]any{}, "latest": latest}
	dump, _, derr := s.liveDump(ctx)
	if derr != nil {
		out["degraded"] = asDegraded(derr)
	} else {
		out["unbound_ok"], out["extended_ok"] = true, dump.ExtendedOK
		out["live"], out["groups"] = totalsFrom(dump.Parsed), groupStats(dump.Parsed)
	}
	httpx.WriteData(w, http.StatusOK, out, nil)
}

// liveEvent is the payload of SSE event `stats`. Rate/percentile fields are
// null on the baseline event, after a reset-less gap, or when unsupported.
type liveEvent struct {
	TS            string   `json:"ts"`
	Baseline      bool     `json:"baseline"`
	Reset         bool     `json:"reset"`
	IntervalS     *float64 `json:"interval_s"`
	TotalQueries  int64    `json:"total_queries"`
	TotalBlocked  int64    `json:"total_blocked"`
	QPS           *float64 `json:"qps"`
	BlockedPerS   *float64 `json:"blocked_per_s"`
	AllowedPerS   *float64 `json:"allowed_per_s"`
	CacheHitRatio *float64 `json:"cache_hit_ratio"`
	P50Ms         *float64 `json:"p50_ms"`
	P95Ms         *float64 `json:"p95_ms"`
	P99Ms         *float64 `json:"p99_ms"`
	ExtendedOK    bool     `json:"extended_ok"`
	LiveClients   *int     `json:"live_clients"`
	ActiveReqs    *int     `json:"active_requests"`
}

func (s *Server) streamIntervals() (tick, heartbeat time.Duration) {
	tick, heartbeat = s.StatsInterval, s.StatsHeartbeat
	if tick <= 0 {
		tick = 2 * time.Second
	}
	if heartbeat <= 0 {
		heartbeat = 15 * time.Second
	}
	return
}

// GET /api/stats/stream (SSE). Events: `stats`, `degraded`, `ping`.
func (s *Server) handleStatsStream(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "streaming tidak didukung")
		return
	}
	ctx := r.Context()
	httpx.SSEHeaders(w)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	emit := func(event string, v any) {
		b, _ := json.Marshal(v)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		flusher.Flush()
	}
	tickD, hbD := s.streamIntervals()
	tick, hb := time.NewTicker(tickD), time.NewTicker(hbD)
	defer tick.Stop()
	defer hb.Stop()

	var prev *metrics.Counters
	var prevAt time.Time
	var degradedKey string
	var cli *metrics.ClientsSnapshot
	var cliAt time.Time
	poll := func() {
		dump, at, err := s.liveDump(ctx)
		if err != nil {
			if d := asDegraded(err); d.Reason+d.Message != degradedKey {
				degradedKey = d.Reason + d.Message
				emit("degraded", d)
			}
			prev = nil // no diff across an outage: next success is a new baseline
			return
		}
		degradedKey = ""
		if prev != nil && !at.After(prevAt) {
			return // same cached dump
		}
		cur := metrics.CountersFrom(dump.Parsed)
		ev := liveEvent{TS: at.UTC().Format(time.RFC3339Nano), Baseline: prev == nil, TotalQueries: cur.Queries, TotalBlocked: cur.Blocked, ExtendedOK: dump.ExtendedOK}
		if prev != nil {
			if dt := at.Sub(prevAt).Seconds(); dt > 0 {
				d, reset := cur.Sub(*prev)
				f := func(n int64) *float64 { v := float64(n) / dt; return &v }
				ev.Reset, ev.IntervalS = reset, &dt
				ev.QPS, ev.BlockedPerS, ev.AllowedPerS = f(d.Queries), f(d.Blocked), f(max(d.Queries-d.Blocked, 0))
				ev.CacheHitRatio = ratio(d.CacheHits, d.CacheHits+d.CacheMiss)
				if p50, p95, p99, ok := metrics.PercentilesFromHistogram(d.Hist); ok {
					ev.P50Ms, ev.P95Ms, ev.P99Ms = &p50, &p95, &p99
				}
			}
		}
		if cli == nil || at.Sub(cliAt) >= 5*time.Second {
			if c, cerr := s.liveClients(ctx); cerr == nil {
				cli, cliAt = &c, at
			} else {
				cli = nil
			}
		}
		if cli != nil {
			n := len(cli.Requests)
			ev.ActiveReqs = &n
			if cli.Available {
				c := len(cli.Clients)
				ev.LiveClients = &c
			}
		}
		prev, prevAt = &cur, at
		emit("stats", ev)
	}
	poll()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			poll()
		case <-hb.C:
			emit("ping", map[string]any{})
		}
	}
}

// GET /api/stats/clients
func (s *Server) handleStatsClients(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	snap, err := s.liveClients(r.Context())
	if err != nil {
		httpx.WriteData(w, http.StatusOK, map[string]any{"unbound_ok": false, "available": false, "degraded": asDegraded(err),
			"clients": []any{}, "requests": []any{}}, nil)
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"unbound_ok": true, "available": snap.Available, "degraded": nil,
		"clients": snap.Clients, "requests": snap.Requests}, nil)
}

func (s *Server) seriesFromQuery(w http.ResponseWriter, r *http.Request) (pts []metrics.Sample, rng string, step int, source string, ok bool) {
	rng = r.URL.Query().Get("range")
	if rng == "" {
		rng = "24h"
	}
	if v := r.URL.Query().Get("step"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "step harus bilangan bulat detik")
			return nil, "", 0, "", false
		}
		step = n
	}
	pts, spec, step, err := metrics.Series(r.Context(), s.DB, s.now(), rng, step)
	switch {
	case errors.Is(err, metrics.ErrBadStep):
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", err.Error())
		return nil, "", 0, "", false
	case err != nil && strings.HasPrefix(err.Error(), "rentang tidak dikenal"):
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", err.Error()+" (pilih 1h, 24h, 7d, 30d, 1y)")
		return nil, "", 0, "", false
	case err != nil:
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat metrik")
		return nil, "", 0, "", false
	}
	source = map[int]string{metrics.IntervalRaw: "raw", metrics.IntervalMinute: "1m", metrics.IntervalHour: "1h"}[spec.Source]
	return pts, rng, step, source, true
}

// GET /api/metrics?range=1h|24h|7d|30d|1y&step=<seconds>
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	pts, rng, step, source, ok := s.seriesFromQuery(w, r)
	if !ok {
		return
	}
	hasClients := false
	for _, p := range pts {
		hasClients = hasClients || p.LiveClients > 0
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"range": rng, "step": step, "source": source, "empty": len(pts) == 0,
		"has_clients": hasClients, "points": pts}, nil)
}

// GET /api/stats/export?range=&step= (CSV)
func (s *Server) handleStatsExport(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	pts, rng, _, _, ok := s.seriesFromQuery(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="yasuradns-metrics-`+rng+`.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ts", "unbound_ok", "queries", "allowed", "blocked", "cache_hits", "cache_miss", "recursion", "dnssec",
		"tcp_queries", "udp_queries", "p50_ms", "p95_ms", "p99_ms", "live_clients", "rss", "cpu_pct", "load1", "disk_used", "disk_total", "temp_c"})
	i := func(n int64) string { return strconv.FormatInt(n, 10) }
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }
	for _, p := range pts {
		temp := ""
		if p.TempC != nil {
			temp = f(*p.TempC)
		}
		_ = cw.Write([]string{p.At.UTC().Format(time.RFC3339), strconv.FormatBool(p.UnboundOK), i(p.TotalQueries), i(p.Allowed), i(p.Blocked),
			i(p.CacheHits), i(p.CacheMisses), i(p.RecursionCount), i(p.DNSSEC), i(p.TCPQueries), i(p.UDPQueries), f(p.P50Ms), f(p.P95Ms),
			f(p.P99Ms), i(p.LiveClients), i(p.RSSBytes), f(p.CPUPct), f(p.Load1), i(p.DiskUsed), i(p.DiskTotal), temp})
	}
	cw.Flush()
}

// POST /api/stats/reset {"confirm":"RESET STATISTIK","history":false}
// history also deletes the stored chart data, which cannot be undone: superuser only.
func (s *Server) handleStatsReset(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Confirm string `json:"confirm"`
		History bool   `json:"history"`
	}
	if decodeOptionalJSON(r, &body) != nil || body.Confirm != statsResetPhrase {
		httpx.WriteProblem(w, http.StatusBadRequest, "confirmation_required", "ketik "+statsResetPhrase+" untuk mengonfirmasi reset statistik")
		return
	}
	if body.History && !authz.Require(sess.Role, authz.PermMaintenanceDestructive) {
		httpx.WriteProblem(w, http.StatusForbidden, "forbidden", "hanya superuser yang dapat menghapus riwayat grafik")
		return
	}
	if s.Helper == nil {
		httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", f2bNoHelper)
		return
	}
	var res helper.StatsResetResult
	err := s.Helper.Call(r.Context(), helper.OpStatsReset, helper.StatsResetInput{Confirm: true}, &res)
	s.resetLive()
	if err != nil {
		s.audit(r, sess, "stats.reset", "stats", "unbound", "Reset statistik gagal: "+err.Error(), "", "failure")
		httpx.WriteProblem(w, http.StatusBadGateway, "stats_reset_failed", "reset statistik gagal: "+err.Error())
		return
	}
	summary := "Counter statistik Unbound direset (riwayat tersimpan tidak dihapus)"
	if body.History {
		if err := metrics.Clear(r.Context(), s.DB); err != nil {
			s.audit(r, sess, "stats.reset", "stats", "history", "Counter direset, tetapi hapus riwayat grafik gagal: "+err.Error(), "", "failure")
			httpx.WriteProblem(w, http.StatusInternalServerError, "stats_history_failed", "counter sudah direset, tetapi riwayat grafik gagal dihapus")
			return
		}
		summary = "Counter statistik Unbound direset dan riwayat grafik dihapus"
	}
	s.audit(r, sess, "stats.reset", "stats", "unbound", summary, "", "success")
	s.maintEvent(r.Context(), "stats.reset", "info", "Statistik Unbound direset", map[string]string{"by": sess.Username})
	httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true}, nil)
}

// resourcesFrom builds the resource gauges of the newest sample. A sample
// older than staleAfter (or missing) is flagged so the UI shows "tidak tersedia".
const staleAfter = 3 * time.Minute

func (s *Server) latestResources(ctx context.Context) map[string]any {
	l, err := metrics.Latest(ctx, s.DB)
	if err != nil || l == nil {
		return map[string]any{"available": false, "stale": true, "ts": nil, "cpu_pct": 0, "rss": 0, "load1": 0, "disk_used": 0, "disk_total": 0, "temp_c": nil}
	}
	return map[string]any{"available": true, "stale": s.now().Sub(l.At) > staleAfter, "ts": l.At, "cpu_pct": l.CPUPct, "rss": l.RSSBytes,
		"load1": l.Load1, "disk_used": l.DiskUsed, "disk_total": l.DiskTotal, "temp_c": l.TempC, "unbound_ok": l.UnboundOK}
}

// GET /api/resources
func (s *Server) handleResources(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	httpx.WriteData(w, http.StatusOK, s.latestResources(r.Context()), nil)
}

// overviewMetrics supplies the live parts of GET /api/overview. Unavailable
// data is flagged (stats_available=false, unbound.status=degraded) and the
// numeric fields stay 0 only alongside that flag.
func (s *Server) overviewMetrics(ctx context.Context) map[string]any {
	out := map[string]any{"qps": 0, "blocked_today": 0, "stats_available": false,
		"unbound": map[string]any{"status": "degraded", "supervised": true}, "resources": s.latestResources(ctx)}
	if dump, _, err := s.liveDump(ctx); err != nil {
		out["unbound"] = map[string]any{"status": "degraded", "supervised": true, "degraded": asDegraded(err)}
	} else {
		out["unbound"] = map[string]any{"status": "ok", "supervised": true, "uptime_s": dump.Parsed.Get("time.up"), "extended_ok": dump.ExtendedOK}
		out["stats_available"] = true
	}
	if l, err := metrics.Latest(ctx, s.DB); err == nil && l != nil && l.UnboundOK && s.now().Sub(l.At) <= staleAfter {
		out["qps"] = float64(l.TotalQueries) / 60
	}
	var blocked int64
	_ = s.DB.QueryRowContext(ctx, `SELECT COALESCE(sum(blocked),0) FROM metrics_rollup WHERE interval_s=? AND ts>=?`,
		metrics.IntervalMinute, s.now().UTC().Add(-24*time.Hour).Format(metrics.TSFormat)).Scan(&blocked)
	out["blocked_today"] = blocked
	return out
}
