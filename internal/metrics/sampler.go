package metrics

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// StatsSource reads Unbound statistics (helper stats.dump).
type StatsSource interface {
	Dump(ctx context.Context) (StatsDump, error)
}

// ClientsSource reads the live clients snapshot (helper stats.clients). Optional.
type ClientsSource interface {
	Clients(ctx context.Context) (ClientsSnapshot, error)
}

// Resources are host gauges. CPU is reported as cumulative jiffies so the
// sampler can compute a percentage against the previous run.
type Resources struct {
	RSSBytes            int64 // Unbound process RSS; 0 if not found
	CPUBusy, CPUTotal   uint64
	Load1               float64
	DiskUsed, DiskTotal int64
	TempC               *float64
}

// ResourceSource reads host resources. Optional.
type ResourceSource interface {
	Resources(ctx context.Context) (Resources, error)
}

const (
	stateKey = "metrics.state"
	errKey   = "metrics.err_event_at"
	// A previous cumulative reading older than this is not diffed: the delta
	// would smear an outage over one minute. The run becomes a new baseline.
	maxGap = 10 * time.Minute
	// errEventEvery throttles sampler_error events.
	errEventEvery = 15 * time.Minute
)

// state is persisted in settings between one-shot sampler runs.
type state struct {
	At       string   `json:"at"`
	C        Counters `json:"c"`
	CPUBusy  uint64   `json:"cpu_busy"`
	CPUTotal uint64   `json:"cpu_total"`
}

type Sampler struct {
	DB      *sql.DB
	Stats   StatsSource
	Clients ClientsSource
	Res     ResourceSource
	Now     func() time.Time
}

func (s *Sampler) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Once writes at most one row for the current minute and then rolls up and
// prunes. When Unbound cannot be read it still writes a row with unbound_ok=0
// (zero counters that explicitly are NOT "healthy") and returns the error.
func (s *Sampler) Once(ctx context.Context) (Sample, error) {
	at := s.now().Truncate(time.Minute)
	ts := at.Format(TSFormat)
	var exists int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM metrics_samples WHERE ts=?`, ts).Scan(&exists); err != nil {
		return Sample{}, err
	}
	if exists > 0 { // idempotent per minute bucket; do not advance state
		return scanSample(s.DB.QueryRowContext(ctx, `SELECT `+sampleCols+` FROM metrics_samples WHERE ts=?`, ts))
	}
	var st state
	_ = s.loadState(ctx, &st)
	smp := Sample{At: at}
	var res Resources
	if s.Res != nil {
		if r, err := s.Res.Resources(ctx); err == nil {
			res = r
		}
	}
	smp.RSSBytes, smp.Load1, smp.DiskUsed, smp.DiskTotal, smp.TempC = res.RSSBytes, res.Load1, res.DiskUsed, res.DiskTotal, res.TempC
	if st.CPUTotal > 0 && res.CPUTotal > st.CPUTotal && res.CPUBusy >= st.CPUBusy {
		smp.CPUPct = 100 * float64(res.CPUBusy-st.CPUBusy) / float64(res.CPUTotal-st.CPUTotal)
	}
	next := st
	next.CPUBusy, next.CPUTotal = res.CPUBusy, res.CPUTotal

	dump, derr := s.Stats.Dump(ctx)
	if derr == nil && !dump.UnboundOK {
		derr = errors.New("unbound tidak tersedia")
	}
	if derr != nil {
		if err := s.insert(ctx, smp); err != nil {
			return smp, err
		}
		s.errorEvent(ctx, at, derr)
		_ = s.saveState(ctx, next) // keep the counter baseline, refresh CPU only
		return smp, fmt.Errorf("stats unbound: %w", derr)
	}
	smp.UnboundOK = true
	cur := CountersFrom(dump.Parsed)
	if prevAt, err := time.Parse(time.RFC3339, st.At); err == nil && at.After(prevAt) && at.Sub(prevAt) <= maxGap {
		d, _ := cur.Sub(st.C)
		smp.TotalQueries, smp.Blocked = d.Queries, d.Blocked
		smp.Allowed = max(d.Queries-d.Blocked, 0)
		smp.BlocklistHits = d.Blocked // same Unbound counter (num.blacklist)
		smp.CacheHits, smp.CacheMisses, smp.RecursionCount, smp.DNSSEC = d.CacheHits, d.CacheMiss, d.Recursion, d.DNSSEC
		smp.TCPQueries, smp.UDPQueries = d.TCP, d.UDP
		smp.P50Ms, smp.P95Ms, smp.P99Ms, _ = PercentilesFromHistogram(d.Hist)
	}
	if s.Clients != nil {
		if cs, err := s.Clients.Clients(ctx); err == nil && cs.Available {
			smp.LiveClients = int64(len(cs.Clients))
		}
	}
	next.At, next.C = at.Format(time.RFC3339), cur
	if err := s.insert(ctx, smp); err != nil {
		return smp, err
	}
	if err := s.saveState(ctx, next); err != nil {
		return smp, err
	}
	// Rollups are recomputed from the last 2 h (exact, idempotent); pruning is cheap.
	if err := Rollup(ctx, s.DB, at.Add(-2*time.Hour), at.Add(time.Minute)); err != nil {
		return smp, err
	}
	return smp, Prune(ctx, s.DB, at, DefaultRetention)
}

func (s *Sampler) insert(ctx context.Context, m Sample) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO metrics_samples(`+sampleCols+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ts) DO NOTHING`,
		m.At.Format(TSFormat), m.TotalQueries, m.Allowed, m.Blocked, m.CacheHits, m.CacheMisses, m.RecursionCount, m.DNSSEC,
		m.TCPQueries, m.UDPQueries, m.P50Ms, m.P95Ms, m.P99Ms, m.LiveClients, m.RSSBytes, m.CPUPct, m.Load1,
		m.DiskUsed, m.DiskTotal, m.TempC, m.BlocklistHits, b2i(m.UnboundOK))
	return err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

const sampleCols = `ts,queries,allowed,blocked,cache_hits,cache_miss,recursion,dnssec,tcp_queries,udp_queries,resp_ms_p50,resp_ms_p95,resp_ms_p99,live_clients,rss,cpu_pct,load1,disk_used,disk_total,temp_c,blocklist_hits,unbound_ok`

func scanSample(sc interface{ Scan(...any) error }) (Sample, error) {
	var m Sample
	var ts string
	var ok int
	var temp sql.NullFloat64
	if err := sc.Scan(&ts, &m.TotalQueries, &m.Allowed, &m.Blocked, &m.CacheHits, &m.CacheMisses, &m.RecursionCount, &m.DNSSEC,
		&m.TCPQueries, &m.UDPQueries, &m.P50Ms, &m.P95Ms, &m.P99Ms, &m.LiveClients, &m.RSSBytes, &m.CPUPct, &m.Load1,
		&m.DiskUsed, &m.DiskTotal, &temp, &m.BlocklistHits, &ok); err != nil {
		return m, err
	}
	m.At, _ = time.Parse(TSFormat, ts)
	m.UnboundOK = ok == 1
	if temp.Valid {
		m.TempC = &temp.Float64
	}
	return m, nil
}

func (s *Sampler) loadState(ctx context.Context, st *state) error {
	var v string
	if err := s.DB.QueryRowContext(ctx, `SELECT v FROM settings WHERE k=?`, stateKey).Scan(&v); err != nil {
		return err
	}
	return json.Unmarshal([]byte(v), st)
}

func (s *Sampler) saveState(ctx context.Context, st state) error {
	b, _ := json.Marshal(st)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, stateKey, string(b))
	return err
}

// errorEvent writes a sampler_error event at most once per errEventEvery.
func (s *Sampler) errorEvent(ctx context.Context, at time.Time, cause error) {
	var last string
	_ = s.DB.QueryRowContext(ctx, `SELECT v FROM settings WHERE k=?`, errKey).Scan(&last)
	if t, err := time.Parse(time.RFC3339, last); err == nil && at.Sub(t) < errEventEvery {
		return
	}
	detail, _ := json.Marshal(map[string]string{"error": cause.Error()})
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO events(ts,kind,severity,title,detail_json) VALUES(?,?,?,?,?)`,
		at.Format(time.RFC3339Nano), "sampler_error", "warning", "Sampler statistik gagal membaca Unbound", string(detail))
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, errKey, at.Format(time.RFC3339))
}
