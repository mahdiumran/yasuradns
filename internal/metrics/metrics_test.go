package metrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/db"
)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// Task 1: the M1 schema already has every column the contract needs.
func TestSchemaHasMetricsColumns(t *testing.T) {
	d := openDB(t)
	cols := func(table string) map[string]bool {
		rows, err := d.Query(`SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		m := map[string]bool{}
		for rows.Next() {
			var n string
			_ = rows.Scan(&n)
			m[n] = true
		}
		return m
	}
	for _, c := range strings.Fields(strings.ReplaceAll(sampleCols, ",", " ")) {
		if !cols("metrics_samples")[c] {
			t.Errorf("metrics_samples lacks %s", c)
		}
	}
	for _, c := range []string{"ts", "interval_s", "queries", "allowed", "blocked", "cache_hits", "cache_miss", "resp_ms_p50", "resp_ms_p95", "resp_ms_p99", "live_clients", "rss_avg", "cpu_avg", "disk_used", "disk_total", "temp_avg"} {
		if !cols("metrics_rollup")[c] {
			t.Errorf("metrics_rollup lacks %s", c)
		}
	}
	if RawRetention != 7*24*time.Hour || MinuteRetention != 30*24*time.Hour || HourRetention != 365*24*time.Hour {
		t.Fatal("retention contract changed")
	}
}

const statsFixture = `thread0.num.queries=10
total.num.queries=1000
total.num.cachehits=600
total.num.cachemiss=400
total.num.recursivereplies=390
total.num.blacklist=200
num.query.tcp=20
num.answer.secure=50
num.answer.bogus=2
time.up=3600.5
time.elapsed=600.25
garbage line
histogram.000000.000000.to.000000.000001=0
histogram.000000.000512.to.000000.001024=600
histogram.000000.008192.to.000000.016384=400
`

func TestParseStats(t *testing.T) {
	rs, err := ParseStats(statsFixture)
	if err != nil {
		t.Fatal(err)
	}
	c := CountersFrom(rs)
	if c.Queries != 1000 || c.Blocked != 200 || c.CacheHits != 600 || c.CacheMiss != 400 || c.Recursion != 390 || c.DNSSEC != 52 || c.TCP != 20 || c.UDP != 980 || c.Elapsed != 600.25 {
		t.Fatalf("counters %+v", c)
	}
	if len(rs.Histogram) != 3 || rs.Get("time.up") != 3600.5 {
		t.Fatalf("parsed %+v", rs)
	}
	// 60% of mass in [0.512,1.024) ms: p50 interpolates inside it, p99 in the slow bucket.
	p50, p95, p99, ok := PercentilesFromHistogram(rs.Histogram)
	if !ok || p50 < 0.512 || p50 > 1.024 || p95 < 8.192 || p99 > 16.384 || p95 > p99 {
		t.Fatalf("pct %v %v %v %v", p50, p95, p99, ok)
	}
	if _, _, _, ok := PercentilesFromHistogram(nil); ok {
		t.Fatal("empty histogram must report not-ok")
	}
}

func TestParseStatsLegacyAndErrors(t *testing.T) {
	rs, err := ParseStats("thread0.num.queries=3\nthread1.num.queries=4\ntotal.num.queries=7\n")
	if err != nil || len(rs.Histogram) != 0 || rs.Get("total.num.queries") != 7 {
		t.Fatalf("legacy %+v %v", rs, err)
	}
	// total.* is derived from per-thread keys when missing
	if rs, err = ParseStats("thread0.num.queries=3\nthread1.num.queries=4\n"); err != nil || rs.Get("total.num.queries") != 7 {
		t.Fatalf("derive %+v %v", rs, err)
	}
	if _, err = ParseStats("time.up=5\n"); err == nil {
		t.Fatal("output without any query counter must be an error")
	}
	for _, bad := range []string{"", "error: connection refused\n", "\n\n"} {
		if _, err := ParseStats(bad); err == nil {
			t.Errorf("%q must be an error", bad)
		}
	}
}

func TestParseRequestList(t *testing.T) {
	rows := ParseRequestList("thread #0\n#   type cl name    seconds    module status\n  0 A IN example.com. 0.012 iterator wait for reply\nbad\n", 10)
	if len(rows) != 1 || rows[0].Name != "example.com" || rows[0].Thread != "0" || rows[0].Seconds != 0.012 {
		t.Fatalf("%+v", rows)
	}
	if _, ok := ClientsFromRows(rows); ok {
		t.Fatal("no client addresses present: must be unavailable")
	}
}

func TestDeltaWrapAndReset(t *testing.T) {
	if d, ok := Delta(100, 130); d != 30 || !ok {
		t.Fatal(d, ok)
	}
	if d, ok := Delta(100, 7); d != 7 || ok { // never negative
		t.Fatal(d, ok)
	}
	prev := Counters{Queries: 1000, Blocked: 100, Elapsed: 500}
	d, reset := Counters{Queries: 50, Blocked: 5, Elapsed: 10}.Sub(prev)
	if !reset || d.Queries != 50 || d.Blocked != 5 {
		t.Fatalf("elapsed reset: %+v %v", d, reset)
	}
	// one counter decreased, elapsed ok: only that field falls back
	d, reset = Counters{Queries: 1100, Blocked: 3, Elapsed: 560}.Sub(prev)
	if !reset || d.Queries != 100 || d.Blocked != 3 {
		t.Fatalf("field wrap: %+v %v", d, reset)
	}
}

type fakeStats struct {
	dumps []StatsDump
	err   error
	i     int
}

func (f *fakeStats) Dump(context.Context) (StatsDump, error) {
	if f.err != nil {
		return StatsDump{}, f.err
	}
	d := f.dumps[min(f.i, len(f.dumps)-1)]
	f.i++
	return d, nil
}

func dump(q, blocked int64, elapsed float64, fast, slow int64) StatsDump {
	txt := fmt.Sprintf("total.num.queries=%d\ntotal.num.blacklist=%d\ntotal.num.cachehits=%d\ntotal.num.cachemiss=%d\ntime.elapsed=%v\n"+
		"histogram.000000.000512.to.000000.001024=%d\nhistogram.000000.008192.to.000000.016384=%d\n", q, blocked, q/2, q/2, elapsed, fast, slow)
	rs, _ := ParseStats(txt)
	return StatsDump{Text: txt, Parsed: rs, ExtendedOK: true, UnboundOK: true}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestSamplerDeltasWrapAndIdempotence(t *testing.T) {
	d := openDB(t)
	clk := &clock{t: time.Date(2026, 12, 22, 10, 0, 5, 0, time.UTC)}
	src := &fakeStats{dumps: []StatsDump{
		dump(1000, 100, 100, 60, 40),
		dump(1600, 220, 160, 360, 240), // +600 q, +120 blocked
		dump(30, 3, 20, 20, 10),        // restart: elapsed went back
	}}
	s := &Sampler{DB: d, Stats: src, Now: clk.now}
	ctx := context.Background()

	m, err := s.Once(ctx) // baseline: stored with zero deltas
	if err != nil || !m.UnboundOK || m.TotalQueries != 0 {
		t.Fatalf("baseline %+v %v", m, err)
	}
	if again, _ := s.Once(ctx); again.At != m.At || src.i != 1 { // same minute: no second read, no state change
		t.Fatalf("not idempotent: %+v reads=%d", again, src.i)
	}
	clk.t = clk.t.Add(time.Minute)
	m, err = s.Once(ctx)
	if err != nil || m.TotalQueries != 600 || m.Blocked != 120 || m.Allowed != 480 || m.CacheHits != 300 || m.P50Ms == 0 || m.P99Ms < m.P50Ms {
		t.Fatalf("delta %+v %v", m, err)
	}
	clk.t = clk.t.Add(time.Minute)
	m, _ = s.Once(ctx)
	if m.TotalQueries != 30 || m.Blocked != 3 || m.TotalQueries < 0 {
		t.Fatalf("reset must use current value, got %+v", m)
	}
}

func TestSamplerUnboundDownIsExplicit(t *testing.T) {
	d := openDB(t)
	clk := &clock{t: time.Date(2026, 12, 22, 10, 0, 5, 0, time.UTC)}
	src := &fakeStats{err: errors.New("unbound_unavailable: connection refused")}
	s := &Sampler{DB: d, Stats: src, Now: clk.now}
	for i := 0; i < 3; i++ {
		if _, err := s.Once(context.Background()); err == nil {
			t.Fatal("must return the error")
		}
		clk.t = clk.t.Add(time.Minute)
	}
	var ok, n int
	if err := d.QueryRow(`SELECT count(*), sum(unbound_ok) FROM metrics_samples`).Scan(&n, &ok); err != nil || n != 3 || ok != 0 {
		t.Fatalf("rows=%d ok=%d %v", n, ok, err)
	}
	var ev int
	_ = d.QueryRow(`SELECT count(*) FROM events WHERE kind='sampler_error'`).Scan(&ev)
	if ev != 1 { // throttled
		t.Fatalf("events=%d want 1", ev)
	}
	// an unhealthy minute yields no rollup row: it stays a gap
	var r int
	_ = d.QueryRow(`SELECT count(*) FROM metrics_rollup`).Scan(&r)
	if r != 0 {
		t.Fatalf("rollup rows=%d", r)
	}
}

func TestSamplerGapBecomesBaseline(t *testing.T) {
	d := openDB(t)
	clk := &clock{t: time.Date(2026, 12, 22, 10, 0, 5, 0, time.UTC)}
	s := &Sampler{DB: d, Stats: &fakeStats{dumps: []StatsDump{dump(1000, 0, 100, 1, 1), dump(900000, 0, 5000, 1, 1)}}, Now: clk.now}
	_, _ = s.Once(context.Background())
	clk.t = clk.t.Add(time.Hour)
	if m, _ := s.Once(context.Background()); m.TotalQueries != 0 {
		t.Fatalf("hour-long gap must not be smeared into one minute: %+v", m)
	}
}

func insertRaw(t *testing.T, d *sql.DB, at time.Time, q, blocked int64, p50, p95, p99 float64, ok int) {
	t.Helper()
	_, err := d.Exec(`INSERT INTO metrics_samples(ts,queries,allowed,blocked,resp_ms_p50,resp_ms_p95,resp_ms_p99,live_clients,cpu_pct,unbound_ok) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		at.Format(TSFormat), q, q-blocked, blocked, p50, p95, p99, 3, 10, ok)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRollupExactIdempotentAndPrune(t *testing.T) {
	d := openDB(t)
	ctx := context.Background()
	h := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	insertRaw(t, d, h, 100, 10, 2, 5, 8, 1)
	insertRaw(t, d, h.Add(time.Minute), 300, 30, 4, 9, 20, 1)
	insertRaw(t, d, h.Add(2*time.Minute), 0, 0, 0, 0, 0, 0) // unhealthy: excluded
	insertRaw(t, d, h.Add(3*time.Hour), 7, 0, 1, 1, 1, 1)
	for i := 0; i < 2; i++ { // idempotent
		if err := Rollup(ctx, d, h, h.Add(4*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	var q, b int64
	var p50, p95, p99 float64
	if err := d.QueryRow(`SELECT queries,blocked,resp_ms_p50,resp_ms_p95,resp_ms_p99 FROM metrics_rollup WHERE interval_s=3600 AND ts=?`, h.Format(TSFormat)).Scan(&q, &b, &p50, &p95, &p99); err != nil {
		t.Fatal(err)
	}
	// p50 weighted by queries: (2*100+4*300)/400 = 3.5 ; p95/p99 max
	if q != 400 || b != 40 || p50 != 3.5 || p95 != 9 || p99 != 20 {
		t.Fatalf("hour %d %d %v %v %v", q, b, p50, p95, p99)
	}
	var n int
	_ = d.QueryRow(`SELECT count(*) FROM metrics_rollup WHERE interval_s=60`).Scan(&n)
	if n != 3 { // 2 healthy minutes at 10:00/10:01 + the 13:00 one; 10:02 stays a gap
		t.Fatalf("minute rows %d", n)
	}
	// prune: boundary row kept, older removed
	now := h.Add(3 * time.Hour)
	insertRaw(t, d, now.Add(-RawRetention), 1, 0, 0, 0, 0, 1)
	insertRaw(t, d, now.Add(-RawRetention-time.Minute), 1, 0, 0, 0, 0, 1)
	if err := Prune(ctx, d, now, DefaultRetention); err != nil {
		t.Fatal(err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM metrics_samples WHERE ts<?`, now.Add(-RawRetention).Format(TSFormat)).Scan(&n)
	if n != 0 {
		t.Fatalf("old raw rows left: %d", n)
	}
	_ = d.QueryRow(`SELECT count(*) FROM metrics_samples WHERE ts=?`, now.Add(-RawRetention).Format(TSFormat)).Scan(&n)
	if n != 1 {
		t.Fatal("boundary row must be kept")
	}
}

func TestSeriesRangesAndEmpty(t *testing.T) {
	d := openDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 10, 30, 0, 0, time.UTC)
	pts, _, _, err := Series(ctx, d, now, "24h", 0)
	if err != nil || pts == nil || len(pts) != 0 {
		t.Fatalf("empty range must be an empty non-nil slice: %v %v", pts, err)
	}
	for i := 0; i < 10; i++ {
		insertRaw(t, d, now.Add(-time.Duration(i)*time.Minute), 60, 6, 1, 2, 3, 1)
	}
	insertRaw(t, d, now.Add(-20*time.Minute), 0, 0, 0, 0, 0, 0)
	pts, spec, step, err := Series(ctx, d, now, "1h", 0)
	if err != nil || spec.Source != IntervalRaw || step != 60 || len(pts) != 11 {
		t.Fatalf("1h raw %d %v %v", len(pts), step, err)
	}
	gap := 0
	for _, p := range pts {
		if !p.UnboundOK {
			gap++
		}
	}
	if gap != 1 {
		t.Fatalf("unhealthy minute must surface as unbound_ok=false, got %d", gap)
	}
	if err := Rollup(ctx, d, now.Add(-time.Hour), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	pts, spec, _, _ = Series(ctx, d, now, "24h", 3600)
	if spec.Source != IntervalMinute || len(pts) != 1 || pts[0].TotalQueries != 600 {
		t.Fatalf("24h hourly downsample: %+v", pts)
	}
	for _, bad := range []int{30, 90, 7200} {
		if _, _, _, err := Series(ctx, d, now, "24h", bad); !errors.Is(err, ErrBadStep) {
			t.Errorf("step %d must be rejected, got %v", bad, err)
		}
	}
	if _, _, _, err := Series(ctx, d, now, "5y", 0); err == nil {
		t.Fatal("unknown range")
	}
}
