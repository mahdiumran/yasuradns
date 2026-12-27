package api

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/auth"
	"yasuradns/internal/helper"
	"yasuradns/internal/metrics"
	"yasuradns/internal/render"
)

// statsEnv wraps SimulatedEnv with a switch that makes unbound-control fail.
type statsEnv struct {
	*apply.SimulatedEnv
	down atomic.Bool
}

func (s *statsEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	if s.down.Load() && strings.HasSuffix(name, "unbound-control") {
		return "error: connection refused", errors.New("exit status 1")
	}
	return s.SimulatedEnv.Run(ctx, name, args...)
}

// statsLogin uses a deterministic clock (every read advances 1 s) so cached
// dumps expire and SSE deltas are stable.
func statsLogin(t *testing.T) (*testEnv, *statsEnv) {
	e := newTestEnv(t, true, true)
	var tick atomic.Int64
	base := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return base.Add(time.Duration(tick.Add(1)) * time.Second) }
	e.env.NowFn = clock
	e.srv.now = clock
	se := &statsEnv{SimulatedEnv: e.env}
	e.srv.Helper = helper.DirectCaller{Deps: helper.Deps{Env: se, DB: e.db, Paths: render.Paths{Root: e.root}}}
	e.srv.StatsInterval, e.srv.StatsHeartbeat = 20*time.Millisecond, 60*time.Millisecond
	e.mustLogin(t, "admin", "dev-test-admin-password")
	return e, se
}

func TestStatsLiveAndDegraded(t *testing.T) {
	e, se := statsLogin(t)
	st, env := e.do(t, "GET", "/api/stats", nil, nil)
	d := env["data"].(map[string]any)
	if st != 200 || d["unbound_ok"] != true || d["extended_ok"] != true || d["live"] == nil || d["degraded"] != nil {
		t.Fatalf("live %d %s", st, e.lastRaw)
	}
	if d["groups"].(map[string]any)["queries"] == nil {
		t.Fatalf("groups %s", e.lastRaw)
	}
	e.srv.resetLive()
	se.down.Store(true)
	_, env = e.do(t, "GET", "/api/stats", nil, nil)
	d = env["data"].(map[string]any)
	deg, _ := d["degraded"].(map[string]any)
	if d["unbound_ok"] != false || d["live"] != nil || deg["reason"] != "unbound_unavailable" {
		t.Fatalf("down must be explicit, not zeros: %s", e.lastRaw)
	}
	_, env = e.do(t, "GET", "/api/overview", nil, nil)
	ov := env["data"].(map[string]any)
	if ov["stats_available"] != false || ov["unbound"].(map[string]any)["status"] != "degraded" {
		t.Fatalf("overview %s", e.lastRaw)
	}
	_, env = e.do(t, "GET", "/api/stats/clients", nil, nil)
	if c := env["data"].(map[string]any); c["unbound_ok"] != false || c["available"] != false {
		t.Fatalf("clients %s", e.lastRaw)
	}
}

func TestMetricsEndpointsAndCSV(t *testing.T) {
	e, _ := statsLogin(t)
	st, env := e.do(t, "GET", "/api/metrics?range=24h", nil, nil)
	d := env["data"].(map[string]any)
	if st != 200 || d["empty"] != true || len(d["points"].([]any)) != 0 || d["source"] != "1m" {
		t.Fatalf("empty %d %s", st, e.lastRaw)
	}
	now := e.srv.now()
	for i := 0; i < 3; i++ {
		_, err := e.db.Exec(`INSERT INTO metrics_samples(ts,queries,allowed,blocked,unbound_ok) VALUES(?,?,?,?,1)`,
			now.Add(-time.Duration(i)*time.Minute).Truncate(time.Minute).Format(metrics.TSFormat), 60, 54, 6)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, env = e.do(t, "GET", "/api/metrics?range=1h", nil, nil)
	pts := env["data"].(map[string]any)["points"].([]any)
	if len(pts) != 3 || pts[0].(map[string]any)["queries"].(float64) != 60 {
		t.Fatalf("1h %s", e.lastRaw)
	}
	for _, bad := range []string{"/api/metrics?range=9y", "/api/metrics?range=1h&step=7", "/api/metrics?step=abc"} {
		if st, _ := e.do(t, "GET", bad, nil, nil); st != 400 {
			t.Errorf("%s status %d", bad, st)
		}
	}
	e.do(t, "GET", "/api/stats/export?range=1h", nil, nil)
	if !strings.HasPrefix(e.lastRaw, "ts,unbound_ok,queries,allowed,blocked") || strings.Count(e.lastRaw, "\n") != 4 {
		t.Fatalf("csv %q", e.lastRaw)
	}
	_, env = e.do(t, "GET", "/api/resources", nil, nil)
	if r := env["data"].(map[string]any); r["available"] != true {
		t.Fatalf("resources %s", e.lastRaw)
	}
}

func TestStatsResetConfirmAndRoles(t *testing.T) {
	e, _ := statsLogin(t)
	if st, env := e.do(t, "POST", "/api/stats/reset", map[string]string{"confirm": "RESET"}, nil); st != 400 || env["code"] != "confirmation_required" {
		t.Fatalf("wrong phrase accepted: %d %s", st, e.lastRaw)
	}
	if e.env.Ran("unbound-control", "flush_stats") {
		t.Fatal("must not reset without confirmation")
	}
	if st, _ := e.do(t, "POST", "/api/stats/reset", map[string]string{"confirm": statsResetPhrase}, nil); st != 200 || !e.env.Ran("unbound-control", "flush_stats") {
		t.Fatalf("reset %d %s", st, e.lastRaw)
	}
	if e.auditCount("stats.reset", "success") != 1 {
		t.Fatal("audit missing")
	}
	h, _ := auth.Hash("viewpass1")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('viewer1',?,'viewer',?,?)`, h, now, now)
	e.mustLogin(t, "viewer1", "viewpass1")
	for _, p := range []string{"/api/stats", "/api/metrics", "/api/resources", "/api/stats/clients", "/api/stats/export"} {
		if st, _ := e.do(t, "GET", p, nil, nil); st != 200 {
			t.Errorf("viewer GET %s = %d", p, st)
		}
	}
	if st, _ := e.do(t, "POST", "/api/stats/reset", map[string]string{"confirm": statsResetPhrase}, nil); st != 403 {
		t.Fatalf("viewer reset %d", st)
	}
	e.cookie = nil
	if st, _ := e.do(t, "GET", "/api/stats", nil, nil); st != 401 {
		t.Fatalf("anonymous %d", st)
	}
}

type sseEvent struct{ name, data string }

func readSSE(t *testing.T, e *testEnv, ctx context.Context) (<-chan sseEvent, http.Header) {
	return readSSEPath(t, e, ctx, "/api/stats/stream")
}

func readSSEPath(t *testing.T, e *testEnv, ctx context.Context, path string) (<-chan sseEvent, http.Header) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+path, nil)
	req.AddCookie(e.cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan sseEvent, 256)
	go func() {
		defer resp.Body.Close()
		defer close(ch)
		sc := bufio.NewScanner(resp.Body)
		var ev sseEvent
		for sc.Scan() {
			switch ln := sc.Text(); {
			case strings.HasPrefix(ln, "event: "):
				ev.name = strings.TrimPrefix(ln, "event: ")
			case strings.HasPrefix(ln, "data: "):
				ev.data = strings.TrimPrefix(ln, "data: ")
			case ln == "":
				select {
				case ch <- ev:
				default:
				}
				ev = sseEvent{}
			}
		}
	}()
	return ch, resp.Header
}

func next(t *testing.T, ch <-chan sseEvent, name string) sseEvent {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed waiting for %s", name)
			}
			if ev.name == name {
				return ev
			}
		case <-timeout:
			t.Fatalf("timeout waiting for %s", name)
		}
	}
}

func TestStatsStreamDeltasHeartbeatDegradedAndCleanup(t *testing.T) {
	e, se := statsLogin(t)
	ctx, cancel := context.WithCancel(context.Background())
	ch, hdr := readSSE(t, e, ctx)
	if hdr.Get("X-Accel-Buffering") != "no" || !strings.HasPrefix(hdr.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("headers %v", hdr)
	}
	first := next(t, ch, "stats")
	if !strings.Contains(first.data, `"baseline":true`) || !strings.Contains(first.data, `"qps":null`) {
		t.Fatalf("first event must be a baseline without rates: %s", first.data)
	}
	second := next(t, ch, "stats")
	if !strings.Contains(second.data, `"baseline":false`) || strings.Contains(second.data, `"qps":null`) || !strings.Contains(second.data, `"reset":false`) {
		t.Fatalf("second event must carry deltas: %s", second.data)
	}
	next(t, ch, "ping")
	se.down.Store(true)
	deg := next(t, ch, "degraded")
	if !strings.Contains(deg.data, "unbound_unavailable") {
		t.Fatalf("degraded %s", deg.data)
	}
	se.down.Store(false)
	if rec := next(t, ch, "stats"); !strings.Contains(rec.data, `"baseline":true`) {
		t.Fatalf("recovery must start a new baseline: %s", rec.data)
	}
	cancel() // client disconnect ends the handler: channel closes
	for range ch {
	}
}

func TestStatsResetHistorySuperuserOnly(t *testing.T) {
	e, _ := statsLogin(t)
	ts := e.srv.now().Truncate(time.Minute).Format(metrics.TSFormat)
	for _, q := range []string{`INSERT INTO metrics_samples(ts,queries) VALUES(?,60)`, `INSERT INTO metrics_rollup(ts,interval_s,queries) VALUES(?,60,60)`, `INSERT INTO metrics_rollup(ts,interval_s,queries) VALUES(?,3600,60)`} {
		if _, err := e.db.Exec(q, ts); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() (n int) {
		_ = e.db.QueryRow(`SELECT (SELECT count(*) FROM metrics_samples)+(SELECT count(*) FROM metrics_rollup)`).Scan(&n)
		return
	}
	reset := func(history bool) int {
		st, _ := e.do(t, "POST", "/api/stats/reset", map[string]any{"confirm": statsResetPhrase, "history": history}, nil)
		return st
	}
	h, _ := auth.Hash("nocpass12")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('noc1',?,'noc',?,?)`, h, now, now)
	e.mustLogin(t, "noc1", "nocpass12")
	if st := reset(true); st != 403 || rows() != 3 || e.env.Ran("unbound-control", "flush_stats") {
		t.Fatalf("noc history reset: %d rows=%d", st, rows())
	}
	if st := reset(false); st != 200 || rows() != 3 {
		t.Fatalf("counter-only reset must keep history: %d rows=%d", st, rows())
	}
	e.mustLogin(t, "admin", "dev-test-admin-password")
	if st := reset(true); st != 200 || rows() != 0 {
		t.Fatalf("superuser history reset: %d rows=%d", st, rows())
	}
}
