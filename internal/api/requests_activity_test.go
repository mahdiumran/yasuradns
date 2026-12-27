package api

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/audit"
)

func TestParseQueryLine(t *testing.T) {
	q := parseQueryLine("[1703242800] unbound[12:0] info: 192.0.2.10 Example.com. AAAA IN")
	if q.Client != "192.0.2.10" || q.Name != "Example.com" || q.Type != "AAAA" || q.Class != "IN" || q.TS != "2023-12-22T11:00:00Z" || q.Raw != "" {
		t.Fatalf("%+v", q)
	}
	if q := parseQueryLine("garbage line"); q.Raw != "garbage line" || q.Name != "" {
		t.Fatalf("unparsable must keep raw: %+v", q)
	}
}

func enableStreaming(t *testing.T, e *testEnv) string {
	t.Helper()
	if st, _ := e.do(t, "PUT", "/api/options", map[string]any{"query_streaming_enabled": true}, map[string]string{"X-Draft-Revision": "0"}); st != 200 {
		t.Fatalf("put %d %s", st, e.lastRaw)
	}
	_, env := e.do(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": true}, nil)
	if job := e.waitJob(t, env["data"].(map[string]any)["job_id"].(string)); job["status"] != "succeeded" {
		t.Fatalf("apply %v", job)
	}
	p := filepath.Join(e.root, "var/log/yasuradns-queries.log")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRequestsSnapshotOKAndDegraded(t *testing.T) {
	e, se := statsLogin(t)
	st, env := e.do(t, "GET", "/api/requests/snapshot", nil, nil)
	d := env["data"].(map[string]any)
	if st != 200 || d["unbound_ok"] != true || d["degraded"] != nil || len(d["requests"].([]any)) == 0 {
		t.Fatalf("ok %d %s", st, e.lastRaw)
	}
	if d["streaming"].(map[string]any)["enabled"] != false {
		t.Fatalf("streaming default off: %s", e.lastRaw)
	}
	e.srv.resetLive()
	se.down.Store(true)
	_, env = e.do(t, "GET", "/api/requests/snapshot", nil, nil)
	d = env["data"].(map[string]any)
	if d["unbound_ok"] != false || d["degraded"].(map[string]any)["reason"] != "unbound_unavailable" || len(d["requests"].([]any)) != 0 {
		t.Fatalf("degraded %s", e.lastRaw)
	}
}

func TestRequestsStreamDisabledThenEnabled(t *testing.T) {
	e, _ := statsLogin(t)
	ctx, cancel := context.WithCancel(context.Background())
	ch, hdr := readSSEPath(t, e, ctx, "/api/requests/stream")
	if hdr.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("headers %v", hdr)
	}
	ev := next(t, ch, "status")
	if !strings.Contains(ev.data, `"enabled":false`) || !strings.Contains(ev.data, reqDisabled) {
		t.Fatalf("status %s", ev.data)
	}
	next(t, ch, "ping") // heartbeat while disabled
	cancel()
	for range ch { // stream must close on disconnect
	}

	p := enableStreaming(t, e)
	if b, _ := os.ReadFile(filepath.Join(e.root, "etc/unbound/unbound.conf")); !strings.Contains(string(b), "log-queries: yes") || !strings.Contains(string(b), "yasuradns-queries.log") {
		t.Fatalf("log-queries not rendered into applied config")
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ch, _ = readSSEPath(t, e, ctx2, "/api/requests/stream")
	if ev := next(t, ch, "status"); !strings.Contains(ev.data, `"enabled":true`) {
		t.Fatalf("status %s", ev.data)
	}
	next(t, ch, "degraded") // enabled but log file not created yet
	appendTestLog(t, p, "[1703242800] unbound[1:0] info: 192.0.2.1 a.test. A IN\nnot a query line\n")
	q := next(t, ch, "query")
	if !strings.Contains(q.data, `"name":"a.test"`) {
		t.Fatalf("query %s", q.data)
	}
	if q := next(t, ch, "query"); !strings.Contains(q.data, `"raw":"not a query line"`) {
		t.Fatalf("raw %s", q.data)
	}
}

func appendTestLog(t *testing.T, p, s string) {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(s)
}

func TestRequestRingBoundedAndSurvivesTruncation(t *testing.T) {
	e, _ := statsLogin(t)
	p := enableStreaming(t, e)
	var b strings.Builder
	for i := 0; i < reqRingCap+500; i++ {
		fmt.Fprintf(&b, "[1703242800] unbound[1:0] info: 192.0.2.1 h%d.test. A IN\n", i)
	}
	ctx := context.Background()
	appendTestLog(t, p, "") // empty file: first poll starts at the end, later appends are read in full
	if err := e.srv.pollRequestLog(ctx); err != nil {
		t.Fatal(err)
	}
	appendTestLog(t, p, b.String())
	for i := 0; i < 20; i++ { // each poll reads <=256 KiB; clock advances 1s per read
		if err := e.srv.pollRequestLog(ctx); err != nil {
			t.Fatal(err)
		}
	}
	lines, head := e.srv.reqs.since(0)
	if len(lines) != reqRingCap || head < reqRingCap || lines[len(lines)-1].Name != fmt.Sprintf("h%d.test", reqRingCap+499) {
		t.Fatalf("ring len=%d head=%d", len(lines), head)
	}
	// truncate (rotation): buffer keeps working and counts the rotation
	if err := os.WriteFile(p, []byte("[1703242801] unbound[1:0] info: 192.0.2.2 after.test. A IN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.pollRequestLog(ctx); err != nil {
		t.Fatal(err)
	}
	lines, _ = e.srv.reqs.since(head)
	if len(lines) != 1 || lines[0].Name != "after.test" || e.srv.reqs.rotated == 0 {
		t.Fatalf("after truncation %+v rotated=%d", lines, e.srv.reqs.rotated)
	}
}

func TestActivityMergeOrderPaginationKindLimitRoles(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	for i := 0; i < 5; i++ { // interleave: audit at +0,+3,+6.. event +1,+4.. job +2,+5..
		ts := func(off int) string { return base.Add(time.Duration(i*3+off) * time.Second).Format(time.RFC3339Nano) }
		_ = audit.Write(ctx, e.db, audit.Entry{TS: base.Add(time.Duration(i*3) * time.Second), ActorID: 1, IP: "9.9.9.9", Action: "x.y", Summary: "s", Before: `{"secret":1}`, Result: "ok"})
		e.db.Exec(`INSERT INTO events(ts,kind,severity,title) VALUES(?,?,?,?)`, ts(1), "k", "warning", "ev")
		e.db.Exec(`INSERT INTO jobs(id,created_at,type,status,actor_id) VALUES(?,?,?,?,1)`, fmt.Sprintf("job%d", i), ts(2), "apply", "succeeded")
	}
	st, env := e.do(t, "GET", "/api/activity?limit=4", nil, nil)
	items := env["data"].([]any)
	if st != 200 || len(items) != 4 || strings.Contains(e.lastRaw, "secret") || strings.Contains(e.lastRaw, "9.9.9.9") {
		t.Fatalf("page1 %d %s", st, e.lastRaw)
	}
	kinds := []string{}
	for _, it := range items {
		kinds = append(kinds, it.(map[string]any)["kind"].(string))
	}
	if strings.Join(kinds, ",") != "job,event,audit,job" {
		t.Fatalf("order %v", kinds)
	}
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 10; page++ {
		path := "/api/activity?limit=4"
		if cursor != "" {
			path += "&before=" + cursor
		}
		_, env = e.do(t, "GET", path, nil, nil)
		for _, it := range env["data"].([]any) {
			id := it.(map[string]any)["id"].(string)
			if seen[id] {
				t.Fatalf("duplicate %s across pages", id)
			}
			seen[id] = true
		}
		cursor, _ = env["meta"].(map[string]any)["next_cursor"].(string)
		if cursor == "" {
			break
		}
	}
	if len(seen) < 15 {
		t.Fatalf("pagination lost rows: %d", len(seen))
	}
	_, env = e.do(t, "GET", "/api/activity?kind=job&limit=500", nil, nil)
	jobs := env["data"].([]any)
	if len(jobs) != 5 || env["meta"].(map[string]any)["limit"].(float64) != activityMax || jobs[0].(map[string]any)["job_id"] == "" {
		t.Fatalf("kind filter %s", e.lastRaw)
	}
	if st, _ := e.do(t, "GET", "/api/activity?kind=bogus", nil, nil); st != 400 {
		t.Fatalf("bad kind %d", st)
	}
	if st, _ := e.do(t, "GET", "/api/activity?before=nonsense", nil, nil); st != 400 {
		t.Fatalf("bad cursor %d", st)
	}
	if st, _ := e.rawRequest(t, "GET", "/api/activity", nil, false, nil); st != 401 {
		t.Fatalf("anon %d", st)
	}
}
