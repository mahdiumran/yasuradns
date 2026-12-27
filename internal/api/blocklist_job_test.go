package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/blocklist"
	"yasuradns/internal/cdb"
)

func bigSourceBody() string {
	labelA := strings.Repeat("a", 63)
	labelB := strings.Repeat("b", 63)
	var b strings.Builder
	for i := 0; i < 1200; i++ {
		fmt.Fprintf(&b, "d%04d.%s.%s.example\n", i, labelA, labelB)
	}
	return b.String()
}

func writeAPICDB(t *testing.T, path string, domains ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := cdb.NewWriter(&buf)
	for _, d := range domains {
		k, err := cdb.WireKey(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Add(k, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func jobResultMap(t *testing.T, job map[string]any) map[string]any {
	t.Helper()
	raw, ok := job["result"].(map[string]any)
	if !ok {
		t.Fatalf("job missing result: %v", job)
	}
	return raw
}

func TestBlocklistUpdateJobSuccessLocalRebuildAndPersistence(t *testing.T) {
	body := bigSourceBody()
	hits := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	e := newTestEnv(t, true, true)
	e.srv.BlocklistFetcher = newSourceFetcher(ts)
	e.mustLogin(t, "admin", "dev-test-admin-password")

	status, env := e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/list"}, revHeaders(0))
	if status != 201 {
		t.Fatalf("create source status=%d env=%v", status, env)
	}
	status, env = e.do(t, "POST", "/api/blacklist", map[string]any{"value": "manual.example"}, revHeaders(1))
	if status != 201 {
		t.Fatalf("create blacklist status=%d env=%v", status, env)
	}

	// Viewer and NOC role enforcement is checked separately; superuser runs full fetch.
	status, env = e.do(t, "POST", "/api/blocklist/update", nil, nil)
	if status != 202 {
		t.Fatalf("update status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	jobID := data["job_id"].(string)
	runID := int64(data["run_id"].(float64))
	job := e.waitJob(t, jobID)
	if job["status"] != "succeeded" {
		t.Fatalf("job=%v", job)
	}
	res := jobResultMap(t, job)
	if res["health"] != "ok" || int(res["domain_count"].(float64)) != 1201 || int(res["prev_count"].(float64)) != 0 {
		t.Fatalf("result=%v", res)
	}
	if hits != 1 {
		t.Fatalf("fetch hits=%d", hits)
	}
	activePath := filepath.Join(e.root, "etc/unbound/db/blacklist.db")
	active, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	activeBefore := append([]byte(nil), active...)
	trust, _ := os.ReadFile(filepath.Join(e.root, "etc/unbound/db/trust.txt"))
	if !strings.Contains(string(trust), "manual.example\n") || strings.Count(string(trust), "\n") != 1201 {
		t.Fatalf("trust.txt lines/contents invalid (%d lines)", strings.Count(string(trust), "\n"))
	}
	count, _ := os.ReadFile(filepath.Join(e.root, "etc/unbound/db/trust.count"))
	if string(count) != "1201\n" {
		t.Fatalf("trust.count=%q", count)
	}
	cachePath := filepath.Join(e.root, "var/lib/yasuradns/blocklist/source.norm")
	cacheBefore, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cacheBefore), "manual.example") || strings.Count(string(cacheBefore), "\n") != 1200 {
		t.Fatalf("source cache should contain only 1200 upstream domains")
	}

	// Run summary and job logs persisted.
	status, env = e.do(t, "GET", "/api/blocklist/runs", nil, nil)
	if status != 200 {
		t.Fatalf("runs status=%d env=%v", status, env)
	}
	runs := env["data"].(map[string]any)["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs=%v", runs)
	}
	run := runs[0].(map[string]any)
	if int64(run["id"].(float64)) != runID || run["status"] != "succeeded" || run["health"] != "ok" ||
		int(run["source_count"].(float64)) != 1 || int(run["domain_count"].(float64)) != 1201 ||
		run["prev_count"].(float64) != 0 || run["job_id"] != jobID {
		t.Fatalf("run=%v", run)
	}
	status, env = e.do(t, "GET", "/api/blocklist/runs/"+itoaTest(runID), nil, nil)
	if status != 200 || env["data"].(map[string]any)["status"] != "succeeded" {
		t.Fatalf("get run status=%d env=%v", status, env)
	}
	if status, _ := e.do(t, "GET", "/api/blocklist/runs/99999", nil, nil); status != 404 {
		t.Fatalf("missing run status=%d", status)
	}
	var logCount int
	if err := e.db.QueryRow(`SELECT count(*) FROM job_logs WHERE job_id=?`, jobID).Scan(&logCount); err != nil {
		t.Fatal(err)
	}
	if logCount < 5 {
		t.Fatalf("job_logs=%d", logCount)
	}
	var eventKind, severity string
	if err := e.db.QueryRow(`SELECT kind, severity FROM events WHERE kind='blocklist_update' ORDER BY id DESC LIMIT 1`).Scan(&eventKind, &severity); err != nil {
		t.Fatal(err)
	}
	if severity != "info" {
		t.Fatalf("event=%s/%s", eventKind, severity)
	}
	var auditResult string
	if err := e.db.QueryRow(`SELECT result FROM audit WHERE action='blocklist.update' AND job_id=?`, jobID).Scan(&auditResult); err != nil || auditResult != "ok" {
		t.Fatalf("audit result=%q err=%v", auditResult, err)
	}
	var lastStatus string
	var checkedAt string
	if err := e.db.QueryRow(`SELECT last_status, last_checked_at FROM blocklist_sources LIMIT 1`).Scan(&lastStatus, &checkedAt); err != nil {
		t.Fatal(err)
	}
	if lastStatus != "ok" || checkedAt == "" {
		t.Fatalf("source metadata status=%q checked=%q", lastStatus, checkedAt)
	}

	// Local edit rebuilds from the cached upstream snapshot without refetching.
	status, _ = e.do(t, "POST", "/api/blacklist", map[string]any{"value": "https://Manual2.Example/path"}, revHeaders(2))
	if status != 201 {
		t.Fatalf("create second blacklist status=%d", status)
	}
	status, env = e.do(t, "POST", "/api/blocklist/update", map[string]any{"fetch": false}, nil)
	if status != 202 {
		t.Fatalf("cache rebuild status=%d env=%v", status, env)
	}
	jobID2 := env["data"].(map[string]any)["job_id"].(string)
	job2 := e.waitJob(t, jobID2)
	if job2["status"] != "succeeded" {
		t.Fatalf("local job=%v", job2)
	}
	if hits != 1 {
		t.Fatalf("cache rebuild fetched upstream; hits=%d", hits)
	}
	cacheAfter, _ := os.ReadFile(cachePath)
	if !bytes.Equal(cacheBefore, cacheAfter) {
		t.Fatal("cache rebuild changed upstream source.norm")
	}
	count, _ = os.ReadFile(filepath.Join(e.root, "etc/unbound/db/trust.count"))
	if string(count) != "1202\n" {
		t.Fatalf("count after local rebuild=%q", count)
	}
	r, err := cdb.Open(activePath)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, ok, lerr := r.LookupDomain("manual2.example"); lerr != nil || !ok {
		t.Fatalf("local rebuild CDB missing manual2.example: ok=%v err=%v", ok, lerr)
	}
	list, _ := os.ReadFile(filepath.Join(e.root, "etc/unbound/db/blacklist.db.prev"))
	if !bytes.Equal(list, activeBefore) {
		t.Fatal(".prev should preserve the previous active CDB after second update")
	}
}

func TestBlocklistUpdateValidationFailurePreservesActiveAndMarksFailed(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("only-one.example\n"))
	}))
	defer ts.Close()
	e := newTestEnv(t, true, true)
	e.srv.BlocklistFetcher = newSourceFetcher(ts)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	activePath := filepath.Join(e.root, "etc/unbound/db/blacklist.db")
	oldActive := writeAPICDB(t, activePath, "old.example")
	cachePath := filepath.Join(e.root, "var/lib/yasuradns/blocklist/source.norm")
	if err := os.MkdirAll(filepath.Dir(cachePath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachePath, []byte("cached.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/list"}, revHeaders(0)); st != 201 {
		t.Fatalf("create source status=%d", st)
	}
	status, env := e.do(t, "POST", "/api/blocklist/update", nil, nil)
	if status != 202 {
		t.Fatalf("update status=%d env=%v", status, env)
	}
	jobID := env["data"].(map[string]any)["job_id"].(string)
	runID := int64(env["data"].(map[string]any)["run_id"].(float64))
	job := e.waitJob(t, jobID)
	if job["status"] != "failed" {
		t.Fatalf("job=%v", job)
	}
	res := jobResultMap(t, job)
	if res["code"] != "min_domains" || !strings.Contains(job["error"].(string), "min_domains") {
		t.Fatalf("result=%v error=%v", res, job["error"])
	}
	gotActive, _ := os.ReadFile(activePath)
	if !bytes.Equal(gotActive, oldActive) {
		t.Fatal("active CDB changed on validation failure")
	}
	gotCache, _ := os.ReadFile(cachePath)
	if string(gotCache) != "cached.example\n" {
		t.Fatalf("source cache changed on validation failure: %q", gotCache)
	}
	if _, err := os.Stat(filepath.Join(e.root, "var/lib/yasuradns/staging/blocklist/blacklist.db.new")); !os.IsNotExist(err) {
		t.Fatalf("staged CDB built despite validation failure: %v", err)
	}
	var runStatus, health string
	if err := e.db.QueryRow(`SELECT status, health FROM blocklist_runs WHERE id=?`, runID).Scan(&runStatus, &health); err != nil {
		t.Fatal(err)
	}
	if runStatus != "failed" || health != "failed" {
		t.Fatalf("run status=%s health=%s", runStatus, health)
	}
	var kind, severity string
	if err := e.db.QueryRow(`SELECT kind, severity FROM events WHERE kind='blocklist_update_failed' ORDER BY id DESC LIMIT 1`).Scan(&kind, &severity); err != nil {
		t.Fatal(err)
	}
	if severity != "critical" {
		t.Fatalf("event=%s/%s", kind, severity)
	}
	var auditResult string
	if err := e.db.QueryRow(`SELECT result FROM audit WHERE action='blocklist.update' AND job_id=?`, jobID).Scan(&auditResult); err != nil || auditResult != "failed" {
		t.Fatalf("audit result=%q err=%v", auditResult, err)
	}
}

func TestBlocklistUpdateSwapFailureRollsBackAndReports(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(bigSourceBody()))
	}))
	defer ts.Close()
	e := newTestEnv(t, true, true)
	e.srv.BlocklistFetcher = newSourceFetcher(ts)
	e.srv.BlocklistProbe = func(ctx context.Context) error { return errors.New("probe simulated failure") }
	e.mustLogin(t, "admin", "dev-test-admin-password")
	activePath := filepath.Join(e.root, "etc/unbound/db/blacklist.db")
	oldActive := writeAPICDB(t, activePath, "old.example", "older.example")
	cachePath := filepath.Join(e.root, "var/lib/yasuradns/blocklist/source.norm")
	if err := os.MkdirAll(filepath.Dir(cachePath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachePath, []byte("cached.example\ncached2.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/list"}, revHeaders(0)); st != 201 {
		t.Fatalf("create source status=%d", st)
	}
	status, env := e.do(t, "POST", "/api/blocklist/update", nil, nil)
	if status != 202 {
		t.Fatalf("update status=%d env=%v", status, env)
	}
	jobID := env["data"].(map[string]any)["job_id"].(string)
	runID := int64(env["data"].(map[string]any)["run_id"].(float64))
	job := e.waitJob(t, jobID)
	if job["status"] != "failed" {
		t.Fatalf("job=%v", job)
	}
	res := jobResultMap(t, job)
	if res["code"] != "probe_failed" || res["rolled_back"] != true || !strings.Contains(res["evidence"].(string), "probe") {
		t.Fatalf("result=%v", res)
	}
	gotActive, _ := os.ReadFile(activePath)
	if !bytes.Equal(gotActive, oldActive) {
		t.Fatal("active CDB not restored after failed probe")
	}
	prev, _ := os.ReadFile(activePath + ".prev")
	if !bytes.Equal(prev, oldActive) {
		t.Fatal(".prev should hold the snapshot of the previous active CDB")
	}
	gotCache, _ := os.ReadFile(cachePath)
	if string(gotCache) != "cached.example\ncached2.example\n" {
		t.Fatalf("source cache changed after failed swap: %q", gotCache)
	}
	var runStatus, health string
	if err := e.db.QueryRow(`SELECT status, health FROM blocklist_runs WHERE id=?`, runID).Scan(&runStatus, &health); err != nil {
		t.Fatal(err)
	}
	if runStatus != "failed" || health != "failed" {
		t.Fatalf("run status=%s health=%s", runStatus, health)
	}
	var detail string
	if err := e.db.QueryRow(`SELECT detail_json FROM events WHERE kind='blocklist_update_failed' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "probe_failed") || !strings.Contains(detail, `"rolled_back":true`) {
		t.Fatalf("event detail=%s", detail)
	}
}

func TestBlocklistUpdatePermissionsAndConcurrency(t *testing.T) {
	e := newTestEnv(t, true, true)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	insertUser := func(username, password, role string) {
		h, err := auth.Hash(password)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?)`, username, h, role, now, now); err != nil {
			t.Fatal(err)
		}
	}
	insertUser("viewer1", "viewpass1", "viewer")
	insertUser("noc1", "nocpass1", "noc")

	e.mustLogin(t, "viewer1", "viewpass1")
	status, env := e.do(t, "POST", "/api/blocklist/update", nil, nil)
	if status != 403 || env["code"] != "forbidden" {
		t.Fatalf("viewer update status=%d env=%v", status, env)
	}
	if status, _ := e.do(t, "GET", "/api/blocklist/runs", nil, nil); status != 200 {
		t.Fatalf("viewer list runs status=%d", status)
	}

	// NOC is allowed to run the update job. Use a blocking executor to test
	// update_in_progress without network dependencies.
	started := make(chan struct{})
	release := make(chan struct{})
	e.srv.BlocklistRunner = blocklist.RunnerFunc(func(ctx context.Context, opts blocklist.RunOptions, emit func(string)) (blocklist.RunSummary, error) {
		close(started)
		emit("[test] menunggu")
		<-release
		return blocklist.RunSummary{SourceCount: 0, DomainCount: 1000, PrevCount: 0, Rejected: []string{}, Health: "ok"}, nil
	})
	e.mustLogin(t, "noc1", "nocpass1")
	status, env = e.do(t, "POST", "/api/blocklist/update", nil, nil)
	if status != 202 {
		t.Fatalf("noc update status=%d env=%v", status, env)
	}
	jobID := env["data"].(map[string]any)["job_id"].(string)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("executor did not start")
	}
	status, env = e.do(t, "POST", "/api/blocklist/update", nil, nil)
	if status != 409 || env["code"] != "update_in_progress" {
		t.Fatalf("concurrent update status=%d env=%v", status, env)
	}
	close(release)
	job := e.waitJob(t, jobID)
	if job["status"] != "succeeded" {
		t.Fatalf("noc job=%v", job)
	}
}

// Applying a changed manual blacklist must block the domain without a separate
// "Update Blacklist", also on a new server that never fetched a source.
func TestApplyActivatesManualBlacklist(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	runs := 0
	apply := func(wantRun bool) {
		t.Helper()
		status, env := e.do(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": true}, nil)
		if status != 202 {
			t.Fatalf("apply status=%d env=%v", status, env)
		}
		if job := e.waitJob(t, env["data"].(map[string]any)["job_id"].(string)); job["status"] != "succeeded" {
			t.Fatalf("apply job=%v", job)
		}
		if wantRun {
			runs++
		}
		rows, err := e.db.Query(`SELECT id FROM jobs WHERE type='blocklist.update'`)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		rows.Close()
		if len(ids) != runs {
			t.Fatalf("blocklist jobs=%d, want %d", len(ids), runs)
		}
		for _, id := range ids {
			if job := e.waitJob(t, id); job["status"] != "succeeded" {
				t.Fatalf("blocklist job=%v", job)
			}
		}
	}
	blocked := func(domain string) bool {
		t.Helper()
		r, err := cdb.Open(filepath.Join(e.root, "etc/unbound/db/blacklist.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, ok, err := r.LookupDomain(domain)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	var ids []string
	for i, d := range []string{"manual1.example", "manual2.example"} {
		status, env := e.do(t, "POST", "/api/blacklist", map[string]any{"value": d}, revHeaders(int64(i)))
		if status != 201 {
			t.Fatalf("create status=%d env=%v", status, env)
		}
		var id int64
		if err := e.db.QueryRow(`SELECT id FROM blacklist_local WHERE value=?`, d).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, itoaTest(id))
		apply(true)
		if !blocked(d) {
			t.Fatalf("%s must be blocked after apply", d)
		}
	}
	apply(false) // nothing changed in the blacklist
	for i, id := range ids {
		if status, env := e.do(t, "DELETE", "/api/blacklist/"+id, nil, revHeaders(int64(i+2))); status != 200 && status != 204 {
			t.Fatalf("delete status=%d env=%v", status, env)
		}
	}
	apply(true)
	if blocked("manual1.example") || blocked("manual2.example") {
		t.Fatal("removed entries must no longer be blocked")
	}
}

// A lost snapshot beside a filled CDB must not replace the Komdigi list with
// the few manual entries.
func TestLocalRebuildKeepsFilledCDBWithoutSnapshot(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	path := filepath.Join(e.root, "etc/unbound/db/blacklist.db")
	before := writeAPICDB(t, path, "upstream1.example", "upstream2.example")
	status, env := e.do(t, "POST", "/api/blocklist/update", map[string]any{"fetch": false}, nil)
	if status != 202 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	job := e.waitJob(t, env["data"].(map[string]any)["job_id"].(string))
	if job["status"] != "failed" || jobResultMap(t, job)["code"] != "source_cache_missing" {
		t.Fatalf("job=%v", job)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("active CDB changed")
	}
}
