package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/blocklist"
)

func newSourceFetcher(ts *httptest.Server) *blocklist.Fetcher {
	host := strings.TrimPrefix(ts.URL, "https://")
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	client := *ts.Client()
	return &blocklist.Fetcher{
		Client:       &client,
		AllowedHosts: map[string]bool{host: true},
		Timeout:      2 * time.Second,
		Retries:      0,
		RetryDelay:   0,
		MaxRedirects: 2,
		Limit:        1 << 20,
	}
}

func TestBlocklistSourceCRUDRevisionValidationAudit(t *testing.T) {
	listHits := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		listHits++
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("example.com\nsecond.example\n"))
	}))
	defer ts.Close()
	e := newTestEnv(t, true, true)
	e.srv.BlocklistFetcher = newSourceFetcher(ts)
	e.mustLogin(t, "admin", "dev-test-admin-password")

	status, env := e.do(t, "GET", "/api/blocklist/sources", nil, nil)
	if status != 200 {
		t.Fatalf("GET status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["draft_revision"].(float64) != 0 || len(data["sources"].([]any)) != 0 {
		t.Fatalf("data=%v", data)
	}

	// missing revision
	status, env = e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/list"}, nil)
	if status != 400 || env["code"] != "missing_draft_revision" {
		t.Fatalf("missing rev status=%d env=%v", status, env)
	}
	// invalid scheme, non-allowlisted host, credentials
	for _, raw := range []string{
		"http://127.0.0.1/list",
		"https://evil.example/list",
		"https://user:pass@127.0.0.1:9/list",
		"not a url",
	} {
		status, _ = e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": raw}, revHeaders(0))
		if status != 422 {
			t.Fatalf("invalid url %q status=%d", raw, status)
		}
	}
	// no fetch during create
	if listHits != 0 {
		t.Fatalf("create fetched source %d times", listHits)
	}

	// create defaults: enabled, sequential sort
	status, env = e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/list"}, revHeaders(0))
	if status != 201 {
		t.Fatalf("create status=%d env=%v", status, env)
	}
	data = env["data"].(map[string]any)
	entry := data["entry"].(map[string]any)
	if entry["url"] != ts.URL+"/list" || entry["enabled"] != true || entry["sort"].(float64) != 1 {
		t.Fatalf("entry=%v", entry)
	}
	id := int64(entry["id"].(float64))
	if data["draft_revision"].(float64) != 1 {
		t.Fatalf("rev=%v", data["draft_revision"])
	}

	// stale revision returns current revision, state unchanged
	status, env = e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/other"}, revHeaders(0))
	if status != 409 || env["code"] != "stale_draft" || env["draft_revision"].(float64) != 1 {
		t.Fatalf("stale status=%d env=%v", status, env)
	}
	// duplicate URL
	status, env = e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/list"}, revHeaders(1))
	if status != 409 || env["code"] != "duplicate_entry" {
		t.Fatalf("duplicate status=%d env=%v", status, env)
	}

	// second source disabled, explicit sort
	status, env = e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/second", "enabled": false, "sort": 5}, revHeaders(1))
	if status != 201 {
		t.Fatalf("create2 status=%d env=%v", status, env)
	}
	second := env["data"].(map[string]any)["entry"].(map[string]any)
	if second["enabled"] != false || second["sort"].(float64) != 5 {
		t.Fatalf("second=%v", second)
	}
	id2 := int64(second["id"].(float64))

	// patch enable/sort
	status, env = e.do(t, "PATCH", "/api/blocklist/sources/"+itoaTest(id2), map[string]any{"enabled": true, "sort": 2}, revHeaders(2))
	if status != 200 {
		t.Fatalf("patch status=%d env=%v", status, env)
	}
	pe := env["data"].(map[string]any)["entry"].(map[string]any)
	if pe["enabled"] != true || pe["sort"].(float64) != 2 || env["data"].(map[string]any)["draft_revision"].(float64) != 3 {
		t.Fatalf("patched=%v", pe)
	}
	// patch URL duplicate and invalid
	status, _ = e.do(t, "PATCH", "/api/blocklist/sources/"+itoaTest(id2), map[string]any{"url": ts.URL + "/list"}, revHeaders(3))
	if status != 409 {
		t.Fatalf("patch dup status=%d", status)
	}
	status, _ = e.do(t, "PATCH", "/api/blocklist/sources/"+itoaTest(id2), map[string]any{"url": "http://insecure.example/x"}, revHeaders(3))
	if status != 422 {
		t.Fatalf("patch invalid status=%d", status)
	}
	// patch with no fields
	status, _ = e.do(t, "PATCH", "/api/blocklist/sources/"+itoaTest(id2), map[string]any{}, revHeaders(3))
	if status != 422 {
		t.Fatalf("patch empty status=%d", status)
	}
	// patch valid URL
	status, env = e.do(t, "PATCH", "/api/blocklist/sources/"+itoaTest(id2), map[string]any{"url": ts.URL + "/moved"}, revHeaders(3))
	if status != 200 || env["data"].(map[string]any)["entry"].(map[string]any)["url"] != ts.URL+"/moved" {
		t.Fatalf("patch url status=%d env=%v", status, env)
	}

	// GET sorted by sort then id: second (sort 2) before first (sort 1)? no, sort ascending -> first(1), second(2)
	_, env = e.do(t, "GET", "/api/blocklist/sources", nil, nil)
	sources := env["data"].(map[string]any)["sources"].([]any)
	if len(sources) != 2 || int64(sources[0].(map[string]any)["id"].(float64)) != id {
		t.Fatalf("sources=%v", sources)
	}

	// delete
	status, env = e.do(t, "DELETE", "/api/blocklist/sources/"+itoaTest(id), nil, revHeaders(4))
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 5 {
		t.Fatalf("delete status=%d env=%v", status, env)
	}
	status, _ = e.do(t, "DELETE", "/api/blocklist/sources/"+itoaTest(id), nil, revHeaders(5))
	if status != 404 {
		t.Fatalf("delete missing status=%d", status)
	}

	// audit CRUD actions
	var n int
	if err := e.db.QueryRow(`SELECT count(*) FROM audit WHERE action IN ('blocklist.source.create','blocklist.source.update','blocklist.source.delete')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 5 {
		t.Fatalf("audit rows=%d", n)
	}
}

func TestBlocklistSourceTestReportsResultWithoutTouchingActiveState(t *testing.T) {
	body := "# komentar\n\nExample.COM.\nhttps://Sub.Example.ORG/path?q=1\nexample.com\nbad..domain\nsecond.example\n"
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(body))
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/html":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>oops</body></html>"))
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer ts.Close()
	e := newTestEnv(t, true, true)
	e.srv.BlocklistFetcher = newSourceFetcher(ts)
	e.mustLogin(t, "admin", "dev-test-admin-password")

	create := func(rawURL string, rev int64) int64 {
		st, env := e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": rawURL}, revHeaders(rev))
		if st != 201 {
			t.Fatalf("create %s status=%d env=%v", rawURL, st, env)
		}
		return int64(env["data"].(map[string]any)["entry"].(map[string]any)["id"].(float64))
	}
	idOK := create(ts.URL+"/list", 0)
	idMissing := create(ts.URL+"/missing", 1)
	idHTML := create(ts.URL+"/html", 2)

	// success: returns counts/latency/size/rejected lines, updates metadata only
	status, env := e.do(t, "POST", "/api/blocklist/sources/"+itoaTest(idOK)+"/test", nil, nil)
	if status != 200 {
		t.Fatalf("test status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["ok"] != true || data["http_status"].(float64) != 200 {
		t.Fatalf("data=%v", data)
	}
	if int(data["bytes"].(float64)) != len(body) || data["domains"].(float64) != 3 {
		t.Fatalf("bytes/domains data=%v", data)
	}
	if data["rejected_total"].(float64) != 1 {
		t.Fatalf("rejected_total=%v", data)
	}
	rej := data["rejected"].([]any)
	if len(rej) != 1 || rej[0].(map[string]any)["line"].(float64) != 6 || rej[0].(map[string]any)["value"] != "bad..domain" {
		t.Fatalf("rejected=%v", rej)
	}
	if _, ok := data["latency_ms"].(float64); !ok || data["last_status"] != "ok" {
		t.Fatalf("latency/last_status data=%v", data)
	}

	// failure: ok false with error, metadata records failure; still 200 diagnostic payload
	status, env = e.do(t, "POST", "/api/blocklist/sources/"+itoaTest(idMissing)+"/test", nil, nil)
	if status != 200 {
		t.Fatalf("missing status=%d env=%v", status, env)
	}
	fail := env["data"].(map[string]any)
	if fail["ok"] != false || !strings.Contains(fail["error"].(string), "404") || !strings.HasPrefix(fail["last_status"].(string), "gagal") {
		t.Fatalf("missing data=%v", fail)
	}

	// HTML detection failure
	status, env = e.do(t, "POST", "/api/blocklist/sources/"+itoaTest(idHTML)+"/test", nil, nil)
	if status != 200 {
		t.Fatalf("html status=%d env=%v", status, env)
	}
	htmlRes := env["data"].(map[string]any)
	if htmlRes["ok"] != false || !strings.Contains(htmlRes["error"].(string), "HTML") {
		t.Fatalf("html data=%v", htmlRes)
	}

	// source metadata persisted, draft revision unchanged (still 3), active state untouched
	_, env = e.do(t, "GET", "/api/blocklist/sources", nil, nil)
	data = env["data"].(map[string]any)
	if data["draft_revision"].(float64) != 3 {
		t.Fatalf("source test bumped draft revision: %v", data["draft_revision"])
	}
	foundOK, foundFail := false, false
	for _, x := range data["sources"].([]any) {
		m := x.(map[string]any)
		if int64(m["id"].(float64)) == idOK {
			if m["last_status"] != "ok" || m["last_checked_at"] == "" {
				t.Fatalf("ok source metadata=%v", m)
			}
			foundOK = true
		}
		if int64(m["id"].(float64)) == idMissing {
			if !strings.HasPrefix(m["last_status"].(string), "gagal") || m["last_checked_at"] == "" {
				t.Fatalf("fail source metadata=%v", m)
			}
			foundFail = true
		}
	}
	if !foundOK || !foundFail {
		t.Fatalf("sources=%v", data["sources"])
	}
	for _, rel := range []string{"etc/unbound/db/blacklist.db", "etc/unbound/db/trust.txt", "etc/unbound/db/trust.count", "var/lib/yasuradns/blocklist/source.norm"} {
		if _, err := os.Stat(filepath.Join(e.root, rel)); !os.IsNotExist(err) {
			t.Fatalf("source test touched active file %s (err=%v)", rel, err)
		}
	}

	var okAudits, errAudits int
	if err := e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='blocklist.source.test' AND result='ok'`).Scan(&okAudits); err != nil {
		t.Fatal(err)
	}
	if err := e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='blocklist.source.test' AND result='error'`).Scan(&errAudits); err != nil {
		t.Fatal(err)
	}
	if okAudits != 1 || errAudits != 2 {
		t.Fatalf("audits ok=%d error=%d", okAudits, errAudits)
	}
}

func TestBlocklistSourceRoleAndTimeout(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("late.example\n"))
	}))
	defer ts.Close()
	e := newTestEnv(t, true, true)
	f := newSourceFetcher(ts)
	f.Timeout = 60 * time.Millisecond
	f.Retries = 0
	e.srv.BlocklistFetcher = f
	e.mustLogin(t, "admin", "dev-test-admin-password")
	st, env := e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/slow"}, revHeaders(0))
	if st != 201 {
		t.Fatalf("create status=%d env=%v", st, env)
	}
	id := int64(env["data"].(map[string]any)["entry"].(map[string]any)["id"].(float64))

	// viewer cannot create or run source tests
	hash, err := auth.Hash("viewerpass")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?)`, "viewer-src", hash, "viewer", now, now); err != nil {
		t.Fatal(err)
	}
	e.mustLogin(t, "viewer-src", "viewerpass")
	if status, _ := e.do(t, "POST", "/api/blocklist/sources", map[string]any{"url": ts.URL + "/x"}, revHeaders(1)); status != 403 {
		t.Fatalf("viewer create status=%d", status)
	}
	if status, _ := e.do(t, "POST", "/api/blocklist/sources/"+itoaTest(id)+"/test", nil, nil); status != 403 {
		t.Fatalf("viewer test status=%d", status)
	}

	// NOC/admin source test is bounded by fetch timeout despite slow source
	e.mustLogin(t, "admin", "dev-test-admin-password")
	start := time.Now()
	status, env := e.do(t, "POST", "/api/blocklist/sources/"+itoaTest(id)+"/test", nil, nil)
	if status != 200 || env["data"].(map[string]any)["ok"] != false {
		t.Fatalf("slow status=%d env=%v", status, env)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("source test not bounded by timeout: %v", elapsed)
	}
}
