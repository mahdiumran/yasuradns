package api

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnsku/internal/apply"
	"dnsku/internal/auth"
	"dnsku/internal/configstate"
	"dnsku/internal/db"
	"dnsku/internal/render"
)

type testEnv struct {
	ts         *httptest.Server
	srv        *Server
	db         *sql.DB
	root       string
	env        *apply.SimulatedEnv
	cookie     *http.Cookie
	csrf       string
	lastCookie *http.Cookie
	lastRaw    string
}

func newTestEnv(t *testing.T, dev, allowTakeover bool) *testEnv {
	t.Helper()
	root := t.TempDir()
	dsn := filepath.Join(root, "var/lib/dnsku/dnsku.db")
	d, err := db.OpenAndMigrate(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	sim := &apply.SimulatedEnv{}
	applier := apply.New(sim, apply.Options{
		StagingDir:    filepath.Join(root, "var/lib/dnsku/staging"),
		AllowTakeover: allowTakeover,
	})
	srv := New(Deps{
		DB:            d,
		Applier:       applier,
		CSRFSecret:    []byte("test-csrf-secret"),
		Dev:           dev,
		AllowTakeover: allowTakeover,
		Version:       "test",
		Paths:         render.Paths{Root: root},
	})
	if !dev {
		h, _ := auth.Hash("secret123")
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := d.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('tester',?,'superuser',?,?)`, h, now, now); err != nil {
			t.Fatal(err)
		}
	}
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return &testEnv{ts: ts, srv: srv, db: d, root: root, env: sim}
}

func (e *testEnv) login(t *testing.T, username, password string) (*http.Cookie, string, int, string) {
	t.Helper()
	body := map[string]string{"username": username, "password": password}
	status, env := e.rawRequest(t, "POST", "/api/login", body, false, nil)
	code := ""
	if m, ok := env["code"].(string); ok {
		code = m
	}
	if status != 200 {
		return nil, "", status, code
	}
	data, _ := env["data"].(map[string]any)
	csrf, _ := data["csrf_token"].(string)
	// Extract session cookie from the response via another request not possible;
	// rawRequest captures it when set. Use a value out parameter through loginCookies.
	c := e.lastCookie
	return c, csrf, status, code
}

// rawRequest stores the last Set-Cookie in lastCookie for login helper.
func (e *testEnv) rawRequest(t *testing.T, method, path string, body any, withAuth bool, headers map[string]string) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withAuth && e.cookie != nil {
		req.AddCookie(e.cookie)
		if method != "GET" && method != "HEAD" && e.csrf != "" {
			req.Header.Set("X-CSRF-Token", e.csrf)
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	e.lastCookie = nil
	for _, c := range resp.Cookies() {
		if c.Name == "dnsku_session" {
			e.lastCookie = c
		}
	}
	raw, _ := io.ReadAll(resp.Body)
	env := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &env)
	}
	e.lastRaw = string(raw)
	return resp.StatusCode, env
}

func (e *testEnv) mustLogin(t *testing.T, username, password string) {
	t.Helper()
	status, env := e.rawRequest(t, "POST", "/api/login", map[string]string{"username": username, "password": password}, false, nil)
	if status != 200 {
		t.Fatalf("login status=%d body=%v", status, env)
	}
	data := env["data"].(map[string]any)
	e.cookie = e.lastCookie
	e.csrf = data["csrf_token"].(string)
}

func (e *testEnv) do(t *testing.T, method, path string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	return e.rawRequest(t, method, path, body, true, headers)
}

func (e *testEnv) putIPs(t *testing.T, rev int64, ips ...string) (int, map[string]any) {
	t.Helper()
	list := make([]map[string]any, 0, len(ips))
	for _, ip := range ips {
		list = append(list, map[string]any{"ip": ip, "enabled": true})
	}
	return e.do(t, "PUT", "/api/lamanlabuh", map[string]any{"ips": list}, map[string]string{"X-Draft-Revision": fmt.Sprint(rev)})
}

func (e *testEnv) waitJob(t *testing.T, jobID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status, env := e.do(t, "GET", "/api/jobs/"+jobID, nil, nil)
		if status != 200 {
			t.Fatalf("job status=%d env=%v", status, env)
		}
		data := env["data"].(map[string]any)
		st := data["status"].(string)
		if st == "succeeded" || st == "failed" || st == "cancelled" {
			return data
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("job %s did not finish", jobID)
	return nil
}

// testEnv additional fields to capture cookies/raw across helpers.
// (Declared here to keep the helper methods above readable.)

func TestHealthEndpoint(t *testing.T) {
	e := newTestEnv(t, true, true)
	status, env := e.rawRequest(t, "GET", "/api/health", nil, false, nil)
	if status != 200 || env["data"].(map[string]any)["version"] != "test" {
		t.Fatalf("status=%d env=%v", status, env)
	}
}

func TestLoginSetsCookieAndReturnsCSRF(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	if e.cookie == nil || !e.cookie.HttpOnly || e.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie=%+v", e.cookie)
	}
	if e.csrf == "" {
		t.Fatal("missing csrf")
	}
	status, env := e.do(t, "GET", "/api/session", nil, nil)
	if status != 200 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	if env["data"].(map[string]any)["user"].(map[string]any)["username"] != "admin" {
		t.Fatalf("%v", env)
	}
}

func TestCookieFlagsSecureInProduction(t *testing.T) {
	e := newTestEnv(t, false, true)
	status, _ := e.rawRequest(t, "POST", "/api/login", map[string]string{"username": "tester", "password": "secret123"}, false, nil)
	if status != 200 {
		t.Fatalf("status=%d", status)
	}
	if e.lastCookie == nil || !e.lastCookie.Secure || !e.lastCookie.HttpOnly || e.lastCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie=%+v", e.lastCookie)
	}
}

func TestLoginWrongPasswordLockedAfterFive(t *testing.T) {
	e := newTestEnv(t, true, true)
	for i := 0; i < 5; i++ {
		status, env := e.rawRequest(t, "POST", "/api/login", map[string]string{"username": "admin", "password": "salah"}, false, nil)
		if status != 401 || env["code"] != "invalid_credentials" {
			t.Fatalf("attempt %d status=%d env=%v", i+1, status, env)
		}
	}
	status, env := e.rawRequest(t, "POST", "/api/login", map[string]string{"username": "admin", "password": "admin"}, false, nil)
	if status != 429 || env["code"] != "locked" {
		t.Fatalf("status=%d env=%v", status, env)
	}
}

func TestSessionRequiresCookie(t *testing.T) {
	e := newTestEnv(t, true, true)
	status, env := e.rawRequest(t, "GET", "/api/session", nil, false, nil)
	if status != 401 || env["code"] != "unauthorized" {
		t.Fatalf("status=%d env=%v", status, env)
	}
}

func TestCSRFRequiredOnMutation(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	body := map[string]any{"ips": []map[string]any{{"ip": "10.10.10.10", "enabled": true}}}
	status, env := e.do(t, "PUT", "/api/lamanlabuh", body, map[string]string{"X-Draft-Revision": "0", "X-CSRF-Token": "wrong"})
	if status != 403 || env["code"] != "csrf_invalid" {
		t.Fatalf("status=%d env=%v", status, env)
	}
	status, env = e.do(t, "PUT", "/api/lamanlabuh", body, map[string]string{"X-Draft-Revision": "0"})
	if status != 200 {
		t.Fatalf("status=%d env=%v", status, env)
	}
}

func TestLogoutRevokes(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	status, _ := e.do(t, "POST", "/api/logout", nil, nil)
	if status != 200 {
		t.Fatalf("status=%d", status)
	}
	status, _ = e.do(t, "GET", "/api/session", nil, nil)
	if status != 401 {
		t.Fatalf("old session status=%d", status)
	}
}

func TestPasswordChangeRevokesOtherSessions(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	firstCookie, firstCSRF := e.cookie, e.csrf
	e.mustLogin(t, "admin", "admin")
	secondCookie := e.cookie
	// restore first as active
	e.cookie, e.csrf = firstCookie, firstCSRF
	status, env := e.do(t, "POST", "/api/account/password", map[string]string{"current_password": "admin", "new_password": "newpassword123"}, nil)
	if status != 200 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	// second session must be revoked
	e.cookie = secondCookie
	status, _ = e.do(t, "GET", "/api/session", nil, nil)
	if status != 401 {
		t.Fatalf("other session still valid: %d", status)
	}
	// current session must remain valid
	e.cookie = firstCookie
	status, _ = e.do(t, "GET", "/api/session", nil, nil)
	if status != 200 {
		t.Fatalf("current session revoked: %d", status)
	}
	// new password works
	e.cookie = nil
	status, _ = e.rawRequest(t, "POST", "/api/login", map[string]string{"username": "admin", "password": "newpassword123"}, false, nil)
	if status != 200 {
		t.Fatalf("login new password status=%d", status)
	}
}

func TestConfigStatusCountsPending(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	status, env := e.do(t, "GET", "/api/config/status", nil, nil)
	if status != 200 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["pending"].(bool) || data["pending_count"].(float64) != 0 {
		t.Fatalf("%v", data)
	}
	if st, _ := e.putIPs(t, 0, "10.10.10.10"); st != 200 {
		t.Fatalf("put status=%d", st)
	}
	_, env = e.do(t, "GET", "/api/config/status", nil, nil)
	data = env["data"].(map[string]any)
	if !data["pending"].(bool) || data["pending_count"].(float64) != 1 {
		t.Fatalf("%v", data)
	}
	if data["activation"].(map[string]any)["kind"] != "reload" {
		t.Fatalf("activation=%v", data["activation"])
	}
}

func TestLamanlabuhPutBumpsRevision(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	status, env := e.putIPs(t, 0, "10.10.10.10")
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 1 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	status, env = e.do(t, "GET", "/api/lamanlabuh", nil, nil)
	if status != 200 {
		t.Fatal(status)
	}
	data := env["data"].(map[string]any)
	if data["draft_revision"].(float64) != 1 || len(data["ips"].([]any)) != 1 {
		t.Fatalf("%v", data)
	}
	status, env = e.putIPs(t, 1, "10.10.10.10", "10.10.10.11")
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 2 {
		t.Fatalf("status=%d env=%v", status, env)
	}
}

func TestLamanlabuhPutStaleRevision409(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	if st, _ := e.putIPs(t, 0, "10.10.10.10"); st != 200 {
		t.Fatal(st)
	}
	status, env := e.putIPs(t, 0, "10.10.10.11")
	if status != 409 || env["code"] != "stale_draft" {
		t.Fatalf("status=%d env=%v", status, env)
	}
	_, env = e.do(t, "GET", "/api/lamanlabuh", nil, nil)
	ips := env["data"].(map[string]any)["ips"].([]any)
	if len(ips) != 1 || ips[0].(map[string]any)["ip"] != "10.10.10.10" {
		t.Fatalf("state overwritten: %v", ips)
	}
}

func TestLamanlabuhValidation(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	rev := int64(0)
	cases := []struct {
		name string
		ips  []string
	}{
		{"invalid", []string{"not-an-ip"}},
	}
	for _, c := range cases {
		status, _ := e.putIPs(t, rev, c.ips...)
		if status != 422 {
			t.Fatalf("%s status=%d", c.name, status)
		}
	}
	// duplicate
	body := map[string]any{"ips": []map[string]any{{"ip": "1.1.1.1", "enabled": true}, {"ip": "1.1.1.1", "enabled": false}}}
	st, _ := e.do(t, "PUT", "/api/lamanlabuh", body, map[string]string{"X-Draft-Revision": "0"})
	if st != 422 {
		t.Fatalf("duplicate status=%d", st)
	}
	// max 6 enabled v4
	var many []map[string]any
	for i := 1; i <= 7; i++ {
		many = append(many, map[string]any{"ip": fmt.Sprintf("10.0.0.%d", i), "enabled": true})
	}
	st, _ = e.do(t, "PUT", "/api/lamanlabuh", map[string]any{"ips": many}, map[string]string{"X-Draft-Revision": "0"})
	if st != 422 {
		t.Fatalf("max6 status=%d", st)
	}
}

func TestApplyRestartConfirmationRequired422(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	if _, err := e.db.Exec(`UPDATE settings SET v='no' WHERE k='dnssec'`); err != nil {
		t.Fatal(err)
	}
	status, env := e.do(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": false}, nil)
	if status != 422 || env["code"] != "restart_confirmation_required" {
		t.Fatalf("status=%d env=%v", status, env)
	}
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM jobs`).Scan(&n)
	if n != 0 {
		t.Fatalf("job created: %d", n)
	}
}

func TestApplyRefusesUnmanaged409(t *testing.T) {
	e := newTestEnv(t, true, false)
	e.mustLogin(t, "admin", "admin")
	if st, _ := e.putIPs(t, 0, "10.10.10.10"); st != 200 {
		t.Fatal(st)
	}
	conf := filepath.Join(e.root, "etc/unbound/unbound.conf")
	_ = os.MkdirAll(filepath.Dir(conf), 0755)
	_ = os.WriteFile(conf, []byte("server:\n  interface: 0.0.0.0\n"), 0644)
	status, env := e.do(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": false}, nil)
	if status != 409 || env["code"] != "unmanaged_config_present" {
		t.Fatalf("status=%d env=%v", status, env)
	}
}

func TestApplyCreatesJobAndStreamsSteps(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	if st, _ := e.putIPs(t, 0, "10.10.10.10"); st != 200 {
		t.Fatal(st)
	}
	status, env := e.do(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": false}, nil)
	if status != 202 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	jobID := env["data"].(map[string]any)["job_id"].(string)
	job := e.waitJob(t, jobID)
	if job["status"] != "succeeded" {
		t.Fatalf("job=%v", job)
	}
	if st, _ := e.do(t, "GET", "/api/config/versions", nil, nil); st != 200 {
		t.Fatal(st)
	}
	_, env = e.do(t, "GET", "/api/audit?limit=10", nil, nil)
	rows := env["data"].([]any)
	found := false
	for _, r := range rows {
		m := r.(map[string]any)
		if m["action"] == "config.apply" && m["result"] == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit missing apply: %v", rows)
	}
	// SSE replay of finished job
	req, _ := http.NewRequest("GET", e.ts.URL+"/api/jobs/"+jobID+"/stream", nil)
	req.AddCookie(e.cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	dataLines := 0
	done := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data: ") && !strings.Contains(line, `"status"`) {
			dataLines++
		}
		if line == "event: done" {
			done = true
			break
		}
	}
	if !done || dataLines < 2 {
		t.Fatalf("done=%v dataLines=%d", done, dataLines)
	}
	// applied state
	_, env = e.do(t, "GET", "/api/config/status", nil, nil)
	data := env["data"].(map[string]any)
	if data["pending"].(bool) || data["applied_revision"].(float64) != 1 {
		t.Fatalf("%v", data)
	}
}

func TestApplyAndDiscardAndVersionRestore(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "admin")
	// apply revision 1 with 1.1.1.1
	st, _ := e.putIPs(t, 0, "1.1.1.1")
	if st != 200 {
		t.Fatal(st)
	}
	_, env := e.do(t, "POST", "/api/config/apply", map[string]any{}, nil)
	job := e.waitJob(t, env["data"].(map[string]any)["job_id"].(string))
	if job["status"] != "succeeded" {
		t.Fatalf("job=%v", job)
	}
	// diff should show added line before apply? test now new change
	st, _ = e.putIPs(t, 1, "2.2.2.2")
	if st != 200 {
		t.Fatal(st)
	}
	_, env = e.do(t, "GET", "/api/config/diff", nil, nil)
	files := env["data"].(map[string]any)["files"].([]any)
	foundDiff := false
	for _, f := range files {
		m := f.(map[string]any)
		if strings.HasSuffix(m["path"].(string), "dnsku-lamanlabuh.conf") {
			patch, _ := m["patch"].(string)
			if strings.Contains(patch, `+local-data: "blacklist. 60 IN A 2.2.2.2"`) {
				foundDiff = true
			}
		}
	}
	if !foundDiff {
		t.Fatalf("diff missing added line: %v", files)
	}
	// discard should restore IP 1.1.1.1 and pending false
	st, _ = e.do(t, "POST", "/api/config/discard", nil, nil)
	if st != 200 {
		t.Fatal(st)
	}
	_, env = e.do(t, "GET", "/api/lamanlabuh", nil, nil)
	ips := env["data"].(map[string]any)["ips"].([]any)
	if len(ips) != 1 || ips[0].(map[string]any)["ip"] != "1.1.1.1" {
		t.Fatalf("discard ips=%v", ips)
	}
	_, env = e.do(t, "GET", "/api/config/status", nil, nil)
	if env["data"].(map[string]any)["pending"].(bool) {
		t.Fatalf("still pending after discard: %v", env["data"])
	}
	// apply 2.2.2.2 as revision 2
	draftRev := int64(env["data"].(map[string]any)["draft_revision"].(float64))
	st, _ = e.putIPs(t, draftRev, "2.2.2.2")
	if st != 200 {
		t.Fatal(st)
	}
	_, env = e.do(t, "POST", "/api/config/apply", map[string]any{}, nil)
	job = e.waitJob(t, env["data"].(map[string]any)["job_id"].(string))
	if job["status"] != "succeeded" {
		t.Fatalf("second job=%v", job)
	}
	// re-apply version 1 -> state must have 1.1.1.1
	_, env = e.do(t, "GET", "/api/config/versions", nil, nil)
	versions := env["data"].([]any)
	if len(versions) != 2 {
		t.Fatalf("versions=%v", versions)
	}
	firstID := int64(versions[1].(map[string]any)["id"].(float64))
	status, env := e.do(t, "POST", fmt.Sprintf("/api/config/versions/%d/apply", firstID), map[string]any{}, nil)
	if status != 202 {
		t.Fatalf("version apply status=%d env=%v", status, env)
	}
	job = e.waitJob(t, env["data"].(map[string]any)["job_id"].(string))
	if job["status"] != "succeeded" {
		t.Fatalf("version job=%v", job)
	}
	_, env = e.do(t, "GET", "/api/lamanlabuh", nil, nil)
	ips = env["data"].(map[string]any)["ips"].([]any)
	if len(ips) != 1 || ips[0].(map[string]any)["ip"] != "1.1.1.1" {
		t.Fatalf("version restore ips=%v", ips)
	}
	// state snapshot consistent
	st2, _ := configstate.Load(context.Background(), e.db)
	if len(st2.Lamanlabuh) != 1 || st2.Lamanlabuh[0].IP != "1.1.1.1" {
		t.Fatalf("db state=%v", st2.Lamanlabuh)
	}
}

func TestSessionsListAndDelete(t *testing.T) {
	e := newTestEnv(t, false, true)
	e.mustLogin(t, "tester", "secret123")
	first := e.cookie
	e.mustLogin(t, "tester", "secret123")
	second := e.cookie
	_, env := e.do(t, "GET", "/api/sessions", nil, nil)
	rows := env["data"].([]any)
	if len(rows) < 2 {
		t.Fatalf("rows=%v", rows)
	}
	var target float64
	for _, r := range rows {
		m := r.(map[string]any)
		if m["current"].(bool) {
			continue
		}
		target = m["id"].(float64)
		break
	}
	if target == 0 {
		t.Fatal("no non-current session")
	}
	st, _ := e.do(t, "DELETE", fmt.Sprintf("/api/sessions/%d", int64(target)), nil, nil)
	if st != 200 {
		t.Fatal(st)
	}
	e.cookie = first
	st, _ = e.do(t, "GET", "/api/session", nil, nil)
	if st != 401 {
		t.Fatalf("deleted session still valid: %d", st)
	}
	e.cookie = second
	st, _ = e.do(t, "GET", "/api/session", nil, nil)
	if st != 200 {
		t.Fatalf("current session revoked: %d", st)
	}
}
