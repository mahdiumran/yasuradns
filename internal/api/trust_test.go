package api

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
)

func trustChain(v any) string {
	arr, _ := v.([]any)
	parts := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " | ")
}

func insertAPIUser(t *testing.T, e *testEnv, username, password, role string) {
	t.Helper()
	hash, err := auth.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?)`, username, hash, role, now, now); err != nil {
		t.Fatal(err)
	}
}

func TestTrustLookupPrecedenceCDBAndRoles(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	writeAPICDB(t, filepath.Join(e.root, "etc/unbound/db/blacklist.db"),
		"deep.other.test", "both.example", "blocked.test")

	if st, _ := e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "allow.example"}, revHeaders(0)); st != 201 {
		t.Fatalf("whitelist allow status=%d", st)
	}
	if st, _ := e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "both.example"}, revHeaders(1)); st != 201 {
		t.Fatalf("whitelist both status=%d", st)
	}
	if st, _ := e.do(t, "POST", "/api/blacklist", map[string]any{"value": "local.example"}, revHeaders(2)); st != 201 {
		t.Fatalf("blacklist local status=%d", st)
	}
	if st, _ := e.do(t, "POST", "/api/blacklist", map[string]any{"value": "https://urlblock.example/x"}, revHeaders(3)); st != 201 {
		t.Fatalf("blacklist url status=%d", st)
	}

	lookup := func(domain string) map[string]any {
		t.Helper()
		status, env := e.do(t, "GET", "/api/trust/lookup?domain="+domain, nil, nil)
		if status != 200 {
			t.Fatalf("lookup %q status=%d env=%v", domain, status, env)
		}
		return env["data"].(map[string]any)
	}

	// Whitelist wins over CDB for subdomains.
	d := lookup("x.both.example")
	if d["domain"] != "x.both.example" || d["verdict"] != "whitelisted" || d["whitelisted"] != true {
		t.Fatalf("both data=%v", d)
	}
	chain := trustChain(d["chain"])
	if !strings.Contains(chain, "whitelist cocok: both.example") {
		t.Fatalf("whitelist chain=%q", chain)
	}
	if d["blacklisted_cdb"] != false || d["cdb_hit"] != "" {
		t.Fatalf("whitelist cdb fields=%v", d)
	}
	wl := d["whitelist"].(map[string]any)
	if wl["matched"] != true || wl["entry"] != "both.example" {
		t.Fatalf("whitelist=%v", wl)
	}

	// Local blacklist wins over CDB and reports matched entry.
	d = lookup("sub.local.example")
	if d["verdict"] != "blacklisted_local" || d["blacklisted_local"] != true {
		t.Fatalf("local data=%v", d)
	}
	loc := d["local"].(map[string]any)
	if loc["matched"] != true || loc["entry"] != "local.example" {
		t.Fatalf("local=%v", loc)
	}
	if !strings.Contains(trustChain(d["chain"]), "blacklist lokal cocok: local.example") {
		t.Fatalf("local chain=%v", d["chain"])
	}

	// URL blacklist entry reduces to host and matches subdomains.
	d = lookup("a.URLBLOCK.example")
	if d["verdict"] != "blacklisted_local" || d["local"].(map[string]any)["entry"] != "urlblock.example" {
		t.Fatalf("url local data=%v", d)
	}

	// CDB parent walk with case-insensitive input.
	d = lookup("X.Deep.Other.Test")
	if d["verdict"] != "blacklisted_cdb" || d["cdb_hit"] != "deep.other.test" || d["blacklisted_cdb"] != true {
		t.Fatalf("cdb data=%v", d)
	}
	cdbInfo := d["cdb"].(map[string]any)
	if cdbInfo["available"] != true || cdbInfo["hit"] != true || cdbInfo["match"] != "deep.other.test" {
		t.Fatalf("cdb=%v", cdbInfo)
	}
	if !strings.Contains(trustChain(d["chain"]), "CDB Komdigi cocok: deep.other.test") {
		t.Fatalf("cdb chain=%v", d["chain"])
	}

	// Allowed verdict has full explanation chain and object fields.
	d = lookup("unknown.example")
	if d["verdict"] != "allowed" || d["whitelisted"] != false || d["blacklisted_local"] != false || d["blacklisted_cdb"] != false {
		t.Fatalf("allowed data=%v", d)
	}
	chain = trustChain(d["chain"])
	if !strings.Contains(chain, "tidak ada whitelist") || !strings.Contains(chain, "tidak ada di CDB Komdigi") {
		t.Fatalf("allowed chain=%q", chain)
	}
	if len(d["whitelist"].(map[string]any)) == 0 || len(d["local"].(map[string]any)) == 0 {
		t.Fatalf("missing whitelist/local detail: %v", d)
	}

	// Validation and missing query.
	if st, env := e.do(t, "GET", "/api/trust/lookup", nil, nil); st != 400 || env["code"] != "bad_request" {
		t.Fatalf("missing domain status=%d env=%v", st, env)
	}
	if st, env := e.do(t, "GET", "/api/trust/lookup?domain=bad..example", nil, nil); st != 422 || env["code"] != "validation_error" {
		t.Fatalf("invalid domain status=%d env=%v", st, env)
	}

	// Viewer can read lookup but search job creation is a protected mutation.
	insertAPIUser(t, e, "viewer-trust", "viewerpass1", "viewer")
	e.mustLogin(t, "viewer-trust", "viewerpass1")
	if st, _ := e.do(t, "GET", "/api/trust/lookup?domain=local.example", nil, nil); st != 200 {
		t.Fatalf("viewer lookup status=%d", st)
	}
	if st, env := e.do(t, "POST", "/api/trust/search", map[string]any{"query": "example"}, nil); st != 403 || env["code"] != "forbidden" {
		t.Fatalf("viewer search status=%d env=%v", st, env)
	}
}

func TestTrustLookupWithoutCDBReportsUnavailable(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, "GET", "/api/trust/lookup?domain=unknown.example", nil, nil)
	if status != 200 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	d := env["data"].(map[string]any)
	if d["verdict"] != "allowed" || d["cdb"].(map[string]any)["available"] != false {
		t.Fatalf("data=%v", d)
	}
	if !strings.Contains(trustChain(d["chain"]), "CDB Komdigi: CDB belum tersedia") {
		t.Fatalf("chain=%v", d["chain"])
	}
}

func TestTrustSearchJobCapCaseSpecialCharsAndNOC(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	trustPath := filepath.Join(e.root, "etc/unbound/db/trust.txt")
	if err := os.MkdirAll(filepath.Dir(trustPath), 0755); err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	body.WriteString("alpha.example\nBeta.Example\nfoo.*bar.example\nnotregex.example\nliteral[abc].example\n")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&body, "cap%d.example\n", i)
	}
	if err := os.WriteFile(trustPath, []byte(body.String()), 0644); err != nil {
		t.Fatal(err)
	}

	run := func(user, pass, query string, limit int) map[string]any {
		t.Helper()
		e.mustLogin(t, user, pass)
		status, env := e.do(t, "POST", "/api/trust/search", map[string]any{"query": query, "limit": limit}, nil)
		if status != 202 {
			t.Fatalf("search %q status=%d env=%v", query, status, env)
		}
		jobID := env["data"].(map[string]any)["job_id"].(string)
		job := e.waitJob(t, jobID)
		if job["status"] != "succeeded" {
			t.Fatalf("search %q job=%v", query, job)
		}
		return map[string]any{"job": job, "job_id": jobID}
	}

	// Case-insensitive substring match.
	r := run("admin", "dev-test-admin-password", "beta", 5)
	jr := r["job"].(map[string]any)["result"].(map[string]any)
	results := jr["results"].([]any)
	if len(results) != 1 || results[0] != "Beta.Example" || int(jr["returned"].(float64)) != 1 || jr["truncated"] != false {
		t.Fatalf("beta result=%v", jr)
	}

	// Special regex characters are literal substrings, not patterns.
	r = run("admin", "dev-test-admin-password", ".*", 5)
	jr = r["job"].(map[string]any)["result"].(map[string]any)
	results = jr["results"].([]any)
	if len(results) != 1 || results[0] != "foo.*bar.example" {
		t.Fatalf("special .* result=%v", jr)
	}
	r = run("admin", "dev-test-admin-password", "[abc]", 5)
	jr = r["job"].(map[string]any)["result"].(map[string]any)
	results = jr["results"].([]any)
	if len(results) != 1 || results[0] != "literal[abc].example" {
		t.Fatalf("special [] result=%v", jr)
	}

	// Capped results and incremental job log lines, plus max/timeout in params.
	r = run("admin", "dev-test-admin-password", "cap", 3)
	job := r["job"].(map[string]any)
	jobID := r["job_id"].(string)
	jr = job["result"].(map[string]any)
	results = jr["results"].([]any)
	if len(results) != 3 || jr["returned"].(float64) != 3 || jr["truncated"] != true || jr["timed_out"] != false {
		t.Fatalf("cap result=%v", jr)
	}
	for i, want := range []string{"cap1.example", "cap2.example", "cap3.example"} {
		if results[i] != want {
			t.Fatalf("results[%d]=%v want %s", i, results[i], want)
		}
	}
	var params string
	if err := e.db.QueryRow(`SELECT params_json FROM jobs WHERE id=?`, jobID).Scan(&params); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(params, `"limit":3`) || !strings.Contains(params, `"timeout_ms":`) || !strings.Contains(params, `"query":"cap"`) {
		t.Fatalf("params=%s", params)
	}
	var logCount int
	if err := e.db.QueryRow(`SELECT count(*) FROM job_logs WHERE job_id=? AND line IN ('cap1.example','cap2.example','cap3.example')`, jobID).Scan(&logCount); err != nil {
		t.Fatal(err)
	}
	if logCount != 3 {
		t.Fatalf("streamed result log count=%d", logCount)
	}
	var auditResult string
	if err := e.db.QueryRow(`SELECT result FROM audit WHERE action='trust.search' AND job_id=?`, jobID).Scan(&auditResult); err != nil || auditResult != "ok" {
		t.Fatalf("audit result=%q err=%v", auditResult, err)
	}

	// NOC is allowed to run a search job.
	insertAPIUser(t, e, "noc-trust", "nocpass1", "noc")
	r = run("noc-trust", "nocpass1", "alpha", 5)
	if r["job"].(map[string]any)["status"] != "succeeded" {
		t.Fatalf("noc search=%v", r["job"])
	}

	// Validation errors.
	e.mustLogin(t, "admin", "dev-test-admin-password")
	if st, env := e.do(t, "POST", "/api/trust/search", map[string]any{"query": ""}, nil); st != 422 || env["code"] != "validation_error" {
		t.Fatalf("empty query status=%d env=%v", st, env)
	}
	if st, env := e.do(t, "POST", "/api/trust/search", map[string]any{"query": strings.Repeat("x", 300)}, nil); st != 422 || env["code"] != "validation_error" {
		t.Fatalf("long query status=%d env=%v", st, env)
	}
}

func TestTrustSearchMissingFileAndTimeout(t *testing.T) {
	t.Run("missing trust.txt fails job", func(t *testing.T) {
		e := newTestEnv(t, true, true)
		e.mustLogin(t, "admin", "dev-test-admin-password")
		status, env := e.do(t, "POST", "/api/trust/search", map[string]any{"query": "example"}, nil)
		if status != 202 {
			t.Fatalf("status=%d env=%v", status, env)
		}
		jobID := env["data"].(map[string]any)["job_id"].(string)
		job := e.waitJob(t, jobID)
		if job["status"] != "failed" || !strings.Contains(job["error"].(string), "trust.txt") {
			t.Fatalf("job=%v", job)
		}
		var auditResult string
		if err := e.db.QueryRow(`SELECT result FROM audit WHERE action='trust.search' AND job_id=?`, jobID).Scan(&auditResult); err != nil || auditResult != "failed" {
			t.Fatalf("audit result=%q err=%v", auditResult, err)
		}
	})

	t.Run("timeout streams partial summary", func(t *testing.T) {
		e := newTestEnv(t, true, true)
		e.mustLogin(t, "admin", "dev-test-admin-password")
		trustPath := filepath.Join(e.root, "etc/unbound/db/trust.txt")
		if err := os.MkdirAll(filepath.Dir(trustPath), 0755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(trustPath)
		if err != nil {
			t.Fatal(err)
		}
		bw := bufio.NewWriterSize(f, 256*1024)
		for i := 0; i < 300000; i++ {
			fmt.Fprintf(bw, "line%06d.example\n", i)
		}
		if err := bw.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		status, env := e.do(t, "POST", "/api/trust/search", map[string]any{"query": "zzz-no-match", "timeout_ms": 1}, nil)
		if status != 202 {
			t.Fatalf("status=%d env=%v", status, env)
		}
		jobID := env["data"].(map[string]any)["job_id"].(string)
		job := e.waitJob(t, jobID)
		if job["status"] != "succeeded" {
			t.Fatalf("job=%v", job)
		}
		jr := job["result"].(map[string]any)
		if jr["timed_out"] != true || jr["returned"].(float64) != 0 {
			t.Fatalf("timeout result=%v", jr)
		}
		if jr["scanned"].(float64) >= 300000 {
			t.Fatalf("expected scan to stop before EOF: scanned=%v", jr["scanned"])
		}
	})
}
