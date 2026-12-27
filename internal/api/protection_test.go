package api

import (
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
)

func revHeaders(rev int64) map[string]string {
	return map[string]string{"X-Draft-Revision": itoaTest(rev)}
}

func itoaTest(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestWhitelistCRUDRevisionValidationAudit(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")

	// empty list
	status, env := e.do(t, "GET", "/api/whitelist", nil, nil)
	if status != 200 {
		t.Fatalf("GET status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["draft_revision"].(float64) != 0 || len(data["entries"].([]any)) != 0 {
		t.Fatalf("data=%v", data)
	}

	// create normalizes and bumps revision
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": " Example.COM. ", "note": "uji"}, revHeaders(0))
	if status != 201 {
		t.Fatalf("create status=%d env=%v", status, env)
	}
	data = env["data"].(map[string]any)
	entry := data["entry"].(map[string]any)
	if entry["domain"] != "example.com" || data["draft_revision"].(float64) != 1 {
		t.Fatalf("data=%v", data)
	}
	id := int64(entry["id"].(float64))

	// stale revision -> 409, state retained
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "other.example"}, revHeaders(0))
	if status != 409 || env["code"] != "stale_draft" || env["draft_revision"].(float64) != 1 {
		t.Fatalf("stale status=%d env=%v", status, env)
	}
	// missing revision -> 400
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "other.example"}, nil)
	if status != 400 || env["code"] != "missing_draft_revision" {
		t.Fatalf("missing rev status=%d env=%v", status, env)
	}
	// invalid domain
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "bad..example"}, revHeaders(1))
	if status != 422 || env["code"] != "validation_error" {
		t.Fatalf("invalid status=%d env=%v", status, env)
	}
	// duplicate
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "EXAMPLE.com"}, revHeaders(1))
	if status != 409 || env["code"] != "duplicate_entry" {
		t.Fatalf("dup status=%d env=%v", status, env)
	}

	// patch note
	status, env = e.do(t, "PATCH", "/api/whitelist/"+itoaTest(id), map[string]any{"note": "baru"}, revHeaders(1))
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 2 {
		t.Fatalf("patch status=%d env=%v", status, env)
	}
	_, env = e.do(t, "GET", "/api/whitelist", nil, nil)
	entries := env["data"].(map[string]any)["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["note"] != "baru" {
		t.Fatalf("entries=%v", entries)
	}
	// patch domain duplicate check
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "second.example"}, revHeaders(2))
	if status != 201 {
		t.Fatalf("create2 status=%d env=%v", status, env)
	}
	status, _ = e.do(t, "PATCH", "/api/whitelist/"+itoaTest(id), map[string]any{"domain": "second.example"}, revHeaders(3))
	if status != 409 {
		t.Fatalf("patch dup status=%d", status)
	}
	// delete, then 404
	status, env = e.do(t, "DELETE", "/api/whitelist/"+itoaTest(id), nil, revHeaders(3))
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 4 {
		t.Fatalf("delete status=%d env=%v", status, env)
	}
	status, _ = e.do(t, "DELETE", "/api/whitelist/"+itoaTest(id), nil, revHeaders(4))
	if status != 404 {
		t.Fatalf("delete missing status=%d", status)
	}

	// audit rows written
	var n int
	if err := e.db.QueryRow(`SELECT count(*) FROM audit WHERE action IN ('whitelist.create','whitelist.update','whitelist.delete')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 4 {
		t.Fatalf("audit whitelist rows=%d", n)
	}

	// diff reflects rendered whitelist
	_, env = e.do(t, "GET", "/api/config/diff", nil, nil)
	files := env["data"].(map[string]any)["files"].([]any)
	found := false
	for _, f := range files {
		m := f.(map[string]any)
		if strings.HasSuffix(m["path"].(string), "yasuradns-whitelist.conf") {
			patch, _ := m["patch"].(string)
			if strings.Contains(patch, `+local-zone: "second.example." whitelist`) {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("diff missing whitelist render: %v", files)
	}
}

func TestWhitelistBulkPastePerLineReport(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	if st, _ := e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "existing.example"}, revHeaders(0)); st != 201 {
		t.Fatalf("seed create status=%d", st)
	}
	// invalid lines reject atomically with source line numbers
	text := "# komentar\n\nvalid.example\nbad..example\nEXISTING.example\nother.example\n"
	status, env := e.do(t, "POST", "/api/whitelist/bulk", map[string]any{"text": text}, revHeaders(1))
	if status != 422 || env["code"] != "validation_error" {
		t.Fatalf("bulk invalid status=%d env=%v", status, env)
	}
	inv, _ := env["invalid"].([]any)
	if len(inv) != 1 {
		t.Fatalf("invalid=%v", env)
	}
	item := inv[0].(map[string]any)
	if item["line"].(float64) != 4 || item["value"] != "bad..example" {
		t.Fatalf("invalid item=%v", item)
	}
	// nothing added, revision unchanged
	_, env = e.do(t, "GET", "/api/whitelist", nil, nil)
	if env["data"].(map[string]any)["draft_revision"].(float64) != 1 || len(env["data"].(map[string]any)["entries"].([]any)) != 1 {
		t.Fatalf("invalid bulk changed state: %v", env)
	}

	text = "valid.example\nEXISTING.example\nvalid.example\nsub.valid.example\n"
	status, env = e.do(t, "POST", "/api/whitelist/bulk", map[string]any{"text": text}, revHeaders(1))
	if status != 200 {
		t.Fatalf("bulk status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if len(data["added"].([]any)) != 2 || data["draft_revision"].(float64) != 2 {
		t.Fatalf("data=%v", data)
	}
	dups := data["duplicates"].([]any)
	if len(dups) != 2 {
		t.Fatalf("dups=%v", dups)
	}
	if dups[0].(map[string]any)["line"].(float64) != 2 || dups[1].(map[string]any)["line"].(float64) != 3 {
		t.Fatalf("dup lines=%v", dups)
	}

	// bulk duplicates only does not bump revision
	status, env = e.do(t, "POST", "/api/whitelist/bulk", map[string]any{"text": "existing.example\n"}, revHeaders(2))
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 2 || len(env["data"].(map[string]any)["added"].([]any)) != 0 {
		t.Fatalf("dup-only status=%d env=%v", status, env)
	}
	// entries array supported
	status, env = e.do(t, "POST", "/api/whitelist/bulk", map[string]any{"entries": []string{"arr.example"}}, revHeaders(2))
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 3 {
		t.Fatalf("entries bulk status=%d env=%v", status, env)
	}
	// download/export-like GET has all sorted
	_, env = e.do(t, "GET", "/api/whitelist", nil, nil)
	entries := env["data"].(map[string]any)["entries"].([]any)
	last := ""
	for _, x := range entries {
		d := x.(map[string]any)["domain"].(string)
		if d < last {
			t.Fatalf("not sorted: %s after %s", d, last)
		}
		last = d
	}
}

func TestBlacklistCRUDKindPreservedAndConflicts(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	// whitelist example.com conflicts with blacklist sub.example.com and direct
	status, env := e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "example.com"}, revHeaders(0))
	if status != 201 {
		t.Fatalf("wl create status=%d env=%v", status, env)
	}
	_ = env
	status, env = e.do(t, "POST", "/api/blacklist", map[string]any{"value": "Sub.Example.COM."}, revHeaders(1))
	if status != 201 {
		t.Fatalf("bl domain status=%d env=%v", status, env)
	}
	dom := env["data"].(map[string]any)["entry"].(map[string]any)
	if dom["kind"] != "domain" || dom["value"] != "sub.example.com" {
		t.Fatalf("domain entry=%v", dom)
	}
	// URL entry remains URL, kind url
	status, env = e.do(t, "POST", "/api/blacklist", map[string]any{"kind": "url", "value": "HTTPS://Bad.Example:8443/Path?x=1", "note": "u"}, revHeaders(2))
	if status != 201 {
		t.Fatalf("bl url status=%d env=%v", status, env)
	}
	urlEnt := env["data"].(map[string]any)["entry"].(map[string]any)
	if urlEnt["kind"] != "url" || !strings.HasPrefix(urlEnt["value"].(string), "https://bad.example:8443/") {
		t.Fatalf("url entry=%v", urlEnt)
	}
	urlID := int64(urlEnt["id"].(float64))

	// mismatch kind rejected
	status, _ = e.do(t, "POST", "/api/blacklist", map[string]any{"kind": "domain", "value": "https://x.example"}, revHeaders(3))
	if status != 422 {
		t.Fatalf("mismatch kind status=%d", status)
	}
	// invalid and duplicate
	status, _ = e.do(t, "POST", "/api/blacklist", map[string]any{"value": "bad..host"}, revHeaders(3))
	if status != 422 {
		t.Fatalf("invalid bl status=%d", status)
	}
	status, _ = e.do(t, "POST", "/api/blacklist", map[string]any{"value": "sub.example.com"}, revHeaders(3))
	if status != 409 {
		t.Fatalf("dup bl status=%d", status)
	}

	// conflict badges: whitelist sees blacklist sub.example.com (subtree), blacklist URL does not conflict unless host matches
	_, env = e.do(t, "GET", "/api/whitelist", nil, nil)
	entries := env["data"].(map[string]any)["entries"].([]any)
	w0 := entries[0].(map[string]any)
	if w0["conflict"] != true || len(w0["conflicts"].([]any)) != 1 {
		t.Fatalf("whitelist conflict=%v", w0)
	}
	_, env = e.do(t, "GET", "/api/blacklist", nil, nil)
	bentries := env["data"].(map[string]any)["entries"].([]any)
	if len(bentries) != 2 {
		t.Fatalf("blacklist entries=%v", bentries)
	}
	conflictCount := 0
	for _, x := range bentries {
		m := x.(map[string]any)
		if m["conflict"] == true {
			conflictCount++
		}
	}
	if conflictCount != 1 {
		t.Fatalf("blacklist conflicts=%v", bentries)
	}

	// PATCH URL -> domain preserves derived kind and updates note
	status, env = e.do(t, "PATCH", "/api/blacklist/"+itoaTest(urlID), map[string]any{"value": "Changed.Example.", "note": "now domain"}, revHeaders(3))
	if status != 200 {
		t.Fatalf("patch status=%d env=%v", status, env)
	}
	pe := env["data"].(map[string]any)["entry"].(map[string]any)
	if pe["kind"] != "domain" || pe["value"] != "changed.example" || pe["note"] != "now domain" {
		t.Fatalf("patched=%v", pe)
	}
	// PATCH kind mismatch rejected
	status, _ = e.do(t, "PATCH", "/api/blacklist/"+itoaTest(urlID), map[string]any{"kind": "url"}, revHeaders(4))
	if status != 422 {
		t.Fatalf("patch mismatch status=%d", status)
	}

	// DELETE
	status, env = e.do(t, "DELETE", "/api/blacklist/"+itoaTest(urlID), nil, revHeaders(4))
	if status != 200 || env["data"].(map[string]any)["draft_revision"].(float64) != 5 {
		t.Fatalf("delete status=%d env=%v", status, env)
	}
	status, _ = e.do(t, "DELETE", "/api/blacklist/"+itoaTest(urlID), nil, revHeaders(5))
	if status != 404 {
		t.Fatalf("delete missing status=%d", status)
	}

	// bulk blacklist mixed domain+url, line numbers, duplicate report
	status, env = e.do(t, "POST", "/api/blacklist/bulk", map[string]any{"text": "https://One.Example/a\nbad//line\nURL.example\nsub.example.com\n"}, revHeaders(5))
	if status != 422 || env["code"] != "validation_error" {
		t.Fatalf("bulk invalid status=%d env=%v", status, env)
	}
	inv := env["invalid"].([]any)
	if len(inv) != 1 || inv[0].(map[string]any)["line"].(float64) != 2 {
		t.Fatalf("invalid=%v", env)
	}
	status, env = e.do(t, "POST", "/api/blacklist/bulk", map[string]any{"text": "https://one.example/a\nsub.example.com\nhttps://two.example/b\n"}, revHeaders(5))
	if status != 200 {
		t.Fatalf("bulk status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if len(data["added"].([]any)) != 2 || len(data["duplicates"].([]any)) != 1 {
		t.Fatalf("bulk data=%v", data)
	}
	kinds := map[string]bool{}
	for _, x := range data["added"].([]any) {
		m := x.(map[string]any)
		kinds[m["kind"].(string)] = true
		if m["kind"] == "url" && !strings.Contains(m["value"].(string), "://") {
			t.Fatalf("url value lost scheme: %v", m)
		}
	}
	if !kinds["url"] {
		t.Fatalf("expected url added: %v", data)
	}
	// audit
	var n int
	if err := e.db.QueryRow(`SELECT count(*) FROM audit WHERE action LIKE 'blacklist.%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 4 {
		t.Fatalf("blacklist audit=%d", n)
	}
}

func TestProtectionRoleMiddlewareAndCSRF(t *testing.T) {
	e := newTestEnv(t, true, true)
	hash, err := auth.Hash("secret123")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, u := range []struct{ name, role string }{{"noc1", "noc"}, {"viewer1", "viewer"}} {
		if _, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?)`, u.name, hash, u.role, now, now); err != nil {
			t.Fatal(err)
		}
	}

	// NOC may mutate
	e.mustLogin(t, "noc1", "secret123")
	status, env := e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "noc.example"}, revHeaders(0))
	if status != 201 {
		t.Fatalf("noc create status=%d env=%v", status, env)
	}

	// viewer read-only
	e.mustLogin(t, "viewer1", "secret123")
	status, _ = e.do(t, "GET", "/api/whitelist", nil, nil)
	if status != 200 {
		t.Fatalf("viewer read status=%d", status)
	}
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "viewer.example"}, revHeaders(1))
	if status != 403 || env["code"] != "forbidden" {
		t.Fatalf("viewer write status=%d env=%v", status, env)
	}
	status, _ = e.do(t, "PUT", "/api/lamanlabuh", map[string]any{"ips": []any{}}, revHeaders(1))
	if status != 403 {
		t.Fatalf("viewer lamanlabuh write status=%d", status)
	}

	// CSRF still required for NOC
	e.mustLogin(t, "noc1", "secret123")
	status, env = e.do(t, "POST", "/api/whitelist", map[string]any{"domain": "csrf.example"}, map[string]string{"X-Draft-Revision": "1", "X-CSRF-Token": "bad"})
	if status != 403 || env["code"] != "csrf_invalid" {
		t.Fatalf("csrf status=%d env=%v", status, env)
	}
}
