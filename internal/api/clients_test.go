package api

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"yasuradns/internal/auth"
)

func (e *testEnv) putClients(t *testing.T, rev int64, body map[string]any, xff string) (int, map[string]any) {
	t.Helper()
	h := map[string]string{"X-Draft-Revision": fmt.Sprint(rev)}
	if xff != "" {
		h["X-Forwarded-For"] = xff
	}
	return e.do(t, http.MethodPut, "/api/clients", body, h)
}

func insertClientUser(t *testing.T, e *testEnv, username, password, role string) {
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

func TestClientsGetFieldsAndLoopbackInjection(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")

	status, env := e.do(t, http.MethodGet, "/api/clients", nil, nil)
	if status != 200 {
		t.Fatalf("status=%d body=%v", status, env)
	}
	data := env["data"].(map[string]any)
	loopback := data["loopback"].([]any)
	if len(loopback) != 2 {
		t.Fatalf("loopback missing: %v", data)
	}
	if data["operator_ip"] == "" || data["would_exclude"] != false {
		t.Fatalf("unexpected metadata: %v", data)
	}
	if data["draft_revision"].(float64) != 0 {
		t.Fatalf("unexpected revision: %v", data)
	}

	status, env = e.putClients(t, 0, map[string]any{"clients": []map[string]any{}}, "")
	if status != 200 {
		t.Fatalf("empty save status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodGet, "/api/clients", nil, nil)
	if status != 200 {
		t.Fatalf("get status=%d env=%v", status, env)
	}
	data = env["data"].(map[string]any)
	if len(data["clients"].([]any)) != 0 || len(data["loopback"].([]any)) != 2 {
		t.Fatalf("loopback must remain injected while user list is empty: %v", data)
	}
}

func TestClientsValidationOverlapNormalizationAndStaleRevision(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	badCases := []struct {
		name    string
		clients []map[string]any
	}{
		{"invalid", []map[string]any{{"cidr": "not-a-cidr"}}},
		{"port", []map[string]any{{"cidr": "10.0.0.1:53"}}},
		{"duplicate", []map[string]any{{"cidr": "10.0.0.0/24"}, {"cidr": "10.0.0.0/24"}}},
		{"overlap", []map[string]any{{"cidr": "10.0.0.0/24"}, {"cidr": "10.0.0.128/25"}}},
		{"family", []map[string]any{{"cidr": "10.0.0.0/24", "family": "v6"}}},
		{"loopback", []map[string]any{{"cidr": "127.0.0.0/8"}}},
	}
	for _, tc := range badCases {
		status, env := e.putClients(t, 0, map[string]any{"clients": tc.clients}, "")
		if status != 422 || env["code"] != "validation_error" {
			t.Fatalf("%s: status=%d env=%v", tc.name, status, env)
		}
	}

	status, env := e.putClients(t, 0, map[string]any{"clients": []map[string]any{
		{"cidr": "10.0.0.7/24", "note": "office"},
		{"cidr": "2001:db8::/32"},
	}}, "")
	if status != 200 {
		t.Fatalf("save status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	clients := data["clients"].([]any)
	if len(clients) != 2 {
		t.Fatalf("unexpected clients: %v", data)
	}
	first := clients[0].(map[string]any)
	second := clients[1].(map[string]any)
	if first["cidr"] != "10.0.0.0/24" || first["family"] != "v4" || first["note"] != "office" {
		t.Fatalf("normalization failed: %v", first)
	}
	if second["cidr"] != "2001:db8::/32" || second["family"] != "v6" {
		t.Fatalf("v6 normalization failed: %v", second)
	}
	var storedCIDR string
	if err := e.db.QueryRow(`SELECT cidr FROM clients WHERE family='v4'`).Scan(&storedCIDR); err != nil || storedCIDR != "10.0.0.0/24" {
		t.Fatalf("stored cidr=%q err=%v", storedCIDR, err)
	}

	status, env = e.putClients(t, 0, map[string]any{"clients": []map[string]any{{"cidr": "192.168.0.0/16"}}}, "")
	if status != 409 || env["code"] != "stale_draft" {
		t.Fatalf("stale: status=%d env=%v", status, env)
	}
}

func TestClientsLockoutConfirmationRequired(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	body := map[string]any{"clients": []map[string]any{{"cidr": "10.0.0.0/24"}}}

	status, env := e.putClients(t, 0, body, "203.0.113.9")
	if status != 409 || env["code"] != "lockout_confirmation_required" {
		t.Fatalf("status=%d env=%v", status, env)
	}
	if env["operator_ip"] != "203.0.113.9" || env["would_exclude"] != true {
		t.Fatalf("lockout metadata missing: %v", env)
	}
	var rev string
	if err := e.db.QueryRow(`SELECT v FROM settings WHERE k='draft_revision'`).Scan(&rev); err != nil || rev != "0" {
		t.Fatalf("rejected lockout changed revision=%q err=%v", rev, err)
	}

	body["lockout_confirmation"] = "203.0.113.8"
	status, env = e.putClients(t, 0, body, "203.0.113.9")
	if status != 409 || env["code"] != "lockout_confirmation_required" {
		t.Fatalf("wrong confirm status=%d env=%v", status, env)
	}

	body["lockout_confirmation"] = "203.0.113.9"
	status, env = e.putClients(t, 0, body, "203.0.113.9")
	if status != 200 {
		t.Fatalf("confirmed status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["would_exclude"] != true || data["operator_ip"] != "203.0.113.9" {
		t.Fatalf("confirmed metadata=%v", data)
	}
	var confirmed string
	if err := e.db.QueryRow(`SELECT v FROM settings WHERE k='lockout_confirmed_ip'`).Scan(&confirmed); err != nil || confirmed != "203.0.113.9" {
		t.Fatalf("lockout setting=%q err=%v", confirmed, err)
	}

	// A later save that includes the operator IP clears the one-shot confirmation.
	status, env = e.putClients(t, 1, map[string]any{"clients": []map[string]any{
		{"cidr": "10.0.0.0/24"},
		{"cidr": "203.0.113.9/32"},
	}}, "203.0.113.9")
	if status != 200 {
		t.Fatalf("covered save status=%d env=%v", status, env)
	}
	if err := e.db.QueryRow(`SELECT v FROM settings WHERE k='lockout_confirmed_ip'`).Scan(&confirmed); err != nil || confirmed != "" {
		t.Fatalf("lockout setting should be cleared, got %q err=%v", confirmed, err)
	}
	status, env = e.do(t, http.MethodGet, "/api/clients", nil, map[string]string{"X-Forwarded-For": "198.51.100.5"})
	if status != 200 {
		t.Fatalf("get status=%d env=%v", status, env)
	}
	if env["data"].(map[string]any)["would_exclude"] != true {
		t.Fatalf("GET would_exclude should reflect draft sets: %v", env)
	}
}

func TestClientsRoleEnforcement(t *testing.T) {
	e := newTestEnv(t, true, true)
	insertClientUser(t, e, "noc-clients", "nocpass1", "noc")
	insertClientUser(t, e, "viewer-clients", "viewpass1", "viewer")

	e.mustLogin(t, "noc-clients", "nocpass1")
	status, env := e.putClients(t, 0, map[string]any{"clients": []map[string]any{{"cidr": "10.1.0.0/16"}}}, "")
	if status != 200 {
		t.Fatalf("noc save status=%d env=%v", status, env)
	}

	e.mustLogin(t, "viewer-clients", "viewpass1")
	status, env = e.do(t, http.MethodGet, "/api/clients", nil, nil)
	if status != 200 {
		t.Fatalf("viewer get status=%d env=%v", status, env)
	}
	status, env = e.putClients(t, 1, map[string]any{"clients": []map[string]any{}}, "")
	if status != 403 || env["code"] != "forbidden" {
		t.Fatalf("viewer write status=%d env=%v", status, env)
	}
}
