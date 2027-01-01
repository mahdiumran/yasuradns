package api

import (
	"net/http"
	"testing"
)

func TestForwardersCRUDValidationRevisionAndRole(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, http.MethodGet, "/api/forwarders", nil, nil)
	if status != http.StatusOK || len(env["data"].(map[string]any)["forwarders"].([]any)) != 0 {
		t.Fatalf("GET: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPost, "/api/forwarders", map[string]any{"name": "Example.COM.", "upstreams": []string{"1.1.1.1", "tls://[2001:db8::1]:853#dns.example"}, "note": "test"}, map[string]string{"X-Draft-Revision": "0"})
	if status != http.StatusCreated {
		t.Fatalf("POST: status=%d env=%v", status, env)
	}
	rows := env["data"].(map[string]any)["forwarders"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["name"] != "example.com" || len(rows[0].(map[string]any)["upstreams"].([]any)) != 2 {
		t.Fatalf("forwarder response=%v", rows)
	}
	status, env = e.do(t, http.MethodPost, "/api/forwarders", map[string]any{"name": "example.com", "upstreams": []string{"8.8.8.8"}}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusConflict || env["code"] != "duplicate_entry" {
		t.Fatalf("duplicate: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPost, "/api/forwarders", map[string]any{"name": "other.example", "upstreams": []string{"dns.google"}}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" {
		t.Fatalf("invalid upstream: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPatch, "/api/forwarders/1", map[string]any{"note": "changed"}, map[string]string{"X-Draft-Revision": "0"})
	if status != http.StatusConflict || env["code"] != "stale_draft" {
		t.Fatalf("stale: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodDelete, "/api/forwarders/1", nil, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusOK || len(env["data"].(map[string]any)["forwarders"].([]any)) != 0 {
		t.Fatalf("DELETE: status=%d env=%v", status, env)
	}
	var actions int
	if err := e.db.QueryRow(`SELECT count(*) FROM audit WHERE entity='forwarder'`).Scan(&actions); err != nil || actions != 2 {
		t.Fatalf("audit count=%d err=%v", actions, err)
	}

	insertClientUser(t, e, "viewer-dns", "viewerpass1", "viewer")
	e.mustLogin(t, "viewer-dns", "viewerpass1")
	status, env = e.do(t, http.MethodPost, "/api/forwarders", map[string]any{"name": "x.test", "upstreams": []string{"8.8.8.8"}}, map[string]string{"X-Draft-Revision": "2"})
	if status != http.StatusForbidden || env["code"] != "forbidden" {
		t.Fatalf("viewer write: status=%d env=%v", status, env)
	}
}

func TestForwarderTestValidatesWithoutNetwork(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, http.MethodPost, "/api/forwarders/test", map[string]any{"upstream": "not-an-ip"}, nil)
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" {
		t.Fatalf("status=%d env=%v", status, env)
	}
}

func TestResolversPutValidationCanonicalization(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, http.MethodPut, "/api/resolvers", map[string]any{"resolvers": []map[string]any{{"addr": "1.1.1.1#5353"}, {"addr": "2001:0db8::1"}}}, map[string]string{"X-Draft-Revision": "0"})
	if status != http.StatusOK {
		t.Fatalf("PUT: status=%d env=%v", status, env)
	}
	rows := env["data"].(map[string]any)["resolvers"].([]any)
	if len(rows) != 2 || rows[0].(map[string]any)["addr"] != "1.1.1.1:5353" || rows[1].(map[string]any)["addr"] != "2001:db8::1" {
		t.Fatalf("resolvers=%v", rows)
	}
	status, env = e.do(t, http.MethodPut, "/api/resolvers", map[string]any{"resolvers": []map[string]any{{"addr": "1.1.1.1"}, {"addr": "1.1.1.1@53"}}}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" {
		t.Fatalf("duplicate: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPut, "/api/resolvers", map[string]any{"resolvers": []map[string]any{{"addr": "resolver.example:53"}}}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" {
		t.Fatalf("invalid: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPut, "/api/resolvers", map[string]any{"resolvers": []map[string]any{}}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusOK || len(env["data"].(map[string]any)["resolvers"].([]any)) != 0 {
		t.Fatalf("clear: status=%d env=%v", status, env)
	}
}

func TestHostsValidationDuplicatesAndIPv6Canonicalization(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, http.MethodPost, "/api/hosts", map[string]any{"ip": "2001:0db8:0:0::1", "names": []string{"Host.Example."}}, map[string]string{"X-Draft-Revision": "0"})
	if status != http.StatusCreated {
		t.Fatalf("POST: status=%d env=%v", status, env)
	}
	rows := env["data"].(map[string]any)["hosts"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["ip"] != "2001:db8::1" || rows[0].(map[string]any)["family"] != "v6" {
		t.Fatalf("hosts=%v", rows)
	}
	status, env = e.do(t, http.MethodPost, "/api/hosts", map[string]any{"ip": "192.0.2.1", "names": []string{"host.example"}}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" || env["name"] != "host.example" {
		t.Fatalf("duplicate name: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPost, "/api/hosts", map[string]any{"ip": "not-ip", "names": []string{"valid.example"}}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" {
		t.Fatalf("invalid IP: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPatch, "/api/hosts/1", map[string]any{"note": "local"}, map[string]string{"X-Draft-Revision": "1"})
	if status != http.StatusOK {
		t.Fatalf("PATCH: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodDelete, "/api/hosts/1", nil, map[string]string{"X-Draft-Revision": "2"})
	if status != http.StatusOK || len(env["data"].(map[string]any)["hosts"].([]any)) != 0 {
		t.Fatalf("DELETE: status=%d env=%v", status, env)
	}
}

func TestResolverViewerCannotWrite(t *testing.T) {
	e := newTestEnv(t, true, true)
	insertClientUser(t, e, "viewer-resolvers", "viewerpass1", "viewer")
	e.mustLogin(t, "viewer-resolvers", "viewerpass1")
	status, env := e.do(t, http.MethodPut, "/api/resolvers", map[string]any{"resolvers": []any{}}, map[string]string{"X-Draft-Revision": "0"})
	if status != http.StatusForbidden || env["code"] != "forbidden" {
		t.Fatalf("status=%d env=%v", status, env)
	}
	if status, _ = e.do(t, http.MethodPost, "/api/forwarders/test", map[string]any{"upstream": "127.0.0.1"}, nil); status != http.StatusForbidden {
		t.Fatalf("viewer probed an upstream: status=%d", status)
	}
}
