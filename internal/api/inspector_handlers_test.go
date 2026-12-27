package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"
	"yasuradns/internal/inspector"
)

func setInspectorDeps(e *testEnv, ex inspector.Exchanger) {
	e.srv.InspectorExchanger = ex
	e.srv.InspectorTimeout = time.Second
}

func TestInspectorFakeExchangerContextAndValidation(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	_, err := e.db.Exec(`INSERT INTO whitelist_entries(domain,note,created_at,updated_at) VALUES('allowed.example','','now','now')`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.db.Exec(`INSERT INTO hosts_entries(ip,family,names_json,note) VALUES('192.0.2.10','v4','["local.example"]','')`)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	setInspectorDeps(e, func(_ context.Context, q *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
		calls++
		if server != inspector.DefaultServer {
			t.Fatalf("server=%q", server)
		}
		resp := new(dns.Msg)
		resp.SetReply(q)
		resp.Answer = append(resp.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 20}})
		return resp, 5 * time.Millisecond, nil
	})
	status, env := e.do(t, http.MethodPost, "/api/inspector", map[string]any{"domain": "Allowed.Example.", "types": []string{"A"}}, nil)
	if status != http.StatusOK {
		t.Fatalf("status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["verdict"] != "whitelisted" || calls != 1 {
		t.Fatalf("inspection=%v calls=%d", data, calls)
	}
	ctx := data["context"].(map[string]any)
	if ctx["whitelist_matched"] != true || ctx["local_data_matched"] != false || ctx["cdb_error"] != "CDB belum tersedia" {
		t.Fatalf("context=%v", ctx)
	}
	status, env = e.do(t, http.MethodPost, "/api/inspector", map[string]any{"domain": "https://bad.example", "types": []string{"A"}}, nil)
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" {
		t.Fatalf("invalid domain status=%d env=%v", status, env)
	}
}

func TestInspectorBlockedBySinkholeAndCDBError(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	if _, err := e.db.Exec(`INSERT INTO lamanlabuh_ips(ip,family,enabled,sort) VALUES('198.51.100.7','v4',1,0),('198.51.100.8','v4',0,1)`); err != nil {
		t.Fatal(err)
	}
	setInspectorDeps(e, func(_ context.Context, q *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
		if server != "127.0.0.1:53" {
			t.Fatalf("server=%q", server)
		}
		resp := new(dns.Msg)
		resp.SetReply(q)
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{198, 51, 100, 7}}}
		return resp, time.Millisecond, nil
	})
	status, env := e.do(t, http.MethodPost, "/api/inspector", map[string]any{"domain": "blocked.example", "types": []string{"A"}}, nil)
	if status != http.StatusOK {
		t.Fatalf("status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["verdict"] != "blocked" {
		t.Fatalf("verdict=%v", data["verdict"])
	}
	ctx := data["context"].(map[string]any)
	ips := ctx["sinkhole_ips"].([]any)
	if len(ips) != 1 || ips[0] != "198.51.100.7" || ctx["cdb_available"] != false || ctx["cdb_error"] != "CDB belum tersedia" {
		t.Fatalf("context=%v", ctx)
	}
}

func TestInspectorFavoritesCRUDAndRole(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, http.MethodGet, "/api/inspector/favorites", nil, nil)
	if status != http.StatusOK || len(env["data"].(map[string]any)["favorites"].([]any)) != 0 {
		t.Fatalf("GET: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPost, "/api/inspector/favorites", map[string]any{"domain": "Example.COM."}, nil)
	if status != http.StatusCreated {
		t.Fatalf("POST: status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["favorite"].(map[string]any)["rrtype"] != "A" || len(data["favorites"].([]any)) != 1 {
		t.Fatalf("data=%v", data)
	}
	status, env = e.do(t, http.MethodPost, "/api/inspector/favorites", map[string]any{"domain": "example.com", "rrtype": "a"}, nil)
	if status != http.StatusConflict || env["code"] != "duplicate" {
		t.Fatalf("duplicate: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodPost, "/api/inspector/favorites", map[string]any{"domain": "example.com", "rrtype": "MADEUP"}, nil)
	if status != http.StatusUnprocessableEntity || env["code"] != "validation_error" {
		t.Fatalf("invalid: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodDelete, "/api/inspector/favorites/1", nil, nil)
	if status != http.StatusOK || len(env["data"].(map[string]any)["favorites"].([]any)) != 0 || env["data"].(map[string]any)["deleted_id"] != float64(1) {
		t.Fatalf("DELETE: status=%d env=%v", status, env)
	}
	status, env = e.do(t, http.MethodDelete, "/api/inspector/favorites/1", nil, nil)
	if status != http.StatusNotFound || env["code"] != "not_found" {
		t.Fatalf("missing: status=%d env=%v", status, env)
	}
	insertClientUser(t, e, "viewer-favorites", "viewerpass1", "viewer")
	e.mustLogin(t, "viewer-favorites", "viewerpass1")
	status, env = e.do(t, http.MethodPost, "/api/inspector/favorites", map[string]any{"domain": "view.example"}, nil)
	if status != http.StatusForbidden || env["code"] != "forbidden" {
		t.Fatalf("viewer: status=%d env=%v", status, env)
	}
}

func TestInspectorExchangerErrorsAreResults(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	setInspectorDeps(e, func(_ context.Context, _ *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
		if server != "127.0.0.1:53" {
			t.Fatalf("server=%q", server)
		}
		return nil, 0, errors.New("timeout")
	})
	status, env := e.do(t, http.MethodPost, "/api/inspector", map[string]any{"domain": "timeout.example", "types": []string{"A"}}, nil)
	if status != http.StatusOK || env["data"].(map[string]any)["verdict"] != "servfail" {
		t.Fatalf("status=%d env=%v", status, env)
	}
}
