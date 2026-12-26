package api

import (
	"testing"
)

func TestTProxyStatusUnavailableIsOKResponse(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.rawRequest(t, "GET", "/api/tproxy/status", nil, true, nil)
	if status != 200 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["available"] != false {
		t.Fatalf("data=%v", data)
	}
}
