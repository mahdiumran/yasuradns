package api

import "testing"

func TestBloomfilterZoneCRUDAndValidation(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	h := map[string]string{"X-Draft-Revision": "0"}
	status, _ := e.rawRequest(t, "POST", "/api/bloomfilter/zones", map[string]string{"zone": "Example.COM.", "note": "n"}, true, h)
	if status != 200 {
		t.Fatalf("create status=%d raw=%s", status, e.lastRaw)
	}
	h["X-Draft-Revision"] = "1"
	status, _ = e.rawRequest(t, "POST", "/api/bloomfilter/zones", map[string]string{"zone": "example.com"}, true, h)
	if status != 422 {
		t.Fatalf("duplicate status=%d raw=%s", status, e.lastRaw)
	}
}
