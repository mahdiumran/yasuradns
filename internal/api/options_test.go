package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"yasuradns/internal/engine"
)

func TestOptionsRejectsMalformedOptionShapesAndBooleanStrings(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	for _, tc := range []struct {
		body map[string]any
		want int
	}{
		{map[string]any{"options": nil}, 400},
		{map[string]any{"snmp_community_clear": "yes"}, 400},
		{map[string]any{"dnssec": "enabled-ish"}, 422},
	} {
		status, _ := e.rawRequest(t, "PUT", "/api/options", tc.body, true, map[string]string{"X-Draft-Revision": "0"})
		if status != tc.want {
			t.Fatalf("body=%v status=%d want=%d raw=%s", tc.body, status, tc.want, e.lastRaw)
		}
	}
}

func TestOptionsRejectsDuplicateAndConflictingKeys(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	for _, body := range []string{
		`{"dnssec":true,"dnssec":false}`,
		`{"options":{"dnssec":true,"dnssec":false}}`,
		`{"dnssec":true,"options":{"dnssec":false}}`,
		`{"options":{"snmp_community_clear":true}}`,
	} {
		status, _ := e.rawRequest(t, "PUT", "/api/options", json.RawMessage(body), true, map[string]string{"X-Draft-Revision": "0"})
		if status != 400 {
			t.Fatalf("body=%s status=%d want=400 raw=%s", body, status, e.lastRaw)
		}
	}
}

type failingOptionsEngine struct{}

func (failingOptionsEngine) Check(context.Context) (engine.Support, error) {
	return engine.Support{}, errors.New("open /etc/unbound/private.conf: permission denied")
}

func TestGetOptionsDoesNotExposeEngineErrors(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	e.srv.Engine = failingOptionsEngine{}
	status, _ := e.rawRequest(t, "GET", "/api/options", nil, true, nil)
	if status != 200 || strings.Contains(e.lastRaw, "/etc/unbound/private.conf") || strings.Contains(e.lastRaw, "permission denied") {
		t.Fatalf("status=%d raw=%s", status, e.lastRaw)
	}
	if !strings.Contains(e.lastRaw, "status engine Unbound tidak dapat diperiksa") {
		t.Fatalf("safe engine status missing: %s", e.lastRaw)
	}
}

func TestOptionsMasksSecretAndPartialUpdate(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	_, err := e.db.Exec(`INSERT INTO settings(k,v) VALUES('snmp_community','never-show-this') ON CONFLICT(k) DO UPDATE SET v=excluded.v`)
	if err != nil {
		t.Fatal(err)
	}
	status, _ := e.rawRequest(t, "GET", "/api/options", nil, true, nil)
	if status != 200 || strings.Contains(e.lastRaw, "never-show-this") {
		t.Fatalf("status=%d raw=%s", status, e.lastRaw)
	}
	h := map[string]string{"X-Draft-Revision": "0"}
	status, _ = e.rawRequest(t, "PUT", "/api/options", map[string]any{"options": map[string]any{"dnssec": false, "snmp_community": "********"}}, true, h)
	if status != 200 {
		t.Fatalf("PUT status=%d raw=%s", status, e.lastRaw)
	}
	var secret string
	if err := e.db.QueryRow(`SELECT v FROM settings WHERE k='snmp_community'`).Scan(&secret); err != nil || secret != "never-show-this" {
		t.Fatalf("secret=%q err=%v", secret, err)
	}
}
