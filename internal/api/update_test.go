package api

import (
	"testing"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/update"
)

func TestPanelUpdateGuards(t *testing.T) {
	e, _ := maintLogin(t)
	st, env := e.do(t, "GET", "/api/update", nil, nil)
	if d, _ := env["data"].(map[string]any); st != 200 || d["configured"] != false {
		t.Fatalf("non-release build: %d %s", st, e.lastRaw)
	}
	for _, b := range []map[string]any{nil, {"version": "9.0.0"}, {"version": "9.0.0;reboot", "confirm": "UPDATE"}, {"version": "--help", "confirm": "UPDATE"}} {
		if st, _ := e.do(t, "POST", "/api/update", b, nil); st != 400 {
			t.Fatalf("%v -> %d", b, st)
		}
	}
	if st, _ := e.do(t, "POST", "/api/update", map[string]any{"version": "1.0.0", "confirm": "UPDATE"}, nil); st != 502 {
		t.Fatalf("downgrade %d", st)
	}
	if e.env.Ran("systemctl", "start") {
		t.Fatal("unit started for a rejected request")
	}
	if st, _ := e.do(t, "POST", "/api/update", map[string]any{"version": "9.0.0", "confirm": "UPDATE"}, nil); st != 202 {
		t.Fatalf("start %d %s", st, e.lastRaw)
	}
	if !e.env.Ran("systemctl", "start", "--no-block", "yasuradns-update@9.0.0.service") {
		t.Fatalf("commands=%v", e.env.Commands)
	}
	if _, env = e.do(t, "GET", "/api/update/status", nil, nil); env["data"].(map[string]any)["state"] != update.StateRunning {
		t.Fatalf("status %s", e.lastRaw)
	}
	if st, _ := e.do(t, "POST", "/api/update", map[string]any{"version": "9.0.0", "confirm": "UPDATE"}, nil); st != 409 {
		t.Fatalf("second start %d", st)
	}

	h, _ := auth.Hash("long-password-123")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('noc',?,'noc',?,?)`, h, now, now)
	e.mustLogin(t, "noc", "long-password-123")
	for _, c := range [][2]string{{"GET", "/api/update"}, {"GET", "/api/update/status"}, {"POST", "/api/update"}} {
		if st, _ := e.do(t, c[0], c[1], nil, nil); st != 403 {
			t.Fatalf("noc %v = %d", c, st)
		}
	}
}
