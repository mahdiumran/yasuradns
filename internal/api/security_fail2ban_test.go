package api

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/helper"
	"yasuradns/internal/render"
)

// missingF2bEnv simulates a host without fail2ban-client.
type missingF2bEnv struct{ *apply.SimulatedEnv }

func (m missingF2bEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	if strings.HasSuffix(name, "fail2ban-client") {
		return "", &os.PathError{Op: "fork/exec", Path: name, Err: fs.ErrNotExist}
	}
	return m.SimulatedEnv.Run(ctx, name, args...)
}

func f2bLogin(t *testing.T, missing bool) *testEnv {
	e := newTestEnv(t, true, true)
	var env apply.Env = e.env
	if missing {
		env = missingF2bEnv{e.env}
	}
	e.srv.Helper = helper.DirectCaller{Deps: helper.Deps{Env: env, DB: e.db, Paths: render.Paths{Root: e.root}}}
	e.mustLogin(t, "admin", "dev-test-admin-password")
	return e
}

func TestFail2banSettingsApplyAndWhitelist(t *testing.T) {
	e := f2bLogin(t, false)
	st, env := e.do(t, "GET", "/api/security/fail2ban/ssh-jail-settings", nil, nil)
	d := env["data"].(map[string]any)
	if st != 200 || d["available"] != true {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	for _, bad := range []map[string]any{
		{"enabled": true, "bantime": "0", "findtime": "10m", "maxretry": 5},
		{"enabled": true, "bantime": "1h", "findtime": "-1", "maxretry": 5},
		{"enabled": true, "bantime": "1h", "findtime": "10m", "maxretry": 0},
		{"enabled": true, "bantime": "1h\nx", "findtime": "10m", "maxretry": 5},
	} {
		if st, _ = e.do(t, "PUT", "/api/security/fail2ban/ssh-jail-settings", bad, nil); st != 400 {
			t.Fatalf("bad %v -> %d", bad, st)
		}
	}
	good := map[string]any{"enabled": true, "bantime": "2h", "findtime": "15m", "maxretry": 7}
	if st, _ = e.do(t, "PUT", "/api/security/fail2ban/ssh-jail-settings", good, nil); st != 200 {
		t.Fatalf("put %d %s", st, e.lastRaw)
	}
	var bt, en string
	_ = e.db.QueryRow(`SELECT v FROM settings WHERE k='fail2ban_ssh_bantime'`).Scan(&bt)
	_ = e.db.QueryRow(`SELECT v FROM settings WHERE k='fail2ban_ssh_enabled'`).Scan(&en)
	if bt != "2h" || en != "yes" {
		t.Fatalf("persist %s %s", bt, en)
	}
	// Whitelist add re-renders ignoreip through the helper.
	if st, _ = e.do(t, "POST", "/api/security/fail2ban/whitelist", map[string]any{"cidr": "203.0.113.5"}, nil); st != 201 || !strings.Contains(e.lastRaw, `"applied":true`) {
		t.Fatalf("wl %d %s", st, e.lastRaw)
	}
	b, _ := os.ReadFile(render.Paths{Root: e.root}.Fail2banLocal())
	if !strings.Contains(string(b), "maxretry = 7") || !strings.Contains(string(b), "ignoreip = 127.0.0.1/8 ::1 203.0.113.5/32") {
		t.Fatalf("file:\n%s", b)
	}
	_, env = e.do(t, "GET", "/api/security/fail2ban/whitelist", nil, nil)
	rows := env["data"].([]any)
	if len(rows) != 1 {
		t.Fatalf("%s", e.lastRaw)
	}
	id := rows[0].(map[string]any)["id"].(float64)
	if st, _ = e.do(t, "DELETE", "/api/security/fail2ban/whitelist/"+itoaTest(int64(id)), nil, nil); st != 200 {
		t.Fatalf("del %d", st)
	}
	b, _ = os.ReadFile(render.Paths{Root: e.root}.Fail2banLocal())
	if strings.Contains(string(b), "203.0.113.5") {
		t.Fatalf("still whitelisted:\n%s", b)
	}
	if st, _ = e.do(t, "DELETE", "/api/security/fail2ban/whitelist/999", nil, nil); st != 404 {
		t.Fatalf("del missing %d", st)
	}
	for _, a := range []string{"security.fail2ban.settings", "security.whitelist.add", "security.whitelist.delete"} {
		var n int
		_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action=? AND result='success'`, a).Scan(&n)
		if n != 1 {
			t.Fatalf("audit %s=%d", a, n)
		}
	}
}

func TestFail2banBannedAndUnban(t *testing.T) {
	e := f2bLogin(t, false)
	st, env := e.do(t, "GET", "/api/security/fail2ban/banned", nil, nil)
	d := env["data"].(map[string]any)
	if st != 200 || d["available"] != true || len(d["banned"].([]any)) != 0 {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	for _, bad := range []string{"", "x; reboot", "10.0.0.0/8"} {
		if st, _ = e.do(t, "POST", "/api/security/fail2ban/unban", map[string]any{"ip": bad}, nil); st != 400 {
			t.Fatalf("bad %q %d", bad, st)
		}
	}
	if st, _ = e.do(t, "POST", "/api/security/fail2ban/unban", map[string]any{"ip": "198.51.100.7"}, nil); st != 200 {
		t.Fatalf("unban %d %s", st, e.lastRaw)
	}
	found := false
	for _, c := range e.env.Commands {
		if strings.Join(c[1:], " ") == "set sshd unbanip 198.51.100.7" {
			found = true
		}
	}
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='security.fail2ban.unban' AND entity_id='198.51.100.7'`).Scan(&n)
	if !found || n != 1 {
		t.Fatalf("found=%v audit=%d", found, n)
	}
}

func TestFail2banUnavailableState(t *testing.T) {
	e := f2bLogin(t, true)
	st, env := e.do(t, "GET", "/api/security/fail2ban/banned", nil, nil)
	d := env["data"].(map[string]any)
	if st != 200 || d["available"] != false || d["reason"] == "" {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	good := map[string]any{"enabled": true, "bantime": "1h", "findtime": "10m", "maxretry": 5}
	if st, _ = e.do(t, "PUT", "/api/security/fail2ban/ssh-jail-settings", good, nil); st != 409 || !strings.Contains(e.lastRaw, "fail2ban_unavailable") {
		t.Fatalf("put %d %s", st, e.lastRaw)
	}
	var v string
	_ = e.db.QueryRow(`SELECT v FROM settings WHERE k='fail2ban_ssh_enabled'`).Scan(&v)
	if v != "no" {
		t.Fatalf("settings persisted while unavailable: %s", v)
	}
	if st, _ = e.do(t, "POST", "/api/security/fail2ban/unban", map[string]any{"ip": "1.2.3.4"}, nil); st != 409 {
		t.Fatalf("unban %d", st)
	}
	// Whitelist is still stored (DB only) but reported as not applied.
	if st, _ = e.do(t, "POST", "/api/security/fail2ban/whitelist", map[string]any{"cidr": "10.9.9.9"}, nil); st != 201 || !strings.Contains(e.lastRaw, `"applied":false`) {
		t.Fatalf("wl %d %s", st, e.lastRaw)
	}
}
