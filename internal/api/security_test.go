package api

import (
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
)

func (e *testEnv) seedFailures(t *testing.T, ip string, n int, ok bool) {
	t.Helper()
	v := 0
	if ok {
		v = 1
	}
	for i := 0; i < n; i++ {
		ts := e.srv.now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
		if _, err := e.db.Exec(`INSERT INTO login_attempts(ip,username,ts,ok) VALUES(?,?,?,?)`, ip, "x", ts, v); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLockoutListUnlockWhitelist(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	e.seedFailures(t, "7.7.7.7", 5, false)
	e.seedFailures(t, "8.8.8.8", 3, false) // below threshold
	e.seedFailures(t, "6.6.6.6", 9, true)  // successes never lock
	e.seedFailures(t, "2001:db8::1", 5, false)
	st, env := e.do(t, "GET", "/api/security/lockouts", nil, nil)
	rows := env["data"].([]any)
	if st != 200 || len(rows) != 2 {
		t.Fatalf("list %d %v", st, env)
	}
	var found map[string]any
	for _, r := range rows {
		if m := r.(map[string]any); m["ip"] == "7.7.7.7" {
			found = m
		}
	}
	if found == nil || found["failures"].(float64) != 5 || found["locked"] != true || found["remaining_seconds"].(float64) <= 0 {
		t.Fatalf("row=%v", found)
	}
	if st, _ = e.do(t, "POST", "/api/security/lockouts/not-an-ip/unlock", nil, nil); st != 400 {
		t.Fatalf("bad ip %d", st)
	}
	if st, _ = e.do(t, "POST", "/api/security/lockouts/7.7.7.7/unlock", nil, nil); st != 200 {
		t.Fatalf("unlock %d", st)
	}
	if st, _ = e.do(t, "POST", "/api/security/lockouts/2001:db8::1/unlock", nil, nil); st != 200 {
		t.Fatalf("unlock v6 %d", st)
	}
	_, env = e.do(t, "GET", "/api/security/lockouts", nil, nil)
	if n := len(env["data"].([]any)); n != 0 {
		t.Fatalf("after unlock %d", n)
	}
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='security.lockout.unlock'`).Scan(&n)
	if n != 2 {
		t.Fatalf("unlock audit=%d", n)
	}

	for _, bad := range []string{"", "nope", "10.0.0.0/33"} {
		if st, _ = e.do(t, "POST", "/api/security/fail2ban/whitelist", map[string]any{"cidr": bad}, nil); st != 400 {
			t.Fatalf("bad whitelist %q %d", bad, st)
		}
	}
	if st, _ = e.do(t, "POST", "/api/security/fail2ban/whitelist", map[string]any{"cidr": "10.1.2.3/24", "note": "kantor"}, nil); st != 201 {
		t.Fatalf("whitelist %d", st)
	}
	if st, _ = e.do(t, "POST", "/api/security/fail2ban/whitelist", map[string]any{"cidr": "10.1.2.0/24"}, nil); st != 409 {
		t.Fatalf("dup %d", st)
	}
	var cidr string
	_ = e.db.QueryRow(`SELECT cidr FROM fail2ban_whitelist`).Scan(&cidr)
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='security.whitelist.add'`).Scan(&n)
	if cidr != "10.1.2.0/24" || n != 1 {
		t.Fatalf("cidr=%s audit=%d", cidr, n)
	}
}

func TestLockoutDisabledAccountNotListed(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	h, _ := auth.Hash("long-password-123")
	now := e.srv.now().UTC().Format(time.RFC3339Nano)
	_, _ = e.db.Exec(`INSERT INTO users(username,password_hash,role,disabled,created_at,updated_at) VALUES('off',?,'noc',1,?,?)`, h, now, now)
	_, env := e.do(t, "GET", "/api/security/lockouts", nil, nil)
	if strings.Contains(e.lastRaw, "off") || len(env["data"].([]any)) != 0 {
		t.Fatalf("unexpected %s", e.lastRaw)
	}
}

func TestSecurityForbiddenForNonSuperuser(t *testing.T) {
	e := newTestEnv(t, true, true)
	h, _ := auth.Hash("long-password-123")
	now := e.srv.now().UTC().Format(time.RFC3339Nano)
	for _, role := range []string{"noc", "viewer"} {
		_, _ = e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?)`, role, h, role, now, now)
	}
	for _, role := range []string{"noc", "viewer"} {
		e.mustLogin(t, role, "long-password-123")
		for _, c := range [][2]string{{"GET", "/api/security/lockouts"}, {"POST", "/api/security/lockouts/1.1.1.1/unlock"}, {"POST", "/api/security/fail2ban/whitelist"},
			{"GET", "/api/security/fail2ban/banned"}, {"POST", "/api/security/fail2ban/unban"}, {"GET", "/api/security/fail2ban/whitelist"},
			{"DELETE", "/api/security/fail2ban/whitelist/1"}, {"GET", "/api/security/fail2ban/ssh-jail-settings"}, {"PUT", "/api/security/fail2ban/ssh-jail-settings"},
			{"GET", "/api/security/ports"}, {"PUT", "/api/security/web-port"}, {"PUT", "/api/security/ssh-port"}} {
			if st, _ := e.do(t, c[0], c[1], map[string]any{"cidr": "1.1.1.1"}, nil); st != 403 {
				t.Fatalf("%s %s %s = %d", role, c[0], c[1], st)
			}
		}
	}
}
