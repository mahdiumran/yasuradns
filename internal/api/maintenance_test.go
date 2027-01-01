package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/auth"
	"yasuradns/internal/blocklist"
	"yasuradns/internal/configstate"
	"yasuradns/internal/helper"
	"yasuradns/internal/render"
)

// maintEnv wraps SimulatedEnv with failure hooks.
type maintEnv struct {
	*apply.SimulatedEnv
	failBin   string
	onReboot  func()
	rebootRan atomic.Bool
}

func (m *maintEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, _ := m.SimulatedEnv.Run(ctx, name, args...)
	if filepath.Base(name) == "systemctl" && len(args) == 1 && args[0] == "reboot" {
		m.rebootRan.Store(true)
		if m.onReboot != nil {
			m.onReboot()
		}
	}
	if m.failBin != "" && filepath.Base(name) == m.failBin {
		return "boom", errors.New("exit status 1")
	}
	return out, nil
}

func maintLogin(t *testing.T) (*testEnv, *maintEnv) {
	e := newTestEnv(t, true, true)
	me := &maintEnv{SimulatedEnv: e.env}
	e.srv.Helper = helper.DirectCaller{Deps: helper.Deps{Env: me, DB: e.db, Paths: render.Paths{Root: e.root}}}
	e.mustLogin(t, "admin", "dev-test-admin-password")
	return e, me
}

func (e *testEnv) auditCount(action, result string) int {
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action=? AND result=?`, action, result).Scan(&n)
	return n
}

func TestReloadAndRestartSeparate(t *testing.T) {
	e, _ := maintLogin(t)
	if st, _ := e.do(t, "POST", "/api/actions/reload", nil, nil); st != 200 {
		t.Fatalf("reload %d %s", st, e.lastRaw)
	}
	if !e.env.Ran("unbound-control", "reload") || e.env.Ran("systemctl", "restart", "unbound") {
		t.Fatalf("reload must not restart: %v", e.env.Commands)
	}
	if st, _ := e.do(t, "POST", "/api/actions/restart", nil, nil); st != 200 {
		t.Fatalf("restart %d %s", st, e.lastRaw)
	}
	if !e.env.Ran("systemctl", "restart", "unbound") {
		t.Fatal("restart not run")
	}
	if e.auditCount("maintenance.reload", "success") != 1 || e.auditCount("maintenance.restart", "success") != 1 {
		t.Fatal("audit missing")
	}
}

func TestReloadRestartFailureExplicit(t *testing.T) {
	for path, bin := range map[string]string{"/api/actions/reload": "unbound-control", "/api/actions/restart": "systemctl"} {
		e, me := maintLogin(t)
		me.failBin = bin
		st, env := e.do(t, "POST", path, nil, nil)
		if st != 502 || env["code"] != "service_unhealthy" {
			t.Fatalf("%s %d %s", path, st, e.lastRaw)
		}
		action := "maintenance." + strings.TrimPrefix(path, "/api/actions/")
		var n int
		_ = e.db.QueryRow(`SELECT count(*) FROM events WHERE kind=?`, action).Scan(&n)
		if e.auditCount(action, "failure") != 1 || n != 1 {
			t.Fatalf("%s audit/event missing (%d)", path, n)
		}
	}
}

func TestUpdateBlocklistStartsJob(t *testing.T) {
	e, _ := maintLogin(t)
	e.srv.BlocklistRunner = blocklist.RunnerFunc(func(_ context.Context, _ blocklist.RunOptions, emit func(string)) (blocklist.RunSummary, error) {
		emit("selesai")
		return blocklist.RunSummary{}, nil
	})
	st, env := e.do(t, "POST", "/api/maintenance/update-blocklist", map[string]any{"fetch": false}, nil)
	d, _ := env["data"].(map[string]any)
	if st != 202 || d["job_id"] == nil {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	if job := e.waitJob(t, d["job_id"].(string)); job["type"] != "blocklist.update" {
		t.Fatalf("job=%v", job)
	}
}

func TestClearDataRemovesLogsAndStatsKeepsAudit(t *testing.T) {
	e, me := maintLogin(t)
	logPath := render.Paths{Root: e.root}.QueryLog()
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("[1703242800] unbound[1:0] info: 192.0.2.10 example.com. A IN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO jobs(id,created_at,type,status) VALUES('done','2026-01-01','apply','succeeded'),('live','2026-01-01','apply','running')`,
		`INSERT INTO job_logs(job_id,seq,ts,line) VALUES('done',1,'2026-01-01','x'),('live',1,'2026-01-01','y')`,
		`INSERT INTO metrics_samples(ts,queries) VALUES('2026-01-01T00:00:00Z',5)`,
		`INSERT INTO audit(ts,action) VALUES('2026-01-01','old.action')`,
	} {
		if _, err := e.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string) (n int) {
		if err := e.db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const path = "/api/maintenance/clear-data"
	if st, _ := e.do(t, "POST", path, map[string]any{"confirm": "hapus"}, nil); st != 400 {
		t.Fatalf("wrong phrase: %d", st)
	}
	me.failBin = "unbound-control"
	if st, _ := e.do(t, "POST", path, map[string]any{"confirm": "HAPUS"}, nil); st != 502 || count(`SELECT count(*) FROM metrics_samples`) != 1 {
		t.Fatalf("Unbound down must delete nothing: %d", st)
	}
	me.failBin = ""
	if st, _ := e.do(t, "POST", path, map[string]any{"confirm": "HAPUS"}, nil); st != 200 {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	if st, err := os.Stat(logPath); err != nil || st.Size() != 0 {
		t.Fatalf("query log kept: %v %v", st, err)
	}
	if count(`SELECT count(*) FROM metrics_samples`) != 0 || count(`SELECT count(*) FROM job_logs WHERE job_id='done'`) != 0 {
		t.Fatal("statistics or finished job output kept")
	}
	if count(`SELECT count(*) FROM job_logs WHERE job_id='live'`) != 1 || e.auditCount("old.action", "") != 1 || e.auditCount("maintenance.clear_data", "success") != 1 {
		t.Fatal("running job output and audit must stay")
	}
}

func TestMaintenanceRoleMatrix(t *testing.T) {
	e, _ := maintLogin(t)
	h, _ := auth.Hash("long-password-123")
	now := e.srv.now().UTC().Format(time.RFC3339Nano)
	for _, role := range []string{"noc", "viewer"} {
		_, _ = e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?)`, role, h, role, now, now)
	}
	e.srv.BlocklistRunner = blocklist.RunnerFunc(func(context.Context, blocklist.RunOptions, func(string)) (blocklist.RunSummary, error) {
		return blocklist.RunSummary{}, nil
	})
	routine := []string{"/api/actions/reload", "/api/actions/restart", "/api/maintenance/smartdns/restart", "/api/maintenance/smartdns/clear-cache", "/api/maintenance/smartdns/clear-log", "/api/maintenance/update-blocklist"}
	superOnly := []string{"/api/maintenance/clear-data", "/api/maintenance/reset", "/api/maintenance/reboot"}
	e.mustLogin(t, "viewer", "long-password-123")
	for _, p := range append(append([]string{}, routine...), superOnly...) {
		if st, _ := e.do(t, "POST", p, map[string]any{"confirm": "RESET"}, nil); st != 403 {
			t.Fatalf("viewer %s = %d", p, st)
		}
	}
	e.mustLogin(t, "noc", "long-password-123")
	for _, p := range superOnly {
		if st, _ := e.do(t, "POST", p, map[string]any{"confirm": "RESET"}, nil); st != 403 {
			t.Fatalf("noc %s = %d", p, st)
		}
	}
	if e.env.Ran("systemctl", "reboot") {
		t.Fatal("reboot ran for NOC")
	}
	for _, p := range routine {
		if st, _ := e.do(t, "POST", p, nil, nil); st != 200 && st != 202 {
			t.Fatalf("noc %s = %d %s", p, st, e.lastRaw)
		}
	}
}

func seedResetData(t *testing.T, e *testEnv) {
	t.Helper()
	st := configstate.Defaults()
	st.Settings["dnssec"] = "no"
	st.Settings["web_port"] = "40500"
	st.Settings["ssh_port"] = "2222"
	st.Settings["fail2ban_ssh_enabled"] = "yes"
	st.Whitelist = []configstate.WhitelistEntry{{Domain: "ok.example"}}
	st.Clients = []configstate.Client{{CIDR: "192.0.2.0/24", Family: "v4"}}
	st.Fail2banWhitelist = []configstate.Fail2banWhitelist{{CIDR: "198.51.100.7"}}
	if err := configstate.Restore(context.Background(), e.db, st); err != nil {
		t.Fatal(err)
	}
}

func TestResetRequiresPhraseAndPreserves(t *testing.T) {
	e, _ := maintLogin(t)
	seedResetData(t, e)
	var hashBefore string
	_ = e.db.QueryRow(`SELECT password_hash FROM users WHERE username='admin'`).Scan(&hashBefore)
	for _, b := range []map[string]any{nil, {"confirm": "reset"}, {"confirm": "REBOOT"}} {
		if st, _ := e.do(t, "POST", "/api/maintenance/reset", b, nil); st != 400 {
			t.Fatalf("body %v -> %d", b, st)
		}
	}
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM config_revisions`).Scan(&n)
	if n != 0 {
		t.Fatal("changes before confirmation")
	}
	st, env := e.do(t, "POST", "/api/maintenance/reset", map[string]any{"confirm": "RESET"}, nil)
	d, _ := env["data"].(map[string]any)
	if st != 202 {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	if job := e.waitJob(t, d["job_id"].(string)); job["status"] != "succeeded" {
		t.Fatalf("job=%v", job)
	}
	cur, _ := configstate.Load(context.Background(), e.db)
	if cur.Settings["dnssec"] != "yes" || len(cur.Whitelist) != 0 || cur.Settings["web_port"] != "40500" || cur.Settings["ssh_port"] != "2222" ||
		cur.Settings["fail2ban_ssh_enabled"] != "yes" || len(cur.Clients) != 1 || len(cur.Fail2banWhitelist) != 1 {
		t.Fatalf("state after reset: %+v", cur)
	}
	var hashAfter string
	_ = e.db.QueryRow(`SELECT password_hash FROM users WHERE username='admin'`).Scan(&hashAfter)
	if hashAfter != hashBefore {
		t.Fatal("admin password hash changed")
	}
	okPw, _ := auth.Verify(hashAfter, "dev-test-admin-password")
	badA, _ := auth.Verify(hashAfter, "admin")
	badT, _ := auth.Verify(hashAfter, "trust-ng")
	if !okPw || badA || badT {
		t.Fatal("admin password wrong after reset")
	}
	// snapshot (before) + reset revision, both listed for rollback.
	_ = e.db.QueryRow(`SELECT count(*) FROM config_revisions WHERE note IN ('snapshot sebelum reset','reset ke default')`).Scan(&n)
	if n != 2 || e.auditCount("maintenance.reset", "success") != 1 {
		t.Fatalf("revisions=%d audit=%d", n, e.auditCount("maintenance.reset", "success"))
	}
	// session still valid.
	if st, _ := e.do(t, "GET", "/api/session", nil, nil); st != 200 {
		t.Fatalf("session lost: %d", st)
	}
}

func TestResetFailureRollsBack(t *testing.T) {
	e, me := maintLogin(t)
	seedResetData(t, e)
	me.SimulatedEnv.FailRun = func(name string, _ ...string) error {
		if strings.HasSuffix(name, "unbound-checkconf") {
			return errors.New("rejected")
		}
		return nil
	}
	// apply uses its own env (e.env is the same SimulatedEnv instance).
	_, env := e.do(t, "POST", "/api/maintenance/reset", map[string]any{"confirm": "RESET"}, nil)
	job := e.waitJob(t, env["data"].(map[string]any)["job_id"].(string))
	if job["status"] != "failed" {
		t.Fatalf("job=%v", job)
	}
	cur, _ := configstate.Load(context.Background(), e.db)
	if cur.Settings["dnssec"] != "no" || len(cur.Whitelist) != 1 {
		t.Fatalf("prior state lost: %+v", cur)
	}
	if e.auditCount("maintenance.reset", "failure") != 1 {
		t.Fatal("failure audit missing")
	}
}

func TestRebootPhraseOrderAndRole(t *testing.T) {
	e, me := maintLogin(t)
	for _, b := range []map[string]any{nil, {"confirm": "reboot"}, {"confirm": "RESET"}} {
		if st, _ := e.do(t, "POST", "/api/maintenance/reboot", b, nil); st != 400 {
			t.Fatalf("body %v -> %d", b, st)
		}
	}
	if me.rebootRan.Load() {
		t.Fatal("reboot ran without confirmation")
	}
	var auditAtReboot, eventAtReboot int
	me.onReboot = func() {
		_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='maintenance.reboot' AND result='queued'`).Scan(&auditAtReboot)
		_ = e.db.QueryRow(`SELECT count(*) FROM events WHERE kind='maintenance.reboot'`).Scan(&eventAtReboot)
	}
	st, _ := e.do(t, "POST", "/api/maintenance/reboot", map[string]any{"confirm": "REBOOT"}, nil)
	if st != 202 || !me.rebootRan.Load() || auditAtReboot != 1 || eventAtReboot != 1 {
		t.Fatalf("st=%d ran=%v audit=%d event=%d", st, me.rebootRan.Load(), auditAtReboot, eventAtReboot)
	}
	last := me.Commands[len(me.Commands)-1]
	if strings.Join(last, " ") != "/usr/bin/systemctl reboot" {
		t.Fatalf("reboot not the final command: %v", last)
	}
}
