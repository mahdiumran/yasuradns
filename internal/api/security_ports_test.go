package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/helper"
	"yasuradns/internal/render"
)

// portTestEnv fails `nginx -t` / `sshd -t` on demand.
type portTestEnv struct {
	*apply.SimulatedEnv
	failBin string
}

func (p portTestEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	if filepath.Base(name) == p.failBin && len(args) == 1 && args[0] == "-t" {
		return "bad config", errors.New("exit status 1")
	}
	return p.SimulatedEnv.Run(ctx, name, args...)
}

func portLogin(t *testing.T, failBin string) *testEnv {
	e := newTestEnv(t, true, true)
	paths := render.Paths{Root: e.root}
	_ = e.env.WriteFileAtomic(paths.NginxVhost(), []byte("server {\n    listen 40443 ssl;\n    listen [::]:40443 ssl;\n}\n"), 0644)
	e.srv.Helper = helper.DirectCaller{Deps: helper.Deps{Env: portTestEnv{e.env, failBin}, DB: e.db, Paths: paths}}
	e.mustLogin(t, "admin", "dev-test-admin-password")
	return e
}

func TestPortsStatusAndWebChange(t *testing.T) {
	e := portLogin(t, "")
	st, env := e.do(t, "GET", "/api/security/ports", nil, nil)
	d := env["data"].(map[string]any)
	if st != 200 || d["web"] != float64(40443) || d["ssh"] != float64(22) || d["confirm_phrase"] != "UBAH PORT" || d["available"] != true {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	if !strings.Contains(e.lastRaw, "Koneksi Anda saat ini melalui port") {
		t.Fatalf("no connection warning: %s", e.lastRaw)
	}
	// Typed confirmation is required.
	for _, body := range []map[string]any{{"port": 40500}, {"port": 40500, "confirm": "ubah port"}, {"port": 40500, "confirm": "40500"}} {
		if st, _ = e.do(t, "PUT", "/api/security/web-port", body, nil); st != 400 {
			t.Fatalf("confirm %v -> %d", body, st)
		}
	}
	if st, _ = e.do(t, "PUT", "/api/security/web-port", map[string]any{"port": 70000, "confirm": "UBAH PORT"}, nil); st != 400 {
		t.Fatalf("range %d", st)
	}
	if st, _ = e.do(t, "PUT", "/api/security/web-port", map[string]any{"port": 40443, "confirm": "UBAH PORT"}, nil); st != 409 {
		t.Fatalf("same port %d %s", st, e.lastRaw)
	}
	var n int
	var v string
	_ = e.db.QueryRow(`SELECT v FROM settings WHERE k='web_port'`).Scan(&v)
	if v != "40443" {
		t.Fatal("persisted before success", v)
	}
	st, env = e.do(t, "PUT", "/api/security/web-port", map[string]any{"port": 40500, "confirm": "UBAH PORT"}, nil)
	d, _ = env["data"].(map[string]any)
	if st != 200 || d["new_port"] != float64(40500) || d["old_port"] != float64(40443) || !strings.Contains(d["url"].(string), ":40500/") {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	_ = e.db.QueryRow(`SELECT v FROM settings WHERE k='web_port'`).Scan(&v)
	b, _ := os.ReadFile(render.Paths{Root: e.root}.NginxVhost())
	if v != "40500" || strings.Contains(string(b), "40443") {
		t.Fatalf("%s %s", v, b)
	}
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='security.port.web' AND result='success'`).Scan(&n)
	if n != 1 {
		t.Fatal("audit", n)
	}
}

func TestPortValidationFailureNotPersisted(t *testing.T) {
	for kind, bin := range map[string]string{"web": "nginx", "ssh": "sshd"} {
		e := portLogin(t, bin)
		st, _ := e.do(t, "PUT", "/api/security/"+kind+"-port", map[string]any{"port": 40600, "confirm": "UBAH PORT"}, nil)
		if st != 422 {
			t.Fatalf("%s %d %s", kind, st, e.lastRaw)
		}
		var n int
		var v string
		_ = e.db.QueryRow(`SELECT v FROM settings WHERE k=?`, kind+"_port").Scan(&v)
		if v != map[string]string{"web": "40443", "ssh": "22"}[kind] {
			t.Fatal("persisted after failure", v)
		}
		_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action=? AND result='failure'`, "security.port."+kind).Scan(&n)
		if n != 1 {
			t.Fatal("failure audit", n)
		}
		if _, err := os.Stat(render.Paths{Root: e.root}.SSHPortDropin()); err == nil {
			t.Fatal("drop-in left behind")
		}
	}
}

func TestSSHPortChange(t *testing.T) {
	e := portLogin(t, "")
	if st, _ := e.do(t, "PUT", "/api/security/ssh-port", map[string]any{"port": 2222, "confirm": "UBAH PORT"}, nil); st != 200 {
		t.Fatalf("%d %s", st, e.lastRaw)
	}
	b, _ := os.ReadFile(render.Paths{Root: e.root}.SSHPortDropin())
	if !strings.Contains(string(b), "Port 2222") {
		t.Fatal(string(b))
	}
	_, env := e.do(t, "GET", "/api/security/ports", nil, nil)
	if d := env["data"].(map[string]any); d["ssh"] != float64(2222) || d["ssh_managed"] != true {
		t.Fatal(e.lastRaw)
	}
}
