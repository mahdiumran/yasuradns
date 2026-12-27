package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/auth"
	"yasuradns/internal/db"
)

func TestAdminSetPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "yasuradns.db")
	run := func(pw string, extra ...string) error {
		return runAdmin(append([]string{"set-password", "--db", path}, extra...), strings.NewReader(pw+"\n"), io.Discard)
	}
	if err := run("long-enough-password"); err == nil {
		t.Fatal("must not create the database")
	}
	d, err := db.OpenAndMigrate(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := run("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := run("first-password-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE users SET disabled=1, role='viewer', totp_enabled=1, totp_secret_enc='x';
		INSERT INTO login_attempts(ip, username, ts, ok) VALUES('192.0.2.1','admin','2999-01-01T00:00:00Z',0)`); err != nil {
		t.Fatal(err)
	}
	if err := run("second-password-123", "--disable-2fa"); err != nil {
		t.Fatal(err)
	}
	var hash, role string
	var users, disabled, totp, version, attempts int
	if err := d.QueryRow(`SELECT count(*), password_hash, role, disabled, totp_enabled, pw_version,
		(SELECT count(*) FROM login_attempts) FROM users`).Scan(&users, &hash, &role, &disabled, &totp, &version, &attempts); err != nil {
		t.Fatal(err)
	}
	ok, _ := auth.Verify(hash, "second-password-123")
	if !ok || users != 1 || role != "superuser" || disabled != 0 || totp != 0 || version != 2 || attempts != 0 {
		t.Fatal(ok, users, role, disabled, totp, version, attempts)
	}
}

func TestHelperAccessResolvesNames(t *testing.T) {
	uid, gid, err := helperAccess("root", "root")
	if err != nil || uid != 0 || gid != 0 {
		t.Fatalf("uid=%d gid=%d err=%v", uid, gid, err)
	}
	if _, _, err := helperAccess("no-such-user-yasuradns-test", ""); err == nil {
		t.Fatal("unknown user must fail")
	}
	if _, _, err := helperAccess("", "no-such-group-yasuradns-test"); err == nil {
		t.Fatal("unknown group must fail")
	}
}

func TestWebListenerUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "web.sock")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })}
	ln, err := webListener("unix:"+sock, "no-such-proxy-user", srv)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0666 || srv.ConnContext == nil {
		t.Fatalf("socket %v %v", fi, err)
	}
	c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := c.Get("http://yasuradns/api/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
}
