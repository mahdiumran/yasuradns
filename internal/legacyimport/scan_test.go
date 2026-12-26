package legacyimport

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

const (
	fakeHash   = "$2y$10$FAKEHASHFAKEHASHFAKEHA"
	cookieFake = "00000000000000000000000000000000"
)

// fixture copies testdata into a temp dir so tests may mutate it.
func fixture(t *testing.T) ScanOptions {
	t.Helper()
	dir := t.TempDir()
	err := filepath.WalkDir("testdata", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, strings.TrimPrefix(p, "testdata"))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return ScanOptions{
		LegacyRoot:  filepath.Join(dir, "manage"),
		AuthDB:      filepath.Join(dir, "auth", "auth.db"),
		UnboundConf: filepath.Join(dir, "unbound", "production.conf"),
	}
}

func makeAuthDB(t *testing.T, path, schema string, stmts ...string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(1)
	t.Cleanup(func() { d.Close() })
	for _, s := range append([]string{"PRAGMA journal_mode=WAL", schema,
		"CREATE TABLE login_attempts(id INTEGER PRIMARY KEY, ip TEXT, ts INTEGER, ok INTEGER)",
		"INSERT INTO login_attempts(ip,ts,ok) VALUES('198.51.100.77',1,0)"}, stmts...) {
		if _, err := d.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

const legacySchema = "CREATE TABLE users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, pw_version INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL)"

func insertUser(name string) string {
	return "INSERT INTO users VALUES('" + name + "','" + fakeHash + "',1,0)"
}

func report(t *testing.T, r ScanReport, path string) FileReport {
	t.Helper()
	for _, f := range r.Files {
		if strings.HasSuffix(f.Path, "/"+path) {
			return f
		}
	}
	t.Fatalf("no report for %s", path)
	return FileReport{}
}

func scan(t *testing.T, o ScanOptions) ScanReport {
	t.Helper()
	r, err := Scan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		i, err := d.Info()
		if err != nil {
			return err
		}
		out[p] = i.ModTime().Format(time.RFC3339Nano) + i.Mode().String()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestScanFixture(t *testing.T) {
	o := fixture(t)
	// Writer stays open so the user row lives only in the -wal file.
	makeAuthDB(t, o.AuthDB, legacySchema, insertUser("admin"), insertUser("noc1"))
	before := snapshot(t, filepath.Dir(o.LegacyRoot))
	r := scan(t, o)
	if !reflect.DeepEqual(before, snapshot(t, filepath.Dir(o.LegacyRoot))) {
		t.Fatal("scan modified the legacy tree")
	}
	if !r.Detected {
		t.Fatal("not detected")
	}
	counts := map[string]int{
		"whitelist.db": 62, "blacklist.local.db": 4, "clients.ip": 5, "clients6.ip": 2,
		"lp1.ip": 1, "lp2.ip": 0, "lp4.ip": 1, "forwarder.data": 1, "resolver.data": 2,
		"hosts.data": 2, "hosts6.data": 1, "d0.dig": 1, "d1.dig": 1, "sources.txt": 1,
		"setsafesearch": 1, "settproxy": 1, "setdnssec": 1, "setsnmpd": 1, "setip6": 1,
		"snmpd.community": 1, "ssl.port": 1, "ssh.port": 1, "auth.db": 2,
	}
	for name, n := range counts {
		if f := report(t, r, name); f.Count != n {
			t.Errorf("%s: count %d want %d (%+v)", name, f.Count, n, f)
		}
	}
	for name, line := range map[string]int{"clients.ip": 6, "forwarder.data": 2, "hosts.data": 3, "blacklist.local.db": 5} {
		f := report(t, r, name)
		if f.Status != StatusPartial || len(f.Skipped) == 0 || f.Skipped[len(f.Skipped)-1].Line != line || f.Skipped[0].Reason == "" {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if f := report(t, r, "lp2.ip"); f.Status != StatusSkipped {
		t.Errorf("empty/missing file: %+v", f)
	}
	// auth.db wins; .htpasswd is reported as stale and not used.
	if f := report(t, r, ".htpasswd"); f.Status != StatusSkipped || !strings.Contains(f.Message, "lawas") {
		t.Errorf("htpasswd: %+v", f)
	}
	if len(r.Legacy.Htpasswd) != 0 || len(r.Legacy.AuthUsers) != 2 {
		t.Errorf("users: %+v %+v", r.Legacy.AuthUsers, r.Legacy.Htpasswd)
	}
	if !strings.Contains(strings.Join(r.Unmodeled, " "), "cookie-secret") {
		t.Errorf("unmodeled: %v", r.Unmodeled)
	}
	b, _ := json.Marshal(r)
	for _, secret := range []string{"FAKE-community", fakeHash, "$apr1$", cookieFake, "198.51.100.77"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("report leaks %q", secret)
		}
	}
}

func TestScanHtpasswdFallback(t *testing.T) {
	o := fixture(t)
	r := scan(t, o)
	if len(r.Legacy.Htpasswd) != 2 || report(t, r, ".htpasswd").Count != 2 || report(t, r, "auth.db").Status != StatusSkipped {
		t.Fatalf("%+v", r.Legacy)
	}
	// A broken auth.db must not silently fall back to the possibly stale file.
	if err := os.MkdirAll(filepath.Dir(o.AuthDB), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.AuthDB, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = scan(t, o)
	if report(t, r, "auth.db").Status != StatusInvalid || len(r.Legacy.Htpasswd) != 0 {
		t.Fatalf("%+v", r.Files)
	}
}

func TestScanMissingRoot(t *testing.T) {
	r, err := Scan(context.Background(), ScanOptions{LegacyRoot: filepath.Join(t.TempDir(), "nope")})
	if err != nil || r.Detected || len(r.Files) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestScanUnsafeFiles(t *testing.T) {
	o := fixture(t)
	secret := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(secret, []byte("leak.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wl := filepath.Join(o.LegacyRoot, "whitelist.db")
	os.Remove(wl)
	if err := os.Symlink(secret, wl); err != nil {
		t.Fatal(err)
	}
	cl := filepath.Join(o.LegacyRoot, "clients.ip")
	os.Remove(cl)
	if err := os.Mkdir(cl, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.LegacyRoot, "hosts.data"), make([]byte, maxFileSize+1), 0o644); err != nil {
		t.Fatal(err)
	}
	r := scan(t, o)
	for _, n := range []string{"whitelist.db", "clients.ip", "hosts.data"} {
		if f := report(t, r, n); f.Status != StatusInvalid || f.Count != 0 {
			t.Errorf("%s: %+v", n, f)
		}
	}
	if len(r.Legacy.Whitelist) != 0 {
		t.Fatal("symlink followed")
	}
}
