package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var ctx = context.Background()

func put(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCreateVerifyRestore(t *testing.T) {
	root := t.TempDir()
	web, etc, state := filepath.Join(root, "web"), filepath.Join(root, "etc"), filepath.Join(root, "state")
	put(t, filepath.Join(web, "a.db"), "alpha", 0o640)
	put(t, filepath.Join(etc, "unbound", "unbound.conf"), "server:\n", 0o644)
	link := filepath.Join(etc, "enabled")
	if err := os.Symlink("unbound/unbound.conf", link); err != nil {
		t.Fatal(err)
	}
	escape := filepath.Join(etc, "escape")
	if err := os.Symlink("/etc/passwd", escape); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(state, "x.db")
	put(t, filepath.Join(state, "keep"), "k", 0o600)
	d, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TABLE t(v TEXT); INSERT INTO t VALUES('in-wal')`); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "backups")
	if _, _, err := Create(ctx, CreateOptions{Paths: []string{web}, Dir: filepath.Join(web, "b")}); err == nil {
		t.Fatal("backup written inside a source")
	}
	paths := []string{web, etc, state, filepath.Join(root, "absent")}
	m, archive, err := Create(ctx, CreateOptions{Paths: paths, Dir: dir, SQLite: []string{dbPath}})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Missing) != 1 {
		t.Errorf("missing: %v", m.Missing)
	}
	for _, it := range m.Items {
		if strings.HasSuffix(it.Path, "-wal") {
			t.Errorf("should not be archived: %s", it.Path)
		}
	}
	if fi, _ := os.Stat(archive); fi.Mode().Perm() != 0o600 {
		t.Error("archive mode", fi.Mode())
	}
	if err := Verify(ctx, archive); err != nil {
		t.Fatal(err)
	}

	put(t, filepath.Join(web, "a.db"), "changed", 0o640)
	put(t, filepath.Join(web, "newer"), "unrelated", 0o600)
	os.RemoveAll(etc)
	d.Close()
	put(t, dbPath+"-wal", "stale", 0o600)

	if _, err := Restore(ctx, archive, RestoreOptions{Confirm: "yes", Allowed: paths}); err == nil {
		t.Fatal("restore without typed confirmation")
	}
	if _, err := Restore(ctx, archive, RestoreOptions{Confirm: RestoreConfirm, Allowed: []string{web}}); err == nil {
		t.Fatal("restore outside allowed paths")
	}
	if get(t, filepath.Join(web, "a.db")) != "changed" {
		t.Fatal("rejected restore wrote files")
	}
	res, err := Restore(ctx, archive, RestoreOptions{Confirm: RestoreConfirm, Allowed: paths})
	if err != nil {
		t.Fatal(err)
	}
	if get(t, filepath.Join(web, "a.db")) != "alpha" || get(t, filepath.Join(web, "newer")) != "unrelated" || get(t, link) != "server:\n" {
		t.Fatal("content not restored")
	}
	if fi, _ := os.Stat(filepath.Join(web, "a.db")); fi.Mode().Perm() != 0o640 {
		t.Error("mode", fi.Mode())
	}
	if _, err := os.Lstat(escape); err == nil || len(res.Skipped) != 1 {
		t.Error("escaping symlink restored", res.Skipped)
	}
	if _, err := os.Stat(dbPath + "-wal"); err == nil {
		t.Error("stale WAL kept")
	}
	r, _ := sql.Open("sqlite", dbPath)
	defer r.Close()
	var v string
	if err := r.QueryRow(`SELECT v FROM t`).Scan(&v); err != nil || v != "in-wal" {
		t.Error("snapshot incomplete", v, err)
	}

	// A directory swapped for a symlink must not redirect writes.
	outside := t.TempDir()
	os.RemoveAll(filepath.Join(etc, "unbound"))
	if err := os.Symlink(outside, filepath.Join(etc, "unbound")); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, archive, RestoreOptions{Confirm: RestoreConfirm, Allowed: paths}); err == nil {
		t.Fatal("wrote through a symlink")
	}
	if e, _ := os.ReadDir(outside); len(e) != 0 {
		t.Fatal("escaped")
	}

	raw := get(t, archive)
	put(t, archive, raw[:len(raw)-20], 0o600)
	if Verify(ctx, archive) == nil {
		t.Fatal("truncated archive accepted")
	}
}

// craft writes an archive with the given manifest items and bodies.
func craft(t *testing.T, items []BackupItem, entries map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name, body string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	for name, body := range entries {
		add(name, body)
	}
	raw, _ := json.Marshal(Manifest{Items: items})
	add(manifestName, string(raw))
	tw.Close()
	gz.Close()
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	put(t, p, buf.String(), 0o600)
	return p
}

func TestVerifyRejects(t *testing.T) {
	const sum = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" // "x"
	item := func(p string) []BackupItem { return []BackupItem{{Path: p, Type: typeFile, Size: 1, SHA256: sum}} }
	if err := Verify(ctx, craft(t, item("/a/b"), map[string]string{"files/a/b": "x"})); err != nil {
		t.Fatal("control:", err)
	}
	for name, archive := range map[string]string{
		"traversal":    craft(t, item("/a/../b"), map[string]string{"files/a/../b": "x"}),
		"relative":     craft(t, item("a"), map[string]string{"filesa": "x"}),
		"checksum":     craft(t, item("/a/b"), map[string]string{"files/a/b": "y"}),
		"missing item": craft(t, item("/a/b"), nil),
		"extra entry":  craft(t, nil, map[string]string{"files/a/b": "x"}),
	} {
		if Verify(ctx, archive) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCreateNothing(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Create(ctx, CreateOptions{Paths: []string{filepath.Join(dir, "no")}, Dir: filepath.Join(dir, "b")}); err == nil {
		t.Fatal("empty backup accepted")
	}
	if e, _ := os.ReadDir(filepath.Join(dir, "b")); len(e) != 0 {
		t.Fatal("temp file left behind", e)
	}
}

func TestCreateRefusesWithoutFreeSpace(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := freeReserve
	freeReserve = 1 << 62 // more than any disk
	defer func() { freeReserve = old }()
	_, _, err := Create(context.Background(), CreateOptions{Paths: []string{src}, Dir: filepath.Join(dir, "out")})
	if err == nil || !strings.Contains(err.Error(), "ruang disk") {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "out", "*")); len(m) != 0 {
		t.Fatal("left files", m)
	}
}
