package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/configstate"
	"yasuradns/internal/db"
	"yasuradns/internal/engine"
	"yasuradns/internal/helper"
	"yasuradns/internal/legacyimport"
	"yasuradns/internal/render"
)

// End to end against a throwaway legacy tree; commands are simulated.
func TestRunMigrate(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "manage")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "whitelist.db"), []byte("ok.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	host := migrateHost{scan: legacyimport.ScanOptions{LegacyRoot: legacy}, backupPaths: []string{legacy}, env: &apply.SimulatedEnv{}, paths: render.Paths{Root: dir}}
	dbPath, backups := filepath.Join(dir, "yasuradns.db"), filepath.Join(dir, "backups")
	run := func(input string, args ...string) (string, error) {
		var out strings.Builder
		err := runMigrate(append([]string{"--db", dbPath, "--backup-dir", backups}, args...), host, strings.NewReader(input), &out)
		return out.String(), err
	}

	if out, err := run("", "--dry-run"); err != nil || !strings.Contains(out, "whitelist: 1") {
		t.Fatal(err, out)
	}
	if _, err := run("", "--yes"); err == nil || !strings.Contains(err.Error(), "install.sh") {
		t.Fatal("missing database must be reported, not created", err)
	}
	for _, p := range []string{dbPath, backups} {
		if _, err := os.Stat(p); err == nil {
			t.Fatal("created", p)
		}
	}
	d, err := db.OpenAndMigrate(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if out, err := run("MIGRASI\n"); err != nil || !strings.Contains(out, "Draft revisi 1") {
		t.Fatal(err, out)
	}
	if m, _ := filepath.Glob(filepath.Join(backups, "*.tar.gz")); len(m) != 1 {
		t.Fatal("no backup", m)
	}
	if _, err := run("", "--yes"); err == nil {
		t.Fatal("re-import without --force")
	}
	// A running helper holds the lock: --apply goes through it, never around it.
	lock, err := helper.LockMutations(helperLockPath(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := helper.LockMutations(helperLockPath(dbPath)); err != helper.ErrLocked {
		t.Fatal("second lock must fail", err)
	}
	host.helperToken = filepath.Join(dir, "missing.token")
	if _, err := run("", "--yes", "--force", "--apply"); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatal("--apply must use the running helper", err)
	}
	lock.Close()
	if _, err := run("", "--bogus"); err == nil {
		t.Fatal("unknown flag accepted")
	}
}

type fakeChecker struct{ bloom bool }

func (f fakeChecker) Check(context.Context) (engine.Support, error) {
	return engine.Support{Bloomfilter: f.bloom}, nil
}

func TestRestoreBloomfilter(t *testing.T) {
	ctx := context.Background()
	d, err := db.OpenAndMigrate(ctx, filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`INSERT INTO settings(k,v) VALUES('bloomfilter_supported','no')`); err != nil {
		t.Fatal(err)
	}
	for _, bloom := range []bool{false, true} {
		restoreBloomfilter(ctx, d, fakeChecker{bloom})
		st, _ := configstate.Load(ctx, d)
		if render.BloomfilterEnabled(st.Settings) != bloom {
			t.Fatal("bloom", bloom)
		}
	}
}
