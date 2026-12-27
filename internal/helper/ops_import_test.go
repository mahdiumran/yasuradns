package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/backup"
	"yasuradns/internal/db"
	"yasuradns/internal/legacyimport"
)

func TestImportAndBackupOps(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	legacy := filepath.Join(dir, "manage")
	conf := filepath.Join(dir, "unbound", "unbound.conf")
	for path, body := range map[string]string{
		filepath.Join(legacy, "whitelist.db"): "ok.example\n",
		conf:                                  "server:\n  cookie-secret: 000102030405060708090a0b0c0d0e0f\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d, err := db.OpenAndMigrate(ctx, filepath.Join(dir, "yasuradns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	env := &apply.SimulatedEnv{}
	c, stop := testServer(t, Deps{Env: env, DB: d, Migration: &MigrationDeps{
		Scan:        legacyimport.ScanOptions{LegacyRoot: legacy, UnboundConf: conf},
		BackupPaths: []string{legacy}, BackupDir: filepath.Join(dir, "backups"),
	}})
	defer stop()

	var scan ImportScanOutput
	if err := c.Call(ctx, OpImportScan, nil, &scan); err != nil {
		t.Fatal(err)
	}
	if scan.ReportID == 0 || scan.Summary.Counts["whitelist"] != 1 || !strings.Contains(scan.CustomSnippet, "cookie-secret:") ||
		strings.Contains(scan.CustomSnippet, "000102") {
		t.Fatalf("%+v", scan)
	}
	var applied ImportApplyOutput
	zero := int64(0)
	if err := c.Call(ctx, OpImportApply, ImportApplyInput{ExpectedRevision: &zero}, &applied); err != nil || applied.DraftRevision != 1 {
		t.Fatal(applied, err)
	}
	var re *RemoteError
	if err := c.Call(ctx, OpImportApply, ImportApplyInput{ExpectedRevision: &zero}, &applied); !errors.As(err, &re) || re.Code != "stale_draft" {
		t.Fatal("want stale_draft, got", err)
	}
	for _, cmd := range env.Commands {
		if strings.Contains(strings.Join(cmd, " "), "systemctl") {
			t.Fatal("import touched services", cmd)
		}
	}

	var made BackupCreateOutput
	if err := c.Call(ctx, OpBackupCreate, BackupCreateInput{}, &made); err != nil || made.Name == "" {
		t.Fatal(made, err)
	}
	var res backup.RestoreResult
	for _, in := range []BackupRestoreInput{{Name: made.Name}, {Name: "../" + made.Name, Confirm: backup.RestoreConfirm}} {
		if err := c.Call(ctx, OpBackupRestore, in, &res); err == nil {
			t.Fatal("accepted", in)
		}
	}
	if err := c.Call(ctx, OpBackupRestore, BackupRestoreInput{Name: made.Name, Confirm: backup.RestoreConfirm}, &res); err != nil || res.Restored == 0 {
		t.Fatal(res, err)
	}

	// Without MigrationDeps nothing on the host is reachable.
	bare, stopBare := testServer(t, Deps{Env: env, DB: d})
	defer stopBare()
	if err := bare.Call(ctx, OpBackupCreate, nil, &made); !errors.As(err, &re) || re.Code != "unavailable" {
		t.Fatal(err)
	}
}
