package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func openTest(t *testing.T) *sql.DB {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sub", "yasuradns.db")
	d, err := OpenAndMigrate(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestOpenAndMigrateCreatesCoreTables(t *testing.T) {
	d := openTest(t)
	for _, table := range []string{"users", "sessions", "login_attempts", "audit", "settings",
		"config_revisions", "drift_state", "lamanlabuh_ips", "jobs", "job_logs", "events",
		"schema_migrations", "whitelist_entries", "blacklist_local", "blocklist_sources",
		"blocklist_runs", "clients", "forwarder_zones", "parent_resolvers", "hosts_entries",
		"inspector_favorites", "bloomfilter_zones", "fail2ban_whitelist", "metrics_samples",
		"metrics_rollup", "import_reports", "recovery_codes", "mfa_challenges"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("missing table %s", table)
		}
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	d := openTest(t)
	if err := Migrate(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

func TestOpenUsesWALAndForeignKeys(t *testing.T) {
	d := openTest(t)
	var jm string
	if err := d.QueryRow(`PRAGMA journal_mode`).Scan(&jm); err != nil {
		t.Fatal(err)
	}
	if jm != "wal" {
		t.Fatalf("journal_mode=%q", jm)
	}
	var fk int
	if err := d.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys=%d", fk)
	}
}
