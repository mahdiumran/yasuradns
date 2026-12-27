package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"yasuradns/internal/apply"
	"yasuradns/internal/backup"
	"yasuradns/internal/db"
	"yasuradns/internal/engine"
	"yasuradns/internal/helper"
	"yasuradns/internal/legacyimport"
	"yasuradns/internal/migrate"
	"yasuradns/internal/render"
)

// migrateHost is where the real installation lives; tests replace it.
type migrateHost struct {
	scan legacyimport.ScanOptions
	// helperSocket and helperToken reach a running helper for --apply.
	helperSocket, helperToken string
	backupPaths               []string
	env                       apply.Env
	paths                     render.Paths
}

func realMigrateHost() migrateHost {
	return migrateHost{scan: legacyimport.DefaultScanOptions(), backupPaths: backup.DefaultPaths(), env: apply.LocalEnv{},
		helperSocket: envOr("YASURADNS_HELPER_SOCKET", "/run/yasuradns/helper.sock"),
		helperToken:  envOr("YASURADNS_HELPER_TOKEN", "/run/yasuradns/helper.token")}
}

func runMigrate(args []string, host migrateHost, in io.Reader, out io.Writer) error {
	var o migrate.Options
	fl := flag.NewFlagSet("yasuradns migrate", flag.ContinueOnError)
	fl.BoolVar(&o.Yes, "yes", false, "tanpa prompt (cadangan tetap dibuat)")
	fl.BoolVar(&o.Apply, "apply", false, "terapkan draft setelah impor (restart Unbound)")
	fl.BoolVar(&o.DryRun, "dry-run", false, "laporan saja")
	fl.BoolVar(&o.Force, "force", false, "impor ulang, lewati pemeriksaan memori dan panel lama")
	fl.StringVar(&o.ReportPath, "report", "", "tulis laporan JSON ke file baru")
	fl.StringVar(&o.BackupDir, "backup-dir", backup.DefaultDir, "direktori cadangan")
	dbPath := fl.String("db", envOr("YASURADNS_DB", "/var/lib/yasuradns/yasuradns.db"), "sqlite database path")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() > 0 {
		return fmt.Errorf("argumen tidak dikenal: %s", fl.Arg(0))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	checker := engine.NewChecker(host.env)
	var d *sql.DB
	defer func() {
		if d != nil {
			d.Close()
		}
	}()
	res := migrate.IO{
		In: in, Out: out,
		Collect: func(ctx context.Context, force bool) (legacyimport.Plan, error) {
			support, serr := checker.Check(ctx)
			mem := legacyimport.HostMemory()
			mem.Force = force
			p, err := legacyimport.Collect(ctx, host.scan, support, mem)
			if serr != nil {
				p.Seed.Warnings = append(p.Seed.Warnings, serr.Error())
			}
			return p, err
		},
		// Only reached outside --dry-run, so a dry run never opens the database.
		Imported: func(ctx context.Context) (bool, error) {
			// Creating it here would leave it owned by root and unusable by the service.
			if _, err := os.Stat(*dbPath); errors.Is(err, fs.ErrNotExist) {
				return false, fmt.Errorf("basis data %s belum ada: jalankan install.sh lebih dulu", *dbPath)
			}
			var err error
			if d, err = db.OpenAndMigrate(ctx, *dbPath); err != nil {
				return false, err
			}
			return legacyimport.Imported(ctx, d)
		},
		Backup: func(ctx context.Context, dir string) (string, error) {
			paths := append(slices.Clone(host.backupPaths), *dbPath)
			_, path, err := backup.Create(ctx, backup.CreateOptions{Paths: paths, Dir: dir, SQLite: []string{*dbPath}})
			if err != nil {
				return "", err
			}
			return path, backup.Verify(ctx, path)
		},
		Import: func(ctx context.Context, p legacyimport.Plan, expected *int64) (int64, []string, error) {
			rev, warnings, err := legacyimport.ApplyToDraft(ctx, d, p.Report, p.Mapped, p.Seed, legacyimport.ApplyOptions{ExpectedRevision: expected})
			if err == nil {
				err = helper.ApproveSnippet(host.paths, p.Seed.CustomSnippet)
			}
			return rev, warnings, err
		},
		Apply: func(ctx context.Context, revision int64) error {
			paths := host.paths
			lock, err := helper.LockMutations(helperLockPath(*dbPath))
			if errors.Is(err, helper.ErrLocked) {
				// The helper is running: apply through it so its lock serializes this with the panel.
				// Its takeover check accepts the config this run just imported.
				tok, terr := os.ReadFile(host.helperToken)
				if terr != nil {
					return fmt.Errorf("helper berjalan tetapi token tidak terbaca: %w", terr)
				}
				client := &helper.Client{Socket: host.helperSocket, Token: strings.TrimSpace(string(tok))}
				return migrate.ApplyDraft(ctx, d, client, paths, revision, out)
			}
			if err != nil {
				return fmt.Errorf("helper lock: %w", err)
			}
			defer lock.Close()
			// Takeover is allowed here only: the operator confirmed and a backup exists.
			svc := apply.New(host.env, apply.Options{
				AllowTakeover: true, Engine: checker, Supervisor: checker,
				Ops: helper.DirectCaller{Deps: helper.Deps{Env: host.env, DB: d, Paths: paths}},
			})
			return migrate.ApplyDraft(ctx, d, svc, paths, revision, out)
		},
	}
	_, err := migrate.Run(ctx, o, res)
	return err
}
