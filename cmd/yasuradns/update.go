package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"yasuradns/internal/audit"
	"yasuradns/internal/config"
	"yasuradns/internal/db"
	"yasuradns/internal/helper"
	"yasuradns/internal/update"
)

// runUpdate is the body of yasuradns-update@VERSION.service.
func runUpdate(args []string) error {
	fs := flag.NewFlagSet("yasuradns update", flag.ContinueOnError)
	version := fs.String("version", "", "versi rilis X.Y.Z")
	dbPath := fs.String("db", envOr("YASURADNS_DB", "/var/lib/yasuradns/yasuradns.db"), "sqlite database path")
	webSocket := fs.String("web-socket", "/run/yasuradns-web/web.sock", "socket layanan web")
	helperSocket := fs.String("socket", "/run/yasuradns/helper.sock", "socket helper")
	tokenFile := fs.String("token-file", "/run/yasuradns/helper.token", "token helper")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("harus dijalankan sebagai root")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	lock, err := helper.LockMutations("/run/yasuradns-update.lock")
	if errors.Is(err, helper.ErrLocked) {
		return errors.New("pembaruan lain sedang berjalan")
	} else if err != nil {
		return err
	}
	defer lock.Close()

	src, err := update.DefaultSource()
	if err == nil {
		u := &update.Updater{
			Source: src, Current: config.Version, DB: *dbPath,
			Paths: update.DefaultPaths(), BackupDir: "/var/backups/yasuradns/update",
			Idle: func(ctx context.Context) error { return noActiveJobs(ctx, *dbPath) },
			Run: func(ctx context.Context, name string, args ...string) error {
				cmd := exec.CommandContext(ctx, name, args...)
				cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
				return cmd.Run()
			},
			Healthy: func(ctx context.Context, want string) error {
				return update.WaitHealthy(ctx, 2*time.Minute, func(ctx context.Context) error {
					return panelVersion(ctx, *webSocket, *helperSocket, *tokenFile, want)
				})
			},
			Log: func(format string, args ...any) { slog.Info(fmt.Sprintf(format, args...)) },
		}
		err = u.Update(ctx, *version)
	}
	if rerr := recordUpdate(context.WithoutCancel(ctx), *dbPath, *version, err); rerr != nil {
		slog.Error("mencatat hasil pembaruan", "err", rerr)
	}
	return err
}

func noActiveJobs(ctx context.Context, dbPath string) error {
	d, err := db.Open(dbPath)
	if err != nil {
		return err
	}
	defer d.Close()
	var typ string
	err = d.QueryRowContext(ctx, `SELECT type FROM jobs WHERE status IN ('queued','running') LIMIT 1`).Scan(&typ)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("job %s sedang berjalan; coba lagi setelah selesai", typ)
}

// panelVersion checks that both services answer and run the wanted version.
func panelVersion(ctx context.Context, webSocket, helperSocket, tokenFile, want string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	web := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", webSocket)
	}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://yasuradns/api/health", nil)
	if err != nil {
		return err
	}
	resp, err := web.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var health struct {
		Data struct {
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		return err
	}
	tok, err := os.ReadFile(tokenFile)
	if err != nil {
		return err
	}
	var v helper.VersionInfo
	if err := (&helper.Client{Socket: helperSocket, Token: strings.TrimSpace(string(tok))}).Call(ctx, helper.OpVersion, nil, &v); err != nil {
		return err
	}
	if health.Data.Version != want || v.Version != want {
		return fmt.Errorf("versi web %s, helper %s, seharusnya %s", health.Data.Version, v.Version, want)
	}
	return nil
}

// recordUpdate leaves the outcome where the panel reads it (GET /api/update/status).
func recordUpdate(ctx context.Context, dbPath, version string, failure error) error {
	d, err := db.Open(dbPath)
	if err != nil {
		return err
	}
	defer d.Close()
	st := update.Status{State: update.StateSucceeded, Version: version}
	result := "success"
	if failure != nil {
		st.State, st.Message, result = update.StateFailed, failure.Error(), "failure"
	}
	if err := update.WriteStatus(ctx, d, time.Now(), st); err != nil {
		return err
	}
	return audit.Write(ctx, d, audit.Entry{TS: time.Now().UTC(), Action: update.EventKind, Entity: "panel",
		EntityID: version, Summary: st.Title(), Result: result})
}
