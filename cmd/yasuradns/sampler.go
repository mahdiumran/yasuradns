package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"yasuradns/internal/db"
	"yasuradns/internal/helper"
	"yasuradns/internal/metrics"
)

// runSampler is `yasuradns sampler`: one 60 s metrics sample via the helper's typed
// stats ops (run by yasuradns-metrics.timer). It exits non-zero when Unbound could
// not be read; an unbound_ok=0 row is still written so the gap is explicit.
func runSampler(args []string) error {
	fs := flag.NewFlagSet("yasuradns sampler", flag.ContinueOnError)
	socket := fs.String("socket", envOr("YASURADNS_HELPER_SOCKET", "/run/yasuradns/helper.sock"), "helper unix socket")
	tokenFile := fs.String("token-file", envOr("YASURADNS_HELPER_TOKEN", "/run/yasuradns/helper.token"), "helper token file")
	dbPath := fs.String("db", envOr("YASURADNS_DB", "/var/lib/yasuradns/yasuradns.db"), "sqlite database path")
	timeout := fs.Duration("timeout", 30*time.Second, "overall timeout")
	dry := fs.Bool("dry-run", false, "read and print stats without writing the database")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tok, err := os.ReadFile(*tokenFile)
	if err != nil {
		return fmt.Errorf("read helper token: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	src := metrics.HelperSource{C: &helper.Client{Socket: *socket, Token: strings.TrimSpace(string(tok))}}
	if *dry {
		d, err := src.Dump(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(metrics.CountersFrom(d.Parsed))
	}
	sqlDB, err := db.OpenAndMigrate(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer sqlDB.Close()
	s := &metrics.Sampler{DB: sqlDB, Stats: src, Clients: src, Res: metrics.LocalResources{DiskPath: filepath.Dir(*dbPath)}}
	_, err = s.Once(ctx)
	return err
}
