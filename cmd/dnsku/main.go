package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dnsku/internal/api"
	"dnsku/internal/apply"
	"dnsku/internal/auth"
	"dnsku/internal/blocklist"
	"dnsku/internal/config"
	"dnsku/internal/db"
	"dnsku/internal/engine"
	"dnsku/internal/helper"
	"dnsku/internal/render"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "penggunaan: dnsku <serve|helper|hashpw> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := serve(os.Args[2:]); err != nil {
			slog.Error("serve", "err", err)
			os.Exit(1)
		}
	case "helper":
		if err := runHelper(os.Args[2:]); err != nil {
			slog.Error("helper", "err", err)
			os.Exit(1)
		}
	case "hashpw":
		runHashPW(os.Args[2:])
	case "version":
		fmt.Println("dnsku", config.Version)
	default:
		fmt.Fprintf(os.Stderr, "perintah tidak dikenal: %s\n", os.Args[1])
		os.Exit(2)
	}
}

func serve(args []string) error {
	cfg, err := config.Parse(args, os.Getenv)
	if err != nil {
		return err
	}
	root := cfg.Root
	dbPath := cfg.DBPath
	if cfg.Dev {
		if err := os.MkdirAll(root, 0755); err != nil {
			return err
		}
		if dbPath == "/var/lib/dnsku/dnsku.db" {
			dbPath = filepath.Join(root, "var/lib/dnsku/dnsku.db")
		}
	}
	ctx := context.Background()
	d, err := db.OpenAndMigrate(ctx, dbPath)
	if err != nil {
		return err
	}
	defer d.Close()

	var applier apply.Runner
	var blocklistRunner blocklist.Executor
	allowTakeover := false
	paths := render.Paths{Root: root}
	if cfg.Dev {
		allowTakeover = true
		env := &apply.SimulatedEnv{
			ProbeAnswers: map[string][]string{
				"blacklist.test": {"10.10.10.10"},
			},
		}
		applier = apply.New(env, apply.Options{
			StagingDir:    filepath.Join(root, "var/lib/dnsku/staging"),
			AllowTakeover: true,
		})
	} else {
		tokenPath := os.Getenv("DNSKU_HELPER_TOKEN")
		if tokenPath == "" {
			tokenPath = "/run/dnsku/helper.token"
		}
		tok, err := os.ReadFile(tokenPath)
		if err != nil {
			return fmt.Errorf("read helper token: %w", err)
		}
		client := &helper.Client{Socket: cfg.HelperSocket, Token: strings.TrimSpace(string(tok))}
		applier = client
		blocklistRunner = client
	}
	csrfSecret := []byte(os.Getenv("DNSKU_CSRF_SECRET"))
	srv := api.New(api.Deps{
		DB:              d,
		Applier:         applier,
		CSRFSecret:      csrfSecret,
		Dev:             cfg.Dev,
		AllowTakeover:   allowTakeover,
		Version:         cfg.Version,
		Paths:           paths,
		BlocklistRunner: blocklistRunner,
	})
	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		slog.Info("dnsku listening", "addr", cfg.Listen, "dev", cfg.Dev, "version", cfg.Version)
		errCh <- httpSrv.ListenAndServe()
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case s := <-sig:
		slog.Info("shutting down", "signal", s.String())
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

func runHelper(args []string) error {
	fs := flag.NewFlagSet("dnsku helper", flag.ContinueOnError)
	socket := fs.String("socket", envOr("DNSKU_HELPER_SOCKET", "/run/dnsku/helper.sock"), "unix socket path")
	tokenFile := fs.String("token-file", envOr("DNSKU_HELPER_TOKEN", "/run/dnsku/helper.token"), "token file path")
	staging := fs.String("staging-dir", "/var/lib/dnsku/staging", "staging directory")
	dbPath := fs.String("db", envOr("DNSKU_DB", "/var/lib/dnsku/dnsku.db"), "sqlite database path")
	unboundBin := fs.String("unbound-bin", envOr("DNSKU_UNBOUND_BIN", "/usr/local/sbin/unbound"), "unbound binary path")
	checkconfBin := fs.String("checkconf-bin", envOr("DNSKU_CHECKCONF_BIN", "/usr/local/sbin/unbound-checkconf"), "unbound-checkconf path")
	controlBin := fs.String("control-bin", envOr("DNSKU_CONTROL_BIN", "/usr/local/sbin/unbound-control"), "unbound-control path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	sqlDB, err := db.OpenAndMigrate(ctx, *dbPath)
	if err != nil {
		return fmt.Errorf("open helper database: %w", err)
	}
	defer sqlDB.Close()
	env := apply.LocalEnv{}
	checker := engine.NewChecker(env)
	checker.UnboundBin = *unboundBin
	checker.CheckconfBin = *checkconfBin
	checker.ControlBin = *controlBin
	svc := apply.New(env, apply.Options{
		StagingDir: *staging,
		ControlBin: *controlBin,
		Engine:     checker,
		Supervisor: checker,
	})
	evidence := engine.NewSystemEvidenceSource(env, sqlDB)
	evidence.SystemctlBin = engine.SystemctlPath
	updater := &engine.Updater{Runner: env, Checker: checker, SystemctlBin: engine.SystemctlPath}
	return helper.Serve(ctx, *socket, *tokenFile, helper.Deps{
		Applier:      svc,
		Version:      config.Version,
		Logger:       slog.Default(),
		Env:          env,
		ControlBin:   *controlBin,
		SystemctlBin: engine.SystemctlPath,
		Engine:       checker,
		Evidence:     evidence,
		DB:           sqlDB,
		Updater:      updater,
	})
}

func runHashPW(args []string) {
	var password string
	if len(args) > 0 {
		password = args[0]
	} else {
		sc := bufio.NewScanner(os.Stdin)
		if sc.Scan() {
			password = strings.TrimRight(sc.Text(), "\r\n")
		}
	}
	if password == "" {
		fmt.Fprintln(os.Stderr, "kata sandi kosong")
		os.Exit(2)
	}
	h, err := auth.Hash(password)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(h)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
