package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"yasuradns/internal/api"
	"yasuradns/internal/apply"
	"yasuradns/internal/auth"
	"yasuradns/internal/backup"
	"yasuradns/internal/blocklist"
	"yasuradns/internal/config"
	"yasuradns/internal/configstate"
	"yasuradns/internal/db"
	"yasuradns/internal/engine"
	"yasuradns/internal/helper"
	"yasuradns/internal/jobs"
	"yasuradns/internal/legacyimport"
	"yasuradns/internal/metrics"
	"yasuradns/internal/render"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "penggunaan: yasuradns <serve|helper|sampler|migrate|update|admin|hashpw> [flags]")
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
	case "sampler":
		if err := runSampler(os.Args[2:]); err != nil {
			slog.Error("sampler", "err", err)
			os.Exit(1)
		}
	case "migrate":
		if err := runMigrate(os.Args[2:], realMigrateHost(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "migrasi:", err)
			os.Exit(1)
		}
	case "update":
		if err := runUpdate(os.Args[2:]); err != nil {
			slog.Error("update", "err", err)
			os.Exit(1)
		}
	case "admin":
		if err := runAdmin(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "admin:", err)
			os.Exit(1)
		}
	case "hashpw":
		runHashPW(os.Args[2:])
	case "version":
		fmt.Println("yasuradns", config.Version)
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
		if dbPath == "/var/lib/yasuradns/yasuradns.db" {
			dbPath = filepath.Join(root, "var/lib/yasuradns/yasuradns.db")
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
	var ops apply.OpCaller
	var engineChecker apply.EngineChecker
	allowTakeover := false
	paths := render.Paths{Root: root}
	if cfg.Dev {
		allowTakeover = true
		env := &apply.SimulatedEnv{
			ProbeAnswers: map[string][]string{
				"blacklist.test": {"10.10.10.10"},
			},
		}
		// Dev only: a stand-in vhost so the simulated port-change flow has a file to rewrite.
		if _, err := os.Stat(paths.NginxVhost()); err != nil {
			_ = env.WriteFileAtomic(paths.NginxVhost(), []byte("server {\n    listen 40443 ssl;\n    listen [::]:40443 ssl;\n}\n"), 0644)
		}
		ops = helper.DirectCaller{Deps: helper.Deps{Env: env, DB: d, Paths: paths, Migration: devMigration(root, dbPath)}}
		engineChecker = engine.NewChecker(env)
		applier = apply.New(env, apply.Options{
			StagingDir:    filepath.Join(root, "run/yasuradns/staging"),
			AllowTakeover: true,
			Ops:           ops,
		})
	} else {
		tokenPath := os.Getenv("YASURADNS_HELPER_TOKEN")
		if tokenPath == "" {
			tokenPath = "/run/yasuradns/helper.token"
		}
		tok, err := os.ReadFile(tokenPath)
		if err != nil {
			return fmt.Errorf("read helper token: %w", err)
		}
		client := &helper.Client{Socket: cfg.HelperSocket, Token: strings.TrimSpace(string(tok))}
		applier = client
		blocklistRunner = client
		ops = client
		engineChecker = engine.NewChecker(apply.LocalEnv{})
	}
	if cfg.Dev {
		// Dev only: no systemd timer, so sample the simulated Unbound in-process.
		src := metrics.HelperSource{C: ops}
		go func() {
			smp := &metrics.Sampler{DB: d, Stats: src, Clients: src, Res: metrics.LocalResources{DiskPath: filepath.Dir(dbPath)}}
			for {
				_, _ = smp.Once(ctx)
				time.Sleep(time.Minute)
			}
		}()
	}
	restoreBloomfilter(ctx, d, engineChecker)
	if n, err := (&jobs.Manager{DB: d}).FailInterrupted(ctx); err != nil {
		return err
	} else if n > 0 {
		slog.Warn("job terputus ditandai gagal", "count", n)
	}
	csrfSecret := []byte(os.Getenv("YASURADNS_CSRF_SECRET"))
	secretKey, err := auth.LoadOrCreateKey(filepath.Join(filepath.Dir(dbPath), "secret.key"))
	if err != nil {
		return err
	}
	srv := api.New(api.Deps{
		SecretKey:       secretKey,
		DB:              d,
		Applier:         applier,
		CSRFSecret:      csrfSecret,
		Dev:             cfg.Dev,
		AllowTakeover:   allowTakeover,
		Version:         cfg.Version,
		Paths:           paths,
		BlocklistRunner: blocklistRunner,
		Helper:          ops,
		Engine:          engineChecker,
	})
	go srv.MonitorSmartDNS(ctx)
	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := webListener(cfg.Listen, envOr("YASURADNS_PROXY_USER", "www-data"), httpSrv)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() {
		slog.Info("yasuradns listening", "addr", cfg.Listen, "dev", cfg.Dev, "version", cfg.Version)
		errCh <- httpSrv.Serve(ln)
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

// devMigration keeps every import and backup path under the dev root.
func devMigration(root, dbPath string) *helper.MigrationDeps {
	at := func(p string) string { return filepath.Join(root, p) }
	scan := legacyimport.DefaultScanOptions()
	scan.LegacyRoot, scan.AuthDB, scan.UnboundConf = at(scan.LegacyRoot), at(scan.AuthDB), at(scan.UnboundConf)
	paths := backup.DefaultPaths()
	for i := range paths {
		paths[i] = at(paths[i])
	}
	return &helper.MigrationDeps{
		Scan: scan, BackupPaths: append(paths, dbPath), BackupDir: at(backup.DefaultDir), SQLite: []string{dbPath},
	}
}

// restoreBloomfilter clears the downgrade an import recorded once the engine
// has been rebuilt with bloomfilter support (install.sh restarts this service).
func restoreBloomfilter(ctx context.Context, d *sql.DB, checker apply.EngineChecker) {
	st, err := configstate.Load(ctx, d)
	if err != nil || render.BloomfilterEnabled(st.Settings) {
		return
	}
	if sup, err := checker.Check(ctx); err == nil && sup.Bloomfilter {
		if _, err := d.ExecContext(ctx, `DELETE FROM settings WHERE k=?`, render.SettingBloomfilterSupported); err != nil {
			slog.Warn("restore bloomfilter", "err", err)
		}
	}
}

type helperOptions struct {
	socket, tokenFile, stagingDir, dbPath string
	unboundBin, checkconfBin, controlBin  string
	families                              string
	clientUser, socketGroup               string
}

func newHelperFlagSet(name string) (*flag.FlagSet, *helperOptions) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	opts := &helperOptions{}
	fs.StringVar(&opts.socket, "socket", envOr("YASURADNS_HELPER_SOCKET", "/run/yasuradns/helper.sock"), "unix socket path")
	fs.StringVar(&opts.tokenFile, "token-file", envOr("YASURADNS_HELPER_TOKEN", "/run/yasuradns/helper.token"), "token file path")
	fs.StringVar(&opts.stagingDir, "staging-dir", "/run/yasuradns/staging", "staging directory")
	fs.StringVar(&opts.dbPath, "db", envOr("YASURADNS_DB", "/var/lib/yasuradns/yasuradns.db"), "sqlite database path")
	fs.StringVar(&opts.unboundBin, "unbound-bin", envOr("YASURADNS_UNBOUND_BIN", "/usr/local/sbin/unbound"), "unbound binary path")
	fs.StringVar(&opts.checkconfBin, "checkconf-bin", envOr("YASURADNS_CHECKCONF_BIN", "/usr/local/sbin/unbound-checkconf"), "unbound-checkconf path")
	fs.StringVar(&opts.controlBin, "control-bin", envOr("YASURADNS_CONTROL_BIN", "/usr/local/sbin/unbound-control"), "unbound-control path")
	fs.StringVar(&opts.families, "families", "", "comma-separated routing families (v4,v6)")
	fs.StringVar(&opts.clientUser, "client-user", "", "unprivileged user allowed to call the helper (e.g. yasuradns)")
	fs.StringVar(&opts.socketGroup, "socket-group", "", "group owning the helper socket (e.g. yasuradns-helper)")
	return fs, opts
}

func runTProxyRoutesCommand(action string, args []string) error {
	fs, opts := newHelperFlagSet("yasuradns helper tproxy-routes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 && action == "" {
		action = fs.Arg(0)
	}
	if action == "" {
		action = "apply"
	}
	var families []string
	if strings.TrimSpace(opts.families) != "" {
		for _, f := range strings.Split(opts.families, ",") {
			if f = strings.TrimSpace(f); f != "" {
				families = append(families, f)
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	sqlDB, err := db.OpenAndMigrate(ctx, opts.dbPath)
	if err != nil {
		return fmt.Errorf("open helper database: %w", err)
	}
	defer sqlDB.Close()
	res, err := helper.TProxyRoutesAction(ctx, apply.LocalEnv{}, sqlDB, action, families)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(res)
	fmt.Println(string(raw))
	return nil
}

func runHelper(args []string) error {
	if len(args) > 0 && args[0] == "tproxy-routes" {
		action := ""
		rest := args[1:]
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			action = rest[0]
			rest = rest[1:]
		}
		return runTProxyRoutesCommand(action, rest)
	}
	fs, opts := newHelperFlagSet("yasuradns helper")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 && fs.Arg(0) == "tproxy-routes" {
		action := ""
		rest := fs.Args()[1:]
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			action = rest[0]
			rest = rest[1:]
		}
		return runTProxyRoutesCommand(action, rest)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	sqlDB, err := db.OpenAndMigrate(ctx, opts.dbPath)
	if err != nil {
		return fmt.Errorf("open helper database: %w", err)
	}
	defer sqlDB.Close()
	env := apply.LocalEnv{}
	paths := render.Paths{}
	checker := engine.NewChecker(env)
	checker.UnboundBin = opts.unboundBin
	checker.CheckconfBin = opts.checkconfBin
	checker.ControlBin = opts.controlBin
	ops := helper.DirectCaller{Deps: helper.Deps{
		Env: env, DB: sqlDB, Paths: paths,
		ControlBin: opts.controlBin, SystemctlBin: engine.SystemctlPath,
	}}
	svc := apply.New(env, apply.Options{
		StagingDir: opts.stagingDir,
		ControlBin: opts.controlBin,
		Engine:     checker,
		Supervisor: checker,
		Ops:        ops,
		Takeover: func(ctx context.Context, conf []byte) (bool, error) {
			return legacyimport.TakeoverAllowed(ctx, sqlDB, conf)
		},
	})
	evidence := engine.NewSystemEvidenceSource(env, sqlDB)
	evidence.SystemctlBin = engine.SystemctlPath
	updater := &engine.Updater{Runner: env, Checker: checker, SystemctlBin: engine.SystemctlPath}
	clientUID, socketGID, err := helperAccess(opts.clientUser, opts.socketGroup)
	if err != nil {
		return err
	}
	lock, err := helper.LockMutations(helperLockPath(opts.dbPath))
	if err != nil {
		return fmt.Errorf("helper lock: %w", err)
	}
	defer lock.Close()
	if err := ops.RestoreFirewall(ctx); err != nil {
		slog.Error("memuat ulang aturan firewall", "err", err)
	}
	return helper.Serve(ctx, opts.socket, opts.tokenFile, helper.Deps{
		ClientUID:    clientUID,
		SocketGID:    socketGID,
		Applier:      svc,
		Version:      config.Version,
		Logger:       slog.Default(),
		Env:          env,
		Paths:        paths,
		ControlBin:   opts.controlBin,
		SystemctlBin: engine.SystemctlPath,
		Engine:       checker,
		Evidence:     evidence,
		DB:           sqlDB,
		Updater:      updater,
		Migration: &helper.MigrationDeps{
			Scan:        legacyimport.DefaultScanOptions(),
			BackupPaths: append(backup.DefaultPaths(), opts.dbPath),
			BackupDir:   backup.DefaultDir,
			SQLite:      []string{opts.dbPath},
		},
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

// helperAccess resolves the web user and socket group named on the command
// line; an unknown name is a startup error, never a silent root-only helper.
func helperAccess(userName, groupName string) (uid, gid uint32, err error) {
	if userName != "" {
		u, err := user.Lookup(userName)
		if err != nil {
			return 0, 0, fmt.Errorf("client-user: %w", err)
		}
		n, _ := strconv.ParseUint(u.Uid, 10, 32)
		uid = uint32(n)
	}
	if groupName != "" {
		g, err := user.LookupGroup(groupName)
		if err != nil {
			return 0, 0, fmt.Errorf("socket-group: %w", err)
		}
		n, _ := strconv.ParseUint(g.Gid, 10, 32)
		gid = uint32(n)
	}
	return uid, gid, nil
}

// helperLockPath sits next to the database, which the helper and migrate share.
func helperLockPath(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "helper.lock")
}

// webListener serves TCP, or "unix:PATH" for production behind nginx. Only
// root and the proxy user's connections may vouch for the client IP.
func webListener(addr, proxyUser string, srv *http.Server) (net.Listener, error) {
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return net.Listen("tcp", addr)
	}
	trusted := map[uint32]bool{0: true}
	if u, err := user.Lookup(proxyUser); err == nil {
		n, _ := strconv.ParseUint(u.Uid, 10, 32)
		trusted[uint32(n)] = true
	} else {
		slog.Warn("proxy user tidak ditemukan; hanya root yang dipercaya", "user", proxyUser)
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Anyone may connect; the peer uid, not the file mode, decides header trust.
	if err := os.Chmod(path, 0666); err != nil {
		ln.Close()
		return nil, err
	}
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if uid, err := helper.PeerUID(c); err == nil && trusted[uid] {
			return api.TrustProxy(ctx)
		}
		return ctx
	}
	return ln, nil
}
