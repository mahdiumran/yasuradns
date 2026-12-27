package config

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// Version is overridden by release builds (-ldflags).
var Version = "2.0.0"

type Config struct {
	Listen       string
	DBPath       string
	Root         string
	HelperSocket string
	Dev          bool
	Version      string
}

func Parse(args []string, getenv func(string) string) (Config, error) {
	cfg := Config{
		Listen:       envOr(getenv, "YASURADNS_LISTEN", "127.0.0.1:8090"),
		DBPath:       envOr(getenv, "YASURADNS_DB", "/var/lib/yasuradns/yasuradns.db"),
		Root:         getenv("YASURADNS_ROOT"),
		HelperSocket: envOr(getenv, "YASURADNS_HELPER_SOCKET", "/run/yasuradns/helper.sock"),
		Version:      Version,
	}
	fs := flag.NewFlagSet("yasuradns", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.Listen, "listen", cfg.Listen, "listen address")
	fs.StringVar(&cfg.DBPath, "db", cfg.DBPath, "sqlite database path")
	fs.StringVar(&cfg.Root, "root", cfg.Root, "filesystem root (dev)")
	fs.StringVar(&cfg.HelperSocket, "helper-socket", cfg.HelperSocket, "helper unix socket")
	fs.BoolVar(&cfg.Dev, "dev", false, "development mode")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unknown argument: %s", fs.Arg(0))
	}
	if cfg.Dev {
		if cfg.Root == "" {
			return Config{}, fmt.Errorf("--dev requires --root")
		}
		if !filepath.IsAbs(cfg.Root) {
			return Config{}, fmt.Errorf("--root must be an absolute path")
		}
	}
	if strings.TrimSpace(cfg.Listen) == "" {
		return Config{}, fmt.Errorf("listen address required")
	}
	return cfg, nil
}

func envOr(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}
