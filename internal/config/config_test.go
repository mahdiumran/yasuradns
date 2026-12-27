package config

import "testing"

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8090" || cfg.DBPath != "/var/lib/yasuradns/yasuradns.db" {
		t.Fatalf("%+v", cfg)
	}
	if cfg.HelperSocket != "/run/yasuradns/helper.sock" || cfg.Dev {
		t.Fatalf("%+v", cfg)
	}
}

func TestParseDevRequiresRoot(t *testing.T) {
	if _, err := Parse([]string{"--dev"}, func(string) string { return "" }); err == nil {
		t.Fatal("expected error: --dev requires --root")
	}
	if _, err := Parse([]string{"--dev", "--root", "relative"}, func(string) string { return "" }); err == nil {
		t.Fatal("expected error for relative root")
	}
}

func TestParseFlagsOverrideEnv(t *testing.T) {
	env := func(k string) string {
		if k == "YASURADNS_LISTEN" {
			return "127.0.0.1:9999"
		}
		return ""
	}
	cfg, err := Parse([]string{"--listen", "127.0.0.1:8091"}, env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8091" {
		t.Fatalf("%+v", cfg)
	}
}

func TestParseRejectsUnknownArg(t *testing.T) {
	if _, err := Parse([]string{"--wat"}, func(string) string { return "" }); err == nil {
		t.Fatal("expected error")
	}
}
