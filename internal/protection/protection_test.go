package protection

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/cdb"
	"yasuradns/internal/configstate"
	"yasuradns/internal/db"
)

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		in, want string
		err      bool
	}{
		{" Example.COM. ", "example.com", false},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", false},
		{"sub_domain.example.com", "sub_domain.example.com", false},
		{"bad..example", "", true},
		{"-bad.example", "", true},
		{"bad-.example", "", true},
		{"", "", true},
		{"*.example.com", "", true},
		{"http://example.com", "", true},
		{strings.Repeat("a", 64) + ".com", "", true},
	}
	for _, c := range cases {
		got, err := NormalizeDomain(c.in)
		if (err != nil) != c.err {
			t.Fatalf("%q err=%v wantErr=%v", c.in, err, c.err)
		}
		if !c.err && got != c.want {
			t.Fatalf("%q = %q want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeURLOrDomain(t *testing.T) {
	kind, val, host, err := NormalizeURLOrDomain("HTTPS://Example.COM:8443/Path?x=1")
	if err != nil {
		t.Fatal(err)
	}
	if kind != "url" || host != "example.com" || !strings.HasPrefix(val, "https://example.com:8443/") {
		t.Fatalf("kind=%q val=%q host=%q", kind, val, host)
	}
	kind, val, host, err = NormalizeURLOrDomain("Contoh.AC.ID.")
	if err != nil || kind != "domain" || val != "contoh.ac.id" || host != "contoh.ac.id" {
		t.Fatalf("kind=%q val=%q host=%q err=%v", kind, val, host, err)
	}
	for _, bad := range []string{"ftp://example.com", "https://user:pass@example.com", "example.com/path", "https://bad..host", ""} {
		if _, _, _, err := NormalizeURLOrDomain(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestRenderWhitelistDeterministicAndSorted(t *testing.T) {
	entries := []WhitelistEntry{{Domain: "B.example."}, {Domain: "a.example"}, {Domain: "b.example"}, {Domain: "c.example"}}
	out, err := RenderWhitelist(entries)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.HasPrefix(s, Header) {
		t.Fatal("missing header")
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	var zones []string
	for _, l := range lines {
		if strings.HasPrefix(l, "local-zone:") {
			zones = append(zones, l)
		}
	}
	want := []string{
		`local-zone: "a.example." whitelist`,
		`local-zone: "b.example." whitelist`,
		`local-zone: "c.example." whitelist`,
	}
	if strings.Join(zones, "\n") != strings.Join(want, "\n") {
		t.Fatalf("zones=%v", zones)
	}
	if _, err := RenderWhitelist([]WhitelistEntry{{Domain: "http://x"}}); err == nil {
		t.Fatal("expected invalid whitelist domain error")
	}
}

func TestPrecedenceOrderAndConflict(t *testing.T) {
	wl := []WhitelistEntry{{Domain: "example.com"}}
	bl := []BlacklistEntry{{Kind: "domain", Value: "sub.example.com"}, {Kind: "url", Value: "https://blocked.test/x"}}
	// CDB containing example.com and other.test
	raw := make([]byte, 2048)
	var buf bytes.Buffer
	buf.Write(raw)
	_ = buf
	// build via writer
	var b2 bytes.Buffer
	w := cdb.NewWriter(&b2)
	key, _ := cdb.WireKey("example.com")
	_ = w.Add(key, nil)
	key2, _ := cdb.WireKey("deep.other.test")
	_ = w.Add(key2, nil)
	_ = w.Close()
	p := filepath.Join(t.TempDir(), "x.cdb")
	_ = os.WriteFile(p, b2.Bytes(), 0644)
	r, err := cdb.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	// whitelist wins over local blacklist and CDB
	v := Precedence("www.example.com", wl, bl, r)
	if v.Verdict != "whitelisted" || !v.Whitelist {
		t.Fatalf("%+v", v)
	}
	// local blacklist wins over CDB
	v = Precedence("x.sub.example.com", wl[0:0], bl, r)
	if v.Verdict != "blacklisted_local" {
		t.Fatalf("%+v", v)
	}
	// URL entry reduced to host and matches subdomain
	v = Precedence("a.blocked.test", wl[0:0], bl, r)
	if v.Verdict != "blacklisted_local" || v.Match != "https://blocked.test/x" {
		t.Fatalf("%+v", v)
	}
	// CDB parent walk
	v = Precedence("x.deep.other.test", nil, nil, r)
	if v.Verdict != "blacklisted_cdb" || v.CDBHit != "deep.other.test" {
		t.Fatalf("%+v", v)
	}
	v = Precedence("unknown.test", nil, nil, r)
	if v.Verdict != "allowed" || len(v.Chain) == 0 {
		t.Fatalf("%+v", v)
	}
	v = Precedence("bad..domain", nil, nil, r)
	if v.Verdict != "allowed" {
		t.Fatalf("%+v", v)
	}
}

func TestConflictAndHostForEntry(t *testing.T) {
	bl := []BlacklistEntry{{Kind: "domain", Value: "example.com"}, {Kind: "url", Value: "https://example.org/p"}}
	if val, ok := ConflictsWithBlacklist("w.example.com", bl); !ok || val != "example.com" {
		t.Fatalf("val=%q ok=%v", val, ok)
	}
	if _, ok := ConflictsWithBlacklist("example.net", bl); ok {
		t.Fatal("unexpected conflict")
	}
	if HostForEntry(bl[1]) != "example.org" {
		t.Fatalf("host=%q", HostForEntry(bl[1]))
	}
}

func TestStateLoadRestoreRoundTrip(t *testing.T) {
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	ctx := context.Background()
	st := State{
		Whitelist: []WhitelistEntry{{Domain: "b.example", Note: "n2"}, {Domain: "a.example", Note: "n1"}},
		Blacklist: []BlacklistEntry{{Kind: "domain", Value: "bad.example"}, {Kind: "url", Value: "https://bad.test/x"}},
		Sources:   []BlocklistSource{{URL: "https://raw.example/list.txt", Enabled: true, Sort: 1}},
	}
	if err := RestoreState(ctx, sqlDB, st); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Whitelist) != 2 || got.Whitelist[0].Domain != "a.example" || len(got.Blacklist) != 2 || got.Blacklist[0].Value != "bad.example" {
		t.Fatalf("got=%+v", got)
	}
	if len(got.Sources) != 1 || got.Sources[0].URL != "https://raw.example/list.txt" {
		t.Fatalf("sources=%+v", got.Sources)
	}
	// configstate snapshot/restore also carries protection entities
	full, err := configstate.Snapshot(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Whitelist) != 2 || len(full.Blacklist) != 2 || len(full.BlocklistSources) != 1 {
		t.Fatalf("full state missing protection: %+v", full)
	}
	if err := configstate.Restore(ctx, sqlDB, full); err != nil {
		t.Fatal(err)
	}
	// timestamps defaulted
	now := time.Now().UTC()
	_ = now
}
