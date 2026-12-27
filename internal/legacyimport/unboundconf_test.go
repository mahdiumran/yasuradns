package legacyimport

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"yasuradns/internal/configstate"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

var update = flag.Bool("update", false, "rewrite golden files")

var (
	patched = engine.Support{Bloomfilter: true}
	bigMem  = MemoryInfo{TotalBytes: 8 << 30}
)

func seed(t *testing.T, path string, s engine.Support, m MemoryInfo) SeedResult {
	t.Helper()
	r, err := SeedFromLiveConfig(context.Background(), path, s, m)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil || string(want) != got {
		t.Errorf("%s differs (%v):\n%s", name, err, got)
	}
}

func TestSeedProduction(t *testing.T) {
	r := seed(t, "testdata/unbound/production.conf", patched, bigMem)
	for k, v := range map[string]string{
		"cache_msg": "256m", "cache_rrset": "640m", "cache_key": "256m", "cache_neg": "120m", "cache_infra": "400000",
		"bloomfilter_size": "256m", "bloomfilter_interval": "86400", "bloomfilter_threshold": "200", "bloomfilter_ratelimit": "1000",
		"do_ip6": "yes", "refuse_any": "yes", "dnssec": "yes", "safesearch": "yes", "local_root_zones": "yes",
	} {
		if r.Settings[k] != v {
			t.Errorf("%s=%q want %q", k, r.Settings[k], v)
		}
	}
	for _, want := range []string{"cookie-secret: " + cookieFake, "ip-transparent: yes", "outgoing-port-avoid: 7587", "outgoing-port-avoid: 40443"} {
		if !strings.Contains(r.CustomSnippet, want) {
			t.Errorf("snippet misses %q", want)
		}
	}
	for _, modeled := range []string{"msg-cache-size", "bloomfilter-", "filter-database", "access-control", "num-threads",
		"include:", "forward-zone", "do-ip6", "deny-any", "module-config", "blacklist.", "low-rtt-pct", "rpz:", "logfile", "auth-zone"} {
		if strings.Contains(r.CustomSnippet, modeled) {
			t.Errorf("snippet still has %q", modeled)
		}
	}
	stripped := strings.Join(r.StrippedModeled, "\n")
	warn := strings.Join(r.Warnings, "\n")
	if !strings.Contains(stripped, "msg-cache-size: 256m") || !strings.Contains(warn, "username") || strings.Contains(warn, "ip-transparent") ||
		!strings.Contains(warn, "query streaming") {
		t.Errorf("stripped:\n%s\nwarnings:\n%s", stripped, warn)
	}
	if strings.Contains(stripped+warn, cookieFake) {
		t.Error("report leaks cookie-secret")
	}
	if !strings.Contains(warn, "private-address") {
		t.Error("added private-address not reported")
	}
	golden(t, "production.snippet", r.CustomSnippet)
}

func TestSeedLegacyPreservesVerbatim(t *testing.T) {
	r := seed(t, "testdata/unbound/legacy.conf", patched, bigMem)
	for _, want := range []string{"    cookie-secret: " + cookieFake + "\n", "    control-use-cert: no\n"} {
		if !strings.Contains(r.CustomSnippet, want) {
			t.Errorf("snippet misses %q:\n%s", want, r.CustomSnippet)
		}
	}
	if strings.Contains(r.CustomSnippet, "auth-zone") || r.Settings["cache_msg"] != "64m" || r.Settings["extended_statistics"] != "yes" {
		t.Errorf("%v\n%s", r.Settings, r.CustomSnippet)
	}
	golden(t, "legacy.snippet", r.CustomSnippet)
}

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSeedParsing(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "local.d/a.conf", "server:\n  local-data: \"keep.lan. IN A 192.0.2.1\" # catatan\n  verbosity: 2 msg-cache-size: 8m\n")
	p := write(t, dir, "unbound.conf", `server:
  include: "/etc/unbound/local.d/*.conf"
  include: /opt/elsewhere.conf
  local-zone: "local" refuse
  local-zone: "rnd.example." bloomfilter
  access-control: 0.0.0.0/0 refuse
  access-control: 10.9.0.0/16 refuse_non_local
  msg-cache-size: lots
`)
	r := seed(t, p, patched, bigMem)
	for _, want := range []string{`local-data: "keep.lan. IN A 192.0.2.1" # catatan`, "include: /opt/elsewhere.conf", "access-control: 10.9.0.0/16 refuse_non_local"} {
		if !strings.Contains(r.CustomSnippet, want) {
			t.Errorf("snippet misses %q:\n%s", want, r.CustomSnippet)
		}
	}
	for _, bad := range []string{"verbosity", "msg-cache-size", "rnd.example", "0.0.0.0/0", `"local"`} {
		if strings.Contains(r.CustomSnippet, bad) {
			t.Errorf("snippet has %q", bad)
		}
	}
	w := strings.Join(r.Warnings, "\n")
	for _, want := range []string{"0.0.0.0/0", "/opt/elsewhere.conf", "lots", "local-zone"} {
		if !strings.Contains(w, want) {
			t.Errorf("warnings miss %q:\n%s", want, w)
		}
	}
	if len(r.BloomfilterZones) != 1 || r.BloomfilterZones[0].Zone != "rnd.example" || r.Settings["cache_msg"] != "8m" && r.Settings["cache_msg"] != "" {
		t.Errorf("%+v %v", r.BloomfilterZones, r.Settings)
	}
	// include loops are bounded
	loop := write(t, dir, "loop.conf", "include: /etc/unbound/loop.conf\n")
	if w := seed(t, loop, patched, bigMem).Warnings; len(w) == 0 {
		t.Error("no warning for include loop")
	}
}

func TestSeedBloomfilterUnsupported(t *testing.T) {
	r := seed(t, "testdata/unbound/production.conf", engine.Support{}, bigMem)
	for k := range r.Settings {
		if strings.HasPrefix(k, "bloomfilter") {
			t.Errorf("%s imported", k)
		}
	}
	if r.BloomfilterSupported || strings.Contains(r.CustomSnippet, "bloomfilter") || !strings.Contains(strings.Join(r.Warnings, "\n"), "bloomfilter") {
		t.Errorf("%v", r.Warnings)
	}
}

func TestSeedFreshInstall(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "unbound.conf")
	r := seed(t, missing, patched, bigMem)
	if r.Settings["cache_rrset"] != "640m" || r.Settings["bloomfilter_size"] != "256m" || r.Settings["local_root_zones"] != "yes" || !r.Fresh {
		t.Errorf("%+v", r)
	}
	if !regexp.MustCompile(`cookie-secret: [0-9a-f]{32}\n`).MatchString(r.CustomSnippet) {
		t.Errorf("snippet:\n%s", r.CustomSnippet)
	}
	golden(t, "fresh.snippet", regexp.MustCompile(`[0-9a-f]{32}`).ReplaceAllString(r.CustomSnippet, "SECRET"))
	if u := seed(t, missing, engine.Support{}, bigMem); u.Settings["bloomfilter_size"] != "" || len(u.Warnings) == 0 {
		t.Errorf("%+v", u)
	}
}

func TestSeedMemory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "unbound.conf")
	// cache 1272m + 2*256m = 1784m
	if w := seed(t, missing, patched, MemoryInfo{TotalBytes: 8 << 30}).Warnings; strings.Contains(strings.Join(w, ""), "memori") {
		t.Errorf("unexpected: %v", w)
	}
	if w := seed(t, missing, patched, MemoryInfo{TotalBytes: 2560 << 20}).Warnings; !strings.Contains(strings.Join(w, ""), "memori") {
		t.Errorf("no warning: %v", w)
	}
	low := MemoryInfo{TotalBytes: 1 << 30}
	if _, err := SeedFromLiveConfig(context.Background(), missing, patched, low); err == nil {
		t.Error("fresh install must fail")
	}
	low.Force = true
	seed(t, missing, patched, low)
	// A running box is only warned.
	seed(t, "testdata/unbound/production.conf", patched, MemoryInfo{TotalBytes: 1 << 30})
}

func TestReconcileDropsPanelDuplicates(t *testing.T) {
	p := write(t, t.TempDir(), "unbound.conf", `server:
  local-data: "gw.lan. IN A 192.0.2.9"
  local-data: "other.lan. IN A 192.0.2.8"
  local-zone: "ok.example" static
forward-zone:
  name: "example.net"
  forward-addr: 192.0.2.99
forward-zone:
  name: "."
  forward-addr: 192.0.2.99
forward-zone:
  name: "keep.example"
  forward-addr: 192.0.2.99
`)
	r := seed(t, p, patched, bigMem)
	r.Reconcile(MappedState{
		Whitelist:       []configstate.WhitelistEntry{{Domain: "ok.example"}},
		ForwarderZones:  []configstate.ForwarderZone{{Name: "example.net", Upstreams: []string{"192.0.2.1"}}},
		ParentResolvers: []configstate.ParentResolver{{Addr: "192.0.2.53"}},
		Hosts:           []configstate.HostEntry{{IP: "192.0.2.10", Names: []string{"gw.lan"}}},
	})
	for _, gone := range []string{"gw.lan", "ok.example", "example.net", `"."`} {
		if strings.Contains(r.CustomSnippet, gone) {
			t.Errorf("still has %q:\n%s", gone, r.CustomSnippet)
		}
	}
	if !strings.Contains(r.CustomSnippet, "other.lan") || !strings.Contains(r.CustomSnippet, "keep.example") {
		t.Errorf("lost content:\n%s", r.CustomSnippet)
	}
}

// End to end: scan + map + seed, rendered by the real renderer, accepted by
// the installed unbound-checkconf with no duplicate complaints.
func TestSeededConfigPassesCheckconf(t *testing.T) {
	const checkconf = "/usr/local/sbin/unbound-checkconf"
	for _, need := range []string{checkconf, "/var/lib/unbound/root.key"} {
		if _, err := os.Stat(need); err != nil {
			t.Skipf("%s not available", need)
		}
	}
	for _, conf := range []string{"production.conf", "legacy.conf"} {
		o := fixture(t)
		o.UnboundConf = filepath.Join(filepath.Dir(o.UnboundConf), conf)
		m, err := Map(scan(t, o), MapOptions{})
		if err != nil {
			t.Fatal(err)
		}
		sd := seed(t, o.UnboundConf, patched, bigMem)
		sd.Reconcile(m)
		st := configstate.Defaults()
		for _, set := range []NewSettings{sd.Settings, m.Settings} {
			for k, v := range set {
				st.Settings[k] = v
			}
		}
		st.Settings["panel_custom_conf"] = sd.CustomSnippet
		st.Whitelist, st.Clients, st.Lamanlabuh, st.Hosts = m.Whitelist, m.Clients, m.Lamanlabuh, m.Hosts
		st.ForwarderZones, st.ParentResolvers = m.ForwarderZones, m.ParentResolvers
		root := t.TempDir()
		files, err := render.Render(st, render.Paths{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		for path, data := range files {
			// The installed binary may lack the bloomfilter patch.
			data = regexp.MustCompile(`(?m)^\s*bloomfilter-.*\n`).ReplaceAll(data, nil)
			rel, _ := filepath.Rel(root, path)
			write(t, root, rel, string(data))
		}
		out, err := exec.Command(checkconf, render.Paths{Root: root}.UnboundConf()).CombinedOutput()
		if err != nil || strings.Contains(string(out), "duplicate") {
			t.Fatalf("%s: %v\n%s", conf, err, out)
		}
	}
}
