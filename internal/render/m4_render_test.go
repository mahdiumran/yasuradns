package render

import (
	"maps"
	"os"
	"strings"
	"testing"

	"yasuradns/internal/configstate"
)

func readGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRenderClientsGoldenAndLoopback(t *testing.T) {
	s := configstate.State{
		Settings: map[string]string{"dnssec": "yes"},
		Clients: []configstate.Client{
			{CIDR: "203.0.113.7/24"},
			{CIDR: "10.1.2.3/8"},
			{CIDR: "127.0.0.0/8"},
			{CIDR: "2001:db8::1/32"},
			{CIDR: "::1/128"},
		},
	}
	files, err := Render(s, Paths{Root: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(files["/r/etc/client_set"]); got != readGolden(t, "clients.v4.golden") {
		t.Fatalf("client_set:\n%s", got)
	}
	if got := string(files["/r/etc/client6_set"]); got != readGolden(t, "clients.v6.golden") {
		t.Fatalf("client6_set:\n%s", got)
	}
	empty4, empty6, err := RenderClients(configstate.State{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(empty4), "elements = { 127.0.0.0/8 }\n") || !strings.Contains(string(empty6), "elements = { ::1/128 }\n") {
		t.Fatalf("loopback missing: %q %q", empty4, empty6)
	}
}

func TestRenderForwardersGoldenAndValidation(t *testing.T) {
	zones := []configstate.ForwarderZone{
		{Name: "example.com.", Upstreams: []string{"8.8.8.8", "tls://1.1.1.1#cloudflare-dns.com", "8.8.4.4:53"}},
	}
	got, err := RenderForwarders(zones)
	if err != nil {
		t.Fatal(err)
	}
	golden := readGolden(t, "forwarder.conf.golden")
	if string(got) != golden {
		t.Fatalf("forwarder:\n%s\nwant:\n%s", got, golden)
	}

	bad := []configstate.ForwarderZone{
		{Name: "dup.example", Upstreams: []string{"1.1.1.1"}},
		{Name: "dup.example.", Upstreams: []string{"8.8.8.8"}},
	}
	if _, err := RenderForwarders(bad); err == nil {
		t.Fatal("expected duplicate zone error")
	}
	for _, upstream := range []string{"not-an-ip", "1.1.1.1:0", "1.1.1.1:70000", "tls://bad name", "tls://1.1.1.1#bad name", ""} {
		if _, err := RenderForwarders([]configstate.ForwarderZone{{Name: "example.com", Upstreams: []string{upstream}}}); err == nil {
			t.Fatalf("expected upstream %q to fail", upstream)
		}
	}
}

func TestRenderResolversGoldenStableSortAndValidation(t *testing.T) {
	resolvers := []configstate.ParentResolver{
		{ID: 3, Addr: "9.9.9.9", Sort: 2},
		{ID: 1, Addr: "1.1.1.1#53", Sort: 1},
		{ID: 2, Addr: "8.8.8.8", Sort: 1},
	}
	got, err := RenderResolvers(resolvers)
	if err != nil {
		t.Fatal(err)
	}
	if golden := readGolden(t, "parent.conf.golden"); string(got) != golden {
		t.Fatalf("parent:\n%s\nwant:\n%s", got, golden)
	}
	empty, err := RenderResolvers(nil)
	if err != nil || string(empty) != Header {
		t.Fatalf("empty parent: %q err=%v", empty, err)
	}
	if _, err := RenderResolvers([]configstate.ParentResolver{{Addr: "1.1.1.1"}, {Addr: "1.1.1.1#53"}}); err == nil {
		t.Fatal("expected duplicate resolver error")
	}
	if _, err := RenderResolvers([]configstate.ParentResolver{{Addr: "bad"}}); err == nil {
		t.Fatal("expected invalid resolver error")
	}
}

func TestRenderHostsGoldenDualStackAndValidation(t *testing.T) {
	hosts := []configstate.HostEntry{
		{ID: 2, IP: "2001:db8::1", Names: []string{"router.lan"}},
		{ID: 1, IP: "192.168.1.10", Names: []string{"router.lan", "gw.lan"}},
	}
	got, err := RenderHosts(hosts)
	if err != nil {
		t.Fatal(err)
	}
	if golden := readGolden(t, "hosts.conf.golden"); string(got) != golden {
		t.Fatalf("hosts:\n%s\nwant:\n%s", got, golden)
	}
	if _, err := RenderHosts([]configstate.HostEntry{{IP: "192.168.1.1", Names: []string{"bad name"}}}); err == nil {
		t.Fatal("expected invalid host name error")
	}
	if _, err := RenderHosts([]configstate.HostEntry{{IP: "192.168.1.1", Names: []string{"dup.lan"}}, {IP: "192.168.1.2", Names: []string{"dup.lan"}}}); err == nil {
		t.Fatal("expected duplicate host error")
	}
	if _, err := RenderHosts([]configstate.HostEntry{{IP: "bad", Names: []string{"ok.lan"}}}); err == nil {
		t.Fatal("expected invalid host IP error")
	}
}

func TestRenderOptionsUnboundAndSeparateSNMP(t *testing.T) {
	s := configstate.Defaults()
	s.Settings["dnssec"] = "no"
	s.Settings["safesearch"] = "yes"
	s.Settings["do_ip6"] = "no"
	s.Settings["refuse_any"] = "yes"
	s.Settings["extended_statistics"] = "no"
	s.Settings["tproxy_enabled"] = "yes"
	s.Settings["cache_msg"] = "64m"
	s.Settings["cache_rrset"] = "128m"
	s.Settings["cache_key"] = "32m"
	s.Settings["cache_neg"] = "16m"
	s.Settings["cache_infra"] = "1000"
	s.Settings["snmp_enabled"] = "yes"
	s.Settings["snmp_community"] = "secret-ro"
	files, err := Render(s, Paths{Root: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	ub := string(files["/r/etc/unbound/unbound.conf"])
	for _, want := range []string{
		"do-ip6: no",
		"deny-any: yes",
		"extended-statistics: no",
		"msg-cache-size: 64m",
		"rrset-cache-size: 128m",
		"key-cache-size: 32m",
		"neg-cache-size: 16m",
		"infra-cache-numhosts: 1000",
		"ip-transparent: yes",
		"interface-automatic: yes",
		"udp-connect: no",
		`include: "/r/etc/unbound/module-config.conf"`,
		`include: "/r/etc/unbound/forwarder.conf"`,
		`include: "/r/etc/unbound/parent.conf"`,
		`include: "/r/etc/unbound/hosts.conf"`,
		`include: "/r/etc/unbound/rpz.conf"`,
	} {
		if !strings.Contains(ub, want) {
			t.Fatalf("unbound.conf missing %q:\n%s", want, ub)
		}
	}
	if strings.Contains(ub, "secret-ro") {
		t.Fatalf("SNMP secret leaked into unbound.conf:\n%s", ub)
	}
	snmp := string(files["/r/etc/snmp/snmpd.conf"])
	if !strings.Contains(snmp, "rocommunity secret-ro 0.0.0.0/0") || !strings.Contains(snmp, "rocommunity6 secret-ro ::/0") {
		t.Fatalf("snmp config:\n%s", snmp)
	}
	quoted := s
	quoted.Settings = maps.Clone(s.Settings)
	quoted.Settings["snmp_community"] = "pa#ss@1"
	if b, err := RenderSNMP(quoted); err != nil || !strings.Contains(string(b), `rocommunity "pa#ss@1" 0.0.0.0/0`) {
		t.Fatalf("quoted community: %v %s", err, b)
	}
	if mc := string(files["/r/etc/unbound/module-config.conf"]); !strings.Contains(mc, `module-config: "respip iterator"`) {
		t.Fatalf("module config: %s", mc)
	}
}

func TestRenderSafeSearchRPZ(t *testing.T) {
	s := configstate.Defaults()
	s.Settings["safesearch"] = "yes"
	s.Settings["dnssec"] = "yes"
	files, err := Render(s, Paths{Root: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	rpz := string(files["/r/etc/unbound/rpz.conf"])
	for _, want := range []string{"rpz:", `name: "rpz.safesearch."`, `zonefile: "/r/etc/unbound/rpz.safesearch"`} {
		if !strings.Contains(rpz, want) {
			t.Fatalf("rpz.conf missing %q:\n%s", want, rpz)
		}
	}
	zone, err := SafeSearchZone(s)
	if err != nil {
		t.Fatal(err)
	}
	if golden := readGolden(t, "safesearch.rpz"); string(zone) != golden {
		t.Fatalf("safesearch zone:\n%s\nwant:\n%s", zone, golden)
	}
	s.Settings["safesearch"] = "no"
	off, err := SafeSearchRPZ(s, Paths{Root: "/r"})
	if err != nil || string(off) != Header {
		t.Fatalf("disabled rpz: %q err=%v", off, err)
	}
	zoneOff, err := SafeSearchZone(s)
	if err != nil || string(zoneOff) != ZoneHeader {
		t.Fatalf("disabled zone: %q err=%v", zoneOff, err)
	}
}

func TestRenderTProxyGoldenAndValidation(t *testing.T) {
	got, err := RenderTProxy(true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if golden := readGolden(t, "tproxy.conf.golden"); string(got) != golden {
		t.Fatalf("tproxy:\n%s\nwant:\n%s", got, golden)
	}
	disabled, err := RenderTProxy(false, nil, nil)
	if err != nil || string(disabled) != Header {
		t.Fatalf("disabled tproxy: %q err=%v", disabled, err)
	}
	subset, err := RenderTProxy(true, []string{"10.0.0.1/8", "192.168.0.0/16", "10.0.0.0/8"}, []string{"::1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(subset), "elements = { 10.0.0.0/8, 192.168.0.0/16 }") || !strings.Contains(string(subset), "elements = { ::1/128 }") {
		t.Fatalf("subset tproxy:\n%s", subset)
	}
	if _, err := RenderTProxy(true, []string{"2001:db8::/32"}, nil); err == nil {
		t.Fatal("expected family mismatch error")
	}
	if _, err := RenderTProxy(true, []string{"bad"}, nil); err == nil {
		t.Fatal("expected invalid skip prefix error")
	}
}

func TestRenderValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*configstate.State)
	}{
		{"client", func(s *configstate.State) { s.Clients = []configstate.Client{{CIDR: "bad"}} }},
		{"forwarder", func(s *configstate.State) {
			s.ForwarderZones = []configstate.ForwarderZone{{Name: "example.com", Upstreams: []string{"bad"}}}
		}},
		{"resolver", func(s *configstate.State) { s.ParentResolvers = []configstate.ParentResolver{{Addr: "bad"}} }},
		{"host", func(s *configstate.State) { s.Hosts = []configstate.HostEntry{{IP: "bad", Names: []string{"a.lan"}}} }},
		{"cache", func(s *configstate.State) { s.Settings["cache_msg"] = "-1m" }},
		{"bool", func(s *configstate.State) { s.Settings["dnssec"] = "maybe" }},
		{"snmp-empty", func(s *configstate.State) { s.Settings["snmp_enabled"] = "yes"; s.Settings["snmp_community"] = "" }},
		{"snmp-community", func(s *configstate.State) {
			s.Settings["snmp_enabled"] = "yes"
			s.Settings["snmp_community"] = "bad value"
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := configstate.Defaults()
			c.mut(&s)
			if _, err := Render(s, Paths{}); err == nil {
				t.Fatal("expected render validation error")
			}
		})
	}
}

func TestRenderM4CompatibilityPathsAndDeterminism(t *testing.T) {
	s := configstate.Defaults()
	s.Clients = []configstate.Client{{CIDR: "203.0.113.0/24"}, {CIDR: "10.0.0.0/8"}}
	s.ForwarderZones = []configstate.ForwarderZone{{Name: "example.com", Upstreams: []string{"1.1.1.1"}}}
	s.ParentResolvers = []configstate.ParentResolver{{ID: 2, Addr: "8.8.8.8", Sort: 2}, {ID: 1, Addr: "1.1.1.1", Sort: 1}}
	s.Hosts = []configstate.HostEntry{{IP: "192.168.1.10", Names: []string{"router.lan"}}}
	s.Settings["safesearch"] = "yes"
	s.Settings["tproxy_enabled"] = "yes"
	a, err := Render(s, Paths{Root: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/r/etc/client_set", "/r/etc/client6_set",
		"/r/etc/unbound/unbound.conf", "/r/etc/unbound/module-config.conf",
		"/r/etc/unbound/forwarder.conf", "/r/etc/unbound/parent.conf",
		"/r/etc/unbound/hosts.conf", "/r/etc/unbound/rpz.conf",
		"/r/etc/unbound/rpz.safesearch", "/r/etc/unbound/yasuradns-lamanlabuh.conf",
		"/r/etc/tproxy.conf", "/r/etc/snmp/snmpd.conf",
	} {
		if _, ok := a[path]; !ok {
			t.Fatalf("missing rendered file %s", path)
		}
	}
	b, err := Render(s, Paths{Root: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("file count changed: %d vs %d", len(a), len(b))
	}
	for path := range a {
		if string(a[path]) != string(b[path]) {
			t.Fatalf("nondeterministic render for %s", path)
		}
	}
}

func TestClassifyM4Activation(t *testing.T) {
	base := configstate.Defaults()
	base.Settings["draft_revision"] = "1"
	base.Settings["applied_revision"] = "1"
	entity := configstate.Defaults()
	entity.Settings["draft_revision"] = "2"
	entity.Clients = []configstate.Client{{CIDR: "203.0.113.0/24"}}
	entity.ForwarderZones = []configstate.ForwarderZone{{Name: "example.com", Upstreams: []string{"1.1.1.1"}}}
	entity.ParentResolvers = []configstate.ParentResolver{{Addr: "1.1.1.1"}}
	entity.Hosts = []configstate.HostEntry{{IP: "192.168.1.10", Names: []string{"router.lan"}}}
	act, err := Classify(base, entity)
	if err != nil || act.Kind != "reload" {
		t.Fatalf("entity change activation=%+v err=%v", act, err)
	}
	for _, key := range []string{"safesearch", "tproxy_enabled", "cache_msg", "bloomfilter_size", "extended_statistics", "listener", "query_streaming_enabled"} {
		next := configstate.Defaults()
		switch key {
		case "safesearch", "tproxy_enabled":
			next.Settings[key] = "yes"
		case "cache_msg":
			next.Settings[key] = "128m"
		case "bloomfilter_size":
			next.Settings[key] = "512m"
		case "extended_statistics":
			next.Settings[key] = "no"
		case "query_streaming_enabled":
			next.Settings[key] = "yes"
		case "listener":
			next.Settings[key] = "0.0.0.0"
		}
		act, err := Classify(base, next)
		if err != nil {
			t.Fatal(err)
		}
		if act.Kind != "restart" {
			t.Fatalf("%s change should restart: %+v", key, act)
		}
		found := false
		for _, reason := range act.Reasons {
			if reason == key {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s not in restart reasons: %+v", key, act)
		}
	}
	none := configstate.Defaults()
	none.Settings["draft_revision"] = "9"
	none.Settings["applied_revision"] = "8"
	act, err = Classify(configstate.Defaults(), none)
	if err != nil || act.Kind != "none" {
		t.Fatalf("revision-only activation=%+v err=%v", act, err)
	}
}

func TestRenderUnboundLegacyBaselineAndTrustAnchor(t *testing.T) {
	files, err := Render(configstate.State{}, Paths{Root: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	ub := string(files["/r/etc/unbound/unbound.conf"])
	for _, want := range []string{"port: 53", "interface-automatic: yes", "access-control: 0.0.0.0/0 allow_setrd", "access-control: ::/0 allow_setrd", `auto-trust-anchor-file: "/var/lib/unbound/root.key"`} {
		if !strings.Contains(ub, want) {
			t.Fatalf("unbound.conf missing %q:\n%s", want, ub)
		}
	}
	if strings.Contains(ub, "cookie-secret") || strings.Contains(ub, "ip-transparent") {
		t.Fatalf("unexpected secret or tproxy-only directive:\n%s", ub)
	}
	off, err := Render(configstate.State{Settings: map[string]string{"dnssec": "no"}}, Paths{Root: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(off["/r/etc/unbound/unbound.conf"]), "auto-trust-anchor-file") {
		t.Fatal("trust anchor rendered with DNSSEC disabled")
	}
}
