package render

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"yasuradns/internal/configstate"
)

func smartState(kv ...string) configstate.State {
	s := configstate.Defaults()
	s.Settings["smartdns_enabled"] = "yes"
	s.Settings["smartdns_domains"] = "TikTok.com, tiktokcdn.com\ntiktok.com"
	for i := 0; i < len(kv); i += 2 {
		s.Settings[kv[i]] = kv[i+1]
	}
	return s
}

func TestSmartDNSOffLeavesUnboundUntouched(t *testing.T) {
	s := configstate.Defaults()
	s.Settings["smartdns_servers"] = "garbage" // not validated while off
	files, err := Render(s, Paths{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(files[Paths{}.SmartDNSConf()]); got != Header {
		t.Errorf("conf: %q", got)
	}
	conf := string(files[Paths{}.UnboundConf()])
	if !strings.Contains(conf, "do-not-query-address: 127.0.0.0/8\n") || !strings.Contains(conf, "do-not-query-localhost: yes\n") || strings.Contains(conf, "domain-insecure") {
		t.Errorf("unbound.conf changed:\n%s", conf)
	}
}

func TestSmartDNSDomainsMode(t *testing.T) {
	s := smartState("smartdns_servers", "1.1.1.1:53\n8.8.8.8 tls://9.9.9.9 https://dns.google [2001:db8::1]:5353",
		"smartdns_max_ips", "2", "smartdns_ecs", "203.0.113.9/24")
	files, err := Render(s, Paths{})
	if err != nil {
		t.Fatal(err)
	}
	want := Header + `bind 127.0.0.1:6053
bind-tcp 127.0.0.1:6053
cache-file /var/cache/yasuradns-smartdns/smartdns.cache
log-level warn
log-file /dev/null
log-console yes
server 1.1.1.1:53
server 8.8.8.8:53
server tls://9.9.9.9
server https://dns.google/dns-query
server [2001:db8::1]:5353
speed-check-mode ping,tcp:80,tcp:443
response-mode first-ping
dualstack-ip-selection no
prefetch-domain no
serve-expired yes
cache-persist no
cache-size 32768
max-reply-ip-num 2
edns-client-subnet 203.0.113.0/24
`
	if got := string(files[Paths{}.SmartDNSConf()]); got != want {
		t.Errorf("smartdns.conf:\n%s", got)
	}
	conf := string(files[Paths{}.UnboundConf()])
	for _, x := range []string{"domain-insecure: \"tiktok.com.\"\n", "domain-insecure: \"tiktokcdn.com.\"\n", "do-not-query-localhost: no\n", "auto-trust-anchor-file"} {
		if !strings.Contains(conf, x) {
			t.Errorf("unbound.conf lacks %q", x)
		}
	}
	if strings.Contains(conf, "127.0.0.0/8") {
		t.Error("loopback still blocked")
	}
	fwd := string(files[Paths{}.ForwarderConf()])
	if strings.Count(fwd, "forward-first: yes") != 2 || !strings.Contains(fwd, "name: \"tiktok.com.\"\n    forward-first: yes\n    forward-tcp-upstream: yes\n    forward-addr: \"127.0.0.1@6053\"\n") {
		t.Errorf("forwarder.conf:\n%s", fwd)
	}
	if !strings.Contains(string(files[Paths{}.ModuleConfigConf()]), "validator") {
		t.Error("domains mode must keep DNSSEC for other names")
	}
}

func TestSmartDNSAllModeTurnsValidationOff(t *testing.T) {
	files, err := Render(smartState("smartdns_mode", "all", "smartdns_domains", ""), Paths{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(files[Paths{}.ModuleConfigConf()]), "validator") || strings.Contains(string(files[Paths{}.UnboundConf()]), "auto-trust-anchor-file") {
		t.Error("DNSSEC validation must be off")
	}
	if !strings.Contains(string(files[Paths{}.ForwarderConf()]), "name: \".\"\n") {
		t.Error("root forward-zone missing")
	}
}

func TestSmartDNSRejects(t *testing.T) {
	for name, kv := range map[string][]string{
		"no domain":       {"smartdns_domains", " \n"},
		"bad domain":      {"smartdns_domains", "a b\"c.com"},
		"bad mode":        {"smartdns_mode", "x"},
		"no server":       {"smartdns_servers", ""},
		"loopback":        {"smartdns_servers", "127.0.0.1:53"},
		"hostname plain":  {"smartdns_servers", "dns.google"},
		"hostname only":   {"smartdns_servers", "https://dns.google/dns-query"},
		"unknown scheme":  {"smartdns_servers", "ftp://1.1.1.1"},
		"query string":    {"smartdns_servers", "https://1.1.1.1/dns-query?x=1"},
		"path on tls":     {"smartdns_servers", "tls://1.1.1.1/x"},
		"speed injection": {"smartdns_speed_check", "ping\nserver 6.6.6.6"},
		"speed port":      {"smartdns_speed_check", "tcp:70000"},
		"response mode":   {"smartdns_response_mode", "x"},
		"cache size":      {"smartdns_cache_size", "-2"},
		"max ips":         {"smartdns_max_ips", "0"},
		"ecs":             {"smartdns_ecs", "203.0.113.1"},
	} {
		if _, err := Render(smartState(kv...), Paths{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	s := smartState()
	s.ForwarderZones = []configstate.ForwarderZone{{Name: "tiktok.com", Upstreams: []string{"1.1.1.1"}}}
	if _, err := Render(s, Paths{}); err == nil {
		t.Error("domain in both Forwarder and SmartDNS accepted")
	}
	s = smartState("smartdns_mode", "all")
	s.ParentResolvers = []configstate.ParentResolver{{Addr: "1.1.1.1"}}
	if _, err := Render(s, Paths{}); err == nil {
		t.Error("all mode with parent resolvers accepted")
	}
}

func TestSmartDNSActivation(t *testing.T) {
	off, on := configstate.Defaults(), smartState()
	if a, _ := Classify(off, on); a.Kind != "restart" {
		t.Errorf("enable: %s", a.Kind)
	}
	tuned := smartState()
	maps.Copy(tuned.Settings, map[string]string{"smartdns_response_mode": "fastest-ip"})
	if a, _ := Classify(on, tuned); a.Kind != "reload" {
		t.Errorf("tune: %s", a.Kind)
	}
}

func TestSmartDNSPastedServerLines(t *testing.T) {
	got, err := SmartDNSServers("server 1.1.1.1\n#server 8.8.8.8\nserver 2001:db8::53\nserver-tls 9.9.9.9 -host-name dns.quad9.net\n" +
		"server-tls 149.112.112.112 --host-name dns.quad9.net\ntls://1.0.0.1:853#one.one.one.one, 8.8.4.4:53\n")
	want := "1.1.1.1:53 [2001:db8::53]:53 tls://9.9.9.9#dns.quad9.net tls://149.112.112.112#dns.quad9.net tls://1.0.0.1:853#one.one.one.one 8.8.4.4:53"
	if err != nil || strings.Join(got, " ") != want {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"server", "server 1.1.1.1 -group x", "server-name x", "tls://1.1.1.1#a b\"c", "tcp://1.1.1.1#x.com"} {
		if got, err := SmartDNSServers(bad); err == nil {
			t.Errorf("%q accepted: %v", bad, got)
		}
	}
}

func rawState(config string) configstate.State {
	return smartState("smartdns_editor", "raw", "smartdns_config", config, "smartdns_servers", "unused")
}

func TestSmartDNSRawConfig(t *testing.T) {
	files, err := Render(rawState("# secret comment\r\nbind [::]:53\nbind-cert-key-pass hunter2\nlog-level info\naudit-enable yes\nsmartdns-ui.password x\n"+
		"server 1.1.1.1\nserver-tls  9.9.9.9 -host-name dns.quad9.net -group a\nserver-h3 h3://1.1.1.1/dns-query\n"+
		"domain-rules /example.com/ -force-aaaa-soa -no-ip-alias\ndomain-set -name a -file /etc/smartdns/a.txt\nconf-file /etc/smartdns/cdn.conf\ncache-persist yes\n"), Paths{})
	if err != nil {
		t.Fatal(err)
	}
	want := Header + `bind 127.0.0.1:6053
bind-tcp 127.0.0.1:6053
cache-file /var/cache/yasuradns-smartdns/smartdns.cache
log-level warn
log-file /dev/null
log-console yes
server 1.1.1.1
server-tls 9.9.9.9 -host-name dns.quad9.net -group a
server-h3 h3://1.1.1.1/dns-query
domain-rules /example.com/ -force-aaaa-soa -no-ip-alias
domain-set -name a -file /etc/smartdns/a.txt
conf-file /etc/smartdns/cdn.conf
cache-persist yes
`
	if got := string(files[Paths{}.SmartDNSConf()]); got != want {
		t.Errorf("config:\n%s", got)
	}
	for _, bad := range []string{"", "cache-size 1", "no-such-option 1", "server 127.0.0.1", "server-tls [::1]:853", "server",
		"conf-file /tmp/x", "conf-file", "domain-set -name a -file /etc/shadow", "domain-set -name a -file /etc/smartdns/../shadow",
		"ip-set -name a -file", "ip-set -file=/etc/shadow /etc/smartdns/a", "cname /a.com/b.com \\", "cname /a.com/b\x01.com"} {
		if bad != "" && bad != "cache-size 1" {
			bad = "server 1.1.1.1\n" + bad
		}
		if _, err := Render(rawState(bad), Paths{}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The form must produce what the editor accepts: switching copies one to the other.
func TestSmartDNSFormIsValidRawConfig(t *testing.T) {
	s := smartState("smartdns_servers", "1.1.1.1 tls://9.9.9.9#dns.quad9.net https://dns.google quic://94.140.14.14", "smartdns_cache_size", "-1",
		"smartdns_block_https", "yes", "smartdns_ttl_min", "60", "smartdns_ttl_max", "600", "smartdns_ttl_reply_max", "60", "smartdns_expired_ttl", "1",
		"smartdns_expired_reply_ttl", "30", "smartdns_max_ips", "5", "smartdns_ecs", "203.0.113.0/24", "smartdns_cache_persist", "yes",
		"smartdns_alias_from", "198.51.100.0/24", "smartdns_alias_to", "203.0.113.5")
	form, err := SmartDNSFormConfig(s.Settings)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := smartDNSRawConfig(form); err != nil || raw != form {
		t.Fatalf("%v\n%s\n%s", err, form, raw)
	}
	got, err := SmartDNSConfigServers(form + "server-h3 h3://1.1.1.1/dns-query\n")
	if want := "1.1.1.1:53 tls://9.9.9.9#dns.quad9.net https://dns.google/dns-query quic://94.140.14.14 h3://1.1.1.1/dns-query"; err != nil || strings.Join(got, " ") != want {
		t.Fatalf("%v %v", got, err)
	}
}

func TestSmartDNSDirectiveExamplesAreAccepted(t *testing.T) {
	for _, d := range SmartDNSDirectives {
		if !strings.HasPrefix(d.Syntax, d.Name) || smartDNSIgnored(d.Name) {
			t.Errorf("bad entry %+v", d)
		}
		if _, err := smartDNSRawConfig("server 1.1.1.1\n" + d.Syntax); err != nil {
			t.Errorf("%s: %v", d.Syntax, err)
		}
	}
}

func TestSmartDNSAlias(t *testing.T) {
	kv := []string{"smartdns_alias_from", "198.51.100.7/24\n2001:db8:1::/48", "smartdns_alias_to", "203.0.113.5 2001:db8::5\n203.0.113.6",
		"smartdns_no_alias", "Example.com\nexample.net", "smartdns_config", "server 1.1.1.1"}
	render := func(kv ...string) string {
		files, err := Render(smartState(kv...), Paths{})
		if err != nil {
			t.Fatal(err)
		}
		return string(files[Paths{}.SmartDNSConf()])
	}
	skip := "domain-rules /example.com/ -no-ip-alias\ndomain-rules /example.net/ -no-ip-alias\n"
	if got := render(kv...); !strings.HasSuffix(got, "ip-alias 198.51.100.0/24 203.0.113.5,203.0.113.6\nip-alias 2001:db8:1::/48 2001:db8::5\n"+skip) {
		t.Errorf("form:\n%s", got)
	}
	if got := render(append(kv, "smartdns_editor", "raw")...); !strings.HasSuffix(got, "server 1.1.1.1\n"+skip) {
		t.Errorf("the list must also apply to an edited config:\n%s", got)
	}
	for _, bad := range [][]string{
		{"smartdns_alias_from", "198.51.100.0/24"}, {"smartdns_alias_to", "203.0.113.5"}, {"smartdns_no_alias", "a/b"},
		{"smartdns_alias_from", "198.51.100.0/24", "smartdns_alias_to", "2001:db8::5"},
		{"smartdns_alias_from", "x", "smartdns_alias_to", "203.0.113.5"},
		{"smartdns_alias_from", "198.51.100.0/24", "smartdns_alias_to", strings.Repeat("203.0.113.5 ", 17)},
	} {
		if _, err := Render(smartState(bad...), Paths{}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// Every configuration that can be applied must also work on the upstream page.
func TestSmartDNSUpstreamsMatchRawConfig(t *testing.T) {
	s := configstate.Defaults()
	s.Settings["smartdns_enabled"], s.Settings["smartdns_editor"] = "yes", "raw"
	list := func(n int) (text string) {
		for i := range n {
			text += fmt.Sprintf("server 9.9.9.%d\n", i+1)
		}
		return text
	}
	s.Settings["smartdns_config"] = list(64) + "# catatan\n"
	if _, err := smartDNSRawConfig(s.Settings["smartdns_config"]); err != nil {
		t.Fatal(err)
	}
	if got, err := SmartDNSUpstreams(s); err != nil || len(got) != 64 {
		t.Fatalf("64 servers: %d %v", len(got), err)
	}
	if _, err := smartDNSRawConfig(list(65)); err == nil {
		t.Error("more servers than SmartDNS supports must be refused")
	}
	s.Settings["smartdns_config"] = "server 9.9.9.9 -group a\nserver 9.9.9.9 -group b\n"
	if got, _ := SmartDNSUpstreams(s); len(got) != 1 {
		t.Errorf("a server in two groups must be listed once: %v", got)
	}
}
