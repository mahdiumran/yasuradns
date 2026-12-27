package render

import (
	"strings"
	"testing"

	"yasuradns/internal/configstate"
)

// Every user value that reaches a configuration file must be refused or stay
// inside its own token, whatever the API checked before.
func TestUserValuesCannotAddDirectives(t *testing.T) {
	for _, evil := range []string{
		"x\n    username: root", "x\"\n    include: /etc/shadow", "x\" include: \"/etc/shadow", "x } ; flush ruleset",
		"1.1.1.1\nPWNED", "1.1.1.1 PWNED", "1.1.1.1\"PWNED", "fe80::1%\"PWNED", "fe80::1%x\nPWNED", "fe80::1%x'PWNED", "10.0.0.0/8, PWNED",
		"tls://a.example#b\"PWNED", "64m\nPWNED: 1", "yes\nPWNED: 1", "PWNED\\", "public default\nrwcommunity PWNED",
	} {
		for name, set := range map[string]func(*configstate.State){
			"client": func(s *configstate.State) { s.Clients = []configstate.Client{{CIDR: evil}} },
			"forwarder": func(s *configstate.State) {
				s.ForwarderZones = []configstate.ForwarderZone{{Name: evil, Upstreams: []string{"9.9.9.9"}}}
			},
			"upstream": func(s *configstate.State) {
				s.ForwarderZones = []configstate.ForwarderZone{{Name: "a.example", Upstreams: []string{evil}}}
			},
			"resolver": func(s *configstate.State) { s.ParentResolvers = []configstate.ParentResolver{{Addr: evil}} },
			"host ip": func(s *configstate.State) {
				s.Hosts = []configstate.HostEntry{{IP: evil, Names: []string{"a.example"}}}
			},
			"host name": func(s *configstate.State) { s.Hosts = []configstate.HostEntry{{IP: "10.0.0.1", Names: []string{evil}}} },
			"whitelist": func(s *configstate.State) { s.Whitelist = []configstate.WhitelistEntry{{Domain: evil}} },
			"bloom":     func(s *configstate.State) { s.BloomfilterZones = []configstate.BloomfilterZone{{Zone: evil}} },
			"sinkhole":  func(s *configstate.State) { s.Lamanlabuh = []configstate.LamanlabuhIP{{IP: evil, Enabled: true}} },
			"cache":     func(s *configstate.State) { s.Settings["cache_msg"] = evil },
			"bool":      func(s *configstate.State) { s.Settings["dnssec"] = evil },
			"bloomsize": func(s *configstate.State) { s.Settings["bloomfilter_size"] = evil },
			"snmp": func(s *configstate.State) {
				s.Settings["snmp_enabled"], s.Settings["snmp_community"] = "yes", "a "+evil
			},
		} {
			s := configstate.Defaults()
			set(&s)
			files, err := Render(s, Paths{})
			if err != nil {
				continue
			}
			for p, b := range files {
				if strings.Contains(string(b), "PWNED") || strings.Contains(string(b), "shadow") || strings.Contains(string(b), "username: root") || strings.Contains(string(b), "flush") {
					t.Errorf("%s=%q reached %s", name, evil, p)
				}
			}
		}
	}
}
