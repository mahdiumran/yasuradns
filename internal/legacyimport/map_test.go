package legacyimport

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"yasuradns/internal/configstate"
)

func hasConflict(c []Conflict, kind, value string) bool {
	for _, x := range c {
		if x.Kind == kind && x.Value == value {
			return true
		}
	}
	return false
}

func TestMapFixture(t *testing.T) {
	o := fixture(t)
	makeAuthDB(t, o.AuthDB, legacySchema, insertUser("admin"))
	m, err := Map(scan(t, o), MapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := NewSettings{
		"web_port": "40443", "ssh_port": "7888", "tproxy_enabled": "yes", "safesearch": "yes",
		"dnssec": "no", "do_ip6": "yes", "snmp_enabled": "yes", "snmp_community": "FAKE-community.1",
	}
	if !reflect.DeepEqual(m.Settings, want) {
		t.Errorf("settings: %v", m.Settings)
	}
	n := []int{len(m.Whitelist), len(m.Blacklist), len(m.Clients), len(m.Lamanlabuh), len(m.ForwarderZones),
		len(m.ParentResolvers), len(m.Hosts), len(m.BlocklistSources), len(m.Favorites), len(m.Users)}
	// whitelist 62; blacklist 4 lines with 1 duplicate; 127/8 and ::1 are panel-managed.
	if !reflect.DeepEqual(n, []int{62, 3, 5, 2, 1, 2, 2, 1, 2, 1}) {
		t.Errorf("counts: %v", n)
	}
	if m.ForwarderZones[0].Upstreams[1] != "192.0.2.2@5353" || m.ParentResolvers[1].Addr != "192.0.2.54@253" {
		t.Errorf("upstreams: %+v %+v", m.ForwarderZones, m.ParentResolvers)
	}
	if !reflect.DeepEqual(m.Hosts[0].Names, []string{"gw.lan", "nas.lan"}) {
		t.Errorf("hosts: %+v", m.Hosts)
	}
	if !hasConflict(m.Conflicts, "duplicate", "mail-abuse.com") || !hasConflict(m.Conflicts, "whitelist_blacklist", "mail-abuse.com") {
		t.Errorf("conflicts: %+v", m.Conflicts)
	}
	b, _ := json.Marshal(m)
	for _, bad := range []string{fakeHash, "password_hash", "198.51.100.77", "metrics_samples"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("mapped state carries %q", bad)
		}
	}
	if !strings.Contains(strings.Join(m.Notes, "\n"), "metrik") {
		t.Errorf("notes: %v", m.Notes)
	}
}

func TestMapInvalidAndOverlap(t *testing.T) {
	o := fixture(t)
	r := scan(t, o)
	r.Legacy.Clients = []Item{{Value: "10.0.0.0/8"}, {Value: "10.1.0.0/16"}, {Value: "10.1.0.0/16"}}
	r.Legacy.Hosts = []LegacyHost{{IP: "192.0.2.1", Name: "a.lan"}, {IP: "192.0.2.2", Name: "a.lan"}}
	m, err := Map(r, MapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Clients) != 1 || !hasConflict(m.Conflicts, "overlap", "10.1.0.0/16") {
		t.Errorf("clients: %+v %+v", m.Clients, m.Conflicts)
	}
	if len(m.Hosts) != 1 || !hasConflict(m.Conflicts, "host", "a.lan") {
		t.Errorf("hosts: %+v", m.Hosts)
	}
	// Nothing invalid from the files reaches the state.
	b, _ := json.Marshal(m)
	for _, bad := range []string{"bukan-cidr", "bad_zone", "not-an-ip", "bad domain"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("invalid value imported: %s", bad)
		}
	}
	var _ []configstate.Client = m.Clients
}

func TestMapLegacyOptions(t *testing.T) {
	p := func(s string) *string { return &s }
	s, c, err := MapLegacyOptions(LegacyOptions{})
	if err != nil || len(s) != 0 || len(c) != 0 {
		t.Fatal(s, c, err)
	}
	s, c, _ = MapLegacyOptions(LegacyOptions{SafeSearch: p(""), TProxy: p(""), DNSSEC: p(""), SNMPEnabled: p("no"),
		IP6: p("no"), SSLPort: p("53"), SSHPort: p("abc"), SNMPCommunity: p("a b")})
	if !reflect.DeepEqual(s, NewSettings{"safesearch": "no", "tproxy_enabled": "no", "dnssec": "yes", "snmp_enabled": "no", "do_ip6": "no"}) {
		t.Errorf("%v", s)
	}
	if len(c) != 3 {
		t.Errorf("conflicts: %+v", c)
	}
	_, c, _ = MapLegacyOptions(LegacyOptions{SSLPort: p("5000"), SSHPort: p("5000")})
	if len(c) != 1 {
		t.Errorf("same port: %+v", c)
	}
}
