package legacyimport

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"yasuradns/internal/configstate"
	"yasuradns/internal/portchange"
	"yasuradns/internal/protection"
	"yasuradns/internal/render"
)

// NewSettings uses the configstate settings keys; only keys found in the legacy
// system are present.
type NewSettings map[string]string

// Favorite is an inspector_favorites row (not part of configstate.State).
type Favorite struct {
	Domain string `json:"domain"`
	RRType string `json:"rrtype"`
	Sort   int    `json:"sort"`
}

// MappedState is the legacy panel data in yasuradns terms. Settings may hold the
// SNMP community: do not put it in reports or audit records.
type MappedState struct {
	Settings         NewSettings                   `json:"settings"`
	Whitelist        []configstate.WhitelistEntry  `json:"whitelist,omitempty"`
	Blacklist        []configstate.BlacklistEntry  `json:"blacklist,omitempty"`
	BlocklistSources []configstate.BlocklistSource `json:"blocklist_sources,omitempty"`
	Clients          []configstate.Client          `json:"clients,omitempty"`
	Lamanlabuh       []configstate.LamanlabuhIP    `json:"lamanlabuh,omitempty"`
	ForwarderZones   []configstate.ForwarderZone   `json:"forwarder_zones,omitempty"`
	ParentResolvers  []configstate.ParentResolver  `json:"parent_resolvers,omitempty"`
	Hosts            []configstate.HostEntry       `json:"hosts,omitempty"`
	Favorites        []Favorite                    `json:"favorites,omitempty"`
	Users            []UserSeed                    `json:"users,omitempty"`
	Conflicts        []Conflict                    `json:"conflicts,omitempty"`
	Notes            []string                      `json:"notes,omitempty"`
}

type MapOptions struct{ Roles RolePolicy }

// MapLegacyOptions converts the flag files. Invalid values are left out (the
// product default stays) and reported.
func MapLegacyOptions(o LegacyOptions) (NewSettings, []Conflict, error) {
	s := NewSettings{}
	var c []Conflict
	flag := func(key string, v *string, on func(string) bool) {
		if v == nil {
			return
		}
		s[key] = "no"
		if on(strings.ToLower(*v)) {
			s[key] = "yes"
		}
	}
	isYes := func(v string) bool { return v == "yes" }
	flag("safesearch", o.SafeSearch, isYes)
	flag("tproxy_enabled", o.TProxy, isYes)
	flag("dnssec", o.DNSSEC, func(v string) bool { return v != "no" }) // legacy: only "no" disables
	flag("snmp_enabled", o.SNMPEnabled, isYes)
	if o.IP6 != nil && *o.IP6 != "" {
		flag("do_ip6", o.IP6, isYes)
	}
	if v := o.SNMPCommunity; v != nil && *v != "" {
		if _, err := render.RenderSNMP(configstate.State{Settings: map[string]string{"snmp_enabled": "yes", "snmp_community": *v}}); err != nil {
			c = append(c, Conflict{"option", "snmp_community", "community SNMP berisi karakter yang tidak didukung; isi ulang di panel"})
		} else {
			s["snmp_community"] = *v
		}
	}
	if s["snmp_enabled"] == "yes" && s["snmp_community"] == "" {
		s["snmp_enabled"] = "no"
		c = append(c, Conflict{"option", "snmp_enabled", "SNMP dimatikan karena tidak ada community yang valid"})
	}
	port := func(key, kind string, v *string) {
		if v == nil || *v == "" {
			return
		}
		n, err := strconv.Atoi(*v)
		if err == nil {
			err = portchange.ValidatePortChange(kind, n, nil)
		}
		if err != nil {
			c = append(c, Conflict{"option", key, "port lama tidak valid; memakai bawaan"})
			return
		}
		s[key] = strconv.Itoa(n)
	}
	port("web_port", portchange.KindWeb, o.SSLPort)
	port("ssh_port", portchange.KindSSH, o.SSHPort)
	if s["web_port"] != "" && s["web_port"] == s["ssh_port"] {
		delete(s, "web_port")
		c = append(c, Conflict{"option", "web_port", "port web sama dengan port SSH; memakai bawaan"})
	}
	return s, c, nil
}

// Map turns a scan into yasuradns entities. Duplicates and contradictions are
// reported as conflicts, never silently merged.
func Map(report ScanReport, opts MapOptions) (MappedState, error) {
	d := report.Legacy
	var m MappedState
	settings, conflicts, err := MapLegacyOptions(d.Options)
	if err != nil {
		return m, err
	}
	m.Settings = settings
	m.Conflicts = append(append(m.Conflicts, report.Conflicts...), conflicts...)
	conflict := func(kind, value, reason, from string) {
		if from != "" {
			reason += " (" + from + ")"
		}
		m.Conflicts = append(m.Conflicts, Conflict{kind, value, reason})
	}
	seen := map[string]bool{}
	dup := func(space, value, from string) bool {
		k := space + "\x00" + value
		if seen[k] {
			conflict("duplicate", value, "entri ganda di "+space+"; diimpor sekali", from)
			return true
		}
		seen[k] = true
		return false
	}
	note := func(from string) string { return "impor " + from }

	for _, x := range d.Whitelist {
		if !dup("whitelist", x.Value, x.From) {
			m.Whitelist = append(m.Whitelist, configstate.WhitelistEntry{Domain: x.Value, Note: note(x.From)})
		}
	}
	for _, x := range d.Blacklist {
		if dup("blacklist", x.Value, x.From) {
			continue
		}
		e := configstate.BlacklistEntry{Kind: x.Kind, Value: x.Value, Note: note(x.From)}
		m.Blacklist = append(m.Blacklist, e)
		if h := protection.HostForEntry(e); seen["whitelist\x00"+h] {
			conflict("whitelist_blacklist", h, "ada di whitelist dan blacklist; whitelist menang", x.From)
		}
	}

	// Broadest first, so contained prefixes are the ones dropped. Loopback is
	// always added by the renderer.
	var clients []netip.Prefix
	from := map[netip.Prefix]string{}
	for _, x := range d.Clients {
		p, err := netip.ParsePrefix(x.Value)
		if err != nil || p.Addr().IsLoopback() || dup("clients", x.Value, x.From) {
			continue
		}
		clients = append(clients, p)
		from[p] = x.From
	}
	slices.SortStableFunc(clients, func(a, b netip.Prefix) int { return a.Bits() - b.Bits() })
	var kept []netip.Prefix
	for _, p := range clients {
		if i := slices.IndexFunc(kept, p.Overlaps); i >= 0 {
			conflict("overlap", p.String(), "sudah tercakup oleh "+kept[i].String(), from[p])
			continue
		}
		kept = append(kept, p)
		family := "v6"
		if p.Addr().Is4() {
			family = "v4"
		}
		m.Clients = append(m.Clients, configstate.Client{CIDR: p.String(), Family: family, Note: note(from[p])})
	}

	for _, x := range d.Lamanlabuh {
		if dup("lamanlabuh", x.Value, x.From) {
			continue
		}
		family := "v4"
		if strings.Contains(x.Value, ":") {
			family = "v6"
		}
		m.Lamanlabuh = append(m.Lamanlabuh, configstate.LamanlabuhIP{IP: x.Value, Family: family, Enabled: true, Sort: len(m.Lamanlabuh)})
	}

	for _, x := range d.Forwarders {
		if !dup("forwarder", x.Zone, x.From) {
			up := slices.Clone(x.Upstreams)
			slices.Sort(up)
			m.ForwarderZones = append(m.ForwarderZones, configstate.ForwarderZone{Name: x.Zone, Upstreams: slices.Compact(up), Note: note(x.From)})
		}
	}
	for _, x := range d.Resolvers {
		key := x.Value
		if !strings.Contains(key, "@") {
			key += "@53"
		}
		if !dup("resolver", key, x.From) {
			m.ParentResolvers = append(m.ParentResolvers, configstate.ParentResolver{Addr: x.Value, Sort: len(m.ParentResolvers)})
		}
	}

	row := map[string]int{}      // IP -> index in m.Hosts
	owner := map[string]string{} // name+family -> IP
	for _, x := range d.Hosts {
		v6 := strings.Contains(x.IP, ":")
		key := fmt.Sprintf("%s/%t", x.Name, v6)
		if ip, ok := owner[key]; ok {
			if ip == x.IP {
				conflict("duplicate", x.Name, "entri ganda di hosts; diimpor sekali", x.From)
			} else {
				conflict("host", x.Name, "nama sama menunjuk ke IP berbeda; memakai "+ip, x.From)
			}
			continue
		}
		owner[key] = x.IP
		i, ok := row[x.IP]
		if !ok {
			i = len(m.Hosts)
			row[x.IP] = i
			family := "v4"
			if v6 {
				family = "v6"
			}
			m.Hosts = append(m.Hosts, configstate.HostEntry{IP: x.IP, Family: family, Note: note(x.From)})
		}
		m.Hosts[i].Names = append(m.Hosts[i].Names, x.Name)
	}

	for _, x := range d.Sources {
		if !dup("blocklist_sources", x.Value, x.From) {
			m.BlocklistSources = append(m.BlocklistSources, configstate.BlocklistSource{URL: x.Value, Enabled: true, Sort: len(m.BlocklistSources)})
		}
	}
	for _, x := range d.Favorites {
		if !dup("favorites", x.Value, x.From) {
			m.Favorites = append(m.Favorites, Favorite{Domain: x.Value, RRType: "A", Sort: len(m.Favorites)})
		}
	}

	htpasswd := d.Htpasswd
	if d.AuthDBFound {
		htpasswd = nil
	}
	users, userConflicts := MapUsers(d.AuthUsers, htpasswd, opts.Roles)
	m.Users = users
	m.Conflicts = append(m.Conflicts, userConflicts...)

	m.Notes = []string{
		"Password lama tidak diimpor: akun dibuat nonaktif sampai password direset. Password admin dari wizard awal tetap berlaku.",
		"Riwayat lockout dan metrik lama tidak diimpor; grafik memulai seri baru.",
		"Panel lama tidak menyimpan pengaturan fail2ban; memakai bawaan.",
	}
	return m, nil
}
