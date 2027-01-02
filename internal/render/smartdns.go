package render

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"yasuradns/internal/configstate"
	"yasuradns/internal/protection"
)

// SmartDNSAddr is loopback only: clients always go through Unbound. The port is
// repeated in systemd/yasuradns-smartdns.service, which waits for it.
const SmartDNSAddr = "127.0.0.1:6053"

// maxSmartDNSServers is DNS_MAX_SERVERS of SmartDNS itself.
const maxSmartDNSServers = 64

var (
	smartDNSSpeedCheck = regexp.MustCompile(`^(none|(ping|tcp:[0-9]{1,5})(,(ping|tcp:[0-9]{1,5})){0,5})$`)
	smartDNSPath       = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
)

func smartDNSEnabled(s configstate.State) bool {
	return settingBool(s.Settings, "smartdns_enabled", false)
}

// dnssecEnabled: SmartDNS answers carry no signatures, so sending every name
// through it would make each signed domain fail validation.
func dnssecEnabled(s configstate.State) bool {
	all := smartDNSEnabled(s) && s.Settings["smartdns_mode"] == "all"
	return settingBool(s.Settings, "dnssec", true) && !all
}

type smartDNSFiles struct {
	conf     string // SmartDNS's own configuration
	insecure string // Unbound server: lines exempting the domains from DNSSEC
	forward  string // Unbound forward-zone: clauses
}

// renderSmartDNS validates the smartdns_* settings only while the feature is on.
func renderSmartDNS(s configstate.State) (smartDNSFiles, error) {
	out := smartDNSFiles{conf: Header}
	if !smartDNSEnabled(s) {
		return out, nil
	}
	get := smartDNSSetting(s.Settings)

	zones := []string{"."}
	switch mode := get("smartdns_mode"); mode {
	case "all":
		if len(s.ParentResolvers) > 0 {
			return out, fmt.Errorf("smartdns_mode: mode semua domain tidak bisa dipakai bersama isi menu Resolver; kosongkan salah satunya")
		}
	case "domains":
		zones = nil
		for _, raw := range splitList(get("smartdns_domains")) {
			d, err := protection.NormalizeDomain(raw)
			if err != nil {
				return out, fmt.Errorf("smartdns_domains: domain tidak valid %q", raw)
			}
			zones = append(zones, d+".")
		}
		slices.Sort(zones)
		zones = slices.Compact(zones)
		if len(zones) == 0 {
			return out, fmt.Errorf("smartdns_domains: isi minimal satu domain")
		}
	default:
		return out, fmt.Errorf("smartdns_mode: nilai tidak valid %q", mode)
	}
	for _, f := range s.ForwarderZones {
		// An invalid or root name is reported by RenderForwarders.
		if d, err := protection.NormalizeDomain(f.Name); err == nil && slices.Contains(zones, d+".") {
			return out, fmt.Errorf("smartdns_domains: %s sudah ada di menu Forwarder; hapus salah satunya", d)
		}
	}

	var body string
	var err error
	switch editor := get("smartdns_editor"); editor {
	case "form":
		body, err = SmartDNSFormConfig(s.Settings)
	case "raw":
		if body, err = smartDNSRawConfig(get("smartdns_config")); err != nil {
			err = fmt.Errorf("smartdns_config: %w", err)
		}
	default:
		err = fmt.Errorf("smartdns_editor: nilai tidak valid %q", editor)
	}
	if err != nil {
		return out, err
	}
	// The cache directory comes from CacheDirectory= in the unit.
	out.conf = Header + "bind " + SmartDNSAddr + "\nbind-tcp " + SmartDNSAddr + "\n" +
		"cache-file /var/cache/yasuradns-smartdns/smartdns.cache\nlog-level warn\nlog-file /dev/null\nlog-console yes\n" + body
	for _, raw := range splitList(get("smartdns_no_alias")) {
		d, err := protection.NormalizeDomain(raw)
		if err != nil {
			return out, fmt.Errorf("smartdns_no_alias: domain tidak valid %q", raw)
		}
		out.conf += "domain-rules /" + d + "/ -no-ip-alias\n"
	}
	for _, z := range zones {
		if z != "." {
			out.insecure += fmt.Sprintf("    domain-insecure: %q\n", z)
		}
		// forward-first: Unbound resolves by itself while SmartDNS is down. TCP makes
		// that quick: a closed port is refused at once, UDP waits over 10 seconds.
		out.forward += fmt.Sprintf("forward-zone:\n    name: %q\n    forward-first: yes\n    forward-tcp-upstream: yes\n    forward-addr: %q\n", z, strings.Replace(SmartDNSAddr, ":", "@", 1))
	}
	return out, nil
}

func smartDNSSetting(settings map[string]string) func(string) string {
	defaults := configstate.Defaults().Settings
	return func(k string) string {
		if v, ok := settings[k]; ok {
			return strings.TrimSpace(v)
		}
		return defaults[k]
	}
}

// SmartDNSFormConfig turns the form settings into smartdns.conf lines, without
// the lines the panel always writes itself.
func SmartDNSFormConfig(settings map[string]string) (string, error) {
	get := smartDNSSetting(settings)
	servers, err := SmartDNSServers(get("smartdns_servers"))
	if err != nil {
		return "", fmt.Errorf("smartdns_servers: %w", err)
	}
	var b strings.Builder
	for _, server := range servers {
		addr, name, _ := strings.Cut(server, "#")
		b.WriteString("server " + addr)
		if name != "" {
			b.WriteString(" -host-name " + name)
		}
		b.WriteString("\n")
	}

	speed := strings.ReplaceAll(get("smartdns_speed_check"), " ", "")
	ok := smartDNSSpeedCheck.MatchString(speed)
	for _, item := range strings.Split(speed, ",") {
		if port, isTCP := strings.CutPrefix(item, "tcp:"); isTCP && !validPort(port) {
			ok = false
		}
	}
	if !ok {
		return "", fmt.Errorf("smartdns_speed_check: gunakan ping, tcp:port, atau none (contoh: ping,tcp:443)")
	}
	b.WriteString("speed-check-mode " + speed + "\n")
	response := get("smartdns_response_mode")
	if !slices.Contains([]string{"first-ping", "fastest-ip", "fastest-response"}, response) {
		return "", fmt.Errorf("smartdns_response_mode: nilai tidak valid %q", response)
	}
	b.WriteString("response-mode " + response + "\n")
	for _, o := range []struct{ key, directive string }{
		{"smartdns_dualstack", "dualstack-ip-selection"},
		{"smartdns_prefetch", "prefetch-domain"},
		{"smartdns_serve_expired", "serve-expired"},
		{"smartdns_cache_persist", "cache-persist"},
	} {
		b.WriteString(o.directive + " " + yesNo(settingBool(map[string]string{"v": get(o.key)}, "v", false)) + "\n")
	}
	for _, o := range []struct {
		key, directive string
		min, max       int
	}{
		{"smartdns_cache_size", "cache-size", -1, 10000000}, // -1: sized from RAM
		{"smartdns_expired_ttl", "serve-expired-ttl", 0, 2592000},
		{"smartdns_expired_reply_ttl", "serve-expired-reply-ttl", 1, 3600},
		{"smartdns_max_ips", "max-reply-ip-num", 1, 16},
		{"smartdns_ttl_min", "rr-ttl-min", 0, 86400},
		{"smartdns_ttl_max", "rr-ttl-max", 1, 604800},
		{"smartdns_ttl_reply_max", "rr-ttl-reply-max", 1, 86400},
	} {
		v := get(o.key)
		if v == "" {
			continue // SmartDNS's own default
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < o.min || n > o.max {
			return "", fmt.Errorf("%s: isi angka %d sampai %d", o.key, o.min, o.max)
		}
		fmt.Fprintf(&b, "%s %d\n", o.directive, n)
	}
	if ecs := get("smartdns_ecs"); ecs != "" {
		p, err := netip.ParsePrefix(ecs)
		if err != nil {
			return "", fmt.Errorf("smartdns_ecs: gunakan format IP/prefix, contoh 203.0.113.0/24")
		}
		b.WriteString("edns-client-subnet " + p.Masked().String() + "\n")
	}
	if settingBool(settings, "smartdns_block_https", false) {
		b.WriteString("force-qtype-SOA 65\n")
	}
	alias, err := smartDNSAlias(splitList(get("smartdns_alias_from")), splitList(get("smartdns_alias_to")))
	if err != nil {
		return "", err
	}
	b.WriteString(alias)
	return b.String(), nil
}

// smartDNSAliasMax: SmartDNS measures only this many replacement addresses.
const smartDNSAliasMax = 16

// smartDNSAlias replaces any answer inside the from networks by the to addresses
// of the same family, of which SmartDNS then picks the fastest.
func smartDNSAlias(from, to []string) (string, error) {
	if (len(from) == 0) != (len(to) == 0) {
		return "", fmt.Errorf("smartdns_alias_to: jaringan CDN dan IP pengganti harus diisi keduanya")
	}
	var v4, v6 []string
	for _, raw := range to {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.IsLoopback() || ip.IsUnspecified() {
			return "", fmt.Errorf("smartdns_alias_to: IP tidak valid %q", raw)
		}
		if ip = ip.Unmap(); ip.Is4() {
			v4 = append(v4, ip.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	if len(v4) > smartDNSAliasMax || len(v6) > smartDNSAliasMax {
		return "", fmt.Errorf("smartdns_alias_to: maksimal %d IPv4 dan %d IPv6, sebanyak yang diukur SmartDNS", smartDNSAliasMax, smartDNSAliasMax)
	}
	var b strings.Builder
	for _, raw := range from {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", fmt.Errorf("smartdns_alias_from: jaringan tidak valid %q (contoh: 198.51.100.0/24)", raw)
		}
		ips := v4
		if p.Addr().Is6() {
			ips = v6
		}
		if len(ips) == 0 {
			return "", fmt.Errorf("smartdns_alias_to: belum ada IP pengganti yang sejenis dengan %s", p)
		}
		b.WriteString("ip-alias " + p.Masked().String() + " " + strings.Join(ips, ",") + "\n")
	}
	return b.String(), nil
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' })
}

// SmartDNSServers parses the smartdns_servers setting into the addresses written
// to smartdns.conf: ip:port, or a tcp|tls|quic|https URL with an optional
// #server-name. Lines copied from a smartdns.conf (server-tls 9.9.9.9 -host-name
// dns.quad9.net) work too, and comment lines are skipped.
func SmartDNSServers(list string) ([]string, error) {
	var raws []string
	for line := range strings.Lines(list) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "server") {
			raws = append(raws, splitList(line)...)
			continue
		}
		raw, err := smartDNSServerLine(strings.Fields(line), true)
		if err != nil {
			return nil, err
		}
		raws = append(raws, raw)
	}
	if len(raws) == 0 || len(raws) > maxSmartDNSServers {
		return nil, fmt.Errorf("isi 1 sampai %d server", maxSmartDNSServers)
	}
	out := make([]string, 0, len(raws))
	hasIP, hasName := false, false
	for _, raw := range raws {
		server, isIP, err := smartDNSServer(raw)
		if err != nil {
			return nil, err
		}
		hasIP, hasName = hasIP || isIP, hasName || !isIP
		out = append(out, server)
	}
	if hasName && !hasIP {
		return nil, fmt.Errorf("server bernama domain butuh minimal satu server berupa IP untuk mencari alamatnya")
	}
	return out, nil
}

// smartDNSServerLine turns a smartdns.conf server line into the panel's form,
// which has no place for options other than -host-name (an error when strict).
func smartDNSServerLine(f []string, strict bool) (string, error) {
	scheme, ok := map[string]string{"server": "", "server-tcp": "tcp://", "server-tls": "tls://", "server-quic": "quic://", "server-https": "https://"}[f[0]]
	if !ok || len(f) < 2 {
		return "", fmt.Errorf("baris server tidak valid %q", strings.Join(f, " "))
	}
	raw := f[1]
	if !strings.Contains(raw, "://") {
		raw = scheme + raw
	}
	for i := 2; i < len(f); i++ {
		if strings.TrimLeft(f[i], "-") == "host-name" && i+1 < len(f) {
			raw += "#" + f[i+1]
			i++
		} else if strict {
			return "", fmt.Errorf("opsi server %q hanya bisa dipakai di Edit config", f[i])
		}
	}
	return raw, nil
}

// smartDNSServer accepts ip[:port] and tcp|tls|quic|https://host[:port][/path][#server-name]
// and reports whether the host is an IP address.
func smartDNSServer(raw string) (string, bool, error) {
	bad := fmt.Errorf("server tidak valid %q (contoh: 1.1.1.1:53, tls://9.9.9.9, https://dns.google/dns-query)", raw)
	raw = strings.TrimPrefix(raw, "udp://")
	scheme, host, port, path, name := "", "", "", "", ""
	if !strings.Contains(raw, "://") {
		addr, _, err := parseUpstream(raw)
		if err != nil {
			return "", false, bad
		}
		host, port, _ = strings.Cut(addr, "@")
		if port == "" {
			port = "53"
		}
	} else {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.RawQuery != "" || !slices.Contains([]string{"tcp", "tls", "quic", "https"}, u.Scheme) {
			return "", false, bad
		}
		scheme, host, port, path = u.Scheme+"://", u.Hostname(), u.Port(), u.Path
		if u.Scheme == "https" && (path == "" || path == "/") {
			path = "/dns-query"
		}
		if name = u.Fragment; name != "" && (u.Scheme == "tcp" || !validHostname(name)) {
			return "", false, bad
		}
		if port != "" && !validPort(port) || path != "" && (u.Scheme != "https" || !smartDNSPath.MatchString(path)) {
			return "", false, bad
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if scheme == "" || !validHostname(host) {
			return "", false, bad
		}
		if host, err = protection.NormalizeDomain(host); err != nil {
			return "", false, bad
		}
	} else if ip.Zone() != "" || ip.IsLoopback() || ip.IsUnspecified() {
		return "", false, fmt.Errorf("server %q adalah server ini sendiri, query akan berputar", raw)
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if ip.Is6() {
		host = "[" + host + "]"
	}
	if name != "" {
		path += "#" + name
	}
	return scheme + host + path, ip.IsValid(), nil
}
