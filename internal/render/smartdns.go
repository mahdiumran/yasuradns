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

const (
	maxSmartDNSServers = 32
	maxSmartDNSExtra   = 128 << 10
	// SmartDNSListDir is the only place extra rules may read lists from.
	SmartDNSListDir = "/etc/smartdns/"
)

// smartDNSExtra lists the directives allowed in smartdns_extra: answer rules
// only. Listeners, plugins, includes, logs and upstreams stay with the panel.
var smartDNSExtra = []string{
	"address", "blacklist-ip", "bogus-nxdomain", "cname", "domain-rules", "domain-set",
	"dualstack-ip-selection-threshold", "force-AAAA-SOA", "force-qtype-SOA", "https-record",
	"ignore-ip", "ip-alias", "ip-rules", "ip-set", "local-ttl", "max-query-limit", "rr-ttl", "whitelist-ip",
}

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
	defaults := configstate.Defaults().Settings
	get := func(k string) string {
		if v, ok := s.Settings[k]; ok {
			return strings.TrimSpace(v)
		}
		return defaults[k]
	}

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

	servers, err := SmartDNSServers(get("smartdns_servers"))
	if err != nil {
		return out, fmt.Errorf("smartdns_servers: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%sbind %s\nbind-tcp %s\n", Header, SmartDNSAddr, SmartDNSAddr)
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
		return out, fmt.Errorf("smartdns_speed_check: gunakan ping, tcp:port, atau none (contoh: ping,tcp:443)")
	}
	b.WriteString("speed-check-mode " + speed + "\n")
	response := get("smartdns_response_mode")
	if !slices.Contains([]string{"first-ping", "fastest-ip", "fastest-response"}, response) {
		return out, fmt.Errorf("smartdns_response_mode: nilai tidak valid %q", response)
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
			return out, fmt.Errorf("%s: isi angka %d sampai %d", o.key, o.min, o.max)
		}
		fmt.Fprintf(&b, "%s %d\n", o.directive, n)
	}
	if ecs := get("smartdns_ecs"); ecs != "" {
		p, err := netip.ParsePrefix(ecs)
		if err != nil {
			return out, fmt.Errorf("smartdns_ecs: gunakan format IP/prefix, contoh 203.0.113.0/24")
		}
		b.WriteString("edns-client-subnet " + p.Masked().String() + "\n")
	}
	if settingBool(s.Settings, "smartdns_block_https", false) {
		b.WriteString("force-qtype-SOA 65\n")
	}
	// The directory comes from CacheDirectory= in the unit.
	b.WriteString("cache-file /var/cache/yasuradns-smartdns/smartdns.cache\nlog-level warn\nlog-file /dev/null\nlog-console yes\n")
	extra, err := smartDNSExtraRules(get("smartdns_extra"))
	if err != nil {
		return out, fmt.Errorf("smartdns_extra: %w", err)
	}
	b.WriteString(extra)

	out.conf = b.String()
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

func smartDNSExtraRules(text string) (string, error) {
	if len(text) > maxSmartDNSExtra {
		return "", fmt.Errorf("maksimal %d KB", maxSmartDNSExtra>>10)
	}
	var b strings.Builder
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if !slices.Contains(smartDNSExtra, f[0]) {
			return "", fmt.Errorf("baris %d: %q tidak bisa dipakai di sini; yang bisa: %s", i+1, f[0], strings.Join(smartDNSExtra, ", "))
		}
		for j, x := range f {
			if strings.ContainsFunc(x, func(r rune) bool { return r < 0x20 || r == 0x7f }) || strings.HasSuffix(x, "\\") {
				return "", fmt.Errorf("baris %d: karakter tidak valid", i+1)
			}
			if strings.TrimLeft(x, "-") == "file" || strings.HasPrefix(x, "-f") {
				if j+1 == len(f) || !strings.HasPrefix(f[j+1], SmartDNSListDir) || strings.Contains(f[j+1], "..") {
					return "", fmt.Errorf("baris %d: berkas daftar harus berada di %s", i+1, SmartDNSListDir)
				}
			}
		}
		b.WriteString(strings.Join(f, " ") + "\n")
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
		raw, err := smartDNSServerLine(strings.Fields(line))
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

// smartDNSServerLine turns a smartdns.conf server line into the panel's form.
func smartDNSServerLine(f []string) (string, error) {
	scheme, ok := map[string]string{"server": "", "server-tcp": "tcp://", "server-tls": "tls://", "server-quic": "quic://", "server-https": "https://"}[f[0]]
	if !ok || len(f) < 2 {
		return "", fmt.Errorf("baris server tidak valid %q", strings.Join(f, " "))
	}
	raw := f[1]
	if !strings.Contains(raw, "://") {
		raw = scheme + raw
	}
	for i := 2; i < len(f); i += 2 {
		if strings.TrimLeft(f[i], "-") != "host-name" || i+1 == len(f) {
			return "", fmt.Errorf("opsi server %q belum didukung; yang bisa hanya -host-name", f[i])
		}
		raw += "#" + f[i+1]
	}
	return raw, nil
}

// smartDNSServer accepts ip[:port] and tcp|tls|quic|https://host[:port][/path][#server-name]
// and reports whether the host is an IP address.
func smartDNSServer(raw string) (string, bool, error) {
	bad := fmt.Errorf("server tidak valid %q (contoh: 1.1.1.1:53, tls://9.9.9.9, https://dns.google/dns-query)", raw)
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
