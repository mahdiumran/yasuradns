package render

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"yasuradns/internal/configstate"
	"yasuradns/internal/protection"
)

type renderedForwarder struct {
	name  string
	addrs []string
	tls   bool
}

func RenderForwarders(zones []configstate.ForwarderZone) ([]byte, error) {
	items := make([]renderedForwarder, 0, len(zones))
	seenZones := map[string]bool{}
	for _, z := range zones {
		name, err := protection.NormalizeDomain(z.Name)
		if err != nil {
			return nil, fmt.Errorf("invalid forwarder zone %q: %w", z.Name, err)
		}
		name += "."
		if seenZones[name] {
			return nil, fmt.Errorf("duplicate forwarder zone %q", name)
		}
		seenZones[name] = true
		if len(z.Upstreams) == 0 {
			return nil, fmt.Errorf("forwarder zone %q has no upstreams", name)
		}
		addresses := make([]string, 0, len(z.Upstreams))
		seenAddr := map[string]bool{}
		tls := false
		for _, upstream := range z.Upstreams {
			addr, useTLS, err := parseUpstream(upstream)
			if err != nil {
				return nil, fmt.Errorf("forwarder zone %q: %w", name, err)
			}
			if !seenAddr[addr] {
				seenAddr[addr] = true
				addresses = append(addresses, addr)
			}
			tls = tls || useTLS
		}
		sort.Strings(addresses)
		items = append(items, renderedForwarder{name: name, addrs: addresses, tls: tls})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].name < items[j].name })

	var b strings.Builder
	b.WriteString(Header)
	for _, z := range items {
		fmt.Fprintf(&b, "forward-zone:\n    name: %q\n", z.name)
		if z.tls {
			b.WriteString("    forward-tls-upstream: yes\n")
		}
		for _, addr := range z.addrs {
			fmt.Fprintf(&b, "    forward-addr: %q\n", addr)
		}
	}
	return []byte(b.String()), nil
}

// parseUpstream validates the supported forwarder/resolver address forms and
// returns the Unbound forward-addr spelling. Supported inputs are IPv4/IPv6,
// ip#port, ip@port, tls://host, tls://host#port, tls://host@port, and the
// ip#port / ip@port DoT forms. TLS hostnames must be syntactically valid DNS
// names; bare non-TLS hostnames are rejected.
func parseUpstream(raw string) (string, bool, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", false, fmt.Errorf("invalid upstream %q", raw)
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || r == '"' || r == '\'' || r == '\\' {
			return "", false, fmt.Errorf("invalid upstream %q", raw)
		}
	}
	s := raw
	tls := false
	if len(s) >= 6 && strings.EqualFold(s[:6], "tls://") {
		tls = true
		s = s[6:]
	}
	if strings.Contains(s, ":") && !strings.ContainsAny(s, "@#") {
		if host, p, err := net.SplitHostPort(s); err == nil {
			if !validPort(p) {
				return "", false, fmt.Errorf("invalid upstream port %q", p)
			}
			s = host + "@" + p
		}
	}
	if s == "" {
		return "", false, fmt.Errorf("invalid upstream %q", raw)
	}

	host := s
	port := ""
	tlsName := ""

	if at := strings.LastIndex(host, "@"); at >= 0 {
		if strings.Count(host, "@") != 1 || at == 0 || at == len(host)-1 {
			return "", false, fmt.Errorf("invalid upstream %q", raw)
		}
		port = host[at+1:]
		host = host[:at]
		if strings.ContainsAny(port, "#") {
			// Allow ip@port#tlsname for DoT.
			hash := strings.Index(port, "#")
			if !tls || hash <= 0 || hash == len(port)-1 || strings.Contains(port[hash+1:], "#") {
				return "", false, fmt.Errorf("invalid upstream %q", raw)
			}
			tlsName = port[hash+1:]
			port = port[:hash]
		}
		if !validPort(port) {
			return "", false, fmt.Errorf("invalid upstream port %q", port)
		}
	}

	if hash := strings.Index(host, "#"); hash >= 0 {
		if strings.Count(host, "#") != 1 || hash == 0 || hash == len(host)-1 {
			return "", false, fmt.Errorf("invalid upstream %q", raw)
		}
		suffix := host[hash+1:]
		host = host[:hash]
		if isDigits(suffix) {
			if port != "" {
				return "", false, fmt.Errorf("invalid upstream %q", raw)
			}
			if !validPort(suffix) {
				return "", false, fmt.Errorf("invalid upstream port %q", suffix)
			}
			port = suffix
		} else if tls && port == "" && validHostname(suffix) {
			tlsName = suffix
		} else {
			return "", false, fmt.Errorf("invalid upstream %q", raw)
		}
	}

	if tlsName != "" && !validHostname(tlsName) {
		return "", false, fmt.Errorf("invalid DoT server name %q", tlsName)
	}
	if host == "" {
		return "", false, fmt.Errorf("invalid upstream %q", raw)
	}

	normalizedHost := ""
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		normalizedHost = ip.String()
	} else if tls {
		name, nerr := protection.NormalizeDomain(host)
		if nerr != nil {
			return "", false, fmt.Errorf("invalid DoT host %q", host)
		}
		normalizedHost = name
	} else {
		return "", false, fmt.Errorf("invalid upstream %q", raw)
	}

	if tls && port == "" {
		port = "853"
	}
	if port != "" {
		normalizedHost += "@" + port
	}
	if tlsName != "" {
		normalizedHost += "#" + tlsName
	}
	return normalizedHost, tls, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validPort(s string) bool {
	if !isDigits(s) {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func validHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if net.ParseIP(s) != nil {
		return false
	}
	_, err := protection.NormalizeDomain(s)
	return err == nil
}
