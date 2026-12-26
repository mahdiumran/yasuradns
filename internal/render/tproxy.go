package render

import (
	"fmt"
	"net/netip"
	"strings"
)

var defaultSkip4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
}

// defaultSkip6 keeps the exact reference spelling from spec §8.11 (`::` and
// `::1` rather than their /128 equivalents).
var defaultSkip6 = []string{
	"::", "::1", "::ffff:0:0:0/96", "64:ff9b::/96", "100::/64", "2001::/32",
	"2001:20::/28", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10",
	"ff00::/8",
}

// DefaultTProxySkip4 returns a copy of the reference IPv4 skip set.
func DefaultTProxySkip4() []string { return append([]string(nil), defaultSkip4...) }

// DefaultTProxySkip6 returns a copy of the reference IPv6 skip set.
func DefaultTProxySkip6() []string { return append([]string(nil), defaultSkip6...) }

func RenderTProxy(enabled bool, skip4, skip6 []string) ([]byte, error) {
	var b strings.Builder
	b.WriteString(Header)
	if !enabled {
		return []byte(b.String()), nil
	}
	if len(skip4) == 0 {
		skip4 = defaultSkip4
	} else {
		var err error
		skip4, err = normalizePrefixes(skip4, true)
		if err != nil {
			return nil, err
		}
	}
	if len(skip6) == 0 {
		skip6 = defaultSkip6
	} else {
		var err error
		skip6, err = normalizePrefixes(skip6, false)
		if err != nil {
			return nil, err
		}
	}
	b.WriteString("table inet mangle {\n")
	b.WriteString("    set skip4 {\n        typeof ip daddr\n        flags interval\n        elements = { " + strings.Join(skip4, ", ") + " }\n    }\n")
	b.WriteString("    set skip6 {\n        typeof ip6 daddr\n        flags interval\n        elements = { " + strings.Join(skip6, ", ") + " }\n    }\n")
	b.WriteString("    chain prerouting {\n")
	b.WriteString("        type filter hook prerouting priority mangle; policy accept;\n")
	b.WriteString("        ip daddr @skip4 return\n")
	b.WriteString("        ip6 daddr @skip6 return\n")
	b.WriteString("        udp dport 53 tproxy to :53 meta mark set 0x1 accept\n")
	b.WriteString("        tcp dport 53 tproxy to :53 meta mark set 0x1 accept\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return []byte(b.String()), nil
}

func normalizePrefixes(in []string, want4 bool) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		p, err := netip.ParsePrefix(trimmed)
		if err != nil {
			addr, addrErr := netip.ParseAddr(trimmed)
			if addrErr != nil {
				return nil, fmt.Errorf("invalid TProxy skip prefix %q", raw)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Is4() != want4 {
			return nil, fmt.Errorf("invalid TProxy skip prefix %q", raw)
		}
		value := p.Masked().String()
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out, nil
}
