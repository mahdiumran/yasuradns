package render

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"yasuradns/internal/configstate"
)

// RenderClients writes the nftables set members consumed by the ACL rules.
// Loopback is unconditional so local probes remain usable.
func RenderClients(s configstate.State) (v4, v6 []byte, err error) {
	ips4 := map[string]struct{}{"127.0.0.0/8": {}}
	ips6 := map[string]struct{}{"::1/128": {}}
	for _, c := range s.Clients {
		p, e := netip.ParsePrefix(strings.TrimSpace(c.CIDR))
		if e != nil {
			return nil, nil, fmt.Errorf("invalid client CIDR %q", c.CIDR)
		}
		p = p.Masked()
		if p.Addr().Is4() {
			ips4[p.String()] = struct{}{}
		} else {
			ips6[p.String()] = struct{}{}
		}
	}
	return clientSet(ips4), clientSet(ips6), nil
}

func clientSet(set map[string]struct{}) []byte {
	values := make([]string, 0, len(set))
	for value := range set {
		values = append(values, value)
	}
	sort.Strings(values)
	// Included inside an nft `set {}` block, so it must be nft syntax (same as legacy manage).
	return []byte(Header + "elements = { " + strings.Join(values, ", ") + " }\n")
}
