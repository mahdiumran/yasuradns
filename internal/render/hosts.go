package render

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"yasuradns/internal/configstate"
	"yasuradns/internal/protection"
)

type hostRecord struct {
	ip     string
	name   string
	rrtype string
}

func RenderHosts(hosts []configstate.HostEntry) ([]byte, error) {
	var records []hostRecord
	nameRow := map[string]map[bool]string{}
	for _, h := range hosts {
		addr, err := netip.ParseAddr(strings.TrimSpace(h.IP))
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid host IP %q", h.IP)
		}
		rrtype := "AAAA"
		if addr.Is4() {
			rrtype = "A"
		}
		seenInRow := map[string]bool{}
		for _, raw := range h.Names {
			name, err := protection.NormalizeDomain(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid host name %q: %w", raw, err)
			}
			if seenInRow[name] {
				continue
			}
			seenInRow[name] = true
			byFamily := nameRow[name]
			if byFamily == nil {
				byFamily = map[bool]string{}
				nameRow[name] = byFamily
			}
			if prev, ok := byFamily[addr.Is4()]; ok && prev != addr.String() {
				return nil, fmt.Errorf("duplicate host name %q", name)
			}
			byFamily[addr.Is4()] = addr.String()
			records = append(records, hostRecord{ip: addr.String(), name: name, rrtype: rrtype})
		}
	}
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].ip != records[j].ip {
			return records[i].ip < records[j].ip
		}
		if records[i].name != records[j].name {
			return records[i].name < records[j].name
		}
		return records[i].rrtype < records[j].rrtype
	})

	var b strings.Builder
	b.WriteString(Header)
	for _, r := range records {
		fmt.Fprintf(&b, "local-data: %q\n", r.name+". IN "+r.rrtype+" "+r.ip)
	}
	return []byte(b.String()), nil
}
