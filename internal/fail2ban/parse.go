package fail2ban

import (
	"net/netip"
	"strconv"
	"strings"
)

// ParseBanned extracts the IPs from `fail2ban-client status <jail>` output.
// An empty "Banned IP list:" yields an empty (non-nil) slice.
func ParseBanned(out string) []string {
	res := []string{}
	for _, line := range strings.Split(out, "\n") {
		_, rest, ok := strings.Cut(line, "Banned IP list:")
		if !ok {
			continue
		}
		for _, tok := range strings.Fields(rest) {
			if a, err := netip.ParseAddr(tok); err == nil {
				res = append(res, a.String())
			}
		}
	}
	return res
}

// ParseInt reads the integer printed by `fail2ban-client get <jail> <key>`.
func ParseInt(out string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(out), 10, 64)
}
