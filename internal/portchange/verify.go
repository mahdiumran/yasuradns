package portchange

import (
	"sort"
	"strconv"
	"strings"
)

// ParseListeners extracts local listening ports from `ss -ltnH` output
// (column 4 is the local address, e.g. 0.0.0.0:53, [::]:22, *:40443).
func ParseListeners(out string) []int {
	seen := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		i := strings.LastIndex(f[3], ":")
		if i < 0 {
			continue
		}
		if p, err := strconv.Atoi(f[3][i+1:]); err == nil {
			seen[p] = true
		}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

func Has(ports []int, p int) bool {
	for _, x := range ports {
		if x == p {
			return true
		}
	}
	return false
}
