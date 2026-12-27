package render

import (
	"fmt"
	"sort"
	"strings"

	"yasuradns/internal/configstate"
)

func RenderResolvers(resolvers []configstate.ParentResolver) ([]byte, error) {
	items := append([]configstate.ParentResolver(nil), resolvers...)
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Sort != items[j].Sort {
			return items[i].Sort < items[j].Sort
		}
		if items[i].ID != items[j].ID {
			return items[i].ID < items[j].ID
		}
		return items[i].Addr < items[j].Addr
	})
	var b strings.Builder
	b.WriteString(Header)
	if len(items) == 0 {
		return []byte(b.String()), nil
	}

	type addrEntry struct {
		addr string
		tls  bool
	}
	entries := make([]addrEntry, 0, len(items))
	seen := map[string]bool{}
	tls := false
	for _, r := range items {
		addr, useTLS, err := parseUpstream(r.Addr)
		if err != nil {
			return nil, fmt.Errorf("invalid parent resolver: %w", err)
		}
		key := addr
		if !strings.Contains(key, "@") {
			key += "@53"
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate parent resolver %q", addr)
		}
		seen[key] = true
		tls = tls || useTLS
		entries = append(entries, addrEntry{addr: addr, tls: useTLS})
	}

	b.WriteString("forward-zone:\n    name: \".\"\n")
	if tls {
		b.WriteString("    forward-tls-upstream: yes\n")
	}
	for _, e := range entries {
		fmt.Fprintf(&b, "    forward-addr: %q\n", e.addr)
	}
	return []byte(b.String()), nil
}
