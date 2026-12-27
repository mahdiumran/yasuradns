package helper

import (
	"context"
	"sort"
	"strings"

	"yasuradns/internal/protection"
)

type UnboundZonesInput struct{}

type UnboundZone struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type UnboundZonesResult struct {
	Zones []UnboundZone `json:"zones"`
	Raw   string        `json:"raw,omitempty"`
}

type UnboundZoneRemoveInput struct {
	Zone string `json:"zone"`
}

type UnboundZoneRemoveResult struct {
	OK      bool   `json:"ok"`
	Zone    string `json:"zone"`
	Removed bool   `json:"removed"`
}

func (s *server) unboundZonesList(ctx context.Context, _ UnboundZonesInput) (UnboundZonesResult, error) {
	out, err := s.deps.Env.Run(ctx, s.control(), "list_local_zones")
	if err != nil {
		return UnboundZonesResult{}, &RemoteError{Code: "unbound_control_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	return UnboundZonesResult{Zones: parseUnboundZones(out), Raw: strings.TrimSpace(out)}, nil
}

func (s *server) unboundZoneRemove(ctx context.Context, in UnboundZoneRemoveInput) (UnboundZoneRemoveResult, error) {
	normalized, err := protection.NormalizeDomain(in.Zone)
	if err != nil || normalized == "" || strings.Contains(normalized, "*") {
		msg := "zone tidak valid"
		if err != nil {
			msg = err.Error()
		}
		return UnboundZoneRemoveResult{}, &RemoteError{Code: "bad_request", Message: msg}
	}
	fqdn := normalized + "."
	out, err := s.deps.Env.Run(ctx, s.control(), "local_zone_remove", fqdn)
	if err != nil {
		return UnboundZoneRemoveResult{}, &RemoteError{Code: "unbound_zone_remove_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	raw, err := s.deps.Env.Run(ctx, s.control(), "list_local_zones")
	if err != nil {
		return UnboundZoneRemoveResult{}, &RemoteError{Code: "unbound_zone_remove_failed", Message: strings.TrimSpace(raw + " " + err.Error())}
	}
	for _, z := range parseUnboundZones(raw) {
		if strings.TrimSuffix(strings.ToLower(z.Name), ".") == normalized {
			return UnboundZoneRemoveResult{}, &RemoteError{Code: "unbound_zone_remove_failed", Message: "zone " + fqdn + " masih ada setelah penghapusan"}
		}
	}
	return UnboundZoneRemoveResult{OK: true, Zone: fqdn, Removed: true}, nil
}

// parseUnboundZones accepts both the human `zone. type` listing and
// key/value forms such as `zone=example.com. type=static`.
func parseUnboundZones(raw string) []UnboundZone {
	out := []UnboundZone{}
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "ok") {
			continue
		}
		var name, typ string
		if strings.Contains(line, "type=") {
			for _, field := range strings.Fields(line) {
				field = strings.Trim(field, `",`)
				switch {
				case strings.HasPrefix(field, "zone="):
					name = strings.TrimPrefix(field, "zone=")
				case strings.HasPrefix(field, "type="):
					typ = strings.TrimPrefix(field, "type=")
				}
			}
			if name == "" {
				fields := strings.Fields(line)
				if len(fields) > 0 && !strings.Contains(fields[0], "=") {
					name = strings.Trim(fields[0], `",`)
				}
			}
		} else {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			name, typ = fields[0], fields[1]
		}
		name = strings.Trim(name, `",`)
		typ = strings.Trim(typ, `",`)
		if name == "" || typ == "" {
			continue
		}
		key := name + "\x00" + typ
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, UnboundZone{Name: name, Type: typ})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Type < out[j].Type
	})
	return out
}
