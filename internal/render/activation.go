package render

import (
	"sort"
	"strings"

	"yasuradns/internal/configstate"
)

type Activation struct {
	Kind    string   `json:"kind"` // none|reload|restart
	Reasons []string `json:"reasons,omitempty"`
}

var restartKeys = []string{
	"dnssec", "safesearch", "do_ip6", "do-ip6", "refuse_any", "refuse-any",
	"module-config", "module_config",
	"cache_msg", "cache_rrset", "cache_key", "cache_neg", "cache_infra",
	"verbosity", "log_level", "logfile", "listener", "port",
	"tproxy_enabled", "ip_transparent", "interface_automatic", "udp_connect",
	"ip-transparent", "interface-automatic", "udp-connect",
	"bloomfilter_size", "bloomfilter_interval",
	"bloomfilter_threshold", "bloomfilter_ratelimit", "extended_statistics",
	"query_streaming_enabled", "snmp_community", "snmp_enabled",
	"hosts", "host_entries", "smartdns_enabled", "smartdns_mode",
}

var restartPrefixes = []string{"cache_", "bloomfilter_", "snmp_"}

func Classify(oldState, newState configstate.State) (Activation, error) {
	oldS := cloneSettings(oldState.Settings)
	newS := cloneSettings(newState.Settings)
	delete(oldS, "draft_revision")
	delete(oldS, "applied_revision")
	delete(newS, "draft_revision")
	delete(newS, "applied_revision")

	seen := map[string]bool{}
	addReason := func(k string) {
		if !seen[k] {
			seen[k] = true
			// Reasons are appended directly; sort below.
		}
	}
	var reasons []string
	for _, k := range restartKeys {
		if oldS[k] != newS[k] {
			before := len(seen)
			addReason(k)
			if len(seen) != before {
				reasons = append(reasons, k)
			}
		}
	}
	keys := make([]string, 0, len(oldS)+len(newS))
	for k := range oldS {
		keys = append(keys, k)
	}
	for k := range newS {
		if _, ok := oldS[k]; !ok {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		if oldS[k] == newS[k] {
			continue
		}
		for _, prefix := range restartPrefixes {
			if strings.HasPrefix(k, prefix) {
				before := len(seen)
				addReason(k)
				if len(seen) != before {
					reasons = append(reasons, k)
				}
				break
			}
		}
	}
	sort.Strings(reasons)
	if len(reasons) > 0 {
		return Activation{Kind: "restart", Reasons: reasons}, nil
	}
	// Compare entities/settings excluding revision counters.
	oldCopy, newCopy := oldState, newState
	oldCopy.Settings = oldS
	newCopy.Settings = newS
	if stateEqual(oldCopy, newCopy) {
		return Activation{Kind: "none"}, nil
	}
	return Activation{Kind: "reload"}, nil
}

func cloneSettings(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func stateEqual(a, b configstate.State) bool {
	return canonicalJSON(a) == canonicalJSON(b)
}

func canonicalJSON(s configstate.State) string {
	// Render is the deterministic canonicalization of state for config files.
	p := Paths{}
	files, err := Render(s, p)
	if err != nil {
		return "err:" + err.Error()
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out string
	for _, k := range keys {
		out += k + "\n" + string(files[k]) + "\n"
	}
	return out
}

// WithFileChanges upgrades "none" to "reload" when the settings are equal but the
// rendered files differ from disk (a template change after an upgrade); otherwise
// apply would skip the write and the change would stay pending forever.
func WithFileChanges(a Activation, filesChanged bool) Activation {
	if a.Kind == "none" && filesChanged {
		return Activation{Kind: "reload"}
	}
	return a
}
