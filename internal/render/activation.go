package render

import (
	"sort"

	"dnsku/internal/configstate"
)

type Activation struct {
	Kind    string   `json:"kind"` // none|reload|restart
	Reasons []string `json:"reasons,omitempty"`
}

var restartKeys = []string{
	"dnssec", "safesearch", "do_ip6", "refuse_any", "module-config",
	"cache_msg", "cache_rrset", "cache_key", "cache_neg", "cache_infra",
	"verbosity", "log_level", "logfile", "listener", "port",
	"tproxy_enabled", "bloomfilter_size", "bloomfilter_interval",
	"bloomfilter_threshold", "bloomfilter_ratelimit", "extended_statistics",
	"query_streaming_enabled", "snmp_community",
}

func Classify(oldState, newState configstate.State) (Activation, error) {
	oldS := cloneSettings(oldState.Settings)
	newS := cloneSettings(newState.Settings)
	delete(oldS, "draft_revision")
	delete(oldS, "applied_revision")
	delete(newS, "draft_revision")
	delete(newS, "applied_revision")
	var reasons []string
	for _, k := range restartKeys {
		if oldS[k] != newS[k] {
			reasons = append(reasons, k)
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
