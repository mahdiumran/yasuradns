package render

import (
	"fmt"
	"strconv"
	"strings"

	"yasuradns/internal/configstate"
)

var boolKeys = []string{
	"dnssec", "safesearch", "do_ip6", "refuse_any", "tproxy_enabled",
	"extended_statistics", "query_streaming_enabled", "snmp_enabled",
	"val_permissive_mode", "local_root_zones",
	"smartdns_enabled", "smartdns_dualstack", "smartdns_prefetch", "smartdns_serve_expired",
	"smartdns_cache_persist", "smartdns_block_https",
}

var cacheDirectives = []struct {
	key       string
	directive string
	def       string
}{
	{"cache_msg", "msg-cache-size", "256m"},
	{"cache_rrset", "rrset-cache-size", "640m"},
	{"cache_key", "key-cache-size", "256m"},
	{"cache_neg", "neg-cache-size", "120m"},
	{"cache_infra", "infra-cache-numhosts", "400000"},
}

// SettingBloomfilterSupported is "no" when the installed engine was found to
// lack bloomfilter support; absent means the patched product engine.
const SettingBloomfilterSupported = "bloomfilter_supported"

// BloomfilterEnabled reports whether bloomfilter directives may be rendered.
func BloomfilterEnabled(settings map[string]string) bool {
	return settingBool(settings, SettingBloomfilterSupported, true)
}

// RenderOptions renders the managed server options that are included in
// unbound.conf. The caller supplies the enclosing server: section.
func RenderOptions(s configstate.State) ([]byte, error) {
	for _, key := range boolKeys {
		if err := validateBoolSetting(s.Settings, key); err != nil {
			return nil, err
		}
	}
	bloom, err := resolveBloomfilterSettings(s.Settings)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString("    do-ip6: " + yesNo(settingBool(s.Settings, "do_ip6", true)) + "\n")
	b.WriteString("    deny-any: " + yesNo(settingBool(s.Settings, "refuse_any", false)) + "\n")
	b.WriteString("    extended-statistics: " + yesNo(settingBool(s.Settings, "extended_statistics", true)) + "\n")
	if settingBool(s.Settings, "tproxy_enabled", false) {
		b.WriteString("    ip-transparent: yes\n")
	}
	if settingBool(s.Settings, "val_permissive_mode", false) {
		// Bogus DNSSEC answers are still returned (marked), never SERVFAIL.
		b.WriteString("    val-permissive-mode: yes\n")
	}
	b.WriteString("    udp-connect: no\n")

	for _, c := range cacheDirectives {
		v := strings.TrimSpace(s.Settings[c.key])
		if v == "" {
			v = c.def
		}
		allowSuffix := c.key != "cache_infra"
		if !validCacheValue(v, allowSuffix) {
			return nil, fmt.Errorf("invalid %s value %q", c.key, v)
		}
		fmt.Fprintf(&b, "    %s: %s\n", c.directive, v)
	}

	if BloomfilterEnabled(s.Settings) {
		b.WriteString("    bloomfilter-size: " + bloom.size + "\n")
		b.WriteString("    bloomfilter-interval: " + bloom.interval + "\n")
		b.WriteString("    bloomfilter-threshold: " + bloom.threshold + "\n")
		b.WriteString("    bloomfilter-ratelimit: " + bloom.ratelimit + "\n")
	}
	return []byte(b.String()), nil
}

func validCacheValue(s string, allowSuffix bool) bool {
	if s == "" {
		return false
	}
	digits := s
	last := s[len(s)-1]
	if last == 'k' || last == 'K' || last == 'm' || last == 'M' || last == 'g' || last == 'G' {
		if !allowSuffix {
			return false
		}
		digits = s[:len(s)-1]
	}
	if !isDecimalDigits(digits) {
		return false
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	return err == nil && n > 0
}

func isDecimalDigits(s string) bool {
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

func validateBoolSetting(m map[string]string, key string) error {
	v, ok := m[key]
	if !ok || strings.TrimSpace(v) == "" {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "no", "true", "false", "1", "0", "on", "off":
		return nil
	default:
		return fmt.Errorf("invalid boolean setting %s=%q", key, v)
	}
}
