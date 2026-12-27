// Package render renders deterministic configuration files for YasuraDNS.
//
// Bloomfilter manual zones are rendered into bloomfilter.conf using the
// syntax verified against patches/bloomfilter.patch and the pinned patched
// unbound-checkconf:
//
//	local-zone: "<normalized-fqdn>." bloomfilter
package render

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"yasuradns/internal/configstate"
	"yasuradns/internal/protection"
)

const (
	defaultBloomfilterSize      = "256m"
	defaultBloomfilterInterval  = "86400"
	defaultBloomfilterThreshold = "200"
	defaultBloomfilterRatelimit = "1000"
)

// bloomfilterSizePattern mirrors the Unbound memsize grammar accepted by the
// engine and the cache-size options.
var bloomfilterSizePattern = regexp.MustCompile(`^[0-9]+[kKmMgG]?$`)

type bloomfilterSettings struct {
	size      string
	interval  string
	threshold string
	ratelimit string
}

func resolveBloomfilterSettings(settings map[string]string) (bloomfilterSettings, error) {
	valueOr := func(key, def string) string {
		if v, ok := settings[key]; ok {
			if strings.TrimSpace(v) == "" {
				return ""
			}
			return v
		}
		return def
	}

	var out bloomfilterSettings
	var err error

	sizeRaw := valueOr("bloomfilter_size", defaultBloomfilterSize)
	out.size = strings.TrimSpace(sizeRaw)
	if _, _, err = BloomfilterMemoryBytes(out.size); err != nil {
		return bloomfilterSettings{}, fmt.Errorf("invalid bloomfilter_size value %q: %w", sizeRaw, err)
	}

	out.interval, err = positiveIntegerSetting("bloomfilter_interval", valueOr("bloomfilter_interval", defaultBloomfilterInterval))
	if err != nil {
		return bloomfilterSettings{}, err
	}
	out.threshold, err = positiveIntegerSetting("bloomfilter_threshold", valueOr("bloomfilter_threshold", defaultBloomfilterThreshold))
	if err != nil {
		return bloomfilterSettings{}, err
	}
	out.ratelimit, err = positiveIntegerSetting("bloomfilter_ratelimit", valueOr("bloomfilter_ratelimit", defaultBloomfilterRatelimit))
	if err != nil {
		return bloomfilterSettings{}, err
	}
	return out, nil
}

func positiveIntegerSetting(key, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", fmt.Errorf("invalid %s value %q: must be a positive integer", key, raw)
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return "", fmt.Errorf("invalid %s value %q: must be a positive integer", key, raw)
		}
	}
	n, err := strconv.ParseUint(v, 10, 31)
	if err != nil || n == 0 {
		return "", fmt.Errorf("invalid %s value %q: must be a positive integer", key, raw)
	}
	return v, nil
}

// ValidateBloomfilterSettings validates bloomfilter-* settings using the same
// defaults and rules as RenderOptions. Missing keys use defaults; present but
// empty, nonpositive or malformed values are rejected.
func ValidateBloomfilterSettings(settings map[string]string) error {
	_, err := resolveBloomfilterSettings(settings)
	return err
}

// BloomfilterMemoryBytes parses an Unbound memory size (bytes or k/m/g suffix,
// case-insensitive binary units) and returns the configured size in bytes plus
// the estimated total bitfield memory. The patched engine allocates two
// alternating bitfields of the configured size, so the estimate is 2*size.
func BloomfilterMemoryBytes(size string) (bytes uint64, estimate uint64, err error) {
	s := strings.TrimSpace(size)
	if s == "" {
		return 0, 0, fmt.Errorf("empty bloomfilter size")
	}
	if !bloomfilterSizePattern.MatchString(s) {
		return 0, 0, fmt.Errorf("invalid bloomfilter size %q", size)
	}

	mult := uint64(1)
	digits := s
	switch s[len(s)-1] {
	case 'k', 'K':
		mult = 1024
		digits = s[:len(s)-1]
	case 'm', 'M':
		mult = 1024 * 1024
		digits = s[:len(s)-1]
	case 'g', 'G':
		mult = 1024 * 1024 * 1024
		digits = s[:len(s)-1]
	}
	n, parseErr := strconv.ParseUint(digits, 10, 64)
	if parseErr != nil || n == 0 {
		return 0, 0, fmt.Errorf("bloomfilter size must be positive: %q", size)
	}
	if n > math.MaxUint64/mult {
		return 0, 0, fmt.Errorf("bloomfilter size too large: %q", size)
	}
	bytes = n * mult
	if bytes > math.MaxUint64/2 {
		return 0, 0, fmt.Errorf("bloomfilter size too large: %q", size)
	}
	return bytes, bytes * 2, nil
}

// NormalizeBloomfilterZone trims, lowercases and validates a manual
// bloomfilter zone. Wildcards, URLs, root, whitespace and invalid labels are
// rejected.
func NormalizeBloomfilterZone(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "." {
		return "", fmt.Errorf("invalid bloomfilter zone %q", raw)
	}
	zone, err := protection.NormalizeDomain(s)
	if err != nil {
		return "", fmt.Errorf("invalid bloomfilter zone %q: %w", raw, err)
	}
	return zone, nil
}

// RenderBloomfilter renders /etc/unbound/bloomfilter.conf. Manual zones are
// validated, normalized, sorted and emitted as local-zone bloomfilter
// declarations. With no manual zones the file contains only the generated
// header.
func RenderBloomfilter(zones []configstate.BloomfilterZone) ([]byte, error) {
	seen := make(map[string]struct{}, len(zones))
	normalized := make([]string, 0, len(zones))
	for _, z := range zones {
		zone, err := NormalizeBloomfilterZone(z.Zone)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[zone]; ok {
			return nil, fmt.Errorf("duplicate bloomfilter zone %q", zone)
		}
		seen[zone] = struct{}{}
		normalized = append(normalized, zone)
	}
	sort.Strings(normalized)

	var b strings.Builder
	b.WriteString(Header)
	for _, zone := range normalized {
		b.WriteString(`local-zone: "` + zone + `." bloomfilter` + "\n")
	}
	return []byte(b.String()), nil
}
