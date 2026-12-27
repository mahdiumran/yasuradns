package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	PinnedVersion           = "1.26.0"
	PinnedSeries            = "1.26."
	DirectiveFilterDB       = "filter-database"
	DirectiveBloomSize      = "bloomfilter-size"
	DirectiveBloomInterval  = "bloomfilter-interval"
	DirectiveBloomThreshold = "bloomfilter-threshold"
	DirectiveBloomRateLimit = "bloomfilter-ratelimit"
)

// Runner is the typed command execution boundary shared with the apply engine.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// Support describes the capabilities of an Unbound binary prefix.
type Support struct {
	Version        string   `json:"version"`
	FilterDatabase bool     `json:"filter_database"`
	Bloomfilter    bool     `json:"bloomfilter"`
	CheckconfOK    bool     `json:"checkconf_ok"`
	Details        []string `json:"details,omitempty"`
}

// UnsupportedError is returned when a binary lacks a required YasuraDNS
// engine capability. Support is still populated for diagnostics.
type UnsupportedError struct {
	Support Support
}

func (e *UnsupportedError) Error() string {
	if len(e.Support.Details) > 0 {
		return "engine_unsupported: " + strings.Join(e.Support.Details, "; ")
	}
	return "engine_unsupported: required directives are missing"
}

// Checker verifies the installed or candidate Unbound binaries without any
// shell invocation.
type Checker struct {
	Runner       Runner
	UnboundBin   string
	CheckconfBin string
	ControlBin   string
	Timeout      time.Duration
}

func NewChecker(r Runner) *Checker {
	return &Checker{
		Runner:       r,
		UnboundBin:   "/usr/local/sbin/unbound",
		CheckconfBin: "/usr/local/sbin/unbound-checkconf",
		ControlBin:   "/usr/local/sbin/unbound-control",
		Timeout:      10 * time.Second,
	}
}

func (c Checker) withDefaults() Checker {
	if c.Runner == nil {
		return c
	}
	if c.UnboundBin == "" {
		c.UnboundBin = "/usr/local/sbin/unbound"
	}
	if c.CheckconfBin == "" {
		c.CheckconfBin = "/usr/local/sbin/unbound-checkconf"
	}
	if c.ControlBin == "" {
		c.ControlBin = "/usr/local/sbin/unbound-control"
	}
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	return c
}

var versionLineRE = regexp.MustCompile(`(?m)\bVersion\s+(-?[0-9][^\s]*)`)

// ParseVersion extracts the version from `unbound -V` output.
func ParseVersion(out string) string {
	m := versionLineRE.FindStringSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func truncateDetail(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 500 {
		return s[:500] + "..."
	}
	return s
}

func (c Checker) run(ctx context.Context, name string, args ...string) (string, error) {
	rctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	return c.Runner.Run(rctx, name, args...)
}

func (c Checker) checkVersion(ctx context.Context, sup *Support) bool {
	out, err := c.run(ctx, c.UnboundBin, "-V")
	if err != nil {
		sup.Details = append(sup.Details, "unbound -V gagal: "+truncateDetail(out+" "+err.Error()))
		return false
	}
	sup.Version = ParseVersion(out)
	if sup.Version == "" {
		sup.Details = append(sup.Details, "unbound -V tidak memuat baris Version")
		return false
	}
	if !strings.HasPrefix(sup.Version, PinnedSeries) {
		sup.Details = append(sup.Details, fmt.Sprintf("versi Unbound %s tidak didukung (wajib 1.26.x)", sup.Version))
		return false
	}
	return true
}

func baseConfig(dir string) string {
	return fmt.Sprintf(`server:
    interface: 127.0.0.1
    port: 15353
    do-ip6: no
    username: ""
    directory: "%s"
    chroot: ""
    pidfile: "%s/unbound.pid"
    logfile: ""
    use-syslog: no
    module-config: "iterator"
`, dir, dir)
}

func probeConfig(dir, kind string) string {
	base := baseConfig(dir)
	switch kind {
	case "filter":
		return base + fmt.Sprintf(`    filter-database: "%s/blacklist.db"
`, dir)
	case "bloom":
		return base + fmt.Sprintf(`    bloomfilter-size: 1k
    bloomfilter-interval: 86400
    bloomfilter-threshold: 200
    bloomfilter-ratelimit: 1000
    local-zone: "example.invalid." bloomfilter
`)
	default:
		return base
	}
}

func (c Checker) probe(ctx context.Context, dir, kind string) error {
	path := filepath.Join(dir, "probe-"+kind+".conf")
	conf := probeConfig(dir, kind)
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		return err
	}
	out, err := c.run(ctx, c.CheckconfBin, path)
	if err != nil {
		msg := truncateDetail(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s ditolak unbound-checkconf: %s", kind, msg)
	}
	return nil
}

// Check runs `unbound -V` and separate unbound-checkconf probes for
// filter-database and all bloomfilter directives. It returns an
// UnsupportedError if either feature is absent.
func (c Checker) Check(ctx context.Context) (Support, error) {
	c = c.withDefaults()
	var sup Support
	if c.Runner == nil {
		sup.Details = append(sup.Details, "runner belum dikonfigurasi")
		return sup, &UnsupportedError{Support: sup}
	}
	versionOK := c.checkVersion(ctx, &sup)

	dir, err := os.MkdirTemp("", "yasuradns-engine-check-*")
	if err != nil {
		return sup, fmt.Errorf("create engine check dir: %w", err)
	}
	defer os.RemoveAll(dir)

	filterErr := c.probe(ctx, dir, "filter")
	sup.FilterDatabase = filterErr == nil
	if filterErr != nil {
		sup.Details = append(sup.Details, filterErr.Error())
	}
	bloomErr := c.probe(ctx, dir, "bloom")
	sup.Bloomfilter = bloomErr == nil
	if bloomErr != nil {
		sup.Details = append(sup.Details, bloomErr.Error())
	}
	sup.CheckconfOK = sup.FilterDatabase && sup.Bloomfilter
	if !versionOK || !sup.CheckconfOK {
		if len(sup.Details) == 0 {
			sup.Details = append(sup.Details, "dukungan direktif wajib tidak lengkap")
		}
		return sup, &UnsupportedError{Support: sup}
	}
	return sup, nil
}

// Supervision reports the effective systemd unit properties for unbound.service.
type Supervision struct {
	Unit                   string   `json:"unit"`
	ActiveState            string   `json:"active_state"`
	SubState               string   `json:"sub_state"`
	UnitFileState          string   `json:"unit_file_state"`
	Restart                string   `json:"restart"`
	RestartUSec            string   `json:"restart_usec"`
	StartLimitIntervalUSec string   `json:"start_limit_interval_usec"`
	StartLimitBurst        string   `json:"start_limit_burst"`
	Active                 bool     `json:"active"`
	Enabled                bool     `json:"enabled"`
	RestartAlways          bool     `json:"restart_always"`
	Bounded                bool     `json:"bounded"`
	Supervised             bool     `json:"supervised"`
	Details                []string `json:"details,omitempty"`
}

func parseShow(out string) map[string]string {
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		props[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return props
}

func positiveLimit(v string) bool {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" || v == "0" || v == "0s" || v == "0us" || v == "infinity" {
		return false
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n > 0
	}
	return true
}

// CheckSupervision reads effective unit properties via a typed systemctl show.
// It requires the unit to be active, enabled, Restart=always and bounded by a
// positive start-limit interval and burst.
func (c Checker) CheckSupervision(ctx context.Context) (Supervision, error) {
	c = c.withDefaults()
	sup := Supervision{Unit: "unbound.service"}
	if c.Runner == nil {
		sup.Details = append(sup.Details, "runner belum dikonfigurasi")
		return sup, errors.New("supervision runner not configured")
	}
	out, err := c.run(ctx, "/usr/bin/systemctl", "show",
		"-p", "LoadState",
		"-p", "UnitFileState",
		"-p", "ActiveState",
		"-p", "SubState",
		"-p", "Restart",
		"-p", "RestartUSec",
		"-p", "StartLimitIntervalUSec",
		"-p", "StartLimitBurst",
		"unbound.service")
	if err != nil {
		sup.Details = append(sup.Details, "systemctl show gagal: "+truncateDetail(out+" "+err.Error()))
		return sup, fmt.Errorf("systemctl show unbound.service: %w", err)
	}
	props := parseShow(out)
	sup.ActiveState = props["ActiveState"]
	sup.SubState = props["SubState"]
	sup.UnitFileState = props["UnitFileState"]
	sup.Restart = props["Restart"]
	sup.RestartUSec = props["RestartUSec"]
	sup.StartLimitIntervalUSec = props["StartLimitIntervalUSec"]
	sup.StartLimitBurst = props["StartLimitBurst"]
	sup.Active = sup.ActiveState == "active" && (sup.SubState == "" || sup.SubState == "running")
	sup.Enabled = sup.UnitFileState == "enabled"
	sup.RestartAlways = sup.Restart == "always"
	sup.Bounded = positiveLimit(sup.StartLimitIntervalUSec) && positiveLimit(sup.StartLimitBurst)
	sup.Supervised = sup.Active && sup.Enabled && sup.RestartAlways && sup.Bounded
	if !sup.Active {
		sup.Details = append(sup.Details, "unbound.service tidak active/running")
	}
	if !sup.Enabled {
		sup.Details = append(sup.Details, "unbound.service tidak enabled")
	}
	if !sup.RestartAlways {
		sup.Details = append(sup.Details, "Restart bukan always")
	}
	if !sup.Bounded {
		sup.Details = append(sup.Details, "start-limit tidak dibatasi")
	}
	return sup, nil
}
