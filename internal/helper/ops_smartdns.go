package helper

import (
	"context"
	"strconv"
	"strings"
)

const smartDNSUnit = "yasuradns-smartdns.service"

type SmartDNSApplyInput struct {
	Enabled bool `json:"enabled"`
}

type SmartDNSApplyResult struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// smartDNSApply (re)starts or stops the optional SmartDNS service. The unit only
// reports started once its port answers, so a rejected configuration fails here.
func (s *server) smartDNSApply(ctx context.Context, in SmartDNSApplyInput) (SmartDNSApplyResult, error) {
	run := func(args ...string) (string, error) {
		out, err := s.deps.Env.Run(ctx, s.systemctl(), args...)
		return strings.TrimSpace(out + " " + errText(err)), err
	}
	fail := func(msg string) (SmartDNSApplyResult, error) {
		return SmartDNSApplyResult{}, &RemoteError{Code: "smartdns_apply_failed", Message: msg}
	}
	if !in.Enabled {
		if out, err := run("disable", "--now", smartDNSUnit); err != nil && !unitMissingOutput(out) {
			return fail("SmartDNS gagal dihentikan: " + out)
		}
		return SmartDNSApplyResult{OK: true, Detail: "SmartDNS nonaktif"}, nil
	}
	if out, err := run("enable", smartDNSUnit); err != nil {
		if unitMissingOutput(out) {
			return fail("SmartDNS belum terpasang; jalankan ulang install.sh di server")
		}
		return fail("SmartDNS gagal diaktifkan: " + out)
	}
	// A cache saved to disk would keep serving answers made under the old rules.
	// Cleaning needs a stopped unit and is best effort: there may be no cache.
	_, _ = run("stop", smartDNSUnit)
	_, _ = run("clean", "--what=cache", smartDNSUnit)
	if out, err := run("start", smartDNSUnit); err != nil {
		if why := s.smartDNSRejection(ctx); why != "" {
			return fail("SmartDNS menolak konfigurasi: " + why)
		}
		return fail("SmartDNS gagal dijalankan (lihat journalctl -u yasuradns-smartdns; bila belum terunduh, jalankan ulang install.sh): " + out)
	}
	return SmartDNSApplyResult{OK: true, Detail: "SmartDNS aktif"}, nil
}

// smartDNSRejection finds the offending line of the configuration in the log.
func (s *server) smartDNSRejection(ctx context.Context) string {
	log, err := s.deps.Env.Run(ctx, "/usr/bin/journalctl", "-u", smartDNSUnit, "-n", "20", "-o", "cat", "--no-pager")
	if err != nil {
		return ""
	}
	path := s.deps.Paths.SmartDNSConf()
	_, rest, ok := strings.Cut(log, path+":")
	if !ok {
		return ""
	}
	n, err := strconv.Atoi(rest[:len(rest)-len(strings.TrimLeft(rest, "0123456789"))])
	conf, readErr := s.deps.Env.ReadFile(path)
	lines := strings.Split(string(conf), "\n")
	if err != nil || readErr != nil || n < 1 || n > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[n-1])
}
