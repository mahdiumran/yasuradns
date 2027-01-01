package helper

import (
	"context"
	"strconv"
	"strings"
)

const (
	smartDNSUnit = "yasuradns-smartdns.service"
	// smartDNSLog is LogNamespace= in the unit.
	smartDNSLog = "yasuradns-smartdns"
)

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
		return fail("SmartDNS gagal dijalankan (lihat journalctl --namespace=+yasuradns-smartdns -u yasuradns-smartdns; bila belum terunduh, jalankan ulang install.sh): " + out)
	}
	return SmartDNSApplyResult{OK: true, Detail: "SmartDNS aktif"}, nil
}

type SmartDNSMaintainInput struct {
	Action string `json:"action"` // restart|clear-cache|clear-log
}

// smartDNSMaintain never changes whether SmartDNS is on: that belongs to Apply.
func (s *server) smartDNSMaintain(ctx context.Context, in SmartDNSMaintainInput) (SmartDNSApplyResult, error) {
	fail := func(msg string) (SmartDNSApplyResult, error) {
		return SmartDNSApplyResult{}, &RemoteError{Code: "smartdns_maintain_failed", Message: msg}
	}
	if in.Action == "clear-log" {
		// Only a running journal can close its current file, and only closed files
		// can be removed.
		if out, err := s.deps.Env.Run(ctx, s.systemctl(), "start", "systemd-journald@"+smartDNSLog+".service"); err != nil {
			return fail("log SmartDNS tidak bisa dibuka: " + strings.TrimSpace(out+" "+errText(err)))
		}
		if out, err := s.deps.Env.Run(ctx, "/usr/bin/journalctl", "--namespace="+smartDNSLog, "--rotate", "--vacuum-size=1"); err != nil {
			return fail("log SmartDNS gagal dihapus: " + strings.TrimSpace(out+" "+errText(err)))
		}
		return SmartDNSApplyResult{OK: true, Detail: "log SmartDNS dihapus"}, nil
	}
	if in.Action != "restart" && in.Action != "clear-cache" {
		return fail("aksi tidak dikenal")
	}
	if _, err := s.deps.Env.Run(ctx, s.systemctl(), "is-enabled", "--quiet", smartDNSUnit); err != nil {
		return fail("SmartDNS sedang nonaktif; nyalakan di menu SmartDNS, lalu terapkan")
	}
	if in.Action == "clear-cache" {
		return s.smartDNSApply(ctx, SmartDNSApplyInput{Enabled: true}) // starts with an empty cache
	}
	if out, err := s.deps.Env.Run(ctx, s.systemctl(), "restart", smartDNSUnit); err != nil {
		return fail("SmartDNS gagal di-restart: " + strings.TrimSpace(out+" "+errText(err)+" "+s.smartDNSRejection(ctx)))
	}
	return SmartDNSApplyResult{OK: true, Detail: "SmartDNS aktif"}, nil
}

// smartDNSRejection finds the offending line of the configuration in the log.
func (s *server) smartDNSRejection(ctx context.Context) string {
	log, err := s.deps.Env.Run(ctx, "/usr/bin/journalctl", "-u", smartDNSUnit, "--namespace=+"+smartDNSLog, "-n", "20", "-o", "cat", "--no-pager")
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
