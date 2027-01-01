package helper

import (
	"context"
	"errors"
	"strings"
	"testing"

	"yasuradns/internal/apply"
)

type smartDNSEnv struct {
	apply.SimulatedEnv
	fail map[string]string // systemctl verb -> output
	ran  []string
}

func (e *smartDNSEnv) Run(_ context.Context, _ string, args ...string) (string, error) {
	if args[0] != "-u" {
		e.ran = append(e.ran, strings.Join(args, " "))
	}
	if out, ok := e.fail[args[0]]; ok {
		return out, errors.New("exit status 1")
	}
	if args[0] == "-u" {
		return "load config failed.\nprocess config failed at '/etc/yasuradns-smartdns.conf:2'.\n", nil
	}
	return "", nil
}

func (e *smartDNSEnv) ReadFile(string) ([]byte, error) { return []byte("bind x\ncname oops\n"), nil }

func TestSmartDNSApply(t *testing.T) {
	const missing = "Failed: Unit file yasuradns-smartdns.service does not exist."
	for _, c := range []struct {
		name    string
		enabled bool
		fail    map[string]string
		wantErr string
		ran     string
	}{
		{"on", true, nil, "", "enable yasuradns-smartdns.service;stop yasuradns-smartdns.service;clean --what=cache yasuradns-smartdns.service;start yasuradns-smartdns.service"},
		{"off", false, nil, "", "disable --now yasuradns-smartdns.service"},
		{"off, never installed", false, map[string]string{"disable": missing}, "", "disable --now yasuradns-smartdns.service"},
		{"on, never installed", true, map[string]string{"enable": missing}, "belum terpasang", "enable yasuradns-smartdns.service"},
		{"bad config", true, map[string]string{"start": "Job failed"}, "menolak konfigurasi: cname oops", "enable yasuradns-smartdns.service;stop yasuradns-smartdns.service;clean --what=cache yasuradns-smartdns.service;start yasuradns-smartdns.service"},
		{"no binary", true, map[string]string{"start": "Job failed", "-u": "no log"}, "install.sh", "enable yasuradns-smartdns.service;stop yasuradns-smartdns.service;clean --what=cache yasuradns-smartdns.service;start yasuradns-smartdns.service"},
		{"stuck", false, map[string]string{"disable": "timeout"}, "gagal dihentikan", "disable --now yasuradns-smartdns.service"},
	} {
		env := &smartDNSEnv{fail: c.fail}
		res, err := (&server{deps: Deps{Env: env}}).smartDNSApply(context.Background(), SmartDNSApplyInput{Enabled: c.enabled})
		if c.wantErr == "" && (err != nil || !res.OK) || c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: %+v %v", c.name, res, err)
		}
		if got := strings.Join(env.ran, ";"); got != c.ran {
			t.Errorf("%s ran %q", c.name, got)
		}
	}
}

func TestSmartDNSMaintain(t *testing.T) {
	const unit = "yasuradns-smartdns.service"
	for _, c := range []struct {
		action  string
		fail    map[string]string
		wantErr string
		ran     string
	}{
		{"restart", nil, "", "is-enabled --quiet " + unit + ";restart " + unit},
		{"clear-cache", nil, "", "is-enabled --quiet " + unit + ";enable " + unit + ";stop " + unit + ";clean --what=cache " + unit + ";start " + unit},
		{"clear-log", nil, "", "start systemd-journald@yasuradns-smartdns.service;--namespace=yasuradns-smartdns --rotate --vacuum-size=1"},
		{"restart", map[string]string{"is-enabled": ""}, "nonaktif", "is-enabled --quiet " + unit},
		{"clear-cache", map[string]string{"is-enabled": ""}, "nonaktif", "is-enabled --quiet " + unit},
		{"restart", map[string]string{"restart": "Job failed"}, "cname oops", "is-enabled --quiet " + unit + ";restart " + unit},
		{"clear-log", map[string]string{"--namespace=yasuradns-smartdns": "denied"}, "denied", "start systemd-journald@yasuradns-smartdns.service;--namespace=yasuradns-smartdns --rotate --vacuum-size=1"},
		{"stop", nil, "tidak dikenal", ""},
	} {
		env := &smartDNSEnv{fail: c.fail}
		res, err := (&server{deps: Deps{Env: env}}).smartDNSMaintain(context.Background(), SmartDNSMaintainInput{Action: c.action})
		if c.wantErr == "" && (err != nil || !res.OK) || c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: %+v %v", c.action, res, err)
		}
		if got := strings.Join(env.ran, ";"); got != c.ran {
			t.Errorf("%s ran %q", c.action, got)
		}
	}
}
