package helper

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"yasuradns/internal/fail2ban"
)

const (
	fail2banBin  = "/usr/bin/fail2ban-client"
	fail2banJail = "sshd"
)

type Fail2banStatusInput struct{}

// Fail2banStatusResult: Available=false means fail2ban is not installed
// (never a fake success). Active=false means installed but the jail is not running.
type Fail2banStatusResult struct {
	Available bool     `json:"available"`
	Reason    string   `json:"reason,omitempty"`
	Active    bool     `json:"active"`
	Banned    []string `json:"banned"`
	Bantime   int64    `json:"bantime"`
	Findtime  int64    `json:"findtime"`
	Maxretry  int64    `json:"maxretry"`
}

type Fail2banUnbanInput struct {
	IP string `json:"ip"`
}

type Fail2banUnbanResult struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	OK        bool   `json:"ok"`
}

type Fail2banApplyInput struct {
	Enabled   bool     `json:"enabled"`
	Bantime   string   `json:"bantime"`
	Findtime  string   `json:"findtime"`
	Maxretry  int      `json:"maxretry"`
	Whitelist []string `json:"whitelist"`
}

type Fail2banApplyResult struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	OK        bool   `json:"ok"`
}

const fail2banMissingReason = "fail2ban tidak terpasang"

func fail2banMissing(err error) bool {
	return errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist)
}

// fail2banProbe reports whether the client binary can be executed.
func (s *server) fail2banProbe(ctx context.Context) (bool, error) {
	out, err := s.deps.Env.Run(ctx, fail2banBin, "--version")
	if err != nil && fail2banMissing(err) {
		return false, nil
	}
	if err != nil {
		return false, &RemoteError{Code: "fail2ban_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	return true, nil
}

func (s *server) fail2banStatus(ctx context.Context, _ Fail2banStatusInput) (Fail2banStatusResult, error) {
	res := Fail2banStatusResult{Banned: []string{}}
	ok, err := s.fail2banProbe(ctx)
	if err != nil {
		return res, err
	}
	if !ok {
		res.Reason = fail2banMissingReason
		return res, nil
	}
	res.Available = true
	out, err := s.deps.Env.Run(ctx, fail2banBin, "status", fail2banJail)
	if err != nil {
		res.Reason = "jail sshd tidak aktif"
		return res, nil
	}
	res.Active = true
	res.Banned = fail2ban.ParseBanned(out)
	for key, dst := range map[string]*int64{"bantime": &res.Bantime, "findtime": &res.Findtime, "maxretry": &res.Maxretry} {
		v, err := s.fail2banGet(ctx, key)
		if err != nil {
			return res, &RemoteError{Code: "fail2ban_failed", Message: err.Error()}
		}
		*dst = v
	}
	return res, nil
}

func (s *server) fail2banGet(ctx context.Context, key string) (int64, error) {
	out, err := s.deps.Env.Run(ctx, fail2banBin, "get", fail2banJail, key)
	if err != nil {
		return 0, errors.New(strings.TrimSpace(out + " " + err.Error()))
	}
	v, err := fail2ban.ParseInt(out)
	if err != nil {
		return 0, errors.New("keluaran get " + key + " tidak valid: " + strings.TrimSpace(out))
	}
	return v, nil
}

func (s *server) fail2banUnban(ctx context.Context, in Fail2banUnbanInput) (Fail2banUnbanResult, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil || ip.Zone() != "" { // a zone may hold any character
		return Fail2banUnbanResult{}, &RemoteError{Code: "bad_request", Message: "alamat IP tidak valid"}
	}
	ok, err := s.fail2banProbe(ctx)
	if err != nil {
		return Fail2banUnbanResult{}, err
	}
	if !ok {
		return Fail2banUnbanResult{Reason: fail2banMissingReason}, nil
	}
	out, err := s.deps.Env.Run(ctx, fail2banBin, "set", fail2banJail, "unbanip", ip.Unmap().String())
	if err != nil {
		return Fail2banUnbanResult{Available: true}, &RemoteError{Code: "fail2ban_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	return Fail2banUnbanResult{Available: true, OK: true}, nil
}

// fail2banApplyConfig writes the jail file, validates with `fail2ban-client -t`,
// reloads and reads values back. Any failure restores the previous file (or
// removes the new one when none existed) and reloads again when it had reloaded.
func (s *server) fail2banApplyConfig(ctx context.Context, in Fail2banApplyInput) (Fail2banApplyResult, error) {
	set := fail2ban.Settings{Enabled: in.Enabled, Bantime: in.Bantime, Findtime: in.Findtime, Maxretry: in.Maxretry}
	content, err := fail2ban.Render(set, in.Whitelist)
	if err != nil {
		return Fail2banApplyResult{}, &RemoteError{Code: "bad_request", Message: err.Error()}
	}
	ok, err := s.fail2banProbe(ctx)
	if err != nil {
		return Fail2banApplyResult{}, err
	}
	if !ok {
		return Fail2banApplyResult{Reason: fail2banMissingReason}, nil
	}
	res := Fail2banApplyResult{Available: true}
	env, path := s.deps.Env, s.deps.Paths.Fail2banLocal()
	prev, rerr := env.ReadFile(path)
	existed := rerr == nil
	if existed {
		if err := env.WriteFileAtomic(path+".bak", prev, 0644); err != nil {
			return res, &RemoteError{Code: "fail2ban_apply_failed", Message: err.Error()}
		}
	}
	restore := func(reload bool) string {
		var msg []string
		if existed {
			if err := env.WriteFileAtomic(path, prev, 0644); err != nil {
				msg = append(msg, "restore gagal: "+err.Error())
			}
		} else if err := env.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			msg = append(msg, "restore gagal: "+err.Error())
		}
		if reload {
			if out, err := env.Run(ctx, fail2banBin, "reload"); err != nil {
				msg = append(msg, "reload setelah restore gagal: "+strings.TrimSpace(out+" "+err.Error()))
			}
		}
		return strings.Join(msg, "; ")
	}
	fail := func(code, msg string, reload bool) (Fail2banApplyResult, error) {
		if extra := restore(reload); extra != "" {
			msg += " (" + extra + ")"
		}
		return res, &RemoteError{Code: code, Message: msg}
	}

	if err := env.WriteFileAtomic(path, []byte(content), 0644); err != nil {
		return fail("fail2ban_apply_failed", err.Error(), false)
	}
	if out, err := env.Run(ctx, fail2banBin, "-t"); err != nil {
		return fail("fail2ban_validation_failed", strings.TrimSpace(out+" "+err.Error()), false)
	}
	if out, err := env.Run(ctx, fail2banBin, "reload"); err != nil {
		return fail("fail2ban_apply_failed", strings.TrimSpace(out+" "+err.Error()), true)
	}
	if in.Enabled {
		bt, _ := fail2ban.DurationSeconds(in.Bantime, true)
		ft, _ := fail2ban.DurationSeconds(in.Findtime, false)
		for key, want := range map[string]int64{"bantime": bt, "findtime": ft, "maxretry": int64(in.Maxretry)} {
			got, err := s.fail2banGet(ctx, key)
			if err != nil {
				return fail("fail2ban_verify_failed", err.Error(), true)
			}
			if got != want {
				return fail("fail2ban_verify_failed", key+": diharapkan "+strconv.FormatInt(want, 10)+", terbaca "+strconv.FormatInt(got, 10), true)
			}
		}
	}
	res.OK = true
	return res, nil
}
