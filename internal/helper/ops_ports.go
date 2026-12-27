package helper

import (
	"context"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/portchange"
)

const (
	ssBin    = "/usr/bin/ss"
	nginxBin = "/usr/sbin/nginx"
	sshdBin  = "/usr/sbin/sshd"
	// Debian/Ubuntu name the OpenSSH unit "ssh" ("sshd" is only an alias).
	sshUnit   = "ssh"
	nginxUnit = "nginx"
)

// portVerifyWait is the pause between listener checks after a reload (sshd
// re-executes asynchronously). Tests set it to zero.
var portVerifyWait = 300 * time.Millisecond

type PortStatusResult struct {
	Available  bool   `json:"available"`
	Reason     string `json:"reason,omitempty"`
	Web        int    `json:"web"` // 0 = vhost yasuradns not installed
	SSH        int    `json:"ssh"`
	WebManaged bool   `json:"web_managed"`
	SSHManaged bool   `json:"ssh_managed"` // port comes from yasuradns's drop-in
	Listeners  []int  `json:"listeners"`
}

type PortApplyInput struct {
	Kind string `json:"kind"`
	Port int    `json:"port"`
}

type PortApplyResult struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	OK        bool   `json:"ok"`
	OldPort   int    `json:"old_port"`
	NewPort   int    `json:"new_port"`
	// OldStillOpen: the old port remains because it is not defined by yasuradns's drop-in.
	OldStillOpen bool `json:"old_still_open"`
}

func (s *server) listeners(ctx context.Context) ([]int, error) {
	out, err := s.deps.Env.Run(ctx, ssBin, "-ltnH")
	if err != nil {
		if fail2banMissing(err) {
			return nil, err
		}
		return nil, &RemoteError{Code: "port_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	return portchange.ParseListeners(out), nil
}

func (s *server) portStatus(ctx context.Context) (PortStatusResult, error) {
	res := PortStatusResult{Listeners: []int{}}
	ls, err := s.listeners(ctx)
	if err != nil {
		var re *RemoteError
		if errors.As(err, &re) {
			return res, err
		}
		res.Reason = "perintah ss tidak tersedia"
		return res, nil
	}
	res.Available, res.Listeners = true, ls
	env, paths := s.deps.Env, s.deps.Paths
	if b, err := env.ReadFile(paths.NginxVhost()); err == nil {
		res.Web, res.WebManaged = portchange.VhostPort(string(b))
	}
	res.SSH = portchange.DefaultSSH
	if b, err := env.ReadFile(paths.SSHPortDropin()); err == nil {
		if p, ok := portchange.DropinPort(string(b)); ok {
			res.SSH, res.SSHManaged = p, true
		}
	}
	return res, nil
}

// portApply changes the yasuradns-owned nginx vhost or sshd drop-in: write, validate
// (nginx -t / sshd -t), reload, then verify through `ss`. Any failure restores
// the previous file and reloads again.
func (s *server) portApply(ctx context.Context, in PortApplyInput) (PortApplyResult, error) {
	st, err := s.portStatus(ctx)
	if err != nil {
		return PortApplyResult{}, err
	}
	res := PortApplyResult{NewPort: in.Port}
	if !st.Available {
		res.Reason = st.Reason
		return res, nil
	}
	if err := portchange.ValidatePortChange(in.Kind, in.Port, st.Listeners); err != nil {
		return res, &RemoteError{Code: "bad_request", Message: err.Error()}
	}
	env := s.deps.Env
	var path, bin, unit string
	var validate []string
	var ownedOld bool
	switch in.Kind {
	case portchange.KindWeb:
		if !st.WebManaged {
			res.Reason = "vhost nginx yasuradns belum terpasang"
			return res, nil
		}
		path, bin, unit, validate = s.deps.Paths.NginxVhost(), nginxBin, nginxUnit, []string{"-t"}
		res.OldPort, ownedOld = st.Web, true
	default:
		path, bin, unit, validate = s.deps.Paths.SSHPortDropin(), sshdBin, sshUnit, []string{"-t"}
		res.OldPort, ownedOld = st.SSH, st.SSHManaged
	}
	prev, rerr := env.ReadFile(path)
	existed := rerr == nil
	var content string
	if in.Kind == portchange.KindWeb {
		if content, err = portchange.RewriteVhost(string(prev), in.Port); err != nil {
			return res, &RemoteError{Code: "bad_request", Message: err.Error()}
		}
	} else {
		content = portchange.SSHDropin(in.Port)
	}
	res.Available = true
	res.OldStillOpen = !ownedOld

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
			if out, err := env.Run(ctx, s.systemctl(), "reload", unit); err != nil {
				msg = append(msg, "reload setelah restore gagal: "+strings.TrimSpace(out+" "+err.Error()))
			} else if ls, err := s.waitListeners(ctx, func(l []int) bool { return portchange.Has(l, res.OldPort) }); err != nil || !portchange.Has(ls, res.OldPort) {
				msg = append(msg, "port lama "+strconv.Itoa(res.OldPort)+" tidak terdeteksi setelah restore")
			}
		}
		return strings.Join(msg, "; ")
	}
	fail := func(code, msg string, reload bool) (PortApplyResult, error) {
		res.OK = false
		if extra := restore(reload); extra != "" {
			msg += " (" + extra + ")"
		}
		return res, &RemoteError{Code: code, Message: msg}
	}

	if err := env.WriteFileAtomic(path, []byte(content), 0644); err != nil {
		return fail("port_apply_failed", err.Error(), false)
	}
	if out, err := env.Run(ctx, bin, validate...); err != nil {
		if fail2banMissing(err) {
			restore(false)
			res.Available, res.Reason = false, filepathBase(bin)+" tidak terpasang"
			return res, nil
		}
		return fail("port_validation_failed", strings.TrimSpace(out+" "+err.Error()), false)
	}
	if out, err := env.Run(ctx, s.systemctl(), "reload", unit); err != nil {
		if fail2banMissing(err) {
			restore(false)
			res.Available, res.Reason = false, "systemctl tidak tersedia"
			return res, nil
		}
		return fail("port_apply_failed", strings.TrimSpace(out+" "+err.Error()), true)
	}
	ls, err := s.waitListeners(ctx, func(l []int) bool {
		return portchange.Has(l, in.Port) && (!ownedOld || !portchange.Has(l, res.OldPort))
	})
	if err != nil {
		return fail("port_verify_failed", err.Error(), true)
	}
	if !portchange.Has(ls, in.Port) {
		return fail("port_verify_failed", "port baru "+strconv.Itoa(in.Port)+" tidak listening setelah reload", true)
	}
	if ownedOld && portchange.Has(ls, res.OldPort) {
		return fail("port_verify_failed", "port lama "+strconv.Itoa(res.OldPort)+" masih listening setelah reload", true)
	}
	res.OK = true
	return res, nil
}

// waitListeners polls `ss` until done(listeners) or ~3s; returns the last reading.
func (s *server) waitListeners(ctx context.Context, done func([]int) bool) ([]int, error) {
	var ls []int
	for i := 0; i < 10; i++ {
		var err error
		if ls, err = s.listeners(ctx); err != nil {
			return nil, err
		}
		if done(ls) || portVerifyWait == 0 {
			return ls, nil
		}
		time.Sleep(portVerifyWait)
	}
	return ls, nil
}

func filepathBase(p string) string { return p[strings.LastIndex(p, "/")+1:] }
