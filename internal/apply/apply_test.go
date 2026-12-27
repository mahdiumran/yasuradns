package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/configstate"
	"yasuradns/internal/render"
)

func applyState(ips ...string) configstate.State {
	st := configstate.State{Settings: map[string]string{"dnssec": "yes", "safesearch": "no", "do_ip6": "yes"}}
	for _, ip := range ips {
		fam := "v4"
		if strings.Contains(ip, ":") {
			fam = "v6"
		}
		st.Lamanlabuh = append(st.Lamanlabuh, configstate.LamanlabuhIP{IP: ip, Family: fam, Enabled: true})
	}
	return st
}

func newTestService(t *testing.T, env *SimulatedEnv, opts Options) (*Service, render.Paths, string) {
	t.Helper()
	root := t.TempDir()
	paths := render.Paths{Root: root}
	if opts.StagingDir == "" {
		opts.StagingDir = filepath.Join(t.TempDir(), "staging")
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Unix(1700000000, 0) }
	}
	opts.AllowTakeover = true
	return New(env, opts), paths, root
}

func writeExisting(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestApplyHappyReload(t *testing.T) {
	env := &SimulatedEnv{}
	staging := t.TempDir()
	svc, paths, _ := newTestService(t, env, Options{StagingDir: staging})
	writeExisting(t, paths.UnboundConf(), render.Header+"server:\n")
	var steps []Step
	res, err := svc.Apply(context.Background(), Request{
		Revision:      2,
		State:         applyState("10.10.10.10"),
		PreviousState: applyState(),
		Paths:         paths,
	}, func(s Step) { steps = append(steps, s) })
	if err != nil {
		t.Fatal(err)
	}
	if res.Activation != "reload" || res.Health != "skipped" || res.RolledBack {
		t.Fatalf("%+v", res)
	}
	// unbound-checkconf refuses a staged logfile: whose directory is missing.
	if m, _ := filepath.Glob(filepath.Join(staging, "rev-*/var/log")); len(m) != 1 {
		t.Fatal("no staged log directory")
	}
	if len(steps) < 5 {
		t.Fatalf("steps=%+v", steps)
	}
	if !env.Ran("unbound-control", "reload") {
		t.Fatalf("commands=%v", env.Commands)
	}
	if env.Ran("systemctl", "restart", "unbound") {
		t.Fatal("unexpected restart")
	}
	b, err := os.ReadFile(paths.LamanlabuhConf())
	if err != nil || !strings.Contains(string(b), "10.10.10.10") {
		t.Fatalf("b=%s err=%v", b, err)
	}
}

func TestApplyStartsUnboundWhenNotRunning(t *testing.T) {
	for _, crashes := range []bool{false, true} {
		started := false
		env := &SimulatedEnv{FailRun: func(name string, args ...string) error {
			if len(args) == 0 {
				return nil
			}
			switch args[0] {
			case "restart":
				started = true
			case "reload":
				return errors.New("not running")
			case "is-active":
				if !started || crashes {
					return errors.New("inactive")
				}
			}
			return nil
		}}
		svc, paths, _ := newTestService(t, env, Options{})
		st := configstate.Defaults()
		res, err := svc.Apply(context.Background(), Request{State: st, PreviousState: st, Paths: paths}, nil)
		if !env.Ran("systemctl", "restart", "unbound") {
			t.Fatalf("commands=%v", env.Commands)
		}
		if (err != nil) != crashes || res.RolledBack != crashes {
			t.Fatalf("crashes=%v res=%+v err=%v", crashes, res, err)
		}
	}
}

// noSocketEnv is a running Unbound without our control socket (legacy config).
type noSocketEnv struct{ *SimulatedEnv }

func (e noSocketEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := e.SimulatedEnv.Run(ctx, name, args...)
	if strings.HasSuffix(name, "unbound-control") {
		return "[1] unbound-control[2:0] error: connect: No such file or directory for /run/unbound.ctl", errors.New("exit status 1")
	}
	return out, err
}

func TestReloadWithoutControlSocketRestarts(t *testing.T) {
	env := &SimulatedEnv{}
	_, paths, _ := newTestService(t, env, Options{})
	svc := New(noSocketEnv{env}, Options{StagingDir: t.TempDir(), AllowTakeover: true})
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("10.10.10.10"), PreviousState: applyState(), Paths: paths}, nil)
	if err != nil || res.RolledBack || !env.Ran("systemctl", "restart", "unbound") {
		t.Fatal(res, err, env.Commands)
	}
}

func TestApplyNoOpDoesNotReload(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	files, err := render.Render(applyState("1.1.1.1"), paths)
	if err != nil {
		t.Fatal(err)
	}
	for p, b := range files {
		writeExisting(t, p, string(b))
	}
	res, err := svc.Apply(context.Background(), Request{Revision: 3, State: applyState("1.1.1.1"), PreviousState: applyState("1.1.1.1"), Paths: paths}, func(Step) {})
	if err != nil {
		t.Fatal(err)
	}
	if res.Activation != "none" || len(env.Commands) != 0 || len(env.Writes) != 0 {
		t.Fatalf("res=%+v cmds=%v writes=%v", res, env.Commands, env.Writes)
	}
}

// Same settings but an old template on disk (upgrade): apply must write and reload.
func TestApplyTemplateChangeReloads(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"server:\n")
	res, err := svc.Apply(context.Background(), Request{Revision: 3, State: applyState("1.1.1.1"), PreviousState: applyState("1.1.1.1"), Paths: paths}, func(Step) {})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(paths.UnboundConf())
	if res.Activation != "reload" || !strings.Contains(string(b), "remote-control:") {
		t.Fatalf("res=%+v conf=%s", res, b)
	}
}

func TestApplyCheckconfFailureWritesNothing(t *testing.T) {
	env := &SimulatedEnv{FailRun: func(name string, args ...string) error {
		if strings.Contains(name, "checkconf") {
			return errors.New("syntax error")
		}
		return nil
	}}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err == nil {
		t.Fatal("expected error")
	}
	if res.RolledBack {
		t.Fatal("should not be marked rolled back before write")
	}
	if len(env.ProdWrites()) != 0 {
		t.Fatalf("prod writes=%v", env.ProdWrites())
	}
	b, _ := os.ReadFile(paths.UnboundConf())
	if string(b) != render.Header+"old\n" {
		t.Fatalf("prod changed: %s", b)
	}
}

func TestApplyWriteFailureRollsBack(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old-unbound\n")
	oldLH := render.Header + "old-lamanlabuh\n"
	writeExisting(t, paths.LamanlabuhConf(), oldLH)
	env.FailWriteOnce = paths.LamanlabuhConf()
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err == nil {
		t.Fatal("expected error")
	}
	if !res.RolledBack {
		t.Fatalf("res=%+v", res)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != render.Header+"old-unbound\n" {
		t.Fatalf("unbound not restored: %s", b)
	}
	if b, _ := os.ReadFile(paths.LamanlabuhConf()); string(b) != oldLH {
		t.Fatalf("lamanlabuh not restored: %s", b)
	}
}

func TestApplyBlockedProbeMismatchRollsBack(t *testing.T) {
	env := &SimulatedEnv{ProbeAnswers: map[string][]string{"blocked.example": {"9.9.9.9"}}}
	svc, paths, _ := newTestService(t, env, Options{BlockedProbeDomain: "blocked.example"})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	old := render.Header + "old-lh\n"
	writeExisting(t, paths.LamanlabuhConf(), old)
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.2.3.4"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err == nil {
		t.Fatal("expected probe mismatch error")
	}
	if !res.RolledBack {
		t.Fatalf("res=%+v", res)
	}
	if b, _ := os.ReadFile(paths.LamanlabuhConf()); string(b) != old {
		t.Fatalf("not restored: %s", b)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != render.Header+"old\n" {
		t.Fatalf("unbound not restored: %s", b)
	}
	if env.Ran("unbound-control", "reload") != true {
		t.Fatal("rollback did not reactivate")
	}
}

func TestApplySkipsBlockedProbeWhenUnconfigured(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState(), PreviousState: applyState(), Paths: paths}, func(Step) {})
	// The stale file on disk forces a reload; with no blocked probe configured it must still succeed.
	if err != nil {
		t.Fatal(err)
	}
	if res.Activation != "reload" || res.Health == "failed" {
		t.Fatalf("res=%+v", res)
	}
}

func TestApplyAllowedProbeIsSoftWarning(t *testing.T) {
	env := &SimulatedEnv{ProbeErrors: map[string]error{"example.com": errors.New("timeout")}}
	svc, paths, _ := newTestService(t, env, Options{AllowedProbeDomain: "example.com"})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err != nil {
		t.Fatalf("soft allowed probe should not fail: %v", err)
	}
	if res.Health != "warning" {
		t.Fatalf("health=%q", res.Health)
	}
}

func TestApplyStrictAllowedProbeFailureRollsBack(t *testing.T) {
	env := &SimulatedEnv{ProbeErrors: map[string]error{"example.com": errors.New("timeout")}}
	svc, paths, _ := newTestService(t, env, Options{AllowedProbeDomain: "example.com", StrictAllowedProbe: true})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err == nil || !res.RolledBack {
		t.Fatalf("err=%v res=%+v", err, res)
	}
}

func TestApplyRestartRequiredNeedsConfirmation(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	st := applyState("1.1.1.1")
	st.Settings["dnssec"] = "no"
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: st, PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err == nil || ErrCode(err) != "restart_confirmation_required" {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if len(env.ProdWrites()) != 0 {
		t.Fatal("wrote without confirmation")
	}
}

func TestApplyRestartWhenConfirmed(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	st := applyState("1.1.1.1")
	st.Settings["dnssec"] = "no"
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: st, PreviousState: applyState(), Paths: paths, RestartConfirmed: true}, func(Step) {})
	if err != nil {
		t.Fatal(err)
	}
	if res.Activation != "restart" {
		t.Fatalf("%+v", res)
	}
	if !env.Ran("systemctl", "restart", "unbound") {
		t.Fatalf("commands=%v", env.Commands)
	}
}

func TestApplyRollbackRestoresBytes(t *testing.T) {
	env := &SimulatedEnv{FailRun: func(name string, args ...string) error {
		if strings.HasSuffix(name, "unbound-control") && len(args) > 0 && args[0] == "reload" {
			return errors.New("reload failed")
		}
		return nil
	}}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	writeExisting(t, paths.LamanlabuhConf(), render.Header+"old-lh\n")
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err == nil {
		t.Fatal("expected activation failure")
	}
	if !res.RolledBack {
		t.Fatalf("%+v", res)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != render.Header+"old\n" {
		t.Fatalf("unbound restored=%q", b)
	}
	if b, _ := os.ReadFile(paths.LamanlabuhConf()); string(b) != render.Header+"old-lh\n" {
		t.Fatalf("lh restored=%q", b)
	}
}

func TestApplyRefusesUnmanagedConfig(t *testing.T) {
	env := &SimulatedEnv{}
	root := t.TempDir()
	paths := render.Paths{Root: root}
	writeExisting(t, paths.UnboundConf(), "server:\n  interface: 0.0.0.0\n")
	opts := Options{StagingDir: filepath.Join(t.TempDir(), "staging")}
	svc := New(env, opts) // AllowTakeover false
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err == nil || ErrCode(err) != "unmanaged_config_present" {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if len(env.Writes) != 0 || len(env.Commands) != 0 {
		t.Fatalf("writes=%v cmds=%v", env.Writes, env.Commands)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != "server:\n  interface: 0.0.0.0\n" {
		t.Fatalf("modified: %s", b)
	}
}

func TestApplyBlockedProbeSuccess(t *testing.T) {
	env := &SimulatedEnv{ProbeAnswers: map[string][]string{"blocked.example": {"10.10.10.10"}}}
	svc, paths, _ := newTestService(t, env, Options{BlockedProbeDomain: "blocked.example"})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	res, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("10.10.10.10"), PreviousState: applyState(), Paths: paths}, func(Step) {})
	if err != nil {
		t.Fatal(err)
	}
	if res.Health != "ok" {
		t.Fatalf("health=%q", res.Health)
	}
}

func TestApplyEmitsStageSteps(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	var names []string
	_, err := svc.Apply(context.Background(), Request{Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths}, func(s Step) {
		names = append(names, s.Name)
		if s.DurationMS < 0 {
			t.Fatalf("negative duration: %+v", s)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"guard", "render", "validate", "snapshot", "write", "activate", "probe"} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing step %s in %v", want, names)
		}
	}
}

func TestCodedErrorFormatting(t *testing.T) {
	e := &Error{Code: "restart_confirmation_required", Detail: "x", Reasons: []string{"dnssec"}}
	if !strings.Contains(e.Error(), "restart_confirmation_required") || !strings.Contains(e.Error(), "dnssec") {
		t.Fatalf("%s", e.Error())
	}
	if ErrCode(fmt.Errorf("wrapped: %w", e)) != "restart_confirmation_required" {
		t.Fatal("wrap lost code")
	}
	if ErrCode(errors.New("plain")) != "" {
		t.Fatal("unexpected code")
	}
}
