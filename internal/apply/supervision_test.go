package apply

import (
	"context"
	"errors"
	"os"
	"testing"

	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

type fakeEngineChecker struct {
	sup engine.Support
	err error
}

func (f *fakeEngineChecker) Check(context.Context) (engine.Support, error) {
	return f.sup, f.err
}

type fakeSupervisor struct {
	sup engine.Supervision
	err error
}

func (f *fakeSupervisor) CheckSupervision(context.Context) (engine.Supervision, error) {
	return f.sup, f.err
}

func TestApplyRejectsUnsupportedEngine(t *testing.T) {
	env := &SimulatedEnv{}
	checker := &fakeEngineChecker{sup: engine.Support{Version: "1.26.0", FilterDatabase: true}, err: &engine.UnsupportedError{}}
	svc, paths, _ := newTestService(t, env, Options{Engine: checker})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	writeExisting(t, paths.LamanlabuhConf(), render.Header+"old-lh\n")
	var steps []Step
	res, err := svc.Apply(context.Background(), Request{
		Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths,
	}, func(s Step) { steps = append(steps, s) })
	if err == nil || ErrCode(err) != "engine_unsupported" {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if res.RolledBack {
		t.Fatalf("unsupported preflight should not roll back: %+v", res)
	}
	if len(env.ProdWrites()) != 0 || len(env.Writes) != 0 {
		t.Fatalf("writes=%v prod=%v", env.Writes, env.ProdWrites())
	}
	if len(env.Commands) != 0 {
		t.Fatalf("commands=%v", env.Commands)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != render.Header+"old\n" {
		t.Fatalf("unbound changed: %s", b)
	}
	if len(steps) == 0 || steps[len(steps)-1].Name != "engine" || steps[len(steps)-1].Status != "error" {
		t.Fatalf("steps=%+v", steps)
	}
}

func TestApplyRestartSupervisionFailureRollsBack(t *testing.T) {
	env := &SimulatedEnv{}
	inactive := &fakeSupervisor{sup: engine.Supervision{Active: false, Supervised: false, Details: []string{"unbound.service tidak active/running"}}}
	svc, paths, _ := newTestService(t, env, Options{Supervisor: inactive})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	oldLH := render.Header + "old-lh\n"
	writeExisting(t, paths.LamanlabuhConf(), oldLH)
	st := applyState("1.1.1.1")
	st.Settings["dnssec"] = "no"
	res, err := svc.Apply(context.Background(), Request{
		Revision: 2, State: st, PreviousState: applyState(), Paths: paths, RestartConfirmed: true,
	}, func(Step) {})
	if err == nil || ErrCode(err) != "supervision_failed" {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if !res.RolledBack || res.Health != "failed" {
		t.Fatalf("res=%+v", res)
	}
	if !env.Ran("systemctl", "restart", "unbound") {
		t.Fatalf("commands=%v", env.Commands)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != render.Header+"old\n" {
		t.Fatalf("unbound not restored: %s", b)
	}
	if b, _ := os.ReadFile(paths.LamanlabuhConf()); string(b) != oldLH {
		t.Fatalf("lamanlabuh not restored: %s", b)
	}
}

func TestApplySupervisionSuccessEmitsSteps(t *testing.T) {
	env := &SimulatedEnv{}
	checker := &fakeEngineChecker{sup: engine.Support{Version: "1.26.0", FilterDatabase: true, Bloomfilter: true, CheckconfOK: true}}
	sup := &fakeSupervisor{sup: engine.Supervision{Active: true, Supervised: true, ActiveState: "active", Restart: "always"}}
	svc, paths, _ := newTestService(t, env, Options{Engine: checker, Supervisor: sup})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	var names []string
	_, err := svc.Apply(context.Background(), Request{
		Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths,
	}, func(s Step) { names = append(names, s.Name+":"+s.Status) })
	if err != nil {
		t.Fatal(err)
	}
	foundEngine, foundSupervise := false, false
	for _, n := range names {
		if n == "engine:ok" {
			foundEngine = true
		}
		if n == "supervise:ok" {
			foundSupervise = true
		}
	}
	if !foundEngine || !foundSupervise {
		t.Fatalf("steps=%v", names)
	}
}

func TestApplySupervisionErrorRollsBack(t *testing.T) {
	env := &SimulatedEnv{}
	sup := &fakeSupervisor{err: errors.New("systemctl show failed")}
	svc, paths, _ := newTestService(t, env, Options{Supervisor: sup})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	res, err := svc.Apply(context.Background(), Request{
		Revision: 2, State: applyState("1.1.1.1"), PreviousState: applyState(), Paths: paths,
	}, func(Step) {})
	if err == nil || ErrCode(err) != "supervision_failed" || !res.RolledBack {
		t.Fatalf("err=%v res=%+v", err, res)
	}
}
