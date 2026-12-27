package apply

import (
	"context"
	"os"
	"strings"
	"testing"

	"yasuradns/internal/configstate"
	"yasuradns/internal/render"
)

type testProblem struct {
	code string
	msg  string
}

func (e *testProblem) Error() string       { return e.code + ": " + e.msg }
func (e *testProblem) ProblemCode() string { return e.code }

type fakeOps struct {
	calls      []string
	inputs     map[string]any
	inputCalls map[string][]any
	failOnce   map[string]error
	fail       map[string]error
	counts     map[string]int
}

func newFakeOps() *fakeOps {
	return &fakeOps{inputs: map[string]any{}, inputCalls: map[string][]any{}, failOnce: map[string]error{}, fail: map[string]error{}, counts: map[string]int{}}
}

func (f *fakeOps) Call(_ context.Context, op string, in, out any) error {
	f.calls = append(f.calls, op)
	f.counts[op]++
	if in != nil {
		f.inputs[op] = in
		f.inputCalls[op] = append(f.inputCalls[op], in)
	}
	if err, ok := f.failOnce[op]; ok {
		delete(f.failOnce, op)
		return err
	}
	if err := f.fail[op]; err != nil {
		return err
	}
	switch o := out.(type) {
	case *nftVerifyResult:
		o.OK = true
	case *tproxyResult:
		o.OK = true
	case *tproxyRoutesResult:
		o.OK = true
		o.UnitEnabled = true
	case *snmpResult:
		o.OK = true
	}
	return nil
}

func (f *fakeOps) called(op string) bool { return f.counts[op] > 0 }

func (f *fakeOps) index(op string) int {
	for i, c := range f.calls {
		if c == op {
			return i
		}
	}
	return -1
}

func tproxyState(enabled bool) configstate.State {
	st := configstate.Defaults()
	if enabled {
		st.Settings["tproxy_enabled"] = "yes"
	} else {
		st.Settings["tproxy_enabled"] = "no"
	}
	return st
}

func stepMap(steps []Step) map[string]Step {
	out := map[string]Step{}
	for _, s := range steps {
		out[s.Name] = s
	}
	return out
}

func TestApplyTProxyEnableAppliesKernelAndVerifies(t *testing.T) {
	env := &SimulatedEnv{}
	ops := newFakeOps()
	svc, paths, _ := newTestService(t, env, Options{Ops: ops})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	var steps []Step
	res, err := svc.Apply(context.Background(), Request{
		Revision:         2,
		State:            tproxyState(true),
		PreviousState:    tproxyState(false),
		RestartConfirmed: true,
		Paths:            paths,
	}, func(s Step) { steps = append(steps, s) })
	if err != nil {
		t.Fatal(err)
	}
	if res.Activation != "restart" || res.RolledBack {
		t.Fatalf("res=%+v", res)
	}
	want := []string{"nft.apply", "tproxy.apply", "tproxy.routes.apply", "tproxy.routes.verify"}
	if len(ops.calls) != len(want) {
		t.Fatalf("calls=%v want=%v", ops.calls, want)
	}
	for i := range want {
		if ops.calls[i] != want[i] {
			t.Fatalf("calls=%v want=%v", ops.calls, want)
		}
	}
	st := stepMap(steps)
	for _, name := range []string{"nft", "tproxy", "tproxy-routes", "tproxy-routes-verify", "activate"} {
		if st[name].Status != "ok" {
			t.Fatalf("step %s=%+v steps=%+v", name, st[name], steps)
		}
	}
	if !env.Ran("systemctl", "restart", "unbound") {
		t.Fatalf("commands=%v", env.Commands)
	}
	b, err := os.ReadFile(paths.TProxyConf())
	if err != nil || !strings.Contains(string(b), "table inet mangle {") {
		t.Fatalf("tproxy.conf=%q err=%v", b, err)
	}
	unb, _ := os.ReadFile(paths.UnboundConf())
	if !strings.Contains(string(unb), "ip-transparent: yes") || !strings.Contains(string(unb), "interface-automatic: yes") {
		t.Fatalf("unbound.conf missing transparency flags: %s", unb)
	}
}

func TestApplyTProxyEnableRollsBackKernelOnRouteFailure(t *testing.T) {
	env := &SimulatedEnv{}
	ops := newFakeOps()
	ops.failOnce["tproxy.routes.apply"] = &testProblem{code: "tproxy_routes_apply_failed", msg: "ip rule failed"}
	svc, paths, _ := newTestService(t, env, Options{Ops: ops})
	old := render.Header + "old\n"
	writeExisting(t, paths.UnboundConf(), old)
	res, err := svc.Apply(context.Background(), Request{
		Revision:         2,
		State:            tproxyState(true),
		PreviousState:    tproxyState(false),
		RestartConfirmed: true,
		Paths:            paths,
	}, func(Step) {})
	if err == nil || ErrCode(err) != "tproxy_routes_apply_failed" {
		t.Fatalf("err=%v code=%q", err, ErrCode(err))
	}
	if !res.RolledBack || res.Health != "failed" {
		t.Fatalf("res=%+v", res)
	}
	for _, need := range []string{"tproxy.apply", "tproxy.routes.apply", "tproxy.cleanup", "tproxy.routes.cleanup"} {
		if !ops.called(need) {
			t.Fatalf("missing rollback/forward op %s in %v", need, ops.calls)
		}
	}
	if ops.counts["nft.apply"] < 2 {
		t.Fatalf("expected nft apply + rollback restore, calls=%v", ops.calls)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != old {
		t.Fatalf("unbound not restored: %q", b)
	}
	if b, _ := os.ReadFile(paths.TProxyConf()); strings.Contains(string(b), "table inet mangle") {
		t.Fatalf("tproxy.conf not restored to disabled header: %q", b)
	}
}

func TestApplyTProxyDisableCleansUpKernel(t *testing.T) {
	env := &SimulatedEnv{}
	ops := newFakeOps()
	svc, paths, _ := newTestService(t, env, Options{Ops: ops})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	writeExisting(t, paths.TProxyConf(), "table inet mangle {}\n")
	res, err := svc.Apply(context.Background(), Request{
		Revision:         3,
		State:            tproxyState(false),
		PreviousState:    tproxyState(true),
		RestartConfirmed: true,
		Paths:            paths,
	}, func(Step) {})
	if err != nil {
		t.Fatal(err)
	}
	if res.Activation != "restart" || res.RolledBack {
		t.Fatalf("res=%+v", res)
	}
	if ops.called("tproxy.apply") || ops.called("tproxy.routes.apply") {
		t.Fatalf("disable must not apply tproxy: %v", ops.calls)
	}
	tc := ops.index("tproxy.cleanup")
	rc := ops.index("tproxy.routes.cleanup")
	if tc < 0 || rc < 0 || tc > rc {
		t.Fatalf("expected cleanup order, calls=%v", ops.calls)
	}
	if b, _ := os.ReadFile(paths.TProxyConf()); strings.Contains(string(b), "table inet mangle") {
		t.Fatalf("tproxy.conf still active: %q", b)
	}
	unb, _ := os.ReadFile(paths.UnboundConf())
	if strings.Contains(string(unb), "ip-transparent") {
		t.Fatalf("transparency flags should be removed: %s", unb)
	}
}

func TestApplyNftLockoutGuardPassesOperatorAndRollsBack(t *testing.T) {
	env := &SimulatedEnv{}
	ops := newFakeOps()
	ops.failOnce["nft.apply"] = &testProblem{code: "nft_verify_failed", msg: "table missing"}
	svc, paths, _ := newTestService(t, env, Options{Ops: ops})
	old := render.Header + "old\n"
	writeExisting(t, paths.UnboundConf(), old)
	prev := tproxyState(false)
	next := tproxyState(false)
	next.Clients = []configstate.Client{{CIDR: "10.0.0.0/8", Family: "v4"}}
	res, err := svc.Apply(context.Background(), Request{
		Revision:      4,
		State:         next,
		PreviousState: prev,
		Paths:         paths,
		OperatorIP:    "203.0.113.9",
	}, func(Step) {})
	if err == nil || ErrCode(err) != "nft_verify_failed" {
		t.Fatalf("err=%v code=%q", err, ErrCode(err))
	}
	if !res.RolledBack || ops.counts["nft.apply"] != 2 {
		t.Fatalf("res=%+v calls=%v", res, ops.calls)
	}
	in, ok := ops.inputCalls["nft.apply"][0].(nftApplyInput)
	if !ok || in.OperatorIP != "203.0.113.9" || !in.RequireOperator || in.LockoutConfirmed {
		t.Fatalf("nft input=%+v", ops.inputs["nft.apply"])
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != old {
		t.Fatalf("not restored: %q", b)
	}

	// With the matching typed confirmation the operator is allowed.
	ops2 := newFakeOps()
	svc2, paths2, _ := newTestService(t, env, Options{Ops: ops2})
	next.Settings["lockout_confirmed_ip"] = "203.0.113.9"
	if _, err := svc2.Apply(context.Background(), Request{
		Revision:      5,
		State:         next,
		PreviousState: prev,
		Paths:         paths2,
		OperatorIP:    "203.0.113.9",
	}, func(Step) {}); err != nil {
		t.Fatal(err)
	}
	in, _ = ops2.inputCalls["nft.apply"][0].(nftApplyInput)
	if !in.LockoutConfirmed || in.RequireOperator {
		t.Fatalf("confirmed nft input=%+v", in)
	}
}

func TestApplySNMPChangeAppliesAndRollsBack(t *testing.T) {
	env := &SimulatedEnv{}
	ops := newFakeOps()
	ops.failOnce["snmp.apply"] = &testProblem{code: "snmp_apply_failed", msg: "snmpd failed"}
	svc, paths, _ := newTestService(t, env, Options{Ops: ops})
	old := render.Header + "old\n"
	writeExisting(t, paths.UnboundConf(), old)
	prev := tproxyState(false)
	prev.Settings["snmp_enabled"] = "no"
	next := tproxyState(false)
	next.Settings["snmp_enabled"] = "yes"
	next.Settings["snmp_community"] = "publicro"
	res, err := svc.Apply(context.Background(), Request{
		Revision:         6,
		State:            next,
		PreviousState:    prev,
		RestartConfirmed: true,
		Paths:            paths,
	}, func(Step) {})
	if err == nil || ErrCode(err) != "snmp_apply_failed" || !res.RolledBack {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if ops.counts["snmp.apply"] != 2 {
		t.Fatalf("expected forward + rollback snmp calls, calls=%v", ops.calls)
	}
	// Second call rolls back to the previous disabled state.
	in, _ := ops.inputCalls["snmp.apply"][1].(snmpApplyInput)
	if in.Enabled {
		t.Fatalf("rollback snmp should be disabled: %+v", in)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != old {
		t.Fatalf("not restored: %q", b)
	}
}

func TestApplyBloomfilterStartupOnlyRestartAndRollback(t *testing.T) {
	env := &SimulatedEnv{}
	svc, paths, _ := newTestService(t, env, Options{})
	writeExisting(t, paths.UnboundConf(), render.Header+"old\n")
	writeExisting(t, paths.BloomfilterConf(), render.Header+"old-bloom\n")
	prev := tproxyState(false)
	next := tproxyState(false)
	next.Settings["bloomfilter_size"] = "512m"
	res, err := svc.Apply(context.Background(), Request{Revision: 7, State: next, PreviousState: prev, Paths: paths}, func(Step) {})
	if err == nil || ErrCode(err) != "restart_confirmation_required" || res.RolledBack {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	res, err = svc.Apply(context.Background(), Request{Revision: 7, State: next, PreviousState: prev, RestartConfirmed: true, Paths: paths}, func(Step) {})
	if err != nil || res.Activation != "restart" || !env.Ran("systemctl", "restart", "unbound") {
		t.Fatalf("err=%v res=%+v calls=%v", err, res, env.Commands)
	}
	unb, _ := os.ReadFile(paths.UnboundConf())
	if !strings.Contains(string(unb), "bloomfilter-size: 512m") {
		t.Fatalf("bloomfilter setting not rendered: %s", unb)
	}
}

// A new host has no client list yet; its first Apply must still close the resolver.
func TestFirstApplyLoadsClientACL(t *testing.T) {
	paths := render.Paths{Root: t.TempDir()}
	ops := newFakeOps()
	svc := New(&SimulatedEnv{}, Options{StagingDir: t.TempDir(), AllowTakeover: true, Ops: ops})
	st := configstate.Defaults()
	req := Request{State: st, PreviousState: st, Paths: paths, RestartConfirmed: true, OperatorIP: "203.0.113.9"}
	for i, want := range []int{1, 1} { // the second Apply changes nothing
		if _, err := svc.Apply(context.Background(), req, nil); err != nil {
			t.Fatal(err)
		}
		if got := ops.counts["nft.apply"]; got != want {
			t.Fatalf("apply %d: nft.apply called %d times, want %d", i+1, got, want)
		}
	}
	if in := ops.inputs["nft.apply"].(nftApplyInput); !in.LockoutConfirmed {
		t.Fatal("an untouched list must not ask for a lockout confirmation")
	}
}
