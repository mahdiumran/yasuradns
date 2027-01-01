package apply

import (
	"context"
	"os"
	"strings"
	"testing"

	"yasuradns/internal/configstate"
	"yasuradns/internal/render"
)

func smartDNSOn() configstate.State {
	s := configstate.Defaults()
	s.Settings["smartdns_enabled"] = "yes"
	s.Settings["smartdns_domains"] = "tiktok.com"
	return s
}

func TestApplySmartDNSOnlyWhenItsConfigChanges(t *testing.T) {
	ops := newFakeOps()
	svc, paths, _ := newTestService(t, &SimulatedEnv{}, Options{Ops: ops})
	apply := func(prev, next configstate.State) {
		t.Helper()
		if _, err := svc.Apply(context.Background(), Request{State: next, PreviousState: prev, RestartConfirmed: true, Paths: paths}, func(Step) {}); err != nil {
			t.Fatal(err)
		}
	}
	off, on := configstate.Defaults(), smartDNSOn()
	apply(off, off)
	if ops.called("smartdns.apply") {
		t.Fatal("a host that never used SmartDNS must not touch it")
	}
	apply(off, on)
	other := smartDNSOn()
	other.Settings["refuse_any"] = "yes"
	apply(on, other)
	if ops.counts["smartdns.apply"] != 1 {
		t.Fatalf("unrelated change restarted SmartDNS: %v", ops.calls)
	}
	tuned := smartDNSOn()
	tuned.Settings["smartdns_response_mode"] = "fastest-ip"
	apply(other, tuned)
	apply(tuned, off)
	var got []bool
	for _, in := range ops.inputCalls["smartdns.apply"] {
		got = append(got, in.(snmpApplyInput).Enabled)
	}
	if len(got) != 3 || !got[0] || !got[1] || got[2] {
		t.Fatalf("smartdns calls: %v", got)
	}
}

func TestApplySmartDNSFailureLeavesUnboundAlone(t *testing.T) {
	env := &SimulatedEnv{}
	ops := newFakeOps()
	ops.failOnce["smartdns.apply"] = &testProblem{code: "smartdns_apply_failed", msg: "rejected"}
	svc, paths, _ := newTestService(t, env, Options{Ops: ops})
	old := render.Header + "old\n"
	writeExisting(t, paths.UnboundConf(), old)
	res, err := svc.Apply(context.Background(), Request{State: smartDNSOn(), PreviousState: configstate.Defaults(), RestartConfirmed: true, Paths: paths}, func(Step) {})
	if ErrCode(err) != "smartdns_apply_failed" || !res.RolledBack {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if calls := ops.inputCalls["smartdns.apply"]; len(calls) != 2 || calls[1].(snmpApplyInput).Enabled {
		t.Fatalf("rollback must switch SmartDNS off: %v", calls)
	}
	if b, _ := os.ReadFile(paths.UnboundConf()); string(b) != old {
		t.Fatalf("not restored: %q", b)
	}
	if b, err := os.ReadFile(paths.SmartDNSConf()); err == nil && strings.Contains(string(b), "bind ") {
		t.Fatal("smartdns.conf left behind")
	}
}
