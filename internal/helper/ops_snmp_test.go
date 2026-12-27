package helper

import (
	"context"
	"errors"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/engine"
)

type snmpTestEnv struct {
	apply.SimulatedEnv
	missing       bool
	failAction    bool
	active        bool
	failActiveCmd bool
	forceEnabled  bool
	unknownActive bool
	lastAction    string
}

func (e *snmpTestEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	_, _ = e.SimulatedEnv.Run(ctx, name, args...)
	if name != engine.SystemctlPath || len(args) == 0 {
		return "", nil
	}
	switch args[0] {
	case "is-enabled":
		if e.missing {
			return "Unit snmpd.service could not be found.", errors.New("exit status 1")
		}
		if e.active || e.forceEnabled {
			return "enabled", nil
		}
		return "disabled", errors.New("exit status 1")
	case "enable", "disable":
		if e.failAction {
			return "action failed", errors.New("exit status 1")
		}
		e.lastAction = args[0]
		e.active = args[0] == "enable"
		return "", nil
	case "is-active":
		if e.failActiveCmd {
			return "failed", errors.New("exit status 3")
		}
		if e.unknownActive {
			return "unknown", errors.New("exit status 3")
		}
		if e.active {
			return "active", nil
		}
		return "inactive", errors.New("exit status 3")
	}
	return "", nil
}

func TestSNMPMissingUnitIsBenignNoop(t *testing.T) {
	env := &snmpTestEnv{missing: true}
	s := &server{deps: Deps{Env: env}}
	res, err := s.snmpApply(context.Background(), SNMPApplyInput{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Available || res.Changed || res.Enabled || res.Detail != "snmpd tidak terpasang (no-op)" {
		t.Fatalf("unexpected no-op result: %+v", res)
	}
	if len(env.SimulatedEnv.Commands) != 1 {
		t.Fatalf("no-op should only check availability: %v", env.SimulatedEnv.Commands)
	}
}

func TestSNMPEnableDisableAndVerify(t *testing.T) {
	env := &snmpTestEnv{}
	s := &server{deps: Deps{Env: env}}

	on, err := s.snmpApply(context.Background(), SNMPApplyInput{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !on.OK || !on.Available || !on.Changed || !on.Enabled || env.lastAction != "enable" {
		t.Fatalf("unexpected enable result: %+v", on)
	}
	if !env.Ran(engine.SystemctlPath, "enable", "--now", snmpUnit) || !env.Ran(engine.SystemctlPath, "is-active", snmpUnit) {
		t.Fatalf("expected typed enable/readback commands: %v", env.SimulatedEnv.Commands)
	}

	off, err := s.snmpApply(context.Background(), SNMPApplyInput{Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if !off.OK || !off.Available || !off.Changed || off.Enabled || env.lastAction != "disable" {
		t.Fatalf("unexpected disable result: %+v", off)
	}
	if !env.Ran(engine.SystemctlPath, "disable", "--now", snmpUnit) {
		t.Fatalf("expected typed disable command: %v", env.SimulatedEnv.Commands)
	}
}

func TestSNMPApplyFailuresDoNotClaimSuccess(t *testing.T) {
	env := &snmpTestEnv{failAction: true}
	s := &server{deps: Deps{Env: env}}
	_, err := s.snmpApply(context.Background(), SNMPApplyInput{Enabled: true})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "snmp_apply_failed" {
		t.Fatalf("expected snmp_apply_failed, got %v", err)
	}

	env = &snmpTestEnv{failActiveCmd: true}
	s = &server{deps: Deps{Env: env}}
	_, err = s.snmpApply(context.Background(), SNMPApplyInput{Enabled: true})
	if !errors.As(err, &re) || re.Code != "snmp_apply_failed" {
		t.Fatalf("expected post-enable verification failure, got %v", err)
	}
}

func TestSNMPDisableRejectsEnabledOrUnknownReadback(t *testing.T) {
	for _, env := range []*snmpTestEnv{{forceEnabled: true}, {unknownActive: true}} {
		s := &server{deps: Deps{Env: env}}
		_, err := s.snmpApply(context.Background(), SNMPApplyInput{Enabled: false})
		var re *RemoteError
		if !errors.As(err, &re) || re.Code != "snmp_apply_failed" {
			t.Fatalf("expected disable readback failure, got %v", err)
		}
	}
}

func TestSNMPMissingUnitDetectedFromNotFoundVariants(t *testing.T) {
	for _, output := range []string{"No such file or directory", "Unit snmpd.service not-found", "snmpd.service does not exist", "Unit is not loaded", "could not be found"} {
		env := &snmpTestEnv{missing: true}
		s := &server{deps: Deps{Env: env}}
		res, err := s.snmpApply(context.Background(), SNMPApplyInput{})
		if err != nil || !res.OK || res.Available {
			t.Fatalf("missing unit %q should be benign: result=%+v err=%v", output, res, err)
		}
	}
}
