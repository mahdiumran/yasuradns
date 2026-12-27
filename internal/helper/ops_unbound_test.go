package helper

import (
	"context"
	"errors"
	"strings"
	"testing"

	"yasuradns/internal/apply"
)

type unboundTestEnv struct {
	apply.SimulatedEnv
	zones          string
	removeOutput   string
	removeErr      error
	listErr        error
	removeCalls    int
	removedZone    string
	removeKeeps    bool
	failSecondList bool
	listCalls      int
}

func (e *unboundTestEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	_, _ = e.SimulatedEnv.Run(ctx, name, args...)
	if len(args) > 0 && args[0] == "list_local_zones" {
		e.listCalls++
		if e.listErr != nil || (e.failSecondList && e.listCalls == 1) {
			return e.zones, errors.New("control failure")
		}
		if !e.removeKeeps && e.removedZone != "" {
			updated := e.zones
			lines := strings.Split(updated, "\n")
			kept := lines[:0]
			for _, line := range lines {
				fields := strings.Fields(line)
				if len(fields) > 0 && strings.TrimSuffix(strings.ToLower(fields[0]), ".") == strings.ToLower(e.removedZone) {
					continue
				}
				kept = append(kept, line)
			}
			return strings.Join(kept, "\n"), nil
		}
		return e.zones, nil
	}
	if len(args) == 2 && args[0] == "local_zone_remove" {
		e.removeCalls++
		e.removedZone = strings.TrimSuffix(args[1], ".")
		return e.removeOutput, e.removeErr
	}
	return "", nil
}

func TestParseUnboundZonesRobustSorted(t *testing.T) {
	got := parseUnboundZones("z.example. static\na.example. transparent\nzone=m.example. type=redirect\n")
	want := []UnboundZone{{Name: "a.example.", Type: "transparent"}, {Name: "m.example.", Type: "redirect"}, {Name: "z.example.", Type: "static"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %+v want %+v", got, want)
		}
	}
}

func TestUnboundZonesListUsesTypedControl(t *testing.T) {
	env := &unboundTestEnv{zones: "z.example. static\na.example. transparent\n"}
	s := &server{deps: Deps{Env: env, ControlBin: "/custom/unbound-control"}}
	res, err := s.unboundZonesList(context.Background(), UnboundZonesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Zones) != 2 || res.Zones[0].Name != "a.example." || res.Raw == "" {
		t.Fatalf("unexpected zones: %+v", res)
	}
	if !env.Ran("/custom/unbound-control", "list_local_zones") {
		t.Fatalf("wrong command: %v", env.SimulatedEnv.Commands)
	}
}

func TestUnboundZonesListFailure(t *testing.T) {
	env := &unboundTestEnv{zones: "oops", listErr: errors.New("exit status 1")}
	s := &server{deps: Deps{Env: env}}
	_, err := s.unboundZonesList(context.Background(), UnboundZonesInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "unbound_control_failed" || !strings.Contains(re.Message, "oops") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestUnboundZoneRemoveValidatesAndVerifies(t *testing.T) {
	env := &unboundTestEnv{zones: "example.com. static\nother.example. transparent\n"}
	s := &server{deps: Deps{Env: env}}

	for _, invalid := range []string{"", "*.example.com", "bad..example", "https://example.com"} {
		_, err := s.unboundZoneRemove(context.Background(), UnboundZoneRemoveInput{Zone: invalid})
		var re *RemoteError
		if !errors.As(err, &re) || re.Code != "bad_request" {
			t.Fatalf("%q: expected bad_request, got %v", invalid, err)
		}
	}
	if env.removeCalls != 0 {
		t.Fatalf("invalid zones invoked control: %v", env.SimulatedEnv.Commands)
	}

	res, err := s.unboundZoneRemove(context.Background(), UnboundZoneRemoveInput{Zone: "EXAMPLE.COM"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.Removed || res.Zone != "example.com." {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !env.Ran("/usr/local/sbin/unbound-control", "local_zone_remove", "example.com.") {
		t.Fatalf("wrong remove command: %v", env.SimulatedEnv.Commands)
	}
	if env.listCalls != 1 {
		t.Fatalf("expected one relist verification after remove, got %d lists", env.listCalls)
	}
}

func TestUnboundZoneRemoveFailsWhenStillPresentOrRelistFails(t *testing.T) {
	env := &unboundTestEnv{zones: "example.com. static\n", removeKeeps: true}
	s := &server{deps: Deps{Env: env}}
	_, err := s.unboundZoneRemove(context.Background(), UnboundZoneRemoveInput{Zone: "example.com"})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "unbound_zone_remove_failed" {
		t.Fatalf("expected remove failure, got %v", err)
	}

	env = &unboundTestEnv{zones: "example.com. static\n", failSecondList: true}
	s = &server{deps: Deps{Env: env}}
	_, err = s.unboundZoneRemove(context.Background(), UnboundZoneRemoveInput{Zone: "example.com"})
	if !errors.As(err, &re) || re.Code != "unbound_zone_remove_failed" {
		t.Fatalf("expected relist failure, got %v", err)
	}
}
