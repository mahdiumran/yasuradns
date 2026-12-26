package route

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type fakeRunner struct {
	rules  []string
	routes []string
	calls  [][]string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)

	argv := args
	if len(argv) > 0 && argv[0] == "-6" {
		argv = argv[1:]
	}
	if len(argv) >= 2 && argv[0] == "rule" && argv[1] == "show" {
		return strings.Join(f.rules, "\n"), nil
	}
	if len(argv) >= 4 && argv[0] == "route" && argv[1] == "show" && argv[2] == "table" && argv[3] == "100" {
		if len(f.routes) == 0 { // what a kernel without table 100 answers
			return "Error: ipv4: FIB table does not exist.\nDump terminated", errors.New("exit status 2")
		}
		return strings.Join(f.routes, "\n"), nil
	}
	if len(argv) >= 2 && argv[0] == "rule" && argv[1] == "add" {
		pref := "32765"
		for i := 2; i < len(argv); i++ {
			if argv[i] == "pref" && i+1 < len(argv) {
				pref = argv[i+1]
			}
		}
		f.rules = append(f.rules, fmt.Sprintf("%s:\tfrom all fwmark 0x1 lookup 100", pref))
		return "", nil
	}
	if len(argv) >= 2 && argv[0] == "route" && argv[1] == "add" {
		f.routes = append(f.routes, "local default dev lo scope host table 100")
		return "", nil
	}
	if len(argv) >= 2 && argv[0] == "rule" && argv[1] == "del" {
		pref, mark, lookup := "", "", ""
		for i := 2; i < len(argv); i++ {
			switch argv[i] {
			case "pref":
				if i+1 < len(argv) {
					pref = argv[i+1]
					i++
				}
			case "fwmark":
				if i+1 < len(argv) {
					mark = argv[i+1]
					i++
				}
			case "lookup":
				if i+1 < len(argv) {
					lookup = argv[i+1]
					i++
				}
			}
		}
		filtered := f.rules[:0]
		removed := false
		for _, line := range f.rules {
			if !removed &&
				strings.Contains(line, "fwmark "+mark) &&
				strings.Contains(line, "lookup "+lookup) &&
				(pref == "" || strings.HasPrefix(line, pref+":")) {
				removed = true
				continue
			}
			filtered = append(filtered, line)
		}
		f.rules = filtered
		if !removed {
			return "", fmt.Errorf("RTNETLINK answers: No such file or directory")
		}
		return "", nil
	}
	if len(argv) >= 2 && argv[0] == "route" && argv[1] == "del" {
		filtered := f.routes[:0]
		removed := false
		for _, line := range f.routes {
			if !removed && strings.Contains(line, "local default dev lo") && strings.Contains(line, "scope host") {
				removed = true
				continue
			}
			filtered = append(filtered, line)
		}
		f.routes = filtered
		if !removed {
			return "", fmt.Errorf("RTNETLINK answers: No such file or directory")
		}
		return "", nil
	}
	return "", fmt.Errorf("unexpected ip args: %v", args)
}

func assertNoShell(t *testing.T, calls [][]string) {
	t.Helper()
	for _, c := range calls {
		if len(c) == 0 {
			continue
		}
		if c[0] == "sh" || c[0] == "bash" || c[0] == "-c" {
			t.Fatalf("shell command used: %v", c)
		}
		for _, arg := range c {
			if arg == "-c" {
				t.Fatalf("shell flag used: %v", c)
			}
		}
	}
}

func TestParseRuleAndRouteVariants(t *testing.T) {
	rules := strings.Join([]string{
		"32765:\tfrom all fwmark 0x1 lookup 100",
		"100:\tfrom all fwmark 0x1/0xffffffff lookup 100",
		"101:\tfrom all fwmark 0x2 lookup 100",
		"102:\tfrom all fwmark 0x1 lookup 200",
	}, "\n")
	routes := strings.Join([]string{
		"local default dev lo table 100 scope host",
		"local default dev lo scope host",
		"local default dev eth0 scope host table 100",
		"local default dev lo scope host table 200",
	}, "\n")
	p := Parse(rules, routes)
	if !p.RulePresent || !p.RuleAdopted {
		t.Fatalf("expected matching rule, got %+v", p)
	}
	if !reflect.DeepEqual(p.RulePriorities, []int{32765, 100}) {
		t.Fatalf("priorities=%v", p.RulePriorities)
	}
	if !p.RoutePresent || !p.RouteAdopted {
		t.Fatalf("expected matching route, got %+v", p)
	}
	if p := Parse("100: from all fwmark 0x2 lookup 100", "unicast default dev eth0 table 200"); p.RulePresent || p.RoutePresent {
		t.Fatalf("unrelated state must not match: %+v", p)
	}
}

func TestApplyEmptyAddsTypedCommandsAndVerifies(t *testing.T) {
	f := &fakeRunner{}
	got, err := Apply(context.Background(), f, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RuleAdded || !got.RouteAdded || got.AdoptedRule || got.AdoptedRoute || !got.RulePresent || !got.RoutePresent {
		t.Fatalf("result=%+v", got)
	}
	want := [][]string{
		{"ip", "rule", "show"},
		{"ip", "route", "show", "table", "100"},
		{"ip", "rule", "add", "fwmark", "0x1", "lookup", "100", "pref", "32765"},
		{"ip", "route", "add", "local", "default", "dev", "lo", "scope", "host", "table", "100"},
		{"ip", "rule", "show"},
		{"ip", "route", "show", "table", "100"},
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls=%v", f.calls)
	}
	assertNoShell(t, f.calls)
	assertNoShell(t, got.Commands)
}

func TestApplyPartialStates(t *testing.T) {
	t.Run("rule exists route missing", func(t *testing.T) {
		f := &fakeRunner{rules: []string{"32765:\tfrom all fwmark 0x1 lookup 100"}}
		got, err := Apply(context.Background(), f, FamilyV4)
		if err != nil {
			t.Fatal(err)
		}
		if got.RuleAdded || !got.RouteAdded || !got.AdoptedRule || got.AdoptedRoute {
			t.Fatalf("result=%+v", got)
		}
		if len(got.Commands) != 1 || !reflect.DeepEqual(got.Commands[0], []string{"ip", "route", "add", "local", "default", "dev", "lo", "scope", "host", "table", "100"}) {
			t.Fatalf("commands=%v", got.Commands)
		}
	})
	t.Run("route exists rule missing", func(t *testing.T) {
		f := &fakeRunner{routes: []string{"local default dev lo scope host"}}
		got, err := Apply(context.Background(), f, FamilyV4)
		if err != nil {
			t.Fatal(err)
		}
		if !got.RuleAdded || got.RouteAdded || got.AdoptedRule || !got.AdoptedRoute {
			t.Fatalf("result=%+v", got)
		}
		if len(got.Commands) != 1 || !reflect.DeepEqual(got.Commands[0], []string{"ip", "rule", "add", "fwmark", "0x1", "lookup", "100", "pref", "32765"}) {
			t.Fatalf("commands=%v", got.Commands)
		}
	})
}

func TestApplyAdoptsExistingAndDoesNotDuplicate(t *testing.T) {
	f := &fakeRunner{
		rules:  []string{"1234:\tfrom all fwmark 0x1 lookup 100"},
		routes: []string{"local default dev lo scope host"},
	}
	got, err := Apply(context.Background(), f, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if got.RuleAdded || got.RouteAdded || !got.AdoptedRule || !got.AdoptedRoute {
		t.Fatalf("result=%+v", got)
	}
	for _, c := range f.calls {
		if len(c) >= 3 && (c[2] == "add" || c[2] == "del") {
			t.Fatalf("unexpected mutation: %v", c)
		}
	}
	if len(f.rules) != 1 || len(f.routes) != 1 {
		t.Fatalf("state duplicated: rules=%v routes=%v", f.rules, f.routes)
	}

	// A second Apply is a no-op.
	before := len(f.calls)
	got, err = Apply(context.Background(), f, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if got.RuleAdded || got.RouteAdded || len(f.calls)-before != 4 {
		t.Fatalf("second apply mutated state: result=%+v calls=%v", got, f.calls[before:])
	}
}

func TestCleanupRemovesOnlyMatchingEntries(t *testing.T) {
	f := &fakeRunner{
		rules: []string{
			"32765:\tfrom all fwmark 0x1 lookup 100",
			"100:\tfrom all fwmark 0x2 lookup 100",
			"101:\tfrom all fwmark 0x1 lookup 200",
		},
		routes: []string{
			"local default dev lo scope host table 100",
			"local default dev eth0 scope host table 100",
			"unicast default dev eth0 table 200",
		},
	}
	got, err := Cleanup(context.Background(), f, FamilyV4, true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RuleRemoved || !got.RouteRemoved || got.Remaining {
		t.Fatalf("cleanup=%+v", got)
	}
	for _, c := range got.Commands {
		if strings.Contains(strings.Join(c, " "), "flush") {
			t.Fatalf("cleanup must not flush: %v", c)
		}
	}
	want := [][]string{
		{"ip", "rule", "del", "fwmark", "0x1", "lookup", "100", "pref", "32765"},
		{"ip", "route", "del", "local", "default", "dev", "lo", "scope", "host", "table", "100"},
	}
	if !reflect.DeepEqual(got.Commands, want) {
		t.Fatalf("commands=%v", got.Commands)
	}
	if len(f.rules) != 2 || f.rules[0] != "100:\tfrom all fwmark 0x2 lookup 100" || f.rules[1] != "101:\tfrom all fwmark 0x1 lookup 200" {
		t.Fatalf("unrelated rules changed: %v", f.rules)
	}
	if len(f.routes) != 2 || f.routes[0] != "local default dev eth0 scope host table 100" || f.routes[1] != "unicast default dev eth0 table 200" {
		t.Fatalf("unrelated routes changed: %v", f.routes)
	}
}

func TestCleanupAdoptedBehavior(t *testing.T) {
	f := &fakeRunner{
		rules:  []string{"32765:\tfrom all fwmark 0x1 lookup 100"},
		routes: []string{"local default dev lo scope host table 100"},
	}
	kept, err := Cleanup(context.Background(), f, FamilyV4, false)
	if err != nil {
		t.Fatal(err)
	}
	if !kept.KeptAdopted || !kept.Remaining || kept.RuleRemoved || kept.RouteRemoved || len(kept.Commands) != 0 {
		t.Fatalf("kept cleanup=%+v", kept)
	}
	if len(f.rules) != 1 || len(f.routes) != 1 {
		t.Fatal("adopted state was removed")
	}

	removed, err := Cleanup(context.Background(), f, FamilyV4, true)
	if err != nil {
		t.Fatal(err)
	}
	if !removed.RuleRemoved || !removed.RouteRemoved || removed.Remaining || removed.KeptAdopted {
		t.Fatalf("removed cleanup=%+v", removed)
	}
	if len(f.rules) != 0 || len(f.routes) != 0 {
		t.Fatalf("state remains: rules=%v routes=%v", f.rules, f.routes)
	}
}

func TestVerifyMissingStateAndNoMutation(t *testing.T) {
	f := &fakeRunner{}
	v, err := Verify(context.Background(), f, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if v.OK || v.RulePresent || v.RoutePresent || len(v.Details) != 2 {
		t.Fatalf("verify=%+v", v)
	}
	if len(f.calls) != 2 {
		t.Fatalf("verify mutated state: %v", f.calls)
	}

	f.routes = []string{"local default dev lo scope host"}
	v, err = Verify(context.Background(), f, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if v.OK || v.RulePresent || !v.RoutePresent || len(v.Details) != 1 || !strings.Contains(v.Details[0], "rule") {
		t.Fatalf("verify=%+v", v)
	}

	f.rules = []string{"32765:\tfrom all fwmark 0x1 lookup 100"}
	v, err = Verify(context.Background(), f, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if !v.OK || !v.RulePresent || !v.RoutePresent || len(v.Details) != 0 {
		t.Fatalf("verify=%+v", v)
	}
}

func TestIPv6UsesMinusSix(t *testing.T) {
	if !reflect.DeepEqual(Args(FamilyV6), []string{"ip", "-6"}) {
		t.Fatalf("args=%v", Args(FamilyV6))
	}
	if !reflect.DeepEqual(Args(FamilyV4), []string{"ip"}) {
		t.Fatalf("args=%v", Args(FamilyV4))
	}
	f := &fakeRunner{}
	got, err := Apply(context.Background(), f, FamilyV6)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RuleAdded || !got.RouteAdded {
		t.Fatalf("result=%+v", got)
	}
	for _, c := range f.calls {
		if len(c) < 3 || c[0] != "ip" || c[1] != "-6" {
			t.Fatalf("IPv6 command missing -6: %v", c)
		}
	}
	assertNoShell(t, f.calls)
	cleaned, err := Cleanup(context.Background(), f, FamilyV6, true)
	if err != nil {
		t.Fatal(err)
	}
	if !cleaned.RuleRemoved || !cleaned.RouteRemoved || cleaned.Remaining {
		t.Fatalf("cleanup=%+v", cleaned)
	}
	for _, c := range cleaned.Commands {
		if len(c) < 3 || c[0] != "ip" || c[1] != "-6" {
			t.Fatalf("IPv6 cleanup missing -6: %v", c)
		}
	}
}

func TestPlannerIsPureAndTyped(t *testing.T) {
	plan := PlanApply(FamilyV4, "", "")
	if len(plan.Commands) != 2 {
		t.Fatalf("plan=%+v", plan)
	}
	for _, c := range plan.Commands {
		if len(c.Args) == 0 || c.Args[0] != "ip" {
			t.Fatalf("command=%v", c.Args)
		}
		if c.Args[0] == "sh" || c.Args[0] == "bash" {
			t.Fatalf("shell command: %v", c.Args)
		}
	}
	plan = PlanCleanup(FamilyV4, "32765:\tfrom all fwmark 0x1 lookup 100", "local default dev lo scope host", false)
	if len(plan.Commands) != 0 || len(plan.Details) != 2 {
		t.Fatalf("cleanup plan=%+v", plan)
	}
	plan = PlanCleanup(FamilyV4, "32765:\tfrom all fwmark 0x1 lookup 100", "local default dev lo scope host", true)
	if len(plan.Commands) != 2 {
		t.Fatalf("cleanup plan=%+v", plan)
	}
}

func TestParseRouteLineRealListings(t *testing.T) {
	for line, want := range map[string]bool{
		"local default dev lo scope host ":             true,
		"local default dev lo metric 1024 pref medium": true, // ip -6
		"local default dev lo scope link":              false,
		"default dev lo metric 1024 pref medium":       false,
	} {
		if got := parseRouteLine(line); got != want {
			t.Errorf("%q: got %v", line, got)
		}
	}
}
