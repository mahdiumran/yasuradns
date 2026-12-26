// Package route manages the policy-routing state required by TProxy.
//
// The desired state is deliberately small and only touches table 100:
//
//	ip rule add fwmark 0x1 lookup 100 pref 32765
//	ip route add local default dev lo scope host table 100
//
// IPv6 uses the same commands with -6. All kernel operations are performed
// through Runner with explicit argv slices; no shell is ever invoked.
package route

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

const (
	// Table is the dedicated TProxy routing table.
	Table = 100
	// Mark is the packet mark set by the TProxy nftables rules.
	Mark = "0x1"
	// PreferredPriority is used only when adding a new policy rule. Existing
	// matching rules at any priority are accepted and adopted.
	PreferredPriority = 32765
)

type Family int

const (
	FamilyV4 Family = iota + 4
	FamilyV6
)

// Args returns the executable and family selector for an ip command. The
// result is intended to be prepended to the remaining rule/route tokens.
func Args(f Family) []string {
	if f == FamilyV6 {
		return []string{"ip", "-6"}
	}
	return []string{"ip"}
}

func (f Family) Args() []string { return Args(f) }

// Runner is the minimal command execution boundary used by this package. It
// mirrors exec.CommandContext without exposing a shell.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// Command is a typed command suitable for diagnostics or planning. Args
// contains the complete argv, beginning with "ip" and optional "-6".
type Command struct {
	Args      []string
	Ignorable bool
}

type ParseResult struct {
	RulePresent    bool
	RuleAdopted    bool
	RulePriorities []int
	RoutePresent   bool
	RouteAdopted   bool
}

type Result struct {
	Family       Family
	RuleAdded    bool
	RouteAdded   bool
	AdoptedRule  bool
	AdoptedRoute bool
	RulePresent  bool
	RoutePresent bool
	Details      []string
	Commands     [][]string
}

type VerifyResult struct {
	Family       Family
	OK           bool
	RulePresent  bool
	RoutePresent bool
	Details      []string
}

type CleanupResult struct {
	Family       Family
	RuleRemoved  bool
	RouteRemoved bool
	KeptAdopted  bool
	Remaining    bool
	Details      []string
	Commands     [][]string
}

// Plan is the pure, side-effect-free part of apply/verify/cleanup. It is
// exported so helper and apply code can inspect what would happen before
// executing commands.
type Plan struct {
	Family   Family
	Parse    ParseResult
	Commands []Command
	Details  []string
}

func argv(f Family, rest ...string) []string {
	a := Args(f)
	return append(append([]string{}, a...), rest...)
}

func commandArgs(c Command) (string, []string) {
	if len(c.Args) == 0 {
		return "", nil
	}
	return c.Args[0], c.Args[1:]
}

func runCommand(ctx context.Context, r Runner, c Command) (string, error) {
	name, args := commandArgs(c)
	if name == "" {
		return "", fmt.Errorf("empty route command")
	}
	return r.Run(ctx, name, args...)
}

func familyName(f Family) string {
	if f == FamilyV6 {
		return "IPv6"
	}
	return "IPv4"
}

// ShowRoutes lists table 100. The kernel creates the table with its first route;
// before that `ip` exits 2, which only means there are no routes yet.
func ShowRoutes(ctx context.Context, r Runner, f Family) (string, error) {
	out, err := runCommand(ctx, r, Command{Args: argv(f, "route", "show", "table", "100")})
	if err != nil && strings.Contains(out, "FIB table does not exist") {
		return "", nil
	}
	return out, err
}

func readState(ctx context.Context, r Runner, f Family) (ParseResult, string, string, error) {
	rules, err := runCommand(ctx, r, Command{Args: argv(f, "rule", "show")})
	if err != nil {
		return ParseResult{}, "", "", fmt.Errorf("read %s rules: %w", familyName(f), err)
	}
	routes, err := ShowRoutes(ctx, r, f)
	if err != nil {
		return ParseResult{}, "", "", fmt.Errorf("read %s table 100 routes: %w", familyName(f), err)
	}
	return Parse(rules, routes), rules, routes, nil
}

func markMatches(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	parts := strings.SplitN(s, "/", 2)
	if parts[0] != "0x1" {
		return false
	}
	if len(parts) == 1 {
		return true
	}
	return parts[1] == "0xffffffff" || parts[1] == "0xffffffffffffffff"
}

func parseRuleLine(line string) (bool, int) {
	t := strings.Fields(line)
	if len(t) == 0 {
		return false, -1
	}
	pref := -1
	if strings.HasSuffix(t[0], ":") {
		if n, err := strconv.Atoi(strings.TrimSuffix(t[0], ":")); err == nil {
			pref = n
		}
	}
	markOK, lookupOK := false, false
	for i := 0; i < len(t); i++ {
		switch t[i] {
		case "fwmark":
			if i+1 < len(t) && markMatches(t[i+1]) {
				markOK = true
			}
		case "lookup":
			if i+1 < len(t) && t[i+1] == "100" {
				lookupOK = true
			}
		}
	}
	return markOK && lookupOK, pref
}

func parseRouteLine(line string) bool {
	t := strings.Fields(line)
	if len(t) == 0 {
		return false
	}
	local, def, devLo := false, false, false
	scopeHost := true // `ip -6` never prints a scope
	tableSeen, tableOK := false, false
	for i := 0; i < len(t); i++ {
		switch t[i] {
		case "local":
			local = true
		case "default":
			def = true
		case "dev":
			if i+1 < len(t) && t[i+1] == "lo" {
				devLo = true
			} else {
				devLo = false
			}
		case "scope":
			scopeHost = i+1 < len(t) && t[i+1] == "host"
		case "table":
			tableSeen = true
			if i+1 < len(t) && t[i+1] == "100" {
				tableOK = true
			}
		}
	}
	if !local || !def || !devLo || !scopeHost {
		return false
	}
	// `ip route show table 100` commonly omits the table token in output.
	// An explicit table token, if present, must still be table 100.
	return !tableSeen || tableOK
}

// Parse parses the output of `ip rule show` and `ip route show table 100`.
// Matching existing entries are marked adopted because Apply will accept them
// rather than creating duplicates.
func Parse(rules, routes string) ParseResult {
	var p ParseResult
	for _, line := range strings.Split(rules, "\n") {
		if ok, pref := parseRuleLine(line); ok {
			p.RulePresent = true
			p.RuleAdopted = true
			p.RulePriorities = append(p.RulePriorities, pref)
		}
	}
	for _, line := range strings.Split(routes, "\n") {
		if parseRouteLine(line) {
			p.RoutePresent = true
			p.RouteAdopted = true
		}
	}
	return p
}

func ruleAddCommand(f Family) Command {
	return Command{Args: argv(f, "rule", "add", "fwmark", "0x1", "lookup", "100", "pref", strconv.Itoa(PreferredPriority))}
}

func routeAddCommand(f Family) Command {
	return Command{Args: argv(f, "route", "add", "local", "default", "dev", "lo", "scope", "host", "table", "100")}
}

func ruleDelCommands(f Family, priorities []int) []Command {
	cmds := make([]Command, 0, len(priorities))
	for _, pref := range priorities {
		args := argv(f, "rule", "del", "fwmark", "0x1", "lookup", "100")
		if pref >= 0 {
			args = append(args, "pref", strconv.Itoa(pref))
		}
		cmds = append(cmds, Command{Args: args, Ignorable: true})
	}
	return cmds
}

func routeDelCommand(f Family) Command {
	return Command{Args: argv(f, "route", "del", "local", "default", "dev", "lo", "scope", "host", "table", "100"), Ignorable: true}
}

// PlanApply computes the idempotent commands needed to reach the desired
// state from the supplied ip output.
func PlanApply(f Family, rules, routes string) Plan {
	p := Parse(rules, routes)
	plan := Plan{Family: f, Parse: p}
	if !p.RulePresent {
		plan.Commands = append(plan.Commands, ruleAddCommand(f))
	}
	if !p.RoutePresent {
		plan.Commands = append(plan.Commands, routeAddCommand(f))
	}
	if p.RulePresent {
		plan.Details = append(plan.Details, "adopted existing matching rule")
	}
	if p.RoutePresent {
		plan.Details = append(plan.Details, "adopted existing matching route")
	}
	return plan
}

// PlanVerify computes verification details without mutating anything.
func PlanVerify(f Family, rules, routes string) Plan {
	p := Parse(rules, routes)
	plan := Plan{Family: f, Parse: p}
	if !p.RulePresent {
		plan.Details = append(plan.Details, "missing fwmark 0x1 lookup table 100 policy rule")
	}
	if !p.RoutePresent {
		plan.Details = append(plan.Details, "missing local default dev lo scope host table 100 route")
	}
	return plan
}

// PlanCleanup computes exact deletion commands for matching table-100 state.
// When removeAdopted is false, matching entries are treated as adopted and
// left in place.
func PlanCleanup(f Family, rules, routes string, removeAdopted bool) Plan {
	p := Parse(rules, routes)
	plan := Plan{Family: f, Parse: p}
	if p.RulePresent {
		if !removeAdopted {
			plan.Details = append(plan.Details, "kept matching policy rule (adopted)")
		} else {
			plan.Commands = append(plan.Commands, ruleDelCommands(f, p.RulePriorities)...)
		}
	}
	if p.RoutePresent {
		if !removeAdopted {
			plan.Details = append(plan.Details, "kept matching route (adopted)")
		} else {
			plan.Commands = append(plan.Commands, routeDelCommand(f))
		}
	}
	return plan
}

func missingDetails(p ParseResult) []string {
	var details []string
	if !p.RulePresent {
		details = append(details, "missing fwmark 0x1 lookup table 100 policy rule")
	}
	if !p.RoutePresent {
		details = append(details, "missing local default dev lo scope host table 100 route")
	}
	return details
}

// Verify checks that the exact desired rule and route are present. It never
// mutates kernel state.
func Verify(ctx context.Context, r Runner, f Family) (VerifyResult, error) {
	p, _, _, err := readState(ctx, r, f)
	if err != nil {
		return VerifyResult{}, err
	}
	return VerifyResult{
		Family:       f,
		OK:           p.RulePresent && p.RoutePresent,
		RulePresent:  p.RulePresent,
		RoutePresent: p.RoutePresent,
		Details:      missingDetails(p),
	}, nil
}

// Apply idempotently adds only missing table-100 state, verifies the result,
// and reports adoption of any pre-existing matching entries.
func Apply(ctx context.Context, r Runner, f Family) (Result, error) {
	p, _, _, err := readState(ctx, r, f)
	if err != nil {
		return Result{}, err
	}
	out := Result{
		Family:       f,
		AdoptedRule:  p.RulePresent,
		AdoptedRoute: p.RoutePresent,
	}
	if p.RulePresent {
		out.Details = append(out.Details, "adopted existing matching rule")
	}
	if p.RoutePresent {
		out.Details = append(out.Details, "adopted existing matching route")
	}

	if !p.RulePresent {
		c := ruleAddCommand(f)
		out.Commands = append(out.Commands, append([]string{}, c.Args...))
		if _, err := runCommand(ctx, r, c); err != nil {
			return out, fmt.Errorf("add %s policy rule: %w", familyName(f), err)
		}
		out.RuleAdded = true
	}
	if !p.RoutePresent {
		c := routeAddCommand(f)
		out.Commands = append(out.Commands, append([]string{}, c.Args...))
		if _, err := runCommand(ctx, r, c); err != nil {
			return out, fmt.Errorf("add %s table 100 route: %w", familyName(f), err)
		}
		out.RouteAdded = true
	}

	v, err := Verify(ctx, r, f)
	if err != nil {
		return out, err
	}
	out.RulePresent = v.RulePresent
	out.RoutePresent = v.RoutePresent
	out.Details = append(out.Details, v.Details...)
	if !v.OK {
		return out, fmt.Errorf("%s routing verification failed: %s", familyName(f), strings.Join(v.Details, "; "))
	}
	return out, nil
}

// Cleanup removes only matching fwmark 0x1 lookup 100 rules and the matching
// table-100 local default route. When removeAdopted is false, matching entries
// are treated as adopted and left in place. It never flushes tables or rules.
func Cleanup(ctx context.Context, r Runner, f Family, removeAdopted bool) (CleanupResult, error) {
	p, _, _, err := readState(ctx, r, f)
	if err != nil {
		return CleanupResult{}, err
	}
	out := CleanupResult{Family: f}
	if !removeAdopted {
		if p.RulePresent {
			out.KeptAdopted = true
			out.Details = append(out.Details, "kept matching policy rule (adopted)")
		}
		if p.RoutePresent {
			out.KeptAdopted = true
			out.Details = append(out.Details, "kept matching route (adopted)")
		}
	} else {
		if p.RulePresent {
			for _, c := range ruleDelCommands(f, p.RulePriorities) {
				out.Commands = append(out.Commands, append([]string{}, c.Args...))
				if _, err := runCommand(ctx, r, c); err != nil {
					return out, fmt.Errorf("delete %s matching policy rule: %w", familyName(f), err)
				}
				out.RuleRemoved = true
			}
		}
		if p.RoutePresent {
			c := routeDelCommand(f)
			out.Commands = append(out.Commands, append([]string{}, c.Args...))
			if _, err := runCommand(ctx, r, c); err != nil {
				return out, fmt.Errorf("delete %s matching table 100 route: %w", familyName(f), err)
			}
			out.RouteRemoved = true
		}
	}

	v, err := Verify(ctx, r, f)
	if err != nil {
		return out, err
	}
	out.Remaining = v.RulePresent || v.RoutePresent
	if out.Remaining {
		out.Details = append(out.Details, "matching routing state remains")
	}
	return out, nil
}
