package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/configstate"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

type nftTestEnv struct {
	apply.SimulatedEnv
	listing       string
	failCheck     bool
	failLoad      bool
	serviceOutput string
	serviceErr    error
}

func (e *nftTestEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := e.SimulatedEnv.Run(ctx, name, args...)
	if len(args) > 1 && args[0] == "is-enabled" && args[1] == "nftables" {
		if e.serviceErr != nil {
			return e.serviceOutput, e.serviceErr
		}
		if e.serviceOutput != "" {
			return e.serviceOutput, nil
		}
		return "enabled", nil
	}
	if len(args) > 0 && args[0] == "list" {
		return e.listing, nil
	}
	if len(args) > 1 && args[0] == "-c" && args[1] == "-f" && e.failCheck {
		return "Error: syntax error in ruleset", errors.New("exit status 1")
	}
	if len(args) > 1 && args[0] == "-f" && e.failLoad {
		return "Error: could not load ruleset", errors.New("exit status 1")
	}
	return out, err
}

func (e *nftTestEnv) commandCount() int {
	return len(e.SimulatedEnv.Commands)
}

func (e *nftTestEnv) saw(args ...string) bool {
	for _, c := range e.SimulatedEnv.Commands {
		if len(c) < len(args)+1 {
			continue
		}
		ok := true
		for i, a := range args {
			if c[i+1] != a {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func setupNftPaths(t *testing.T, v4, v6 string) (render.Paths, *nftTestEnv) {
	t.Helper()
	root := t.TempDir()
	paths := render.Paths{Root: root}
	for _, pair := range []struct{ p, v string }{{paths.ClientSet4(), v4}, {paths.ClientSet6(), v6}} {
		if err := os.MkdirAll(filepath.Dir(pair.p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pair.p, []byte(pair.v), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return paths, &nftTestEnv{}
}

func validListing(elements4, elements6 string) string {
	return `table inet yasuradns_dns {
	set client4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { ` + elements4 + ` }
	}
	set client6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = { ` + elements6 + ` }
	}
	chain input {
		type filter hook prerouting priority filter; policy accept;
		ip saddr @client4 return
		ip6 saddr @client6 return
		udp dport 53 drop
		tcp dport 53 drop
	}
}
`
}

func TestNftApplyVerifiesKernelState(t *testing.T) {
	paths, env := setupNftPaths(t, "127.0.0.0/8\n203.0.113.8/32\n", "::1/128\n")
	// Fake nft -c/-f succeeds, but kernel listing lacks client6/loopback.
	env.listing = validListing("127.0.0.0/8, 203.0.113.8", "")
	s := &server{deps: Deps{Env: env, Paths: paths}}
	_, err := s.nftApply(context.Background(), NftApplyInput{OperatorIP: "203.0.113.8"})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "nft_verify_failed" {
		t.Fatalf("expected nft_verify_failed, got %v", err)
	}
	if !env.saw("-c", "-f") || !env.saw("delete", "table", "inet", "yasuradns_dns") || !env.saw("-f") || !env.saw("list", "table", "inet", "yasuradns_dns") {
		t.Fatalf("expected validate/delete/load/list commands, got %v", env.SimulatedEnv.Commands)
	}
}

func TestNftApplySucceedsAfterKernelVerification(t *testing.T) {
	paths, env := setupNftPaths(t, "127.0.0.0/8\n203.0.113.8/32\n", "::1/128\n")
	env.listing = validListing("127.0.0.0/8, 203.0.113.8", "::1")
	s := &server{deps: Deps{Env: env, Paths: paths}}
	res, err := s.nftApply(context.Background(), NftApplyInput{OperatorIP: "203.0.113.8"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.TablePresent || !res.AllowedLoopback || !res.OperatorAllowed || res.WouldExclude {
		t.Fatalf("unexpected result: %+v", res)
	}
	b, err := os.ReadFile(NftConfigPath(paths))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(b)
	if !strings.Contains(cfg, `include "`+paths.ClientSet4()+`"`) || !strings.Contains(cfg, `include "`+paths.ClientSet6()+`"`) {
		t.Fatalf("config missing fixed include paths:\n%s", cfg)
	}
	if !strings.Contains(cfg, "table inet yasuradns_dns") || !strings.Contains(cfg, "udp dport 53 drop") || !strings.Contains(cfg, "tcp dport 53 drop") {
		t.Fatalf("config missing expected rules:\n%s", cfg)
	}
	for _, c := range env.SimulatedEnv.Commands {
		if len(c) == 0 {
			t.Fatalf("empty command recorded")
		}
		if c[0] == nftBin {
			continue
		}
		if c[0] == engine.SystemctlPath && len(c) == 3 && c[1] == "is-enabled" && c[2] == "nftables" {
			continue
		}
		t.Fatalf("non-typed command executed: %v", c)
	}
	if !res.ServiceEnabled {
		t.Fatalf("expected nftables service enabled: %+v", res)
	}
}

func TestNftVerifyRequiresNftablesServiceEnabled(t *testing.T) {
	paths, env := setupNftPaths(t, "127.0.0.0/8\n203.0.113.8/32\n", "::1/128\n")
	env.listing = validListing("127.0.0.0/8, 203.0.113.8", "::1")
	env.serviceOutput = "disabled"
	env.serviceErr = errors.New("exit status 1")
	s := &server{deps: Deps{Env: env, Paths: paths}}
	res, err := s.nftVerify(context.Background(), NftVerifyInput{OperatorIP: "203.0.113.8"})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.ServiceEnabled {
		t.Fatalf("verification must fail when nftables.service is disabled: %+v", res)
	}
	found := false
	for _, d := range res.Details {
		if strings.Contains(d, "nftables service") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing service detail: %+v", res.Details)
	}

	_, err = s.nftApply(context.Background(), NftApplyInput{OperatorIP: "203.0.113.8"})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "nft_verify_failed" {
		t.Fatalf("expected nft_verify_failed, got %v", err)
	}
}

func TestNftApplyValidationFailureDoesNotMutateActiveTable(t *testing.T) {
	paths, env := setupNftPaths(t, "127.0.0.0/8\n", "::1/128\n")
	env.failCheck = true
	s := &server{deps: Deps{Env: env, Paths: paths}}
	_, err := s.nftApply(context.Background(), NftApplyInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "nft_validation_failed" {
		t.Fatalf("expected nft_validation_failed, got %v", err)
	}
	if env.saw("delete", "table", "inet", "yasuradns_dns") || env.saw("-f") || env.saw("list", "table", "inet", "yasuradns_dns") {
		t.Fatalf("active table mutated after failed validation: %v", env.SimulatedEnv.Commands)
	}
	if !env.saw("-c", "-f") {
		t.Fatalf("validation command missing: %v", env.SimulatedEnv.Commands)
	}
}

func TestNftApplyLoadFailureReportsApplyFailed(t *testing.T) {
	paths, env := setupNftPaths(t, "127.0.0.0/8\n", "::1/128\n")
	env.failLoad = true
	s := &server{deps: Deps{Env: env, Paths: paths}}
	_, err := s.nftApply(context.Background(), NftApplyInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "nft_apply_failed" {
		t.Fatalf("expected nft_apply_failed, got %v", err)
	}
}

func TestNftApplyLockoutRejection(t *testing.T) {
	paths, env := setupNftPaths(t, "127.0.0.0/8\n10.0.0.0/24\n", "::1/128\n")
	env.listing = validListing("127.0.0.0/8, 10.0.0.0/24", "::1")
	s := &server{deps: Deps{Env: env, Paths: paths}}
	_, err := s.nftApply(context.Background(), NftApplyInput{OperatorIP: "203.0.113.9"})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "lockout_confirmation_required" {
		t.Fatalf("expected lockout_confirmation_required, got %v", err)
	}
	if env.commandCount() != 0 {
		t.Fatalf("commands ran despite lockout rejection: %v", env.SimulatedEnv.Commands)
	}
	// Explicit confirmation allows the deliberate exclusion to proceed.
	res, err := s.nftApply(context.Background(), NftApplyInput{OperatorIP: "203.0.113.9", LockoutConfirmed: true})
	if err != nil {
		t.Fatalf("confirmed lockout apply failed: %v", err)
	}
	if !res.OK || !res.WouldExclude {
		t.Fatalf("confirmed result should succeed and report exclusion: %+v", res)
	}
}

func TestNftVerifyRequiresLoopbackAndOperator(t *testing.T) {
	paths, env := setupNftPaths(t, "10.0.0.0/24\n", "2001:db8::/32\n")
	env.listing = validListing("10.0.0.0/24", "2001:db8::/32")
	s := &server{deps: Deps{Env: env, Paths: paths}}
	res, err := s.nftVerify(context.Background(), NftVerifyInput{OperatorIP: "203.0.113.8"})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.AllowedLoopback || res.OperatorAllowed || !res.WouldExclude {
		t.Fatalf("unexpected verification: %+v", res)
	}
	if len(res.SetsPresent) != 2 {
		t.Fatalf("sets should be present: %+v", res)
	}

	env.listing = validListing("127.0.0.0/8, 10.0.0.0/24, 203.0.113.8", "::1, 2001:db8::/32")
	res, err = s.nftVerify(context.Background(), NftVerifyInput{OperatorIP: "203.0.113.8"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.AllowedLoopback || !res.OperatorAllowed || res.WouldExclude {
		t.Fatalf("unexpected successful verification: %+v", res)
	}
}

func TestNftVerifyDetectsMissingExpectedMemberAndRangeCompression(t *testing.T) {
	paths, env := setupNftPaths(t, "127.0.0.0/8\n10.0.0.0/24\n203.0.113.8/32\n", "::1/128\n")
	// auto-merge may compress CIDRs into address ranges.
	env.listing = validListing("127.0.0.0-127.255.255.255, 10.0.0.0-10.0.0.255, 203.0.113.8", "::1")
	s := &server{deps: Deps{Env: env, Paths: paths}}
	res, err := s.nftVerify(context.Background(), NftVerifyInput{OperatorIP: "203.0.113.8"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.OperatorAllowed {
		t.Fatalf("range-compressed kernel set should verify: %+v", res)
	}

	env.listing = validListing("127.0.0.0/8, 10.0.0.0/24", "::1")
	res, err = s.nftVerify(context.Background(), NftVerifyInput{OperatorIP: "203.0.113.8"})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.OperatorAllowed {
		t.Fatalf("missing expected member/operator should fail: %+v", res)
	}
}

// Dev mode uses a plain SimulatedEnv; apply must verify what it loaded from the
// rendered `elements = { ... }` set files (regression: always nft_verify_failed).
func TestNftApplyDevSimulatedEnvRenderedSets(t *testing.T) {
	v4, v6, err := render.RenderClients(configstate.State{Clients: []configstate.Client{{CIDR: "10.0.0.0/8"}}})
	if err != nil {
		t.Fatal(err)
	}
	paths, _ := setupNftPaths(t, string(v4), string(v6))
	s := &server{deps: Deps{Env: &apply.SimulatedEnv{}, Paths: paths}}
	res, err := s.nftApply(context.Background(), NftApplyInput{OperatorIP: "10.0.0.9"})
	if err != nil || !res.OK || !res.OperatorAllowed {
		t.Fatalf("dev apply failed: %+v %v", res, err)
	}
	if _, err := s.nftApply(context.Background(), NftApplyInput{OperatorIP: "192.0.2.9"}); err == nil {
		t.Fatal("expected lockout rejection for uncovered operator")
	}
}
