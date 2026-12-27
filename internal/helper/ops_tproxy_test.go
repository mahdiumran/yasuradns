package helper

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/db"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
	"yasuradns/internal/route"
)

type tproxyTestEnv struct {
	apply.SimulatedEnv
	confPath        string
	stagePath       string
	listing         string
	tablePresent    bool
	failOriginalChk bool
	failStagedChk   bool
	failLoad        bool
	failDelete      bool
	failRestoreLoad bool
	loadCount       int
}

func (e *tproxyTestEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	_, _ = e.SimulatedEnv.Run(ctx, name, args...)
	switch {
	case name == nftBin && len(args) >= 3 && args[0] == "-c" && args[1] == "-f":
		if e.failOriginalChk && args[2] == e.confPath {
			return "Error: syntax error in input", errors.New("exit status 1")
		}
		if e.failStagedChk && args[2] == e.stagePath {
			return "Error: syntax error in staged ruleset", errors.New("exit status 1")
		}
		return "ok", nil
	case name == nftBin && len(args) == 2 && args[0] == "-f":
		e.loadCount++
		if (e.failLoad && e.loadCount == 1) || (e.failRestoreLoad && e.loadCount > 1) {
			if e.failLoad && e.tablePresent {
				e.tablePresent = false
				e.listing = ""
			}
			return "Error: could not load ruleset", errors.New("exit status 1")
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			return "", err
		}
		var kept []string
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "delete table inet mangle") {
				continue
			}
			kept = append(kept, line)
		}
		e.listing = strings.Join(kept, "\n")
		e.tablePresent = true
		return "ok", nil
	case name == nftBin && len(args) == 4 && args[0] == "list" && args[1] == "table":
		if !e.tablePresent {
			return "", errors.New("Error: No such file or directory")
		}
		return e.listing, nil
	case name == nftBin && len(args) == 4 && args[0] == "delete" && args[1] == "table":
		if e.failDelete {
			return "Error: device or resource busy", errors.New("exit status 1")
		}
		e.tablePresent = false
		e.listing = ""
		return "ok", nil
	}
	return "ok", nil
}

func setupTProxy(t *testing.T) (render.Paths, string, *tproxyTestEnv) {
	t.Helper()
	root := t.TempDir()
	paths := render.Paths{Root: root}
	conf, err := render.RenderTProxy(true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.TProxyConf()), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.TProxyConf(), conf, 0644); err != nil {
		t.Fatal(err)
	}
	env := &tproxyTestEnv{
		confPath:  paths.TProxyConf(),
		stagePath: TProxyConfigPath(paths),
		listing:   string(conf),
	}
	return paths, string(conf), env
}

func assertNoShell(t *testing.T, commands [][]string) {
	t.Helper()
	for _, c := range commands {
		if len(c) == 0 {
			continue
		}
		if c[0] == "sh" || c[0] == "bash" || c[0] == "-c" {
			t.Fatalf("shell command used: %v", c)
		}
		for i, arg := range c {
			if arg == "-c" && (c[0] == "sh" || c[0] == "bash" || (i > 0 && c[i-1] == "sh")) {
				t.Fatalf("shell flag used: %v", c)
			}
		}
	}
}

func TestTProxyApplyValidatesAndVerifiesKernel(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	s := &server{deps: Deps{Env: env, Paths: paths}}

	res, err := s.tproxyApply(context.Background(), TProxyApplyInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.TablePresent || len(res.SetsPresent) != 2 || !res.Skip4OK || !res.Skip6OK || !res.RulesOK {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !env.Ran(nftBin, "-c", "-f", paths.TProxyConf()) {
		t.Fatalf("source config was not validated: %v", env.SimulatedEnv.Commands)
	}
	if !env.Ran(nftBin, "-c", "-f", TProxyConfigPath(paths)) {
		t.Fatalf("staged batch was not validated: %v", env.SimulatedEnv.Commands)
	}
	if !env.Ran(nftBin, "-f", TProxyConfigPath(paths)) {
		t.Fatalf("staged batch was not loaded: %v", env.SimulatedEnv.Commands)
	}
	if env.Ran(nftBin, "delete", "table", "inet", "mangle") {
		t.Fatalf("delete issued for an absent table: %v", env.SimulatedEnv.Commands)
	}
	b, err := os.ReadFile(TProxyConfigPath(paths))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != conf {
		t.Fatalf("staged batch without a live table must equal the source config:\n%s", b)
	}
	assertNoShell(t, env.SimulatedEnv.Commands)
}

func TestTProxyApplyReplacesExistingTable(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	env.tablePresent = true
	env.listing = conf
	s := &server{deps: Deps{Env: env, Paths: paths}}

	res, err := s.tproxyApply(context.Background(), TProxyApplyInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("unexpected result: %+v", res)
	}
	b, err := os.ReadFile(TProxyConfigPath(paths))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "delete table inet mangle\n") {
		t.Fatalf("existing table must be deleted first:\n%s", b)
	}
}

func TestTProxyApplyRejectsHeaderOnlyConfig(t *testing.T) {
	paths := render.Paths{Root: t.TempDir()}
	conf, err := render.RenderTProxy(false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.TProxyConf()), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.TProxyConf(), conf, 0644); err != nil {
		t.Fatal(err)
	}
	env := &tproxyTestEnv{confPath: paths.TProxyConf(), stagePath: TProxyConfigPath(paths)}
	s := &server{deps: Deps{Env: env, Paths: paths}}

	_, err = s.tproxyApply(context.Background(), TProxyApplyInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "tproxy_config_invalid" {
		t.Fatalf("expected tproxy_config_invalid, got %v", err)
	}
	if len(env.SimulatedEnv.Commands) != 0 {
		t.Fatalf("nft ran for an inactive config: %v", env.SimulatedEnv.Commands)
	}
}

func TestTProxyApplyValidationFailureLeavesActiveTable(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	env.tablePresent = true
	env.listing = conf
	env.failStagedChk = true
	s := &server{deps: Deps{Env: env, Paths: paths}}

	_, err := s.tproxyApply(context.Background(), TProxyApplyInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "tproxy_validation_failed" {
		t.Fatalf("expected tproxy_validation_failed, got %v", err)
	}
	if env.Ran(nftBin, "delete", "table", "inet", "mangle") {
		t.Fatalf("active table deleted after failed validation: %v", env.SimulatedEnv.Commands)
	}
	if env.Ran(nftBin, "-f", TProxyConfigPath(paths)) {
		t.Fatalf("batch loaded after failed validation: %v", env.SimulatedEnv.Commands)
	}
	if !env.tablePresent {
		t.Fatal("fake active table was mutated")
	}
}

func TestTProxyApplyLoadFailure(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	env.tablePresent = true
	env.listing = conf
	env.failLoad = true
	s := &server{deps: Deps{Env: env, Paths: paths}}
	_, err := s.tproxyApply(context.Background(), TProxyApplyInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "tproxy_apply_failed" {
		t.Fatalf("expected tproxy_apply_failed, got %v", err)
	}
	if !env.tablePresent || env.listing != conf {
		t.Fatalf("previous table was not restored: present=%v listing=%q", env.tablePresent, env.listing)
	}
	if env.loadCount != 2 {
		t.Fatalf("expected failed replacement + successful rollback, loads=%d", env.loadCount)
	}
}

func TestTProxyVerifyDetectsMissingTableSetElementAndRules(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	s := &server{deps: Deps{Env: env, Paths: paths}}

	env.tablePresent = false
	res, err := s.tproxyVerify(context.Background(), TProxyVerifyInput{})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.TablePresent {
		t.Fatalf("missing table should fail: %+v", res)
	}

	env.tablePresent = true
	env.listing = conf
	res, err = s.tproxyVerify(context.Background(), TProxyVerifyInput{})
	if err != nil || !res.OK {
		t.Fatalf("valid kernel state should verify: %+v err=%v", res, err)
	}

	env.listing = strings.Replace(conf, "set skip6 {", "set skip6_other {", 1)
	res, _ = s.tproxyVerify(context.Background(), TProxyVerifyInput{})
	if res.OK || res.Skip6OK {
		t.Fatalf("missing skip6 set should fail: %+v", res)
	}

	env.listing = strings.Replace(conf, "10.0.0.0/8, ", "", 1)
	res, _ = s.tproxyVerify(context.Background(), TProxyVerifyInput{})
	if res.OK || res.Skip4OK {
		t.Fatalf("missing skip4 element should fail: %+v", res)
	}

	env.listing = strings.Replace(conf, "udp dport 53 tproxy to :53 meta mark set 0x1 accept\n", "", 1)
	res, _ = s.tproxyVerify(context.Background(), TProxyVerifyInput{})
	if res.OK || res.RulesOK {
		t.Fatalf("missing tproxy rule should fail: %+v", res)
	}

	env.listing = strings.Replace(conf, "priority mangle", "priority filter", 1)
	res, _ = s.tproxyVerify(context.Background(), TProxyVerifyInput{})
	if res.OK || res.RulesOK {
		t.Fatalf("wrong hook priority should fail: %+v", res)
	}
}

func TestTProxyVerifyAcceptsCompressedRangesAndAddresses(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	env.tablePresent = true
	listing := strings.Replace(conf, "127.0.0.0/8", "127.0.0.0-127.255.255.255", 1)
	listing = strings.Replace(listing, "::1/128", "::1", 1)
	listing = strings.Replace(listing, "192.168.0.0/16", "192.168.0.0-192.168.255.255", 1)
	env.listing = listing
	s := &server{deps: Deps{Env: env, Paths: paths}}
	res, err := s.tproxyVerify(context.Background(), TProxyVerifyInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("compressed kernel set should verify: %+v", res)
	}
}

func TestTProxyCleanupRemovesOnlyMangle(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	env.tablePresent = true
	env.listing = conf
	s := &server{deps: Deps{Env: env, Paths: paths}}

	res, err := s.tproxyCleanup(context.Background(), TProxyCleanupInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.Removed || res.TablePresent || env.tablePresent {
		t.Fatalf("unexpected cleanup result: %+v", res)
	}
	if !env.Ran(nftBin, "delete", "table", "inet", "mangle") {
		t.Fatalf("mangle table was not deleted: %v", env.SimulatedEnv.Commands)
	}
	for _, c := range env.SimulatedEnv.Commands {
		for _, arg := range c {
			if arg == "yasuradns_dns" {
				t.Fatalf("cleanup touched yasuradns_dns: %v", c)
			}
		}
	}
	assertNoShell(t, env.SimulatedEnv.Commands)
}

func TestTProxyCleanupAbsentAndFailure(t *testing.T) {
	paths, conf, env := setupTProxy(t)
	s := &server{deps: Deps{Env: env, Paths: paths}}

	res, err := s.tproxyCleanup(context.Background(), TProxyCleanupInput{})
	if err != nil || !res.OK || res.Removed || res.TablePresent {
		t.Fatalf("absent table cleanup: %+v err=%v", res, err)
	}
	if env.Ran(nftBin, "delete", "table", "inet", "mangle") {
		t.Fatalf("delete issued for absent table: %v", env.SimulatedEnv.Commands)
	}

	env.tablePresent = true
	env.listing = conf
	env.failDelete = true
	_, err = s.tproxyCleanup(context.Background(), TProxyCleanupInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "tproxy_cleanup_failed" {
		t.Fatalf("expected tproxy_cleanup_failed, got %v", err)
	}
}

type routeTestState struct {
	rules  []string
	routes []string
}

type tproxyRouteEnv struct {
	apply.SimulatedEnv
	v4, v6      routeTestState
	failEnable  bool
	failDisable bool
	unitMissing bool
	unitDisable bool
}

func (e *tproxyRouteEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	_, _ = e.SimulatedEnv.Run(ctx, name, args...)
	if name == engine.SystemctlPath {
		if len(args) == 0 {
			return "", nil
		}
		switch args[0] {
		case "enable":
			if e.failEnable {
				return "Failed to enable unit", errors.New("exit status 1")
			}
			return "", nil
		case "disable":
			if e.failDisable {
				return "Failed to disable unit", errors.New("exit status 1")
			}
			e.unitDisable = true
			return "", nil
		case "is-enabled":
			if e.unitMissing {
				return "Failed to get unit file state: No such file or directory", errors.New("exit status 1")
			}
			if e.unitDisable {
				return "disabled\n", nil
			}
			return "enabled", nil
		}
		return "simulated ok", nil
	}
	if name != "ip" {
		return "simulated ok", nil
	}
	fam := &e.v4
	rest := args
	if len(rest) > 0 && rest[0] == "-6" {
		fam = &e.v6
		rest = rest[1:]
	}
	if len(rest) >= 2 && rest[0] == "rule" && rest[1] == "show" {
		return strings.Join(fam.rules, "\n"), nil
	}
	if len(rest) >= 4 && rest[0] == "route" && rest[1] == "show" && rest[2] == "table" && rest[3] == "100" {
		return strings.Join(fam.routes, "\n"), nil
	}
	if len(rest) >= 2 && rest[0] == "rule" && rest[1] == "add" {
		fam.rules = append(fam.rules, "32765:\tfrom all fwmark 0x1 lookup 100")
		return "", nil
	}
	if len(rest) >= 2 && rest[0] == "route" && rest[1] == "add" {
		fam.routes = append(fam.routes, "local default dev lo scope host table 100")
		return "", nil
	}
	if len(rest) >= 2 && rest[0] == "rule" && rest[1] == "del" {
		pref := ""
		for i := 2; i+1 < len(rest); i++ {
			if rest[i] == "pref" {
				pref = rest[i+1]
			}
		}
		filtered := fam.rules[:0]
		for _, line := range fam.rules {
			if pref != "" && strings.HasPrefix(line, pref+":") {
				continue
			}
			filtered = append(filtered, line)
		}
		fam.rules = filtered
		return "", nil
	}
	if len(rest) >= 2 && rest[0] == "route" && rest[1] == "del" {
		filtered := fam.routes[:0]
		for _, line := range fam.routes {
			if strings.Contains(line, "local default dev lo") {
				continue
			}
			filtered = append(filtered, line)
		}
		fam.routes = filtered
		return "", nil
	}
	return "", fmt.Errorf("unexpected ip args: %v", args)
}

func routesServerWithDB(t *testing.T, env *tproxyRouteEnv) *server {
	t.Helper()
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "yasuradns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return &server{deps: Deps{Env: env, DB: d}}
}

func settingValue(t *testing.T, d *sql.DB, key string) string {
	t.Helper()
	var v string
	err := d.QueryRow(`SELECT v FROM settings WHERE k=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTProxyRoutesApplyAddsPersistsAndIsIdempotent(t *testing.T) {
	env := &tproxyRouteEnv{}
	s := routesServerWithDB(t, env)

	res, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.UnitEnabled || len(res.Families) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	for _, fr := range res.Families {
		if !fr.RuleAdded || !fr.RouteAdded || !fr.OwnedRule || !fr.OwnedRoute {
			t.Fatalf("family not fully created/owned: %+v", fr)
		}
	}
	for _, key := range []string{"tproxy_owned_rule4", "tproxy_owned_route4", "tproxy_owned_rule6", "tproxy_owned_route6"} {
		if got := settingValue(t, s.deps.DB, key); got != "yes" {
			t.Fatalf("%s=%q, want yes", key, got)
		}
	}
	if !env.Ran(engine.SystemctlPath, "enable", tproxyRoutingUnit) {
		t.Fatalf("persistence unit not enabled: %v", env.SimulatedEnv.Commands)
	}
	if !env.Ran("ip", "-6", "rule", "add", "fwmark", "0x1", "lookup", "100", "pref", "32765") {
		t.Fatalf("IPv6 rule not added with -6: %v", env.SimulatedEnv.Commands)
	}
	assertNoShell(t, env.SimulatedEnv.Commands)

	before := countArgs(env.SimulatedEnv.Commands, "ip", "rule", "add")
	res, err = s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("idempotent apply failed: %+v", res)
	}
	after := countArgs(env.SimulatedEnv.Commands, "ip", "rule", "add")
	if after != before {
		t.Fatalf("idempotent apply duplicated rules: before=%d after=%d", before, after)
	}
	for _, fr := range res.Families {
		if fr.RuleAdded || fr.RouteAdded || !fr.OwnedRule || !fr.OwnedRoute {
			t.Fatalf("existing owned entries must stay owned: %+v", fr)
		}
	}
}

func countArgs(commands [][]string, prefix ...string) int {
	n := 0
	for _, c := range commands {
		if len(c) < len(prefix) {
			continue
		}
		ok := true
		for i, want := range prefix {
			if c[i] != want {
				ok = false
				break
			}
		}
		if ok {
			n++
		}
	}
	return n
}

func TestTProxyRoutesAdoptionAndCleanupPreservesManual(t *testing.T) {
	env := &tproxyRouteEnv{}
	env.v4.rules = []string{"32765:\tfrom all fwmark 0x1 lookup 100"}
	env.v4.routes = []string{"local default dev lo scope host table 100"}
	s := routesServerWithDB(t, env)

	res, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("adoption apply failed: %+v", res)
	}
	for _, fr := range res.Families {
		if fr.Family == "v4" {
			if fr.RuleAdded || fr.RouteAdded || fr.OwnedRule || fr.OwnedRoute {
				t.Fatalf("manual v4 state must be adopted, not owned: %+v", fr)
			}
		}
	}
	if got := settingValue(t, s.deps.DB, "tproxy_owned_rule4"); got != "no" {
		t.Fatalf("rule4 marker=%q, want no", got)
	}
	if got := settingValue(t, s.deps.DB, "tproxy_owned_route6"); got != "yes" {
		t.Fatalf("route6 marker=%q, want yes", got)
	}

	ver, err := s.tproxyRoutesVerify(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !ver.OK || !ver.UnitEnabled || !ver.UnitOK {
		t.Fatalf("unexpected verify: %+v", ver)
	}
	for _, fr := range ver.Families {
		if fr.Family == "v4" && (fr.OwnedRule || fr.OwnedRoute) {
			t.Fatalf("v4 must remain adopted/manual: %+v", fr)
		}
		if fr.Family == "v6" && (!fr.OwnedRule || !fr.OwnedRoute) {
			t.Fatalf("v6 must be owned: %+v", fr)
		}
	}

	cl, err := s.tproxyRoutesCleanup(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !cl.OK || cl.UnitEnabled {
		t.Fatalf("unexpected cleanup: %+v", cl)
	}
	for _, fr := range cl.Families {
		switch fr.Family {
		case "v4":
			if fr.RuleRemoved || fr.RouteRemoved || !fr.KeptAdopted || !fr.Remaining {
				t.Fatalf("manual v4 state must be kept: %+v", fr)
			}
		case "v6":
			if !fr.RuleRemoved || !fr.RouteRemoved || fr.KeptAdopted || fr.Remaining {
				t.Fatalf("owned v6 state must be removed: %+v", fr)
			}
		}
	}
	if len(env.v4.rules) != 1 || len(env.v4.routes) != 1 {
		t.Fatalf("manual v4 entries were removed: rules=%v routes=%v", env.v4.rules, env.v4.routes)
	}
	if settingValue(t, s.deps.DB, "tproxy_owned_rule4") != "no" {
		t.Fatal("adopted marker must survive cleanup while entries remain")
	}
	if settingValue(t, s.deps.DB, "tproxy_owned_rule6") != "" || settingValue(t, s.deps.DB, "tproxy_owned_route6") != "" {
		t.Fatal("owned markers must be deleted after removal")
	}
	if !env.Ran(engine.SystemctlPath, "disable", tproxyRoutingUnit) {
		t.Fatalf("persistence unit not disabled: %v", env.SimulatedEnv.Commands)
	}
}

func TestTProxyRoutesCleanupOwnedRemovesEverything(t *testing.T) {
	env := &tproxyRouteEnv{}
	s := routesServerWithDB(t, env)
	if _, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{}); err != nil {
		t.Fatal(err)
	}
	res, err := s.tproxyRoutesCleanup(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.UnitEnabled {
		t.Fatalf("unexpected cleanup: %+v", res)
	}
	for _, fr := range res.Families {
		if !fr.RuleRemoved || !fr.RouteRemoved || fr.KeptAdopted || fr.Remaining {
			t.Fatalf("owned family not fully removed: %+v", fr)
		}
	}
	if len(env.v4.rules) != 0 || len(env.v4.routes) != 0 || len(env.v6.rules) != 0 || len(env.v6.routes) != 0 {
		t.Fatalf("route state remains: %+v %+v", env.v4, env.v6)
	}
	for _, key := range []string{"tproxy_owned_rule4", "tproxy_owned_route4", "tproxy_owned_rule6", "tproxy_owned_route6"} {
		if got := settingValue(t, s.deps.DB, key); got != "" {
			t.Fatalf("%s marker not deleted: %q", key, got)
		}
	}
	for _, c := range env.SimulatedEnv.Commands {
		for _, arg := range c {
			if arg == "flush" {
				t.Fatalf("cleanup flushed state: %v", c)
			}
		}
	}
}

func TestTProxyRoutesVerifyDetectsMissing(t *testing.T) {
	env := &tproxyRouteEnv{}
	s := routesServerWithDB(t, env)
	if _, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{}); err != nil {
		t.Fatal(err)
	}
	env.v4.routes = nil
	res, err := s.tproxyRoutesVerify(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatalf("missing v4 route must make overall verify fail: %+v", res)
	}
	for _, fr := range res.Families {
		if fr.Family == "v4" && (fr.OK || fr.RoutePresent) {
			t.Fatalf("v4 route should be missing: %+v", fr)
		}
	}
}

func TestTProxyRoutesVerifyReportsUnitDrift(t *testing.T) {
	env := &tproxyRouteEnv{unitDisable: true}
	s := routesServerWithDB(t, env)
	if _, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{}); err != nil {
		t.Fatal(err)
	}
	res, err := s.tproxyRoutesVerify(context.Background(), TProxyRoutesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.UnitEnabled || res.UnitOK {
		t.Fatalf("disabled unit must surface as drift: %+v", res)
	}
}

func TestTProxyRoutesCleanupWithoutDBPreservesAdopted(t *testing.T) {
	env := &tproxyRouteEnv{}
	env.v4.rules = []string{"32765:\tfrom all fwmark 0x1 lookup 100"}
	env.v4.routes = []string{"local default dev lo scope host table 100"}
	s := &server{deps: Deps{Env: env}}

	res, err := s.tproxyRoutesCleanup(context.Background(), TProxyRoutesInput{Families: []string{"v4"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("unexpected cleanup: %+v", res)
	}
	fr := res.Families[0]
	if fr.RuleRemoved || fr.RouteRemoved || !fr.KeptAdopted || !fr.Remaining {
		t.Fatalf("unknown ownership must preserve entries: %+v", fr)
	}
	if len(env.v4.rules) != 1 || len(env.v4.routes) != 1 {
		t.Fatalf("adopted entries were removed: %+v", env.v4)
	}
}

func TestTProxyRoutesValidatesFamilies(t *testing.T) {
	env := &tproxyRouteEnv{}
	s := &server{deps: Deps{Env: env}}
	_, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{Families: []string{"v4", "v9"}})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "bad_request" {
		t.Fatalf("expected bad_request, got %v", err)
	}
	if len(env.SimulatedEnv.Commands) != 0 {
		t.Fatalf("commands ran for invalid family: %v", env.SimulatedEnv.Commands)
	}
}

func TestTProxyRoutesUnitEnableFailure(t *testing.T) {
	env := &tproxyRouteEnv{failEnable: true}
	s := routesServerWithDB(t, env)
	_, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "tproxy_unit_failed" {
		t.Fatalf("expected tproxy_unit_failed, got %v", err)
	}
}

func TestTProxyRoutesApplyNilDBKeepsCreatedOwnership(t *testing.T) {
	env := &tproxyRouteEnv{}
	s := &server{deps: Deps{Env: env}}
	first, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{Families: []string{"v4"}})
	if err != nil || !first.Families[0].OwnedRule || !first.Families[0].OwnedRoute {
		t.Fatalf("first apply should own created entries: %+v err=%v", first, err)
	}
	second, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{Families: []string{"v4"}})
	if err != nil || !second.Families[0].OwnedRule || !second.Families[0].OwnedRoute {
		t.Fatalf("nil-DB in-memory ownership should persist during process: %+v err=%v", second, err)
	}
}

func TestTProxyRoutesUnitDisableFailure(t *testing.T) {
	env := &tproxyRouteEnv{}
	s := routesServerWithDB(t, env)
	if _, err := s.tproxyRoutesApply(context.Background(), TProxyRoutesInput{}); err != nil {
		t.Fatal(err)
	}
	env.failDisable = true
	_, err := s.tproxyRoutesCleanup(context.Background(), TProxyRoutesInput{})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "tproxy_unit_failed" {
		t.Fatalf("expected tproxy_unit_failed, got %v", err)
	}
	if len(env.v4.rules) != 0 || len(env.v4.routes) != 0 {
		t.Fatalf("routes should already be clean before unit failure: %+v", env.v4)
	}
}

var _ = route.FamilyV4

func TestTProxyRulesAcceptZeroPaddedMark(t *testing.T) {
	conf, err := render.RenderTProxy(true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if listing := strings.ReplaceAll(string(conf), "set 0x1 ", "set 0x00000001 "); !tproxyRulesOK(listing) {
		t.Fatal("the listing format of real nft must verify")
	}
	if tproxyRulesOK(strings.ReplaceAll(string(conf), "set 0x1 ", "set 0x00000010 ")) {
		t.Fatal("a different mark must not verify")
	}
}
