package helper

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"

	"yasuradns/internal/render"
	"yasuradns/internal/route"
)

const (
	tproxyRoutingUnit = "yasuradns-tproxy-routing.service"
	tproxyTable       = "mangle"
)

type TProxyApplyInput struct{}

type TProxyVerifyInput struct{}

type TProxyCleanupInput struct{}

// TProxyVerifyResult is the kernel readback of the managed nftables table.
type TProxyVerifyResult struct {
	OK           bool     `json:"ok"`
	TablePresent bool     `json:"table_present"`
	SetsPresent  []string `json:"sets_present"`
	Skip4OK      bool     `json:"skip4_ok"`
	Skip6OK      bool     `json:"skip6_ok"`
	RulesOK      bool     `json:"rules_ok"`
	Details      []string `json:"details"`
}

type TProxyCleanupResult struct {
	OK           bool     `json:"ok"`
	Removed      bool     `json:"removed"`
	TablePresent bool     `json:"table_present"`
	Details      []string `json:"details"`
}

// TProxyConfigPath is the fixed staging path for the validated mangle batch.
func TProxyConfigPath(p render.Paths) string {
	return filepath.Join(p.StagingDir(), "nft", "tproxy.conf")
}

func (s *server) tproxyApply(ctx context.Context, _ TProxyApplyInput) (TProxyVerifyResult, error) {
	p := s.deps.Paths
	confPath := p.TProxyConf()

	raw, err := s.deps.Env.ReadFile(confPath)
	if err != nil {
		return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_config_invalid", Message: err.Error()}
	}
	if !tproxyConfigUsable(string(raw)) {
		// A disabled/header-only render is not a configuration that can be
		// loaded; reporting success here would fake an active TProxy.
		return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_config_invalid", Message: "konfigurasi " + confPath + " tidak berisi table inet mangle yang aktif"}
	}

	// Validate the source file exactly as rendered before staging anything.
	out, err := s.deps.Env.Run(ctx, nftBin, "-c", "-f", confPath)
	if err != nil {
		return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_validation_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}

	// Deleting the table first makes the load a replacement instead of a merge.
	// Only add the delete when the table actually exists.
	listOut, listErr := s.deps.Env.Run(ctx, nftBin, "list", "table", "inet", tproxyTable)
	tablePresent := listErr == nil && strings.Contains(listOut, "table inet "+tproxyTable)
	if listErr != nil && !nftNotFound(listOut+" "+listErr.Error()) {
		return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_apply_failed", Message: strings.TrimSpace(listOut + " " + listErr.Error())}
	}

	previous := listOut
	batch := string(raw)
	if tablePresent {
		batch = "delete table inet " + tproxyTable + "\n" + batch
	}
	stage := TProxyConfigPath(p)
	if err := s.deps.Env.WriteFileAtomic(stage, []byte(batch), 0600); err != nil {
		return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_apply_failed", Message: err.Error()}
	}

	// The staged batch (delete + full config) is validated as a unit. A failed
	// check must leave the active table exactly as it was.
	out, err = s.deps.Env.Run(ctx, nftBin, "-c", "-f", stage)
	if err != nil {
		return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_validation_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	out, err = s.deps.Env.Run(ctx, nftBin, "-f", stage)
	if err != nil {
		if tablePresent {
			if rollbackErr := s.restoreTProxyTable(ctx, stage, previous); rollbackErr != nil {
				return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_apply_failed", Message: strings.TrimSpace(out+" "+err.Error()) + "; rollback failed: " + rollbackErr.Error()}
			}
		}
		return TProxyVerifyResult{}, &RemoteError{Code: "tproxy_apply_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}

	res, err := s.tproxyVerify(ctx, TProxyVerifyInput{})
	if err != nil {
		if tablePresent {
			if rollbackErr := s.restoreTProxyTable(ctx, stage, previous); rollbackErr != nil {
				return res, &RemoteError{Code: "tproxy_verify_failed", Message: err.Error() + "; rollback failed: " + rollbackErr.Error()}
			}
		}
		return res, err
	}
	if !res.OK {
		if tablePresent {
			if rollbackErr := s.restoreTProxyTable(ctx, stage, previous); rollbackErr != nil {
				return res, &RemoteError{Code: "tproxy_verify_failed", Message: strings.Join(res.Details, "; ") + "; rollback failed: " + rollbackErr.Error()}
			}
		}
		return res, &RemoteError{Code: "tproxy_verify_failed", Message: strings.Join(res.Details, "; ")}
	}
	return res, nil
}

func (s *server) restoreTProxyTable(ctx context.Context, stage, previous string) error {
	batch := "delete table inet " + tproxyTable + "\n" + previous
	if err := s.deps.Env.WriteFileAtomic(stage, []byte(batch), 0600); err != nil {
		return err
	}
	if out, err := s.deps.Env.Run(ctx, nftBin, "-c", "-f", stage); err != nil {
		return fmt.Errorf("validate previous table: %s", strings.TrimSpace(out+" "+err.Error()))
	}
	if out, err := s.deps.Env.Run(ctx, nftBin, "-f", stage); err != nil {
		return fmt.Errorf("restore previous table: %s", strings.TrimSpace(out+" "+err.Error()))
	}
	return nil
}

func tproxyConfigUsable(conf string) bool {
	required := []string{
		"table inet mangle {",
		"set skip4 {",
		"set skip6 {",
		"type filter hook prerouting priority mangle",
		"ip daddr @skip4 return",
		"ip6 daddr @skip6 return",
		"udp dport 53 tproxy to :53 meta mark set 0x1 accept",
		"tcp dport 53 tproxy to :53 meta mark set 0x1 accept",
	}
	for _, want := range required {
		if !strings.Contains(conf, want) {
			return false
		}
	}
	return true
}

func (s *server) tproxyVerify(ctx context.Context, _ TProxyVerifyInput) (TProxyVerifyResult, error) {
	res := TProxyVerifyResult{
		SetsPresent: []string{},
		Details:     []string{},
	}
	out, err := s.deps.Env.Run(ctx, nftBin, "list", "table", "inet", tproxyTable)
	if err != nil {
		res.Details = append(res.Details, "table unavailable: "+strings.TrimSpace(out+" "+err.Error()))
		return res, nil
	}
	res.TablePresent = strings.Contains(out, "table inet "+tproxyTable)
	if !res.TablePresent {
		res.Details = append(res.Details, "table inet mangle missing")
		return res, nil
	}

	typesOK := true
	for _, name := range []string{"skip4", "skip6"} {
		block := nftBlock(out, "set "+name+" {")
		if block == "" {
			res.Details = append(res.Details, "missing set "+name)
			typesOK = false
			continue
		}
		res.SetsPresent = append(res.SetsPresent, name)
		want := "typeof ip daddr"
		if name == "skip6" {
			want = "typeof ip6 daddr"
		}
		if !strings.Contains(block, want) {
			res.Details = append(res.Details, "set "+name+" has wrong type, want "+want)
			typesOK = false
		}
	}

	expected4, expected6, expErr := tproxyExpectedSkips()
	if expErr != nil {
		res.Details = append(res.Details, "reference skip sets unavailable: "+expErr.Error())
	} else {
		res.Skip4OK = tproxySetCovers("skip4", nftElements(out, "skip4"), expected4, &res)
		res.Skip6OK = tproxySetCovers("skip6", nftElements(out, "skip6"), expected6, &res)
	}

	res.RulesOK = tproxyRulesOK(out)
	if !res.RulesOK {
		res.Details = append(res.Details, "prerouting hook/skip returns/tproxy ordering incorrect")
	}

	res.OK = res.TablePresent &&
		len(res.SetsPresent) == 2 &&
		typesOK &&
		res.Skip4OK &&
		res.Skip6OK &&
		res.RulesOK
	return res, nil
}

func (s *server) tproxyCleanup(ctx context.Context, _ TProxyCleanupInput) (TProxyCleanupResult, error) {
	res := TProxyCleanupResult{Details: []string{}}

	out, err := s.deps.Env.Run(ctx, nftBin, "list", "table", "inet", tproxyTable)
	if err != nil {
		if !nftNotFound(out + " " + err.Error()) {
			return res, &RemoteError{Code: "tproxy_cleanup_failed", Message: strings.TrimSpace(out + " " + err.Error())}
		}
		res.OK = true
		res.Details = append(res.Details, "table inet mangle already absent")
		return res, nil
	}
	if !strings.Contains(out, "table inet "+tproxyTable) {
		res.OK = true
		res.Details = append(res.Details, "table inet mangle already absent")
		return res, nil
	}

	out, err = s.deps.Env.Run(ctx, nftBin, "delete", "table", "inet", tproxyTable)
	if err != nil && !nftNotFound(out+" "+err.Error()) {
		return res, &RemoteError{Code: "tproxy_cleanup_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	res.Removed = err == nil

	out, err = s.deps.Env.Run(ctx, nftBin, "list", "table", "inet", tproxyTable)
	if err == nil && strings.Contains(out, "table inet "+tproxyTable) {
		res.TablePresent = true
		return res, &RemoteError{Code: "tproxy_cleanup_failed", Message: "table inet mangle masih ada setelah penghapusan"}
	}
	res.OK = true
	return res, nil
}

func nftBlock(s, header string) string {
	i := strings.Index(s, header)
	if i < 0 {
		return ""
	}
	rest := s[i:]
	depth := 0
	for j := 0; j < len(rest); j++ {
		switch rest[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return rest[:j+1]
			}
		}
	}
	return rest
}

func tproxyExpectedSkips() ([]netip.Prefix, []netip.Prefix, error) {
	raw, err := render.RenderTProxy(true, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	v4, err := prefixesFromElements(nftElements(string(raw), "skip4"))
	if err != nil {
		return nil, nil, err
	}
	v6, err := prefixesFromElements(nftElements(string(raw), "skip6"))
	if err != nil {
		return nil, nil, err
	}
	return v4, v6, nil
}

func prefixesFromElements(elems []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(elems))
	for _, raw := range elems {
		e := cleanNftElement(raw)
		if e == "" {
			continue
		}
		if p, err := netip.ParsePrefix(e); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		return nil, fmt.Errorf("invalid reference skip element %q", e)
	}
	return out, nil
}

func tproxySetCovers(name string, kernel []string, expected []netip.Prefix, res *TProxyVerifyResult) bool {
	ok := len(kernel) > 0
	for _, p := range expected {
		if !setCoversPrefix(kernel, p) {
			res.Details = append(res.Details, "set "+name+" missing element "+p.String())
			ok = false
		}
	}
	return ok
}

func tproxyRulesOK(out string) bool {
	chain := nftBlock(out, "chain prerouting {")
	if chain == "" {
		return false
	}
	chain = strings.ReplaceAll(chain, "0x00000001", "0x1") // nft lists marks zero-padded
	if !strings.Contains(chain, "type filter hook prerouting priority mangle") &&
		!strings.Contains(chain, "type filter hook prerouting priority -150") {
		return false
	}
	i4 := strings.Index(chain, "ip daddr @skip4 return")
	i6 := strings.Index(chain, "ip6 daddr @skip6 return")
	iu := strings.Index(chain, "udp dport 53 tproxy to :53 meta mark set 0x1 accept")
	it := strings.Index(chain, "tcp dport 53 tproxy to :53 meta mark set 0x1 accept")
	if i4 < 0 || i6 < 0 || iu < 0 || it < 0 {
		return false
	}
	return i4 < i6 && i6 < iu && iu < it
}

// TProxyRoutesInput selects the address families. An empty list means both.
type TProxyRoutesInput struct {
	Families []string `json:"families,omitempty"`
}

type TProxyRoutesApplyFamily struct {
	Family       string   `json:"family"`
	RuleAdded    bool     `json:"rule_added"`
	RouteAdded   bool     `json:"route_added"`
	AdoptedRule  bool     `json:"adopted_rule"`
	AdoptedRoute bool     `json:"adopted_route"`
	RulePresent  bool     `json:"rule_present"`
	RoutePresent bool     `json:"route_present"`
	OwnedRule    bool     `json:"owned_rule"`
	OwnedRoute   bool     `json:"owned_route"`
	Details      []string `json:"details,omitempty"`
}

type TProxyRoutesApplyResult struct {
	OK          bool                      `json:"ok"`
	UnitEnabled bool                      `json:"unit_enabled"`
	Families    []TProxyRoutesApplyFamily `json:"families"`
	Details     []string                  `json:"details"`
}

type TProxyRoutesVerifyFamily struct {
	Family       string   `json:"family"`
	OK           bool     `json:"ok"`
	RulePresent  bool     `json:"rule_present"`
	RoutePresent bool     `json:"route_present"`
	OwnedRule    bool     `json:"owned_rule"`
	OwnedRoute   bool     `json:"owned_route"`
	Details      []string `json:"details,omitempty"`
}

type TProxyRoutesVerifyResult struct {
	OK          bool                       `json:"ok"`
	UnitEnabled bool                       `json:"unit_enabled"`
	UnitOK      bool                       `json:"unit_ok"`
	Families    []TProxyRoutesVerifyFamily `json:"families"`
	Details     []string                   `json:"details"`
}

type TProxyRoutesCleanupFamily struct {
	Family       string   `json:"family"`
	RuleRemoved  bool     `json:"rule_removed"`
	RouteRemoved bool     `json:"route_removed"`
	KeptAdopted  bool     `json:"kept_adopted"`
	Remaining    bool     `json:"remaining"`
	Details      []string `json:"details,omitempty"`
}

type TProxyRoutesCleanupResult struct {
	OK          bool                        `json:"ok"`
	UnitEnabled bool                        `json:"unit_enabled"`
	Families    []TProxyRoutesCleanupFamily `json:"families"`
	Details     []string                    `json:"details"`
}

func tproxyFamilies(in []string) ([]route.Family, error) {
	if len(in) == 0 {
		return []route.Family{route.FamilyV4, route.FamilyV6}, nil
	}
	seen := map[route.Family]bool{}
	var out []route.Family
	for _, raw := range in {
		var f route.Family
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "v4":
			f = route.FamilyV4
		case "v6":
			f = route.FamilyV6
		default:
			return nil, &RemoteError{Code: "bad_request", Message: "family tidak valid: " + raw}
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, nil
}

func familyKey(f route.Family) string {
	if f == route.FamilyV6 {
		return "v6"
	}
	return "v4"
}

func ownedKey(kind string, f route.Family) string {
	suffix := "4"
	if f == route.FamilyV6 {
		suffix = "6"
	}
	return "tproxy_owned_" + kind + suffix
}

func (s *server) loadTProxyOwnership(ctx context.Context, fams []route.Family) map[string]string {
	out := map[string]string{}
	if s.deps.DB == nil {
		s.ownershipMu.Lock()
		defer s.ownershipMu.Unlock()
		for _, f := range fams {
			for _, kind := range []string{"rule", "route"} {
				key := ownedKey(kind, f)
				if v := s.tproxyOwned[key]; v != "" {
					out[key] = v
				}
			}
		}
		return out
	}
	for _, f := range fams {
		for _, kind := range []string{"rule", "route"} {
			key := ownedKey(kind, f)
			var v string
			// Missing rows and read errors both leave ownership unknown; the
			// conservative default is adopted/manual (owned=false).
			if err := s.deps.DB.QueryRowContext(ctx, `SELECT v FROM settings WHERE k=?`, key).Scan(&v); err == nil {
				out[key] = v
			}
		}
	}
	return out
}

func (s *server) saveTProxyOwnership(ctx context.Context, markers map[string]string) error {
	if len(markers) == 0 {
		return nil
	}
	if s.deps.DB == nil {
		s.ownershipMu.Lock()
		defer s.ownershipMu.Unlock()
		if s.tproxyOwned == nil {
			s.tproxyOwned = map[string]string{}
		}
		for key, v := range markers {
			if v == "yes" || v == "no" {
				s.tproxyOwned[key] = v
			}
		}
		return nil
	}
	tx, err := s.deps.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, v := range markers {
		if v != "yes" && v != "no" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, key, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *server) deleteTProxyOwnershipMarker(ctx context.Context, kind string, f route.Family) error {
	key := ownedKey(kind, f)
	if s.deps.DB == nil {
		s.ownershipMu.Lock()
		defer s.ownershipMu.Unlock()
		delete(s.tproxyOwned, key)
		return nil
	}
	_, err := s.deps.DB.ExecContext(ctx, `DELETE FROM settings WHERE k=?`, key)
	return err
}

func nextOwnership(prev string, added bool) string {
	if added {
		return "yes"
	}
	if prev == "yes" || prev == "no" {
		return prev
	}
	return "no"
}

func (s *server) tproxyRoutesApply(ctx context.Context, in TProxyRoutesInput) (TProxyRoutesApplyResult, error) {
	fams, err := tproxyFamilies(in.Families)
	if err != nil {
		return TProxyRoutesApplyResult{}, err
	}
	markers := s.loadTProxyOwnership(ctx, fams)
	res := TProxyRoutesApplyResult{Families: []TProxyRoutesApplyFamily{}, Details: []string{}}

	type appliedFamily struct {
		family                route.Family
		ruleAdded, routeAdded bool
	}
	var applied []appliedFamily
	rollback := func() {
		for i := len(applied) - 1; i >= 0; i-- {
			_, _ = cleanupOwnedRouteParts(ctx, s.deps.Env, applied[i].family, applied[i].ruleAdded, applied[i].routeAdded)
		}
	}
	for _, f := range fams {
		before, snapshotErr := route.Verify(ctx, s.deps.Env, f)
		if snapshotErr != nil {
			rollback()
			return res, &RemoteError{Code: "tproxy_routes_apply_failed", Message: snapshotErr.Error()}
		}
		rr, err := route.Apply(ctx, s.deps.Env, f)
		fr := TProxyRoutesApplyFamily{
			Family:       familyKey(f),
			RuleAdded:    rr.RuleAdded,
			RouteAdded:   rr.RouteAdded,
			AdoptedRule:  rr.AdoptedRule,
			AdoptedRoute: rr.AdoptedRoute,
			RulePresent:  rr.RulePresent,
			RoutePresent: rr.RoutePresent,
			Details:      append([]string{}, rr.Details...),
		}
		if err != nil {
			current, verifyErr := route.Verify(ctx, s.deps.Env, f)
			if verifyErr == nil {
				_, _ = cleanupOwnedRouteParts(ctx, s.deps.Env, f, current.RulePresent && !before.RulePresent, current.RoutePresent && !before.RoutePresent)
			}
			rollback()
			res.Details = append(res.Details, familyKey(f)+": "+err.Error())
			res.Families = append(res.Families, fr)
			res.OK = false
			return res, &RemoteError{Code: "tproxy_routes_apply_failed", Message: strings.Join(res.Details, "; ")}
		}
		applied = append(applied, appliedFamily{family: f, ruleAdded: rr.RuleAdded, routeAdded: rr.RouteAdded})
		ruleKey, routeKey := ownedKey("rule", f), ownedKey("route", f)
		markers[ruleKey] = nextOwnership(markers[ruleKey], rr.RuleAdded)
		markers[routeKey] = nextOwnership(markers[routeKey], rr.RouteAdded)
		fr.OwnedRule = markers[ruleKey] == "yes"
		fr.OwnedRoute = markers[routeKey] == "yes"
		res.Families = append(res.Families, fr)
	}
	if err := s.saveTProxyOwnership(ctx, markers); err != nil {
		rollback()
		res.Details = append(res.Details, "simpan kepemilikan rute: "+err.Error())
		return res, &RemoteError{Code: "tproxy_routes_apply_failed", Message: err.Error()}
	}

	out, err := s.deps.Env.Run(ctx, s.systemctl(), "enable", tproxyRoutingUnit)
	if err != nil {
		return res, &RemoteError{Code: "tproxy_unit_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	res.UnitEnabled = true
	res.OK = true
	return res, nil
}

func (s *server) tproxyRoutesVerify(ctx context.Context, in TProxyRoutesInput) (TProxyRoutesVerifyResult, error) {
	fams, err := tproxyFamilies(in.Families)
	if err != nil {
		return TProxyRoutesVerifyResult{}, err
	}
	markers := s.loadTProxyOwnership(ctx, fams)
	res := TProxyRoutesVerifyResult{Families: []TProxyRoutesVerifyFamily{}, Details: []string{}}
	allOK := true
	for _, f := range fams {
		v, err := route.Verify(ctx, s.deps.Env, f)
		fr := TProxyRoutesVerifyFamily{
			Family:       familyKey(f),
			OK:           v.OK,
			RulePresent:  v.RulePresent,
			RoutePresent: v.RoutePresent,
			OwnedRule:    markers[ownedKey("rule", f)] == "yes",
			OwnedRoute:   markers[ownedKey("route", f)] == "yes",
			Details:      append([]string{}, v.Details...),
		}
		if err != nil {
			fr.OK = false
			fr.Details = append(fr.Details, err.Error())
			allOK = false
		}
		if !fr.OK {
			allOK = false
		}
		res.Families = append(res.Families, fr)
	}

	enabled, detail := s.tproxyUnitEnabled(ctx)
	res.UnitEnabled = enabled
	res.UnitOK = enabled
	if detail != "" {
		res.Details = append(res.Details, detail)
	}
	res.OK = allOK && enabled
	return res, nil
}

func cleanupOwnedRouteParts(ctx context.Context, runner route.Runner, f route.Family, ruleOwned, routeOwned bool) (route.CleanupResult, error) {
	// The exported route primitive intentionally has a family-level ownership
	// switch. This wrapper keeps its exact matching/deletion semantics while
	// applying the two persisted markers independently.
	if ruleOwned == routeOwned {
		return route.Cleanup(ctx, runner, f, ruleOwned)
	}

	v, err := route.Verify(ctx, runner, f)
	if err != nil {
		return route.CleanupResult{}, err
	}
	out := route.CleanupResult{Family: f}
	if v.RulePresent && !ruleOwned {
		out.KeptAdopted = true
		out.Details = append(out.Details, "kept matching policy rule (adopted)")
	}
	if v.RoutePresent && !routeOwned {
		out.KeptAdopted = true
		out.Details = append(out.Details, "kept matching route (adopted)")
	}
	if ruleOwned || routeOwned {
		// Read exact matching priorities/routes through the route package parser,
		// then issue only the owned half of its standard deletion argv.
		state, err := readRouteOutput(ctx, runner, f)
		if err != nil {
			return out, err
		}
		parsed := route.Parse(state.rules, state.routes)
		if ruleOwned && parsed.RulePresent {
			for _, pref := range parsed.RulePriorities {
				args := route.Args(f)
				args = append(args, "rule", "del", "fwmark", "0x1", "lookup", "100")
				if pref >= 0 {
					args = append(args, "pref", fmt.Sprint(pref))
				}
				if _, err := runner.Run(ctx, args[0], args[1:]...); err != nil {
					return out, fmt.Errorf("delete owned policy rule: %w", err)
				}
				out.RuleRemoved = true
			}
		}
		if routeOwned && parsed.RoutePresent {
			args := route.Args(f)
			args = append(args, "route", "del", "local", "default", "dev", "lo", "scope", "host", "table", "100")
			if _, err := runner.Run(ctx, args[0], args[1:]...); err != nil {
				return out, fmt.Errorf("delete owned table-100 route: %w", err)
			}
			out.RouteRemoved = true
		}
	}
	v, err = route.Verify(ctx, runner, f)
	if err != nil {
		return out, err
	}
	out.Remaining = v.RulePresent || v.RoutePresent
	if out.Remaining {
		out.Details = append(out.Details, "matching routing state remains")
	}
	return out, nil
}

type routeReadState struct{ rules, routes string }

func readRouteOutput(ctx context.Context, runner route.Runner, f route.Family) (routeReadState, error) {
	args := route.Args(f)
	rules, err := runner.Run(ctx, args[0], append(args[1:], "rule", "show")...)
	if err != nil {
		return routeReadState{}, err
	}
	routes, err := route.ShowRoutes(ctx, runner, f)
	if err != nil {
		return routeReadState{}, err
	}
	return routeReadState{rules: rules, routes: routes}, nil
}

func (s *server) tproxyRoutesCleanup(ctx context.Context, in TProxyRoutesInput) (TProxyRoutesCleanupResult, error) {
	fams, err := tproxyFamilies(in.Families)
	if err != nil {
		return TProxyRoutesCleanupResult{}, err
	}
	markers := s.loadTProxyOwnership(ctx, fams)
	res := TProxyRoutesCleanupResult{Families: []TProxyRoutesCleanupFamily{}, Details: []string{}, UnitEnabled: false}

	for _, f := range fams {
		// Clean up each entry independently: `route.Cleanup` has a single
		// ownership switch, so for mixed markers inspect current state and
		// remove only the specifically owned matching entry.
		ruleOwned := markers[ownedKey("rule", f)] == "yes"
		routeOwned := markers[ownedKey("route", f)] == "yes"
		cr, err := cleanupOwnedRouteParts(ctx, s.deps.Env, f, ruleOwned, routeOwned)
		fr := TProxyRoutesCleanupFamily{
			Family:       familyKey(f),
			RuleRemoved:  cr.RuleRemoved,
			RouteRemoved: cr.RouteRemoved,
			KeptAdopted:  cr.KeptAdopted,
			Remaining:    cr.Remaining,
			Details:      append([]string{}, cr.Details...),
		}
		res.Families = append(res.Families, fr)
		if err != nil {
			res.Details = append(res.Details, familyKey(f)+": "+err.Error())
			res.OK = false
			return res, &RemoteError{Code: "tproxy_routes_cleanup_failed", Message: strings.Join(res.Details, "; ")}
		}
		if (ruleOwned || routeOwned) && cr.Remaining {
			res.Details = append(res.Details, familyKey(f)+": entri rute milik panel masih tersisa")
			res.OK = false
			return res, &RemoteError{Code: "tproxy_routes_cleanup_failed", Message: strings.Join(res.Details, "; ")}
		}
		if (!cr.RuleRemoved && !cr.Remaining) || cr.RuleRemoved {
			if err := s.deleteTProxyOwnershipMarker(ctx, "rule", f); err != nil {
				return res, &RemoteError{Code: "tproxy_routes_cleanup_failed", Message: "hapus marker kepemilikan rule: " + err.Error()}
			}
		}
		if (!cr.RouteRemoved && !cr.Remaining) || cr.RouteRemoved {
			if err := s.deleteTProxyOwnershipMarker(ctx, "route", f); err != nil {
				return res, &RemoteError{Code: "tproxy_routes_cleanup_failed", Message: "hapus marker kepemilikan route: " + err.Error()}
			}
		}
	}

	out, err := s.deps.Env.Run(ctx, s.systemctl(), "disable", tproxyRoutingUnit)
	if err != nil {
		if !unitMissingOutput(out + " " + err.Error()) {
			return res, &RemoteError{Code: "tproxy_unit_failed", Message: strings.TrimSpace(out + " " + err.Error())}
		}
		res.Details = append(res.Details, "unit "+tproxyRoutingUnit+" tidak terpasang")
	}
	unitOut, unitErr := s.deps.Env.Run(ctx, s.systemctl(), "is-enabled", tproxyRoutingUnit)
	unitState := strings.TrimSpace(strings.ToLower(unitOut))
	if unitErr != nil && unitMissingOutput(unitOut+" "+unitErr.Error()) {
		unitState = "not-found"
	} else if unitErr != nil && unitState != "disabled" && unitState != "masked" && unitState != "masked-runtime" {
		return res, &RemoteError{Code: "tproxy_unit_failed", Message: strings.TrimSpace(unitOut + " " + unitErr.Error())}
	}
	if unitState != "disabled" && unitState != "masked" && unitState != "masked-runtime" && unitState != "not-found" {
		return res, &RemoteError{Code: "tproxy_unit_failed", Message: "unit " + tproxyRoutingUnit + " masih enabled atau status tidak dikenal: " + unitState}
	}
	res.UnitEnabled = false
	res.OK = true
	return res, nil
}

func (s *server) tproxyUnitEnabled(ctx context.Context) (bool, string) {
	out, err := s.deps.Env.Run(ctx, s.systemctl(), "is-enabled", tproxyRoutingUnit)
	text := strings.TrimSpace(out)
	if err != nil {
		if unitMissingOutput(text + " " + err.Error()) {
			return false, "unit " + tproxyRoutingUnit + " tidak terpasang"
		}
		return false, "unit " + tproxyRoutingUnit + " tidak enabled: " + strings.TrimSpace(text+" "+err.Error())
	}
	if text != "" && (strings.Contains(strings.ToLower(text), "disabled") || strings.Contains(strings.ToLower(text), "masked")) {
		return false, "unit " + tproxyRoutingUnit + " tidak enabled: " + text
	}
	return true, ""
}

func unitMissingOutput(s string) bool {
	s = strings.ToLower(s)
	for _, needle := range []string{
		"no such file",
		"not-found",
		"could not be found",
		"does not exist",
		"is not loaded",
	} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}
