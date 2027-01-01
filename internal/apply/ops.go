package apply

import (
	"context"
	"errors"
	"strings"
	"time"

	"yasuradns/internal/configstate"
)

// OpCaller invokes privileged helper operations in-process. The concrete
// implementation lives in internal/helper, which imports this package; keep
// this interface structural so there is no import cycle.
type OpCaller interface {
	Call(ctx context.Context, op string, in, out any) error
}

type nftApplyInput struct {
	OperatorIP       string `json:"operator_ip,omitempty"`
	LockoutConfirmed bool   `json:"lockout_confirmed,omitempty"`
	RequireOperator  bool   `json:"require_operator,omitempty"`
}

type nftVerifyResult struct {
	OK      bool     `json:"ok"`
	Details []string `json:"details,omitempty"`
}

type tproxyResult struct {
	OK           bool     `json:"ok"`
	TablePresent bool     `json:"table_present,omitempty"`
	Removed      bool     `json:"removed,omitempty"`
	Details      []string `json:"details,omitempty"`
}

type tproxyRoutesResult struct {
	OK          bool     `json:"ok"`
	UnitEnabled bool     `json:"unit_enabled"`
	Details     []string `json:"details,omitempty"`
}

type snmpApplyInput struct {
	Enabled bool `json:"enabled"`
}

type snmpResult struct {
	OK        bool   `json:"ok"`
	Available bool   `json:"available"`
	Detail    string `json:"detail,omitempty"`
}

func boolSetting(settings map[string]string, key string) bool {
	v, ok := settings[key]
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1", "on":
		return true
	}
	return false
}

func settingChanged(prev, next map[string]string, key string) bool {
	return strings.TrimSpace(prev[key]) != strings.TrimSpace(next[key])
}

func sameClients(a, b []configstate.Client) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, c := range a {
		key := strings.TrimSpace(c.CIDR) + "\x00" + strings.TrimSpace(c.Family) + "\x00" + strings.TrimSpace(c.Note)
		seen[key]++
	}
	for _, c := range b {
		key := strings.TrimSpace(c.CIDR) + "\x00" + strings.TrimSpace(c.Family) + "\x00" + strings.TrimSpace(c.Note)
		if seen[key] == 0 {
			return false
		}
		seen[key]--
	}
	return true
}

func opError(err error, fallback string) *Error {
	if err == nil {
		return nil
	}
	code := fallback
	var ce interface{ ProblemCode() string }
	if errors.As(err, &ce) {
		if c := strings.TrimSpace(ce.ProblemCode()); c != "" {
			code = c
		}
	}
	return &Error{Code: code, Detail: err.Error()}
}

func (s *Service) callOp(ctx context.Context, op string, in, out any, fallback string) error {
	if s.opts.Ops == nil {
		return nil
	}
	if err := s.opts.Ops.Call(ctx, op, in, out); err != nil {
		return opError(err, fallback)
	}
	return nil
}

func (s *Service) applyNft(ctx context.Context, operatorIP string, confirmed bool) error {
	in := nftApplyInput{OperatorIP: strings.TrimSpace(operatorIP)}
	if strings.TrimSpace(operatorIP) != "" {
		in.LockoutConfirmed = confirmed
		in.RequireOperator = !confirmed
	}
	var out nftVerifyResult
	if err := s.callOp(ctx, "nft.apply", in, &out, "nft_apply_failed"); err != nil {
		return err
	}
	if s.opts.Ops != nil && !out.OK {
		detail := strings.Join(out.Details, "; ")
		if detail == "" {
			detail = "nftables yasuradns_dns tidak terverifikasi"
		}
		return &Error{Code: "nft_verify_failed", Detail: detail}
	}
	return nil
}

func (s *Service) enableTProxy(ctx context.Context) ([]Step, error) {
	var steps []Step
	step := func(name, status, detail string, start time.Time, err error) error {
		if err != nil && detail == "" {
			detail = err.Error()
		}
		steps = append(steps, Step{Name: name, Status: status, Detail: detail, DurationMS: time.Since(start).Milliseconds()})
		return err
	}

	start := time.Now()
	var applied tproxyResult
	if err := s.callOp(ctx, "tproxy.apply", struct{}{}, &applied, "tproxy_apply_failed"); err != nil {
		_ = step("tproxy", "error", "", start, err)
		return steps, err
	}
	if s.opts.Ops != nil && !applied.OK {
		detail := strings.Join(applied.Details, "; ")
		if detail == "" {
			detail = "table inet mangle tidak terverifikasi"
		}
		err := &Error{Code: "tproxy_verify_failed", Detail: detail}
		_ = step("tproxy", "error", detail, start, err)
		return steps, err
	}
	_ = step("tproxy", "ok", "kernel terverifikasi", start, nil)

	start = time.Now()
	var routes tproxyRoutesResult
	if err := s.callOp(ctx, "tproxy.routes.apply", struct{}{}, &routes, "tproxy_routes_apply_failed"); err != nil {
		_ = step("tproxy-routes", "error", "", start, err)
		return steps, err
	}
	_ = step("tproxy-routes", "ok", "aturan dan rute tabel 100 diterapkan", start, nil)

	start = time.Now()
	var verified tproxyRoutesResult
	if err := s.callOp(ctx, "tproxy.routes.verify", struct{}{}, &verified, "tproxy_routes_verify_failed"); err != nil {
		_ = step("tproxy-routes-verify", "error", "", start, err)
		return steps, err
	}
	if s.opts.Ops != nil && (!verified.OK || !verified.UnitEnabled) {
		detail := strings.Join(verified.Details, "; ")
		if detail == "" {
			detail = "rute tabel 100 atau unit persistensi tidak terverifikasi"
		}
		err := &Error{Code: "tproxy_routes_verify_failed", Detail: detail}
		_ = step("tproxy-routes-verify", "error", detail, start, err)
		return steps, err
	}
	_ = step("tproxy-routes-verify", "ok", "kernel dan unit terverifikasi", start, nil)
	return steps, nil
}

func (s *Service) disableTProxy(ctx context.Context) ([]Step, error) {
	var steps []Step
	start := time.Now()
	var cleanup tproxyResult
	if err := s.callOp(ctx, "tproxy.cleanup", struct{}{}, &cleanup, "tproxy_cleanup_failed"); err != nil {
		steps = append(steps, Step{Name: "tproxy", Status: "error", Detail: err.Error(), DurationMS: time.Since(start).Milliseconds()})
		return steps, err
	}
	steps = append(steps, Step{Name: "tproxy", Status: "ok", Detail: "table inet mangle dibersihkan", DurationMS: time.Since(start).Milliseconds()})

	start = time.Now()
	var routes tproxyRoutesResult
	if err := s.callOp(ctx, "tproxy.routes.cleanup", struct{}{}, &routes, "tproxy_routes_cleanup_failed"); err != nil {
		steps = append(steps, Step{Name: "tproxy-routes", Status: "error", Detail: err.Error(), DurationMS: time.Since(start).Milliseconds()})
		return steps, err
	}
	steps = append(steps, Step{Name: "tproxy-routes", Status: "ok", Detail: "rute milik panel dibersihkan dan unit dinonaktifkan", DurationMS: time.Since(start).Milliseconds()})
	return steps, nil
}

func (s *Service) applySNMP(ctx context.Context, enabled bool) (string, error) {
	var out snmpResult
	if err := s.callOp(ctx, "snmp.apply", snmpApplyInput{Enabled: enabled}, &out, "snmp_apply_failed"); err != nil {
		return "", err
	}
	if s.opts.Ops != nil && !out.OK {
		return "", &Error{Code: "snmp_apply_failed", Detail: "snmpd tidak dapat diverifikasi"}
	}
	return out.Detail, nil
}

// applySmartDNS reuses the SNMP message shapes: an on/off switch and a detail line.
func (s *Service) applySmartDNS(ctx context.Context, enabled bool) (string, error) {
	var out snmpResult
	if err := s.callOp(ctx, "smartdns.apply", snmpApplyInput{Enabled: enabled}, &out, "smartdns_apply_failed"); err != nil {
		return "", err
	}
	if !out.OK {
		return "", &Error{Code: "smartdns_apply_failed", Detail: "SmartDNS tidak dapat diverifikasi"}
	}
	return out.Detail, nil
}

func (s *Service) rollbackKernel(ctx context.Context, req Request, nftNeeded, tproxyChanged, snmpChanged bool) {
	if s.opts.Ops == nil {
		return
	}
	if nftNeeded {
		_ = s.applyNft(ctx, "", false)
	}
	if tproxyChanged {
		if boolSetting(req.PreviousState.Settings, "tproxy_enabled") {
			_, _ = s.enableTProxy(ctx)
		} else {
			_, _ = s.disableTProxy(ctx)
		}
	}
	if snmpChanged {
		_, _ = s.applySNMP(ctx, boolSetting(req.PreviousState.Settings, "snmp_enabled"))
	}
}
