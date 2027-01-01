package apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"yasuradns/internal/configstate"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

// Error carries a stable problem code for HTTP mapping.
type Error struct {
	Code    string
	Detail  string
	Reasons []string
}

func (e *Error) Error() string {
	if len(e.Reasons) > 0 {
		return e.Code + ": " + e.Detail + " (" + strings.Join(e.Reasons, ", ") + ")"
	}
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	return e.Code
}

func ErrCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func coded(code, detail string) *Error { return &Error{Code: code, Detail: detail} }

type Request struct {
	Revision         int64
	State            configstate.State
	PreviousState    configstate.State
	RestartConfirmed bool
	Paths            render.Paths
	OperatorIP       string
}

type Step struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

type Result struct {
	Revision   int64    `json:"revision"`
	Activation string   `json:"activation"`
	Files      []string `json:"files,omitempty"`
	Steps      []Step   `json:"steps,omitempty"`
	RolledBack bool     `json:"rolled_back"`
	Health     string   `json:"health"`
}

type Runner interface {
	Apply(ctx context.Context, req Request, emit func(Step)) (Result, error)
}

type EngineChecker interface {
	Check(ctx context.Context) (engine.Support, error)
}

type Supervisor interface {
	CheckSupervision(ctx context.Context) (engine.Supervision, error)
}

type Options struct {
	CheckconfBin, ControlBin, SystemctlBin string
	Engine                                 EngineChecker
	Supervisor                             Supervisor
	StagingDir                             string
	BlockedProbeDomain, AllowedProbeDomain string
	StrictAllowedProbe                     bool
	AllowTakeover                          bool
	// Takeover optionally permits replacing this hand-written unbound.conf (after an import).
	Takeover func(ctx context.Context, conf []byte) (bool, error)
	Ops      OpCaller
	Now      func() time.Time
}

type Service struct {
	env  Env
	opts Options
}

func New(env Env, opts Options) *Service {
	if opts.CheckconfBin == "" {
		opts.CheckconfBin = "/usr/local/sbin/unbound-checkconf"
	}
	if opts.ControlBin == "" {
		opts.ControlBin = "/usr/local/sbin/unbound-control"
	}
	if opts.SystemctlBin == "" {
		opts.SystemctlBin = "/usr/bin/systemctl"
	}
	if opts.StagingDir == "" {
		opts.StagingDir = "/run/yasuradns/staging"
	}
	if opts.Now == nil {
		opts.Now = env.Now
	}
	return &Service{env: env, opts: opts}
}

func (s *Service) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now()
	}
	return s.env.Now()
}

func (s *Service) Apply(ctx context.Context, req Request, emit func(Step)) (Result, error) {
	res := Result{Revision: req.Revision}
	emitStep := func(name, status, detail string, start time.Time, err error) {
		if emit == nil {
			return
		}
		if err != nil && detail == "" {
			detail = err.Error()
		}
		emit(Step{Name: name, Status: status, Detail: detail, DurationMS: time.Since(start).Milliseconds()})
	}

	// guard stage
	start := time.Now()
	if err := s.guard(ctx, req.Paths); err != nil {
		emitStep("guard", "error", "", start, err)
		return res, err
	}
	activation, err := render.Classify(req.PreviousState, req.State)
	if err != nil {
		emitStep("guard", "error", "", start, err)
		return res, err
	}
	if activation.Kind == "none" {
		activation = render.WithFileChanges(activation, s.filesDiffer(req))
	}
	res.Activation = activation.Kind
	emitStep("guard", "ok", activation.Kind, start, nil)

	if activation.Kind == "none" {
		res.Health = "skipped"
		return res, nil
	}
	if activation.Kind == "restart" && !req.RestartConfirmed {
		err := &Error{Code: "restart_confirmation_required", Detail: "perubahan memerlukan restart Unbound", Reasons: activation.Reasons}
		emitStep("guard", "error", "restart confirmation required", start, err)
		return res, err
	}

	// engine capability preflight before any staging/production write
	if activation.Kind != "none" && s.opts.Engine != nil {
		start = time.Now()
		support, err := s.opts.Engine.Check(ctx)
		if err != nil {
			emitStep("engine", "error", "", start, err)
			return res, coded("engine_unsupported", "engine Unbound tidak mendukung direktif wajib: "+err.Error())
		}
		emitStep("engine", "ok", support.Version, start, nil)
	}

	// render stage (staging)
	start = time.Now()
	stagingDir := filepath.Join(s.opts.StagingDir, fmt.Sprintf("rev-%d-%d", req.Revision, s.now().UnixNano()))
	stagePaths := render.Paths{Root: stagingDir}
	stageFiles, err := render.Render(req.State, stagePaths)
	if err != nil {
		emitStep("render", "error", "", start, err)
		return res, err
	}
	keys := sortedKeys(stageFiles)
	// unbound-checkconf requires the directory of logfile: to exist.
	if err := s.env.MkdirAll(filepath.Dir(stagePaths.QueryLog())); err != nil {
		emitStep("render", "error", "", start, err)
		return res, err
	}
	for _, p := range keys {
		if err := s.env.MkdirAll(filepath.Dir(p)); err != nil {
			emitStep("render", "error", "", start, err)
			return res, err
		}
		if err := s.env.WriteFileAtomic(p, stageFiles[p], 0644); err != nil {
			emitStep("render", "error", "", start, err)
			return res, err
		}
	}
	emitStep("render", "ok", fmt.Sprintf("%d file staging", len(keys)), start, nil)

	// validate stage
	start = time.Now()
	out, err := s.env.Run(ctx, s.opts.CheckconfBin, stagePaths.UnboundConf())
	if err != nil {
		msg := strings.TrimSpace(out)
		if msg != "" {
			emitStep("validate", "error", msg, start, err)
		} else {
			emitStep("validate", "error", "", start, err)
		}
		return res, coded("checkconf_failed", "validasi unbound-checkconf gagal: "+msg)
	}
	emitStep("validate", "ok", strings.TrimSpace(out), start, nil)
	for _, p := range keys { // staging is on tmpfs; a rejected set stays for diagnosis
		_ = s.env.Remove(p)
	}

	// render production
	prodFiles, err := render.Render(req.State, req.Paths)
	if err != nil {
		emitStep("render", "error", "", time.Now(), err)
		return res, err
	}
	prodKeys := sortedKeys(prodFiles)
	res.Files = prodKeys

	// snapshot stage
	start = time.Now()
	type snap struct {
		data   []byte
		exists bool
	}
	snapshots := map[string]snap{}
	for _, p := range prodKeys {
		b, err := s.env.ReadFile(p)
		if err == nil {
			snapshots[p] = snap{data: b, exists: true}
		} else if errors.Is(err, os.ErrNotExist) {
			snapshots[p] = snap{exists: false}
		} else {
			emitStep("snapshot", "error", "", start, err)
			return res, err
		}
	}
	emitStep("snapshot", "ok", fmt.Sprintf("%d file", len(prodKeys)), start, nil)

	tproxyEnabled := boolSetting(req.State.Settings, "tproxy_enabled")
	prevTProxy := boolSetting(req.PreviousState.Settings, "tproxy_enabled")
	tproxyChanged := s.opts.Ops != nil && tproxyEnabled != prevTProxy
	clientsChanged := s.opts.Ops != nil && !sameClients(req.PreviousState.Clients, req.State.Clients)
	// The first Apply on a host must load the client ACL even when the client list is
	// untouched; otherwise the resolver stays open to everyone.
	firstACL := s.opts.Ops != nil && !strings.HasPrefix(string(snapshots[req.Paths.ClientSet4()].data), render.Header)
	nftNeeded := s.opts.Ops != nil && (clientsChanged || tproxyChanged || firstACL)
	snmpChanged := s.opts.Ops != nil && (settingChanged(req.PreviousState.Settings, req.State.Settings, "snmp_enabled") || settingChanged(req.PreviousState.Settings, req.State.Settings, "snmp_community"))
	smartEnabled := boolSetting(req.State.Settings, "smartdns_enabled")
	prevSmart := boolSetting(req.PreviousState.Settings, "smartdns_enabled")
	smartConf := req.Paths.SmartDNSConf()
	smartChanged := s.opts.Ops != nil && (smartEnabled != prevSmart || smartEnabled && !bytes.Equal(snapshots[smartConf].data, prodFiles[smartConf]))
	kernelStarted, smartStarted := false, false

	rollback := func() {
		for _, p := range prodKeys {
			sn := snapshots[p]
			if sn.exists {
				_ = s.env.WriteFileAtomic(p, sn.data, prodMode(req.Paths, p))
			} else {
				_ = s.env.Remove(p)
			}
		}
		if smartStarted {
			_, _ = s.applySmartDNS(ctx, prevSmart)
		}
		_, _ = s.activate(ctx, activation)
		if kernelStarted {
			s.rollbackKernel(ctx, req, nftNeeded, tproxyChanged, snmpChanged)
		}
		res.RolledBack = true
	}

	// write stage
	var writeErr error
	writeStart := time.Now()
	for _, p := range prodKeys {
		if err := s.env.WriteFileAtomic(p, prodFiles[p], prodMode(req.Paths, p)); err != nil {
			writeErr = err
			break
		}
	}
	if writeErr != nil {
		emitStep("write", "error", "", writeStart, writeErr)
		rollback()
		res.Health = "failed"
		return res, writeErr
	}
	emitStep("write", "ok", fmt.Sprintf("%d file", len(prodKeys)), writeStart, nil)

	// SmartDNS runs before Unbound starts to use it and stops after Unbound let go.
	smartStep := func() error {
		smartStarted = true
		start := time.Now()
		detail, err := s.applySmartDNS(ctx, smartEnabled)
		if err != nil {
			emitStep("smartdns", "error", "", start, err)
			rollback()
			res.Health = "failed"
			return err
		}
		emitStep("smartdns", "ok", detail, start, nil)
		return nil
	}
	if smartChanged && smartEnabled {
		if err := smartStep(); err != nil {
			return res, err
		}
	}

	// activation
	start = time.Now()
	if out, err := s.activate(ctx, activation); err != nil {
		emitStep("activate", "error", strings.TrimSpace(out), start, err)
		rollback()
		res.Health = "failed"
		return res, coded("activation_failed", "aktivasi Unbound gagal: "+err.Error())
	}
	emitStep("activate", "ok", activation.Kind, start, nil)

	if smartChanged && !smartEnabled {
		if err := smartStep(); err != nil {
			return res, err
		}
	}

	// Privileged kernel/service state follows the Unbound config activation:
	// nftables ACL/TProxy rules, policy-routing table 100 and SNMP. Every
	// operation is verified by the helper before it reports success and any
	// failure triggers the normal file + kernel rollback path.
	if s.opts.Ops != nil && (nftNeeded || tproxyChanged || snmpChanged) {
		kernelStarted = true
		if nftNeeded {
			start = time.Now()
			confirmed := req.State.Settings["lockout_confirmed_ip"] != "" && req.State.Settings["lockout_confirmed_ip"] == req.OperatorIP
			// An untouched list cannot be a mistaken edit, so there is nothing to confirm.
			if err := s.applyNft(ctx, req.OperatorIP, confirmed || firstACL && !clientsChanged); err != nil {
				emitStep("nft", "error", "", start, err)
				rollback()
				res.Health = "failed"
				return res, err
			}
			emitStep("nft", "ok", "kernel yasuradns_dns terverifikasi", start, nil)
		}
		if tproxyChanged {
			var steps []Step
			var err error
			if tproxyEnabled {
				steps, err = s.enableTProxy(ctx)
			} else {
				steps, err = s.disableTProxy(ctx)
			}
			for _, st := range steps {
				if emit != nil {
					emit(st)
				}
			}
			if err != nil {
				rollback()
				res.Health = "failed"
				return res, err
			}
		}
		if snmpChanged {
			start = time.Now()
			detail, err := s.applySNMP(ctx, boolSetting(req.State.Settings, "snmp_enabled"))
			if err != nil {
				emitStep("snmp", "error", "", start, err)
				rollback()
				res.Health = "failed"
				return res, err
			}
			emitStep("snmp", "ok", detail, start, nil)
		}
	}

	// supervision health check after activation
	if s.opts.Supervisor != nil {
		start = time.Now()
		sup, serr := s.opts.Supervisor.CheckSupervision(ctx)
		if serr != nil || !sup.Active || !sup.Supervised {
			detail := strings.Join(sup.Details, "; ")
			if detail == "" && serr != nil {
				detail = serr.Error()
			}
			if detail == "" {
				detail = "unbound tidak aktif atau tidak tersupervisi"
			}
			emitStep("supervise", "error", detail, start, serr)
			rollback()
			res.Health = "failed"
			return res, coded("supervision_failed", "Unbound tidak aktif/supervisi gagal: "+detail)
		}
		emitStep("supervise", "ok", sup.ActiveState+"/"+sup.Restart, start, nil)
	}

	// probe
	start = time.Now()
	health, err := s.verify(ctx, req.State)
	if err != nil {
		emitStep("probe", "error", err.Error(), start, err)
		rollback()
		res.Health = "failed"
		return res, err
	}
	res.Health = health
	emitStep("probe", probeStatus(health), health, start, nil)
	return res, nil
}

// prodMode keeps the SNMP community away from other local users.
func prodMode(paths render.Paths, path string) os.FileMode {
	if path == paths.SNMPConf() {
		return 0600
	}
	return 0644
}

func (s *Service) guard(ctx context.Context, paths render.Paths) error {
	b, err := s.env.ReadFile(paths.UnboundConf())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(b))) > 0 && !strings.HasPrefix(string(b), render.Header) && !s.opts.AllowTakeover {
		if s.opts.Takeover != nil {
			if ok, err := s.opts.Takeover(ctx, b); err != nil || ok {
				return err
			}
		}
		return coded("unmanaged_config_present", "konfigurasi lama terdeteksi; impor diperlukan")
	}
	return nil
}

// activate loads the new files and confirms Unbound survived them: systemd reports a
// Type=simple start as successful even when the daemon exits a moment later.
func (s *Service) activate(ctx context.Context, activation render.Activation) (string, error) {
	out, err := s.load(ctx, activation)
	if err != nil || activation.Kind == "none" {
		return out, err
	}
	_, _ = s.env.Run(ctx, "/usr/bin/sleep", "1") // shorter than the unit's RestartSec=2, so a crash is still visible
	if _, err := s.env.Run(ctx, s.opts.SystemctlBin, "is-active", "--quiet", "unbound"); err != nil {
		return out, errors.New("Unbound berhenti setelah konfigurasi dimuat; lihat journalctl -u unbound")
	}
	return out, nil
}

func (s *Service) load(ctx context.Context, activation render.Activation) (string, error) {
	if activation.Kind == "restart" {
		return s.env.Run(ctx, s.opts.SystemctlBin, "restart", "unbound")
	}
	if activation.Kind == "reload" {
		// First apply on a fresh server: nothing is running yet, so start it instead.
		if _, err := s.env.Run(ctx, s.opts.SystemctlBin, "is-active", "--quiet", "unbound"); err != nil {
			return s.env.Run(ctx, s.opts.SystemctlBin, "restart", "unbound")
		}
		out, err := s.env.Run(ctx, s.opts.ControlBin, "reload")
		// A daemon still running the legacy config has no control socket where ours is.
		if err != nil && strings.Contains(out, "error: connect") {
			return s.env.Run(ctx, s.opts.SystemctlBin, "restart", "unbound")
		}
		return out, err
	}
	return "", nil
}

func (s *Service) verify(ctx context.Context, st configstate.State) (string, error) {
	if s.opts.BlockedProbeDomain != "" {
		expected := firstV4(st)
		if expected != "" {
			answers, err := s.env.Probe(ctx, s.opts.BlockedProbeDomain, 1)
			if err != nil {
				return "failed", coded("probe_failed", "probe domain terblokir gagal: "+err.Error())
			}
			found := false
			for _, a := range answers {
				if a == expected {
					found = true
					break
				}
			}
			if !found {
				return "failed", coded("probe_failed", fmt.Sprintf("probe %s mengembalikan %v, diharapkan %s", s.opts.BlockedProbeDomain, answers, expected))
			}
			if s.opts.AllowedProbeDomain != "" {
				h, err := s.allowedProbe(ctx)
				if err != nil {
					return "failed", err
				}
				if h == "warning" {
					return "warning", nil
				}
			}
			return "ok", nil
		}
	}
	if s.opts.AllowedProbeDomain != "" {
		return s.allowedProbe(ctx)
	}
	return "skipped", nil
}

func (s *Service) allowedProbe(ctx context.Context) (string, error) {
	answers, err := s.env.Probe(ctx, s.opts.AllowedProbeDomain, 1)
	if err != nil {
		if s.opts.StrictAllowedProbe {
			return "failed", coded("probe_failed", "probe domain diizinkan gagal: "+err.Error())
		}
		return "warning", nil
	}
	if len(answers) == 0 {
		if s.opts.StrictAllowedProbe {
			return "failed", coded("probe_failed", "probe domain diizinkan tanpa jawaban")
		}
		return "warning", nil
	}
	return "ok", nil
}

func probeStatus(h string) string {
	if h == "warning" || h == "skipped" {
		return "ok"
	}
	if h == "ok" {
		return "ok"
	}
	return "error"
}

func firstV4(st configstate.State) string {
	var ips []string
	for _, x := range st.Lamanlabuh {
		if !x.Enabled {
			continue
		}
		if strings.Contains(x.IP, ".") && !strings.Contains(x.IP, ":") {
			ips = append(ips, x.IP)
		}
	}
	sort.Strings(ips)
	if len(ips) == 0 {
		return ""
	}
	return ips[0]
}

func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// filesDiffer reports whether the rendered production files differ from disk.
// A render or read error counts as different so the full pipeline reports it.
func (s *Service) filesDiffer(req Request) bool {
	files, err := render.Render(req.State, req.Paths)
	if err != nil {
		return true
	}
	for p, want := range files {
		got, err := s.env.ReadFile(p)
		if err != nil || !bytes.Equal(got, want) {
			return true
		}
	}
	return false
}
