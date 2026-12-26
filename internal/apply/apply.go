package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"dnsku/internal/configstate"
	"dnsku/internal/engine"
	"dnsku/internal/render"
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
	Now                                    func() time.Time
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
		opts.StagingDir = "/var/lib/dnsku/staging"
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
	if err := s.guard(req.Paths, req.PreviousState, req.State); err != nil {
		emitStep("guard", "error", "", start, err)
		return res, err
	}
	activation, err := render.Classify(req.PreviousState, req.State)
	if err != nil {
		emitStep("guard", "error", "", start, err)
		return res, err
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

	rollback := func() {
		for _, p := range prodKeys {
			sn := snapshots[p]
			if sn.exists {
				_ = s.env.WriteFileAtomic(p, sn.data, 0644)
			} else {
				_ = s.env.Remove(p)
			}
		}
		_, _ = s.activate(ctx, activation)
		res.RolledBack = true
	}

	// write stage
	var writeErr error
	writeStart := time.Now()
	for _, p := range prodKeys {
		if err := s.env.WriteFileAtomic(p, prodFiles[p], 0644); err != nil {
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

	// activation
	start = time.Now()
	if out, err := s.activate(ctx, activation); err != nil {
		emitStep("activate", "error", strings.TrimSpace(out), start, err)
		rollback()
		res.Health = "failed"
		return res, coded("activation_failed", "aktivasi Unbound gagal: "+err.Error())
	}
	emitStep("activate", "ok", activation.Kind, start, nil)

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

func (s *Service) guard(paths render.Paths, prev, next configstate.State) error {
	b, err := s.env.ReadFile(paths.UnboundConf())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(b))) > 0 && !strings.HasPrefix(string(b), render.Header) && !s.opts.AllowTakeover {
		return coded("unmanaged_config_present", "konfigurasi lama terdeteksi; impor diperlukan")
	}
	return nil
}

func (s *Service) activate(ctx context.Context, activation render.Activation) (string, error) {
	if activation.Kind == "restart" {
		return s.env.Run(ctx, s.opts.SystemctlBin, "restart", "unbound")
	}
	if activation.Kind == "reload" {
		return s.env.Run(ctx, s.opts.ControlBin, "reload")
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
