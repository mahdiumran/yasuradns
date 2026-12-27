package helper

import (
	"context"
	"os"
	"strings"
	"time"

	"yasuradns/internal/engine"
)

const systemctlReboot = "/usr/bin/systemctl"

type ServiceResult struct {
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
}

type LogsClearResult struct {
	OK bool `json:"ok"`
}

type RebootResult struct {
	OK bool `json:"ok"`
}

// serviceUnhealthy builds the failure returned by reload/restart. It records
// crash evidence and appends the journal tail so the operator sees why.
func (s *server) serviceUnhealthy(ctx context.Context, out string, err error) error {
	msg := strings.TrimSpace(out + " " + err.Error())
	if ev := s.crashEvidence(ctx); ev != nil {
		msg += " | status unit: " + ev.ServiceState
		tail := ev.JournalTail
		if len(tail) > 10 {
			tail = tail[len(tail)-10:]
		}
		if len(tail) > 0 {
			msg += " | journal: " + strings.Join(tail, " / ")
		}
	}
	return &RemoteError{Code: "service_unhealthy", Message: msg}
}

func (s *server) serviceReload(ctx context.Context) (ServiceResult, error) {
	out, err := s.deps.Env.Run(ctx, s.control(), "reload")
	if err == nil {
		err = s.verifyUnboundHealth(ctx)
	}
	if err != nil {
		return ServiceResult{}, s.serviceUnhealthy(ctx, out, err)
	}
	return ServiceResult{OK: true, Output: strings.TrimSpace(out)}, nil
}

func (s *server) serviceRestart(ctx context.Context) (ServiceResult, error) {
	out, err := s.deps.Env.Run(ctx, s.systemctl(), "restart", "unbound")
	if err == nil {
		err = s.verifyUnboundHealth(ctx)
	}
	if err != nil {
		return ServiceResult{}, s.serviceUnhealthy(ctx, out, err)
	}
	return ServiceResult{OK: true, Output: strings.TrimSpace(out)}, nil
}

// logsClear empties the DNS query log in place: Unbound keeps the file open in
// append mode, so deleting it would lose every later line.
func (s *server) logsClear() (LogsClearResult, error) {
	if err := os.Truncate(s.deps.Paths.QueryLog(), 0); err != nil && !os.IsNotExist(err) {
		return LogsClearResult{}, &RemoteError{Code: "logs_clear_failed", Message: err.Error()}
	}
	return LogsClearResult{OK: true}, nil
}

// maintReboot is the final step of the reboot flow: the caller has already
// written audit/event. It only ever runs `systemctl reboot`.
func (s *server) maintReboot(ctx context.Context) (RebootResult, error) {
	bin := systemctlReboot
	if s.systemctlBin != "" {
		bin = s.systemctlBin
	}
	if out, err := s.deps.Env.Run(ctx, bin, "reboot"); err != nil {
		return RebootResult{}, &RemoteError{Code: "reboot_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	return RebootResult{OK: true}, nil
}

// crashEvidence collects and records evidence; nil when unavailable.
func (s *server) crashEvidence(ctx context.Context) *engine.CrashEvidence {
	if s.deps.Evidence == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
	defer cancel()
	ev, err := engine.Collect(cctx, s.deps.Evidence)
	if err != nil {
		return nil
	}
	if s.deps.DB != nil {
		_ = engine.WriteEvent(cctx, s.deps.DB, ev)
	}
	return &ev
}
