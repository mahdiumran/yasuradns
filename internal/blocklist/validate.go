package blocklist

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"yasuradns/internal/cdb"
)

const (
	DefaultMinDomains    = 1000
	DefaultMinBytes      = 100000
	DefaultAntiShrinkPct = 20
)

// ValidateOptions controls the guard rails applied before building a CDB.
type ValidateOptions struct {
	MinDomains    int
	MinBytes      int
	PrevCount     int
	AntiShrinkPct int
}

// RunError is a pipeline failure with a stable machine-readable code.
type RunError struct {
	Code   string
	Detail string
	Err    error
}

func (e *RunError) Error() string {
	if e.Err != nil {
		if e.Detail != "" {
			return e.Code + ": " + e.Detail + ": " + e.Err.Error()
		}
		return e.Code + ": " + e.Err.Error()
	}
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	return e.Code
}

func (e *RunError) Unwrap() error       { return e.Err }
func (e *RunError) ProblemCode() string { return e.Code }

func runErr(code, detail string, err error) *RunError {
	return &RunError{Code: code, Detail: detail, Err: err}
}

// ErrorCode returns the stable problem code carried by pipeline/swap errors.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var re *RunError
	if errors.As(err, &re) {
		return re.Code
	}
	var se *SwapError
	if errors.As(err, &se) {
		return se.Code
	}
	return ""
}

// ValidateContent rejects payloads that look like HTML or common error pages.
func ValidateContent(data []byte) error {
	if LooksLikeHTMLOrErrorPage(data) {
		return runErr("html_detected", "daftar terdeteksi sebagai halaman HTML/error", nil)
	}
	return nil
}

// ValidateDomains enforces minimum domain/byte thresholds, HTML rejection and
// anti-shrink against the previous active list before any CDB build happens.
func ValidateDomains(domains []string, opts ValidateOptions) error {
	minDomains := opts.MinDomains
	if minDomains <= 0 {
		minDomains = DefaultMinDomains
	}
	minBytes := opts.MinBytes
	if minBytes <= 0 {
		minBytes = DefaultMinBytes
	}
	pct := opts.AntiShrinkPct
	if pct <= 0 {
		pct = DefaultAntiShrinkPct
	}
	if len(domains) < minDomains {
		return runErr("min_domains", fmt.Sprintf("jumlah domain %d di bawah minimum %d", len(domains), minDomains), nil)
	}
	data := RenderSourceSnapshot(domains)
	if len(data) < minBytes {
		return runErr("min_bytes", fmt.Sprintf("ukuran daftar %d byte di bawah minimum %d byte", len(data), minBytes), nil)
	}
	if err := ValidateContent(data); err != nil {
		return err
	}
	if opts.PrevCount > 0 {
		minimum := opts.PrevCount * (100 - pct) / 100
		if len(domains) < minimum {
			return runErr("anti_shrink", fmt.Sprintf("daftar menyusut dari %d ke %d domain; minimum yang diizinkan %d (%d%%)", opts.PrevCount, len(domains), minimum, pct), nil)
		}
	}
	return nil
}

// previousDomainCount reads the active CDB count, falling back to the sibling
// trust.count file when no readable active CDB exists.
func previousDomainCount(target string) int {
	if target == "" {
		return 0
	}
	if r, err := cdb.Open(target); err == nil {
		n := r.Count()
		_ = r.Close()
		return n
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(target), "trust.count"))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func checkCancelled(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return runErr("cancelled", "pembaruan blocklist dibatalkan", ctx.Err())
	default:
		return nil
	}
}
