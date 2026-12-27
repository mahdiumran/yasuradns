package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var managedBinaries = []string{"unbound", "unbound-checkconf", "unbound-control"}

// UpdateRequest points at a directory containing a verified candidate binary
// set (unbound, unbound-checkconf, unbound-control).
type UpdateRequest struct {
	CandidateDir string `json:"candidate_dir"`
}

// UpdateResult reports the installed/previous versions and whether an
// automatic rollback occurred.
type UpdateResult struct {
	InstalledVersion string `json:"installed_version"`
	PreviousVersion  string `json:"previous_version"`
	RolledBack       bool   `json:"rolled_back"`
}

// UpdateError carries a helper-mappable problem code.
type UpdateError struct {
	Code   string
	Detail string
}

func (e *UpdateError) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

// Updater installs a validated candidate binary set atomically, restarts
// unbound through typed systemctl arguments and restores previous binaries on
// any post-install failure.
type Updater struct {
	Runner       Runner
	Checker      *Checker
	InstallDir   string
	PreviousDir  string
	SystemctlBin string
	Service      string
	Now          func() time.Time
}

func (u *Updater) defaults() {
	if u.InstallDir == "" {
		u.InstallDir = "/usr/local/sbin"
	}
	if u.PreviousDir == "" {
		u.PreviousDir = "/usr/local/lib/yasuradns/unbound.prev"
	}
	if u.SystemctlBin == "" {
		u.SystemctlBin = SystemctlPath
	}
	if u.Service == "" {
		u.Service = "unbound"
	}
}

func locateCandidate(dir, name string) (string, error) {
	dirs := []string{dir, filepath.Join(dir, "sbin"), filepath.Join(dir, "bin")}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("kandidat %s tidak ada atau tidak executable di %s", name, dir)
}

func (u *Updater) checkerWith(unbound, checkconf, control string) Checker {
	var c Checker
	if u.Checker != nil {
		c = *u.Checker
	} else {
		c = *NewChecker(u.Runner)
	}
	c.Runner = u.Runner
	c.UnboundBin = unbound
	c.CheckconfBin = checkconf
	c.ControlBin = control
	return c.withDefaults()
}

func (u *Updater) versionOf(ctx context.Context, unbound string) string {
	if u.Runner == nil || strings.TrimSpace(unbound) == "" {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := u.Runner.Run(cctx, unbound, "-V")
	if err != nil && ParseVersion(out) == "" {
		return ""
	}
	return ParseVersion(out)
}

func copyFileAtomic(dst, src string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".yasuradns-engine-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if mode == 0 {
		mode = 0755
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(dst)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (u *Updater) restart(ctx context.Context) error {
	if u.Runner == nil {
		return errors.New("runner not configured")
	}
	out, err := u.Runner.Run(ctx, u.SystemctlBin, "restart", u.Service)
	if err != nil {
		detail := strings.TrimSpace(out)
		if detail != "" {
			return fmt.Errorf("systemctl restart %s gagal: %s", u.Service, detail)
		}
		return fmt.Errorf("systemctl restart %s gagal: %w", u.Service, err)
	}
	return nil
}

// Update validates the candidate binaries before touching the installed set,
// backs up existing binaries, atomically installs the candidate, restarts and
// verifies unbound, and restores the previous binaries on failure.
func (u *Updater) Update(ctx context.Context, req UpdateRequest, emit func(string)) (UpdateResult, error) {
	u.defaults()
	notify := func(msg string) {
		if emit != nil {
			emit(msg)
		}
	}
	var res UpdateResult
	if strings.TrimSpace(req.CandidateDir) == "" {
		return res, &UpdateError{Code: "bad_request", Detail: "candidate_dir wajib diisi"}
	}
	if u.Runner == nil {
		return res, &UpdateError{Code: "unavailable", Detail: "runner belum dikonfigurasi"}
	}
	candDir := filepath.Clean(req.CandidateDir)
	bins := map[string]string{}
	for _, name := range managedBinaries {
		p, err := locateCandidate(candDir, name)
		if err != nil {
			return res, &UpdateError{Code: "invalid_candidate", Detail: err.Error()}
		}
		bins[name] = p
	}

	notify("memvalidasi kandidat Unbound")
	candChecker := u.checkerWith(bins["unbound"], bins["unbound-checkconf"], bins["unbound-control"])
	sup, err := candChecker.Check(ctx)
	if err != nil {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			return res, &UpdateError{Code: "engine_unsupported", Detail: ue.Error()}
		}
		return res, &UpdateError{Code: "candidate_check_failed", Detail: err.Error()}
	}
	res.InstalledVersion = sup.Version
	res.PreviousVersion = u.versionOf(ctx, filepath.Join(u.InstallDir, "unbound"))

	existed := map[string]bool{}
	for _, name := range managedBinaries {
		dst := filepath.Join(u.InstallDir, name)
		if st, err := os.Stat(dst); err == nil && st.Mode().IsRegular() {
			existed[name] = true
			if err := copyFileAtomic(filepath.Join(u.PreviousDir, name), dst, st.Mode().Perm()); err != nil {
				return res, fmt.Errorf("backup %s: %w", name, err)
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return res, fmt.Errorf("stat %s: %w", dst, err)
		} else {
			existed[name] = false
		}
	}
	notify("mencadangkan binary sebelumnya")

	installed := false
	restore := func() {
		changed := false
		for _, name := range managedBinaries {
			dst := filepath.Join(u.InstallDir, name)
			if existed[name] {
				if err := copyFileAtomic(dst, filepath.Join(u.PreviousDir, name), 0755); err == nil {
					changed = true
				}
			} else if err := os.Remove(dst); err == nil {
				changed = true
			}
		}
		restartCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = u.restart(restartCtx)
		if changed {
			res.RolledBack = true
			notify("binary sebelumnya dipulihkan")
		}
	}

	for _, name := range managedBinaries {
		src := bins[name]
		dst := filepath.Join(u.InstallDir, name)
		if err := copyFileAtomic(dst, src, 0755); err != nil {
			restore()
			return res, fmt.Errorf("install %s: %w", name, err)
		}
	}
	installed = true
	notify("binary kandidat terpasang")

	// Re-verify the installed copy (guards against copy/rename errors).
	instChecker := u.checkerWith(
		filepath.Join(u.InstallDir, "unbound"),
		filepath.Join(u.InstallDir, "unbound-checkconf"),
		filepath.Join(u.InstallDir, "unbound-control"),
	)
	if _, err := instChecker.Check(ctx); err != nil {
		restore()
		return res, &UpdateError{Code: "installed_check_failed", Detail: err.Error()}
	}

	notify("me-restart unbound")
	if err := u.restart(ctx); err != nil {
		if installed {
			restore()
		}
		if res.RolledBack {
			res.InstalledVersion = res.PreviousVersion
		}
		return res, err
	}

	notify("memverifikasi layanan unbound")
	supv, err := instChecker.CheckSupervision(ctx)
	if err != nil || !supv.Active || !supv.Supervised {
		if installed {
			restore()
		}
		if res.RolledBack {
			res.InstalledVersion = res.PreviousVersion
		}
		if err != nil {
			return res, fmt.Errorf("verifikasi layanan gagal: %w", err)
		}
		return res, fmt.Errorf("verifikasi layanan gagal: %s", strings.Join(supv.Details, "; "))
	}
	notify("pembaruan engine selesai")
	return res, nil
}
