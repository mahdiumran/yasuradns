// Package blocklist implements the Go blocklist pipeline: fetching,
// normalization, validation, CDB build and safe swap with previous fallback.
package blocklist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"yasuradns/internal/cdb"
)

type SwapRequest struct {
	StagedCDB  string
	TargetPath string
	PrevPath   string
	Probe      func(ctx context.Context) error
	Now        func() time.Time
	Owner      string
}

type SwapResult struct {
	Swapped    bool   `json:"swapped"`
	RolledBack bool   `json:"rolled_back"`
	Evidence   string `json:"evidence,omitempty"`
	TargetSHA  string `json:"target_sha256,omitempty"`
	PrevSHA    string `json:"prev_sha256,omitempty"`
}

// SwapError carries a stable code for helper/API problem mapping.
type SwapError struct {
	Code   string
	Detail string
	Err    error
}

func (e *SwapError) Error() string {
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

func (e *SwapError) Unwrap() error       { return e.Err }
func (e *SwapError) ProblemCode() string { return e.Code }

func swapErr(code, detail string, err error) *SwapError {
	return &SwapError{Code: code, Detail: detail, Err: err}
}

// ValidateStaged checks that path is a structurally valid CDB, that every key
// is a valid DNS wire domain, and that the record count meets minCount. It
// never modifies the file.
func ValidateStaged(ctx context.Context, path string, minCount int, reader *cdb.Reader) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return swapErr("cancelled", "validasi dibatalkan", err)
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		return swapErr("invalid_cdb", "CDB staging tidak dapat dibaca", err)
	}
	if !st.Mode().IsRegular() {
		return swapErr("invalid_cdb", "CDB staging bukan file biasa", nil)
	}
	if st.Size() < 2048 {
		return swapErr("invalid_cdb", fmt.Sprintf("CDB staging terlalu pendek (%d byte)", st.Size()), nil)
	}
	r := reader
	if r == nil {
		r, err = cdb.Open(path)
		if err != nil {
			return swapErr("invalid_cdb", "struktur CDB tidak valid", err)
		}
		defer r.Close()
	}
	count := 0
	err = r.Walk(func(key, val []byte) error {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
		}
		if _, derr := cdb.DomainFromWire(key); derr != nil {
			return fmt.Errorf("key domain tidak valid: %w", derr)
		}
		count++
		return nil
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return swapErr("cancelled", "validasi dibatalkan", err)
		}
		return swapErr("invalid_cdb", "isi CDB tidak valid", err)
	}
	if count != r.Count() {
		return swapErr("invalid_cdb", fmt.Sprintf("jumlah record tidak konsisten (%d vs %d)", count, r.Count()), nil)
	}
	if minCount > 0 && count < minCount {
		return swapErr("invalid_cdb", fmt.Sprintf("jumlah domain %d di bawah minimum %d", count, minCount), nil)
	}
	return nil
}

func resolveOwner(spec string) (int, int, error) {
	if spec == "" {
		spec = "unbound"
	}
	uPart, gPart := spec, ""
	if i := strings.IndexByte(spec, ':'); i >= 0 {
		uPart, gPart = spec[:i], spec[i+1:]
	}
	uid, gid := -1, -1
	if uPart != "" {
		if n, err := strconv.Atoi(uPart); err == nil {
			uid = n
		} else {
			u, err := user.Lookup(uPart)
			if err != nil {
				return -1, -1, fmt.Errorf("user %q tidak ditemukan: %w", uPart, err)
			}
			uid, _ = strconv.Atoi(u.Uid)
			gid, _ = strconv.Atoi(u.Gid)
		}
	}
	if gPart != "" {
		if n, err := strconv.Atoi(gPart); err == nil {
			gid = n
		} else {
			g, err := user.LookupGroup(gPart)
			if err != nil {
				return -1, -1, fmt.Errorf("group %q tidak ditemukan: %w", gPart, err)
			}
			gid, _ = strconv.Atoi(g.Gid)
		}
	}
	return uid, gid, nil
}

// openPlain never follows a final symlink: the CDB directory belongs to the
// unbound user, and root would otherwise copy any file it points at.
func openPlain(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func writeTempCopy(src, dir string, uid, gid int, mode os.FileMode) (string, string, error) {
	in, err := openPlain(src)
	if err != nil {
		return "", "", err
	}
	defer in.Close()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", "", err
	}
	tmp, err := os.CreateTemp(dir, ".yasuradns-cdb-*")
	if err != nil {
		return "", "", err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		_ = os.Remove(tmpName)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), in); err != nil {
		cleanup()
		return "", "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return "", "", err
	}
	if uid >= 0 || gid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			cleanup()
			return "", "", err
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", "", err
	}
	return tmpName, hex.EncodeToString(h.Sum(nil)), nil
}

func copyAtomic(src, dst string, uid, gid int, mode os.FileMode) (string, error) {
	dir := filepath.Dir(dst)
	tmpName, sum, err := writeTempCopy(src, dir, uid, gid, mode)
	if err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := fsyncDir(dir); err != nil {
		return "", err
	}
	return sum, nil
}

func fsyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func fileSHA(path string) (string, error) {
	f, err := openPlain(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RestorePrev atomically restores prev over target and verifies the bytes are
// identical to prev. It is used both by automatic probe rollback and by the
// typed cdb.rollback helper operation.
func RestorePrev(target, prev string) (string, error) {
	prevSHA, err := fileSHA(prev)
	if err != nil {
		return "", err
	}
	sha, err := copyAtomic(prev, target, -1, -1, 0644)
	if err != nil {
		return "", err
	}
	if sha != prevSHA {
		return "", fmt.Errorf("verifikasi rollback gagal: sha %s != %s", sha, prevSHA)
	}
	return sha, nil
}

// SafeSwap performs the ordered CDB activation:
// validate staging -> copy staging to same-dir temp -> snapshot active to .prev
// -> atomic rename -> post-swap probe; probe failure restores .prev exactly.
func SafeSwap(ctx context.Context, req SwapRequest, emit func(string)) (SwapResult, error) {
	if emit == nil {
		emit = func(string) {}
	}
	res := SwapResult{}
	if req.TargetPath == "" || req.StagedCDB == "" {
		return res, swapErr("invalid_request", "staged dan target CDB wajib diisi", nil)
	}
	if req.PrevPath == "" {
		req.PrevPath = req.TargetPath + ".prev"
	}
	if req.Now == nil {
		req.Now = time.Now
	}
	uid, gid, err := resolveOwner(req.Owner)
	if err != nil {
		return res, swapErr("swap_failed", "gagal menentukan pemilik unbound:unbound", err)
	}
	emit("validasi CDB staging")
	if err := ValidateStaged(ctx, req.StagedCDB, 0, nil); err != nil {
		return res, err
	}
	stagedSHA, err := fileSHA(req.StagedCDB)
	if err != nil {
		return res, swapErr("invalid_cdb", "gagal membaca CDB staging", err)
	}
	if err := ctx.Err(); err != nil {
		return res, swapErr("cancelled", "swap dibatalkan", err)
	}
	emit("menyiapkan CDB baru di direktori target")
	newTempPath, newSHA, err := writeTempCopy(req.StagedCDB, filepath.Dir(req.TargetPath), uid, gid, 0644)
	if err != nil {
		return res, swapErr("swap_failed", "gagal menulis staging CDB ke direktori target", err)
	}
	if newSHA != stagedSHA {
		_ = os.Remove(newTempPath)
		return res, swapErr("swap_failed", "salinan staging ke direktori target tidak identik", nil)
	}
	defer os.Remove(newTempPath)

	// Determine whether an active CDB exists.
	hadActive := false
	if _, serr := os.Stat(req.TargetPath); serr == nil {
		hadActive = true
	} else if !errors.Is(serr, os.ErrNotExist) {
		return res, swapErr("swap_failed", "gagal memeriksa CDB aktif", serr)
	}
	if hadActive {
		emit("menyimpan salinan CDB aktif ke " + req.PrevPath)
		prevSHA, perr := copyAtomic(req.TargetPath, req.PrevPath, uid, gid, 0644)
		if perr != nil {
			return res, swapErr("swap_failed", "gagal menyimpan CDB sebelumnya", perr)
		}
		res.PrevSHA = prevSHA
	}
	if err := ctx.Err(); err != nil {
		return res, swapErr("cancelled", "swap dibatalkan", err)
	}
	emit("menukar CDB aktif secara atomik")
	if err := os.Rename(newTempPath, req.TargetPath); err != nil {
		return res, swapErr("swap_failed", "gagal menukar CDB aktif", err)
	}
	if err := fsyncDir(filepath.Dir(req.TargetPath)); err != nil {
		return res, swapErr("swap_failed", "gagal sinkronisasi direktori target", err)
	}
	activeSHA, err := fileSHA(req.TargetPath)
	if err != nil || activeSHA != stagedSHA {
		if err == nil {
			err = fmt.Errorf("sha target %s != staging %s", activeSHA, stagedSHA)
		}
		// target is new but mismatch; try rollback
		if hadActive {
			_, rerr := RestorePrev(req.TargetPath, req.PrevPath)
			if rerr != nil {
				return res, swapErr("rollback_failed", "verifikasi target gagal dan rollback gagal", errors.Join(err, rerr))
			}
			res.RolledBack = true
			res.Evidence = "sha target tidak cocok dengan staging; .prev dipulihkan"
		}
		return res, swapErr("swap_failed", "verifikasi CDB aktif gagal", err)
	}
	res.TargetSHA = activeSHA

	if req.Probe != nil {
		emit("menjalankan probe pasca-swap")
		if perr := req.Probe(ctx); perr != nil {
			res.Evidence = "probe pasca-swap gagal: " + perr.Error()
			if hadActive {
				emit("probe gagal; memulihkan CDB .prev")
				if _, rerr := RestorePrev(req.TargetPath, req.PrevPath); rerr != nil {
					res.Evidence += "; rollback gagal: " + rerr.Error()
					return res, swapErr("rollback_failed", "probe gagal dan pemulihan .prev gagal", errors.Join(perr, rerr))
				}
				res.RolledBack = true
				res.TargetSHA = ""
				// re-verify restored state; failure is recorded in evidence but
				// the original probe failure remains the returned error.
				if rerr := req.Probe(ctx); rerr != nil {
					res.Evidence += "; probe pasca-rollback gagal: " + rerr.Error()
				} else {
					res.Evidence += "; probe pasca-rollback ok"
				}
			} else {
				emit("probe gagal; menghapus CDB baru (tidak ada CDB sebelumnya)")
				_ = os.Remove(req.TargetPath)
				_ = fsyncDir(filepath.Dir(req.TargetPath))
				res.RolledBack = true
				res.Evidence += "; tidak ada CDB sebelumnya"
			}
			return res, swapErr("probe_failed", "probe pasca-swap CDB gagal", perr)
		}
	}
	res.Swapped = true
	emit("swap CDB selesai")
	return res, nil
}

// Rollback explicitly restores prev over target (typed cdb.rollback).
func Rollback(ctx context.Context, target, prev string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", swapErr("cancelled", "rollback dibatalkan", err)
	}
	if target == "" || prev == "" {
		return "", swapErr("invalid_request", "target dan prev wajib diisi", nil)
	}
	if _, err := os.Stat(prev); err != nil {
		return "", swapErr("rollback_failed", "CDB .prev tidak ditemukan", err)
	}
	sha, err := RestorePrev(target, prev)
	if err != nil {
		return "", swapErr("rollback_failed", "gagal memulihkan CDB .prev", err)
	}
	return sha, nil
}
