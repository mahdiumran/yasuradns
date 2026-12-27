package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
	"yasuradns/internal/legacyimport"
	"yasuradns/internal/migrate"
)

const noImportHelper = "impor tidak tersedia: helper belum dikonfigurasi"

// writeImportErr maps a helper failure to a problem response.
func writeImportErr(w http.ResponseWriter, err error) {
	var re *helper.RemoteError
	if !errors.As(err, &re) {
		httpx.WriteProblem(w, http.StatusBadGateway, "import_scan_failed", err.Error())
		return
	}
	status := http.StatusBadGateway
	if re.Code == "busy" || re.Code == "unavailable" {
		status = http.StatusConflict
	}
	httpx.WriteProblem(w, status, re.Code, re.Message)
}

// handleImportStatus decides whether the panel offers the import pages: a
// stored report, or a legacy panel found by a fresh scan.
func (s *Server) handleImportStatus(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var reports int
	if err := s.DB.QueryRowContext(r.Context(), `SELECT count(*) FROM import_reports`).Scan(&reports); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat status impor")
		return
	}
	imported, err := legacyimport.Imported(r.Context(), s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat status impor")
		return
	}
	visible := reports > 0
	if !visible && s.Helper != nil {
		var out helper.ImportScanOutput
		// An unavailable helper only hides the menu; the page itself reports why.
		if err := s.Helper.Call(r.Context(), helper.OpImportScan, struct{}{}, &out); err == nil {
			visible = out.Summary.Detected
		}
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"visible": visible, "imported": imported}, nil)
}

func (s *Server) handleImportScan(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	if s.Helper == nil {
		httpx.WriteProblem(w, http.StatusConflict, "unavailable", noImportHelper)
		return
	}
	var out helper.ImportScanOutput
	if err := s.Helper.Call(r.Context(), helper.OpImportScan, struct{}{}, &out); err != nil {
		writeImportErr(w, err)
		return
	}
	httpx.WriteData(w, http.StatusOK, out, nil)
}

type importRequest struct {
	ExpectedRevision *int64 `json:"expected_revision"`
}

type migrateRequest struct {
	ExpectedRevision *int64 `json:"expected_revision"`
	BackupAck        bool   `json:"backup_ack"`
	Apply            bool   `json:"apply"`
}

type importResult struct {
	BackupPath    string   `json:"backup_path,omitempty"`
	DraftRevision int64    `json:"draft_revision,omitempty"`
	Applied       bool     `json:"applied"`
	Warnings      []string `json:"warnings,omitempty"`
	RollbackHint  string   `json:"rollback_hint,omitempty"`
}

func (s *Server) handleImportApply(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body importRequest
	if err := decodeOptionalJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	s.startImportJob(w, r, sess, "import", migrateRequest{ExpectedRevision: body.ExpectedRevision})
}

func (s *Server) handleImportMigrate(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body migrateRequest
	if err := decodeOptionalJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if !body.BackupAck {
		httpx.WriteProblem(w, http.StatusBadRequest, "backup_ack_required", "setujui pembuatan cadangan sebelum migrasi")
		return
	}
	s.startImportJob(w, r, sess, "migrate", body)
}

func (s *Server) startImportJob(w http.ResponseWriter, r *http.Request, sess auth.Session, kind string, in migrateRequest) {
	if s.Helper == nil {
		httpx.WriteProblem(w, http.StatusConflict, "unavailable", noImportHelper)
		return
	}
	if in.Apply && s.Applier == nil {
		httpx.WriteProblem(w, http.StatusConflict, "unavailable", "applier tidak tersedia")
		return
	}
	if !s.requireIdle(w, r) {
		return
	}
	// type "apply" so the apply-in-progress guards also cover an import.
	job, err := s.Jobs.Create(r.Context(), "apply", sess.UserID, map[string]any{"kind": kind, "apply": in.Apply})
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat job")
		return
	}
	s.audit(r, sess, "import."+kind+".start", "job", job.ID, "mulai "+kind, job.ID, "ok")
	go s.runImportJob(job.ID, kind == "migrate", in, sess, clientIP(r))
	httpx.WriteData(w, http.StatusAccepted, map[string]any{"job_id": job.ID}, nil)
}

func (s *Server) runImportJob(jobID string, withBackup bool, in migrateRequest, sess auth.Session, ip string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := s.Jobs.Start(ctx, jobID); err != nil {
		_ = s.Jobs.Finish(ctx, jobID, "failed", nil, err.Error())
		return
	}
	logf := func(format string, args ...any) { _ = s.Jobs.Log(ctx, jobID, "stdout", fmt.Sprintf(format, args...)) }
	var res importResult
	err := s.runImport(ctx, jobID, logf, withBackup, in, sess, ip, &res)
	if res.RollbackHint != "" {
		for _, line := range strings.Split(res.RollbackHint, "\n") {
			logf("%s", line)
		}
	}
	if err != nil {
		_ = s.Jobs.Log(ctx, jobID, "stderr", err.Error())
		_ = s.Jobs.Finish(ctx, jobID, "failed", res, err.Error())
		return
	}
	_ = s.Jobs.Finish(ctx, jobID, "succeeded", res, "")
}

func (s *Server) runImport(ctx context.Context, jobID string, logf func(string, ...any), withBackup bool, in migrateRequest, sess auth.Session, ip string, res *importResult) error {
	if withBackup {
		logf("membuat cadangan")
		var made helper.BackupCreateOutput
		if err := s.Helper.Call(ctx, helper.OpBackupCreate, helper.BackupCreateInput{ActorID: sess.UserID, IP: ip}, &made); err != nil {
			return fmt.Errorf("cadangan gagal, impor tidak dijalankan: %w", err)
		}
		res.BackupPath, res.RollbackHint = made.Path, migrate.RollbackHint(made.Path)
		logf("cadangan dibuat dan diverifikasi: %s (%d item)", made.Path, made.Items)
		for _, m := range made.Missing {
			logf("tidak ada, dilewati: %s", m)
		}
	}
	logf("mengimpor panel lama ke draft")
	var out helper.ImportApplyOutput
	if err := s.Helper.Call(ctx, helper.OpImportApply, helper.ImportApplyInput{ExpectedRevision: in.ExpectedRevision, ActorID: sess.UserID, IP: ip}, &out); err != nil {
		return fmt.Errorf("impor gagal, draft tidak berubah: %w", err)
	}
	res.DraftRevision, res.Warnings = out.DraftRevision, out.Warnings
	logf("draft revisi %d dibuat", out.DraftRevision)
	for _, warn := range out.Warnings {
		logf("peringatan: %s", warn)
	}
	if !in.Apply {
		return nil
	}
	state, err := configstate.Load(ctx, s.DB)
	if err != nil {
		return err
	}
	prev, _, _, err := s.appliedStateAndFiles(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := s.applyRevision(ctx, jobID, logf, state, prev, true, out.DraftRevision, "migrasi", sess, ip); err != nil {
		return fmt.Errorf("penerapan gagal (draft tetap tersimpan): %w", err)
	}
	res.Applied = true
	return nil
}
