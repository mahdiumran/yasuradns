package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/audit"
	"yasuradns/internal/auth"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
	"yasuradns/internal/maintenance"
	"yasuradns/internal/metrics"
)

const (
	resetConfirmPhrase  = "RESET"
	rebootConfirmPhrase = "REBOOT"
	clearConfirmPhrase  = "HAPUS"
)

func (s *Server) maintEvent(ctx context.Context, kind, severity, title string, detail any) {
	b, _ := json.Marshal(detail)
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
		s.now().UTC().Format(time.RFC3339Nano), kind, severity, title, string(b))
}

// requireIdle rejects an action while an apply/reset is running.
func (s *Server) requireIdle(w http.ResponseWriter, r *http.Request) bool {
	active, err := s.Jobs.ActiveApply(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa job apply")
		return false
	}
	if active {
		httpx.WriteProblem(w, http.StatusConflict, "apply_in_progress", "proses apply sedang berjalan")
		return false
	}
	return true
}

// serviceAction runs reload or restart; they are separate endpoints and never bundled.
func (s *Server) serviceAction(op, action, label string) func(http.ResponseWriter, *http.Request, auth.Session) {
	return func(w http.ResponseWriter, r *http.Request, sess auth.Session) {
		if s.Helper == nil {
			httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", f2bNoHelper)
			return
		}
		if !s.requireIdle(w, r) {
			return
		}
		var res helper.ServiceResult
		if err := s.Helper.Call(r.Context(), op, struct{}{}, &res); err != nil {
			s.audit(r, sess, action, "service", "unbound", label+" gagal: "+err.Error(), "", "failure")
			s.maintEvent(r.Context(), action, "warning", label+" gagal", map[string]string{"error": err.Error()})
			httpx.WriteProblem(w, http.StatusBadGateway, "service_unhealthy", label+" gagal: "+err.Error())
			return
		}
		s.audit(r, sess, action, "service", "unbound", label+" berhasil", "", "success")
		httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true, "output": res.Output}, nil)
	}
}

// smartDNSAction restarts SmartDNS or clears its cache or log.
func (s *Server) smartDNSAction(op, label string) func(http.ResponseWriter, *http.Request, auth.Session) {
	return func(w http.ResponseWriter, r *http.Request, sess auth.Session) {
		if s.Helper == nil {
			httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", f2bNoHelper)
			return
		}
		if !s.requireIdle(w, r) {
			return
		}
		action := "maintenance.smartdns_" + strings.ReplaceAll(op, "-", "_")
		var res helper.SmartDNSApplyResult
		if err := s.Helper.Call(r.Context(), helper.OpSmartDNSMaintain, helper.SmartDNSMaintainInput{Action: op}, &res); err != nil {
			why := err.Error()
			if re := (*helper.RemoteError)(nil); errors.As(err, &re) {
				why = strings.TrimPrefix(re.Message, re.Code+": ") // the code means nothing to the operator
			}
			s.audit(r, sess, action, "service", "smartdns", label+" gagal: "+why, "", "failure")
			httpx.WriteProblem(w, http.StatusBadGateway, "smartdns_maintain_failed", label+" gagal: "+why)
			return
		}
		s.audit(r, sess, action, "service", "smartdns", label+" berhasil", "", "success")
		httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true, "output": res.Detail}, nil)
	}
}

type confirmBody struct {
	Confirm string `json:"confirm"`
}

// handleClearData removes the query log, finished jobs' output and all
// statistics. The audit trail stays: it records who did this.
func (s *Server) handleClearData(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body confirmBody
	if decodeOptionalJSON(r, &body) != nil || body.Confirm != clearConfirmPhrase {
		httpx.WriteProblem(w, http.StatusBadRequest, "confirmation_required", "ketik "+clearConfirmPhrase+" untuk mengonfirmasi penghapusan")
		return
	}
	if s.Helper == nil {
		httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", f2bNoHelper)
		return
	}
	if err := s.clearData(r.Context()); err != nil {
		s.audit(r, sess, "maintenance.clear_data", "maintenance", "logs", "Hapus log dan statistik gagal: "+err.Error(), "", "failure")
		httpx.WriteProblem(w, http.StatusBadGateway, "clear_data_failed", "hapus log dan statistik gagal, sebagian data mungkin sudah terhapus: "+err.Error())
		return
	}
	s.audit(r, sess, "maintenance.clear_data", "maintenance", "logs", "Log query, log job, dan statistik dihapus", "", "success")
	httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true}, nil)
}

func (s *Server) clearData(ctx context.Context) error {
	// Counters first: this fails while Unbound is down, before anything is deleted.
	var stats helper.StatsResetResult
	if err := s.Helper.Call(ctx, helper.OpStatsReset, helper.StatsResetInput{Confirm: true}, &stats); err != nil {
		return err
	}
	s.resetLive()
	var logs helper.LogsClearResult
	if err := s.Helper.Call(ctx, helper.OpLogsClear, struct{}{}, &logs); err != nil {
		return err
	}
	s.reqs.mu.Lock()
	s.reqs.ring = nil
	s.reqs.mu.Unlock()
	if err := metrics.Clear(ctx, s.DB); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, `DELETE FROM job_logs WHERE job_id IN (SELECT id FROM jobs WHERE status NOT IN ('queued','running'))`)
	return err
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body confirmBody
	if decodeOptionalJSON(r, &body) != nil || body.Confirm != resetConfirmPhrase {
		httpx.WriteProblem(w, http.StatusBadRequest, "confirmation_required", "ketik "+resetConfirmPhrase+" untuk mengonfirmasi reset")
		return
	}
	if s.Applier == nil {
		httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", "applier tidak tersedia")
		return
	}
	if !s.requireIdle(w, r) {
		return
	}
	// type "apply" so the existing apply-in-progress guards also cover a reset.
	job, err := s.Jobs.Create(r.Context(), "apply", sess.UserID, map[string]any{"kind": "reset"})
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat job")
		return
	}
	go s.runResetJob(job.ID, sess, clientIP(r))
	httpx.WriteData(w, http.StatusAccepted, map[string]any{"job_id": job.ID}, nil)
}

func (s *Server) runResetJob(jobID string, sess auth.Session, ip string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := s.Jobs.Start(ctx, jobID); err != nil {
		_ = s.Jobs.Finish(ctx, jobID, "failed", nil, err.Error())
		return
	}
	logf := func(format string, args ...any) { _ = s.Jobs.Log(ctx, jobID, "stdout", fmt.Sprintf(format, args...)) }
	logf("reset ke konfigurasi default dimulai (pengguna, kata sandi, port, fail2ban, klien, jaringan dipertahankan)")
	res, err := maintenance.Reset(ctx, maintenance.Deps{DB: s.DB, Applier: s.Applier, Paths: s.Paths}, sess.UserID, ip, logf)
	entity := strconv.FormatInt(res.Revision, 10)
	if err != nil {
		_ = s.Jobs.Log(ctx, jobID, "stderr", err.Error())
		_ = s.Jobs.Finish(ctx, jobID, "failed", res, err.Error())
		s.maintEventAudit(ctx, sess, ip, "maintenance.reset", entity, "Reset gagal, state sebelumnya dipulihkan: "+err.Error(), jobID, "failure", "warning")
		return
	}
	logf("reset selesai: aktivasi=%s health=%s; versi sebelum reset: %d", res.Activation, res.Health, res.SnapshotID)
	_ = s.Jobs.Finish(ctx, jobID, "succeeded", res, "")
	s.maintEventAudit(ctx, sess, ip, "maintenance.reset", entity, fmt.Sprintf("Reset ke default selesai; snapshot versi %d", res.SnapshotID), jobID, "success", "info")
}

func (s *Server) maintEventAudit(ctx context.Context, sess auth.Session, ip, action, entityID, summary, jobID, result, severity string) {
	_ = audit.Write(ctx, s.DB, audit.Entry{TS: s.now().UTC(), ActorID: sess.UserID, IP: ip, Action: action,
		Entity: "maintenance", EntityID: entityID, Summary: summary, JobID: jobID, Result: result})
	s.maintEvent(ctx, action, severity, summary, map[string]string{"job_id": jobID, "result": result})
}

func (s *Server) handleReboot(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body confirmBody
	if decodeOptionalJSON(r, &body) != nil || body.Confirm != rebootConfirmPhrase {
		httpx.WriteProblem(w, http.StatusBadRequest, "confirmation_required", "ketik "+rebootConfirmPhrase+" untuk mengonfirmasi reboot")
		return
	}
	if s.Helper == nil {
		httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", f2bNoHelper)
		return
	}
	ctx, ip := r.Context(), clientIP(r)
	// Audit + event first; the reboot command is the very last step.
	s.maintEventAudit(ctx, sess, ip, "maintenance.reboot", "system", "Reboot server diminta; koneksi panel akan terputus", "", "queued", "warning")
	var res helper.RebootResult
	if err := s.Helper.Call(ctx, helper.OpMaintReboot, struct{}{}, &res); err != nil {
		s.maintEventAudit(ctx, sess, ip, "maintenance.reboot", "system", "Reboot gagal: "+err.Error(), "", "failure", "warning")
		httpx.WriteProblem(w, http.StatusBadGateway, "reboot_failed", "reboot gagal: "+err.Error())
		return
	}
	httpx.WriteData(w, http.StatusAccepted, map[string]any{"queued": true, "message": "Server akan reboot; koneksi panel akan terputus."}, nil)
}
