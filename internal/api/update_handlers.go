package api

import (
	"context"
	"net/http"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
	"yasuradns/internal/update"
)

const updateConfirmPhrase = "UPDATE"

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	if s.Helper == nil {
		httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", f2bNoHelper)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var res helper.PanelUpdateCheckResult
	if err := s.Helper.Call(ctx, helper.OpPanelUpdateCheck, struct{}{}, &res); err != nil {
		httpx.WriteProblem(w, http.StatusBadGateway, "update_check_failed", "gagal memeriksa pembaruan: "+err.Error())
		return
	}
	httpx.WriteData(w, http.StatusOK, res, nil)
}

func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st, err := update.ReadStatus(r.Context(), s.DB, s.now())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membaca status pembaruan")
		return
	}
	httpx.WriteData(w, http.StatusOK, st, nil)
}

func (s *Server) handleUpdateStart(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Version string `json:"version"`
		Confirm string `json:"confirm"`
	}
	if decodeOptionalJSON(r, &body) != nil || body.Confirm != updateConfirmPhrase {
		httpx.WriteProblem(w, http.StatusBadRequest, "confirmation_required", "ketik "+updateConfirmPhrase+" untuk mengonfirmasi pembaruan")
		return
	}
	if !update.ValidVersion(body.Version) {
		httpx.WriteProblem(w, http.StatusBadRequest, "invalid_version", "versi tidak valid")
		return
	}
	if s.Helper == nil {
		httpx.WriteProblem(w, http.StatusConflict, "maintenance_unavailable", f2bNoHelper)
		return
	}
	if !s.requireIdle(w, r) {
		return
	}
	ctx := r.Context()
	blocklist, err := s.Jobs.Active(ctx, "blocklist.update")
	last, serr := update.ReadStatus(ctx, s.DB, s.now())
	if err != nil || serr != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa proses yang berjalan")
		return
	}
	if blocklist || last.State == update.StateRunning {
		httpx.WriteProblem(w, http.StatusConflict, "busy", "update blocklist atau pembaruan panel sedang berjalan")
		return
	}
	// Recorded first: the update stops this process.
	st := update.Status{State: update.StateRunning, Version: body.Version}
	if err := update.WriteStatus(ctx, s.DB, s.now(), st); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal mencatat pembaruan")
		return
	}
	s.audit(r, sess, update.EventKind, "panel", body.Version, st.Title(), "", "queued")
	if err := s.Helper.Call(ctx, helper.OpPanelUpdateStart, helper.PanelUpdateInput{Version: body.Version}, nil); err != nil {
		st.State, st.Message = update.StateFailed, err.Error()
		_ = update.WriteStatus(ctx, s.DB, s.now(), st)
		s.audit(r, sess, update.EventKind, "panel", body.Version, st.Title(), "", "failure")
		httpx.WriteProblem(w, http.StatusBadGateway, "update_failed", "pembaruan gagal dimulai: "+err.Error())
		return
	}
	httpx.WriteData(w, http.StatusAccepted, st, nil)
}
