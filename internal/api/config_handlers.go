package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnsku/internal/apply"
	"dnsku/internal/audit"
	"dnsku/internal/auth"
	"dnsku/internal/configstate"
	"dnsku/internal/diff"
	"dnsku/internal/httpx"
	"dnsku/internal/jobs"
	"dnsku/internal/render"
)

func encodeFiles(files map[string][]byte) map[string]string {
	out := make(map[string]string, len(files))
	for k, v := range files {
		out[k] = string(v)
	}
	return out
}

func decodeFiles(raw []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, nil
	}
	m := map[string]string{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for k, v := range m {
		out[k] = []byte(v)
	}
	return out, nil
}

func (s *Server) appliedStateAndFiles(ctx context.Context) (configstate.State, map[string][]byte, bool, error) {
	rev, err := configstate.LatestApplied(ctx, s.DB)
	if errors.Is(err, sql.ErrNoRows) {
		st := configstate.Defaults()
		files, rerr := render.Render(st, s.Paths)
		return st, files, false, rerr
	}
	if err != nil {
		return configstate.State{}, nil, false, err
	}
	st, err := configstate.StateFromRevision(rev)
	if err != nil {
		return configstate.State{}, nil, true, err
	}
	files, err := decodeFiles(rev.FilesJSON)
	if err != nil {
		return st, nil, true, err
	}
	if len(files) == 0 {
		files, err = render.Render(st, s.Paths)
	}
	return st, files, true, err
}

func (s *Server) draftStateAndFiles(ctx context.Context) (configstate.State, map[string][]byte, error) {
	st, err := configstate.Load(ctx, s.DB)
	if err != nil {
		return st, nil, err
	}
	files, err := render.Render(st, s.Paths)
	return st, files, err
}

func changedFileCount(diffs []diff.FileDiff) int {
	n := 0
	for _, d := range diffs {
		if d.Status != "unchanged" {
			n++
		}
	}
	return n
}

func aestheticDiff(oldFiles, newFiles map[string][]byte) []diff.FileDiff {
	return diff.Between(oldFiles, newFiles)
}

func (s *Server) handleConfigStatus(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	draftRev, err := configstate.DraftRevision(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membaca revisi draft")
		return
	}
	appliedRev, err := configstate.AppliedRevision(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membaca revisi diterapkan")
		return
	}
	appliedState, appliedFiles, hasApplied, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat konfigurasi diterapkan")
		return
	}
	draftState, draftFiles, err := s.draftStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal merender draft")
		return
	}
	diffs := aestheticDiff(appliedFiles, draftFiles)
	changed := changedFileCount(diffs)
	activation, _ := render.Classify(appliedState, draftState)
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"draft_revision":   draftRev,
		"applied_revision": appliedRev,
		"has_applied":      hasApplied,
		"pending":          changed > 0,
		"pending_count":    changed,
		"changed_files":    changed,
		"activation":       activation,
		"files":            diffs,
	}, nil)
}

func (s *Server) handleConfigDiff(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	appliedState, appliedFiles, _, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat konfigurasi diterapkan")
		return
	}
	draftState, draftFiles, err := s.draftStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal merender draft")
		return
	}
	diffs := diff.Between(appliedFiles, draftFiles)
	activation, _ := render.Classify(appliedState, draftState)
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"files":      diffs,
		"activation": activation,
	}, nil)
}

type applyPreflightErr struct {
	Status  int
	Code    string
	Detail  string
	Reasons []string
}

func (e *applyPreflightErr) Error() string { return e.Code + ": " + e.Detail }

func (s *Server) preflightApply(ctx context.Context, draftState, prevState configstate.State, restartConfirmed bool) (*applyPreflightErr, error) {
	active, err := s.Jobs.ActiveApply(ctx)
	if err != nil {
		return nil, err
	}
	if active {
		return &applyPreflightErr{Status: http.StatusConflict, Code: "apply_in_progress", Detail: "proses apply lain sedang berjalan"}, nil
	}
	if !s.AllowTakeover {
		b, rerr := os.ReadFile(s.Paths.UnboundConf())
		if rerr == nil && len(bytes.TrimSpace(b)) > 0 && !bytes.HasPrefix(b, []byte(render.Header)) {
			return &applyPreflightErr{Status: http.StatusConflict, Code: "unmanaged_config_present", Detail: "konfigurasi lama terdeteksi; impor diperlukan"}, nil
		}
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, rerr
		}
	}
	activation, err := render.Classify(prevState, draftState)
	if err != nil {
		return &applyPreflightErr{Status: http.StatusUnprocessableEntity, Code: "render_failed", Detail: err.Error()}, nil
	}
	if activation.Kind == "restart" && !restartConfirmed {
		return &applyPreflightErr{Status: http.StatusUnprocessableEntity, Code: "restart_confirmation_required", Detail: "perubahan memerlukan restart Unbound", Reasons: activation.Reasons}, nil
	}
	return nil, nil
}

func writePreflightErr(w http.ResponseWriter, e *applyPreflightErr) {
	extra := map[string]any{}
	if len(e.Reasons) > 0 {
		extra["reasons"] = e.Reasons
	}
	httpx.WriteProblemExtra(w, e.Status, e.Code, e.Detail, extra)
}

func buildFilesJSON(files map[string][]byte) ([]byte, string, error) {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	m := make(map[string]string, len(files))
	for _, k := range keys {
		m[k] = string(files[k])
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(files[k])
		h.Write([]byte{0})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, "", err
	}
	return raw, hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Server) createApplyJob(ctx context.Context, sess auth.Session, state, prev configstate.State, restartConfirmed bool, revision int64, note, ip string) (string, error) {
	params := map[string]any{"revision": revision, "restart_confirmed": restartConfirmed, "note": note}
	job, err := s.Jobs.Create(ctx, "apply", sess.UserID, params)
	if err != nil {
		return "", err
	}
	go s.runApplyJob(job.ID, state, prev, restartConfirmed, revision, note, sess, ip)
	return job.ID, nil
}

func (s *Server) runApplyJob(jobID string, state, prev configstate.State, restartConfirmed bool, revision int64, note string, sess auth.Session, ip string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := s.Jobs.Start(ctx, jobID); err != nil {
		_ = s.Jobs.Finish(ctx, jobID, "failed", nil, err.Error())
		return
	}
	logf := func(format string, args ...any) {
		_ = s.Jobs.Log(ctx, jobID, "stdout", fmt.Sprintf(format, args...))
	}
	logf("apply revisi %d dimulai", revision)
	req := apply.Request{Revision: revision, State: state, PreviousState: prev, RestartConfirmed: restartConfirmed, Paths: s.Paths}
	res, aerr := s.Applier.Apply(ctx, req, func(st apply.Step) {
		line := fmt.Sprintf("[%s] %s", st.Name, st.Status)
		if st.Detail != "" {
			line += ": " + st.Detail
		}
		logf("%s", line)
	})
	if aerr != nil {
		code := apply.ErrCode(aerr)
		logf("apply gagal: %s", aerr.Error())
		_ = s.Jobs.Log(ctx, jobID, "stderr", aerr.Error())
		result := map[string]any{"error": aerr.Error(), "code": code, "rolled_back": res.RolledBack, "activation": res.Activation, "health": res.Health, "revision": revision}
		_ = s.Jobs.Finish(ctx, jobID, "failed", result, aerr.Error())
		_ = audit.Write(ctx, s.DB, audit.Entry{
			TS: s.now().UTC(), ActorID: sess.UserID, IP: ip, Action: "config.apply",
			Entity: "config", EntityID: strconv.FormatInt(revision, 10), Summary: note + " (gagal)", JobID: jobID, Result: "failed",
		})
		return
	}
	files, rerr := render.Render(state, s.Paths)
	if rerr != nil {
		_ = s.Jobs.Finish(ctx, jobID, "failed", res, rerr.Error())
		return
	}
	filesJSON, sha, err := buildFilesJSON(files)
	if err != nil {
		_ = s.Jobs.Finish(ctx, jobID, "failed", res, err.Error())
		return
	}
	stateJSON, _ := json.Marshal(state)
	revID, err := configstate.CreateRevision(ctx, s.DB, revision, stateJSON, filesJSON, sha, sess.UserID, note)
	if err == nil {
		err = configstate.MarkApplied(ctx, s.DB, revID)
	}
	if err == nil {
		err = configstate.SetApplied(ctx, s.DB, revision)
	}
	if err != nil {
		logf("gagal menyimpan revisi: %v", err)
		_ = s.Jobs.Finish(ctx, jobID, "failed", map[string]any{"error": err.Error(), "rolled_back": res.RolledBack}, err.Error())
		return
	}
	result := map[string]any{
		"revision":    revision,
		"revision_id": revID,
		"activation":  res.Activation,
		"files":       res.Files,
		"steps":       res.Steps,
		"rolled_back": res.RolledBack,
		"health":      res.Health,
	}
	logf("apply selesai: aktivasi=%s health=%s", res.Activation, res.Health)
	_ = s.Jobs.Finish(ctx, jobID, "succeeded", result, "")
	_ = audit.Write(ctx, s.DB, audit.Entry{
		TS: s.now().UTC(), ActorID: sess.UserID, IP: ip, Action: "config.apply",
		Entity: "config", EntityID: strconv.FormatInt(revision, 10), Summary: note, JobID: jobID, Result: "ok",
	})
}

func (s *Server) handleConfigApply(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		RestartConfirmed bool `json:"restart_confirmed"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	ctx := r.Context()
	prev, _, _, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat konfigurasi diterapkan")
		return
	}
	draft, files, err := s.draftStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "konfigurasi draft tidak valid: "+err.Error())
		return
	}
	_ = files
	if perr, err := s.preflightApply(ctx, draft, prev, body.RestartConfirmed); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	} else if perr != nil {
		writePreflightErr(w, perr)
		return
	}
	revision, err := configstate.DraftRevision(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membaca revisi draft")
		return
	}
	jobID, err := s.createApplyJob(ctx, sess, draft, prev, body.RestartConfirmed, revision, "apply draft", clientIP(r))
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat job")
		return
	}
	httpx.WriteData(w, http.StatusAccepted, map[string]any{"job_id": jobID}, nil)
}

func (s *Server) handleConfigDiscard(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	ctx := r.Context()
	prev, _, hasApplied, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat konfigurasi diterapkan")
		return
	}
	if !hasApplied {
		prev = configstate.Defaults()
	}
	if err := configstate.Restore(ctx, s.DB, prev); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membatalkan draft")
		return
	}
	rev, err := configstate.BumpDraft(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui revisi draft")
		return
	}
	s.audit(r, sess, "config.discard", "config", strconv.FormatInt(rev, 10), "batalkan perubahan draft", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"draft_revision": rev}, nil)
}

func (s *Server) handleListVersions(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rows, err := configstate.ListRevisions(r.Context(), s.DB, 100)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat riwayat")
		return
	}
	// List view only needs metadata; avoid shipping full rendered files.
	type versionRow struct {
		ID        int64      `json:"id"`
		Revision  int64      `json:"revision"`
		ActorID   int64      `json:"actor_id"`
		Note      string     `json:"note"`
		Status    string     `json:"status"`
		SHA256    string     `json:"sha256"`
		CreatedAt time.Time  `json:"created_at"`
		AppliedAt *time.Time `json:"applied_at,omitempty"`
	}
	out := make([]versionRow, 0, len(rows))
	for _, x := range rows {
		out = append(out, versionRow{ID: x.ID, Revision: x.ID, ActorID: x.ActorID, Note: x.Note, Status: x.Status, SHA256: x.SHA256, CreatedAt: x.CreatedAt, AppliedAt: x.AppliedAt})
	}
	httpx.WriteData(w, http.StatusOK, out, nil)
}

func (s *Server) handleGetVersion(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id revisi tidak valid")
		return
	}
	rev, err := configstate.GetRevision(r.Context(), s.DB, id)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "revisi tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat revisi")
		return
	}
	httpx.WriteData(w, http.StatusOK, rev, nil)
}

func (s *Server) handleApplyVersion(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id revisi tidak valid")
		return
	}
	var body struct {
		RestartConfirmed bool `json:"restart_confirmed"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	ctx := r.Context()
	rev, err := configstate.GetRevision(ctx, s.DB, id)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "revisi tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat revisi")
		return
	}
	state, err := configstate.StateFromRevision(rev)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "state revisi tidak valid")
		return
	}
	prev, _, _, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat konfigurasi diterapkan")
		return
	}
	if err := configstate.Restore(ctx, s.DB, state); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memulihkan draft")
		return
	}
	revision, err := configstate.BumpDraft(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui revisi draft")
		return
	}
	if perr, err := s.preflightApply(ctx, state, prev, body.RestartConfirmed); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	} else if perr != nil {
		writePreflightErr(w, perr)
		return
	}
	note := fmt.Sprintf("terapkan ulang revisi %d", id)
	jobID, err := s.createApplyJob(ctx, sess, state, prev, body.RestartConfirmed, revision, note, clientIP(r))
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat job")
		return
	}
	httpx.WriteData(w, http.StatusAccepted, map[string]any{"job_id": jobID}, nil)
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	job, err := s.Jobs.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "job tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat job")
		return
	}
	httpx.WriteData(w, http.StatusOK, job, nil)
}

func (s *Server) handleJobStream(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id := r.PathValue("id")
	ctx := r.Context()
	job, err := s.Jobs.Get(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "job tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat job")
		return
	}
	var after int64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		after, _ = strconv.ParseInt(v, 10, 64)
	} else if v := r.URL.Query().Get("after"); v != "" {
		after, _ = strconv.ParseInt(v, 10, 64)
	}
	flusher, _ := w.(http.Flusher)
	httpx.SSEHeaders(w)
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}
	emit := func(ln jobs.Line) {
		b, _ := json.Marshal(ln)
		fmt.Fprintf(w, "id: %d\nevent: log\ndata: %s\n\n", ln.Seq, b)
		if flusher != nil {
			flusher.Flush()
		}
	}
	done := func(j jobs.Job) {
		b, _ := json.Marshal(map[string]any{"job_id": j.ID, "status": j.Status, "error": j.Error})
		fmt.Fprintf(w, "event: done\ndata: %s\n\n", b)
		if flusher != nil {
			flusher.Flush()
		}
	}
	drain := func() bool {
		lines, err := s.Jobs.Lines(ctx, id, after)
		if err == nil {
			for _, ln := range lines {
				if ln.Seq > after {
					after = ln.Seq
					emit(ln)
				}
			}
		}
		j, err := s.Jobs.Get(ctx, id)
		if err == nil {
			job = j
		}
		return isTerminalStatus(job.Status)
	}
	if drain() {
		done(job)
		return
	}
	ch, cancel := s.Jobs.Subscribe(id)
	defer cancel()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	poll := time.NewTicker(200 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ch:
			if !ok {
				ch = nil
				continue
			}
			if drain() {
				done(job)
				return
			}
		case <-poll.C:
			if drain() {
				done(job)
				return
			}
		case <-heartbeat.C:
			fmt.Fprint(w, ": ping\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func isTerminalStatus(st string) bool {
	switch st {
	case "succeeded", "failed", "cancelled", "rolled_back":
		return true
	}
	return false
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	rows, err := audit.List(r.Context(), s.DB, limit)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat audit")
		return
	}
	httpx.WriteData(w, http.StatusOK, rows, nil)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	status, err := s.computeStatus(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat ringkasan")
		return
	}
	var blocklistCount int
	_ = s.DB.QueryRowContext(ctx, `SELECT count(*) FROM blacklist_local`).Scan(&blocklistCount)
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"version":          s.Version,
		"unbound":          map[string]any{"status": "unknown", "supervised": true},
		"qps":              0,
		"blocked_today":    0,
		"blocklist_count":  blocklistCount,
		"draft_revision":   status["draft_revision"],
		"applied_revision": status["applied_revision"],
		"pending":          status["pending"],
		"pending_count":    status["pending_count"],
		"resources":        map[string]any{"cpu_pct": 0, "rss": 0, "disk_used": 0, "disk_total": 0},
	}, nil)
}

func (s *Server) computeStatus(ctx context.Context) (map[string]any, error) {
	draftRev, err := configstate.DraftRevision(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	appliedRev, err := configstate.AppliedRevision(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	appliedState, appliedFiles, hasApplied, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		return nil, err
	}
	draftState, draftFiles, err := s.draftStateAndFiles(ctx)
	if err != nil {
		return nil, err
	}
	diffs := diff.Between(appliedFiles, draftFiles)
	changed := changedFileCount(diffs)
	activation, _ := render.Classify(appliedState, draftState)
	return map[string]any{
		"draft_revision":   draftRev,
		"applied_revision": appliedRev,
		"has_applied":      hasApplied,
		"pending":          changed > 0,
		"pending_count":    changed,
		"activation":       activation,
		"files":            diffs,
	}, nil
}

var _ = io.EOF
var _ = strings.TrimSpace
