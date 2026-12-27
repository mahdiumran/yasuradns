package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"yasuradns/internal/audit"
	"yasuradns/internal/auth"
	"yasuradns/internal/blocklist"
	"yasuradns/internal/configstate"
	"yasuradns/internal/httpx"
	"yasuradns/internal/protection"
)

const sourceTestRejectedPreview = 100

func (s *Server) sourceFetcher() *blocklist.Fetcher {
	if s.BlocklistFetcher != nil {
		return s.BlocklistFetcher
	}
	return blocklist.DefaultFetcher()
}

func (s *Server) handleGetBlocklistSources(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	st, err := configstate.Load(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat sumber blocklist")
		return
	}
	sources := st.BlocklistSources
	if sources == nil {
		sources = []configstate.BlocklistSource{}
	}
	rev, _ := configstate.DraftRevision(ctx, s.DB)
	httpx.WriteData(w, http.StatusOK, map[string]any{"sources": sources, "draft_revision": rev}, nil)
}

func (s *Server) handleCreateBlocklistSource(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		URL     string `json:"url"`
		Enabled *bool  `json:"enabled"`
		Sort    *int   `json:"sort"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	canonical, err := s.sourceFetcher().ValidateURL(body.URL)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if body.Sort != nil && *body.Sort < 0 {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "urutan sumber tidak valid")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var existing int64
	err = m.tx.QueryRowContext(ctx, `SELECT id FROM blocklist_sources WHERE url=?`, canonical).Scan(&existing)
	if err == nil {
		httpx.WriteProblem(w, http.StatusConflict, "duplicate_entry", "URL sumber sudah ada: "+canonical)
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa sumber blocklist")
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	sort := 0
	if body.Sort != nil {
		sort = *body.Sort
	} else {
		if err := m.tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort),0)+1 FROM blocklist_sources`).Scan(&sort); err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menentukan urutan sumber")
			return
		}
	}
	en := 0
	if enabled {
		en = 1
	}
	res, err := m.tx.ExecContext(ctx, `INSERT INTO blocklist_sources(url,enabled,sort,last_status,last_checked_at) VALUES(?,?,?,'','')`, canonical, en, sort)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan sumber blocklist")
		return
	}
	id, _ := res.LastInsertId()
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	entry := configstate.BlocklistSource{ID: id, URL: canonical, Enabled: enabled, Sort: sort}
	s.audit(r, sess, "blocklist.source.create", "blocklist_source", strconv.FormatInt(id, 10), "tambah sumber blocklist "+canonical, "", "ok")
	httpx.WriteData(w, http.StatusCreated, map[string]any{"entry": entry, "draft_revision": newRev}, nil)
}

func (s *Server) handlePatchBlocklistSource(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id sumber tidak valid")
		return
	}
	var body struct {
		URL     *string `json:"url"`
		Enabled *bool   `json:"enabled"`
		Sort    *int    `json:"sort"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if body.URL == nil && body.Enabled == nil && body.Sort == nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "tidak ada perubahan")
		return
	}
	if body.Sort != nil && *body.Sort < 0 {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "urutan sumber tidak valid")
		return
	}
	var canonical string
	if body.URL != nil {
		canonical, err = s.sourceFetcher().ValidateURL(*body.URL)
		if err != nil {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
			return
		}
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var cur configstate.BlocklistSource
	err = m.tx.QueryRowContext(ctx, `SELECT url, enabled, sort, last_status, last_checked_at FROM blocklist_sources WHERE id=?`, id).Scan(&cur.URL, &cur.Enabled, &cur.Sort, &cur.LastStatus, &cur.LastCheckedAt)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "sumber blocklist tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat sumber blocklist")
		return
	}
	cur.ID = id
	if body.URL != nil {
		if canonical != cur.URL {
			var n int
			if err := m.tx.QueryRowContext(ctx, `SELECT count(*) FROM blocklist_sources WHERE url=? AND id<>?`, canonical, id).Scan(&n); err != nil {
				httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa sumber blocklist")
				return
			}
			if n > 0 {
				httpx.WriteProblem(w, http.StatusConflict, "duplicate_entry", "URL sumber sudah ada: "+canonical)
				return
			}
		}
		cur.URL = canonical
	}
	if body.Enabled != nil {
		cur.Enabled = *body.Enabled
	}
	if body.Sort != nil {
		cur.Sort = *body.Sort
	}
	en := 0
	if cur.Enabled {
		en = 1
	}
	if _, err := m.tx.ExecContext(ctx, `UPDATE blocklist_sources SET url=?, enabled=?, sort=? WHERE id=?`, cur.URL, en, cur.Sort, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui sumber blocklist")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "blocklist.source.update", "blocklist_source", strconv.FormatInt(id, 10), "ubah sumber blocklist "+cur.URL, "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"entry": cur, "draft_revision": newRev}, nil)
}

func (s *Server) handleDeleteBlocklistSource(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id sumber tidak valid")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var url string
	err = m.tx.QueryRowContext(ctx, `SELECT url FROM blocklist_sources WHERE id=?`, id).Scan(&url)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "sumber blocklist tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat sumber blocklist")
		return
	}
	if _, err := m.tx.ExecContext(ctx, `DELETE FROM blocklist_sources WHERE id=?`, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menghapus sumber blocklist")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "blocklist.source.delete", "blocklist_source", strconv.FormatInt(id, 10), "hapus sumber blocklist "+url, "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true, "draft_revision": newRev}, nil)
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}

func (s *Server) updateSourceTestStatus(r *http.Request, id int64, status, checkedAt string) error {
	res, err := s.DB.ExecContext(r.Context(), `UPDATE blocklist_sources SET last_status=?, last_checked_at=? WHERE id=?`, status, checkedAt, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Server) handleTestBlocklistSource(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id sumber tidak valid")
		return
	}
	ctx := r.Context()
	var src configstate.BlocklistSource
	err = s.DB.QueryRowContext(ctx, `SELECT id, url, enabled, sort, last_status, last_checked_at FROM blocklist_sources WHERE id=?`, id).
		Scan(&src.ID, &src.URL, &src.Enabled, &src.Sort, &src.LastStatus, &src.LastCheckedAt)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "sumber blocklist tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat sumber blocklist")
		return
	}
	now := s.now().UTC()
	checkedAt := now.Format(time.RFC3339Nano)
	fail := func(msg string) {
		lastStatus := "gagal: " + truncateRunes(msg, 300)
		if uerr := s.updateSourceTestStatus(r, id, lastStatus, checkedAt); uerr != nil {
			if errors.Is(uerr, sql.ErrNoRows) {
				httpx.WriteProblem(w, http.StatusNotFound, "not_found", "sumber blocklist tidak ditemukan")
				return
			}
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan status uji sumber")
			return
		}
		s.audit(r, sess, "blocklist.source.test", "blocklist_source", strconv.FormatInt(id, 10), "uji sumber gagal: "+truncateRunes(msg, 200), "", "error")
		httpx.WriteData(w, http.StatusOK, map[string]any{
			"source_id":   id,
			"ok":          false,
			"error":       msg,
			"last_status": lastStatus,
			"checked_at":  checkedAt,
		}, nil)
	}

	res, ferr := s.sourceFetcher().Fetch(ctx, src.URL, 0)
	if ferr != nil {
		fail(ferr.Error())
		return
	}
	domains, rejected, nerr := blocklist.NormalizeSource(res.Body)
	if nerr != nil {
		fail(nerr.Error())
		return
	}
	if uerr := s.updateSourceTestStatus(r, id, "ok", checkedAt); uerr != nil {
		if errors.Is(uerr, sql.ErrNoRows) {
			httpx.WriteProblem(w, http.StatusNotFound, "not_found", "sumber blocklist tidak ditemukan")
			return
		}
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan status uji sumber")
		return
	}
	preview := rejected
	if len(preview) > sourceTestRejectedPreview {
		preview = preview[:sourceTestRejectedPreview]
	}
	if preview == nil {
		preview = []blocklist.RejectedLine{}
	}
	s.audit(r, sess, "blocklist.source.test", "blocklist_source", strconv.FormatInt(id, 10),
		"uji sumber ok: "+strconv.Itoa(len(domains))+" domain", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"source_id":      id,
		"ok":             true,
		"http_status":    res.HTTPStatus,
		"final_url":      res.FinalURL,
		"bytes":          res.Bytes,
		"latency_ms":     res.LatencyMS,
		"domains":        len(domains),
		"rejected_total": len(rejected),
		"rejected":       preview,
		"last_status":    "ok",
		"checked_at":     checkedAt,
	}, nil)
}

type blocklistRun struct {
	ID          int64  `json:"id"`
	StartedAt   string `json:"started_at"`
	FinishedAt  string `json:"finished_at"`
	Status      string `json:"status"`
	SourceCount int    `json:"source_count"`
	DomainCount int    `json:"domain_count"`
	PrevCount   int    `json:"prev_count"`
	BuildMS     int64  `json:"build_ms"`
	Health      string `json:"health"`
	JobID       string `json:"job_id"`
}

func scanBlocklistRun(row interface{ Scan(dest ...any) error }) (blocklistRun, error) {
	var r blocklistRun
	err := row.Scan(&r.ID, &r.StartedAt, &r.FinishedAt, &r.Status, &r.SourceCount, &r.DomainCount, &r.PrevCount, &r.BuildMS, &r.Health, &r.JobID)
	return r, err
}

func (s *Server) handleListBlocklistRuns(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rows, err := s.DB.QueryContext(r.Context(), `SELECT id, started_at, finished_at, status, source_count, domain_count, prev_count, build_ms, health, job_id
		FROM blocklist_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat riwayat blocklist")
		return
	}
	defer rows.Close()
	runs := make([]blocklistRun, 0, 16)
	for rows.Next() {
		run, serr := scanBlocklistRun(rows)
		if serr != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat riwayat blocklist")
			return
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat riwayat blocklist")
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"runs": runs}, nil)
}

func (s *Server) handleGetBlocklistRun(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id run tidak valid")
		return
	}
	row := s.DB.QueryRowContext(r.Context(), `SELECT id, started_at, finished_at, status, source_count, domain_count, prev_count, build_ms, health, job_id
		FROM blocklist_runs WHERE id=?`, id)
	run, err := scanBlocklistRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "run blocklist tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat run blocklist")
		return
	}
	httpx.WriteData(w, http.StatusOK, run, nil)
}

func (s *Server) rootPath(abs string) string {
	if s.Paths.Root == "" {
		return abs
	}
	return filepath.Join(s.Paths.Root, abs)
}

func (s *Server) defaultBlocklistExecutor() blocklist.Executor {
	if s.BlocklistRunner != nil {
		return s.BlocklistRunner
	}
	return blocklist.RunnerFunc(func(ctx context.Context, opts blocklist.RunOptions, emit func(string)) (blocklist.RunSummary, error) {
		if opts.Fetcher == nil {
			opts.Fetcher = s.sourceFetcher()
		}
		if opts.Probe == nil && s.BlocklistProbe != nil {
			opts.Probe = s.BlocklistProbe
		}
		return blocklist.Run(ctx, opts, emit)
	})
}

func (s *Server) blocklistOptions(st protection.State, fetch bool) blocklist.RunOptions {
	target := s.rootPath("/etc/unbound/db/blacklist.db")
	return blocklist.RunOptions{
		Sources:         append([]blocklist.BlocklistSource(nil), st.Sources...),
		LocalBlacklist:  append([]blocklist.BlacklistEntry(nil), st.Blacklist...),
		SourceCachePath: s.rootPath("/var/lib/yasuradns/blocklist/source.norm"),
		StagingDir:      s.rootPath("/var/lib/yasuradns/staging/blocklist"),
		CDBTarget:       target,
		CDBPrev:         target + ".prev",
		MinDomains:      blocklist.DefaultMinDomains,
		MinBytes:        blocklist.DefaultMinBytes,
		AntiShrinkPct:   blocklist.DefaultAntiShrinkPct,
		Fetch:           fetch,
	}
}

func enabledSourceCount(sources []blocklist.BlocklistSource) int {
	n := 0
	for _, src := range sources {
		if src.Enabled {
			n++
		}
	}
	return n
}

func (s *Server) handleBlocklistUpdate(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Fetch *bool `json:"fetch"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	fetch := true
	if body.Fetch != nil {
		fetch = *body.Fetch
	}
	ctx := r.Context()
	if active, err := s.Jobs.Active(ctx, "blocklist.update"); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa job blocklist")
		return
	} else if active {
		httpx.WriteProblem(w, http.StatusConflict, "update_in_progress", "pembaruan blocklist lain sedang berjalan")
		return
	}
	if active, err := s.Jobs.ActiveApply(ctx); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa job apply")
		return
	} else if active {
		httpx.WriteProblem(w, http.StatusConflict, "apply_in_progress", "proses apply sedang berjalan")
		return
	}
	st, err := protection.LoadState(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat state proteksi")
		return
	}
	jobID, runID, err := s.startBlocklistJob(ctx, st, fetch, sess, clientIP(r))
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat job blocklist")
		return
	}
	httpx.WriteData(w, http.StatusAccepted, map[string]any{"job_id": jobID, "run_id": runID}, nil)
}

func (s *Server) startBlocklistJob(ctx context.Context, st protection.State, fetch bool, sess auth.Session, ip string) (string, int64, error) {
	params := map[string]any{
		"fetch":        fetch,
		"source_count": enabledSourceCount(st.Sources),
		"local_count":  len(st.Blacklist),
	}
	job, err := s.Jobs.Create(ctx, "blocklist.update", sess.UserID, params)
	if err != nil {
		return "", 0, err
	}
	startedAt := s.now().UTC().Format(time.RFC3339Nano)
	res, err := s.DB.ExecContext(ctx, `INSERT INTO blocklist_runs(started_at, status, source_count, job_id) VALUES(?,?,?,?)`,
		startedAt, "running", enabledSourceCount(st.Sources), job.ID)
	if err != nil {
		_ = s.Jobs.Finish(ctx, job.ID, "failed", nil, err.Error())
		return "", 0, err
	}
	runID, _ := res.LastInsertId()
	go s.runBlocklistJob(job.ID, runID, s.blocklistOptions(st, fetch), sess, ip)
	return job.ID, runID, nil
}

// rebuildLocalBlacklist puts manual entries changed by an apply into the CDB,
// from the stored source snapshot. The entries only take effect through it.
func (s *Server) rebuildLocalBlacklist(ctx context.Context, state, prev configstate.State, sess auth.Session, ip string, logf func(string, ...any)) {
	values := func(st configstate.State) []string {
		out := make([]string, 0, len(st.Blacklist))
		for _, e := range st.Blacklist {
			out = append(out, e.Value)
		}
		slices.Sort(out)
		return out
	}
	if slices.Equal(values(state), values(prev)) {
		return
	}
	if active, err := s.Jobs.Active(ctx, "blocklist.update"); err == nil && active {
		logf("blacklist manual berubah, tetapi Update Blacklist sedang berjalan; jalankan sekali lagi setelah selesai")
		return
	}
	st, err := protection.LoadState(ctx, s.DB)
	if err != nil {
		logf("blacklist manual gagal dimuat: %v; jalankan Update Blacklist", err)
		return
	}
	jobID, _, err := s.startBlocklistJob(ctx, st, false, sess, ip)
	if err != nil {
		logf("blacklist manual belum aktif: %v; jalankan Update Blacklist", err)
		return
	}
	logf("blacklist manual berubah: basis data blokir dibangun ulang (job %s)", jobID)
}

func errorProblemCode(err error) string {
	if err == nil {
		return ""
	}
	if code := blocklist.ErrorCode(err); code != "" {
		return code
	}
	if coder, ok := err.(interface{ ProblemCode() string }); ok {
		return coder.ProblemCode()
	}
	return "blocklist_update_failed"
}

func (s *Server) finishBlocklistRun(runID int64, status string, sum blocklist.RunSummary, errMsg string) error {
	finished := s.now().UTC().Format(time.RFC3339Nano)
	health := sum.Health
	if health == "" {
		if status == "succeeded" {
			health = "ok"
		} else {
			health = "failed"
		}
	}
	_, err := s.DB.ExecContext(context.Background(), `UPDATE blocklist_runs SET
		finished_at=?, status=?,
		source_count=CASE WHEN ?>0 THEN ? ELSE source_count END,
		domain_count=CASE WHEN ?>0 THEN ? ELSE domain_count END,
		prev_count=CASE WHEN ?>0 THEN ? ELSE prev_count END,
		build_ms=CASE WHEN ?>0 THEN ? ELSE build_ms END,
		health=?
		WHERE id=?`,
		finished, status,
		sum.SourceCount, sum.SourceCount,
		sum.DomainCount, sum.DomainCount,
		sum.PrevCount, sum.PrevCount,
		sum.BuildMS, sum.BuildMS,
		health, runID)
	return err
}

func (s *Server) recordBlocklistRunOutcome(jobID string, runID int64, opts blocklist.RunOptions, sess auth.Session, ip string, sum blocklist.RunSummary, runErr error) {
	now := s.now().UTC()
	detail, _ := json.Marshal(map[string]any{
		"summary":   sum,
		"error":     "",
		"code":      "",
		"job_id":    jobID,
		"run_id":    runID,
		"fetch":     opts.Fetch,
		"job":       "blocklist.update",
		"timestamp": now.Format(time.RFC3339Nano),
	})
	if runErr != nil {
		detail, _ = json.Marshal(map[string]any{
			"summary":   sum,
			"error":     runErr.Error(),
			"code":      errorProblemCode(runErr),
			"job_id":    jobID,
			"run_id":    runID,
			"fetch":     opts.Fetch,
			"job":       "blocklist.update",
			"timestamp": now.Format(time.RFC3339Nano),
		})
		_, _ = s.DB.ExecContext(context.Background(), `INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
			now.Format(time.RFC3339Nano), "blocklist_update_failed", "critical", "Pembaruan blocklist gagal", string(detail))
		_ = audit.Write(context.Background(), s.DB, audit.Entry{
			TS: now, ActorID: sess.UserID, IP: ip, Action: "blocklist.update",
			Entity: "blocklist_run", EntityID: strconv.FormatInt(runID, 10),
			Summary: "pembaruan blocklist gagal", After: string(detail), JobID: jobID, Result: "failed",
		})
		return
	}
	_, _ = s.DB.ExecContext(context.Background(), `INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
		now.Format(time.RFC3339Nano), "blocklist_update", "info", "Pembaruan blocklist selesai", string(detail))
	_ = audit.Write(context.Background(), s.DB, audit.Entry{
		TS: now, ActorID: sess.UserID, IP: ip, Action: "blocklist.update",
		Entity: "blocklist_run", EntityID: strconv.FormatInt(runID, 10),
		Summary: fmt.Sprintf("pembaruan blocklist selesai: %d domain", sum.DomainCount), After: string(detail), JobID: jobID, Result: "ok",
	})
}

func (s *Server) runBlocklistJob(jobID string, runID int64, opts blocklist.RunOptions, sess auth.Session, ip string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	logf := func(stream, format string, args ...any) {
		_ = s.Jobs.Log(context.Background(), jobID, stream, fmt.Sprintf(format, args...))
	}
	if err := s.Jobs.Start(ctx, jobID); err != nil {
		_ = s.Jobs.Finish(context.Background(), jobID, "failed", map[string]any{"error": err.Error(), "run_id": runID}, err.Error())
		_ = s.finishBlocklistRun(runID, "failed", blocklist.RunSummary{Health: "failed"}, err.Error())
		return
	}
	mode := "fetch"
	if !opts.Fetch {
		mode = "cache"
	}
	logf("stdout", "pembaruan blocklist dimulai (mode=%s)", mode)
	opts.JobID = jobID
	opts.ActorID = sess.UserID
	emit := func(line string) { logf("stdout", "%s", line) }
	summary, runErr := s.defaultBlocklistExecutor().Run(ctx, opts, emit)
	if runErr != nil {
		code := errorProblemCode(runErr)
		logf("stderr", "pembaruan blocklist gagal: %s", runErr.Error())
		_ = s.finishBlocklistRun(runID, "failed", summary, runErr.Error())
		result := map[string]any{
			"error":       runErr.Error(),
			"code":        code,
			"summary":     summary,
			"rolled_back": summary.RolledBack,
			"evidence":    summary.Evidence,
			"run_id":      runID,
		}
		_ = s.Jobs.Finish(context.Background(), jobID, "failed", result, runErr.Error())
		s.recordBlocklistRunOutcome(jobID, runID, opts, sess, ip, summary, runErr)
		return
	}
	if err := s.finishBlocklistRun(runID, "succeeded", summary, ""); err != nil {
		logf("stderr", "gagal menyimpan ringkasan run: %v", err)
		_ = s.Jobs.Finish(context.Background(), jobID, "failed", map[string]any{"error": err.Error(), "summary": summary, "run_id": runID}, err.Error())
		s.recordBlocklistRunOutcome(jobID, runID, opts, sess, ip, summary, err)
		return
	}
	if opts.Fetch {
		_, _ = s.DB.ExecContext(context.Background(), `UPDATE blocklist_sources SET last_status='ok', last_checked_at=? WHERE enabled=1`,
			s.now().UTC().Format(time.RFC3339Nano))
	}
	logf("stdout", "pembaruan blocklist selesai: %d domain (kesehatan=%s)", summary.DomainCount, summary.Health)
	result := map[string]any{
		"run_id":       runID,
		"summary":      summary,
		"source_count": summary.SourceCount,
		"domain_count": summary.DomainCount,
		"prev_count":   summary.PrevCount,
		"build_ms":     summary.BuildMS,
		"health":       summary.Health,
		"rejected":     summary.Rejected,
	}
	_ = s.Jobs.Finish(context.Background(), jobID, "succeeded", result, "")
	s.recordBlocklistRunOutcome(jobID, runID, opts, sess, ip, summary, nil)
}
