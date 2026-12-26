package api

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"dnsku/internal/auth"
	"dnsku/internal/blocklist"
	"dnsku/internal/configstate"
	"dnsku/internal/httpx"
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
