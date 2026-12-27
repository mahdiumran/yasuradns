package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/httpx"
	"yasuradns/internal/protection"
)

type draftMutation struct {
	tx      *sql.Tx
	current int64
	now     string
	rev     string
}

func (s *Server) beginDraftMutation(w http.ResponseWriter, r *http.Request) (*draftMutation, bool) {
	revHeader := strings.TrimSpace(r.Header.Get("X-Draft-Revision"))
	if revHeader == "" {
		httpx.WriteProblem(w, http.StatusBadRequest, "missing_draft_revision", "header X-Draft-Revision wajib diisi")
		return nil, false
	}
	expected, err := strconv.ParseInt(revHeader, 10, 64)
	if err != nil || expected < 0 {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "X-Draft-Revision tidak valid")
		return nil, false
	}
	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memulai transaksi")
		return nil, false
	}
	var revStr string
	err = tx.QueryRowContext(ctx, `SELECT v FROM settings WHERE k='draft_revision'`).Scan(&revStr)
	if errors.Is(err, sql.ErrNoRows) {
		revStr = "0"
	} else if err != nil {
		tx.Rollback()
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membaca revisi draft")
		return nil, false
	}
	current, err := strconv.ParseInt(revStr, 10, 64)
	if err != nil {
		tx.Rollback()
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "revisi draft rusak")
		return nil, false
	}
	if current != expected {
		tx.Rollback()
		httpx.WriteProblemExtra(w, http.StatusConflict, "stale_draft", "data berubah, muat ulang", map[string]any{"draft_revision": current})
		return nil, false
	}
	return &draftMutation{tx: tx, current: current, now: s.now().UTC().Format(time.RFC3339Nano), rev: revStr}, true
}

func (s *Server) finishDraftMutation(w http.ResponseWriter, r *http.Request, m *draftMutation) (int64, bool) {
	newRev := m.current + 1
	if _, err := m.tx.ExecContext(r.Context(), `INSERT INTO settings(k,v) VALUES('draft_revision',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, strconv.FormatInt(newRev, 10)); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui revisi draft")
		return 0, false
	}
	if err := m.tx.Commit(); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan perubahan")
		return 0, false
	}
	return newRev, true
}

type whitelistView struct {
	configstate.WhitelistEntry
	Conflict  bool     `json:"conflict"`
	Conflicts []string `json:"conflicts,omitempty"`
}

type blacklistView struct {
	configstate.BlacklistEntry
	Conflict  bool     `json:"conflict"`
	Conflicts []string `json:"conflicts,omitempty"`
}

func (s *Server) whitelistViews(st configstate.State) []whitelistView {
	out := make([]whitelistView, 0, len(st.Whitelist))
	for _, e := range st.Whitelist {
		v := whitelistView{WhitelistEntry: e}
		for _, b := range st.Blacklist {
			h := protection.HostForEntry(b)
			if h == "" {
				continue
			}
			if protection.DomainMatches(h, e.Domain) || protection.DomainMatches(e.Domain, h) {
				v.Conflict = true
				v.Conflicts = append(v.Conflicts, b.Value)
			}
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) blacklistViews(st configstate.State) []blacklistView {
	out := make([]blacklistView, 0, len(st.Blacklist))
	for _, e := range st.Blacklist {
		v := blacklistView{BlacklistEntry: e}
		h := protection.HostForEntry(e)
		if h != "" {
			for _, w := range st.Whitelist {
				if protection.DomainMatches(h, w.Domain) || protection.DomainMatches(w.Domain, h) {
					v.Conflict = true
					v.Conflicts = append(v.Conflicts, w.Domain)
				}
			}
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) handleGetWhitelist(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	st, err := configstate.Load(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat whitelist")
		return
	}
	rev, _ := configstate.DraftRevision(ctx, s.DB)
	httpx.WriteData(w, http.StatusOK, map[string]any{"entries": s.whitelistViews(st), "draft_revision": rev}, nil)
}

func (s *Server) handleGetBlacklist(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	st, err := configstate.Load(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat blacklist")
		return
	}
	rev, _ := configstate.DraftRevision(ctx, s.DB)
	httpx.WriteData(w, http.StatusOK, map[string]any{"entries": s.blacklistViews(st), "draft_revision": rev}, nil)
}

func (s *Server) handleCreateWhitelist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Domain string `json:"domain"`
		Note   string `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	domain, err := protection.NormalizeDomain(body.Domain)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var existing int64
	err = m.tx.QueryRowContext(ctx, `SELECT id FROM whitelist_entries WHERE domain=?`, domain).Scan(&existing)
	if err == nil {
		httpx.WriteProblem(w, http.StatusConflict, "duplicate_entry", "domain sudah ada di whitelist: "+domain)
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa whitelist")
		return
	}
	res, err := m.tx.ExecContext(ctx, `INSERT INTO whitelist_entries(domain,note,created_at,updated_at) VALUES(?,?,?,?)`, domain, strings.TrimSpace(body.Note), m.now, m.now)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan whitelist")
		return
	}
	id, _ := res.LastInsertId()
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	entry := configstate.WhitelistEntry{ID: id, Domain: domain, Note: strings.TrimSpace(body.Note), CreatedAt: m.now, UpdatedAt: m.now}
	s.audit(r, sess, "whitelist.create", "whitelist", strconv.FormatInt(id, 10), "tambah whitelist "+domain, "", "ok")
	httpx.WriteData(w, http.StatusCreated, map[string]any{"entry": entry, "draft_revision": newRev}, nil)
}

func (s *Server) handlePatchWhitelist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id whitelist tidak valid")
		return
	}
	var body struct {
		Domain *string `json:"domain"`
		Note   *string `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if body.Domain == nil && body.Note == nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "tidak ada perubahan")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var cur configstate.WhitelistEntry
	err = m.tx.QueryRowContext(ctx, `SELECT domain, note, created_at FROM whitelist_entries WHERE id=?`, id).Scan(&cur.Domain, &cur.Note, &cur.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "entri whitelist tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat whitelist")
		return
	}
	domain := cur.Domain
	if body.Domain != nil {
		domain, err = protection.NormalizeDomain(*body.Domain)
		if err != nil {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
			return
		}
		if domain != cur.Domain {
			var n int
			if err := m.tx.QueryRowContext(ctx, `SELECT count(*) FROM whitelist_entries WHERE domain=? AND id<>?`, domain, id).Scan(&n); err != nil {
				httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa whitelist")
				return
			}
			if n > 0 {
				httpx.WriteProblem(w, http.StatusConflict, "duplicate_entry", "domain sudah ada di whitelist: "+domain)
				return
			}
		}
	}
	note := cur.Note
	if body.Note != nil {
		note = strings.TrimSpace(*body.Note)
	}
	if _, err := m.tx.ExecContext(ctx, `UPDATE whitelist_entries SET domain=?, note=?, updated_at=? WHERE id=?`, domain, note, m.now, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui whitelist")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	entry := configstate.WhitelistEntry{ID: id, Domain: domain, Note: note, CreatedAt: cur.CreatedAt, UpdatedAt: m.now}
	s.audit(r, sess, "whitelist.update", "whitelist", strconv.FormatInt(id, 10), "ubah whitelist "+domain, "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"entry": entry, "draft_revision": newRev}, nil)
}

func (s *Server) handleDeleteWhitelist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id whitelist tidak valid")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	res, err := m.tx.ExecContext(r.Context(), `DELETE FROM whitelist_entries WHERE id=?`, id)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menghapus whitelist")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "entri whitelist tidak ditemukan")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "whitelist.delete", "whitelist", strconv.FormatInt(id, 10), "hapus whitelist", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true, "draft_revision": newRev}, nil)
}

type bulkLine struct {
	Line  int    `json:"line"`
	Value string `json:"value"`
}

type bulkInvalid struct {
	Line  int    `json:"line"`
	Value string `json:"value"`
	Error string `json:"error"`
}

type bulkBody struct {
	Text    string   `json:"text"`
	Lines   []string `json:"lines"`
	Entries []string `json:"entries"`
}

type bulkItem struct {
	Line  int
	Value string
}

func bulkLines(body bulkBody) []bulkItem {
	var out []bulkItem
	appendText := func(text string, lineBase int) {
		text = strings.ReplaceAll(text, "\r\n", "\n")
		text = strings.ReplaceAll(text, "\r", "\n")
		for i, ln := range strings.Split(text, "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			lineNo := lineBase + i
			if lineBase == 0 {
				lineNo = i + 1
			}
			out = append(out, bulkItem{Line: lineNo, Value: ln})
		}
	}
	if strings.TrimSpace(body.Text) != "" {
		appendText(body.Text, 0)
	}
	nextLine := len(out) + 1
	for _, raw := range body.Lines {
		appendText(raw, nextLine)
		nextLine += strings.Count(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") + 1
	}
	nextLine = len(out) + 1
	for _, raw := range body.Entries {
		appendText(raw, nextLine)
		nextLine += strings.Count(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") + 1
	}
	return out
}

func (s *Server) handleBulkWhitelist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body bulkBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	lines := bulkLines(body)
	if len(lines) == 0 {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "tidak ada entri untuk diproses")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	existing := map[string]bool{}
	rows, err := m.tx.QueryContext(ctx, `SELECT domain FROM whitelist_entries`)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat whitelist")
		return
	}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat whitelist")
			return
		}
		existing[d] = true
	}
	rows.Close()

	invalid := []bulkInvalid{}
	duplicates := []bulkLine{}
	added := []configstate.WhitelistEntry{}
	normalized := map[string]bool{}
	for _, item := range lines {
		lineNo, raw := item.Line, item.Value
		d, nerr := protection.NormalizeDomain(raw)
		if nerr != nil {
			invalid = append(invalid, bulkInvalid{Line: lineNo, Value: raw, Error: nerr.Error()})
			continue
		}
		if existing[d] || normalized[d] {
			duplicates = append(duplicates, bulkLine{Line: lineNo, Value: d})
			continue
		}
		normalized[d] = true
		res, ierr := m.tx.ExecContext(ctx, `INSERT INTO whitelist_entries(domain,note,created_at,updated_at) VALUES(?,?,?,?)`, d, "", m.now, m.now)
		if ierr != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan whitelist")
			return
		}
		id, _ := res.LastInsertId()
		added = append(added, configstate.WhitelistEntry{ID: id, Domain: d, CreatedAt: m.now, UpdatedAt: m.now})
	}
	if len(invalid) > 0 {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "entri whitelist tidak valid", map[string]any{"invalid": invalid})
		return
	}
	if len(added) == 0 {
		_ = m.tx.Rollback()
		httpx.WriteData(w, http.StatusOK, map[string]any{"added": added, "duplicates": duplicates, "invalid": invalid, "draft_revision": m.current}, nil)
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "whitelist.bulk", "whitelist", strconv.FormatInt(newRev, 10), fmt.Sprintf("tambah %d entri whitelist", len(added)), "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"added": added, "duplicates": duplicates, "invalid": invalid, "draft_revision": newRev}, nil)
}

func normalizeBlacklist(value string) (string, string, error) {
	kind, norm, _, err := protection.NormalizeURLOrDomain(value)
	if err != nil {
		return "", "", err
	}
	if kind != "domain" && kind != "url" {
		return "", "", errors.New("jenis entri blacklist tidak valid")
	}
	return kind, norm, nil
}

func (s *Server) handleCreateBlacklist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
		Note  string `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	kind, value, err := normalizeBlacklist(body.Value)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if body.Kind != "" && body.Kind != kind {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "jenis entri tidak sesuai dengan nilainya")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var existing int64
	err = m.tx.QueryRowContext(ctx, `SELECT id FROM blacklist_local WHERE value=?`, value).Scan(&existing)
	if err == nil {
		httpx.WriteProblem(w, http.StatusConflict, "duplicate_entry", "entri sudah ada di blacklist:"+value)
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa blacklist")
		return
	}
	res, err := m.tx.ExecContext(ctx, `INSERT INTO blacklist_local(kind,value,note,created_at) VALUES(?,?,?,?)`, kind, value, strings.TrimSpace(body.Note), m.now)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan blacklist")
		return
	}
	id, _ := res.LastInsertId()
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	entry := configstate.BlacklistEntry{ID: id, Kind: kind, Value: value, Note: strings.TrimSpace(body.Note), CreatedAt: m.now}
	s.audit(r, sess, "blacklist.create", "blacklist", strconv.FormatInt(id, 10), "tambah blacklist "+value, "", "ok")
	httpx.WriteData(w, http.StatusCreated, map[string]any{"entry": entry, "draft_revision": newRev}, nil)
}

func (s *Server) handlePatchBlacklist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id blacklist tidak valid")
		return
	}
	var body struct {
		Kind  *string `json:"kind"`
		Value *string `json:"value"`
		Note  *string `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if body.Kind == nil && body.Value == nil && body.Note == nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "tidak ada perubahan")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var cur configstate.BlacklistEntry
	err = m.tx.QueryRowContext(ctx, `SELECT kind, value, note, created_at FROM blacklist_local WHERE id=?`, id).Scan(&cur.Kind, &cur.Value, &cur.Note, &cur.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "entri blacklist tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat blacklist")
		return
	}
	rawValue := cur.Value
	if body.Value != nil {
		rawValue = *body.Value
	}
	kind, value, err := normalizeBlacklist(rawValue)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if body.Kind != nil && *body.Kind != kind {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "jenis entri tidak sesuai dengan nilainya")
		return
	}
	if value != cur.Value {
		var n int
		if err := m.tx.QueryRowContext(ctx, `SELECT count(*) FROM blacklist_local WHERE value=? AND id<>?`, value, id).Scan(&n); err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa blacklist")
			return
		}
		if n > 0 {
			httpx.WriteProblem(w, http.StatusConflict, "duplicate_entry", "entri sudah ada di blacklist: "+value)
			return
		}
	}
	note := cur.Note
	if body.Note != nil {
		note = strings.TrimSpace(*body.Note)
	}
	if _, err := m.tx.ExecContext(ctx, `UPDATE blacklist_local SET kind=?, value=?, note=? WHERE id=?`, kind, value, note, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui blacklist")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	entry := configstate.BlacklistEntry{ID: id, Kind: kind, Value: value, Note: note, CreatedAt: cur.CreatedAt}
	s.audit(r, sess, "blacklist.update", "blacklist", strconv.FormatInt(id, 10), "ubah blacklist "+value, "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"entry": entry, "draft_revision": newRev}, nil)
}

func (s *Server) handleDeleteBlacklist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id blacklist tidak valid")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	res, err := m.tx.ExecContext(r.Context(), `DELETE FROM blacklist_local WHERE id=?`, id)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menghapus blacklist")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "entri blacklist tidak ditemukan")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "blacklist.delete", "blacklist", strconv.FormatInt(id, 10), "hapus blacklist", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true, "draft_revision": newRev}, nil)
}

func (s *Server) handleBulkBlacklist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body bulkBody
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	lines := bulkLines(body)
	if len(lines) == 0 {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "tidak ada entri untuk diproses")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	existing := map[string]bool{}
	rows, err := m.tx.QueryContext(ctx, `SELECT value FROM blacklist_local`)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat blacklist")
		return
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat blacklist")
			return
		}
		existing[v] = true
	}
	rows.Close()

	invalid := []bulkInvalid{}
	duplicates := []bulkLine{}
	added := []configstate.BlacklistEntry{}
	normalized := map[string]bool{}
	for _, item := range lines {
		lineNo, raw := item.Line, item.Value
		kind, value, nerr := normalizeBlacklist(raw)
		if nerr != nil {
			invalid = append(invalid, bulkInvalid{Line: lineNo, Value: raw, Error: nerr.Error()})
			continue
		}
		if existing[value] || normalized[value] {
			duplicates = append(duplicates, bulkLine{Line: lineNo, Value: value})
			continue
		}
		normalized[value] = true
		res, ierr := m.tx.ExecContext(ctx, `INSERT INTO blacklist_local(kind,value,note,created_at) VALUES(?,?,?,?)`, kind, value, "", m.now)
		if ierr != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan blacklist")
			return
		}
		id, _ := res.LastInsertId()
		added = append(added, configstate.BlacklistEntry{ID: id, Kind: kind, Value: value, CreatedAt: m.now})
	}
	if len(invalid) > 0 {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "entri blacklist tidak valid", map[string]any{"invalid": invalid})
		return
	}
	if len(added) == 0 {
		_ = m.tx.Rollback()
		httpx.WriteData(w, http.StatusOK, map[string]any{"added": added, "duplicates": duplicates, "invalid": invalid, "draft_revision": m.current}, nil)
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "blacklist.bulk", "blacklist", strconv.FormatInt(newRev, 10), fmt.Sprintf("tambah %d entri blacklist", len(added)), "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"added": added, "duplicates": duplicates, "invalid": invalid, "draft_revision": newRev}, nil)
}
