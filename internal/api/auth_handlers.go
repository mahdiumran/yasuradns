package api

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/httpx"
)

type userInfo struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	Role        string `json:"role"`
	TotpEnabled bool   `json:"totp_enabled"`
}

func (s *Server) userByID(r *http.Request, id int64) (userInfo, error) {
	var u userInfo
	var totp int
	err := s.DB.QueryRowContext(r.Context(), `SELECT id, username, role, totp_enabled FROM users WHERE id=?`, id).
		Scan(&u.ID, &u.Username, &u.Role, &totp)
	u.TotpEnabled = totp != 0
	return u, err
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sess auth.Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     "yasuradns_session",
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.Dev,
		SameSite: http.SameSiteStrictMode,
		Expires:  sess.ExpiresAt,
		MaxAge:   int(time.Until(sess.ExpiresAt).Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "yasuradns_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.Dev,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	ip := clientIP(r)
	locked, err := s.Guard.Locked(r.Context(), ip)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa batas login")
		return
	}
	if locked {
		httpx.WriteProblem(w, http.StatusTooManyRequests, "locked", "Terlalu banyak percobaan. Coba lagi dalam 15 menit.")
		return
	}
	username := strings.TrimSpace(body.Username)
	const invalidCreds = "Nama pengguna atau kata sandi salah"
	if username == "" || body.Password == "" {
		_ = s.Guard.RecordUsername(r.Context(), ip, username, false)
		httpx.WriteProblem(w, http.StatusUnauthorized, "invalid_credentials", invalidCreds)
		return
	}
	var id int64
	var hash, role string
	var disabled int
	err = s.DB.QueryRowContext(r.Context(), `SELECT id, password_hash, role, disabled FROM users WHERE username=?`, username).
		Scan(&id, &hash, &role, &disabled)
	if errors.Is(err, sql.ErrNoRows) || disabled != 0 {
		_, _ = auth.Hash(body.Password) // same cost as a real check, so timing does not reveal usernames
		_ = s.Guard.RecordUsername(r.Context(), ip, username, false)
		httpx.WriteProblem(w, http.StatusUnauthorized, "invalid_credentials", invalidCreds)
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat pengguna")
		return
	}
	ok, err := auth.Verify(hash, body.Password)
	if err != nil || !ok {
		_ = s.Guard.RecordUsername(r.Context(), ip, username, false)
		httpx.WriteProblem(w, http.StatusUnauthorized, "invalid_credentials", invalidCreds)
		return
	}
	if auth.NeedsRehash(hash) {
		if newHash, herr := auth.Hash(body.Password); herr == nil {
			// Rehash without bumping pw_version, otherwise the login upgrade
			// would invalidate the session we are about to create.
			_, _ = s.DB.ExecContext(r.Context(), `UPDATE users SET password_hash=?, updated_at=? WHERE id=?`,
				newHash, s.now().UTC().Format(time.RFC3339Nano), id)
		}
	}
	var totpOn int
	if err := s.DB.QueryRowContext(r.Context(), `SELECT totp_enabled FROM users WHERE id=?`, id).Scan(&totpOn); err != nil {
		// Fail closed: never issue a session when the 2FA flag is unknown.
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat pengguna")
		return
	}
	if totpOn != 0 {
		// No session until the second factor succeeds.
		s.startMFAChallenge(w, r, id)
		return
	}
	sess, err := s.Sessions.Create(r.Context(), id, ip, r.UserAgent())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat sesi")
		return
	}
	_ = s.Guard.RecordUsername(r.Context(), ip, username, true)
	s.setSessionCookie(w, sess)
	u := userInfo{ID: id, Username: username, Role: role, TotpEnabled: false}
	var totp int
	_ = s.DB.QueryRowContext(r.Context(), `SELECT totp_enabled FROM users WHERE id=?`, id).Scan(&totp)
	u.TotpEnabled = totp != 0
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"user":       u,
		"csrf_token": auth.CSRFToken(sess.Token, s.CSRFSecret),
	}, nil)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	u, err := s.userByID(r, sess.UserID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnauthorized, "unauthorized", "sesi tidak valid")
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"user":       u,
		"csrf_token": auth.CSRFToken(sess.Token, s.CSRFSecret),
	}, nil)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	if err := s.Sessions.Revoke(r.Context(), sess.Token); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal keluar")
		return
	}
	s.clearSessionCookie(w)
	s.audit(r, sess, "auth.logout", "user", strconv.FormatInt(sess.UserID, 10), "keluar", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]bool{"ok": true}, nil)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if len(body.NewPassword) < 12 || len(body.NewPassword) > 1024 {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "kata sandi baru 12–1024 karakter")
		return
	}
	// A stolen session must not get unlimited guesses at the current password.
	ip := clientIP(r)
	if locked, err := s.Guard.Locked(r.Context(), ip); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa batas percobaan")
		return
	} else if locked {
		httpx.WriteProblem(w, http.StatusTooManyRequests, "rate_limited", "terlalu banyak percobaan; coba lagi nanti")
		return
	}
	var hash string
	if err := s.DB.QueryRowContext(r.Context(), `SELECT password_hash FROM users WHERE id=?`, sess.UserID).Scan(&hash); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat pengguna")
		return
	}
	ok, _ := auth.Verify(hash, body.CurrentPassword)
	if !ok {
		_ = s.Guard.RecordUsername(r.Context(), ip, sess.Username, false)
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_current_password", "kata sandi saat ini salah")
		return
	}
	newHash, err := auth.Hash(body.NewPassword)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal mengubah kata sandi")
		return
	}
	now := s.now().UTC().Format(time.RFC3339Nano)
	if _, err := s.DB.ExecContext(r.Context(), `UPDATE users SET password_hash=?, pw_version=pw_version+1, updated_at=? WHERE id=?`, newHash, now, sess.UserID); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal mengubah kata sandi")
		return
	}
	if err := s.Sessions.RevokeOther(r.Context(), sess.UserID, sess.ID); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal mencabut sesi lain")
		return
	}
	s.audit(r, sess, "account.password", "user", strconv.FormatInt(sess.UserID, 10), "ubah kata sandi", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]bool{"ok": true}, nil)
}

type sessionRow struct {
	ID         int64     `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	Current    bool      `json:"current"`
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	rows, err := s.DB.QueryContext(r.Context(), `SELECT id, created_at, last_seen_at, expires_at, ip, user_agent FROM sessions WHERE user_id=? ORDER BY id DESC`, sess.UserID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat sesi")
		return
	}
	defer rows.Close()
	out := []sessionRow{}
	for rows.Next() {
		var x sessionRow
		var c, l, e string
		if err := rows.Scan(&x.ID, &c, &l, &e, &x.IP, &x.UserAgent); err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat sesi")
			return
		}
		x.CreatedAt, _ = time.Parse(time.RFC3339Nano, c)
		x.LastSeenAt, _ = time.Parse(time.RFC3339Nano, l)
		x.ExpiresAt, _ = time.Parse(time.RFC3339Nano, e)
		x.Current = x.ID == sess.ID
		out = append(out, x)
	}
	httpx.WriteData(w, http.StatusOK, out, nil)
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id sesi tidak valid")
		return
	}
	res, err := s.DB.ExecContext(r.Context(), `DELETE FROM sessions WHERE id=? AND user_id=?`, id, sess.UserID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menghapus sesi")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "sesi tidak ditemukan")
		return
	}
	if id == sess.ID {
		s.clearSessionCookie(w)
	}
	s.audit(r, sess, "account.session.delete", "session", strconv.FormatInt(id, 10), "hapus sesi", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]bool{"ok": true}, nil)
}
