package api

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/httpx"
)

const (
	mfaChallengeTTL   = 5 * time.Minute
	recoveryCodeCount = 10
	pendingTOTPReuse  = 15 * time.Minute
)

var totpCodeRE = regexp.MustCompile(`^\s*\d{3}\s*\d{3}\s*$`)

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// startMFAChallenge issues a short-lived single-use token after a correct password; no session is created.
func (s *Server) startMFAChallenge(w http.ResponseWriter, r *http.Request, userID int64) {
	tok, err := auth.RandomToken(32)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat tantangan")
		return
	}
	now := s.now()
	_, _ = s.DB.ExecContext(r.Context(), `DELETE FROM mfa_challenges WHERE expires_at<=?`, ts(now))
	if _, err := s.DB.ExecContext(r.Context(), `INSERT INTO mfa_challenges(token_hash,user_id,expires_at) VALUES(?,?,?)`,
		auth.HashToken(tok), userID, ts(now.Add(mfaChallengeTTL))); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat tantangan")
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"mfa_required": true, "mfa_token": tok}, nil)
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MFAToken string `json:"mfa_token"`
		Code     string `json:"code"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil || body.MFAToken == "" || body.Code == "" {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	ctx, ip := r.Context(), clientIP(r)
	if locked, err := s.Guard.Locked(ctx, ip); err != nil || locked {
		httpx.WriteProblem(w, http.StatusTooManyRequests, "locked", "Terlalu banyak percobaan. Coba lagi dalam 15 menit.")
		return
	}
	fail := func(username string) {
		_ = s.Guard.RecordUsername(ctx, ip, username, false)
		httpx.WriteProblem(w, http.StatusUnauthorized, "invalid_code", "Kode verifikasi tidak valid atau tantangan kedaluwarsa")
	}
	var chID, uid int64
	var exp string
	err := s.DB.QueryRowContext(ctx, `SELECT id,user_id,expires_at FROM mfa_challenges WHERE token_hash=?`, auth.HashToken(body.MFAToken)).Scan(&chID, &uid, &exp)
	if err != nil {
		fail("")
		return
	}
	if e, perr := time.Parse(time.RFC3339Nano, exp); perr != nil || !s.now().Before(e) {
		_, _ = s.DB.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE id=?`, chID)
		fail("")
		return
	}
	var username, role, enc string
	var disabled, enabled int
	var lastStep int64
	if err := s.DB.QueryRowContext(ctx, `SELECT username,role,disabled,totp_enabled,totp_secret_enc,totp_last_step FROM users WHERE id=?`, uid).
		Scan(&username, &role, &disabled, &enabled, &enc, &lastStep); err != nil || disabled != 0 || enabled == 0 {
		_, _ = s.DB.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE id=?`, chID)
		fail("")
		return
	}
	ok := false
	if totpCodeRE.MatchString(body.Code) {
		if secret, oerr := auth.Open(s.SecretKey, enc); oerr == nil {
			if step, good := auth.VerifyTOTP(secret, body.Code, s.now(), lastStep); good {
				// Conditional update makes the replay check atomic across concurrent requests.
				res, _ := s.DB.ExecContext(ctx, `UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?`, step, uid, step)
				n, _ := res.RowsAffected()
				ok = n == 1
			}
		}
	} else {
		ok = s.consumeRecoveryCode(r, uid, body.Code)
	}
	if !ok {
		fail(username)
		return
	}
	// Single use: only the request that deletes the challenge row gets a session.
	if res, err := s.DB.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE id=?`, chID); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat sesi")
		return
	} else if n, _ := res.RowsAffected(); n != 1 {
		fail(username)
		return
	}
	sess, err := s.Sessions.Create(ctx, uid, ip, r.UserAgent())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat sesi")
		return
	}
	_ = s.Guard.RecordUsername(ctx, ip, username, true)
	s.setSessionCookie(w, sess)
	s.audit(r, sess, "auth.login.2fa", "user", strconv.FormatInt(uid, 10), "masuk dengan 2FA", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"user":       userInfo{ID: uid, Username: username, Role: role, TotpEnabled: true},
		"csrf_token": auth.CSRFToken(sess.Token, s.CSRFSecret),
	}, nil)
}

// consumeRecoveryCode marks a matching unused code as used; the conditional UPDATE guards against races.
func (s *Server) consumeRecoveryCode(r *http.Request, uid int64, code string) bool {
	rows, err := s.DB.QueryContext(r.Context(), `SELECT id, code_hash FROM recovery_codes WHERE user_id=? AND used_at IS NULL`, uid)
	if err != nil {
		return false
	}
	var matched int64
	for rows.Next() {
		var id int64
		var h string
		if rows.Scan(&id, &h) == nil && auth.VerifyRecoveryCode(h, code, nil) {
			matched = id
		}
	}
	rows.Close()
	if matched == 0 {
		return false
	}
	res, err := s.DB.ExecContext(r.Context(), `UPDATE recovery_codes SET used_at=? WHERE id=? AND used_at IS NULL`, ts(s.now()), matched)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

func (s *Server) checkPassword(w http.ResponseWriter, r *http.Request, uid int64, password string) bool {
	var hash string
	if err := s.DB.QueryRowContext(r.Context(), `SELECT password_hash FROM users WHERE id=?`, uid).Scan(&hash); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat pengguna")
		return false
	}
	if ok, _ := auth.Verify(hash, password); !ok {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_current_password", "kata sandi saat ini salah")
		return false
	}
	return true
}

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var enabled int
	var pending, updated string
	if err := s.DB.QueryRowContext(r.Context(), `SELECT totp_enabled,totp_secret_enc,updated_at FROM users WHERE id=?`, sess.UserID).Scan(&enabled, &pending, &updated); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat pengguna")
		return
	}
	if enabled != 0 {
		httpx.WriteProblem(w, http.StatusConflict, "already_enabled", "2FA sudah aktif; nonaktifkan terlebih dahulu")
		return
	}
	// Reopening the setup keeps the secret, so an app that already scanned it stays valid.
	if t, terr := time.Parse(time.RFC3339Nano, updated); pending != "" && terr == nil && s.now().Sub(t) < pendingTOTPReuse {
		if secret, oerr := auth.Open(s.SecretKey, pending); oerr == nil {
			if uri, qr, rerr := auth.RenderSecret("YasuraDNS", sess.Username, secret); rerr == nil {
				write2FASetup(w, secret, uri, qr)
				return
			}
		}
	}
	secret, uri, qr, err := auth.GenerateSecret("YasuraDNS", sess.Username)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat rahasia")
		return
	}
	enc, err := auth.Seal(s.SecretKey, secret)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan rahasia")
		return
	}
	// Pending secret stays disabled until /verify succeeds.
	if _, err := s.DB.ExecContext(r.Context(), `UPDATE users SET totp_secret_enc=?, totp_last_step=0, updated_at=? WHERE id=?`, enc, ts(s.now()), sess.UserID); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan rahasia")
		return
	}
	write2FASetup(w, secret, uri, qr)
}

func write2FASetup(w http.ResponseWriter, secret, uri string, qr []byte) {
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"secret": secret, "otpauth_uri": uri, "qr_png_base64": base64.StdEncoding.EncodeToString(qr),
	}, nil)
}

// storeRecoveryCodes replaces the user's codes and returns the plaintext set (shown once).
func (s *Server) storeRecoveryCodes(r *http.Request, uid int64) ([]string, error) {
	plain, hashes := auth.GenerateRecoveryCodes(recoveryCodeCount)
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id=?`, uid); err != nil {
		return nil, err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(`INSERT INTO recovery_codes(user_id,code_hash,created_at) VALUES(?,?,?)`, uid, h, ts(s.now())); err != nil {
			return nil, err
		}
	}
	return plain, tx.Commit()
}

func (s *Server) handle2FAVerify(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Code string `json:"code"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	var enc string
	var enabled int
	if err := s.DB.QueryRowContext(r.Context(), `SELECT totp_enabled,totp_secret_enc FROM users WHERE id=?`, sess.UserID).Scan(&enabled, &enc); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat pengguna")
		return
	}
	if enabled != 0 || enc == "" {
		httpx.WriteProblem(w, http.StatusConflict, "no_pending_setup", "tidak ada pengaturan 2FA yang menunggu verifikasi")
		return
	}
	secret, err := auth.Open(s.SecretKey, enc)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membaca rahasia")
		return
	}
	step, ok := auth.VerifyTOTP(secret, body.Code, s.now(), 0)
	if !ok {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_code", "kode tidak valid atau sudah kedaluwarsa; pakai entri YasuraDNS terbaru dan pastikan jam ponsel otomatis")
		return
	}
	// Enable only if still pending (race-safe); the verified step is burned immediately.
	res, err := s.DB.ExecContext(r.Context(), `UPDATE users SET totp_enabled=1, totp_last_step=?, updated_at=? WHERE id=? AND totp_enabled=0`, step, ts(s.now()), sess.UserID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal mengaktifkan 2FA")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		httpx.WriteProblem(w, http.StatusConflict, "no_pending_setup", "tidak ada pengaturan 2FA yang menunggu verifikasi")
		return
	}
	codes, err := s.storeRecoveryCodes(r, sess.UserID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat kode pemulihan")
		return
	}
	s.audit(r, sess, "account.2fa.enable", "user", strconv.FormatInt(sess.UserID, 10), "aktifkan 2FA", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"recovery_codes": codes}, nil)
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Password string `json:"password"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if !s.checkPassword(w, r, sess.UserID, body.Password) {
		return
	}
	if _, err := s.DB.ExecContext(r.Context(), `UPDATE users SET totp_enabled=0, totp_secret_enc='', totp_last_step=0, updated_at=? WHERE id=?`, ts(s.now()), sess.UserID); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menonaktifkan 2FA")
		return
	}
	_, _ = s.DB.ExecContext(r.Context(), `DELETE FROM recovery_codes WHERE user_id=?`, sess.UserID)
	_, _ = s.DB.ExecContext(r.Context(), `DELETE FROM mfa_challenges WHERE user_id=?`, sess.UserID)
	s.audit(r, sess, "account.2fa.disable", "user", strconv.FormatInt(sess.UserID, 10), "nonaktifkan 2FA", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]bool{"ok": true}, nil)
}

func (s *Server) handleRecoveryCodes(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Password string `json:"password"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	var enabled int
	if err := s.DB.QueryRowContext(r.Context(), `SELECT totp_enabled FROM users WHERE id=?`, sess.UserID).Scan(&enabled); err != nil && err != sql.ErrNoRows {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat pengguna")
		return
	}
	if enabled == 0 {
		httpx.WriteProblem(w, http.StatusConflict, "not_enabled", "2FA belum aktif")
		return
	}
	if !s.checkPassword(w, r, sess.UserID, body.Password) {
		return
	}
	codes, err := s.storeRecoveryCodes(r, sess.UserID)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat kode pemulihan")
		return
	}
	s.audit(r, sess, "account.2fa.recovery-codes", "user", strconv.FormatInt(sess.UserID, 10), "buat ulang kode pemulihan", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"recovery_codes": codes}, nil)
}
