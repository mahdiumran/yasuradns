package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/httpx"
)

type userDTO struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	Role        string `json:"role"`
	TOTPEnabled bool   `json:"totp_enabled"`
	Disabled    bool   `json:"disabled"`
	Sessions    int    `json:"sessions_count"`
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	rows, e := s.DB.QueryContext(r.Context(), `SELECT u.id,u.username,u.role,u.totp_enabled,u.disabled,(SELECT count(*) FROM sessions x WHERE x.user_id=u.id) FROM users u ORDER BY u.username`)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca pengguna")
		return
	}
	defer rows.Close()
	out := []userDTO{}
	for rows.Next() {
		var u userDTO
		var t, d int
		if e = rows.Scan(&u.ID, &u.Username, &u.Role, &t, &d, &u.Sessions); e != nil {
			httpx.WriteProblem(w, 500, "internal", "gagal membaca pengguna")
			return
		}
		u.TOTPEnabled = t != 0
		u.Disabled = d != 0
		out = append(out, u)
	}
	if e = rows.Err(); e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca pengguna")
		return
	}
	httpx.WriteData(w, 200, out, nil)
}
func (s *Server) createUser(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if decodeOptionalJSON(r, &in) != nil || !validUser(in.Username, in.Password, in.Role) {
		httpx.WriteProblem(w, 400, "invalid_input", "data pengguna tidak valid")
		return
	}
	h, e := auth.Hash(in.Password)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membuat pengguna")
		return
	}
	now := s.now().UTC().Format(time.RFC3339Nano)
	res, e := s.DB.ExecContext(r.Context(), `INSERT INTO users(username,password_hash,role,pw_version,created_at,updated_at) VALUES(?,?,?,1,?,?)`, in.Username, h, in.Role, now, now)
	if e != nil {
		httpx.WriteProblem(w, 409, "conflict", "nama pengguna sudah digunakan")
		return
	}
	id, _ := res.LastInsertId()
	s.audit(r, sess, "user.create", "user", fmt.Sprint(id), "Pengguna dibuat", "", "success")
	httpx.WriteData(w, 201, map[string]any{"id": id, "username": in.Username, "role": in.Role, "totp_enabled": false, "disabled": false, "sessions_count": 0}, nil)
}
func validUser(u, p, role string) bool {
	return len(u) >= 3 && len(u) <= 64 && regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(u) && len(p) >= 12 && len(p) <= 1024 && (role == "superuser" || role == "noc" || role == "viewer")
}
func userID(r *http.Request) (int64, error) {
	value := r.PathValue("id")
	if value == "" || regexp.MustCompile(`^[0-9]+$`).MatchString(value) == false {
		return 0, errors.New("invalid id")
	}
	id, e := strconv.ParseInt(value, 10, 64)
	if e != nil || id < 1 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}
func (s *Server) patchUser(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, e := userID(r)
	if e != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "id tidak valid")
		return
	}
	var in struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if decodeOptionalJSON(r, &in) != nil || (in.Role == nil && in.Disabled == nil) || (in.Role != nil && *in.Role != "superuser" && *in.Role != "noc" && *in.Role != "viewer") {
		httpx.WriteProblem(w, 400, "invalid_input", "perubahan tidak valid")
		return
	}
	if id == sess.UserID && (in.Disabled != nil && *in.Disabled || in.Role != nil && *in.Role != "superuser") {
		httpx.WriteProblem(w, 409, "self_change", "akun aktif tidak dapat dinonaktifkan atau diturunkan perannya")
		return
	}
	tx, e := s.DB.BeginTx(r.Context(), nil)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal memperbarui pengguna")
		return
	}
	defer tx.Rollback()
	var oldRole string
	var oldDisabled int
	e = tx.QueryRowContext(r.Context(), `SELECT role,disabled FROM users WHERE id=?`, id).Scan(&oldRole, &oldDisabled)
	if e == sql.ErrNoRows {
		httpx.WriteProblem(w, 404, "not_found", "pengguna tidak ditemukan")
		return
	}
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca pengguna")
		return
	}
	newRole := oldRole
	newDisabled := oldDisabled
	if in.Role != nil {
		newRole = *in.Role
	}
	if in.Disabled != nil {
		if *in.Disabled {
			newDisabled = 1
		} else {
			newDisabled = 0
		}
	}
	loses := oldRole == "superuser" && oldDisabled == 0 && (newRole != "superuser" || newDisabled != 0)
	if loses {
		var n int
		if e = tx.QueryRowContext(r.Context(), `SELECT count(*) FROM users WHERE role='superuser' AND disabled=0`).Scan(&n); e != nil || n <= 1 {
			httpx.WriteProblem(w, 409, "last_superuser", "minimal satu superuser aktif harus dipertahankan")
			return
		}
	}
	_, e = tx.ExecContext(r.Context(), `UPDATE users SET role=?,disabled=?,updated_at=? WHERE id=?`, newRole, newDisabled, s.now().UTC().Format(time.RFC3339Nano), id)
	if e == nil && newDisabled != 0 {
		_, e = tx.ExecContext(r.Context(), `DELETE FROM sessions WHERE user_id=?`, id)
	}
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal memperbarui pengguna")
		return
	}
	if e = tx.Commit(); e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal memperbarui pengguna")
		return
	}
	s.audit(r, sess, "user.update", "user", fmt.Sprint(id), "Pengguna diperbarui", "", "success")
	httpx.WriteData(w, 200, map[string]any{"id": id, "role": newRole, "disabled": newDisabled != 0}, nil)
}
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, e := userID(r)
	if e != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "id tidak valid")
		return
	}
	if id == sess.UserID {
		httpx.WriteProblem(w, 409, "self_change", "akun aktif tidak dapat dihapus")
		return
	}
	tx, e := s.DB.BeginTx(r.Context(), nil)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal menghapus pengguna")
		return
	}
	defer tx.Rollback()
	var role string
	var disabled int
	e = tx.QueryRowContext(r.Context(), `SELECT role,disabled FROM users WHERE id=?`, id).Scan(&role, &disabled)
	if e == sql.ErrNoRows {
		httpx.WriteProblem(w, 404, "not_found", "pengguna tidak ditemukan")
		return
	}
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca pengguna")
		return
	}
	if role == "superuser" && disabled == 0 {
		var n int
		if e = tx.QueryRowContext(r.Context(), `SELECT count(*) FROM users WHERE role='superuser' AND disabled=0`).Scan(&n); e != nil || n <= 1 {
			httpx.WriteProblem(w, 409, "last_superuser", "minimal satu superuser aktif harus dipertahankan")
			return
		}
	}
	_, e = tx.ExecContext(r.Context(), `DELETE FROM users WHERE id=?`, id)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal menghapus pengguna")
		return
	}
	if e = tx.Commit(); e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal menghapus pengguna")
		return
	}
	s.audit(r, sess, "user.delete", "user", fmt.Sprint(id), "Pengguna dihapus", "", "success")
	httpx.WriteData(w, 200, map[string]any{"deleted": true}, nil)
}
func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, e := userID(r)
	if e != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "id tidak valid")
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if decodeOptionalJSON(r, &in) != nil || len(in.Password) < 12 || len(in.Password) > 1024 {
		httpx.WriteProblem(w, 400, "invalid_input", "kata sandi tidak valid")
		return
	}
	h, e := auth.Hash(in.Password)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal mengatur ulang kata sandi")
		return
	}
	tx, e := s.DB.BeginTx(r.Context(), nil)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal mengatur ulang kata sandi")
		return
	}
	defer tx.Rollback()
	res, e := tx.ExecContext(r.Context(), `UPDATE users SET password_hash=?,pw_version=pw_version+1,updated_at=? WHERE id=?`, h, s.now().UTC().Format(time.RFC3339Nano), id)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal mengatur ulang kata sandi")
		return
	}
	n, e := res.RowsAffected()
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal mengatur ulang kata sandi")
		return
	}
	if n == 0 {
		httpx.WriteProblem(w, 404, "not_found", "pengguna tidak ditemukan")
		return
	}
	_, e = tx.ExecContext(r.Context(), `DELETE FROM sessions WHERE user_id=?`, id)
	if e == nil {
		e = tx.Commit()
	}
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal mengatur ulang kata sandi")
		return
	}
	s.audit(r, sess, "user.password_reset", "user", fmt.Sprint(id), "Kata sandi diatur ulang", "", "success")
	httpx.WriteData(w, 200, map[string]any{"reset": true}, nil)
}
func (s *Server) revokeUserSessions(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, e := userID(r)
	if e != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "id tidak valid")
		return
	}
	var exists int
	if e = s.DB.QueryRowContext(r.Context(), `SELECT 1 FROM users WHERE id=?`, id).Scan(&exists); e == sql.ErrNoRows {
		httpx.WriteProblem(w, 404, "not_found", "pengguna tidak ditemukan")
		return
	} else if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal mencabut sesi")
		return
	}
	res, e := s.DB.ExecContext(r.Context(), `DELETE FROM sessions WHERE user_id=?`, id)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal mencabut sesi")
		return
	}
	n, _ := res.RowsAffected()
	s.audit(r, sess, "user.sessions_revoke", "user", fmt.Sprint(id), "Sesi pengguna dicabut", "", "success")
	httpx.WriteData(w, 200, map[string]any{"revoked": n}, nil)
}
