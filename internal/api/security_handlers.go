package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/fail2ban"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
)

func (s *Server) listLockouts(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	rows, err := s.Guard.ListLocked(r.Context(), s.now())
	if err != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca daftar lockout")
		return
	}
	if rows == nil {
		rows = []auth.LockoutRow{}
	}
	httpx.WriteData(w, 200, rows, nil)
}

func (s *Server) unlockIP(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	a, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "alamat IP tidak valid")
		return
	}
	ip := a.Unmap().String()
	if err := s.Guard.Unlock(r.Context(), ip); err != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membuka lockout")
		return
	}
	s.audit(r, sess, "security.lockout.unlock", "login_lockout", ip, "Lockout login dibuka", "", "success")
	httpx.WriteData(w, 200, map[string]any{"ip": ip}, nil)
}

const f2bNoHelper = "helper runtime tidak tersedia"

type f2bWhitelistRow struct {
	ID        int64  `json:"id"`
	CIDR      string `json:"cidr"`
	Note      string `json:"note"`
	CreatedAt string `json:"created_at"`
}

func (s *Server) f2bWhitelist(ctx context.Context) ([]f2bWhitelistRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,cidr,note,created_at FROM fail2ban_whitelist ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []f2bWhitelistRow{}
	for rows.Next() {
		var x f2bWhitelistRow
		if err := rows.Scan(&x.ID, &x.CIDR, &x.Note, &x.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

type f2bSettings struct {
	Enabled  bool   `json:"enabled"`
	Bantime  string `json:"bantime"`
	Findtime string `json:"findtime"`
	Maxretry int    `json:"maxretry"`
}

func (s *Server) f2bLoadSettings(ctx context.Context) (f2bSettings, error) {
	kv := map[string]string{}
	rows, err := s.DB.QueryContext(ctx, `SELECT k,v FROM settings WHERE k LIKE 'fail2ban_ssh_%'`)
	if err != nil {
		return f2bSettings{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return f2bSettings{}, err
		}
		kv[k] = v
	}
	mr, _ := strconv.Atoi(kv["fail2ban_ssh_maxretry"])
	return f2bSettings{Enabled: kv["fail2ban_ssh_enabled"] == "yes", Bantime: kv["fail2ban_ssh_bantime"], Findtime: kv["fail2ban_ssh_findtime"], Maxretry: mr}, rows.Err()
}

// f2bApply renders and applies the jail through the helper. A missing helper
// or fail2ban package yields Available=false, never a fake success.
func (s *Server) f2bApply(ctx context.Context, set f2bSettings, wl []f2bWhitelistRow) (helper.Fail2banApplyResult, error) {
	if s.Helper == nil {
		return helper.Fail2banApplyResult{Reason: f2bNoHelper}, nil
	}
	in := helper.Fail2banApplyInput{Enabled: set.Enabled, Bantime: set.Bantime, Findtime: set.Findtime, Maxretry: set.Maxretry, Whitelist: []string{}}
	for _, w := range wl {
		in.Whitelist = append(in.Whitelist, w.CIDR)
	}
	var res helper.Fail2banApplyResult
	err := s.Helper.Call(ctx, helper.OpFail2banConf, in, &res)
	return res, err
}

func (s *Server) f2bStatus(ctx context.Context) helper.Fail2banStatusResult {
	st := helper.Fail2banStatusResult{Banned: []string{}}
	if s.Helper == nil {
		st.Reason = f2bNoHelper
		return st
	}
	if err := s.Helper.Call(ctx, helper.OpFail2banStatus, struct{}{}, &st); err != nil {
		st = helper.Fail2banStatusResult{Banned: []string{}, Reason: "gagal membaca status fail2ban: " + err.Error()}
	}
	if st.Banned == nil {
		st.Banned = []string{}
	}
	return st
}

func f2bWriteErr(w http.ResponseWriter, err error) {
	var re *helper.RemoteError
	switch {
	case errors.As(err, &re) && re.Code == "bad_request":
		httpx.WriteProblem(w, 400, "invalid_input", re.Message)
	case errors.As(err, &re) && re.Code == "fail2ban_validation_failed":
		httpx.WriteProblem(w, 422, "fail2ban_validation_failed", "konfigurasi ditolak fail2ban, perubahan dibatalkan: "+re.Message)
	default:
		httpx.WriteProblem(w, 502, "fail2ban_failed", "fail2ban gagal diterapkan, konfigurasi sebelumnya dipulihkan: "+err.Error())
	}
}

func (s *Server) getFail2banBanned(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	httpx.WriteData(w, 200, s.f2bStatus(r.Context()), nil)
}

func (s *Server) unbanFail2ban(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var in struct {
		IP string `json:"ip"`
	}
	if decodeOptionalJSON(r, &in) != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "data tidak valid")
		return
	}
	a, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil || a.Zone() != "" {
		httpx.WriteProblem(w, 400, "invalid_input", "alamat IP tidak valid")
		return
	}
	ip := a.Unmap().String()
	if s.Helper == nil {
		httpx.WriteProblem(w, 409, "fail2ban_unavailable", f2bNoHelper)
		return
	}
	var res helper.Fail2banUnbanResult
	if err := s.Helper.Call(r.Context(), helper.OpFail2banUnban, helper.Fail2banUnbanInput{IP: ip}, &res); err != nil {
		s.audit(r, sess, "security.fail2ban.unban", "fail2ban_ban", ip, "Unban fail2ban gagal", "", "failure")
		f2bWriteErr(w, err)
		return
	}
	if !res.Available {
		httpx.WriteProblem(w, 409, "fail2ban_unavailable", res.Reason)
		return
	}
	s.audit(r, sess, "security.fail2ban.unban", "fail2ban_ban", ip, "IP di-unban dari fail2ban", "", "success")
	httpx.WriteData(w, 200, map[string]any{"ip": ip}, nil)
}

func (s *Server) listFail2banWhitelist(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rows, err := s.f2bWhitelist(r.Context())
	if err != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca whitelist")
		return
	}
	httpx.WriteData(w, 200, rows, nil)
}

// f2bReapply pushes the current settings+whitelist after a whitelist change.
// On a hard failure the caller rolls the DB change back.
func (s *Server) f2bReapply(ctx context.Context) (applied bool, reason string, err error) {
	set, err := s.f2bLoadSettings(ctx)
	if err != nil {
		return false, "", err
	}
	wl, err := s.f2bWhitelist(ctx)
	if err != nil {
		return false, "", err
	}
	res, err := s.f2bApply(ctx, set, wl)
	if err != nil {
		return false, "", err
	}
	return res.OK, res.Reason, nil
}

// addFail2banWhitelist accepts an IP or CIDR and re-renders ignoreip.
func (s *Server) addFail2banWhitelist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var in struct {
		CIDR string `json:"cidr"`
		Note string `json:"note"`
	}
	if decodeOptionalJSON(r, &in) != nil || len(in.Note) > 200 {
		httpx.WriteProblem(w, 400, "invalid_input", "data whitelist tidak valid")
		return
	}
	cidr, err := fail2ban.NormalizeEntry(in.CIDR)
	if err != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "IP atau CIDR tidak valid")
		return
	}
	res, err := s.DB.ExecContext(r.Context(), `INSERT INTO fail2ban_whitelist(cidr,note,created_at) VALUES(?,?,?)`, cidr, in.Note, s.now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		httpx.WriteProblem(w, 409, "conflict", "entri whitelist sudah ada")
		return
	}
	id, _ := res.LastInsertId()
	applied, reason, aerr := s.f2bReapply(r.Context())
	if aerr != nil {
		_, _ = s.DB.ExecContext(r.Context(), `DELETE FROM fail2ban_whitelist WHERE id=?`, id)
		s.audit(r, sess, "security.whitelist.add", "fail2ban_whitelist", cidr, "Whitelist fail2ban gagal diterapkan", "", "failure")
		f2bWriteErr(w, aerr)
		return
	}
	s.audit(r, sess, "security.whitelist.add", "fail2ban_whitelist", cidr, "Whitelist fail2ban ditambahkan", "", "success")
	httpx.WriteData(w, 201, map[string]any{"id": id, "cidr": cidr, "note": in.Note, "applied": applied, "reason": reason}, nil)
}

func (s *Server) deleteFail2banWhitelist(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "id tidak valid")
		return
	}
	var cidr, note, created string
	if err := s.DB.QueryRowContext(r.Context(), `SELECT cidr,note,created_at FROM fail2ban_whitelist WHERE id=?`, id).Scan(&cidr, &note, &created); err != nil {
		httpx.WriteProblem(w, 404, "not_found", "entri whitelist tidak ditemukan")
		return
	}
	if _, err := s.DB.ExecContext(r.Context(), `DELETE FROM fail2ban_whitelist WHERE id=?`, id); err != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal menghapus whitelist")
		return
	}
	applied, reason, aerr := s.f2bReapply(r.Context())
	if aerr != nil {
		_, _ = s.DB.ExecContext(r.Context(), `INSERT INTO fail2ban_whitelist(id,cidr,note,created_at) VALUES(?,?,?,?)`, id, cidr, note, created)
		s.audit(r, sess, "security.whitelist.delete", "fail2ban_whitelist", cidr, "Penghapusan whitelist fail2ban gagal diterapkan", "", "failure")
		f2bWriteErr(w, aerr)
		return
	}
	s.audit(r, sess, "security.whitelist.delete", "fail2ban_whitelist", cidr, "Whitelist fail2ban dihapus", "", "success")
	httpx.WriteData(w, 200, map[string]any{"id": id, "cidr": cidr, "applied": applied, "reason": reason}, nil)
}

func (s *Server) getFail2banSettings(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	set, err := s.f2bLoadSettings(r.Context())
	if err != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca pengaturan")
		return
	}
	st := s.f2bStatus(r.Context())
	httpx.WriteData(w, 200, map[string]any{"settings": set, "available": st.Available, "reason": st.Reason, "active": st.Active,
		"live": map[string]any{"bantime": st.Bantime, "findtime": st.Findtime, "maxretry": st.Maxretry}}, nil)
}

func (s *Server) putFail2banSettings(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var in f2bSettings
	if decodeOptionalJSON(r, &in) != nil {
		httpx.WriteProblem(w, 400, "invalid_input", "data pengaturan tidak valid")
		return
	}
	in.Bantime, in.Findtime = strings.TrimSpace(in.Bantime), strings.TrimSpace(in.Findtime)
	if err := (fail2ban.Settings{Bantime: in.Bantime, Findtime: in.Findtime, Maxretry: in.Maxretry}).Validate(); err != nil {
		httpx.WriteProblem(w, 400, "invalid_input", err.Error())
		return
	}
	wl, err := s.f2bWhitelist(r.Context())
	if err != nil {
		httpx.WriteProblem(w, 500, "internal", "gagal membaca whitelist")
		return
	}
	res, err := s.f2bApply(r.Context(), in, wl)
	if err != nil {
		s.audit(r, sess, "security.fail2ban.settings", "fail2ban", "sshd", "Pengaturan fail2ban gagal diterapkan", "", "failure")
		f2bWriteErr(w, err)
		return
	}
	if !res.Available {
		// Not persisted: saving would imply a configuration that was never applied.
		httpx.WriteProblem(w, 409, "fail2ban_unavailable", res.Reason)
		return
	}
	en := "no"
	if in.Enabled {
		en = "yes"
	}
	for k, v := range map[string]string{"fail2ban_ssh_enabled": en, "fail2ban_ssh_bantime": in.Bantime, "fail2ban_ssh_findtime": in.Findtime, "fail2ban_ssh_maxretry": strconv.Itoa(in.Maxretry)} {
		if _, err := s.DB.ExecContext(r.Context(), `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v); err != nil {
			httpx.WriteProblem(w, 500, "internal", "pengaturan diterapkan tetapi gagal disimpan")
			return
		}
	}
	s.audit(r, sess, "security.fail2ban.settings", "fail2ban", "sshd", "Pengaturan jail SSH fail2ban diperbarui", "", "success")
	httpx.WriteData(w, 200, in, nil)
}

// portConfirmPhrase must be typed verbatim to change the web or SSH port.
const portConfirmPhrase = "UBAH PORT"

func requestPort(r *http.Request) string {
	_, p, err := net.SplitHostPort(r.Host)
	if err != nil {
		return ""
	}
	return p
}

func portWarnings(r *http.Request, webPort int) map[string][]string {
	web := []string{"Setelah port web berubah, buka kembali panel lewat port baru; alamat lama tidak berlaku lagi."}
	if p := requestPort(r); p != "" {
		line := "Koneksi Anda saat ini melalui port " + p + "."
		if p == strconv.Itoa(webPort) {
			line += " Koneksi ini akan terputus setelah port diubah."
		}
		web = append([]string{line}, web...)
	}
	return map[string][]string{
		"web": web,
		"ssh": {"Sesi SSH yang sedang berjalan di port lama dapat terputus. Pastikan firewall mengizinkan port baru sebelum menutup sesi ini.",
			"Port lama tetap terbuka bila didefinisikan di /etc/ssh/sshd_config; hanya drop-in yasuradns yang dihapus otomatis."},
	}
}

func (s *Server) portStatusCall(ctx context.Context) (helper.PortStatusResult, error) {
	var st helper.PortStatusResult
	if s.Helper == nil {
		st.Listeners = []int{}
		st.Reason = f2bNoHelper
		return st, nil
	}
	err := s.Helper.Call(ctx, helper.OpPortStatus, struct{}{}, &st)
	if st.Listeners == nil {
		st.Listeners = []int{}
	}
	return st, err
}

func (s *Server) getSecurityPorts(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st, err := s.portStatusCall(r.Context())
	if err != nil {
		httpx.WriteProblem(w, 502, "port_failed", "gagal membaca status port: "+err.Error())
		return
	}
	httpx.WriteData(w, 200, map[string]any{
		"available": st.Available, "reason": st.Reason, "web": st.Web, "ssh": st.SSH,
		"web_managed": st.WebManaged, "ssh_managed": st.SSHManaged, "listeners": st.Listeners,
		"confirm_phrase": portConfirmPhrase, "warnings": portWarnings(r, st.Web),
	}, nil)
}

func (s *Server) putWebPort(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	s.putPort(w, r, sess, "web")
}

func (s *Server) putSSHPort(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	s.putPort(w, r, sess, "ssh")
}

func (s *Server) putPort(w http.ResponseWriter, r *http.Request, sess auth.Session, kind string) {
	var in struct {
		Port    int    `json:"port"`
		Confirm string `json:"confirm"`
	}
	if decodeOptionalJSON(r, &in) != nil || in.Port < 1 || in.Port > 65535 {
		httpx.WriteProblem(w, 400, "invalid_input", "port tidak valid")
		return
	}
	action := "security.port." + kind
	if in.Confirm != portConfirmPhrase {
		httpx.WriteProblem(w, 400, "confirmation_required", "ketik "+portConfirmPhrase+" untuk mengonfirmasi perubahan port")
		return
	}
	if s.Helper == nil {
		httpx.WriteProblem(w, 409, "port_unavailable", f2bNoHelper)
		return
	}
	var res helper.PortApplyResult
	if err := s.Helper.Call(r.Context(), helper.OpPortApply, helper.PortApplyInput{Kind: kind, Port: in.Port}, &res); err != nil {
		s.audit(r, sess, action, "port", kind, "Perubahan port "+kind+" gagal", "", "failure")
		var re *helper.RemoteError
		switch {
		case errors.As(err, &re) && re.Code == "bad_request":
			httpx.WriteProblem(w, 409, "port_conflict", re.Message)
		case errors.As(err, &re) && re.Code == "port_validation_failed":
			httpx.WriteProblem(w, 422, "port_validation_failed", "konfigurasi ditolak, perubahan dibatalkan: "+re.Message)
		default:
			httpx.WriteProblem(w, 502, "port_failed", "perubahan port gagal, konfigurasi sebelumnya dipulihkan: "+err.Error())
		}
		return
	}
	if !res.Available {
		httpx.WriteProblem(w, 409, "port_unavailable", res.Reason)
		return
	}
	if _, err := s.DB.ExecContext(r.Context(), `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, kind+"_port", strconv.Itoa(in.Port)); err != nil {
		httpx.WriteProblem(w, 500, "internal", "port diubah tetapi gagal disimpan")
		return
	}
	s.audit(r, sess, action, "port", kind, "Port "+kind+" diubah "+strconv.Itoa(res.OldPort)+" -> "+strconv.Itoa(in.Port), "", "success")
	out := map[string]any{"kind": kind, "old_port": res.OldPort, "new_port": in.Port, "old_still_open": res.OldStillOpen}
	if kind == "web" {
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		out["url"] = "https://" + host + ":" + strconv.Itoa(in.Port) + "/"
	}
	httpx.WriteData(w, 200, out, nil)
}
