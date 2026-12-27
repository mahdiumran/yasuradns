package api

import (
	"database/sql"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/httpx"
)

func (s *Server) handleGetLamanlabuh(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	st, err := configstate.Load(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat Lamanlabuh")
		return
	}
	rev, _ := configstate.DraftRevision(ctx, s.DB)
	ips := st.Lamanlabuh
	if ips == nil {
		ips = []configstate.LamanlabuhIP{}
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"ips": ips, "draft_revision": rev}, nil)
}

type lamanInput struct {
	IP      string `json:"ip"`
	Enabled bool   `json:"enabled"`
}

func (s *Server) handlePutLamanlabuh(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	revHeader := strings.TrimSpace(r.Header.Get("X-Draft-Revision"))
	if revHeader == "" {
		httpx.WriteProblem(w, http.StatusBadRequest, "missing_draft_revision", "header X-Draft-Revision wajib diisi")
		return
	}
	expected, err := strconv.ParseInt(revHeader, 10, 64)
	if err != nil || expected < 0 {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "X-Draft-Revision tidak valid")
		return
	}
	var body struct {
		IPs []lamanInput `json:"ips"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if body.IPs == nil {
		body.IPs = []lamanInput{}
	}
	seen := map[string]bool{}
	enabledByFamily := map[string]int{}
	rows := make([]configstate.LamanlabuhIP, 0, len(body.IPs))
	for i, in := range body.IPs {
		ipStr := strings.TrimSpace(in.IP)
		parsed := net.ParseIP(ipStr)
		if parsed == nil {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "alamat IP tidak valid: "+in.IP)
			return
		}
		if seen[ipStr] {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "alamat IP duplikat: "+ipStr)
			return
		}
		seen[ipStr] = true
		fam := "v6"
		if parsed.To4() != nil {
			fam = "v4"
			ipStr = parsed.To4().String()
		} else {
			ipStr = parsed.String()
		}
		if in.Enabled {
			enabledByFamily[fam]++
			if enabledByFamily[fam] > 6 {
				httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "maksimal 6 IP aktif per family")
				return
			}
		}
		rows = append(rows, configstate.LamanlabuhIP{IP: ipStr, Family: fam, Enabled: in.Enabled, Sort: i})
	}

	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan Lamanlabuh")
		return
	}
	defer tx.Rollback()
	var revStr string
	err = tx.QueryRowContext(ctx, `SELECT v FROM settings WHERE k='draft_revision'`).Scan(&revStr)
	if err == sql.ErrNoRows {
		revStr = "0"
	} else if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membaca revisi draft")
		return
	}
	current, _ := strconv.ParseInt(revStr, 10, 64)
	if current != expected {
		httpx.WriteProblemExtra(w, http.StatusConflict, "stale_draft", "data berubah, muat ulang", map[string]any{"draft_revision": current})
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM lamanlabuh_ips`); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan Lamanlabuh")
		return
	}
	for _, row := range rows {
		en := 0
		if row.Enabled {
			en = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO lamanlabuh_ips(ip, family, enabled, sort) VALUES(?,?,?,?)`, row.IP, row.Family, en, row.Sort); err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan Lamanlabuh")
			return
		}
	}
	newRev := current + 1
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES('draft_revision',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, strconv.FormatInt(newRev, 10)); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui revisi draft")
		return
	}
	if err := tx.Commit(); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan Lamanlabuh")
		return
	}
	st, err := configstate.Load(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat Lamanlabuh")
		return
	}
	ips := st.Lamanlabuh
	if ips == nil {
		ips = []configstate.LamanlabuhIP{}
	}
	s.audit(r, sess, "lamanlabuh.update", "lamanlabuh", "", "perbarui IP Lamanlabuh", "", "ok")
	httpx.WriteData(w, http.StatusOK, map[string]any{"ips": ips, "draft_revision": newRev}, nil)
}

var _ = time.Now
