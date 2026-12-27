package api

import (
	"database/sql"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/httpx"
)

type clientEntry struct {
	CIDR   string `json:"cidr"`
	Family string `json:"family"`
	Note   string `json:"note,omitempty"`
}

type clientInput struct {
	CIDR   string `json:"cidr"`
	Family string `json:"family,omitempty"`
	Note   string `json:"note,omitempty"`
}

type clientsInput struct {
	Clients             []clientInput `json:"clients"`
	LockoutConfirmation string        `json:"lockout_confirmation,omitempty"`
}

func loopbackEntries() []clientEntry {
	return []clientEntry{
		{CIDR: "127.0.0.0/8", Family: "v4"},
		{CIDR: "::1/128", Family: "v6"},
	}
}

func (s *Server) handleGetClients(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st, err := configstate.Load(r.Context(), s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat client")
		return
	}
	rev, _ := configstate.DraftRevision(r.Context(), s.DB)
	rows := make([]clientEntry, 0, len(st.Clients))
	prefixes := make([]netip.Prefix, 0, len(st.Clients))
	for _, c := range st.Clients {
		p, err := netip.ParsePrefix(strings.TrimSpace(c.CIDR))
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().IsLoopback() {
			continue
		}
		rows = append(rows, clientEntry{CIDR: p.String(), Family: familyOf(p.Addr()), Note: c.Note})
		prefixes = append(prefixes, p)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].CIDR < rows[j].CIDR })
	operator := clientIP(r)
	ip, ipErr := netip.ParseAddr(operator)
	excluded := ipErr == nil && !ip.IsLoopback() && !coveredBy(prefixes, ip)
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"clients":        rows,
		"loopback":       loopbackEntries(),
		"operator_ip":    operator,
		"would_exclude":  excluded,
		"draft_revision": rev,
	}, nil)
}

func (s *Server) handlePutClients(w http.ResponseWriter, r *http.Request, sess auth.Session) {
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
	var body clientsInput
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if body.Clients == nil {
		body.Clients = []clientInput{}
	}

	rows := make([]clientEntry, 0, len(body.Clients))
	prefixes := make([]netip.Prefix, 0, len(body.Clients))
	seen := map[string]bool{}
	for _, in := range body.Clients {
		raw := strings.TrimSpace(in.CIDR)
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "CIDR tidak valid", map[string]any{"field": "cidr", "value": raw})
			return
		}
		p = p.Masked()
		family := familyOf(p.Addr())
		if in.Family != "" && in.Family != family {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "family tidak sesuai CIDR", map[string]any{"field": "family"})
			return
		}
		key := p.String()
		if p.Addr().IsLoopback() {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "loopback dikelola otomatis dan tidak dapat diubah", map[string]any{"field": "cidr", "cidr": key})
			return
		}
		if seen[key] {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "CIDR duplikat", map[string]any{"field": "cidr", "cidr": key})
			return
		}
		seen[key] = true
		for _, old := range prefixes {
			if old.Addr().Is4() == p.Addr().Is4() && (old.Contains(p.Addr()) || p.Contains(old.Addr())) {
				httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "CIDR saling tumpang tindih", map[string]any{"field": "cidr", "cidr": key})
				return
			}
		}
		prefixes = append(prefixes, p)
		rows = append(rows, clientEntry{CIDR: key, Family: family, Note: strings.TrimSpace(in.Note)})
	}

	operator := clientIP(r)
	ip, ipErr := netip.ParseAddr(operator)
	excluded := ipErr == nil && !ip.IsLoopback() && !coveredBy(prefixes, ip)
	if excluded && strings.TrimSpace(body.LockoutConfirmation) != operator {
		httpx.WriteProblemExtra(w, http.StatusConflict, "lockout_confirmation_required", "konfirmasi lockout harus sama dengan IP operator", map[string]any{
			"operator_ip":   operator,
			"would_exclude": true,
		})
		return
	}

	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan client")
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM clients`); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan client")
		return
	}
	for _, row := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO clients(cidr, family, note) VALUES(?,?,?)`, row.CIDR, row.Family, row.Note); err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan client")
			return
		}
	}
	confirmedIP := ""
	if excluded {
		confirmedIP = operator
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES('lockout_confirmed_ip',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, confirmedIP); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan konfirmasi lockout")
		return
	}
	newRev := current + 1
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES('draft_revision',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, strconv.FormatInt(newRev, 10)); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui revisi draft")
		return
	}
	if err := tx.Commit(); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan client")
		return
	}

	s.audit(r, sess, "clients.update", "clients", "", "perbarui daftar client", "", "ok")
	sort.Slice(rows, func(i, j int) bool { return rows[i].CIDR < rows[j].CIDR })
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"clients":        rows,
		"loopback":       loopbackEntries(),
		"operator_ip":    operator,
		"would_exclude":  excluded,
		"draft_revision": newRev,
	}, nil)
}

func familyOf(ip netip.Addr) string {
	if ip.Is4() {
		return "v4"
	}
	return "v6"
}

func coveredBy(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Addr().Is4() == ip.Is4() && p.Contains(ip) {
			return true
		}
	}
	return false
}
