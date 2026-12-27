package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/cdb"
	"yasuradns/internal/configstate"
	"yasuradns/internal/httpx"
	"yasuradns/internal/inspector"
	"yasuradns/internal/protection"

	"github.com/miekg/dns"
)

func (s *Server) inspectorExchanger() inspector.Exchanger {
	if s.InspectorExchanger != nil {
		return s.InspectorExchanger
	}
	return inspector.DefaultExchanger(&dns.Client{Net: "udp", Timeout: 3 * time.Second})
}

func (s *Server) inspectorTimeout() time.Duration {
	if s.InspectorTimeout > 0 {
		return s.InspectorTimeout
	}
	return 3 * time.Second
}

func (s *Server) buildInspectorContext(ctx context.Context) (inspector.Context, func(), error) {
	st, err := configstate.Load(ctx, s.DB)
	if err != nil {
		return inspector.Context{}, func() {}, err
	}
	sinkholes := make([]string, 0, len(st.Lamanlabuh))
	seen := map[string]bool{}
	for _, l := range st.Lamanlabuh {
		if !l.Enabled {
			continue
		}
		ip := strings.TrimSpace(l.IP)
		if _, err := netip.ParseAddr(ip); err != nil || seen[ip] {
			continue
		}
		seen[ip] = true
		sinkholes = append(sinkholes, ip)
	}
	sort.Strings(sinkholes)
	sc := inspector.Context{
		Whitelist:   st.Whitelist,
		Blacklist:   st.Blacklist,
		Hosts:       st.Hosts,
		Forwarders:  st.ForwarderZones,
		SinkholeIPs: sinkholes,
	}
	closeFn := func() {}
	if rd, oerr := cdb.OpenFast(s.trustDBPath()); oerr == nil {
		sc.CDB = rd
		closeFn = func() { _ = rd.Close() }
	} else if errors.Is(oerr, os.ErrNotExist) {
		sc.CDBErr = errors.New("CDB belum tersedia")
	} else {
		sc.CDBErr = oerr
	}
	return sc, closeFn, nil
}

func (s *Server) handleInspector(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Domain string   `json:"domain"`
		Types  []string `json:"types"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	sc, closeFn, err := s.buildInspectorContext(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat konfigurasi DNS")
		return
	}
	defer closeFn()
	result, err := inspector.Inspect(r.Context(), body.Domain, body.Types, sc, s.inspectorExchanger(), s.inspectorTimeout())
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	httpx.WriteData(w, http.StatusOK, result, nil)
}

type inspectorFavorite struct {
	ID     int64  `json:"id"`
	Domain string `json:"domain"`
	Rrtype string `json:"rrtype"`
	Sort   int    `json:"sort"`
}

func (s *Server) listInspectorFavorites(ctx context.Context) ([]inspectorFavorite, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, domain, rrtype, sort FROM inspector_favorites ORDER BY sort, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]inspectorFavorite, 0)
	for rows.Next() {
		var f inspectorFavorite
		if err := rows.Scan(&f.ID, &f.Domain, &f.Rrtype, &f.Sort); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Server) handleGetInspectorFavorites(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	list, err := s.listInspectorFavorites(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat favorit inspector")
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"favorites": list}, nil)
}

func (s *Server) handleCreateInspectorFavorite(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Domain string `json:"domain"`
		Rrtype string `json:"rrtype"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	domain, err := protection.NormalizeDomain(body.Domain)
	if err != nil {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), map[string]any{"field": "domain"})
		return
	}
	rrtype := strings.ToUpper(strings.TrimSpace(body.Rrtype))
	if rrtype == "" {
		rrtype = "A"
	}
	if _, ok := dns.StringToType[rrtype]; !ok {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "tipe DNS tidak dikenal: "+rrtype, map[string]any{"field": "rrtype"})
		return
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan favorit")
		return
	}
	defer tx.Rollback()
	var existing int64
	err = tx.QueryRowContext(r.Context(), `SELECT id FROM inspector_favorites WHERE domain=? AND rrtype=?`, domain, rrtype).Scan(&existing)
	if err == nil {
		httpx.WriteProblemExtra(w, http.StatusConflict, "duplicate", "favorit sudah ada: "+domain+" "+rrtype, map[string]any{"field": "domain", "domain": domain, "rrtype": rrtype})
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa favorit")
		return
	}
	var nextSort int
	if err := tx.QueryRowContext(r.Context(), `SELECT COALESCE(MAX(sort), -1) + 1 FROM inspector_favorites`).Scan(&nextSort); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan favorit")
		return
	}
	res, err := tx.ExecContext(r.Context(), `INSERT INTO inspector_favorites(domain, rrtype, sort) VALUES(?,?,?)`, domain, rrtype, nextSort)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan favorit")
		return
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan favorit")
		return
	}
	favorite := inspectorFavorite{ID: id, Domain: domain, Rrtype: rrtype, Sort: nextSort}
	s.audit(r, sess, "inspector.favorite.add", "inspector_favorite", strconv.FormatInt(id, 10), "tambah favorit "+domain+" "+rrtype, "", "ok")
	list, err := s.listInspectorFavorites(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat favorit inspector")
		return
	}
	httpx.WriteData(w, http.StatusCreated, map[string]any{"favorites": list, "favorite": favorite}, nil)
}

func (s *Server) handleDeleteInspectorFavorite(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id favorit tidak valid")
		return
	}
	res, err := s.DB.ExecContext(r.Context(), `DELETE FROM inspector_favorites WHERE id=?`, id)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menghapus favorit")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "favorit tidak ditemukan")
		return
	}
	s.audit(r, sess, "inspector.favorite.remove", "inspector_favorite", strconv.FormatInt(id, 10), "hapus favorit inspector", "", "ok")
	list, err := s.listInspectorFavorites(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat favorit inspector")
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"favorites": list, "deleted_id": id}, nil)
}
