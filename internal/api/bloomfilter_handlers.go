package api

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
	"yasuradns/internal/protection"
	"yasuradns/internal/render"
)

type bloomZoneInput struct {
	Zone string `json:"zone"`
	Note string `json:"note"`
}

func (s *Server) bloomZones(w http.ResponseWriter, r *http.Request, rev int64) {
	st, e := configstate.Load(r.Context(), s.DB)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal memuat zona bloomfilter")
		return
	}
	zones := append([]configstate.BloomfilterZone{}, st.BloomfilterZones...)
	sort.Slice(zones, func(i, j int) bool { return zones[i].Zone < zones[j].Zone })
	httpx.WriteData(w, 200, map[string]any{"zones": zones, "draft_revision": rev}, nil)
}
func (s *Server) handleGetBloomfilterZones(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rev, _ := configstate.DraftRevision(r.Context(), s.DB)
	s.bloomZones(w, r, rev)
}
func (s *Server) handleCreateBloomfilterZone(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var in bloomZoneInput
	if httpx.DecodeJSON(r, &in) != nil {
		httpx.WriteProblem(w, 400, "bad_request", "permintaan tidak valid")
		return
	}
	zone, e := render.NormalizeBloomfilterZone(in.Zone)
	if e != nil {
		httpx.WriteProblemExtra(w, 422, "validation_error", "zona tidak valid", map[string]any{"field": "zone"})
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	var n int
	if m.tx.QueryRowContext(r.Context(), `SELECT count(*) FROM bloomfilter_zones WHERE lower(zone)=lower(?)`, zone).Scan(&n) != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal memeriksa zona")
		return
	}
	if n > 0 {
		httpx.WriteProblemExtra(w, 422, "validation_error", "zona duplikat", map[string]any{"field": "zone"})
		return
	}
	if _, e = m.tx.ExecContext(r.Context(), `INSERT INTO bloomfilter_zones(zone,note,created_at) VALUES(?,?,?)`, zone, strings.TrimSpace(in.Note), m.now); e != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal menyimpan zona")
		return
	}
	rev, ok := s.finishDraftMutation(w, r, m)
	if ok {
		s.audit(r, sess, "bloomfilter.zone.create", "bloomfilter_zone", "", "tambah zona bloomfilter", "", "ok")
		s.bloomZones(w, r, rev)
	}
}
func (s *Server) handlePatchBloomfilterZone(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id < 1 {
		httpx.WriteProblem(w, 404, "not_found", "zona tidak ditemukan")
		return
	}
	var in bloomZoneInput
	if httpx.DecodeJSON(r, &in) != nil {
		httpx.WriteProblem(w, 400, "bad_request", "permintaan tidak valid")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	var old string
	if e = m.tx.QueryRowContext(r.Context(), `SELECT zone FROM bloomfilter_zones WHERE id=?`, id).Scan(&old); e != nil {
		httpx.WriteProblem(w, 404, "not_found", "zona tidak ditemukan")
		return
	}
	zone := old
	if strings.TrimSpace(in.Zone) != "" {
		zone, e = render.NormalizeBloomfilterZone(in.Zone)
		if e != nil {
			httpx.WriteProblemExtra(w, 422, "validation_error", "zona tidak valid", map[string]any{"field": "zone"})
			return
		}
	}
	var n int
	if err := m.tx.QueryRowContext(r.Context(), `SELECT count(*) FROM bloomfilter_zones WHERE lower(zone)=lower(?) AND id<>?`, zone, id).Scan(&n); err != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal memeriksa duplikasi zona")
		return
	}
	if n > 0 {
		httpx.WriteProblemExtra(w, 422, "validation_error", "zona duplikat", map[string]any{"field": "zone"})
		return
	}
	if _, e = m.tx.ExecContext(r.Context(), `UPDATE bloomfilter_zones SET zone=?,note=? WHERE id=?`, zone, strings.TrimSpace(in.Note), id); e != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal menyimpan zona")
		return
	}
	rev, ok := s.finishDraftMutation(w, r, m)
	if ok {
		s.audit(r, sess, "bloomfilter.zone.update", "bloomfilter_zone", strconv.FormatInt(id, 10), "perbarui zona bloomfilter", "", "ok")
		s.bloomZones(w, r, rev)
	}
}
func (s *Server) handleDeleteBloomfilterZone(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id < 1 {
		httpx.WriteProblem(w, 404, "not_found", "zona tidak ditemukan")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	res, e := m.tx.ExecContext(r.Context(), `DELETE FROM bloomfilter_zones WHERE id=?`, id)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal menghapus zona")
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		httpx.WriteProblem(w, 404, "not_found", "zona tidak ditemukan")
		return
	}
	rev, ok := s.finishDraftMutation(w, r, m)
	if ok {
		s.audit(r, sess, "bloomfilter.zone.delete", "bloomfilter_zone", strconv.FormatInt(id, 10), "hapus zona bloomfilter", "", "ok")
		s.bloomZones(w, r, rev)
	}
}
func (s *Server) handleBloomfilterRuntime(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	type result struct {
		Zones []helper.UnboundZone `json:"zones"`
		Raw   string               `json:"raw,omitempty"`
	}
	if s.Helper == nil {
		httpx.WriteData(w, 200, map[string]any{"zones": []helper.UnboundZone{}, "available": false, "error": "helper runtime tidak tersedia"}, nil)
		return
	}
	var out result
	if e := s.Helper.Call(r.Context(), "unbound.zones.list", struct{}{}, &out); e != nil {
		var c interface{ ProblemCode() string }
		code := "helper_error"
		if errors.As(e, &c) {
			code = c.ProblemCode()
		}
		httpx.WriteData(w, 200, map[string]any{"zones": []helper.UnboundZone{}, "available": false, "error": e.Error(), "code": code}, nil)
		return
	}
	httpx.WriteData(w, 200, map[string]any{"zones": out.Zones, "available": true}, nil)
}
func (s *Server) handleRemoveAutoBloomfilterZone(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	raw := r.PathValue("zone")
	zone, e := protection.NormalizeDomain(raw)
	if e != nil || zone == "" || strings.Contains(zone, "*") {
		httpx.WriteProblemExtra(w, 422, "validation_error", "zona tidak valid", map[string]any{"field": "zone"})
		return
	}
	if s.Helper == nil {
		httpx.WriteProblem(w, 503, "runtime_unavailable", "helper runtime tidak tersedia")
		return
	}
	var out helper.UnboundZoneRemoveResult
	e = s.Helper.Call(r.Context(), "unbound.zone.remove", helper.UnboundZoneRemoveInput{Zone: zone}, &out)
	if e != nil {
		code := "helper_error"
		var c interface{ ProblemCode() string }
		if errors.As(e, &c) && c.ProblemCode() != "" {
			code = c.ProblemCode()
		}
		s.audit(r, sess, "bloomfilter.zone.remove_auto", "bloomfilter_zone", zone, "hapus zona bloomfilter otomatis", "", "failed")
		status := 502
		if code == "bad_request" {
			status = 422
		}
		httpx.WriteProblem(w, status, code, e.Error())
		return
	}
	s.audit(r, sess, "bloomfilter.zone.remove_auto", "bloomfilter_zone", zone, "hapus zona bloomfilter otomatis", "", "ok")
	if out.Zone == "" {
		out.Zone = zone + "."
	}
	httpx.WriteData(w, 200, map[string]any{"ok": true, "zone": out.Zone, "removed": out.Removed}, nil)
}

var _ = fmt.Sprint
