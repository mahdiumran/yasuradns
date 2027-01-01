package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"strings"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
	"yasuradns/internal/render"
)

func (s *Server) handleTProxyStatus(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st, err := configstate.Load(r.Context(), s.DB)
	if err != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal memuat status TProxy")
		return
	}
	draft := strings.EqualFold(st.Settings["tproxy_enabled"], "yes") || strings.EqualFold(st.Settings["tproxy_enabled"], "true")
	applied, _, _, aerr := s.appliedStateAndFiles(r.Context())
	appliedEnabled := aerr == nil && (strings.EqualFold(applied.Settings["tproxy_enabled"], "yes") || strings.EqualFold(applied.Settings["tproxy_enabled"], "true"))
	expected, _ := render.RenderTProxy(draft, nil, nil)
	path := s.Paths.TProxyConf()
	file := map[string]any{"path": path, "exists": false, "sha256": "", "matches_draft": false}
	if raw, e := os.ReadFile(path); e == nil {
		sum := sha256.Sum256(raw)
		file["exists"] = true
		file["sha256"] = hex.EncodeToString(sum[:])
		file["matches_draft"] = string(raw) == string(expected)
	}
	nft := helper.TProxyVerifyResult{Details: []string{}}
	routes := helper.TProxyRoutesVerifyResult{Families: []helper.TProxyRoutesVerifyFamily{}, Details: []string{}}
	available := s.Helper != nil
	details := []string{}
	if s.Helper != nil {
		if e := s.Helper.Call(r.Context(), "tproxy.verify", struct{}{}, &nft); e != nil {
			details = append(details, "nft verify: "+e.Error())
			available = false
		}
		if e := s.Helper.Call(r.Context(), "tproxy.routes.verify", struct{}{}, &routes); e != nil {
			details = append(details, "routing verify: "+e.Error())
			available = false
		}
	} else {
		details = append(details, "helper runtime tidak tersedia")
	}
	routingOK := routes.UnitEnabled
	for _, f := range routes.Families {
		routingOK = routingOK && f.RulePresent && f.RoutePresent
	}
	ok := available && file["matches_draft"].(bool)
	if draft {
		ok = ok && nft.OK && routingOK
	} else {
		ok = ok && !nft.TablePresent && !routes.UnitEnabled
		for _, f := range routes.Families {
			ok = ok && !f.RulePresent && !f.RoutePresent
		}
	}
	if !file["matches_draft"].(bool) {
		details = append(details, "file TProxy tidak cocok dengan draft")
	}
	if draft && (!nft.OK || !routingOK) {
		details = append(details, "state kernel/routing tidak cocok dengan draft")
	}
	if !draft && (nft.TablePresent || routes.UnitEnabled) {
		details = append(details, "state kernel/routing masih aktif saat draft nonaktif")
	}
	if v, e := os.ReadFile("/proc/sys/net/ipv4/conf/all/src_valid_mark"); e == nil && draft && strings.TrimSpace(string(v)) == "1" {
		// The source check then uses the TProxy routing table and drops every client packet.
		details = append(details, "kernel memakai src_valid_mark=1 (biasanya dari WireGuard), sehingga query yang dialihkan akan dibuang; lihat bagian TProxy di runbook")
	}
	if aerr != nil {
		details = append(details, "status applied tidak tersedia")
	}
	httpx.WriteData(w, 200, map[string]any{"enabled": draft, "draft_enabled": draft, "applied_enabled": appliedEnabled, "file": file, "nft": nft, "routing": routes, "available": available, "ok": ok, "drift": draft != appliedEnabled || !ok, "details": details}, nil)
}

var _ = errors.As
