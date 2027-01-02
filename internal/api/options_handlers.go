package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/authz"
	"yasuradns/internal/configstate"
	"yasuradns/internal/engine"
	"yasuradns/internal/httpx"
	"yasuradns/internal/render"
)

var optionKeys = []string{"dnssec", "safesearch", "do_ip6", "refuse_any", "query_streaming_enabled", "extended_statistics", "tproxy_enabled", "snmp_enabled", "val_permissive_mode", "local_root_zones", "cache_msg", "cache_rrset", "cache_key", "cache_neg", "cache_infra", "bloomfilter_size", "bloomfilter_interval", "bloomfilter_threshold", "bloomfilter_ratelimit",
	"smartdns_enabled", "smartdns_mode", "smartdns_domains", "smartdns_servers", "smartdns_speed_check", "smartdns_response_mode", "smartdns_dualstack", "smartdns_prefetch", "smartdns_serve_expired", "smartdns_cache_size", "smartdns_max_ips", "smartdns_ttl_min", "smartdns_ttl_max", "smartdns_ecs",
	"smartdns_ttl_reply_max", "smartdns_expired_ttl", "smartdns_expired_reply_ttl", "smartdns_cache_persist", "smartdns_block_https", "smartdns_alias_from", "smartdns_alias_to", "smartdns_no_alias", "smartdns_editor", "smartdns_config"}
var boolOptions = map[string]bool{"dnssec": true, "safesearch": true, "do_ip6": true, "refuse_any": true, "query_streaming_enabled": true, "extended_statistics": true, "tproxy_enabled": true, "snmp_enabled": true, "val_permissive_mode": true, "local_root_zones": true,
	"smartdns_enabled": true, "smartdns_dualstack": true, "smartdns_prefetch": true, "smartdns_serve_expired": true, "smartdns_cache_persist": true, "smartdns_block_https": true}

type optionsView struct {
	Options              map[string]string `json:"options"`
	DraftRevision        int64             `json:"draft_revision"`
	SNMPCommunity        string            `json:"snmp_community"`
	SNMPCommunityMasked  string            `json:"snmp_community_masked"`
	SNMPCommunitySet     bool              `json:"snmp_community_set"`
	Engine               map[string]any    `json:"engine"`
	SafeSearch           map[string]any    `json:"safesearch"`
	Bloomfilter          map[string]any    `json:"bloomfilter"`
	BloomfilterSupported bool              `json:"bloomfilter_supported"`
	SafeSearchSupported  bool              `json:"safesearch_supported"`
	ModuleConfig         string            `json:"module_config"`
	SmartDNSRunning      bool              `json:"smartdns_running"`
}

func (s *Server) safeSearchOK() bool {
	if s.SafeSearchSupported != nil {
		return s.SafeSearchSupported()
	}
	return render.SafeSearchSupported()
}
func smartDNSRunning() bool {
	c, err := net.DialTimeout("tcp", render.SmartDNSAddr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (s *Server) optionsData(ctx context.Context, st configstate.State, rev int64) optionsView {
	opts := map[string]string{}
	defaults := configstate.Defaults().Settings
	for _, k := range optionKeys {
		v, ok := st.Settings[k]
		if !ok {
			v = defaults[k] // a database older than this key
		}
		opts[k] = v
	}
	secret := st.Settings["snmp_community"]
	mask := ""
	if secret != "" {
		mask = "********"
		opts["snmp_community"] = mask
	}
	supported, version, filter, bloom := true, "dev", true, true
	details := []string{}
	if s.Engine != nil {
		sup, err := s.Engine.Check(ctx)
		supported = err == nil
		version = sup.Version
		filter = sup.FilterDatabase
		bloom = sup.Bloomfilter
		details = append(details, sup.Details...)
		if err != nil {
			var ue *engine.UnsupportedError
			if errors.As(err, &ue) {
				sup = ue.Support
				version = sup.Version
				filter = sup.FilterDatabase
				bloom = sup.Bloomfilter
				details = append([]string{}, sup.Details...)
			} else {
				details = append(details, "status engine Unbound tidak dapat diperiksa")
			}
		}
	} else {
		supported = false
		filter = false
		bloom = false
		details = append(details, "status engine tidak tersedia")
	}
	size := st.Settings["bloomfilter_size"]
	if size == "" {
		size = "256m"
	}
	bytes, estimate, err := render.BloomfilterMemoryBytes(size)
	warning := ""
	if err != nil {
		warning = "ukuran bloomfilter tidak valid"
	} else {
		warning = fmt.Sprintf("%s ≈ %.0f MB RAM (dua bitfield bergantian, 2× bloomfilter-size)", size, float64(estimate)/(1024*1024))
	}
	safe := s.safeSearchOK()
	module := strings.TrimSpace(string(render.ModuleConfig(st)))
	if i := strings.Index(module, "module-config:"); i >= 0 {
		module = module[i:]
	}
	return optionsView{Options: opts, DraftRevision: rev, SNMPCommunity: mask, SNMPCommunityMasked: mask, SNMPCommunitySet: secret != "", Engine: map[string]any{"supported": supported, "version": version, "filter_database": filter, "bloomfilter": bloom, "details": details}, SafeSearch: map[string]any{"supported": safe, "reason": map[bool]string{true: "", false: "SafeSearch RPZ tidak tersedia"}[safe]}, Bloomfilter: map[string]any{"supported": bloom, "memory_bytes": bytes, "memory_estimate_bytes": estimate, "memory_warning": warning, "defaults": map[string]string{"bloomfilter_size": "256m", "bloomfilter_interval": "86400", "bloomfilter_threshold": "200", "bloomfilter_ratelimit": "1000"}}, BloomfilterSupported: bloom, SafeSearchSupported: safe, ModuleConfig: module, SmartDNSRunning: smartDNSRunning()}
}
func (s *Server) handleGetOptions(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	st, e := configstate.Load(r.Context(), s.DB)
	if e != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal memuat opsi")
		return
	}
	rev, _ := configstate.DraftRevision(r.Context(), s.DB)
	out := s.optionsData(r.Context(), st, rev)
	if !authz.Require(sess.Role, authz.PermDNSWrite) && out.Options["smartdns_config"] != "" {
		// A pasted smartdns.conf can hold proxy logins, also in its comments.
		out.Options["smartdns_config"] = "# disembunyikan untuk peran viewer"
	}
	httpx.WriteData(w, 200, out, nil)
}
func (s *Server) handlePutOptions(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var rawBody json.RawMessage
	if err := httpx.DecodeJSON(r, &rawBody); err != nil {
		httpx.WriteProblem(w, 400, "bad_request", "permintaan tidak valid")
		return
	}
	body, err := decodeUniqueObject(rawBody)
	if err != nil {
		httpx.WriteProblem(w, 400, "bad_request", "permintaan tidak valid")
		return
	}
	updates := map[string]string{}
	if raw, ok := body["options"]; ok {
		nested, nestedErr := decodeUniqueObject(raw)
		if len(raw) == 0 || raw[0] != '{' || nestedErr != nil || nested == nil {
			httpx.WriteProblem(w, 400, "bad_request", "options harus berupa objek")
			return
		}
		for k, v := range nested {
			if k == "options" || k == "snmp_community_clear" {
				httpx.WriteProblemExtra(w, 400, "bad_request", "opsi duplikat", map[string]any{"field": k})
				return
			}
			if _, exists := body[k]; exists {
				httpx.WriteProblemExtra(w, 400, "bad_request", "opsi duplikat", map[string]any{"field": k})
				return
			}
			body[k] = v
		}
	}
	clear := false
	if raw, ok := body["snmp_community_clear"]; ok {
		if err := json.Unmarshal(raw, &clear); err != nil {
			httpx.WriteProblem(w, 400, "bad_request", "snmp_community_clear harus berupa boolean")
			return
		}
	}
	for k, raw := range body {
		if k == "options" || k == "snmp_community_clear" {
			continue
		}
		allowed := k == "snmp_community"
		for _, x := range optionKeys {
			if x == k {
				allowed = true
			}
		}
		if !allowed {
			httpx.WriteProblemExtra(w, 422, "validation_error", "opsi tidak dikenal", map[string]any{"field": k})
			return
		}
		var value string
		if boolOptions[k] {
			var b bool
			if json.Unmarshal(raw, &b) == nil {
				if b {
					value = "yes"
				} else {
					value = "no"
				}
			} else if json.Unmarshal(raw, &value) != nil {
				httpx.WriteProblemExtra(w, 422, "validation_error", "nilai boolean tidak valid", map[string]any{"field": k})
				return
			} else {
				value = strings.ToLower(strings.TrimSpace(value))
				switch value {
				case "true", "1", "on", "yes":
					value = "yes"
				case "false", "0", "off", "no":
					value = "no"
				default:
					httpx.WriteProblemExtra(w, 422, "validation_error", "nilai boolean tidak valid", map[string]any{"field": k})
					return
				}
			}
		} else if json.Unmarshal(raw, &value) != nil {
			httpx.WriteProblemExtra(w, 422, "validation_error", "nilai harus berupa string", map[string]any{"field": k})
			return
		}
		if k == "snmp_community" && value == "********" {
			continue
		}
		updates[k] = value
	}
	if clear {
		updates["snmp_community"] = ""
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	st, err := configstate.LoadTx(r.Context(), m.tx)
	if err != nil {
		httpx.WriteProblem(w, 500, "internal_error", "gagal memuat opsi")
		return
	}
	bloomChanged := false
	for k, v := range updates {
		if strings.HasPrefix(k, "bloomfilter_") && v != st.Settings[k] {
			bloomChanged = true
		}
	}
	for k, v := range updates {
		st.Settings[k] = v
	}
	if st.Settings["safesearch"] == "yes" && !s.safeSearchOK() {
		httpx.WriteProblemExtra(w, 422, "validation_error", "SafeSearch RPZ tidak tersedia", map[string]any{"field": "safesearch"})
		return
	}
	if bloomChanged {
		if s.Engine == nil {
			httpx.WriteProblem(w, 503, "engine_unavailable", "status dukungan engine Unbound tidak tersedia")
			return
		}
		sup, e := s.Engine.Check(r.Context())
		if e != nil || !sup.Bloomfilter {
			httpx.WriteProblem(w, 422, "engine_unsupported", "engine Unbound tidak mendukung bloomfilter")
			return
		}
	}
	if _, err = render.Render(st, s.Paths); err != nil {
		field := "options"
		for k := range updates {
			if strings.Contains(err.Error(), k) {
				field = k
				break
			}
		}
		httpx.WriteProblemExtra(w, 422, "validation_error", "opsi tidak valid", map[string]any{"field": field, "detail": err.Error()})
		return
	}
	for k, v := range updates {
		if _, err = m.tx.ExecContext(r.Context(), `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v); err != nil {
			httpx.WriteProblem(w, 500, "internal_error", "gagal menyimpan opsi")
			return
		}
	}
	rev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "options.update", "options", "", "perbarui opsi DNS", "", "ok")
	httpx.WriteData(w, 200, s.optionsData(r.Context(), st, rev), nil)
}

func decodeUniqueObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("expected object")
	}
	obj := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err = dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("invalid object key")
		}
		if _, exists := obj[key]; exists {
			return nil, fmt.Errorf("duplicate key: %s", key)
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return nil, err
		}
		obj[key] = value
	}
	if _, err = dec.Token(); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return obj, nil
}
