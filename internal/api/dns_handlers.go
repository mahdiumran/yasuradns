package api

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/httpx"
	"yasuradns/internal/protection"

	"github.com/miekg/dns"
)

const (
	maxForwarderUpstreams = 16
	maxParentResolvers    = 16
	maxHostNames          = 64
	defaultUpstreamPort   = "53"
	defaultDoTPort        = "853"
)

// Same hostname rules the renderer applies before writing Unbound config.
var dnsHostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

func validDNSHostname(s string) bool {
	return len(s) <= 253 && dnsHostnamePattern.MatchString(s)
}

// ---------- forwarder helpers ----------

func normalizeForwarderZone(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("zone forwarder wajib diisi")
	}
	if s == "." {
		return ".", nil
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("zone forwarder tidak valid: %q", raw)
	}
	d, err := protection.NormalizeDomain(s)
	if err != nil {
		return "", fmt.Errorf("zone forwarder tidak valid: %q", raw)
	}
	if !validDNSHostname(d) {
		return "", fmt.Errorf("zone forwarder tidak valid: %q", raw)
	}
	return d, nil
}

type forwarderUpstream struct {
	TLS        bool
	Host       string
	Port       string
	ServerName string
	HasPort    bool
}

func (u forwarderUpstream) canonical() string {
	if u.TLS {
		host := u.Host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		s := "tls://" + host + ":" + u.Port
		if u.ServerName != "" {
			s += "#" + u.ServerName
		}
		return s
	}
	if !u.HasPort {
		return u.Host
	}
	return net.JoinHostPort(u.Host, u.Port)
}

func (u forwarderUpstream) key() string {
	port := u.Port
	if port == "" {
		if u.TLS {
			port = defaultDoTPort
		} else {
			port = defaultUpstreamPort
		}
	}
	if u.TLS {
		return "tls:" + net.JoinHostPort(u.Host, port) + "#" + u.ServerName
	}
	return "udp:" + net.JoinHostPort(u.Host, port)
}

func validUpstreamPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func parseForwarderUpstream(raw string) (forwarderUpstream, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return forwarderUpstream{}, errors.New("upstream wajib diisi")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return forwarderUpstream{}, fmt.Errorf("upstream tidak valid: %q", raw)
	}
	if strings.HasPrefix(strings.ToLower(s), "tls://") {
		return parseTLSForwarderUpstream(s)
	}
	return parsePlainForwarderUpstream(s)
}

func parsePlainForwarderUpstream(s string) (forwarderUpstream, error) {
	if i := strings.LastIndex(s, "#"); i >= 0 {
		if i == 0 || i == len(s)-1 {
			return forwarderUpstream{}, fmt.Errorf("upstream tidak valid: %q", s)
		}
		host, port := s[:i], s[i+1:]
		return plainUpstream(host, port, true, s)
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		return plainUpstream(host, port, true, s)
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		host, port := s[:i], s[i+1:]
		return plainUpstream(host, port, true, s)
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return forwarderUpstream{}, fmt.Errorf("upstream tidak valid: %q", s)
	}
	return forwarderUpstream{Host: ip.String(), Port: defaultUpstreamPort}, nil
}

func plainUpstream(host, port string, hasPort bool, raw string) (forwarderUpstream, error) {
	ip := net.ParseIP(host)
	if ip == nil {
		return forwarderUpstream{}, fmt.Errorf("upstream harus berupa alamat IP: %q", raw)
	}
	if !validUpstreamPort(port) {
		return forwarderUpstream{}, fmt.Errorf("port upstream tidak valid: %q", raw)
	}
	return forwarderUpstream{Host: ip.String(), Port: port, HasPort: hasPort}, nil
}

func parseTLSForwarderUpstream(s string) (forwarderUpstream, error) {
	rest := s[len("tls://"):]
	if rest == "" || strings.ContainsAny(rest, " \t\r\n/\\") {
		return forwarderUpstream{}, fmt.Errorf("upstream DoT tidak valid: %q", s)
	}
	serverName := ""
	if i := strings.Index(rest, "#"); i >= 0 {
		serverName = rest[i+1:]
		rest = rest[:i]
	}
	host, port := "", ""
	if i := strings.LastIndex(rest, "@"); i > 0 {
		host, port = rest[:i], rest[i+1:]
	} else if h, p, err := net.SplitHostPort(rest); err == nil {
		host, port = h, p
	} else {
		host = rest
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if port == "" && serverName != "" && validUpstreamPort(serverName) {
		// tls://ip#port is accepted as a compact port form. A numeric
		// server name is not meaningful for certificate verification.
		port, serverName = serverName, ""
	}
	if port == "" {
		port = defaultDoTPort
	}
	if !validUpstreamPort(port) {
		return forwarderUpstream{}, fmt.Errorf("port upstream DoT tidak valid: %q", s)
	}
	if net.ParseIP(host) == nil {
		return forwarderUpstream{}, fmt.Errorf("upstream DoT harus berupa alamat IP: %q", s)
	}
	if serverName != "" && !validDNSHostname(serverName) {
		return forwarderUpstream{}, fmt.Errorf("server name DoT tidak valid: %q", serverName)
	}
	return forwarderUpstream{TLS: true, Host: net.ParseIP(host).String(), Port: port, ServerName: serverName, HasPort: true}, nil
}

// validateForwarderUpstreams returns canonical upstreams and the index of the
// first offending item (-1 when the error is not item-specific).
func validateForwarderUpstreams(raw []string) ([]string, int, error) {
	if len(raw) == 0 {
		return nil, -1, errors.New("minimal satu upstream diperlukan")
	}
	if len(raw) > maxForwarderUpstreams {
		return nil, -1, fmt.Errorf("maksimal %d upstream", maxForwarderUpstreams)
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for i, r := range raw {
		u, err := parseForwarderUpstream(r)
		if err != nil {
			return nil, i, err
		}
		k := u.key()
		if seen[k] {
			return nil, i, fmt.Errorf("upstream duplikat: %s", u.canonical())
		}
		seen[k] = true
		out = append(out, u.canonical())
	}
	return out, -1, nil
}

func (s *Server) listForwarders(ctx context.Context) ([]configstate.ForwarderZone, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, upstreams_json, note FROM forwarder_zones`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]configstate.ForwarderZone, 0)
	for rows.Next() {
		var z configstate.ForwarderZone
		if err := rows.Scan(&z.ID, &z.Name, &z.UpstreamsJSON, &z.Note); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(z.UpstreamsJSON), &z.Upstreams)
		if z.Upstreams == nil {
			z.Upstreams = []string{}
		}
		// Rows saved by older versions use ip@port; show them as ip:port.
		for i, raw := range z.Upstreams {
			if u, err := parseForwarderUpstream(raw); err == nil {
				z.Upstreams[i] = u.canonical()
			}
		}
		out = append(out, z)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := normalizeForwarderZone(out[i].Name)
		b, _ := normalizeForwarderZone(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Server) writeForwarderList(w http.ResponseWriter, status int, rev int64) {
	list, err := s.listForwarders(context.Background())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat forwarder")
		return
	}
	httpx.WriteData(w, status, map[string]any{"forwarders": list, "draft_revision": rev}, nil)
}

func (s *Server) handleGetForwarders(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	list, err := s.listForwarders(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat forwarder")
		return
	}
	rev, _ := configstate.DraftRevision(r.Context(), s.DB)
	httpx.WriteData(w, http.StatusOK, map[string]any{"forwarders": list, "draft_revision": rev}, nil)
}

func (s *Server) handleCreateForwarder(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Name      string   `json:"name"`
		Upstreams []string `json:"upstreams"`
		Note      string   `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	name, err := normalizeForwarderZone(body.Name)
	if err != nil {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), map[string]any{"field": "name"})
		return
	}
	upstreams, idx, err := validateForwarderUpstreams(body.Upstreams)
	if err != nil {
		extra := map[string]any{"field": "upstreams"}
		if idx >= 0 {
			extra["index"] = idx
		}
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), extra)
		return
	}
	upstreamsJSON, _ := json.Marshal(upstreams)

	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var existing int64
	err = m.tx.QueryRowContext(ctx, `SELECT id FROM forwarder_zones WHERE name=?`, name).Scan(&existing)
	if err == nil {
		httpx.WriteProblemExtra(w, http.StatusConflict, "duplicate_entry", "zone forwarder sudah ada: "+name, map[string]any{"field": "name", "name": name})
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa forwarder")
		return
	}
	res, err := m.tx.ExecContext(ctx, `INSERT INTO forwarder_zones(name, upstreams_json, note) VALUES(?,?,?)`, name, string(upstreamsJSON), strings.TrimSpace(body.Note))
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan forwarder")
		return
	}
	id, _ := res.LastInsertId()
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "forwarders.create", "forwarder", strconv.FormatInt(id, 10), "tambah forwarder "+name, "", "ok")
	s.writeForwarderList(w, http.StatusCreated, newRev)
}

func (s *Server) handlePatchForwarder(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id forwarder tidak valid")
		return
	}
	var body struct {
		Name      *string   `json:"name"`
		Upstreams *[]string `json:"upstreams"`
		Note      *string   `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if body.Name == nil && body.Upstreams == nil && body.Note == nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "tidak ada perubahan")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var cur struct {
		name      string
		upstreams string
		note      string
	}
	err = m.tx.QueryRowContext(ctx, `SELECT name, upstreams_json, note FROM forwarder_zones WHERE id=?`, id).Scan(&cur.name, &cur.upstreams, &cur.note)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "forwarder tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat forwarder")
		return
	}
	name := cur.name
	if body.Name != nil {
		name, err = normalizeForwarderZone(*body.Name)
		if err != nil {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), map[string]any{"field": "name"})
			return
		}
	}
	upstreams := []string{}
	_ = json.Unmarshal([]byte(cur.upstreams), &upstreams)
	if upstreams == nil {
		upstreams = []string{}
	}
	if body.Upstreams != nil {
		var idx int
		upstreams, idx, err = validateForwarderUpstreams(*body.Upstreams)
		if err != nil {
			extra := map[string]any{"field": "upstreams"}
			if idx >= 0 {
				extra["index"] = idx
			}
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), extra)
			return
		}
	}
	if name != cur.name {
		var n int
		if err := m.tx.QueryRowContext(ctx, `SELECT count(*) FROM forwarder_zones WHERE name=? AND id<>?`, name, id).Scan(&n); err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa forwarder")
			return
		}
		if n > 0 {
			httpx.WriteProblemExtra(w, http.StatusConflict, "duplicate_entry", "zone forwarder sudah ada: "+name, map[string]any{"field": "name", "name": name})
			return
		}
	}
	note := cur.note
	if body.Note != nil {
		note = strings.TrimSpace(*body.Note)
	}
	upstreamsJSON, _ := json.Marshal(upstreams)
	if _, err := m.tx.ExecContext(ctx, `UPDATE forwarder_zones SET name=?, upstreams_json=?, note=? WHERE id=?`, name, string(upstreamsJSON), note, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui forwarder")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "forwarders.update", "forwarder", strconv.FormatInt(id, 10), "ubah forwarder "+name, "", "ok")
	s.writeForwarderList(w, http.StatusOK, newRev)
}

func (s *Server) handleDeleteForwarder(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id forwarder tidak valid")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	var name string
	err = m.tx.QueryRowContext(r.Context(), `SELECT name FROM forwarder_zones WHERE id=?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "forwarder tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat forwarder")
		return
	}
	if _, err := m.tx.ExecContext(r.Context(), `DELETE FROM forwarder_zones WHERE id=?`, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menghapus forwarder")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "forwarders.delete", "forwarder", strconv.FormatInt(id, 10), "hapus forwarder "+name, "", "ok")
	s.writeForwarderList(w, http.StatusOK, newRev)
}

type forwarderProbeResult struct {
	OK        bool
	Latency   time.Duration
	RCode     string
	ErrorText string
}

// package-level so tests can inject a deterministic probe without network I/O.
var probeForwarderUpstream = defaultProbeForwarderUpstream

func defaultProbeForwarderUpstream(ctx context.Context, u forwarderUpstream, timeout time.Duration) forwarderProbeResult {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeNS)
	client := &dns.Client{Net: "udp", Timeout: timeout}
	if u.TLS {
		client.Net = "tcp-tls"
		serverName := u.ServerName
		if serverName == "" {
			serverName = u.Host
		}
		client.TLSConfig = &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	}
	start := time.Now()
	resp, _, err := client.ExchangeContext(qctx, m, net.JoinHostPort(u.Host, u.Port))
	elapsed := time.Since(start)
	out := forwarderProbeResult{Latency: elapsed}
	if err != nil {
		out.ErrorText = err.Error()
		return out
	}
	if resp == nil {
		out.ErrorText = "resolver tidak memberikan jawaban"
		return out
	}
	out.OK = true
	out.RCode = dns.RcodeToString[resp.Rcode]
	if out.RCode == "" {
		out.RCode = fmt.Sprintf("RCODE%d", resp.Rcode)
	}
	return out
}

func (s *Server) handleTestForwarder(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Upstream string `json:"upstream"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	u, err := parseForwarderUpstream(body.Upstream)
	if err != nil {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), map[string]any{"field": "upstream", "value": strings.TrimSpace(body.Upstream)})
		return
	}
	res := probeForwarderUpstream(r.Context(), u, 3*time.Second)
	data := map[string]any{
		"ok":         res.OK,
		"latency_ms": res.Latency.Milliseconds(),
		"upstream":   u.canonical(),
	}
	if res.ErrorText != "" {
		data["error"] = res.ErrorText
	}
	if res.RCode != "" {
		data["rcode"] = res.RCode
	}
	httpx.WriteData(w, http.StatusOK, data, nil)
}

// ---------- resolver helpers ----------

type parentResolverSpec struct {
	Host    string
	Port    string
	HasPort bool
}

func (p parentResolverSpec) canonical() string {
	if !p.HasPort {
		return p.Host
	}
	return net.JoinHostPort(p.Host, p.Port)
}

func (p parentResolverSpec) key() string {
	port := p.Port
	if port == "" {
		port = defaultUpstreamPort
	}
	return net.JoinHostPort(p.Host, port)
}

func parseParentResolverAddr(raw string) (parentResolverSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parentResolverSpec{}, errors.New("alamat resolver wajib diisi")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return parentResolverSpec{}, fmt.Errorf("alamat resolver tidak valid: %q", raw)
	}
	if i := strings.LastIndex(s, "#"); i >= 0 {
		if i == 0 || i == len(s)-1 {
			return parentResolverSpec{}, fmt.Errorf("alamat resolver tidak valid: %q", raw)
		}
		host, port := s[:i], s[i+1:]
		return parentResolver(host, port, true, raw)
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		return parentResolver(host, port, true, raw)
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		host, port := s[:i], s[i+1:]
		return parentResolver(host, port, true, raw)
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return parentResolverSpec{}, fmt.Errorf("alamat resolver tidak valid: %q", raw)
	}
	return parentResolverSpec{Host: ip.String()}, nil
}

func parentResolver(host, port string, hasPort bool, raw string) (parentResolverSpec, error) {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	ip := net.ParseIP(host)
	if ip == nil {
		return parentResolverSpec{}, fmt.Errorf("resolver harus berupa alamat IP: %q", raw)
	}
	if !validUpstreamPort(port) {
		return parentResolverSpec{}, fmt.Errorf("port resolver tidak valid: %q", raw)
	}
	return parentResolverSpec{Host: ip.String(), Port: port, HasPort: hasPort}, nil
}

func validateParentResolvers(raw []string) ([]string, int, error) {
	if len(raw) > maxParentResolvers {
		return nil, -1, fmt.Errorf("maksimal %d resolver", maxParentResolvers)
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for i, r := range raw {
		p, err := parseParentResolverAddr(r)
		if err != nil {
			return nil, i, err
		}
		k := p.key()
		if seen[k] {
			return nil, i, fmt.Errorf("resolver duplikat: %s", p.canonical())
		}
		seen[k] = true
		out = append(out, p.canonical())
	}
	return out, -1, nil
}

func (s *Server) listResolvers(ctx context.Context) ([]configstate.ParentResolver, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, addr, sort FROM parent_resolvers ORDER BY sort, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]configstate.ParentResolver, 0)
	for rows.Next() {
		var x configstate.ParentResolver
		if err := rows.Scan(&x.ID, &x.Addr, &x.Sort); err != nil {
			return nil, err
		}
		if p, err := parseParentResolverAddr(x.Addr); err == nil {
			x.Addr = p.canonical()
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Server) handleGetResolvers(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	list, err := s.listResolvers(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat resolver")
		return
	}
	rev, _ := configstate.DraftRevision(r.Context(), s.DB)
	httpx.WriteData(w, http.StatusOK, map[string]any{"resolvers": list, "draft_revision": rev}, nil)
}

func (s *Server) handlePutResolvers(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Resolvers []struct {
			Addr string `json:"addr"`
		} `json:"resolvers"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	raw := make([]string, 0, len(body.Resolvers))
	for _, x := range body.Resolvers {
		raw = append(raw, x.Addr)
	}
	addrs, idx, err := validateParentResolvers(raw)
	if err != nil {
		extra := map[string]any{"field": "resolvers"}
		if idx >= 0 {
			extra["index"] = idx
		}
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), extra)
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	if _, err := m.tx.ExecContext(ctx, `DELETE FROM parent_resolvers`); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan resolver")
		return
	}
	for i, addr := range addrs {
		if _, err := m.tx.ExecContext(ctx, `INSERT INTO parent_resolvers(addr, sort) VALUES(?,?)`, addr, i); err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan resolver")
			return
		}
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "resolvers.update", "resolvers", "", fmt.Sprintf("perbarui %d resolver", len(addrs)), "", "ok")
	list, err := s.listResolvers(ctx)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat resolver")
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"resolvers": list, "draft_revision": newRev}, nil)
}

// ---------- hosts helpers ----------

func normalizeHostIP(raw string) (string, string, error) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return "", "", fmt.Errorf("alamat IP tidak valid: %q", raw)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), "v4", nil
	}
	return ip.String(), "v6", nil
}

func normalizeHostName(raw string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(raw))
	n = strings.TrimSuffix(n, ".")
	if n == "" {
		return "", errors.New("nama host wajib diisi")
	}
	if !validDNSHostname(n) {
		return "", fmt.Errorf("nama host tidak valid: %q", raw)
	}
	return n, nil
}

func normalizeHostNames(raw []string) ([]string, int, error) {
	if len(raw) == 0 {
		return nil, -1, errors.New("minimal satu nama host diperlukan")
	}
	if len(raw) > maxHostNames {
		return nil, -1, fmt.Errorf("maksimal %d nama host", maxHostNames)
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for i, r := range raw {
		n, err := normalizeHostName(r)
		if err != nil {
			return nil, i, err
		}
		if seen[n] {
			return nil, i, fmt.Errorf("nama host duplikat: %s", n)
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, -1, nil
}

func (s *Server) hostNamesInUse(ctx context.Context, tx *sql.Tx, excludeID int64) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT names_json FROM hosts_entries WHERE id<>?`, excludeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := map[string]bool{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var names []string
		_ = json.Unmarshal([]byte(raw), &names)
		for _, n := range names {
			n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
			if n != "" {
				used[n] = true
			}
		}
	}
	return used, rows.Err()
}

func (s *Server) listHosts(ctx context.Context) ([]configstate.HostEntry, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, ip, family, names_json, note FROM hosts_entries`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]configstate.HostEntry, 0)
	for rows.Next() {
		var h configstate.HostEntry
		var nj string
		if err := rows.Scan(&h.ID, &h.IP, &h.Family, &nj, &h.Note); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(nj), &h.Names)
		if h.Names == nil {
			h.Names = []string{}
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Server) writeHostList(w http.ResponseWriter, status int, rev int64) {
	list, err := s.listHosts(context.Background())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat hosts")
		return
	}
	httpx.WriteData(w, status, map[string]any{"hosts": list, "draft_revision": rev}, nil)
}

func (s *Server) handleGetHosts(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	list, err := s.listHosts(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat hosts")
		return
	}
	rev, _ := configstate.DraftRevision(r.Context(), s.DB)
	httpx.WriteData(w, http.StatusOK, map[string]any{"hosts": list, "draft_revision": rev}, nil)
}

func (s *Server) handleCreateHost(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		IP    string   `json:"ip"`
		Names []string `json:"names"`
		Note  string   `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	ip, family, err := normalizeHostIP(body.IP)
	if err != nil {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), map[string]any{"field": "ip"})
		return
	}
	names, idx, err := normalizeHostNames(body.Names)
	if err != nil {
		extra := map[string]any{"field": "names"}
		if idx >= 0 {
			extra["index"] = idx
			extra["name"] = strings.TrimSpace(body.Names[idx])
		}
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), extra)
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	used, err := s.hostNamesInUse(ctx, m.tx, 0)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa hosts")
		return
	}
	for _, n := range names {
		if used[n] {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "nama host duplikat: "+n, map[string]any{"field": "names", "name": n})
			return
		}
	}
	namesJSON, _ := json.Marshal(names)
	res, err := m.tx.ExecContext(ctx, `INSERT INTO hosts_entries(ip, family, names_json, note) VALUES(?,?,?,?)`, ip, family, string(namesJSON), strings.TrimSpace(body.Note))
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menyimpan hosts")
		return
	}
	id, _ := res.LastInsertId()
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "hosts.create", "host", strconv.FormatInt(id, 10), "tambah host "+ip, "", "ok")
	s.writeHostList(w, http.StatusCreated, newRev)
}

func (s *Server) handlePatchHost(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id host tidak valid")
		return
	}
	var body struct {
		IP    *string   `json:"ip"`
		Names *[]string `json:"names"`
		Note  *string   `json:"note"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	if body.IP == nil && body.Names == nil && body.Note == nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "tidak ada perubahan")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	ctx := r.Context()
	var cur configstate.HostEntry
	var namesJSON string
	err = m.tx.QueryRowContext(ctx, `SELECT ip, family, names_json, note FROM hosts_entries WHERE id=?`, id).Scan(&cur.IP, &cur.Family, &namesJSON, &cur.Note)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "host tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat hosts")
		return
	}
	ip, family := cur.IP, cur.Family
	if body.IP != nil {
		var ierr error
		ip, family, ierr = normalizeHostIP(*body.IP)
		if ierr != nil {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", ierr.Error(), map[string]any{"field": "ip"})
			return
		}
	}
	names := []string{}
	_ = json.Unmarshal([]byte(namesJSON), &names)
	if names == nil {
		names = []string{}
	}
	if body.Names != nil {
		var idx int
		names, idx, err = normalizeHostNames(*body.Names)
		if err != nil {
			extra := map[string]any{"field": "names"}
			if idx >= 0 {
				extra["index"] = idx
				extra["name"] = strings.TrimSpace((*body.Names)[idx])
			}
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), extra)
			return
		}
	}
	used, err := s.hostNamesInUse(ctx, m.tx, id)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memeriksa hosts")
		return
	}
	for _, n := range names {
		if used[n] {
			httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", "nama host duplikat: "+n, map[string]any{"field": "names", "name": n})
			return
		}
	}
	note := cur.Note
	if body.Note != nil {
		note = strings.TrimSpace(*body.Note)
	}
	nj, _ := json.Marshal(names)
	if _, err := m.tx.ExecContext(ctx, `UPDATE hosts_entries SET ip=?, family=?, names_json=?, note=? WHERE id=?`, ip, family, string(nj), note, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memperbarui hosts")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "hosts.update", "host", strconv.FormatInt(id, 10), "ubah host "+ip, "", "ok")
	s.writeHostList(w, http.StatusOK, newRev)
}

func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "id host tidak valid")
		return
	}
	m, ok := s.beginDraftMutation(w, r)
	if !ok {
		return
	}
	defer m.tx.Rollback()
	var ip string
	err = m.tx.QueryRowContext(r.Context(), `SELECT ip FROM hosts_entries WHERE id=?`, id).Scan(&ip)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "host tidak ditemukan")
		return
	}
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat hosts")
		return
	}
	if _, err := m.tx.ExecContext(r.Context(), `DELETE FROM hosts_entries WHERE id=?`, id); err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal menghapus hosts")
		return
	}
	newRev, ok := s.finishDraftMutation(w, r, m)
	if !ok {
		return
	}
	s.audit(r, sess, "hosts.delete", "host", strconv.FormatInt(id, 10), "hapus host "+ip, "", "ok")
	s.writeHostList(w, http.StatusOK, newRev)
}
