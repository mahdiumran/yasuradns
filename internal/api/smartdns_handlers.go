package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/httpx"
	"yasuradns/internal/render"

	"github.com/miekg/dns"
)

const smartDNSProbeTimeout = 4 * time.Second

type smartDNSUpstreamStatus struct {
	Server    string `json:"server"`
	Status    string `json:"status"` // ok|error|unsupported
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

func (s *Server) handleSmartDNSDirectives(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	httpx.WriteData(w, http.StatusOK, map[string]any{"directives": render.SmartDNSDirectives, "ignored": render.SmartDNSIgnored}, nil)
}

// handlePreviewSmartDNS shows the form as configuration lines, a starting point
// for editing them directly.
func (s *Server) handlePreviewSmartDNS(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Options map[string]string `json:"options"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	config, err := render.SmartDNSFormConfig(body.Options)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"config": config}, nil)
}

// handleTestSmartDNS asks every upstream directly, without saving anything: the
// servers field of the form, or the server lines of a full config.
func (s *Server) handleTestSmartDNS(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Servers string `json:"servers"`
		Config  string `json:"config"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	parse, list := render.SmartDNSServers, body.Servers
	if body.Config != "" {
		parse, list = render.SmartDNSConfigServers, body.Config
	}
	servers, err := parse(list)
	if err != nil {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), map[string]any{"field": "smartdns_servers"})
		return
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"upstreams": probeSmartDNSUpstreams(r.Context(), servers)}, nil)
}

func probeSmartDNSUpstreams(ctx context.Context, servers []string) []smartDNSUpstreamStatus {
	ctx, cancel := context.WithTimeout(ctx, smartDNSProbeTimeout)
	defer cancel()
	out := make([]smartDNSUpstreamStatus, len(servers))
	var wg sync.WaitGroup
	for i, server := range servers {
		wg.Go(func() { out[i] = probeSmartDNSUpstream(ctx, server, nil) })
	}
	wg.Wait()
	return out
}

// smartDNSUnsupported: the standard library has no public QUIC client, which
// HTTP/3 uses too.
func smartDNSUnsupported(server string) bool {
	return strings.HasPrefix(server, "quic://") || strings.HasPrefix(server, "h3://")
}

// probeSmartDNSUpstream takes an address as returned by render.SmartDNSServers.
// tlsConfig is nil outside tests.
func probeSmartDNSUpstream(ctx context.Context, server string, tlsConfig *tls.Config) smartDNSUpstreamStatus {
	res := smartDNSUpstreamStatus{Server: server, Status: "error"}
	u := &url.URL{Scheme: "udp", Host: server}
	if parsed, err := url.Parse(server); err == nil && parsed.Host != "" {
		u = parsed
	}
	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeNS)
	start := time.Now()
	var answer *dns.Msg
	var err error
	name := u.Fragment // TLS server name, when the address alone is not enough
	u.Fragment = ""
	if name == "" {
		name = u.Hostname()
	}
	if tlsConfig == nil {
		tlsConfig = &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
	}
	switch u.Scheme {
	case "quic", "h3": // see smartDNSUnsupported
		res.Status, res.Error = "unsupported", "QUIC dan HTTP/3 tidak bisa dicek dari panel"
		return res
	case "https":
		answer, err = exchangeDoH(ctx, u.String(), q, tlsConfig)
	default:
		network, port := map[string]string{"udp": "udp", "tcp": "tcp", "tls": "tcp-tls"}[u.Scheme], u.Port()
		if port == "" {
			port = defaultUpstreamPort
			if u.Scheme == "tls" {
				port = defaultDoTPort
			}
		}
		client := &dns.Client{Net: network, Timeout: smartDNSProbeTimeout, TLSConfig: tlsConfig}
		answer, _, err = client.ExchangeContext(ctx, q, net.JoinHostPort(u.Hostname(), port))
	}
	res.LatencyMS = time.Since(start).Milliseconds()
	var netErr net.Error
	switch {
	case errors.As(err, &netErr) && netErr.Timeout():
		res.Error = "tidak menjawab dalam 4 detik"
	case errors.Is(err, syscall.ECONNREFUSED):
		res.Error = "koneksi ditolak"
	case err != nil:
		res.Error = err.Error()
	case answer.Rcode != dns.RcodeSuccess:
		// Reachable, but refusing or failing means SmartDNS gets no answers either.
		res.Error = "server menjawab " + dns.RcodeToString[answer.Rcode]
	default:
		res.Status = "ok"
	}
	return res
}

func exchangeDoH(ctx context.Context, target string, q *dns.Msg, tlsConfig *tls.Config) (*dns.Msg, error) {
	q.Id = 0 // RFC 8484
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server menjawab HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, err
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(raw); err != nil {
		return nil, fmt.Errorf("jawaban bukan DNS: %w", err)
	}
	return answer, nil
}
