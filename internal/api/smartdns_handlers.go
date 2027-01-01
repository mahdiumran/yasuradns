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

// handleTestSmartDNS asks every upstream in the list directly, without saving it.
func (s *Server) handleTestSmartDNS(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Servers string `json:"servers"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	servers, err := render.SmartDNSServers(body.Servers)
	if err != nil {
		httpx.WriteProblemExtra(w, http.StatusUnprocessableEntity, "validation_error", err.Error(), map[string]any{"field": "smartdns_servers"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), smartDNSProbeTimeout)
	defer cancel()
	out := make([]smartDNSUpstreamStatus, len(servers))
	var wg sync.WaitGroup
	for i, server := range servers {
		wg.Go(func() { out[i] = probeSmartDNSUpstream(ctx, server, nil) })
	}
	wg.Wait()
	httpx.WriteData(w, http.StatusOK, map[string]any{"upstreams": out}, nil)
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
	case "quic":
		// The standard library has no public QUIC client.
		res.Status, res.Error = "unsupported", "QUIC tidak bisa dicek dari panel"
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
