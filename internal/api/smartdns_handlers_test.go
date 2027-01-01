package api

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestProbeSmartDNSUpstream(t *testing.T) {
	rcode := dns.RcodeSuccess
	reply := func(q *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(q, rcode) }
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(reply(q)) })
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if r.URL.Path != "/dns-query" || q.Unpack(raw) != nil {
			http.NotFound(w, r)
			return
		}
		out, _ := reply(q).Pack()
		_, _ = w.Write(out)
	}))
	t.Cleanup(doh.Close)
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	_ = closed.Close()

	check := func(server, want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		got := probeSmartDNSUpstream(ctx, server, &tls.Config{InsecureSkipVerify: true})
		if got.Status != want || (got.Error == "") != (want == "ok") {
			t.Errorf("%s: %+v", server, got)
		}
	}
	check(pc.LocalAddr().String(), "ok")
	check("tcp://"+ln.Addr().String(), "ok")
	check(doh.URL+"/dns-query", "ok")
	check(doh.URL+"/other", "error")
	check("tcp://"+closed.Addr().String(), "error")
	check("tls://"+closed.Addr().String(), "error")
	check("quic://9.9.9.9", "unsupported")
	rcode = dns.RcodeRefused
	check(pc.LocalAddr().String(), "error")
}

func TestSmartDNSTestValidatesServers(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, http.MethodPost, "/api/smartdns/test", map[string]any{"servers": "127.0.0.1:53"}, nil)
	if status != http.StatusUnprocessableEntity || !strings.Contains(env["detail"].(string), "server ini sendiri") {
		t.Fatalf("status=%d env=%v", status, env)
	}
}
