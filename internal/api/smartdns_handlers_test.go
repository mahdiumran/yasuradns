package api

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/render"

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

func TestSmartDNSPreviewAndDirectives(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	status, env := e.do(t, http.MethodPost, "/api/smartdns/preview", map[string]any{"options": map[string]string{"smartdns_servers": "tls://9.9.9.9#dns.quad9.net 1.1.1.1"}}, nil)
	if status != 200 || !strings.Contains(env["data"].(map[string]any)["config"].(string), "server tls://9.9.9.9 -host-name dns.quad9.net\n") {
		t.Fatalf("preview: %d %v", status, env)
	}
	if status, _ = e.do(t, http.MethodPost, "/api/smartdns/preview", map[string]any{"options": map[string]string{"smartdns_servers": "x"}}, nil); status != 422 {
		t.Fatalf("bad preview: %d", status)
	}
	status, env = e.do(t, http.MethodGet, "/api/smartdns/directives", nil, nil)
	if d, _ := env["data"].(map[string]any)["directives"].([]any); status != 200 || len(d) < 50 {
		t.Fatalf("directives: %d %v", status, env)
	}
}

func TestSmartDNSMonitorHistory(t *testing.T) {
	e := newTestEnv(t, true, true)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(new(dns.Msg).SetReply(q)) })}
	go func() { _ = srv.ActivateAndServe() }()
	up, down := pc.LocalAddr().String(), "tcp://127.0.0.1:1"
	ctx, s := t.Context(), &Server{Deps: Deps{DB: e.db}, now: time.Now}
	start := time.Now().Truncate(smartDNSSlot).Add(-smartDNSSlot * (smartDNSSlots - 1))
	for _, at := range []time.Time{start.Add(time.Second), start.Add(2 * time.Second)} {
		if err := s.recordSmartDNSChecks(ctx, at, []string{up, down, "quic://192.0.2.1"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = srv.Shutdown()
	if err := s.recordSmartDNSChecks(ctx, time.Now(), []string{down}); err != nil {
		t.Fatal(err)
	}
	h, err := s.smartDNSHistory(ctx, up, start)
	if err != nil || h.Status != "ok" || h.OK != 2 || h.Total != 2 || h.Slots[0] != (smartDNSSlotCount{2, 2}) || h.CheckedAt == nil {
		t.Errorf("up: %+v %v", h, err)
	}
	h, err = s.smartDNSHistory(ctx, down, start)
	if err != nil || h.Status != "error" || h.Error != "koneksi ditolak" || h.OK != 0 || h.Total != 3 || h.Slots[smartDNSSlots-1].Total != 1 {
		t.Errorf("down: %+v %v", h, err)
	}
	if h, err = s.smartDNSHistory(ctx, "quic://192.0.2.1", start); err != nil || h.Status != "unsupported" || h.Total != 0 {
		t.Errorf("quic: %+v %v", h, err)
	}
	if h, err = s.smartDNSHistory(ctx, "192.0.2.9:53", start); err != nil || h.Status != "pending" {
		t.Errorf("new: %+v %v", h, err)
	}

	// Older rows go away, and SmartDNS that was never applied lists nothing.
	s.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if err := s.checkSmartDNS(ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := e.db.QueryRow(`SELECT count(*) FROM smartdns_checks`).Scan(&left); err != nil || left != 0 {
		t.Errorf("rows left: %d %v", left, err)
	}
	e.mustLogin(t, "admin", "dev-test-admin-password")
	if status, env := e.do(t, http.MethodGet, "/api/smartdns/upstreams", nil, nil); status != 200 || len(env["data"].(map[string]any)["upstreams"].([]any)) != 0 {
		t.Errorf("not enabled: %d %v", status, env)
	}
}

// With SmartDNS answering every domain DNSSEC is off already, so its switch
// changes no file and nothing is pending; otherwise it must be pending.
func TestDNSSECSwitchPending(t *testing.T) {
	for _, c := range []struct {
		mode    string
		pending bool
	}{{"all", false}, {"domains", true}} {
		e := newTestEnv(t, true, true)
		e.mustLogin(t, "admin", "dev-test-admin-password")
		put := func(opts map[string]any) map[string]any {
			_, env := e.do(t, http.MethodGet, "/api/options", nil, nil)
			rev := strconv.Itoa(int(env["data"].(map[string]any)["draft_revision"].(float64)))
			if st, _ := e.do(t, http.MethodPut, "/api/options", map[string]any{"options": opts}, map[string]string{"X-Draft-Revision": rev}); st != 200 {
				t.Fatalf("put %v: %d %s", opts, st, e.lastRaw)
			}
			_, env = e.do(t, http.MethodGet, "/api/config/status", nil, nil)
			return env["data"].(map[string]any)
		}
		apply := func() {
			_, env := e.do(t, http.MethodPost, "/api/config/apply", map[string]any{"restart_confirmed": true}, nil)
			if job := e.waitJob(t, env["data"].(map[string]any)["job_id"].(string)); job["status"] != "succeeded" {
				t.Fatalf("apply: %v", job)
			}
		}
		put(map[string]any{"smartdns_enabled": true, "smartdns_mode": c.mode, "smartdns_domains": "example.com"})
		apply()
		if st := put(map[string]any{"dnssec": false}); st["pending"] != c.pending {
			t.Errorf("%s: pending = %v", c.mode, st["pending"])
		}
		// Leaving SmartDNS must then always be pending, and apply cleanly both ways.
		for _, dnssec := range []bool{false, true} {
			if st := put(map[string]any{"smartdns_enabled": false, "dnssec": dnssec}); st["pending"] != true {
				t.Errorf("%s, dnssec %v: not pending", c.mode, dnssec)
			}
			apply()
		}
	}
}

func TestSmartDNSConfigHiddenFromViewer(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	_, env := e.do(t, http.MethodGet, "/api/options", nil, nil)
	rev := strconv.Itoa(int(env["data"].(map[string]any)["draft_revision"].(float64)))
	conf := "# sandi RAHASIA\nserver 9.9.9.9\nproxy-server socks5://user:RAHASIA@9.9.9.9:1080 -name p\n"
	if st, _ := e.do(t, http.MethodPut, "/api/options", map[string]any{"options": map[string]any{
		"smartdns_enabled": true, "smartdns_mode": "all", "smartdns_editor": "raw", "smartdns_config": conf}}, map[string]string{"X-Draft-Revision": rev}); st != 200 {
		t.Fatalf("put: %d %s", st, e.lastRaw)
	}
	if e.do(t, http.MethodGet, "/api/options", nil, nil); !strings.Contains(string(e.lastRaw), "RAHASIA") {
		t.Fatal("an editor must see the configuration")
	}
	hash, err := auth.Hash("viewerpass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('v',?,'viewer','','')`, hash); err != nil {
		t.Fatal(err)
	}
	e.mustLogin(t, "v", "viewerpass")
	for _, path := range []string{"/api/options", "/api/config/diff", "/api/config/status"} {
		if st, _ := e.do(t, http.MethodGet, path, nil, nil); st != 200 || strings.Contains(string(e.lastRaw), "RAHASIA") {
			t.Errorf("%s: %d shows the proxy password to a viewer: %v", path, st, strings.Contains(string(e.lastRaw), "RAHASIA"))
		}
	}
}

func TestMissingSmartDNSFileIsNoChangeWhileOff(t *testing.T) {
	paths := render.Paths{Root: t.TempDir()}
	p, live, missing := paths.SmartDNSConf(), paths.UnboundConf(), paths.ForwarderConf()
	draft := map[string][]byte{p: []byte(render.Header), live: []byte(render.Header), missing: []byte(render.Header)}
	if got := filesOnDisk(nil, draft); len(got) != 0 {
		t.Error("before the first apply every file is new")
	}
	if err := os.MkdirAll(filepath.Dir(live), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, draft[live], 0o644); err != nil {
		t.Fatal(err)
	}
	got := filesOnDisk(nil, draft)
	if _, ok := got[p]; !ok {
		t.Error("an unused SmartDNS file must not count as a pending change")
	}
	if _, ok := got[missing]; ok {
		t.Error("a missing file that Unbound includes must be pending")
	}
	draft[p] = append(draft[p], "bind 127.0.0.1:6053\n"...)
	if _, ok := filesOnDisk(nil, draft)[p]; ok {
		t.Error("a missing file must be pending while SmartDNS is on")
	}
}
