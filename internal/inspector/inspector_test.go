package inspector

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"yasuradns/internal/configstate"
)

func fake(fn func(*dns.Msg) *dns.Msg, seen *string) Exchanger {
	return func(_ context.Context, m *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
		if seen != nil {
			*seen = server
		}
		return fn(m), time.Millisecond, nil
	}
}
func response(m *dns.Msg, code int, rr ...dns.RR) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(m)
	r.Rcode = code
	r.Answer = rr
	return r
}
func TestClassifications(t *testing.T) {
	cases := []struct {
		name, want string
		sc         Context
		fn         func(*dns.Msg) *dns.Msg
	}{
		{"resolved", "resolved", Context{}, func(m *dns.Msg) *dns.Msg {
			return response(m, 0, &dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 20}, A: []byte{8, 8, 8, 8}})
		}},
		{"sinkhole", "blocked", Context{SinkholeIPs: []string{"10.10.10.10"}}, func(m *dns.Msg) *dns.Msg {
			return response(m, 0, &dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: []byte{10, 10, 10, 10}})
		}},
		{"txt blocked", "blocked", Context{}, func(m *dns.Msg) *dns.Msg {
			return response(m, 0, &dns.TXT{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"BLOCKED"}})
		}},
		{"hinfo blocked", "blocked", Context{}, func(m *dns.Msg) *dns.Msg {
			return response(m, 0, &dns.HINFO{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeHINFO, Class: dns.ClassINET}, Cpu: "blocked", Os: "dns"})
		}},
		{"whitelisted", "whitelisted", Context{Whitelist: []configstate.WhitelistEntry{{Domain: "example.test"}}}, func(m *dns.Msg) *dns.Msg {
			return response(m, 0, &dns.TXT{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"ok"}})
		}},
		{"noanswer", "noanswer", Context{}, func(m *dns.Msg) *dns.Msg { return response(m, 0) }},
		{"nxdomain", "nxdomain", Context{}, func(m *dns.Msg) *dns.Msg { return response(m, dns.RcodeNameError) }},
		{"servfail", "servfail", Context{}, func(m *dns.Msg) *dns.Msg { return response(m, dns.RcodeServerFailure) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := ""
			got, e := Inspect(context.Background(), "x.example.test", []string{"A"}, tc.sc, fake(tc.fn, &s), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			if got.Results[0].Verdict != tc.want {
				t.Fatalf("verdict=%s want %s", got.Results[0].Verdict, tc.want)
			}
			if s != DefaultServer {
				t.Fatalf("server=%s", s)
			}
		})
	}
	got, _ := Inspect(context.Background(), "x.test", []string{"A"}, Context{}, func(context.Context, *dns.Msg, string) (*dns.Msg, time.Duration, error) {
		return nil, time.Millisecond, errors.New("timeout")
	}, time.Second)
	if got.Results[0].Verdict != "servfail" || got.Results[0].Error == "" {
		t.Fatal("error not classified")
	}
}
func TestExplanationContextAndPrecedence(t *testing.T) {
	sc := Context{Whitelist: []configstate.WhitelistEntry{{Domain: "example.test"}}, Blacklist: []configstate.BlacklistEntry{{Kind: "domain", Value: "x.example.test"}}, Hosts: []configstate.HostEntry{{IP: "192.0.2.1", Names: []string{"x.example.test"}}}, Forwarders: []configstate.ForwarderZone{{Name: "example.test", Upstreams: []string{"1.1.1.1"}}}}
	got, e := Inspect(context.Background(), "x.example.test", []string{"A"}, sc, fake(func(m *dns.Msg) *dns.Msg { return response(m, 0) }, nil), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if !got.Context.WhitelistMatched || !got.Context.BlacklistMatched || !got.Context.LocalDataMatched || !got.Context.ForwarderMatched {
		t.Fatalf("context=%+v", got.Context)
	}
	w, b := -1, -1
	for i, line := range got.Explanation {
		if strings.Contains(line, "Whitelist cocok") {
			w = i
		}
		if strings.Contains(line, "Blacklist lokal cocok") {
			b = i
		}
	}
	if w < 0 || b < 0 || w >= b {
		t.Fatalf("bad explanation order: %v", got.Explanation)
	}
	if !strings.Contains(strings.Join(got.Explanation, " "), "whitelist > blacklist lokal > CDB") {
		t.Fatal("precedence absent")
	}
}
func TestValidationAndTypes(t *testing.T) {
	if _, e := Inspect(context.Background(), "bad domain", nil, Context{}, nil, 0); e == nil {
		t.Fatal("accepted invalid domain")
	}
	if _, e := Inspect(context.Background(), "ok.test", []string{"BOGUS"}, Context{}, nil, 0); e == nil {
		t.Fatal("accepted invalid type")
	}
	got, e := Inspect(context.Background(), "ok.test.", []string{"a", "AAAA"}, Context{}, fake(func(m *dns.Msg) *dns.Msg { return response(m, 0) }, nil), time.Second)
	if e != nil || got.Domain != "ok.test" || len(got.Results) != 2 {
		t.Fatalf("got=%+v err=%v", got, e)
	}
}
func TestContextTimeout(t *testing.T) {
	called := false
	ex := func(ctx context.Context, _ *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
		called = true
		<-ctx.Done()
		return nil, 0, ctx.Err()
	}
	got, e := Inspect(context.Background(), "x.test", []string{"A"}, Context{}, ex, 10*time.Millisecond)
	if e != nil || !called || got.Results[0].Verdict != "servfail" {
		t.Fatalf("got=%+v err=%v", got, e)
	}
}
