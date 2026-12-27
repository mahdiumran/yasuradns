package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"yasuradns/internal/fail2ban"
	"yasuradns/internal/portchange"

	"github.com/miekg/dns"
)

// Env is the privileged environment boundary used by the apply engine.
type Env interface {
	ReadFile(path string) ([]byte, error)
	WriteFileAtomic(path string, data []byte, mode os.FileMode) error
	Remove(path string) error
	MkdirAll(path string) error
	Run(ctx context.Context, name string, args ...string) (string, error)
	Probe(ctx context.Context, domain string, qtype uint16) ([]string, error)
	Now() time.Time
}

// LocalEnv performs real filesystem and command operations. It runs inside the helper.
type LocalEnv struct{}

func (LocalEnv) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }
func (LocalEnv) MkdirAll(p string) error           { return os.MkdirAll(p, 0755) }
func (LocalEnv) Remove(p string) error             { return os.Remove(p) }

func (LocalEnv) WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".yasuradns-tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if mode == 0 {
		mode = 0644
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (LocalEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (LocalEnv) Probe(ctx context.Context, domain string, qtype uint16) ([]string, error) {
	c := &dns.Client{Timeout: 3 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qtype)
	m.RecursionDesired = true
	r, _, err := c.ExchangeContext(ctx, m, "127.0.0.1:53")
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("empty DNS response")
	}
	if r.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS rcode %s", dns.RcodeToString[r.Rcode])
	}
	var out []string
	for _, rr := range r.Answer {
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, v.A.String())
		case *dns.AAAA:
			out = append(out, v.AAAA.String())
		}
	}
	return out, nil
}

func (LocalEnv) Now() time.Time { return time.Now() }

// SimulatedEnv is used in dev mode and unit tests. It records commands and writes
// and can inject failures without touching the host configuration.
type SimulatedEnv struct {
	mu             sync.Mutex
	Commands       [][]string
	Writes         []string
	FailRun        func(name string, args ...string) error
	FailWriteOnce  string
	ProbeAnswers   map[string][]string
	ProbeErrors    map[string]error
	NowFn          func() time.Time
	writtenOnceErr map[string]bool
	nftDNSTable    string // simulated kernel listing of table inet yasuradns_dns
	f2bFile        string // last jail.d/yasuradns.local written (simulated fail2ban)
	f2bLive        string // content loaded by the last simulated reload
	webFile        string // last nginx vhost written; webLive/sshLive = simulated listening ports (0 = default)
	sshFile        string
	webLive        int
	sshLive        int
	statsStart     time.Time // simulated unbound counter epoch (reset by flush_stats)
}

func (s *SimulatedEnv) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

func (s *SimulatedEnv) WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	s.mu.Lock()
	s.Writes = append(s.Writes, path)
	if strings.HasSuffix(path, "/jail.d/yasuradns.local") {
		s.f2bFile = string(data)
	}
	if strings.HasSuffix(path, "/sites-available/yasuradns") {
		s.webFile = string(data)
	}
	if strings.HasSuffix(path, "/sshd_config.d/yasuradns-port.conf") {
		s.sshFile = string(data)
	}
	fail := s.FailWriteOnce != "" && path == s.FailWriteOnce
	if fail {
		s.FailWriteOnce = ""
	}
	s.mu.Unlock()
	if fail {
		return errors.New("simulated write failure")
	}
	if mode == 0 {
		mode = 0644
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp-sim"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *SimulatedEnv) Remove(path string) error {
	if strings.HasSuffix(path, "/sshd_config.d/yasuradns-port.conf") {
		s.mu.Lock()
		s.sshFile = ""
		s.mu.Unlock()
	}
	return os.Remove(path)
}
func (s *SimulatedEnv) MkdirAll(path string) error { return os.MkdirAll(path, 0755) }

func (s *SimulatedEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	s.mu.Lock()
	entry := append([]string{name}, args...)
	s.Commands = append(s.Commands, entry)
	fail := s.FailRun
	s.mu.Unlock()
	if fail != nil {
		if err := fail(name, args...); err != nil {
			return "simulated failure", err
		}
	}
	if filepath.Base(name) == "nft" {
		return s.simNftDNS(args)
	}
	if filepath.Base(name) == "unbound-control" && len(args) == 1 {
		switch args[0] {
		case "stats_noreset", "flush_stats", "dump_requestlist":
			return s.simUnbound(args[0])
		}
	}
	if filepath.Base(name) == "fail2ban-client" {
		return s.simFail2ban(args)
	}
	if base := filepath.Base(name); base == "ss" || (base == "systemctl" && len(args) == 2 && args[0] == "reload") {
		return s.simPorts(base, args)
	}
	return "simulated ok", nil
}

// simUnbound is a deterministic unbound-control stats simulation for dev mode:
// counters grow linearly with time since the last (simulated) reset, so deltas
// are stable and the UI shows data. Not used by production code.
func (s *SimulatedEnv) simUnbound(cmd string) (string, error) {
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.statsStart.IsZero() || cmd == "flush_stats" {
		s.statsStart = now
	}
	switch cmd {
	case "flush_stats":
		return "ok\n", nil
	case "dump_requestlist":
		return "thread #0\n#   type cl name    seconds    module status\n  0 A IN example.com. 0.012 iterator wait for reply\n  1 AAAA IN example.org. 0.034 iterator wait for reply\n", nil
	}
	el := now.Sub(s.statsStart).Seconds()
	if el < 0 {
		el = 0
	}
	q := int64(1000 + 20*el) // 20 qps
	var b strings.Builder
	w := func(k string, v any) { fmt.Fprintf(&b, "%s=%v\n", k, v) }
	w("total.num.queries", q)
	w("total.num.blacklist", q/5)
	w("total.num.cachehits", q*6/10)
	w("total.num.cachemiss", q*4/10)
	w("total.num.recursivereplies", q*4/10)
	w("num.query.tcp", q/50)
	w("num.answer.secure", q/10)
	w("num.answer.bogus", 0)
	w("time.up", 86400+int64(el))
	w("time.elapsed", fmt.Sprintf("%.6f", el+1))
	// 40% of queries ~8-16 ms, 60% ~0.5-1 ms
	w("histogram.000000.000512.to.000000.001024", q*6/10)
	w("histogram.000000.008192.to.000000.016384", q*4/10)
	return b.String(), nil
}

// simPorts: `ss -ltnH` lists DNS plus the web/ssh ports loaded by the last
// simulated `systemctl reload nginx|ssh` (the host main sshd_config is assumed
// to define no Port).
func (s *SimulatedEnv) simPorts(base string, args []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if base == "systemctl" {
		switch args[1] {
		case "nginx":
			if p, ok := portchange.VhostPort(s.webFile); ok {
				s.webLive = p
			}
		case "ssh":
			s.sshLive = 22
			if p, ok := portchange.DropinPort(s.sshFile); ok {
				s.sshLive = p
			}
		}
		return "simulated ok", nil
	}
	web, ssh := s.webLive, s.sshLive
	if web == 0 {
		web = portchange.DefaultWeb
	}
	if ssh == 0 {
		ssh = portchange.DefaultSSH
	}
	var b strings.Builder
	for _, p := range []int{53, ssh, web} {
		b.WriteString("LISTEN 0 4096 0.0.0.0:" + strconv.Itoa(p) + " 0.0.0.0:*\n")
	}
	return b.String(), nil
}

// simFail2ban is a minimal fail2ban-client: reload loads the last written jail
// file, `get sshd <key>` reads it back in seconds/int, and nobody is banned.
func (s *SimulatedEnv) simFail2ban(args []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case len(args) == 1 && args[0] == "reload":
		s.f2bLive = s.f2bFile
	case len(args) == 2 && args[0] == "status":
		return "Status for the jail: sshd\n`- Actions\n   |- Currently banned: 0\n   `- Banned IP list:\t\n", nil
	case len(args) == 3 && args[0] == "get":
		for _, line := range strings.Split(s.f2bLive, "\n") {
			k, v, ok := strings.Cut(line, " = ")
			if !ok || k != args[2] {
				continue
			}
			if k != "maxretry" {
				secs, err := fail2ban.DurationSeconds(v, true)
				if err != nil {
					return err.Error(), err
				}
				v = strconv.FormatInt(secs, 10)
			}
			return v + "\n", nil
		}
		return map[string]string{"bantime": "3600", "findtime": "600", "maxretry": "5"}[args[2]] + "\n", nil
	}
	return "simulated ok", nil
}

// simNftDNS keeps a fake kernel copy of table inet yasuradns_dns so dev-mode apply
// can verify what it loaded. Other tables and commands keep the generic answer.
func (s *SimulatedEnv) simNftDNS(args []string) (string, error) {
	const table = "yasuradns_dns"
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case len(args) == 2 && args[0] == "-f":
		b, err := os.ReadFile(args[1])
		if err != nil {
			return err.Error(), err
		}
		if script := string(b); strings.Contains(script, "table inet "+table+" {") {
			listing, err := expandNftIncludes(script)
			if err != nil {
				return err.Error(), err
			}
			s.nftDNSTable = listing
		}
	case len(args) == 4 && args[0] == "delete" && args[3] == table:
		s.nftDNSTable = ""
	case len(args) == 4 && args[0] == "list" && args[3] == table:
		if s.nftDNSTable == "" {
			return "Error: No such file or directory", errors.New("exit status 1")
		}
		return s.nftDNSTable, nil
	}
	return "simulated ok", nil
}

// expandNftIncludes pastes `include "file"` contents in place, as nft does.
func expandNftIncludes(script string) (string, error) {
	lines := strings.Split(script, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "include ") {
			continue
		}
		path, err := strconv.Unquote(strings.TrimSpace(strings.TrimPrefix(trimmed, "include ")))
		if err != nil {
			return "", err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		lines[i] = string(b)
	}
	return strings.Join(lines, "\n"), nil
}

func (s *SimulatedEnv) Probe(ctx context.Context, domain string, qtype uint16) ([]string, error) {
	if s.ProbeErrors != nil {
		if err := s.ProbeErrors[domain]; err != nil {
			return nil, err
		}
	}
	if s.ProbeAnswers != nil {
		if a, ok := s.ProbeAnswers[domain]; ok {
			return append([]string(nil), a...), nil
		}
	}
	return nil, errors.New("no simulated probe answer")
}

func (s *SimulatedEnv) Now() time.Time {
	if s.NowFn != nil {
		return s.NowFn()
	}
	return time.Now()
}

func (s *SimulatedEnv) Ran(name string, args ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.Commands {
		if len(c) == 0 {
			continue
		}
		if filepath.Base(c[0]) == name || c[0] == name {
			if len(args) == 0 && len(c) == 1 {
				return true
			}
			if len(c) >= 1+len(args) {
				ok := true
				for i, a := range args {
					if c[1+i] != a {
						ok = false
						break
					}
				}
				if ok {
					return true
				}
			}
		}
	}
	return false
}

func (s *SimulatedEnv) ProdWrites() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, w := range s.Writes {
		if !strings.Contains(w, "/staging/") {
			out = append(out, w)
		}
	}
	return out
}
