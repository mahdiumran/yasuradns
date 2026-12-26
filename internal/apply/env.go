package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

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
	tmp, err := os.CreateTemp(dir, ".dnsku-tmp-*")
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
}

func (s *SimulatedEnv) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

func (s *SimulatedEnv) WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	s.mu.Lock()
	s.Writes = append(s.Writes, path)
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

func (s *SimulatedEnv) Remove(path string) error   { return os.Remove(path) }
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
	return "simulated ok", nil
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
