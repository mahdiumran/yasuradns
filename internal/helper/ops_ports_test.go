package helper

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/render"
)

type portEnv struct {
	apply.SimulatedEnv
	failBin string // "nginx" or "sshd": -t fails
	missing string // binary basename that is not installed
	stuck   bool   // reload has no effect on listeners
}

func (e *portEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := e.SimulatedEnv.Run(ctx, name, args...)
	base := filepath.Base(name)
	if base == e.missing {
		return "", &os.PathError{Op: "fork/exec", Path: name, Err: fs.ErrNotExist}
	}
	if base == e.failBin && len(args) == 1 && args[0] == "-t" {
		return "emerg: bad config", errors.New("exit status 1")
	}
	if base == "ss" && e.stuck {
		return "LISTEN 0 4096 0.0.0.0:53 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 511 *:40443 *:*\n", nil
	}
	return out, err
}

const vhostSrc = "server {\n    listen 40443 ssl;\n    listen [::]:40443 ssl;\n    server_name _;\n}\n"

func portServer(t *testing.T, e *portEnv) (*server, render.Paths) {
	portVerifyWait = 0
	paths := render.Paths{Root: t.TempDir()}
	if err := e.WriteFileAtomic(paths.NginxVhost(), []byte(vhostSrc), 0644); err != nil {
		t.Fatal(err)
	}
	return &server{deps: Deps{Env: e, Paths: paths}}, paths
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}

func TestPortStatus(t *testing.T) {
	s, paths := portServer(t, &portEnv{})
	st, err := s.portStatus(context.Background())
	if err != nil || !st.Available || st.Web != 40443 || !st.WebManaged || st.SSH != 22 || st.SSHManaged || len(st.Listeners) != 3 {
		t.Fatalf("%+v %v", st, err)
	}
	_ = os.Remove(paths.NginxVhost())
	if st, _ = s.portStatus(context.Background()); st.WebManaged || st.Web != 0 {
		t.Fatalf("%+v", st)
	}
	s2, _ := portServer(t, &portEnv{missing: "ss"})
	if st, err = s2.portStatus(context.Background()); err != nil || st.Available || st.Reason == "" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestPortApplyWebSuccess(t *testing.T) {
	e := &portEnv{}
	s, paths := portServer(t, e)
	res, err := s.portApply(context.Background(), PortApplyInput{Kind: "web", Port: 40500})
	if err != nil || !res.OK || res.OldPort != 40443 || res.NewPort != 40500 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := read(t, paths.NginxVhost()); strings.Count(got, "40500") != 2 || strings.Contains(got, "40443") || !strings.Contains(got, "server_name _;") {
		t.Fatal(got)
	}
	st, _ := s.portStatus(context.Background())
	if st.Web != 40500 || len(st.Listeners) != 3 || st.Listeners[2] != 40500 {
		t.Fatalf("%+v", st)
	}
}

func TestPortApplyWebNginxTestFailureRestores(t *testing.T) {
	e := &portEnv{failBin: "nginx"}
	s, paths := portServer(t, e)
	_, err := s.portApply(context.Background(), PortApplyInput{Kind: "web", Port: 40500})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "port_validation_failed" {
		t.Fatal(err)
	}
	if read(t, paths.NginxVhost()) != vhostSrc {
		t.Fatal("vhost not restored")
	}
	for _, c := range e.Commands {
		if c[0] == "/usr/bin/systemctl" {
			t.Fatalf("must not reload: %v", c)
		}
	}
}

func TestPortApplySSH(t *testing.T) {
	e := &portEnv{}
	s, paths := portServer(t, e)
	res, err := s.portApply(context.Background(), PortApplyInput{Kind: "ssh", Port: 2222})
	if err != nil || !res.OK || res.OldPort != 22 || !res.OldStillOpen {
		t.Fatalf("%+v %v", res, err)
	}
	if !strings.Contains(read(t, paths.SSHPortDropin()), "Port 2222") {
		t.Fatal("dropin")
	}
	// Second change: old port was yasuradns-owned, so it must be closed now.
	res, err = s.portApply(context.Background(), PortApplyInput{Kind: "ssh", Port: 2200})
	st, _ := s.portStatus(context.Background())
	if err != nil || !res.OK || res.OldStillOpen || res.OldPort != 2222 || st.SSH != 2200 || !st.SSHManaged {
		t.Fatalf("%+v %v %+v", res, err, st)
	}
	for _, p := range st.Listeners {
		if p == 2222 {
			t.Fatal("old port still listening")
		}
	}
}

func TestPortApplySSHFailuresRestore(t *testing.T) {
	// sshd -t fails: nothing remains.
	s, paths := portServer(t, &portEnv{failBin: "sshd"})
	_, err := s.portApply(context.Background(), PortApplyInput{Kind: "ssh", Port: 2222})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "port_validation_failed" {
		t.Fatal(err)
	}
	if _, err := os.Stat(paths.SSHPortDropin()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("drop-in must be removed", err)
	}
	// reload "succeeds" but the new port never listens: restore + reload.
	e := &portEnv{stuck: true}
	s, paths = portServer(t, e)
	_, err = s.portApply(context.Background(), PortApplyInput{Kind: "ssh", Port: 2222})
	if !errors.As(err, &re) || re.Code != "port_verify_failed" {
		t.Fatal(err)
	}
	if _, err := os.Stat(paths.SSHPortDropin()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("drop-in must be removed after verify failure")
	}
	reloads := 0
	for _, c := range e.Commands {
		if len(c) == 3 && c[1] == "reload" && c[2] == "ssh" {
			reloads++
		}
	}
	if reloads != 2 {
		t.Fatalf("want reload + restore reload, got %d", reloads)
	}
}

func TestPortApplyWebVerifyFailureRestoresVhost(t *testing.T) {
	s, paths := portServer(t, &portEnv{stuck: true})
	_, err := s.portApply(context.Background(), PortApplyInput{Kind: "web", Port: 40500})
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "port_verify_failed" {
		t.Fatal(err)
	}
	if read(t, paths.NginxVhost()) != vhostSrc {
		t.Fatal("vhost not restored")
	}
}

func TestPortApplyRejectsAndUnavailable(t *testing.T) {
	s, _ := portServer(t, &portEnv{})
	for _, in := range []PortApplyInput{{"web", 40443}, {"web", 80}, {"ssh", 53}, {"ssh", 22}, {"web", 22}, {"x", 5000}} {
		var re *RemoteError
		if _, err := s.portApply(context.Background(), in); !errors.As(err, &re) || re.Code != "bad_request" {
			t.Errorf("%+v: %v", in, err)
		}
	}
	for _, bin := range []string{"nginx", "sshd"} {
		s, paths := portServer(t, &portEnv{missing: bin})
		kind := map[string]string{"nginx": "web", "sshd": "ssh"}[bin]
		res, err := s.portApply(context.Background(), PortApplyInput{Kind: kind, Port: 40600})
		if err != nil || res.Available || res.OK || res.Reason == "" {
			t.Fatalf("%s: %+v %v", bin, res, err)
		}
		if read(t, paths.NginxVhost()) != vhostSrc {
			t.Fatal("vhost changed")
		}
		if _, err := os.Stat(paths.SSHPortDropin()); err == nil {
			t.Fatal("drop-in left behind")
		}
	}
}
