package helper

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/render"
)

type f2bEnv struct {
	apply.SimulatedEnv
	missing         bool
	failTest        bool
	badGet          string // key whose readback is wrong
	failReloadAfter int    // fail the Nth+ reload (1-based), 0 = never
	reloads         int
}

func (e *f2bEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := e.SimulatedEnv.Run(ctx, name, args...)
	if e.missing {
		return "", &os.PathError{Op: "fork/exec", Path: name, Err: fs.ErrNotExist}
	}
	if len(args) == 1 && args[0] == "-t" && e.failTest {
		return "ERROR bad jail", errors.New("exit status 255")
	}
	if len(args) == 1 && args[0] == "reload" {
		e.reloads++
		if e.failReloadAfter > 0 && e.reloads >= e.failReloadAfter {
			return "reload failed", errors.New("exit status 1")
		}
	}
	if len(args) == 3 && args[0] == "get" && args[2] == e.badGet {
		return "42\n", nil
	}
	return out, err
}

func (e *f2bEnv) ran(args ...string) bool {
	for _, c := range e.SimulatedEnv.Commands {
		if reflect.DeepEqual(c[1:], args) {
			return true
		}
	}
	return false
}

func f2bServer(t *testing.T, e *f2bEnv) (*server, string) {
	paths := render.Paths{Root: t.TempDir()}
	return &server{deps: Deps{Env: e, Paths: paths}}, paths.Fail2banLocal()
}

var f2bIn = Fail2banApplyInput{Enabled: true, Bantime: "1h", Findtime: "10m", Maxretry: 4, Whitelist: []string{"10.1.1.1", "192.0.2.0/24"}}

func TestFail2banApplySuccessReloadsAndVerifies(t *testing.T) {
	e := &f2bEnv{}
	s, path := f2bServer(t, e)
	res, err := s.fail2banApplyConfig(context.Background(), f2bIn)
	if err != nil || !res.OK || !res.Available {
		t.Fatal(res, err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "ignoreip = 127.0.0.1/8 ::1 10.1.1.1/32 192.0.2.0/24") || !strings.Contains(string(b), "maxretry = 4") {
		t.Fatalf("file:\n%s", b)
	}
	if !e.ran("-t") || !e.ran("reload") || !e.ran("get", "sshd", "bantime") {
		t.Fatalf("cmds %v", e.Commands)
	}
	st, err := s.fail2banStatus(context.Background(), Fail2banStatusInput{})
	if err != nil || !st.Active || st.Bantime != 3600 || st.Findtime != 600 || st.Maxretry != 4 || len(st.Banned) != 0 {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestFail2banApplyTestFailurePreservesPrevious(t *testing.T) {
	e := &f2bEnv{failTest: true}
	s, path := f2bServer(t, e)
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	_ = os.WriteFile(path, []byte("OLD\n"), 0644)
	_, err := s.fail2banApplyConfig(context.Background(), f2bIn)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "fail2ban_validation_failed" {
		t.Fatalf("err=%v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "OLD\n" {
		t.Fatalf("previous not restored: %q", b)
	}
	if e.ran("reload") {
		t.Fatal("must not reload after failed -t")
	}
}

func TestFail2banApplyTestFailureWithoutPreviousRemovesFile(t *testing.T) {
	e := &f2bEnv{failTest: true}
	s, path := f2bServer(t, e)
	if _, err := s.fail2banApplyConfig(context.Background(), f2bIn); err == nil {
		t.Fatal("want error")
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("file should be gone: %v", err)
	}
}

func TestFail2banApplyReadbackMismatchRestoresAndReloads(t *testing.T) {
	e := &f2bEnv{badGet: "maxretry"}
	s, path := f2bServer(t, e)
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	_ = os.WriteFile(path, []byte("OLD\n"), 0644)
	_, err := s.fail2banApplyConfig(context.Background(), f2bIn)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "fail2ban_verify_failed" {
		t.Fatalf("err=%v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "OLD\n" {
		t.Fatalf("not restored: %q", b)
	}
	if e.reloads != 2 {
		t.Fatalf("reloads=%d want 2 (apply + restore)", e.reloads)
	}
}

func TestFail2banApplyReloadFailureRestores(t *testing.T) {
	e := &f2bEnv{failReloadAfter: 1}
	s, path := f2bServer(t, e)
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	_ = os.WriteFile(path, []byte("OLD\n"), 0644)
	_, err := s.fail2banApplyConfig(context.Background(), f2bIn)
	if err == nil || !strings.Contains(err.Error(), "reload setelah restore gagal") {
		t.Fatalf("err=%v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "OLD\n" {
		t.Fatalf("not restored: %q", b)
	}
}

func TestFail2banApplyRejectsInvalidInput(t *testing.T) {
	e := &f2bEnv{}
	s, _ := f2bServer(t, e)
	in := f2bIn
	in.Bantime = "1h\nmaxretry=1"
	if _, err := s.fail2banApplyConfig(context.Background(), in); err == nil {
		t.Fatal("injection accepted")
	}
	if len(e.Commands) != 0 || len(e.Writes) != 0 {
		t.Fatal("must not touch system on invalid input")
	}
}

func TestFail2banMissingIsUnavailable(t *testing.T) {
	e := &f2bEnv{missing: true}
	s, path := f2bServer(t, e)
	ap, err := s.fail2banApplyConfig(context.Background(), f2bIn)
	if err != nil || ap.Available || ap.OK || ap.Reason == "" {
		t.Fatal(ap, err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("file written while fail2ban missing")
	}
	st, err := s.fail2banStatus(context.Background(), Fail2banStatusInput{})
	if err != nil || st.Available || st.Reason == "" {
		t.Fatal(st, err)
	}
	ub, err := s.fail2banUnban(context.Background(), Fail2banUnbanInput{IP: "1.2.3.4"})
	if err != nil || ub.Available || ub.OK {
		t.Fatal(ub, err)
	}
}

func TestFail2banUnbanArgs(t *testing.T) {
	e := &f2bEnv{}
	s, _ := f2bServer(t, e)
	if _, err := s.fail2banUnban(context.Background(), Fail2banUnbanInput{IP: "::ffff:1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	if !e.ran("set", "sshd", "unbanip", "1.2.3.4") {
		t.Fatalf("%v", e.Commands)
	}
	n := len(e.Commands)
	for _, bad := range []string{"1.2.3.4; reboot", "-h", "1.2.3.0/24", ""} {
		if _, err := s.fail2banUnban(context.Background(), Fail2banUnbanInput{IP: bad}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if len(e.Commands) != n {
		t.Fatal("ran command for invalid ip")
	}
}
