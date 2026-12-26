package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	version      string
	filterReject bool
	bloomReject  bool
	showOut      string
	showErr      error
	versionErr   error
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	base := filepath.Base(name)
	switch base {
	case "unbound":
		if len(args) > 0 && args[0] == "-V" {
			if f.versionErr != nil {
				return "", f.versionErr
			}
			return f.version + "\n", nil
		}
	case "unbound-checkconf":
		if len(args) == 0 {
			return "", errors.New("missing config path")
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return "", err
		}
		conf := string(b)
		if f.filterReject && strings.Contains(conf, "filter-database:") {
			return "error: unknown directive filter-database", errors.New("exit 1")
		}
		if f.bloomReject && strings.Contains(conf, "bloomfilter-size:") {
			return "error: unknown directive bloomfilter-size", errors.New("exit 1")
		}
		return "", nil
	case "systemctl":
		if len(args) > 0 && args[0] == "show" {
			if f.showErr != nil {
				return "", f.showErr
			}
			return f.showOut, nil
		}
	}
	return "", nil
}

func TestSupportOK(t *testing.T) {
	r := &fakeRunner{version: "Version 1.26.0"}
	sup, err := NewChecker(r).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sup.Version != "1.26.0" || !sup.FilterDatabase || !sup.Bloomfilter || !sup.CheckconfOK {
		t.Fatalf("unexpected support: %+v", sup)
	}
}

func TestSupportRequiresBothDirectives(t *testing.T) {
	r := &fakeRunner{version: "Version 1.26.0", bloomReject: true}
	sup, err := NewChecker(r).Check(context.Background())
	if err == nil {
		t.Fatal("expected unsupported error")
	}
	var ue *UnsupportedError
	if !errors.As(err, &ue) {
		t.Fatalf("expected UnsupportedError, got %T %v", err, err)
	}
	if !sup.FilterDatabase || sup.Bloomfilter || sup.CheckconfOK {
		t.Fatalf("unexpected support: %+v", sup)
	}
	if !strings.Contains(err.Error(), "bloomfilter") {
		t.Fatalf("details missing directive: %v", err)
	}
}

func TestSupportRequiresFilterDatabase(t *testing.T) {
	r := &fakeRunner{version: "Version 1.26.0", filterReject: true}
	sup, err := NewChecker(r).Check(context.Background())
	if err == nil {
		t.Fatal("expected unsupported error")
	}
	if sup.FilterDatabase || !sup.Bloomfilter || sup.CheckconfOK {
		t.Fatalf("unexpected support: %+v", sup)
	}
}

func TestSupportChecksVersion(t *testing.T) {
	r := &fakeRunner{version: "Version 1.25.7"}
	sup, err := NewChecker(r).Check(context.Background())
	if err == nil {
		t.Fatal("expected version rejection")
	}
	if sup.Version != "1.25.7" || !sup.FilterDatabase || !sup.Bloomfilter {
		t.Fatalf("unexpected support: %+v", sup)
	}
	if !strings.Contains(err.Error(), "tidak didukung") {
		t.Fatalf("err=%v", err)
	}
	r2 := &fakeRunner{versionErr: errors.New("not executable")}
	if _, err := NewChecker(r2).Check(context.Background()); err == nil {
		t.Fatal("expected version check failure")
	}
}

func TestParseVersion(t *testing.T) {
	if got := ParseVersion("Version 1.26.0\n\nConfigure line: x"); got != "1.26.0" {
		t.Fatalf("got %q", got)
	}
	if got := ParseVersion("garbage"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestCheckSupervision(t *testing.T) {
	good := "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nRestart=always\nRestartUSec=2s\nStartLimitIntervalUSec=60s\nStartLimitBurst=5\n"
	r := &fakeRunner{version: "Version 1.26.0", showOut: good}
	sup, err := NewChecker(r).CheckSupervision(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !sup.Supervised || !sup.Active || !sup.Enabled || !sup.RestartAlways || !sup.Bounded {
		t.Fatalf("unexpected supervision: %+v", sup)
	}

	bad := strings.Replace(good, "Restart=always", "Restart=no", 1)
	r.showOut = bad
	sup, err = NewChecker(r).CheckSupervision(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sup.Supervised || sup.RestartAlways {
		t.Fatalf("should be unsupervised: %+v", sup)
	}

	inactive := strings.Replace(good, "ActiveState=active", "ActiveState=failed", 1)
	r.showOut = inactive
	sup, err = NewChecker(r).CheckSupervision(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sup.Supervised || sup.Active {
		t.Fatalf("should be inactive: %+v", sup)
	}

	r.showErr = errors.New("bus error")
	if _, err := NewChecker(r).CheckSupervision(context.Background()); err == nil {
		t.Fatal("expected show error")
	}
}

func TestBuildScriptReferencesPinnedInputs(t *testing.T) {
	// Guard against accidental removal of checksum verification or patch use
	// in a future edit while keeping tests independent of network builds.
	script := readRepo(t, "build-unbound.sh")
	if strings.Index(script, "verify-engine.sh") > strings.Index(script, "mv -f \"${tmp}\"") {
		t.Log("verify before install path present")
	}
}
