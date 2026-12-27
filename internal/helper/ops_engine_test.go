package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/db"
	"yasuradns/internal/engine"
)

type helperEngineRunner struct {
	bloomReject bool
	activeState string
}

func (r *helperEngineRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	switch filepath.Base(name) {
	case "unbound":
		if len(args) > 0 && args[0] == "-V" {
			return "Version 1.26.0\n", nil
		}
	case "unbound-checkconf":
		if len(args) == 0 {
			return "", errors.New("missing config")
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return "", err
		}
		if r.bloomReject && strings.Contains(string(b), "bloomfilter-size:") {
			return "error: unknown directive bloomfilter-size", errors.New("exit 1")
		}
		return "", nil
	case "systemctl":
		if len(args) > 0 && args[0] == "show" {
			state := r.activeState
			if state == "" {
				state = "active"
			}
			sub := "running"
			if state != "active" {
				sub = "failed"
			}
			return "LoadState=loaded\nUnitFileState=enabled\nActiveState=" + state +
				"\nSubState=" + sub + "\nRestart=always\nRestartUSec=2s\nStartLimitIntervalUSec=60s\nStartLimitBurst=5\n", nil
		}
	}
	return "", nil
}

func helperEngineChecker(r *helperEngineRunner) *engine.Checker {
	c := engine.NewChecker(r)
	c.UnboundBin = "/usr/local/sbin/unbound"
	c.CheckconfBin = "/usr/local/sbin/unbound-checkconf"
	c.ControlBin = "/usr/local/sbin/unbound-control"
	return c
}

func TestHelperEngineSupportCheck(t *testing.T) {
	r := &helperEngineRunner{}
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}, Engine: helperEngineChecker(r)})
	defer stop()
	var sup engine.Support
	if err := c.Call(context.Background(), OpEngineSupport, nil, &sup); err != nil {
		t.Fatal(err)
	}
	if sup.Version != "1.26.0" || !sup.FilterDatabase || !sup.Bloomfilter || !sup.CheckconfOK {
		t.Fatalf("unexpected support: %+v", sup)
	}
}

func TestHelperEngineSupportUnsupported(t *testing.T) {
	r := &helperEngineRunner{bloomReject: true}
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}, Engine: helperEngineChecker(r)})
	defer stop()
	err := c.Call(context.Background(), OpEngineSupport, nil, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "engine_unsupported" {
		t.Fatalf("err=%v", err)
	}
}

func TestHelperRejectsUnknownEngineOp(t *testing.T) {
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}, Engine: helperEngineChecker(&helperEngineRunner{})})
	defer stop()
	err := c.Call(context.Background(), "engine.tidak_ada", nil, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "unknown_op" {
		t.Fatalf("err=%v", err)
	}
}

type helperFakeEvidence struct{}

func (helperFakeEvidence) Now() time.Time                               { return time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC) }
func (helperFakeEvidence) ServiceState(context.Context) (string, error) { return "failed", nil }
func (helperFakeEvidence) JournalTail(context.Context, int) ([]string, error) {
	return []string{"crash line"}, nil
}
func (helperFakeEvidence) CoredumpAvailable(context.Context) (bool, error) { return true, nil }
func (helperFakeEvidence) RevisionID(context.Context) (int64, error)       { return 9, nil }
func (helperFakeEvidence) ActiveJobID(context.Context) (string, error)     { return "job-9", nil }
func (helperFakeEvidence) CDBHash(context.Context) (string, error)         { return "cdb", nil }
func (helperFakeEvidence) CDBPrevHash(context.Context) (string, error)     { return "prev", nil }
func (helperFakeEvidence) InSwap(context.Context) (bool, error)            { return true, nil }

func TestHelperRecordCrashEvent(t *testing.T) {
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "helper.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	c, stop := testServer(t, Deps{
		Env:      &apply.SimulatedEnv{},
		Engine:   helperEngineChecker(&helperEngineRunner{activeState: "failed"}),
		DB:       sqlDB,
		Evidence: helperFakeEvidence{},
	})
	defer stop()
	var ev engine.CrashEvidence
	if err := c.Call(context.Background(), OpEngineCrash, nil, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.ServiceState != "failed" || ev.RevisionID != 9 || ev.ActiveJobID != "job-9" || !ev.InSwap {
		t.Fatalf("evidence=%+v", ev)
	}
	var n int
	var title, severity string
	if err := sqlDB.QueryRow(`SELECT count(*), title, severity FROM events GROUP BY title, severity`).Scan(&n, &title, &severity); err != nil {
		t.Fatal(err)
	}
	if n != 1 || !strings.Contains(title, "Unbound crash/restart") || severity != "critical" {
		t.Fatalf("n=%d title=%q severity=%q", n, title, severity)
	}
}

func TestHelperServiceRestartInactiveReportsFailure(t *testing.T) {
	c, stop := testServer(t, Deps{
		Env:    &apply.SimulatedEnv{},
		Engine: helperEngineChecker(&helperEngineRunner{activeState: "failed"}),
	})
	defer stop()
	err := c.Call(context.Background(), OpServiceRestart, nil, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "service_unhealthy" {
		t.Fatalf("err=%v", err)
	}
}

type helperUpdateRunner struct {
	installDir string
}

func (r *helperUpdateRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	switch filepath.Base(name) {
	case "unbound":
		if len(args) > 0 && args[0] == "-V" {
			b, err := os.ReadFile(name)
			if err != nil {
				return "", err
			}
			if strings.Contains(string(b), "old") {
				return "Version 1.25.0\n", nil
			}
			return "Version 1.26.0\n", nil
		}
	case "unbound-checkconf":
		return "", nil
	case "systemctl":
		if len(args) > 0 && args[0] == "show" {
			return "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nRestart=always\nRestartUSec=2s\nStartLimitIntervalUSec=60s\nStartLimitBurst=5\n", nil
		}
		return "", nil
	}
	return "", nil
}

func TestHelperEngineUpdateRecordsEvent(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "sbin")
	prevDir := filepath.Join(root, "prev")
	candDir := filepath.Join(root, "cand")
	for _, dir := range []string{installDir, candDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	content := "old"
	if strings.Contains(candDir, "cand") {
		content = "candidate"
	}
	for _, name := range []string{"unbound", "unbound-checkconf", "unbound-control"} {
		if err := os.WriteFile(filepath.Join(installDir, name), []byte("old"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(candDir, name), []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "helper.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	runner := &helperUpdateRunner{installDir: installDir}
	checker := engine.NewChecker(runner)
	updater := &engine.Updater{Runner: runner, Checker: checker, InstallDir: installDir, PreviousDir: prevDir}
	c, stop := testServer(t, Deps{
		Env:     &apply.SimulatedEnv{},
		Engine:  helperEngineChecker(&helperEngineRunner{}),
		Updater: updater,
		DB:      sqlDB,
	})
	defer stop()
	var res engine.UpdateResult
	if err := c.Call(context.Background(), OpEngineUpdate, engine.UpdateRequest{CandidateDir: candDir}, &res); err != nil {
		t.Fatal(err)
	}
	if res.InstalledVersion != "1.26.0" || res.PreviousVersion != "1.25.0" || res.RolledBack {
		t.Fatalf("res=%+v", res)
	}
	var evCount, auditCount int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM events WHERE kind='engine_update'`).Scan(&evCount); err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.QueryRow(`SELECT count(*) FROM audit WHERE action='engine.update'`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if evCount != 1 || auditCount != 1 {
		t.Fatalf("events=%d audit=%d", evCount, auditCount)
	}
}
