package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/db"
)

type maintEnv struct {
	apply.SimulatedEnv
	failBin string
}

func (e *maintEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, _ := e.SimulatedEnv.Run(ctx, name, args...)
	if e.failBin != "" && filepath.Base(name) == e.failBin {
		return "boom", errors.New("exit status 1")
	}
	return out, nil
}

func TestLogsClearEmptiesQueryLogInPlace(t *testing.T) {
	s, p := tailSrv(t)
	if res, err := s.logsClear(); err != nil || !res.OK {
		t.Fatalf("no log yet: %+v %v", res, err)
	}
	appendFile(t, p, "a\nb\n")
	before, _ := os.Stat(p)
	if res, err := s.logsClear(); err != nil || !res.OK {
		t.Fatal(res, err)
	}
	after, err := os.Stat(p)
	if err != nil || after.Size() != 0 || !os.SameFile(before, after) {
		t.Fatalf("log not emptied in place: %v %v", after, err)
	}
}

func TestRebootRunsOnlyTypedCommand(t *testing.T) {
	e := &maintEnv{}
	s := &server{deps: Deps{Env: e}}
	if res, err := s.maintReboot(context.Background()); err != nil || !res.OK {
		t.Fatal(res, err)
	}
	if len(e.Commands) != 1 || strings.Join(e.Commands[0], " ") != "/usr/bin/systemctl reboot" {
		t.Fatalf("commands=%v", e.Commands)
	}
}

func TestRestartFailureCarriesCrashEvidence(t *testing.T) {
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	s := &server{deps: Deps{Env: &maintEnv{failBin: "systemctl"}, DB: sqlDB, Evidence: helperFakeEvidence{}}, systemctlBin: "/usr/bin/systemctl"}
	_, err = s.serviceRestart(context.Background())
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "service_unhealthy" || !strings.Contains(re.Message, "crash line") || !strings.Contains(re.Message, "failed") {
		t.Fatalf("err=%v", err)
	}
	var n int
	_ = sqlDB.QueryRow(`SELECT count(*) FROM events`).Scan(&n)
	if n != 1 {
		t.Fatalf("crash event not recorded: %d", n)
	}
	// reload and restart stay separate commands.
	e := &maintEnv{}
	s = &server{deps: Deps{Env: e}, controlBin: "/usr/local/sbin/unbound-control", systemctlBin: "/usr/bin/systemctl"}
	if _, err := s.serviceReload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.Ran("systemctl", "restart", "unbound") || !e.Ran("unbound-control", "reload") {
		t.Fatalf("commands=%v", e.Commands)
	}
}
