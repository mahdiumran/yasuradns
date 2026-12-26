package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type updateFakeRunner struct {
	rejectCheckconf bool
	failRestart     bool
	restarts        int
}

func (f *updateFakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	switch filepath.Base(name) {
	case "unbound":
		if len(args) > 0 && args[0] == "-V" {
			b, err := os.ReadFile(name)
			if err != nil {
				return "", err
			}
			if strings.Contains(string(b), "candidate") {
				return "Version 1.26.0\n", nil
			}
			if strings.Contains(string(b), "old") {
				return "Version 1.25.0\n", nil
			}
			return "Version 1.26.0\n", nil
		}
	case "unbound-checkconf":
		if f.rejectCheckconf {
			return "error: unknown directive bloomfilter-size", errors.New("exit 1")
		}
		return "", nil
	case "systemctl":
		if len(args) > 0 && args[0] == "restart" {
			f.restarts++
			if f.failRestart {
				return "restart failed", errors.New("exit 1")
			}
			return "", nil
		}
		if len(args) > 0 && args[0] == "show" {
			return "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nRestart=always\nRestartUSec=2s\nStartLimitIntervalUSec=60s\nStartLimitBurst=5\n", nil
		}
	}
	return "", nil
}

func writeBinaries(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range managedBinaries {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
}

func readBinary(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdateRejectsUnsupportedCandidateBeforeReplacing(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "sbin")
	prevDir := filepath.Join(root, "prev")
	candDir := filepath.Join(root, "candidate")
	writeBinaries(t, installDir, "old")
	writeBinaries(t, candDir, "candidate")
	runner := &updateFakeRunner{rejectCheckconf: true}
	u := &Updater{Runner: runner, InstallDir: installDir, PreviousDir: prevDir}
	res, err := u.Update(context.Background(), UpdateRequest{CandidateDir: candDir}, nil)
	if err == nil {
		t.Fatal("expected unsupported error")
	}
	var ue *UpdateError
	if !errors.As(err, &ue) || ue.Code != "engine_unsupported" {
		t.Fatalf("err=%v", err)
	}
	if res.RolledBack {
		t.Fatalf("no install should mean no rollback: %+v", res)
	}
	if readBinary(t, installDir, "unbound") != "old" {
		t.Fatal("installed binary was replaced despite rejection")
	}
	if _, err := os.Stat(filepath.Join(prevDir, "unbound")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("previous backup should not exist, err=%v", err)
	}
	if runner.restarts != 0 {
		t.Fatalf("restart called %d times", runner.restarts)
	}
}

func TestUpdateSuccessSavesPreviousCopies(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "sbin")
	prevDir := filepath.Join(root, "prev")
	candDir := filepath.Join(root, "candidate")
	writeBinaries(t, installDir, "old")
	writeBinaries(t, candDir, "candidate")
	runner := &updateFakeRunner{}
	u := &Updater{Runner: runner, InstallDir: installDir, PreviousDir: prevDir}
	var logs []string
	res, err := u.Update(context.Background(), UpdateRequest{CandidateDir: candDir}, func(s string) { logs = append(logs, s) })
	if err != nil {
		t.Fatal(err)
	}
	if res.RolledBack || res.InstalledVersion != "1.26.0" || res.PreviousVersion != "1.25.0" {
		t.Fatalf("res=%+v", res)
	}
	for _, name := range managedBinaries {
		if readBinary(t, installDir, name) != "candidate" {
			t.Fatalf("%s not installed", name)
		}
		if readBinary(t, prevDir, name) != "old" {
			t.Fatalf("%s previous not saved", name)
		}
	}
	if runner.restarts != 1 {
		t.Fatalf("restarts=%d", runner.restarts)
	}
	if len(logs) == 0 || !strings.Contains(strings.Join(logs, "|"), "selesai") {
		t.Fatalf("logs=%v", logs)
	}
}

func TestUpdateFailureRestoresPreviousBinaries(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "sbin")
	prevDir := filepath.Join(root, "prev")
	candDir := filepath.Join(root, "candidate")
	writeBinaries(t, installDir, "old")
	writeBinaries(t, candDir, "candidate")
	runner := &updateFakeRunner{failRestart: true}
	u := &Updater{Runner: runner, InstallDir: installDir, PreviousDir: prevDir}
	res, err := u.Update(context.Background(), UpdateRequest{CandidateDir: candDir}, nil)
	if err == nil {
		t.Fatal("expected restart failure")
	}
	if !res.RolledBack {
		t.Fatalf("expected rollback: %+v", res)
	}
	if res.InstalledVersion != "1.25.0" {
		t.Fatalf("result after rollback: %+v", res)
	}
	for _, name := range managedBinaries {
		if readBinary(t, installDir, name) != "old" {
			t.Fatalf("%s not restored", name)
		}
	}
	if runner.restarts < 2 {
		t.Fatalf("expected initial restart attempt and restore restart, got %d", runner.restarts)
	}
}

func TestUpdateRejectsMissingCandidateBinaries(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "sbin")
	writeBinaries(t, installDir, "old")
	runner := &updateFakeRunner{}
	u := &Updater{Runner: runner, InstallDir: installDir, PreviousDir: filepath.Join(root, "prev")}
	_, err := u.Update(context.Background(), UpdateRequest{CandidateDir: filepath.Join(root, "empty")}, nil)
	var ue *UpdateError
	if !errors.As(err, &ue) || ue.Code != "invalid_candidate" {
		t.Fatalf("err=%v", err)
	}
	if readBinary(t, installDir, "unbound") != "old" {
		t.Fatal("installed changed")
	}
}
