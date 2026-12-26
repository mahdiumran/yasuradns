package helper

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnsku/internal/apply"
	"dnsku/internal/blocklist"
	"dnsku/internal/cdb"
	"dnsku/internal/db"
)

func helperWriteCDB(t *testing.T, path string, domains ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := cdb.NewWriter(&buf)
	for _, d := range domains {
		k, err := cdb.WireKey(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Add(k, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHelperCDBValidateAndReject(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.cdb")
	helperWriteCDB(t, good, "a.example", "b.example")
	env := &apply.SimulatedEnv{}
	c, stop := testServer(t, Deps{Env: env})
	defer stop()
	var res CDBValidateResult
	if err := c.Call(context.Background(), OpCDBValidate, CDBValidateInput{Path: good, MinCount: 2}, &res); err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Count != 2 || res.Bytes < 2048 || res.SHA256 == "" {
		t.Fatalf("res=%+v", res)
	}
	err := c.Call(context.Background(), OpCDBValidate, CDBValidateInput{Path: good, MinCount: 5}, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "invalid_cdb" {
		t.Fatalf("err=%v", err)
	}
	bad := filepath.Join(dir, "bad.cdb")
	_ = os.WriteFile(bad, []byte("bad"), 0644)
	err = c.Call(context.Background(), OpCDBValidate, CDBValidateInput{Path: bad}, nil)
	if !errors.As(err, &re) || re.Code != "invalid_cdb" {
		t.Fatalf("err=%v", err)
	}
}

func TestHelperCDBSwapProbeAndFailureEvent(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "blacklist.db")
	prev := target + ".prev"
	staged := filepath.Join(dir, "new.cdb")
	oldData := helperWriteCDB(t, target, "old.example")
	helperWriteCDB(t, staged, "blocked.test", "other.test")
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(dir, "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	env := &apply.SimulatedEnv{ProbeAnswers: map[string][]string{"blocked.test": {"10.10.10.10"}}}
	c, stop := testServer(t, Deps{Env: env, DB: sqlDB})
	defer stop()
	var res blocklist.SwapResult
	err = c.Call(context.Background(), OpCDBSwap, CDBSwapInput{
		StagedCDB: staged, TargetPath: target, PrevPath: prev,
		ProbeDomain: "blocked.test", ExpectedIP: "10.10.10.10", JobID: "job-1", ActorID: 7,
	}, &res)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Swapped || res.RolledBack {
		t.Fatalf("res=%+v", res)
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, func() []byte { b, _ := os.ReadFile(staged); return b }()) {
		t.Fatal("target not swapped")
	}

	// Now a failing probe: staged2 has blocked.test but simulated env returns wrong IP.
	staged2 := filepath.Join(dir, "new2.cdb")
	helperWriteCDB(t, staged2, "blocked.test")
	env.ProbeAnswers["blocked.test"] = []string{"9.9.9.9"}
	prevBefore, _ := os.ReadFile(target)
	res = blocklist.SwapResult{}
	err = c.Call(context.Background(), OpCDBSwap, CDBSwapInput{
		StagedCDB: staged2, TargetPath: target, PrevPath: prev,
		ProbeDomain: "blocked.test", ExpectedIP: "10.10.10.10", JobID: "job-2",
	}, &res)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "probe_failed" {
		t.Fatalf("err=%v", err)
	}
	got, _ = os.ReadFile(target)
	if !bytes.Equal(got, prevBefore) {
		t.Fatal("target not rolled back")
	}
	var evCount int
	var kind, severity string
	if err := sqlDB.QueryRow(`SELECT count(*), kind, severity FROM events GROUP BY kind, severity`).Scan(&evCount, &kind, &severity); err != nil {
		t.Fatal(err)
	}
	if evCount != 1 || kind != "blocklist_swap_failed" || severity != "critical" {
		t.Fatalf("events n=%d kind=%q severity=%q", evCount, kind, severity)
	}
	var detail string
	if err := sqlDB.QueryRow(`SELECT detail_json FROM events WHERE kind='blocklist_swap_failed'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"rolled_back":true`, `"evidence":"probe pasca-swap gagal`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("event detail missing %q: %s", want, detail)
		}
	}
	var auditCount int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM audit WHERE action='blocklist.cdb_swap'`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 2 {
		t.Fatalf("auditCount=%d", auditCount)
	}
	_ = oldData
}

func TestHelperCDBRollback(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "blacklist.db")
	prev := target + ".prev"
	helperWriteCDB(t, target, "new.example")
	prevData := helperWriteCDB(t, prev, "old.example")
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}})
	defer stop()
	var res CDBRollbackResult
	if err := c.Call(context.Background(), OpCDBRollback, CDBRollbackInput{TargetPath: target, PrevPath: prev}, &res); err != nil {
		t.Fatal(err)
	}
	if !res.Restored || res.SHA256 == "" {
		t.Fatalf("res=%+v", res)
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, prevData) {
		t.Fatal("rollback mismatch")
	}
	err := c.Call(context.Background(), OpCDBRollback, CDBRollbackInput{TargetPath: target, PrevPath: filepath.Join(dir, "missing")}, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "rollback_failed" {
		t.Fatalf("err=%v", err)
	}
}
