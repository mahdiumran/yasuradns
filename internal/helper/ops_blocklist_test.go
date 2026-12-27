package helper

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/blocklist"
	"yasuradns/internal/cdb"
	"yasuradns/internal/db"
	"yasuradns/internal/render"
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
	good := filepath.Join(dir, "var/lib/yasuradns/good.cdb")
	helperWriteCDB(t, good, "a.example", "b.example")
	env := &apply.SimulatedEnv{}
	c, stop := testServer(t, Deps{Env: env, Paths: render.Paths{Root: dir}})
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
	bad := filepath.Join(dir, "var/lib/yasuradns/bad.cdb")
	_ = os.WriteFile(bad, []byte("bad"), 0644)
	err = c.Call(context.Background(), OpCDBValidate, CDBValidateInput{Path: bad}, nil)
	if !errors.As(err, &re) || re.Code != "invalid_cdb" {
		t.Fatalf("err=%v", err)
	}
}

func TestHelperCDBSwapProbeAndFailureEvent(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "etc/unbound/db/blacklist.db")
	prev := target + ".prev"
	staged := filepath.Join(dir, "var/lib/yasuradns/staging/new.cdb")
	oldData := helperWriteCDB(t, target, "old.example")
	helperWriteCDB(t, staged, "blocked.test", "other.test")
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(dir, "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	env := &apply.SimulatedEnv{ProbeAnswers: map[string][]string{"blocked.test": {"10.10.10.10"}}}
	c, stop := testServer(t, Deps{Env: env, DB: sqlDB, Paths: render.Paths{Root: dir}})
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
	staged2 := filepath.Join(dir, "var/lib/yasuradns/staging/new2.cdb")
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
	target := filepath.Join(dir, "etc/unbound/db/blacklist.db")
	prev := target + ".prev"
	helperWriteCDB(t, target, "new.example")
	prevData := helperWriteCDB(t, prev, "old.example")
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}, Paths: render.Paths{Root: dir}})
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
	err := c.Call(context.Background(), OpCDBRollback, CDBRollbackInput{TargetPath: target, PrevPath: filepath.Join(dir, "etc/unbound/db/missing")}, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "rollback_failed" {
		t.Fatalf("err=%v", err)
	}
}

func TestHelperBlocklistUpdatePipelineAndFailureEvent(t *testing.T) {
	dir := t.TempDir()
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(dir, "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if _, err := sqlDB.Exec(`INSERT INTO lamanlabuh_ips(ip,family,enabled,sort) VALUES('10.10.10.10','v4',1,0)`); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(dir, "var/lib/yasuradns/blocklist/source.norm")
	if err := os.MkdirAll(filepath.Dir(cache), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte("a.example\nb.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "etc/unbound/db/blacklist.db")
	staging := filepath.Join(dir, "var/lib/yasuradns/staging/blocklist")
	env := &apply.SimulatedEnv{ProbeAnswers: map[string][]string{"a.example": {"10.10.10.10"}}}
	c, stop := testServer(t, Deps{Env: env, DB: sqlDB, Paths: render.Paths{Root: dir}})
	defer stop()
	opts := blocklist.RunOptions{
		LocalBlacklist:  []blocklist.BlacklistEntry{{Kind: "domain", Value: "manual.example"}},
		SourceCachePath: cache,
		StagingDir:      staging,
		CDBTarget:       target,
		CDBPrev:         target + ".prev",
		MinDomains:      2,
		MinBytes:        10,
		AntiShrinkPct:   20,
		Fetch:           false,
		JobID:           "job-upd-1",
		ActorID:         7,
	}
	var lines []string
	ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel1()
	sum, err := c.Run(ctx1, opts, func(s string) { lines = append(lines, s) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.Health != "ok" || sum.DomainCount != 3 || sum.SourceCount != 0 || len(lines) < 5 {
		t.Fatalf("summary=%+v lines=%v", sum, lines)
	}
	active, _ := os.ReadFile(target)
	if len(active) < 2048 {
		t.Fatalf("active CDB size=%d", len(active))
	}
	count, _ := os.ReadFile(filepath.Join(filepath.Dir(target), "trust.count"))
	if string(count) != "3\n" {
		t.Fatalf("trust.count=%q", count)
	}
	var kind, severity string
	if err := sqlDB.QueryRow(`SELECT kind, severity FROM events WHERE kind='blocklist_update'`).Scan(&kind, &severity); err != nil {
		t.Fatal(err)
	}
	if severity != "info" {
		t.Fatalf("event=%s/%s", kind, severity)
	}
	var auditResult string
	if err := sqlDB.QueryRow(`SELECT result FROM audit WHERE action='blocklist.update' AND job_id='job-upd-1'`).Scan(&auditResult); err != nil || auditResult != "ok" {
		t.Fatalf("audit result=%q err=%v", auditResult, err)
	}

	// Probe failure restores the active CDB and records a critical event.
	before := append([]byte(nil), active...)
	env.ProbeAnswers = map[string][]string{"a.example": {"192.0.2.99"}}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	_, err = c.Run(ctx2, opts, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "probe_failed" {
		t.Fatalf("err=%v", err)
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, before) {
		t.Fatal("active CDB not restored on helper probe failure")
	}
	var failedDetail string
	if err := sqlDB.QueryRow(`SELECT detail_json FROM events WHERE kind='blocklist_update_failed' ORDER BY id DESC LIMIT 1`).Scan(&failedDetail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(failedDetail, "probe_failed") {
		t.Fatalf("failed detail=%s", failedDetail)
	}
}

func TestHelperRejectsPathsOutsideFixedDirs(t *testing.T) {
	dir := t.TempDir()
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}, Paths: render.Paths{Root: dir}})
	defer stop()
	inside := filepath.Join(dir, "etc/unbound/db/blacklist.db")
	for name, in := range map[string]any{
		"swap target":   CDBSwapInput{StagedCDB: filepath.Join(dir, "var/lib/yasuradns/x.cdb"), TargetPath: "/etc/shadow"},
		"swap staged":   CDBSwapInput{StagedCDB: "/etc/shadow", TargetPath: inside},
		"swap traverse": CDBSwapInput{StagedCDB: filepath.Join(dir, "var/lib/yasuradns/x.cdb"), TargetPath: dir + "/etc/unbound/db/../../passwd"},
		"rollback prev": CDBRollbackInput{TargetPath: inside, PrevPath: filepath.Join(dir, "elsewhere")},
	} {
		op := OpCDBSwap
		if _, ok := in.(CDBRollbackInput); ok {
			op = OpCDBRollback
		}
		err := c.Call(context.Background(), op, in, nil)
		var re *RemoteError
		if !errors.As(err, &re) || re.Code != "bad_request" {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
	var re *RemoteError
	err := c.Call(context.Background(), OpBlocklistUpd, BlocklistUpdateInput{StagingDir: "/tmp/evil", CDBTarget: inside}, nil)
	if !errors.As(err, &re) || re.Code != "bad_request" {
		t.Fatalf("update: err=%v", err)
	}
}
