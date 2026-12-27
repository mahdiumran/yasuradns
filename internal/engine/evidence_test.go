package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/db"
)

type fakeEvidenceSource struct {
	now        time.Time
	state      string
	stateErr   error
	journal    []string
	journalErr error
	coredump   bool
	rev        int64
	job        string
	cdb        string
	cdbPrev    string
	inSwap     bool
	swapErr    error
}

func (f *fakeEvidenceSource) Now() time.Time { return f.now }
func (f *fakeEvidenceSource) ServiceState(context.Context) (string, error) {
	return f.state, f.stateErr
}
func (f *fakeEvidenceSource) JournalTail(context.Context, int) ([]string, error) {
	return f.journal, f.journalErr
}
func (f *fakeEvidenceSource) CoredumpAvailable(context.Context) (bool, error) {
	return f.coredump, nil
}
func (f *fakeEvidenceSource) RevisionID(context.Context) (int64, error)   { return f.rev, nil }
func (f *fakeEvidenceSource) ActiveJobID(context.Context) (string, error) { return f.job, nil }
func (f *fakeEvidenceSource) CDBHash(context.Context) (string, error)     { return f.cdb, nil }
func (f *fakeEvidenceSource) CDBPrevHash(context.Context) (string, error) { return f.cdbPrev, nil }
func (f *fakeEvidenceSource) InSwap(context.Context) (bool, error) {
	return f.inSwap, f.swapErr
}

func openEngineTestDB(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestCollectIncludesJournalTailAndHashes(t *testing.T) {
	now := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	src := &fakeEvidenceSource{
		now: now, state: "failed", journal: []string{"line1", "line2"}, coredump: true,
		rev: 7, job: "job-abc", cdb: "hash-new", cdbPrev: "hash-prev",
	}
	ev, err := Collect(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.At.Equal(now) || ev.ServiceState != "failed" || len(ev.JournalTail) != 2 ||
		!ev.CoredumpAvailable || ev.RevisionID != 7 || ev.ActiveJobID != "job-abc" ||
		ev.CDBHash != "hash-new" || ev.CDBPrevHash != "hash-prev" {
		t.Fatalf("unexpected evidence: %+v", ev)
	}
}

func TestCollectMarksCDBSwapInProgress(t *testing.T) {
	src := &fakeEvidenceSource{now: time.Now(), state: "active", inSwap: true}
	ev, err := Collect(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.InSwap {
		t.Fatalf("expected InSwap: %+v", ev)
	}
}

func TestEvidenceSurvivesEmptyJournal(t *testing.T) {
	src := &fakeEvidenceSource{now: time.Now(), state: "active", journal: nil, journalErr: errors.New("journal unavailable")}
	ev, err := Collect(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if ev.JournalTail == nil || len(ev.JournalTail) != 0 {
		t.Fatalf("expected empty non-nil tail: %#v", ev.JournalTail)
	}
	if ev.ServiceState != "active" {
		t.Fatalf("unexpected state: %+v", ev)
	}
}

func TestCollectBoundsJournal(t *testing.T) {
	journal := make([]string, 200)
	for i := range journal {
		journal[i] = strings.Repeat("x", 10000)
	}
	src := &fakeEvidenceSource{now: time.Now(), state: "active", journal: journal}
	ev, err := Collect(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.JournalTail) > MaxJournalLines {
		t.Fatalf("too many lines: %d", len(ev.JournalTail))
	}
	total := 0
	for _, l := range ev.JournalTail {
		total += len(l)
	}
	if total > maxJournalBytes+64 {
		t.Fatalf("journal not bounded: %d bytes", total)
	}
}

func TestEventWrittenOnCrashEvidence(t *testing.T) {
	d := openEngineTestDB(t)
	ev := CrashEvidence{
		At:           time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC),
		ServiceState: "failed", JournalTail: []string{"oops"},
		RevisionID: 3, ActiveJobID: "job-1", CDBHash: "abc", InSwap: true,
	}
	if err := WriteEvent(context.Background(), d, ev); err != nil {
		t.Fatal(err)
	}
	var ts, kind, severity, title, detail string
	err := d.QueryRow(`SELECT ts, kind, severity, title, detail_json FROM events ORDER BY id DESC LIMIT 1`).
		Scan(&ts, &kind, &severity, &title, &detail)
	if err != nil {
		t.Fatal(err)
	}
	if kind != "unbound_crash" || severity != "critical" || !strings.Contains(title, "Unbound crash/restart") {
		t.Fatalf("ts=%s kind=%s severity=%s title=%s", ts, kind, severity, title)
	}
	var got CrashEvidence
	if err := json.Unmarshal([]byte(detail), &got); err != nil {
		t.Fatal(err)
	}
	if got.RevisionID != 3 || got.ActiveJobID != "job-1" || got.CDBHash != "abc" || !got.InSwap {
		t.Fatalf("detail=%+v", got)
	}
	if WriteEvent(context.Background(), nil, ev) == nil {
		t.Fatal("expected error for nil db")
	}
}

type sysFakeRunner struct {
	state   string
	journal string
}

func (s *sysFakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	switch filepath.Base(name) {
	case "systemctl":
		if len(args) > 0 && args[0] == "show" {
			return s.state + "\n", nil
		}
	case "journalctl":
		return s.journal, nil
	}
	return "", nil
}

func TestSystemEvidenceSource(t *testing.T) {
	d := openEngineTestDB(t)
	now := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	if _, err := d.Exec(`INSERT INTO config_revisions(created_at,status,state_json) VALUES('2026-12-22T00:00:00Z','applied','{}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO jobs(id,created_at,type,status) VALUES('swap-1','2026-12-22T00:00:01Z','cdb.swap','running')`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cdb := filepath.Join(dir, "blacklist.db")
	prev := filepath.Join(dir, "blacklist.db.prev")
	if err := os.WriteFile(cdb, []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prev, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	src := &SystemEvidenceSource{
		Runner:      &sysFakeRunner{state: "active", journal: "line-a\nline-b\n"},
		DB:          d,
		CDBPath:     cdb,
		CDBPrevPath: prev,
		CoredumpDir: dir,
		NowFn:       func() time.Time { return now },
	}
	ev, err := Collect(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if ev.ServiceState != "active" || len(ev.JournalTail) != 2 || ev.RevisionID == 0 ||
		ev.ActiveJobID != "swap-1" || !ev.InSwap || ev.CDBHash == "" || ev.CDBPrevHash == "" {
		t.Fatalf("unexpected system evidence: %+v", ev)
	}
	if err := os.WriteFile(filepath.Join(dir, "core.unbound.123"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	ok, err := src.CoredumpAvailable(context.Background())
	if err != nil || !ok {
		t.Fatalf("coredump available=%v err=%v", ok, err)
	}
}
