package jobs

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"yasuradns/internal/db"
)

func testManager(t *testing.T) *Manager {
	t.Helper()
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return &Manager{DB: d}
}

func TestCreateLogFinishPersists(t *testing.T) {
	m := testManager(t)
	ctx := context.Background()
	j, err := m.Create(ctx, "apply", 7, map[string]any{"revision": 2})
	if err != nil {
		t.Fatal(err)
	}
	if j.ID == "" || j.Status != "queued" {
		t.Fatalf("%+v", j)
	}
	if err := m.Start(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Log(ctx, j.ID, "stdout", "hello"); err != nil {
		t.Fatal(err)
	}
	if err := m.Finish(ctx, j.ID, "succeeded", map[string]bool{"ok": true}, ""); err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "succeeded" || got.StartedAt == nil || got.FinishedAt == nil {
		t.Fatalf("%+v", got)
	}
	lines, err := m.Lines(ctx, j.ID, 0)
	if err != nil || len(lines) != 1 || lines[0].Text != "hello" || lines[0].Seq != 1 {
		t.Fatalf("lines=%+v err=%v", lines, err)
	}
}

func TestSubscribeReceivesLines(t *testing.T) {
	m := testManager(t)
	ctx := context.Background()
	j, _ := m.Create(ctx, "test", 1, nil)
	ch, cancel := m.Subscribe(j.ID)
	defer cancel()
	if err := m.Log(ctx, j.ID, "stdout", "one"); err != nil {
		t.Fatal(err)
	}
	select {
	case ln := <-ch:
		if ln.Text != "one" || ln.Seq != 1 {
			t.Fatalf("%+v", ln)
		}
	case <-time.After(time.Second):
		t.Fatal("no line received")
	}
}

func TestLinesAfterSeq(t *testing.T) {
	m := testManager(t)
	ctx := context.Background()
	j, _ := m.Create(ctx, "test", 1, nil)
	for _, s := range []string{"a", "b", "c"} {
		if err := m.Log(ctx, j.ID, "stdout", s); err != nil {
			t.Fatal(err)
		}
	}
	lines, err := m.Lines(ctx, j.ID, 1)
	if err != nil || len(lines) != 2 || lines[0].Text != "b" || lines[1].Seq != 3 {
		t.Fatalf("%+v err=%v", lines, err)
	}
}

func TestActiveApply(t *testing.T) {
	m := testManager(t)
	ctx := context.Background()
	if active, _ := m.ActiveApply(ctx); active {
		t.Fatal("no active expected")
	}
	j, _ := m.Create(ctx, "apply", 1, nil)
	if active, _ := m.ActiveApply(ctx); !active {
		t.Fatal("queued apply not detected")
	}
	_ = m.Start(ctx, j.ID)
	if active, _ := m.ActiveApply(ctx); !active {
		t.Fatal("running apply not detected")
	}
	_ = m.Finish(ctx, j.ID, "succeeded", nil, "")
	if active, _ := m.ActiveApply(ctx); active {
		t.Fatal("finished apply still active")
	}
	j2, _ := m.Create(ctx, "blocklist", 1, nil)
	if active, _ := m.ActiveApply(ctx); active {
		t.Fatal("non-apply job counted")
	}
	_ = m.Finish(ctx, j2.ID, "succeeded", nil, "")
}

func TestFinishIsIdempotent(t *testing.T) {
	m := testManager(t)
	ctx := context.Background()
	j, _ := m.Create(ctx, "x", 1, nil)
	if err := m.Finish(ctx, j.ID, "failed", nil, "boom"); err != nil {
		t.Fatal(err)
	}
	if err := m.Finish(ctx, j.ID, "succeeded", nil, ""); err != nil {
		t.Fatal(err)
	}
	got, _ := m.Get(ctx, j.ID)
	if got.Status != "failed" || got.Error != "boom" {
		t.Fatalf("overwritten: %+v", got)
	}
}

func TestFailInterruptedClearsOrphans(t *testing.T) {
	m := testManager(t)
	ctx := context.Background()
	run, _ := m.Create(ctx, "blocklist.update", 1, nil)
	_ = m.Start(ctx, run.ID)
	done, _ := m.Create(ctx, "apply", 1, nil)
	_ = m.Finish(ctx, done.ID, "succeeded", nil, "")
	if _, err := m.DB.ExecContext(ctx, `INSERT INTO blocklist_runs(started_at, status, job_id) VALUES('x','running',?)`, run.ID); err != nil {
		t.Fatal(err)
	}
	n, err := m.FailInterrupted(ctx)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if active, _ := m.Active(ctx, "blocklist.update"); active {
		t.Fatal("orphan still blocks new blocklist jobs")
	}
	if j, _ := m.Get(ctx, done.ID); j.Status != "succeeded" {
		t.Fatalf("finished job changed: %+v", j)
	}
	var st string
	_ = m.DB.QueryRowContext(ctx, `SELECT status FROM blocklist_runs`).Scan(&st)
	if st != "failed" {
		t.Fatalf("run status %q", st)
	}
}
