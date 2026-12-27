package configstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	"yasuradns/internal/db"
)

func testDB2(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestRestoreReplacesLamanlabuh(t *testing.T) {
	real := testDB2(t)
	st := State{Settings: map[string]string{"dnssec": "no"}, Lamanlabuh: []LamanlabuhIP{{IP: "1.1.1.1", Family: "v4", Enabled: true}, {IP: "2.2.2.2", Family: "v4", Enabled: true}}}
	if err := Restore(context.Background(), real, st); err != nil {
		t.Fatal(err)
	}
	got, err := Load(context.Background(), real)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Lamanlabuh) != 2 || got.Settings["dnssec"] != "no" {
		t.Fatalf("%+v", got)
	}
	st.Lamanlabuh = []LamanlabuhIP{{IP: "3.3.3.3", Family: "v4", Enabled: true}}
	if err := Restore(context.Background(), real, st); err != nil {
		t.Fatal(err)
	}
	got, _ = Load(context.Background(), real)
	if len(got.Lamanlabuh) != 1 || got.Lamanlabuh[0].IP != "3.3.3.3" {
		t.Fatalf("%+v", got.Lamanlabuh)
	}
}

func TestSnapshotIsStableJSON(t *testing.T) {
	d := testDB2(t)
	_ = Restore(context.Background(), d, State{Lamanlabuh: []LamanlabuhIP{{IP: "2.2.2.2", Family: "v4", Enabled: true}, {IP: "1.1.1.1", Family: "v4", Enabled: true}}})
	st, _ := Snapshot(context.Background(), d)
	a, _ := json.Marshal(st)
	b, _ := json.Marshal(st)
	if string(a) != string(b) {
		t.Fatal("not deterministic")
	}
}

func TestBumpDraftIsMonotonic(t *testing.T) {
	d := testDB2(t)
	for i := int64(1); i <= 3; i++ {
		got, err := BumpDraft(context.Background(), d)
		if err != nil || got != i {
			t.Fatalf("got=%d err=%v", got, err)
		}
	}
}

func TestCreateAndGetRevision(t *testing.T) {
	d := testDB2(t)
	rev, err := CreateRevision(context.Background(), d, 1, []byte(`{"settings":{}}`), []byte(`{}`), "abc", 1, "note")
	if err != nil {
		t.Fatal(err)
	}
	r, err := GetRevision(context.Background(), d, rev)
	if err != nil || r.SHA256 != "abc" || r.Status != "draft" {
		t.Fatalf("%+v err=%v", r, err)
	}
	if err := MarkApplied(context.Background(), d, rev); err != nil {
		t.Fatal(err)
	}
	la, err := LatestApplied(context.Background(), d)
	if err != nil || la.ID != rev || la.AppliedAt == nil {
		t.Fatalf("%+v err=%v", la, err)
	}
	rows, _ := ListRevisions(context.Background(), d, 10)
	if len(rows) != 1 {
		t.Fatalf("rows=%d", len(rows))
	}
}

func TestListRevisionsNewestFirst(t *testing.T) {
	d := testDB2(t)
	for _, sha := range []string{"one", "two"} {
		_, _ = CreateRevision(context.Background(), d, 1, []byte(`{}`), []byte(`{}`), sha, 1, "")
	}
	rows, _ := ListRevisions(context.Background(), d, 10)
	if len(rows) != 2 || rows[0].SHA256 != "two" {
		t.Fatalf("%+v", rows)
	}
}

// A snapshot taken before a setting key existed must reset that key, not keep the draft value.
func TestRestoreResetsKeysMissingFromSnapshot(t *testing.T) {
	d := testDB2(t)
	ctx := context.Background()
	if _, err := d.Exec(`INSERT INTO settings(k,v) VALUES('val_permissive_mode','yes') ON CONFLICT(k) DO UPDATE SET v='yes'`); err != nil {
		t.Fatal(err)
	}
	if err := Restore(ctx, d, State{Settings: map[string]string{"dnssec": "no"}}); err != nil {
		t.Fatal(err)
	}
	got, err := Load(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	if got.Settings["val_permissive_mode"] != "no" || got.Settings["dnssec"] != "no" {
		t.Fatalf("settings=%v", got.Settings)
	}
}
