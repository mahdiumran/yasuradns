package legacyimport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/auth"
	"yasuradns/internal/configstate"
	"yasuradns/internal/db"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "yasuradns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func collect(t *testing.T, o ScanOptions, s engine.Support) Plan {
	t.Helper()
	p, err := Collect(context.Background(), o, s, bigMem)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func apply1(t *testing.T, d *sql.DB, p Plan, opts ApplyOptions) (int64, []string, error) {
	t.Helper()
	return ApplyToDraft(context.Background(), d, p.Report, p.Mapped, p.Seed, opts)
}

func counts(t *testing.T, d *sql.DB) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, tbl := range []string{"whitelist_entries", "blacklist_local", "blocklist_sources", "clients", "lamanlabuh_ips",
		"forwarder_zones", "parent_resolvers", "hosts_entries", "inspector_favorites", "bloomfilter_zones", "users", "import_reports", "audit"} {
		var n int
		if err := d.QueryRow("SELECT count(*) FROM " + tbl).Scan(&n); err != nil {
			t.Fatal(err)
		}
		out[tbl] = n
	}
	return out
}

func TestApplyToDraft(t *testing.T) {
	ctx := context.Background()
	o := fixture(t)
	makeAuthDB(t, o.AuthDB, legacySchema, insertUser("admin"), insertUser("noc1"))
	before := snapshot(t, filepath.Dir(o.LegacyRoot))
	p := collect(t, o, patched)
	d := testDB(t)
	if _, err := d.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('admin','keep','superuser','x','x')`); err != nil {
		t.Fatal(err)
	}
	rev, warnings, err := apply1(t, d, p, ApplyOptions{ActorID: 1})
	if err != nil || rev != 1 {
		t.Fatalf("rev=%d err=%v", rev, err)
	}
	st, err := configstate.Load(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	m := p.Mapped
	if len(st.Whitelist) != len(m.Whitelist) || len(st.Clients) != len(m.Clients) || len(st.Hosts) != len(m.Hosts) ||
		len(st.ForwarderZones) != len(m.ForwarderZones) || len(st.ParentResolvers) != len(m.ParentResolvers) ||
		len(st.Lamanlabuh) != len(m.Lamanlabuh) || len(st.BlocklistSources) != len(m.BlocklistSources) {
		t.Fatalf("entities missing: %+v", counts(t, d))
	}
	for k, v := range m.Settings {
		if st.Settings[k] != v {
			t.Errorf("%s=%q want %q", k, st.Settings[k], v)
		}
	}
	if st.Settings["panel_custom_conf"] != p.Seed.CustomSnippet || st.Settings["panel_custom_conf"] == "" {
		t.Error("custom snippet not stored")
	}
	files, err := render.Render(st, render.Paths{})
	if err != nil || !strings.Contains(string(files[render.Paths{}.CustomSnippetConf()]), "cookie-secret") {
		t.Fatalf("snippet not rendered: %v", err)
	}
	var hash string
	var disabled int
	if err := d.QueryRow(`SELECT password_hash,disabled FROM users WHERE username='admin'`).Scan(&hash, &disabled); err != nil || hash != "keep" || disabled != 0 {
		t.Fatalf("existing admin overwritten: %q %d %v", hash, disabled, err)
	}
	if err := d.QueryRow(`SELECT password_hash,disabled FROM users WHERE username='noc1'`).Scan(&hash, &disabled); err != nil || disabled != 1 {
		t.Fatalf("imported user: %d %v", disabled, err)
	}
	if ok, _ := auth.Verify(hash, ""); ok {
		t.Fatal("imported hash verifies")
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "admin sudah ada") {
		t.Errorf("warnings: %v", warnings)
	}
	var summary, status, auditRow string
	if err := d.QueryRow(`SELECT summary_json,status FROM import_reports`).Scan(&summary, &status); err != nil || status != ReportApplied || !json.Valid([]byte(summary)) {
		t.Fatal(status, err)
	}
	if err := d.QueryRow(`SELECT action||summary||after_json FROM audit`).Scan(&auditRow); err != nil || !strings.HasPrefix(auditRow, "import.apply") {
		t.Fatal(auditRow, err)
	}
	for _, secret := range []string{"FAKE-community", fakeHash, cookieFake} {
		if strings.Contains(summary+auditRow, secret) {
			t.Errorf("leaks %q", secret)
		}
	}

	first := counts(t, d)
	// Operator additions survive a re-run, which duplicates nothing.
	if _, err := d.Exec(`INSERT INTO whitelist_entries(domain,note,created_at,updated_at) VALUES('mine.example','','x','x')`); err != nil {
		t.Fatal(err)
	}
	rev2, _, err := apply1(t, d, p, ApplyOptions{ExpectedRevision: &rev})
	if err != nil || rev2 != 2 {
		t.Fatalf("rev=%d err=%v", rev2, err)
	}
	second := counts(t, d)
	first["whitelist_entries"]++
	first["import_reports"]++
	first["audit"]++
	for k, v := range first {
		if second[k] != v {
			t.Errorf("%s=%d want %d", k, second[k], v)
		}
	}
	if _, _, err := apply1(t, d, p, ApplyOptions{ExpectedRevision: &rev}); !errors.Is(err, ErrStaleDraft) {
		t.Fatalf("stale: %v", err)
	}
	if got, _ := configstate.DraftRevision(ctx, d); got != 2 {
		t.Fatal("stale apply bumped revision", got)
	}
	if done, err := Imported(ctx, d); err != nil || !done {
		t.Fatal(done, err)
	}
	for k, v := range snapshot(t, filepath.Dir(o.LegacyRoot)) {
		if before[k] != v {
			t.Errorf("legacy tree modified: %s", k)
		}
	}
}

func TestApplyToDraftRollsBack(t *testing.T) {
	d := testDB(t)
	p := collect(t, fixture(t), patched)
	p.Mapped.Settings["cache_msg"] = "bogus"
	if _, _, err := apply1(t, d, p, ApplyOptions{}); err == nil {
		t.Fatal("unrenderable draft accepted")
	}
	if n := counts(t, d); n["whitelist_entries"] != 0 || n["import_reports"] != 0 || n["users"] != 0 {
		t.Fatalf("partial write: %v", n)
	}
}

func TestApplyToDraftUnsupportedBloomfilter(t *testing.T) {
	d := testDB(t)
	o := fixture(t)
	p := collect(t, o, engine.Support{})
	if _, _, err := apply1(t, d, p, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := configstate.Load(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	st.BloomfilterZones = []configstate.BloomfilterZone{{Zone: "late.example"}}
	files, err := render.Render(st, render.Paths{})
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range files {
		if strings.Contains(string(b), "bloomfilter-") || strings.Contains(string(b), `" bloomfilter`) {
			t.Errorf("%s renders bloomfilter for an unsupported engine", path)
		}
	}
	// A later import with a patched engine lifts the downgrade.
	if _, _, err := apply1(t, d, collect(t, o, patched), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	st, _ = configstate.Load(context.Background(), d)
	if !render.BloomfilterEnabled(st.Settings) {
		t.Fatal("downgrade not lifted")
	}
}

func TestSaveReportCapsScans(t *testing.T) {
	d, ctx := testDB(t), context.Background()
	if _, err := SaveReport(ctx, d, ReportApplied, Summary{}); err != nil {
		t.Fatal(err)
	}
	for range keepScans + 15 {
		if _, err := SaveReport(ctx, d, ReportScanned, Summary{}); err != nil {
			t.Fatal(err)
		}
	}
	var scans, applied int
	d.QueryRow(`SELECT count(*) FROM import_reports WHERE status=?`, ReportScanned).Scan(&scans)
	d.QueryRow(`SELECT count(*) FROM import_reports WHERE status=?`, ReportApplied).Scan(&applied)
	if scans != keepScans || applied != 1 {
		t.Fatalf("scans=%d applied=%d", scans, applied)
	}
}
