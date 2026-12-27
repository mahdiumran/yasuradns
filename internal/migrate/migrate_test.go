package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/configstate"
	"yasuradns/internal/db"
	"yasuradns/internal/legacyimport"
	"yasuradns/internal/render"
)

type fake struct {
	steps    []string
	fail     string
	imported bool
}

func (f *fake) io(input string, out io.Writer) IO {
	step := func(name string) error {
		f.steps = append(f.steps, name)
		if f.fail == name {
			return errors.New(name + " rusak")
		}
		return nil
	}
	return IO{
		In: strings.NewReader(input), Out: out,
		Collect: func(context.Context, bool) (legacyimport.Plan, error) {
			return legacyimport.Plan{Report: legacyimport.ScanReport{Detected: true}}, step("scan")
		},
		Imported: func(context.Context) (bool, error) { return f.imported, nil },
		Backup:   func(context.Context, string) (string, error) { return "/b/a.tar.gz", step("backup") },
		Import: func(context.Context, legacyimport.Plan, *int64) (int64, []string, error) {
			return 4, []string{"w1"}, step("import")
		},
		Apply: func(context.Context, int64) error { return step("apply") },
	}
}

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name, input, fail, steps string
		opts                     Options
		imported                 bool
		err                      error
		failed                   bool
	}{
		{name: "confirmed", input: "MIGRASI\n", steps: "scan backup import"},
		{name: "refused", input: "no\n", steps: "scan", err: ErrAborted, failed: true},
		{name: "eof", steps: "scan", err: ErrAborted, failed: true},
		{name: "yes apply", opts: Options{Yes: true, Apply: true}, steps: "scan backup import apply"},
		{name: "scan fails", opts: Options{Yes: true}, fail: "scan", steps: "scan", failed: true},
		{name: "backup fails", opts: Options{Yes: true, Apply: true}, fail: "backup", steps: "scan backup", failed: true},
		{name: "import fails", opts: Options{Yes: true, Apply: true}, fail: "import", steps: "scan backup import", failed: true},
		{name: "apply fails", opts: Options{Yes: true, Apply: true}, fail: "apply", steps: "scan backup import apply", failed: true},
		{name: "dry run", opts: Options{DryRun: true, Yes: true, Apply: true}, imported: true, steps: "scan"},
		{name: "already imported", opts: Options{Yes: true}, imported: true, steps: "scan", err: ErrAlreadyImported, failed: true},
		{name: "forced", opts: Options{Yes: true, Force: true}, imported: true, steps: "scan backup import"},
	} {
		f := &fake{fail: tc.fail, imported: tc.imported}
		var out strings.Builder
		tc.opts.ReportPath = filepath.Join(t.TempDir(), "r.json")
		res, err := Run(context.Background(), tc.opts, f.io(tc.input, &out))
		if (err != nil) != tc.failed || tc.err != nil && !errors.Is(err, tc.err) {
			t.Errorf("%s: err %v", tc.name, err)
		}
		if got := strings.Join(f.steps, " "); got != tc.steps {
			t.Errorf("%s: steps %q want %q", tc.name, got, tc.steps)
		}
		if (tc.fail == "import" || tc.fail == "apply") && (!strings.Contains(out.String(), "/b/a.tar.gz") || res.RollbackHint == "") {
			t.Errorf("%s: no rollback hint", tc.name)
		}
		raw, rerr := os.ReadFile(tc.opts.ReportPath)
		var decoded Result
		if rerr != nil || json.Unmarshal(raw, &decoded) != nil || (decoded.Error != "") != tc.failed {
			t.Errorf("%s: report %s %v", tc.name, raw, rerr)
		}
	}
}

func TestRunNoLegacyAndExistingReport(t *testing.T) {
	f := &fake{}
	h := f.io("", io.Discard)
	h.Collect = func(context.Context, bool) (legacyimport.Plan, error) { return legacyimport.Plan{}, nil }
	if _, err := Run(context.Background(), Options{Yes: true}, h); !errors.Is(err, ErrNoLegacy) || len(f.steps) != 0 {
		t.Fatal(err, f.steps)
	}
	path := filepath.Join(t.TempDir(), "keep")
	os.WriteFile(path, []byte("keep"), 0o600)
	if _, err := Run(context.Background(), Options{Yes: true, ReportPath: path}, f.io("", io.Discard)); err == nil || len(f.steps) != 0 {
		t.Fatal("overwrote an existing file", err)
	}
}

func testDraft(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec(`UPDATE settings SET v='1' WHERE k='draft_revision'; UPDATE settings SET v='no' WHERE k='dnssec'`); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestApplyDraft(t *testing.T) {
	ctx := context.Background()
	for _, fail := range []bool{false, true} {
		d := testDraft(t)
		root := t.TempDir()
		env := &apply.SimulatedEnv{}
		if fail {
			env.FailRun = func(name string, _ ...string) error {
				if strings.HasSuffix(name, "checkconf") {
					return errors.New("bad")
				}
				return nil
			}
		}
		paths := render.Paths{Root: root}
		svc := apply.New(env, apply.Options{StagingDir: filepath.Join(root, "stage"), AllowTakeover: true})
		err := ApplyDraft(ctx, d, svc, paths, 1, io.Discard)
		applied, _ := configstate.AppliedRevision(ctx, d)
		if fail && (err == nil || applied != 0) || !fail && (err != nil || applied != 1) {
			t.Fatal(fail, err, applied)
		}
		if !fail {
			rev, err := configstate.LatestApplied(ctx, d)
			if err != nil || len(rev.FilesJSON) < 10 || rev.SHA256 == "" {
				t.Fatal(rev, err)
			}
		}
	}
}
