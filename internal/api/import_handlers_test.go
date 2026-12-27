package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/auth"
	"yasuradns/internal/helper"
	"yasuradns/internal/legacyimport"
	"yasuradns/internal/render"
)

const handWritten = "server:\n    interface: 0.0.0.0\n"

type importEnv struct {
	*testEnv
	cookie *http.Cookie
	csrf   string
	legacy string
}

// newImportEnv is a production-like server (no takeover) with a fake legacy box.
func newImportEnv(t *testing.T) *importEnv {
	t.Helper()
	e := newTestEnv(t, false, false)
	legacy := filepath.Join(e.root, "legacy")
	for path, body := range map[string]string{
		filepath.Join(legacy, "whitelist.db"):    "allowed.example\n",
		filepath.Join(legacy, "clients.ip"):      "192.0.2.0/24\n",
		render.Paths{Root: e.root}.UnboundConf(): handWritten,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sim := &apply.SimulatedEnv{}
	e.srv.Helper = helper.DirectCaller{Deps: helper.Deps{Env: sim, DB: e.db, Paths: e.srv.Paths, Migration: &helper.MigrationDeps{
		Scan:        legacyimport.ScanOptions{LegacyRoot: legacy, UnboundConf: e.srv.Paths.UnboundConf()},
		BackupPaths: []string{legacy}, BackupDir: filepath.Join(e.root, "backups"),
	}}}
	c, csrf, status, code := e.login(t, "tester", "secret123")
	if status != 200 {
		t.Fatal(status, code)
	}
	return &importEnv{testEnv: e, cookie: c, csrf: csrf, legacy: legacy}
}

func (e *importEnv) call(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	return e.rawRequest(t, method, path, body, false, map[string]string{
		"Cookie": e.cookie.Name + "=" + e.cookie.Value, "X-CSRF-Token": e.csrf,
	})
}

func (e *importEnv) job(t *testing.T, path string, body any) (string, importResult) {
	t.Helper()
	status, env := e.call(t, "POST", path, body)
	if status != http.StatusAccepted {
		t.Fatal(status, env)
	}
	id := env["data"].(map[string]any)["job_id"].(string)
	for range 200 {
		job, err := e.srv.Jobs.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if job.Status == "succeeded" || job.Status == "failed" {
			var res importResult
			_ = json.Unmarshal(job.ResultJSON, &res)
			return job.Status + " " + job.Error, res
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return "", importResult{}
}

func (e *importEnv) count(t *testing.T, table string) (n int) {
	t.Helper()
	if err := e.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestImportScanNeverWritesDraft(t *testing.T) {
	e := newImportEnv(t)
	status, env := e.call(t, "GET", "/api/import/scan", nil)
	if status != 200 {
		t.Fatal(status, env)
	}
	if env["data"].(map[string]any)["summary"].(map[string]any)["detected"] != true {
		t.Fatal(env)
	}
	if e.count(t, "whitelist_entries") != 0 || e.count(t, "clients") != 0 {
		t.Fatal("scan wrote the draft")
	}
	if b, _ := os.ReadFile(e.srv.Paths.UnboundConf()); string(b) != handWritten {
		t.Fatal("scan touched unbound.conf")
	}
	if _, env = e.call(t, "GET", "/api/import/status", nil); env["data"].(map[string]any)["visible"] != true {
		t.Fatal(env)
	}
}

func TestImportSuperuserOnly(t *testing.T) {
	e := newImportEnv(t)
	hash, _ := auth.Hash("secret123")
	for _, role := range []string{"noc", "viewer"} {
		if _, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES(?,?,?,'','')`, role, hash, role); err != nil {
			t.Fatal(err)
		}
		c, csrf, status, _ := e.login(t, role, "secret123")
		if status != 200 {
			t.Fatal(status)
		}
		e.cookie, e.csrf = c, csrf
		for _, req := range [][2]string{
			{"GET", "/api/import/status"}, {"GET", "/api/import/scan"},
			{"POST", "/api/import/apply"}, {"POST", "/api/import/migrate"},
		} {
			if status, env := e.call(t, req[0], req[1], map[string]any{}); status != http.StatusForbidden {
				t.Fatal(role, req, status, env)
			}
		}
	}
	if e.count(t, "jobs") != 0 || e.count(t, "import_reports") != 0 {
		t.Fatal("forbidden request had an effect")
	}
}

func TestImportMigrateRequiresBackupAck(t *testing.T) {
	e := newImportEnv(t)
	status, env := e.call(t, "POST", "/api/import/migrate", map[string]any{"apply": true})
	if status != http.StatusBadRequest || env["code"] != "backup_ack_required" || e.count(t, "jobs") != 0 {
		t.Fatal(status, env)
	}
}

// Without an import the panel must keep refusing a hand-written unbound.conf;
// after one it may take over.
func TestImportThenTakeover(t *testing.T) {
	e := newImportEnv(t)
	status, env := e.call(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": true})
	if status != http.StatusConflict || env["code"] != "unmanaged_config_present" {
		t.Fatal(status, env)
	}
	if got, res := e.job(t, "/api/import/apply", map[string]any{"expected_revision": 0}); got != "succeeded " || res.DraftRevision != 1 || res.Applied || res.BackupPath != "" {
		t.Fatal(got, res)
	}
	if e.count(t, "whitelist_entries") != 1 {
		t.Fatal("draft not written")
	}
	// The test applier stands in for the helper's, which gets the same hook.
	e.srv.Applier = apply.New(e.env, apply.Options{
		StagingDir: filepath.Join(e.root, "var/lib/yasuradns/staging"),
		Takeover: func(ctx context.Context, conf []byte) (bool, error) {
			return legacyimport.TakeoverAllowed(ctx, e.db, conf)
		},
	})
	// A hand edit after the import is not what was imported: no takeover.
	confPath := e.srv.Paths.UnboundConf()
	orig, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(confPath, append(slices.Clone(orig), "# edited\n"...), 0644); err != nil {
		t.Fatal(err)
	}
	status, env = e.call(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": true})
	if status != http.StatusConflict || env["code"] != "unmanaged_config_present" {
		t.Fatal("edited config must block takeover", status, env)
	}
	if err := os.WriteFile(confPath, orig, 0644); err != nil {
		t.Fatal(err)
	}
	status, env = e.call(t, "POST", "/api/config/apply", map[string]any{"restart_confirmed": true})
	if status != http.StatusAccepted {
		t.Fatal(status, env)
	}
}

func TestImportMigrateBacksUpImportsAndApplies(t *testing.T) {
	e := newImportEnv(t)
	e.srv.Applier = apply.New(e.env, apply.Options{
		StagingDir: filepath.Join(e.root, "var/lib/yasuradns/staging"),
		Takeover: func(ctx context.Context, conf []byte) (bool, error) {
			return legacyimport.TakeoverAllowed(ctx, e.db, conf)
		},
	})
	got, res := e.job(t, "/api/import/migrate", map[string]any{"backup_ack": true, "apply": true})
	if got != "succeeded " || !res.Applied || res.RollbackHint == "" {
		t.Fatal(got, res)
	}
	if _, err := os.Stat(res.BackupPath); err != nil {
		t.Fatal(err)
	}
	if e.count(t, "config_revisions") != 1 {
		t.Fatal("applied revision not recorded")
	}
}

func TestImportStaleDraftFailsJob(t *testing.T) {
	e := newImportEnv(t)
	got, res := e.job(t, "/api/import/migrate", map[string]any{"backup_ack": true, "expected_revision": 7})
	if got == "succeeded " || res.BackupPath == "" || e.count(t, "whitelist_entries") != 0 {
		t.Fatal(got, res)
	}
}
