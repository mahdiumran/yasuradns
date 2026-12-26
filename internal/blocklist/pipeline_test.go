package blocklist

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"dnsku/internal/cdb"
	"dnsku/internal/protection"
)

func pipelineSource(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return ts, &hits
}

func pipelineOpts(t *testing.T, ts *httptest.Server) (RunOptions, string) {
	t.Helper()
	root := t.TempDir()
	target := filepath.Join(root, "etc/unbound/db/blacklist.db")
	return RunOptions{
		Sources:         []BlocklistSource{{ID: 1, URL: ts.URL + "/list", Enabled: true, Sort: 1}},
		SourceCachePath: filepath.Join(root, "var/lib/dnsku/blocklist/source.norm"),
		StagingDir:      filepath.Join(root, "var/lib/dnsku/staging/blocklist"),
		CDBTarget:       target,
		CDBPrev:         target + ".prev",
		MinDomains:      2,
		MinBytes:        10,
		AntiShrinkPct:   20,
		Fetch:           true,
		Fetcher:         testFetcher(ts),
	}, root
}

func TestRunPipelineSuccessOrderAndOutputs(t *testing.T) {
	body := "# komentar\n\nExample.COM.\nhttps://Sub.Example.org/path?q=1\nbad..domain\nblock.example\n"
	ts, hits := pipelineSource(t, http.StatusOK, body)
	opts, _ := pipelineOpts(t, ts)
	opts.LocalBlacklist = []BlacklistEntry{
		{ID: 1, Kind: "domain", Value: "manual.example"},
		{ID: 2, Kind: "url", Value: "https://ManualUrl.Example/path"},
	}
	oldData := makeCDB(t, "old.example", "older.example")
	writeFile(t, opts.CDBTarget, oldData)

	probes := 0
	opts.Probe = func(ctx context.Context) error {
		probes++
		r, err := cdb.Open(opts.CDBTarget)
		if err != nil {
			return err
		}
		defer r.Close()
		if _, _, ok, _ := r.LookupDomain("manual.example"); !ok {
			return errors.New("new CDB not active during probe")
		}
		return nil
	}
	var lines []string
	sum, err := Run(context.Background(), opts, func(s string) { lines = append(lines, s) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.SourceCount != 1 || sum.DomainCount != 5 || sum.PrevCount != 2 || sum.Health != "ok" {
		t.Fatalf("summary=%+v", sum)
	}
	if len(sum.Rejected) != 1 || !strings.Contains(sum.Rejected[0], "bad..domain") {
		t.Fatalf("rejected=%v", sum.Rejected)
	}
	if hits.Load() != 1 || probes != 1 {
		t.Fatalf("hits=%d probes=%d", hits.Load(), probes)
	}
	// Stage ordering in emitted logs.
	order := []string{"[fetch]", "[normalize]", "[merge]", "[validate]", "[build]", "[stage-validate]", "[trust]", "[swap]"}
	last := -1
	for _, marker := range order {
		idx := -1
		for i, ln := range lines {
			if strings.HasPrefix(ln, marker) && i > last {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.Fatalf("missing ordered stage %s in %v", marker, lines)
		}
		last = idx
	}

	// Active CDB and trust files contain upstream + local hosts.
	r, err := cdb.Open(opts.CDBTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, d := range []string{"example.com", "sub.example.org", "block.example", "manual.example", "manualurl.example"} {
		if _, _, ok, lerr := r.LookupDomain(d); lerr != nil || !ok {
			t.Fatalf("active CDB missing %s: ok=%v err=%v", d, ok, lerr)
		}
	}
	trust, _ := os.ReadFile(filepath.Join(filepath.Dir(opts.CDBTarget), "trust.txt"))
	wantTrust := "block.example\nexample.com\nmanual.example\nmanualurl.example\nsub.example.org\n"
	if string(trust) != wantTrust {
		t.Fatalf("active trust.txt=%q want %q", trust, wantTrust)
	}
	count, _ := os.ReadFile(filepath.Join(filepath.Dir(opts.CDBTarget), "trust.count"))
	if string(count) != "5\n" {
		t.Fatalf("active trust.count=%q", count)
	}
	stagedTrust, _ := os.ReadFile(filepath.Join(opts.StagingDir, "trust.txt"))
	stagedCount, _ := os.ReadFile(filepath.Join(opts.StagingDir, "trust.count"))
	if string(stagedTrust) != wantTrust || string(stagedCount) != "5\n" {
		t.Fatalf("staged trust=%q count=%q", stagedTrust, stagedCount)
	}
	if _, err := os.Stat(filepath.Join(opts.StagingDir, "blacklist.db.new")); err != nil {
		t.Fatalf("staged CDB missing: %v", err)
	}
	prev, _ := os.ReadFile(opts.CDBPrev)
	if !bytes.Equal(prev, oldData) {
		t.Fatal(".prev is not previous active CDB")
	}
	cache, _ := os.ReadFile(opts.SourceCachePath)
	if !strings.Contains(string(cache), "example.com") || strings.Contains(string(cache), "manual.example") {
		t.Fatalf("source cache should hold upstream only: %q", cache)
	}
}

func TestRunFailedFetchKeepsCacheAndActiveCDB(t *testing.T) {
	ts, _ := pipelineSource(t, http.StatusInternalServerError, "")
	opts, _ := pipelineOpts(t, ts)
	oldActive := makeCDB(t, "old.example", "keep.example")
	writeFile(t, opts.CDBTarget, oldActive)
	if err := SaveSourceSnapshot(opts.SourceCachePath, []string{"cached.example", "other.example"}); err != nil {
		t.Fatal(err)
	}
	cacheBefore, _ := os.ReadFile(opts.SourceCachePath)

	_, err := Run(context.Background(), opts, nil)
	if err == nil {
		t.Fatal("expected fetch failure")
	}
	if ErrorCode(err) != "fetch_failed" {
		t.Fatalf("code=%q err=%v", ErrorCode(err), err)
	}
	gotActive, _ := os.ReadFile(opts.CDBTarget)
	if !bytes.Equal(gotActive, oldActive) {
		t.Fatal("active CDB changed after failed fetch")
	}
	gotCache, _ := os.ReadFile(opts.SourceCachePath)
	if !bytes.Equal(gotCache, cacheBefore) {
		t.Fatal("source cache changed after failed fetch")
	}
	if _, serr := os.Stat(opts.CDBPrev); !os.IsNotExist(serr) {
		t.Fatalf(".prev should not be written on failed fetch: %v", serr)
	}
}

func TestRunValidationRejectsBeforeBuild(t *testing.T) {
	t.Run("min domains", func(t *testing.T) {
		ts, _ := pipelineSource(t, http.StatusOK, "only.example\n")
		opts, _ := pipelineOpts(t, ts)
		opts.MinDomains = 2
		opts.LocalBlacklist = nil
		_, err := Run(context.Background(), opts, nil)
		if ErrorCode(err) != "min_domains" {
			t.Fatalf("err=%v", err)
		}
		if _, serr := os.Stat(filepath.Join(opts.StagingDir, "blacklist.db.new")); !os.IsNotExist(serr) {
			t.Fatalf("staged CDB built despite rejection: %v", serr)
		}
	})
	t.Run("min bytes", func(t *testing.T) {
		ts, _ := pipelineSource(t, http.StatusOK, "a.example\nb.example\n")
		opts, _ := pipelineOpts(t, ts)
		opts.MinBytes = 10000
		_, err := Run(context.Background(), opts, nil)
		if ErrorCode(err) != "min_bytes" {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("html source", func(t *testing.T) {
		ts, _ := pipelineSource(t, http.StatusOK, "<!DOCTYPE html><html><body>access denied</body></html>")
		opts, _ := pipelineOpts(t, ts)
		_, err := Run(context.Background(), opts, nil)
		if err == nil {
			t.Fatal("expected HTML rejection")
		}
		if _, serr := os.Stat(filepath.Join(opts.StagingDir, "blacklist.db.new")); !os.IsNotExist(serr) {
			t.Fatalf("staged CDB built despite HTML: %v", serr)
		}
	})
	t.Run("html cache", func(t *testing.T) {
		ts, _ := pipelineSource(t, http.StatusOK, "a.example\nb.example\n")
		opts, _ := pipelineOpts(t, ts)
		opts.Fetch = false
		writeFile(t, opts.SourceCachePath, []byte("<html><body>error page</body></html>"))
		_, err := Run(context.Background(), opts, nil)
		if err == nil {
			t.Fatal("expected HTML cache rejection")
		}
	})
	t.Run("anti shrink", func(t *testing.T) {
		ts, _ := pipelineSource(t, http.StatusOK, "new.example\nother.example\n")
		opts, _ := pipelineOpts(t, ts)
		opts.MinDomains = 1
		opts.AntiShrinkPct = 50
		oldActive := makeCDB(t, "a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example", "i.example", "j.example")
		writeFile(t, opts.CDBTarget, oldActive)
		_, err := Run(context.Background(), opts, nil)
		if ErrorCode(err) != "anti_shrink" {
			t.Fatalf("code=%q err=%v", ErrorCode(err), err)
		}
		gotActive, _ := os.ReadFile(opts.CDBTarget)
		if !bytes.Equal(gotActive, oldActive) {
			t.Fatal("active changed on anti-shrink rejection")
		}
		if _, serr := os.Stat(filepath.Join(opts.StagingDir, "blacklist.db.new")); !os.IsNotExist(serr) {
			t.Fatalf("staged CDB built despite anti-shrink: %v", serr)
		}
	})
}

func TestRunLocalRebuildFromCacheWithoutFetch(t *testing.T) {
	ts, hits := pipelineSource(t, http.StatusOK, "one.example\ntwo.example\n")
	opts, _ := pipelineOpts(t, ts)
	opts.MinDomains = 1
	opts.LocalBlacklist = []BlacklistEntry{{ID: 1, Kind: "domain", Value: "local1.example"}}
	if _, err := Run(context.Background(), opts, nil); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits=%d", hits.Load())
	}
	cacheBefore, _ := os.ReadFile(opts.SourceCachePath)

	opts.Fetch = false
	opts.Fetcher = &Fetcher{AllowedHosts: map[string]bool{}} // must not be used
	opts.LocalBlacklist = append(opts.LocalBlacklist, BlacklistEntry{ID: 2, Kind: "url", Value: "https://local2.example/x"})
	sum, err := Run(context.Background(), opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || sum.SourceCount != 1 || sum.DomainCount != 4 {
		t.Fatalf("hits=%d summary=%+v", hits.Load(), sum)
	}
	r, err := cdb.Open(opts.CDBTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, d := range []string{"one.example", "two.example", "local1.example", "local2.example"} {
		if _, _, ok, lerr := r.LookupDomain(d); lerr != nil || !ok {
			t.Fatalf("rebuilt CDB missing %s", d)
		}
	}
	cacheAfter, _ := os.ReadFile(opts.SourceCachePath)
	if !bytes.Equal(cacheBefore, cacheAfter) {
		t.Fatal("local rebuild modified upstream cache")
	}
}

func TestRunSwapProbeFailureRollsBackAndReportsFailure(t *testing.T) {
	ts, _ := pipelineSource(t, http.StatusOK, "new1.example\nnew2.example\nnew3.example\n")
	opts, _ := pipelineOpts(t, ts)
	oldActive := makeCDB(t, "old1.example", "old2.example")
	writeFile(t, opts.CDBTarget, oldActive)
	if err := SaveSourceSnapshot(opts.SourceCachePath, []string{"cached1.example", "cached2.example"}); err != nil {
		t.Fatal(err)
	}
	cacheBefore, _ := os.ReadFile(opts.SourceCachePath)
	opts.Probe = func(ctx context.Context) error { return errors.New("probe simulated failure") }

	sum, err := Run(context.Background(), opts, nil)
	if err == nil {
		t.Fatal("expected swap failure")
	}
	if ErrorCode(err) != "probe_failed" {
		t.Fatalf("code=%q err=%v", ErrorCode(err), err)
	}
	if !sum.RolledBack || sum.Health != "failed" || !strings.Contains(sum.Evidence, "probe") {
		t.Fatalf("summary=%+v", sum)
	}
	gotActive, _ := os.ReadFile(opts.CDBTarget)
	if !bytes.Equal(gotActive, oldActive) {
		t.Fatal("active CDB not restored byte-for-byte")
	}
	gotPrev, _ := os.ReadFile(opts.CDBPrev)
	if !bytes.Equal(gotPrev, oldActive) {
		t.Fatal(".prev not kept as previous active")
	}
	cacheAfter, _ := os.ReadFile(opts.SourceCachePath)
	if !bytes.Equal(cacheBefore, cacheAfter) {
		t.Fatal("source cache changed on failed swap")
	}
	if _, serr := os.Stat(filepath.Join(opts.StagingDir, "blacklist.db.new")); !os.IsNotExist(serr) {
		t.Fatalf("staged CDB left behind after failure: %v", serr)
	}
}

func TestRunIdempotentCleanupAndRerun(t *testing.T) {
	ts, hits := pipelineSource(t, http.StatusOK, "one.example\ntwo.example\nthree.example\n")
	opts, _ := pipelineOpts(t, ts)
	if err := os.MkdirAll(opts.StagingDir, 0755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(opts.StagingDir, ".dnsku-blocklist-stale.tmp")
	if err := os.WriteFile(stale, []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), opts, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), opts, nil); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits=%d", hits.Load())
	}
	entries, _ := os.ReadDir(opts.StagingDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".dnsku-blocklist-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	count, _ := os.ReadFile(filepath.Join(filepath.Dir(opts.CDBTarget), "trust.count"))
	if string(count) != "3\n" {
		t.Fatalf("count=%q", count)
	}
	// Validate helper types compile and precedence sees the active CDB.
	r, err := cdb.Open(opts.CDBTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v := protection.Precedence("two.example", nil, nil, r)
	if v.Verdict != "blacklisted_cdb" || v.CDBHit != "two.example" {
		t.Fatalf("verdict=%+v", v)
	}
}
