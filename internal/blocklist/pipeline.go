package blocklist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/cdb"
	"yasuradns/internal/protection"
)

type (
	BlocklistSource = protection.BlocklistSource
	BlacklistEntry  = protection.BlacklistEntry
)

type RunOptions struct {
	Sources         []BlocklistSource
	LocalBlacklist  []BlacklistEntry
	SourceCachePath string
	StagingDir      string
	CDBTarget       string
	CDBPrev         string
	MinDomains      int
	MinBytes        int
	AntiShrinkPct   int
	Fetch           bool

	Fetcher *Fetcher
	Probe   func(ctx context.Context) error
	Owner   string
	Now     func() time.Time
	JobID   string
	ActorID int64
}

type RunSummary struct {
	SourceCount int      `json:"source_count"`
	DomainCount int      `json:"domain_count"`
	PrevCount   int      `json:"prev_count"`
	Rejected    []string `json:"rejected"`
	Health      string   `json:"health"`
	BuildMS     int64    `json:"build_ms,omitempty"`
	RolledBack  bool     `json:"rolled_back,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
}

// Executor runs the blocklist pipeline. Production wires this to the helper
// operation; dev/tests use the in-process Run implementation.
type Executor interface {
	Run(ctx context.Context, opts RunOptions, emit func(string)) (RunSummary, error)
}

type RunnerFunc func(ctx context.Context, opts RunOptions, emit func(string)) (RunSummary, error)

func (f RunnerFunc) Run(ctx context.Context, opts RunOptions, emit func(string)) (RunSummary, error) {
	return f(ctx, opts, emit)
}

func enabledSources(sources []BlocklistSource) []BlocklistSource {
	out := make([]BlocklistSource, 0, len(sources))
	for _, s := range sources {
		if s.Enabled {
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Sort != out[j].Sort {
			return out[i].Sort < out[j].Sort
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func cleanupStaleTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), ".yasuradns-blocklist-") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func writeStagingAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".yasuradns-blocklist-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		tmp.Close()
		_ = os.Remove(name)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return fsyncDir(dir)
}

func rejectedStrings(prefix string, rejected []RejectedLine) []string {
	out := make([]string, 0, len(rejected))
	for _, r := range rejected {
		out = append(out, fmt.Sprintf("%s baris %d: %s (%s)", prefix, r.Line, r.Value, r.Reason))
	}
	return out
}

func buildCDB(ctx context.Context, path string, domains []string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".yasuradns-blocklist-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	bw := bufio.NewWriterSize(tmp, 1<<20)
	w := cdb.NewWriter(bw)
	for i, d := range domains {
		if i%8192 == 0 {
			if err := checkCancelled(ctx); err != nil {
				tmp.Close()
				return err
			}
		}
		k, err := cdb.WireKey(d)
		if err != nil {
			tmp.Close()
			return runErr("invalid_domain", fmt.Sprintf("domain tidak valid: %q", d), err)
		}
		if err := w.Add(k, nil); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := w.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return fsyncDir(dir)
}

func verifyStagedCDB(ctx context.Context, path string, domains []string) error {
	if err := ValidateStaged(ctx, path, len(domains), nil); err != nil {
		code := ErrorCode(err)
		if code == "" {
			code = "invalid_cdb"
		}
		return runErr(code, "validasi CDB staging gagal", err)
	}
	r, err := cdb.Open(path)
	if err != nil {
		return runErr("invalid_cdb", "CDB staging tidak dapat dibuka", err)
	}
	defer r.Close()
	if r.Count() != len(domains) {
		return runErr("invalid_cdb", fmt.Sprintf("jumlah CDB %d tidak cocok dengan daftar %d", r.Count(), len(domains)), nil)
	}
	if len(domains) > 0 {
		sample := domains[0]
		match, _, ok, lerr := r.LookupDomain(sample)
		if lerr != nil || !ok || match == "" {
			return runErr("invalid_cdb", fmt.Sprintf("domain sampel %s tidak ditemukan di CDB staging", sample), lerr)
		}
	}
	return nil
}

// Run executes the blocklist update pipeline:
// fetch/normalize sources (or load cache) -> merge local blacklist -> validate
// -> build and validate staged CDB -> write staged trust files -> safe swap ->
// activate trust files -> persist source snapshot.
func Run(ctx context.Context, opts RunOptions, emit func(string)) (summary RunSummary, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if emit == nil {
		emit = func(string) {}
	}
	summary = RunSummary{Rejected: []string{}, Health: "failed"}
	if opts.StagingDir == "" {
		return summary, runErr("invalid_request", "direktori staging wajib diisi", nil)
	}
	if opts.CDBTarget == "" {
		return summary, runErr("invalid_request", "path CDB target wajib diisi", nil)
	}
	if opts.CDBPrev == "" {
		opts.CDBPrev = opts.CDBTarget + ".prev"
	}
	if err := checkCancelled(ctx); err != nil {
		return summary, err
	}

	sources := enabledSources(opts.Sources)
	summary.SourceCount = len(sources)
	var upstream []string
	rejected := []string{}
	// No source was ever fetched (empty snapshot, or none and an empty CDB): the
	// list holds manual entries only, so the size limits for sources do not apply.
	localOnly := false

	if opts.Fetch {
		if len(sources) == 0 {
			return summary, runErr("no_sources", "tidak ada sumber blocklist aktif", nil)
		}
		fetcher := opts.Fetcher
		if fetcher == nil {
			fetcher = DefaultFetcher()
		}
		for i, src := range sources {
			if err := checkCancelled(ctx); err != nil {
				return summary, err
			}
			emit(fmt.Sprintf("[fetch] (%d/%d) %s", i+1, len(sources), src.URL))
			res, ferr := fetcher.Fetch(ctx, src.URL, 0)
			if ferr != nil {
				return summary, runErr("fetch_failed", fmt.Sprintf("gagal fetch sumber %s", src.URL), ferr)
			}
			emit(fmt.Sprintf("[normalize] %s: %d byte", src.URL, res.Bytes))
			domains, rej, nerr := NormalizeSource(res.Body)
			if nerr != nil {
				return summary, runErr("normalize_failed", fmt.Sprintf("gagal normalisasi sumber %s", src.URL), nerr)
			}
			rejected = append(rejected, rejectedStrings(src.URL, rej)...)
			upstream = append(upstream, domains...)
		}
	} else {
		if opts.SourceCachePath == "" {
			return summary, runErr("source_cache_missing", "path snapshot sumber kosong", nil)
		}
		emit("[cache] memuat snapshot sumber " + opts.SourceCachePath)
		data, rerr := os.ReadFile(opts.SourceCachePath)
		if errors.Is(rerr, fs.ErrNotExist) && previousDomainCount(opts.CDBTarget) == 0 {
			rerr = nil
		}
		localOnly = rerr == nil && len(data) == 0
		if rerr != nil {
			return summary, runErr("source_cache_missing", "snapshot sumber tidak ditemukan: "+opts.SourceCachePath, rerr)
		}
		domains, rej, nerr := NormalizeSource(data)
		if nerr != nil {
			return summary, runErr("source_cache_invalid", "snapshot sumber tidak valid", nerr)
		}
		rejected = append(rejected, rejectedStrings("[cache]", rej)...)
		emit(fmt.Sprintf("[normalize] cache: %d domain", len(domains)))
		upstream = append(upstream, domains...)
	}

	// Sort+compact instead of sets: 10M-domain lists must fit in a few hundred MB.
	sort.Strings(upstream)
	upstream = slices.Compact(upstream)
	if upstream == nil {
		upstream = []string{}
	}

	merged := slices.Clone(upstream)
	localCount := 0
	for _, e := range opts.LocalBlacklist {
		host := protection.HostForEntry(e)
		if host == "" {
			rejected = append(rejected, fmt.Sprintf("blacklist lokal: %q tidak valid", e.Value))
			continue
		}
		localCount++
		merged = append(merged, host)
	}
	if localCount > 0 {
		sort.Strings(merged)
		merged = slices.Compact(merged)
	}
	summary.DomainCount = len(merged)
	summary.Rejected = rejected
	emit(fmt.Sprintf("[merge] %d domain (%d upstream, %d lokal)", len(merged), len(upstream), localCount))

	summary.PrevCount = previousDomainCount(opts.CDBTarget)
	if localOnly {
		emit("[validate] belum ada daftar sumber: hanya blacklist manual")
	} else {
		emit(fmt.Sprintf("[validate] minimum %d domain / %d byte, anti-shrink %d%% dari %d",
			opts.MinDomains, opts.MinBytes, opts.AntiShrinkPct, summary.PrevCount))
		if err := ValidateDomains(merged, ValidateOptions{
			MinDomains:    opts.MinDomains,
			MinBytes:      opts.MinBytes,
			PrevCount:     summary.PrevCount,
			AntiShrinkPct: opts.AntiShrinkPct,
		}); err != nil {
			return summary, err
		}
	}
	if err := checkCancelled(ctx); err != nil {
		return summary, err
	}

	if err := os.MkdirAll(opts.StagingDir, 0755); err != nil {
		return summary, runErr("stage_failed", "gagal menyiapkan direktori staging", err)
	}
	cleanupStaleTemps(opts.StagingDir)

	stagedCDB := filepath.Join(opts.StagingDir, "blacklist.db.new")
	stagedTrust := filepath.Join(opts.StagingDir, "trust.txt")
	stagedCount := filepath.Join(opts.StagingDir, "trust.count")
	// Staging copies are never reused: once active (or failed) they only hold
	// ~800 MB of disk, so they go either way.
	defer func() {
		_ = os.Remove(stagedCDB)
		_ = os.Remove(stagedTrust)
		_ = os.Remove(stagedCount)
	}()

	emit(fmt.Sprintf("[build] CDB %d domain", len(merged)))
	buildStart := time.Now()
	if err := buildCDB(ctx, stagedCDB, merged); err != nil {
		return summary, err
	}
	summary.BuildMS = time.Since(buildStart).Milliseconds()
	emit(fmt.Sprintf("[stage-validate] CDB staging %d byte", fileSize(stagedCDB)))
	if err := verifyStagedCDB(ctx, stagedCDB, merged); err != nil {
		return summary, err
	}

	emit("[trust] menulis trust.txt dan trust.count di staging")
	if err := writeStagingAtomic(stagedTrust, RenderSourceSnapshot(merged), 0644); err != nil {
		return summary, runErr("stage_failed", "gagal menulis trust.txt staging", err)
	}
	if err := writeStagingAtomic(stagedCount, []byte(strconv.Itoa(len(merged))+"\n"), 0644); err != nil {
		return summary, runErr("stage_failed", "gagal menulis trust.count staging", err)
	}

	emit("[swap] aktivasi CDB aman")
	swapRes, serr := SafeSwap(ctx, SwapRequest{
		StagedCDB:  stagedCDB,
		TargetPath: opts.CDBTarget,
		PrevPath:   opts.CDBPrev,
		Probe:      opts.Probe,
		Now:        opts.Now,
		Owner:      opts.Owner,
	}, emit)
	summary.RolledBack = swapRes.RolledBack
	summary.Evidence = swapRes.Evidence
	if serr != nil {
		return summary, serr
	}

	uid, gid, oerr := resolveOwner(opts.Owner)
	if oerr != nil {
		return summary, runErr("swap_failed", "gagal menentukan pemilik file trust", oerr)
	}
	targetDir := filepath.Dir(opts.CDBTarget)
	emit("[trust] aktivasi trust.txt dan trust.count")
	if _, err := copyAtomic(stagedTrust, filepath.Join(targetDir, "trust.txt"), uid, gid, 0644); err != nil {
		return summary, runErr("trust_activate_failed", "gagal mengaktivasi trust.txt", err)
	}
	if _, err := copyAtomic(stagedCount, filepath.Join(targetDir, "trust.count"), uid, gid, 0644); err != nil {
		return summary, runErr("trust_activate_failed", "gagal mengaktivasi trust.count", err)
	}

	if (opts.Fetch || localOnly) && opts.SourceCachePath != "" {
		emit("[cache] menyimpan snapshot sumber " + opts.SourceCachePath)
		if err := SaveSourceSnapshot(opts.SourceCachePath, upstream); err != nil {
			return summary, runErr("cache_write_failed", "gagal menyimpan snapshot sumber", err)
		}
	}

	summary.Health = "ok"
	emit(fmt.Sprintf("[done] %d domain aktif", len(merged)))
	return summary, nil
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}
