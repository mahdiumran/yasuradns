package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"yasuradns/internal/blocklist"
	"yasuradns/internal/cdb"
	"yasuradns/internal/configstate"
)

type CDBValidateInput struct {
	Path     string `json:"path"`
	MinCount int    `json:"min_count,omitempty"`
}

type CDBValidateResult struct {
	Valid  bool   `json:"valid"`
	Count  int    `json:"count"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256,omitempty"`
}

type CDBSwapInput struct {
	StagedCDB     string `json:"staged_cdb"`
	TargetPath    string `json:"target_path"`
	PrevPath      string `json:"prev_path"`
	ProbeDomain   string `json:"probe_domain,omitempty"`
	AllowedDomain string `json:"allowed_domain,omitempty"`
	ExpectedIP    string `json:"expected_ip,omitempty"`
	JobID         string `json:"job_id,omitempty"`
	ActorID       int64  `json:"actor_id,omitempty"`
}

type CDBRollbackInput struct {
	TargetPath string `json:"target_path"`
	PrevPath   string `json:"prev_path"`
	JobID      string `json:"job_id,omitempty"`
	ActorID    int64  `json:"actor_id,omitempty"`
}

type CDBRollbackResult struct {
	Restored bool   `json:"restored"`
	SHA256   string `json:"sha256"`
}

type BlocklistUpdateInput struct {
	Sources         []blocklist.BlocklistSource `json:"sources"`
	LocalBlacklist  []blocklist.BlacklistEntry  `json:"local_blacklist"`
	SourceCachePath string                      `json:"source_cache_path"`
	StagingDir      string                      `json:"staging_dir"`
	CDBTarget       string                      `json:"cdb_target"`
	CDBPrev         string                      `json:"cdb_prev"`
	MinDomains      int                         `json:"min_domains"`
	MinBytes        int                         `json:"min_bytes"`
	AntiShrinkPct   int                         `json:"anti_shrink_pct"`
	Fetch           bool                        `json:"fetch"`
	ProbeDomain     string                      `json:"probe_domain,omitempty"`
	AllowedDomain   string                      `json:"allowed_domain,omitempty"`
	ExpectedIP      string                      `json:"expected_ip,omitempty"`
	JobID           string                      `json:"job_id,omitempty"`
	ActorID         int64                       `json:"actor_id,omitempty"`
}

func mapBlocklistError(err error) error {
	var se *blocklist.SwapError
	if errors.As(err, &se) {
		return &RemoteError{Code: se.Code, Message: se.Error()}
	}
	var re *blocklist.RunError
	if errors.As(err, &re) {
		return &RemoteError{Code: re.Code, Message: re.Error()}
	}
	if code := blocklist.ErrorCode(err); code != "" {
		return &RemoteError{Code: code, Message: err.Error()}
	}
	return err
}

func (s *server) handleCDBValidate(ctx context.Context, conn net.Conn, req Request) {
	var in CDBValidateInput
	if err := decodeIn(req.In, &in); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if in.Path == "" {
		s.respond(conn, nil, &RemoteError{Code: "bad_request", Message: "path CDB wajib diisi"})
		return
	}
	if err := s.pinPaths([][2]string{{in.Path, yasuradnsState}}); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if err := blocklist.ValidateStaged(ctx, in.Path, in.MinCount, nil); err != nil {
		s.respond(conn, nil, mapBlocklistError(err))
		return
	}
	r, err := cdb.Open(in.Path)
	if err != nil {
		s.respond(conn, nil, mapBlocklistError(&blocklist.SwapError{Code: "invalid_cdb", Detail: err.Error(), Err: err}))
		return
	}
	defer r.Close()
	st, err := os.Stat(in.Path)
	if err != nil {
		s.respond(conn, nil, &RemoteError{Code: "invalid_cdb", Message: err.Error()})
		return
	}
	sha, _ := hashFile(in.Path)
	s.respond(conn, CDBValidateResult{Valid: true, Count: r.Count(), Bytes: st.Size(), SHA256: sha}, nil)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *server) handleCDBSwap(ctx context.Context, conn net.Conn, req Request) {
	var in CDBSwapInput
	if err := decodeIn(req.In, &in); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if in.TargetPath == "" {
		in.TargetPath = s.deps.Paths.Join("/etc/unbound/db/blacklist.db")
	}
	if in.StagedCDB == "" {
		s.respond(conn, nil, &RemoteError{Code: "bad_request", Message: "staged_cdb wajib diisi"})
		return
	}
	if err := s.pinPaths([][2]string{{in.StagedCDB, yasuradnsState}, {in.TargetPath, cdbDir}, {in.PrevPath, cdbDir}}); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if !s.lockApply() {
		s.respond(conn, nil, &RemoteError{Code: "busy", Message: "operasi mutasi lain sedang berjalan"})
		return
	}
	defer s.applyMu.Unlock()

	probe, perr := s.cdbProbe(ctx, in)
	if perr != nil {
		s.respond(conn, nil, &RemoteError{Code: "probe_failed", Message: perr.Error()})
		return
	}
	res, err := blocklist.SafeSwap(ctx, blocklist.SwapRequest{
		StagedCDB:  in.StagedCDB,
		TargetPath: in.TargetPath,
		PrevPath:   in.PrevPath,
		Probe:      probe,
		Owner:      "unbound:unbound",
	}, func(msg string) { s.deps.Logger.Info("cdb swap", "msg", msg, "job", in.JobID) })
	s.recordSwapOutcome(ctx, in, res, err)
	if err != nil {
		s.respond(conn, nil, mapBlocklistError(err))
		return
	}
	s.respond(conn, res, nil)
}

func (s *server) cdbProbe(ctx context.Context, in CDBSwapInput) (func(context.Context) error, error) {
	domain := in.ProbeDomain
	expected := in.ExpectedIP
	if s.deps.DB != nil {
		if st, err := configstate.Load(ctx, s.deps.DB); err == nil {
			if expected == "" {
				var ips []string
				for _, x := range st.Lamanlabuh {
					if x.Enabled && net.ParseIP(x.IP) != nil && x.IP != "" && !contains(x.IP, ":") {
						ips = append(ips, x.IP)
					}
				}
				sort.Strings(ips)
				if len(ips) > 0 {
					expected = ips[0]
				}
			}
		}
	}
	if domain == "" {
		domain = firstCDBDomain(in.StagedCDB)
	}
	if domain == "" || expected == "" {
		// Without a configured sinkhole IP or a domain to probe there is no
		// meaningful blocked probe; allowed-domain probing still applies.
		if in.AllowedDomain == "" {
			return nil, nil
		}
	}
	return func(pctx context.Context) error {
		if domain != "" && expected != "" {
			answers, err := s.deps.Env.Probe(pctx, domain, 1)
			if err != nil {
				return fmt.Errorf("probe domain terblokir %s gagal: %w", domain, err)
			}
			found := false
			for _, a := range answers {
				if a == expected {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("probe %s mengembalikan %v, diharapkan %s", domain, answers, expected)
			}
		}
		if in.AllowedDomain != "" {
			answers, err := s.deps.Env.Probe(pctx, in.AllowedDomain, 1)
			if err != nil {
				return fmt.Errorf("probe domain diizinkan %s gagal: %w", in.AllowedDomain, err)
			}
			if len(answers) == 0 {
				return fmt.Errorf("probe domain diizinkan %s tanpa jawaban", in.AllowedDomain)
			}
		}
		return nil
	}, nil
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func firstCDBDomain(path string) string {
	r, err := cdb.Open(path)
	if err != nil {
		return ""
	}
	defer r.Close()
	var min string
	_ = r.Walk(func(key, _ []byte) error {
		d, err := cdb.DomainFromWire(key)
		if err != nil {
			return nil
		}
		if min == "" || d < min {
			min = d
		}
		return nil
	})
	return min
}

func (s *server) recordSwapOutcome(ctx context.Context, in CDBSwapInput, res blocklist.SwapResult, swapErr error) {
	if s.deps.DB == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	detail, _ := json.Marshal(map[string]any{
		"staged":    in.StagedCDB,
		"target":    in.TargetPath,
		"prev":      in.PrevPath,
		"job_id":    in.JobID,
		"result":    res,
		"error":     errorString(swapErr),
		"evidence":  res.Evidence,
		"timestamp": now,
		"probe":     in.ProbeDomain,
		"allowed":   in.AllowedDomain,
	})
	if swapErr != nil {
		_, _ = s.deps.DB.ExecContext(ctx,
			`INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
			now, "blocklist_swap_failed", "critical", "Swap CDB blocklist gagal", string(detail))
	}
	_, _ = s.deps.DB.ExecContext(ctx,
		`INSERT INTO audit(ts, actor_id, ip, action, entity, entity_id, summary, job_id, after_json, result) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		now, in.ActorID, "", "blocklist.cdb_swap", "blacklist.db", in.TargetPath,
		"swap CDB blocklist", in.JobID, string(detail), resultString(swapErr))
}

func (s *server) handleCDBRollback(ctx context.Context, conn net.Conn, req Request) {
	var in CDBRollbackInput
	if err := decodeIn(req.In, &in); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if in.TargetPath == "" {
		in.TargetPath = s.deps.Paths.Join("/etc/unbound/db/blacklist.db")
	}
	if in.PrevPath == "" {
		in.PrevPath = in.TargetPath + ".prev"
	}
	if err := s.pinPaths([][2]string{{in.TargetPath, cdbDir}, {in.PrevPath, cdbDir}}); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if !s.lockApply() {
		s.respond(conn, nil, &RemoteError{Code: "busy", Message: "operasi mutasi lain sedang berjalan"})
		return
	}
	defer s.applyMu.Unlock()
	sha, err := blocklist.Rollback(ctx, in.TargetPath, in.PrevPath)
	if s.deps.DB != nil {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		detail, _ := json.Marshal(map[string]any{"target": in.TargetPath, "prev": in.PrevPath, "sha256": sha, "error": errorString(err), "job_id": in.JobID})
		_, _ = s.deps.DB.ExecContext(ctx,
			`INSERT INTO audit(ts, actor_id, ip, action, entity, entity_id, summary, job_id, after_json, result) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			now, in.ActorID, "", "blocklist.cdb_rollback", "blacklist.db", in.TargetPath,
			"rollback CDB blocklist", in.JobID, string(detail), resultString(err))
		if err != nil {
			_, _ = s.deps.DB.ExecContext(ctx,
				`INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
				now, "blocklist_rollback_failed", "critical", "Rollback CDB blocklist gagal", string(detail))
		}
	}
	if err != nil {
		s.respond(conn, nil, mapBlocklistError(err))
		return
	}
	s.respond(conn, CDBRollbackResult{Restored: true, SHA256: sha}, nil)
}

func (s *server) handleBlocklistUpdate(ctx context.Context, conn net.Conn, req Request) {
	var in BlocklistUpdateInput
	if err := decodeIn(req.In, &in); err != nil {
		s.respond(conn, nil, err)
		return
	}
	s.applyDefaultsToUpdateInput(&in)
	if err := s.pinPaths([][2]string{{in.SourceCachePath, yasuradnsState}, {in.StagingDir, yasuradnsState}, {in.CDBTarget, cdbDir}, {in.CDBPrev, cdbDir}}); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if !s.lockApply() {
		s.respond(conn, nil, &RemoteError{Code: "busy", Message: "operasi mutasi lain sedang berjalan"})
		return
	}
	defer s.applyMu.Unlock()

	stagedCDB := filepath.Join(in.StagingDir, "blacklist.db.new")
	probe := func(pctx context.Context) error {
		p, err := s.cdbProbe(pctx, CDBSwapInput{
			StagedCDB:     stagedCDB,
			TargetPath:    in.CDBTarget,
			PrevPath:      in.CDBPrev,
			ProbeDomain:   in.ProbeDomain,
			AllowedDomain: in.AllowedDomain,
			ExpectedIP:    in.ExpectedIP,
		})
		if err != nil {
			return err
		}
		if p == nil {
			return nil
		}
		return p(pctx)
	}
	emit := func(text string) {
		_ = writeFrame(conn, Frame{Type: "log", Text: text})
	}
	summary, err := blocklist.Run(ctx, blocklist.RunOptions{
		Sources:         in.Sources,
		LocalBlacklist:  in.LocalBlacklist,
		SourceCachePath: in.SourceCachePath,
		StagingDir:      in.StagingDir,
		CDBTarget:       in.CDBTarget,
		CDBPrev:         in.CDBPrev,
		MinDomains:      in.MinDomains,
		MinBytes:        in.MinBytes,
		AntiShrinkPct:   in.AntiShrinkPct,
		Fetch:           in.Fetch,
		Fetcher:         blocklist.DefaultFetcher(),
		Probe:           probe,
		Owner:           "unbound:unbound",
		JobID:           in.JobID,
		ActorID:         in.ActorID,
	}, emit)
	s.recordBlocklistUpdateOutcome(ctx, in, summary, err)
	if err != nil {
		s.respond(conn, nil, mapBlocklistError(err))
		return
	}
	s.respond(conn, summary, nil)
}

func (s *server) applyDefaultsToUpdateInput(in *BlocklistUpdateInput) {
	if in.SourceCachePath == "" {
		in.SourceCachePath = s.deps.Paths.Join("/var/lib/yasuradns/blocklist/source.norm")
	}
	if in.StagingDir == "" {
		in.StagingDir = s.deps.Paths.Join("/var/lib/yasuradns/staging/blocklist")
	}
	if in.CDBTarget == "" {
		in.CDBTarget = s.deps.Paths.Join("/etc/unbound/db/blacklist.db")
	}
	if in.CDBPrev == "" {
		in.CDBPrev = in.CDBTarget + ".prev"
	}
}

func (s *server) recordBlocklistUpdateOutcome(ctx context.Context, in BlocklistUpdateInput, sum blocklist.RunSummary, runErr error) {
	if s.deps.DB == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	detail, _ := json.Marshal(map[string]any{
		"summary":   sum,
		"error":     errorString(runErr),
		"code":      blocklist.ErrorCode(runErr),
		"job_id":    in.JobID,
		"fetch":     in.Fetch,
		"staging":   in.StagingDir,
		"target":    in.CDBTarget,
		"prev":      in.CDBPrev,
		"timestamp": now,
	})
	if runErr != nil {
		_, _ = s.deps.DB.ExecContext(ctx,
			`INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
			now, "blocklist_update_failed", "critical", "Pembaruan blocklist gagal", string(detail))
	} else {
		_, _ = s.deps.DB.ExecContext(ctx,
			`INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
			now, "blocklist_update", "info", "Pembaruan blocklist selesai", string(detail))
	}
	_, _ = s.deps.DB.ExecContext(ctx,
		`INSERT INTO audit(ts, actor_id, ip, action, entity, entity_id, summary, job_id, after_json, result) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		now, in.ActorID, "", "blocklist.update", "blacklist.db", in.CDBTarget,
		"pembaruan blocklist", in.JobID, string(detail), resultString(runErr))
}

const (
	cdbDir         = "/etc/unbound/db"
	yasuradnsState = "/var/lib/yasuradns"
)

// pinPaths keeps caller-supplied file paths inside the helper's own fixed
// directories (under Paths.Root), so the web user cannot steer root writes
// elsewhere. Empty paths are left to the op's defaults.
func (s *server) pinPaths(want [][2]string) error {
	for _, pb := range want {
		p, base := pb[0], pb[1]
		if p == "" {
			continue
		}
		root := s.deps.Paths.Join(base)
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || !strings.HasPrefix(p, root+string(filepath.Separator)) {
			return &RemoteError{Code: "bad_request", Message: fmt.Sprintf("path %q di luar %s", p, root)}
		}
		// The directories belong to unprivileged users, who can plant symlinks.
		// shortcut: checked once, not held open; use os.Root if a swap race must be closed too.
		for d := p; d != root; d = filepath.Dir(d) {
			if fi, err := os.Lstat(d); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return &RemoteError{Code: "bad_request", Message: fmt.Sprintf("path %q melalui symlink", p)}
			}
		}
	}
	return nil
}
