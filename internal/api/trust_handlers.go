package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"yasuradns/internal/audit"
	"yasuradns/internal/auth"
	"yasuradns/internal/cdb"
	"yasuradns/internal/httpx"
	"yasuradns/internal/protection"
)

const (
	trustSearchDefaultLimit  = 100
	trustSearchMaxLimit      = 500
	trustSearchDefaultTimeMS = 10000
	trustSearchMaxTimeMS     = 60000
	trustSearchMaxQueryLen   = 256
)

func (s *Server) trustDBPath() string {
	return s.rootPath("/etc/unbound/db/blacklist.db")
}

func (s *Server) trustTxtPath() string {
	return s.rootPath("/etc/unbound/db/trust.txt")
}

func (s *Server) handleTrustLookup(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	rawDomain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if rawDomain == "" {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "parameter domain wajib diisi")
		return
	}
	domain, err := protection.NormalizeDomain(rawDomain)
	if err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	ctx := r.Context()
	st, err := protection.LoadState(ctx, s.DB)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat state proteksi")
		return
	}
	var reader *cdb.Reader
	cdbAvailable := false
	cdbErr := ""
	if rd, oerr := cdb.OpenFast(s.trustDBPath()); oerr == nil {
		reader = rd
		cdbAvailable = true
		defer rd.Close()
	} else {
		cdbErr = oerr.Error()
		if errors.Is(oerr, os.ErrNotExist) {
			cdbErr = "CDB belum tersedia"
		}
	}
	v := protection.Precedence(domain, st.Whitelist, st.Blacklist, reader)
	if v.CDBError != nil {
		cdbAvailable = false
		cdbErr = v.CDBError.Error()
	}
	if cdbErr != "" && v.Verdict == "allowed" && len(v.Chain) > 0 {
		v.Chain[len(v.Chain)-1] = "CDB Komdigi: " + cdbErr
	}
	whitelistEntry := ""
	if v.Whitelist {
		whitelistEntry = v.Match
	}
	localEntry := ""
	if v.BlacklistedLocal {
		localEntry = v.Match
		for _, b := range st.Blacklist {
			h := protection.HostForEntry(b)
			if h != "" && protection.DomainMatches(h, domain) {
				localEntry = h
				break
			}
		}
	}
	cdbHit := ""
	if v.BlacklistedCDB {
		cdbHit = v.CDBHit
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{
		"domain":            domain,
		"verdict":           v.Verdict,
		"chain":             v.Chain,
		"match":             v.Match,
		"cdb_hit":           cdbHit,
		"whitelisted":       v.Whitelist,
		"blacklisted_local": v.BlacklistedLocal,
		"blacklisted_cdb":   v.BlacklistedCDB,
		"whitelist": map[string]any{
			"matched": v.Whitelist,
			"entry":   whitelistEntry,
		},
		"local": map[string]any{
			"matched": v.BlacklistedLocal,
			"entry":   localEntry,
			"value":   v.Match,
		},
		"cdb": map[string]any{
			"available": cdbAvailable,
			"hit":       v.BlacklistedCDB,
			"match":     cdbHit,
			"error":     cdbErr,
		},
	}, nil)
}

func (s *Server) handleTrustSearch(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		Query     string `json:"query"`
		Limit     int    `json:"limit"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		httpx.WriteProblem(w, http.StatusBadRequest, "bad_request", "permintaan tidak valid")
		return
	}
	query := strings.TrimSpace(body.Query)
	if query == "" {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "kata kunci wajib diisi")
		return
	}
	if len(query) > trustSearchMaxQueryLen {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", fmt.Sprintf("kata kunci maksimal %d karakter", trustSearchMaxQueryLen))
		return
	}
	if strings.ContainsRune(query, 0) {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "validation_error", "kata kunci mengandung karakter tidak valid")
		return
	}
	limit := body.Limit
	if limit <= 0 {
		limit = trustSearchDefaultLimit
	}
	if limit > trustSearchMaxLimit {
		limit = trustSearchMaxLimit
	}
	timeoutMS := body.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = trustSearchDefaultTimeMS
	}
	if timeoutMS > trustSearchMaxTimeMS {
		timeoutMS = trustSearchMaxTimeMS
	}
	ctx := r.Context()
	params := map[string]any{"query": query, "limit": limit, "timeout_ms": timeoutMS}
	job, err := s.Jobs.Create(ctx, "trust.search", sess.UserID, params)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal membuat job pencarian")
		return
	}
	go s.runTrustSearchJob(job.ID, query, limit, time.Duration(timeoutMS)*time.Millisecond, sess, clientIP(r))
	httpx.WriteData(w, http.StatusAccepted, map[string]any{"job_id": job.ID, "params": params}, nil)
}

type trustSearchResult struct {
	Query     string   `json:"query"`
	Limit     int      `json:"limit"`
	TimeoutMS int64    `json:"timeout_ms"`
	Returned  int      `json:"returned"`
	Matches   int      `json:"matches"`
	Truncated bool     `json:"truncated"`
	TimedOut  bool     `json:"timed_out"`
	Scanned   int64    `json:"scanned"`
	ElapsedMS int64    `json:"elapsed_ms"`
	Results   []string `json:"results"`
}

func (s *Server) runTrustSearchJob(jobID, query string, limit int, timeout time.Duration, sess auth.Session, ip string) {
	logf := func(stream, format string, args ...any) {
		_ = s.Jobs.Log(context.Background(), jobID, stream, fmt.Sprintf(format, args...))
	}
	if err := s.Jobs.Start(context.Background(), jobID); err != nil {
		_ = s.Jobs.Finish(context.Background(), jobID, "failed", map[string]any{"error": err.Error()}, err.Error())
		return
	}
	logf("stdout", "pencarian trust.txt dimulai: %s (maks %d hasil)", query, limit)
	start := time.Now()
	scanCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	res := trustSearchResult{
		Query:     query,
		Limit:     limit,
		TimeoutMS: timeout.Milliseconds(),
		Results:   []string{},
	}
	fail := func(err error) {
		logf("stderr", "pencarian gagal: %v", err)
		res.ElapsedMS = time.Since(start).Milliseconds()
		_ = s.Jobs.Finish(context.Background(), jobID, "failed", res, err.Error())
		_ = audit.Write(context.Background(), s.DB, audit.Entry{
			TS: s.now().UTC(), ActorID: sess.UserID, IP: ip, Action: "trust.search",
			Entity: "trust", EntityID: query, Summary: "pencarian trust.txt gagal", JobID: jobID, Result: "failed",
		})
	}

	path := s.trustTxtPath()
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fail(fmt.Errorf("trust.txt belum tersedia"))
		} else {
			fail(fmt.Errorf("membuka trust.txt gagal: %w", err))
		}
		return
	}
	defer f.Close()
	if st, serr := f.Stat(); serr != nil || !st.Mode().IsRegular() {
		fail(fmt.Errorf("trust.txt bukan file biasa"))
		return
	}

	lowerQuery := strings.ToLower(query)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if scanCtx.Err() != nil {
			res.TimedOut = true
			break
		}
		res.Scanned++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !strings.Contains(strings.ToLower(line), lowerQuery) {
			continue
		}
		if len(res.Results) >= limit {
			res.Truncated = true
			break
		}
		res.Results = append(res.Results, line)
		logf("stdout", "%s", line)
	}
	if serr := sc.Err(); serr != nil && !res.TimedOut {
		fail(fmt.Errorf("membaca trust.txt gagal: %w", serr))
		return
	}
	res.Returned = len(res.Results)
	res.Matches = len(res.Results)
	res.ElapsedMS = time.Since(start).Milliseconds()
	if res.TimedOut {
		logf("stderr", "pencarian mencapai batas waktu (%s); %d hasil dikembalikan", timeout, res.Returned)
	} else {
		logf("stdout", "pencarian selesai: %d hasil dari %d baris dipindai", res.Returned, res.Scanned)
	}
	_ = s.Jobs.Finish(context.Background(), jobID, "succeeded", res, "")
	summary := fmt.Sprintf("pencarian trust.txt: %s (%d hasil", query, res.Returned)
	if res.Truncated {
		summary += ", terpotong"
	}
	if res.TimedOut {
		summary += ", batas waktu"
	}
	summary += ")"
	_ = audit.Write(context.Background(), s.DB, audit.Entry{
		TS: s.now().UTC(), ActorID: sess.UserID, IP: ip, Action: "trust.search",
		Entity: "trust", EntityID: query, Summary: summary, JobID: jobID, Result: "ok",
	})
}
