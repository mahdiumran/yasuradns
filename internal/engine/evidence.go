package engine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	MaxJournalLines = 50
	maxJournalBytes = 32 * 1024
)

// CrashEvidence is the bounded diagnostic snapshot recorded for an Unbound
// crash or unexpected restart.
type CrashEvidence struct {
	At                time.Time `json:"at"`
	ServiceState      string    `json:"service_state"`
	JournalTail       []string  `json:"journal_tail"`
	CoredumpAvailable bool      `json:"coredump_available"`
	RevisionID        int64     `json:"revision_id"`
	ActiveJobID       string    `json:"active_job_id"`
	CDBHash           string    `json:"cdb_hash"`
	CDBPrevHash       string    `json:"cdb_prev_hash"`
	InSwap            bool      `json:"in_swap"`
}

// EvidenceSource abstracts the host facts needed for crash evidence so the
// collector can be tested without systemd or the host database.
type EvidenceSource interface {
	Now() time.Time
	ServiceState(ctx context.Context) (string, error)
	JournalTail(ctx context.Context, lines int) ([]string, error)
	CoredumpAvailable(ctx context.Context) (bool, error)
	RevisionID(ctx context.Context) (int64, error)
	ActiveJobID(ctx context.Context) (string, error)
	CDBHash(ctx context.Context) (string, error)
	CDBPrevHash(ctx context.Context) (string, error)
	InSwap(ctx context.Context) (bool, error)
}

func sanitizeJournal(lines []string) []string {
	out := make([]string, 0, min(len(lines), MaxJournalLines))
	total := 0
	for _, line := range lines {
		if len(out) >= MaxJournalLines || total >= maxJournalBytes {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) > 4096 {
			line = line[:4096] + "..."
		}
		if total+len(line) > maxJournalBytes {
			remaining := maxJournalBytes - total
			if remaining > 0 {
				out = append(out, line[:remaining])
			}
			break
		}
		out = append(out, line)
		total += len(line)
	}
	return out
}

// Collect gathers crash evidence with bounded journal data. Missing optional
// sources degrade to zero values and never block collection.
func Collect(ctx context.Context, src EvidenceSource) (CrashEvidence, error) {
	if src == nil {
		return CrashEvidence{}, errors.New("evidence source required")
	}
	ev := CrashEvidence{
		At:           time.Now().UTC(),
		JournalTail:  []string{},
		ServiceState: "unknown",
	}
	if now := src.Now(); !now.IsZero() {
		ev.At = now.UTC()
	}
	if state, err := src.ServiceState(ctx); err == nil {
		ev.ServiceState = strings.TrimSpace(state)
	} else if strings.TrimSpace(state) != "" {
		ev.ServiceState = strings.TrimSpace(state)
	}
	if tail, err := src.JournalTail(ctx, MaxJournalLines); err == nil {
		ev.JournalTail = sanitizeJournal(tail)
	} else if len(tail) > 0 {
		ev.JournalTail = sanitizeJournal(tail)
	}
	if avail, err := src.CoredumpAvailable(ctx); err == nil {
		ev.CoredumpAvailable = avail
	}
	if rev, err := src.RevisionID(ctx); err == nil {
		ev.RevisionID = rev
	}
	if job, err := src.ActiveJobID(ctx); err == nil {
		ev.ActiveJobID = strings.TrimSpace(job)
	}
	if hash, err := src.CDBHash(ctx); err == nil {
		ev.CDBHash = strings.TrimSpace(hash)
	}
	if prev, err := src.CDBPrevHash(ctx); err == nil {
		ev.CDBPrevHash = strings.TrimSpace(prev)
	}
	if swap, err := src.InSwap(ctx); err == nil {
		ev.InSwap = swap
	}
	if err := ctx.Err(); err != nil {
		return ev, err
	}
	return ev, nil
}

// WriteEvent stores crash evidence in the panel events table.
func WriteEvent(ctx context.Context, db *sql.DB, ev CrashEvidence) error {
	if db == nil {
		return errors.New("events database not configured")
	}
	detail, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	severity := "warning"
	if ev.ServiceState != "active" || ev.InSwap {
		severity = "critical"
	}
	at := ev.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
		at.UTC().Format(time.RFC3339Nano), "unbound_crash", severity,
		"Unbound crash/restart terdeteksi", string(detail))
	return err
}

func skipsNotFound(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}

// SystemEvidenceSource collects real host evidence using typed commands and
// direct database/filesystem reads.
type SystemEvidenceSource struct {
	Runner        Runner
	DB            *sql.DB
	SystemctlBin  string
	JournalctlBin string
	CDBPath       string
	CDBPrevPath   string
	CoredumpDir   string
	NowFn         func() time.Time
	Timeout       time.Duration
}

func NewSystemEvidenceSource(r Runner, db *sql.DB) *SystemEvidenceSource {
	return &SystemEvidenceSource{
		Runner:        r,
		DB:            db,
		SystemctlBin:  SystemctlPath,
		JournalctlBin: "/usr/bin/journalctl",
		CDBPath:       "/etc/unbound/db/blacklist.db",
		CDBPrevPath:   "/etc/unbound/db/blacklist.db.prev",
		CoredumpDir:   "/var/lib/systemd/coredump",
		NowFn:         time.Now,
		Timeout:       4 * time.Second,
	}
}

func (s *SystemEvidenceSource) timeout() time.Duration {
	if s.Timeout <= 0 {
		return 4 * time.Second
	}
	return s.Timeout
}

func (s *SystemEvidenceSource) bin(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func (s *SystemEvidenceSource) Now() time.Time {
	if s.NowFn != nil {
		return s.NowFn()
	}
	return time.Now()
}

func (s *SystemEvidenceSource) ServiceState(ctx context.Context) (string, error) {
	if s.Runner == nil {
		return "unknown", errors.New("runner not configured")
	}
	cctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	out, err := s.Runner.Run(cctx, s.bin(s.SystemctlBin, SystemctlPath), "show", "-p", "ActiveState", "--value", "unbound.service")
	state := strings.TrimSpace(out)
	if state == "" && err != nil {
		return "unknown", err
	}
	return state, err
}

func (s *SystemEvidenceSource) JournalTail(ctx context.Context, lines int) ([]string, error) {
	if lines <= 0 || lines > MaxJournalLines {
		lines = MaxJournalLines
	}
	if s.Runner == nil {
		return []string{}, errors.New("runner not configured")
	}
	cctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	out, err := s.Runner.Run(cctx, s.bin(s.JournalctlBin, "/usr/bin/journalctl"),
		"-u", "unbound", "-n", fmt.Sprintf("%d", lines), "--no-pager", "--output=short-iso")
	tail := []string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		tail = append(tail, sc.Text())
		if len(tail) >= MaxJournalLines {
			break
		}
	}
	if err != nil && len(tail) == 0 {
		return tail, err
	}
	return sanitizeJournal(tail), nil
}

func (s *SystemEvidenceSource) CoredumpAvailable(ctx context.Context) (bool, error) {
	dir := s.CoredumpDir
	if dir == "" {
		dir = "/var/lib/systemd/coredump"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if skipsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Name()), "unbound") {
			return true, nil
		}
	}
	return false, nil
}

func (s *SystemEvidenceSource) RevisionID(ctx context.Context) (int64, error) {
	if s.DB == nil {
		return 0, errors.New("database not configured")
	}
	var id sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `SELECT max(id) FROM config_revisions WHERE status='applied'`).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id.Int64, nil
}

func (s *SystemEvidenceSource) ActiveJobID(ctx context.Context) (string, error) {
	if s.DB == nil {
		return "", errors.New("database not configured")
	}
	var id string
	err := s.DB.QueryRowContext(ctx,
		`SELECT id FROM jobs WHERE status IN ('queued','running') ORDER BY created_at DESC LIMIT 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (s *SystemEvidenceSource) InSwap(ctx context.Context) (bool, error) {
	if s.DB == nil {
		return false, nil
	}
	var n int
	if err := s.DB.QueryRowContext(ctx,
		`SELECT count(*) FROM jobs WHERE status IN ('queued','running') AND type IN ('cdb.swap','cdb.rollback','blocklist.update')`).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	var runs int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM blocklist_runs WHERE status='running'`).Scan(&runs); err == nil && runs > 0 {
		return true, nil
	}
	return false, nil
}

func hashFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		if skipsNotFound(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *SystemEvidenceSource) CDBHash(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	path := s.CDBPath
	if path == "" {
		path = "/etc/unbound/db/blacklist.db"
	}
	return hashFile(path)
}

func (s *SystemEvidenceSource) CDBPrevHash(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	path := s.CDBPrevPath
	if path == "" {
		path = "/etc/unbound/db/blacklist.db.prev"
	}
	return hashFile(path)
}
