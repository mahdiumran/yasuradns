package configstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type Revision struct {
	ID        int64           `json:"id"`
	Revision  int64           `json:"-"`
	ActorID   int64           `json:"actor_id"`
	Note      string          `json:"note"`
	Status    string          `json:"status"`
	StateJSON []byte          `json:"-"`
	FilesJSON []byte          `json:"-"`
	SHA256    string          `json:"sha256"`
	CreatedAt time.Time       `json:"created_at"`
	AppliedAt *time.Time      `json:"applied_at,omitempty"`
	State     json.RawMessage `json:"state,omitempty"`
	Files     json.RawMessage `json:"files,omitempty"`
}

func DraftRevision(ctx context.Context, db *sql.DB) (int64, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT v FROM settings WHERE k='draft_revision'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var n int64
	_, err = fmtSscan(v, &n)
	return n, err
}

func fmtSscan(s string, n *int64) (int, error) {
	var v int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid revision")
		}
		v = v*10 + int64(c-'0')
	}
	*n = v
	return 1, nil
}

func AppliedRevision(ctx context.Context, db *sql.DB) (int64, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT v FROM settings WHERE k='applied_revision'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var n int64
	_, err = fmtSscan(v, &n)
	return n, err
}

func BumpDraft(ctx context.Context, db *sql.DB) (int64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := BumpDraftTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// BumpDraftTx bumps the draft revision inside the caller's transaction.
func BumpDraftTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var v string
	_ = tx.QueryRowContext(ctx, `SELECT v FROM settings WHERE k='draft_revision'`).Scan(&v)
	var n int64
	if v != "" {
		_, _ = fmtSscan(v, &n)
	}
	n++
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES('draft_revision',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, itoa(n)); err != nil {
		return 0, err
	}
	return n, nil
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func SetApplied(ctx context.Context, db *sql.DB, rev int64) error {
	_, err := db.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES('applied_revision',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, itoa(rev))
	return err
}

func CreateRevision(ctx context.Context, db *sql.DB, rev int64, stateJSON, filesJSON []byte, sha string, actorID int64, note string) (int64, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := db.ExecContext(ctx, `INSERT INTO config_revisions(created_at,actor_id,note,status,state_json,files_json,sha256) VALUES(?,?,?,?,?,?,?)`,
		now, actorID, note, "draft", string(stateJSON), string(filesJSON), sha)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func MarkApplied(ctx context.Context, db *sql.DB, id int64) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := db.ExecContext(ctx, `UPDATE config_revisions SET status='applied', applied_at=? WHERE id=?`, now, id)
	return err
}

func ListRevisions(ctx context.Context, db *sql.DB, limit int) ([]Revision, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := db.QueryContext(ctx, `SELECT id, actor_id, note, status, state_json, files_json, sha256, created_at, applied_at FROM config_revisions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Revision
	for rows.Next() {
		r, err := scanRev(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRev(s rowScanner) (Revision, error) {
	var r Revision
	var sj, fj, ca string
	var ap sql.NullString
	if err := s.Scan(&r.ID, &r.ActorID, &r.Note, &r.Status, &sj, &fj, &r.SHA256, &ca, &ap); err != nil {
		return r, err
	}
	r.StateJSON = []byte(sj)
	r.FilesJSON = []byte(fj)
	r.Revision = r.ID
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, ca)
	if ap.Valid {
		t, _ := time.Parse(time.RFC3339Nano, ap.String)
		r.AppliedAt = &t
	}
	if json.Valid(r.StateJSON) {
		r.State = json.RawMessage(r.StateJSON)
	}
	if json.Valid(r.FilesJSON) {
		r.Files = json.RawMessage(r.FilesJSON)
	}
	return r, nil
}

func GetRevision(ctx context.Context, db *sql.DB, id int64) (Revision, error) {
	row := db.QueryRowContext(ctx, `SELECT id, actor_id, note, status, state_json, files_json, sha256, created_at, applied_at FROM config_revisions WHERE id=?`, id)
	r, err := scanRev(row)
	if errors.Is(err, sql.ErrNoRows) {
		return r, sql.ErrNoRows
	}
	return r, err
}

func LatestApplied(ctx context.Context, db *sql.DB) (Revision, error) {
	row := db.QueryRowContext(ctx, `SELECT id, actor_id, note, status, state_json, files_json, sha256, created_at, applied_at FROM config_revisions WHERE status='applied' ORDER BY id DESC LIMIT 1`)
	r, err := scanRev(row)
	if errors.Is(err, sql.ErrNoRows) {
		return r, sql.ErrNoRows
	}
	return r, err
}

func StateFromRevision(r Revision) (State, error) {
	var s State
	if len(r.StateJSON) == 0 {
		return s, nil
	}
	err := json.Unmarshal(r.StateJSON, &s)
	if s.Settings == nil {
		s.Settings = map[string]string{}
	}
	return s, err
}
