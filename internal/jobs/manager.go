package jobs

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

type Job struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Status     string     `json:"status"`
	ActorID    int64      `json:"actor_id"`
	ParamsJSON []byte     `json:"-"`
	Params     any        `json:"params,omitempty"`
	ResultJSON []byte     `json:"-"`
	Result     any        `json:"result,omitempty"`
	Error      string     `json:"error,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

type Manager struct {
	DB  *sql.DB
	Now func() time.Time

	mu      sync.Mutex
	streams map[string]*stream
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func newID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("job-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func (m *Manager) Create(ctx context.Context, typ string, actorID int64, params any) (Job, error) {
	if typ == "" {
		return Job{}, errors.New("job type required")
	}
	var raw []byte
	if params == nil {
		raw = []byte("{}")
	} else {
		var err error
		raw, err = json.Marshal(params)
		if err != nil {
			return Job{}, err
		}
	}
	now := m.now().UTC()
	id := newID()
	_, err := m.DB.ExecContext(ctx, `INSERT INTO jobs(id, created_at, type, status, actor_id, params_json) VALUES(?,?,?,?,?,?)`,
		id, now.Format(time.RFC3339Nano), typ, "queued", actorID, string(raw))
	if err != nil {
		return Job{}, err
	}
	return Job{ID: id, Type: typ, Status: "queued", ActorID: actorID, ParamsJSON: raw, CreatedAt: now}, nil
}

func (m *Manager) Start(ctx context.Context, id string) error {
	now := m.now().UTC().Format(time.RFC3339Nano)
	res, err := m.DB.ExecContext(ctx, `UPDATE jobs SET status='running', started_at=COALESCE(started_at, ?) WHERE id=?`, now, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (m *Manager) Log(ctx context.Context, id, streamName, text string) error {
	if streamName == "" {
		streamName = "stdout"
	}
	now := m.now().UTC()
	tx, err := m.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var maxSeq sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT max(seq) FROM job_logs WHERE job_id=?`, id).Scan(&maxSeq); err != nil {
		return err
	}
	seq := maxSeq.Int64 + 1
	if _, err := tx.ExecContext(ctx, `INSERT INTO job_logs(job_id, seq, ts, stream, line) VALUES(?,?,?,?,?)`,
		id, seq, now.Format(time.RFC3339Nano), streamName, text); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	ln := Line{Seq: seq, Stream: streamName, Text: text, TS: now}
	m.publish(id, ln)
	return nil
}

func (m *Manager) Finish(ctx context.Context, id, status string, result any, errMsg string) error {
	var current string
	err := m.DB.QueryRowContext(ctx, `SELECT status FROM jobs WHERE id=?`, id).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	if err != nil {
		return err
	}
	if current != "queued" && current != "running" {
		return nil // idempotent: already terminal
	}
	raw := "{}"
	if result != nil {
		b, merr := json.Marshal(result)
		if merr != nil {
			return merr
		}
		raw = string(b)
	}
	now := m.now().UTC().Format(time.RFC3339Nano)
	_, err = m.DB.ExecContext(ctx, `UPDATE jobs SET status=?, result_json=?, error=?, finished_at=?, started_at=COALESCE(started_at, ?) WHERE id=?`,
		status, raw, errMsg, now, now, id)
	return err
}

func (m *Manager) Get(ctx context.Context, id string) (Job, error) {
	var j Job
	var created, params, result string
	var started, finished sql.NullString
	err := m.DB.QueryRowContext(ctx, `SELECT id, created_at, started_at, finished_at, type, status, actor_id, params_json, result_json, error FROM jobs WHERE id=?`, id).
		Scan(&j.ID, &created, &started, &finished, &j.Type, &j.Status, &j.ActorID, &params, &result, &j.Error)
	if err != nil {
		return Job{}, err
	}
	j.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	j.ParamsJSON = []byte(params)
	j.ResultJSON = []byte(result)
	if json.Valid(j.ParamsJSON) {
		j.Params = json.RawMessage(j.ParamsJSON)
	}
	if json.Valid(j.ResultJSON) && len(j.ResultJSON) > 2 {
		j.Result = json.RawMessage(j.ResultJSON)
	}
	if started.Valid {
		t, _ := time.Parse(time.RFC3339Nano, started.String)
		j.StartedAt = &t
	}
	if finished.Valid {
		t, _ := time.Parse(time.RFC3339Nano, finished.String)
		j.FinishedAt = &t
	}
	return j, nil
}

func (m *Manager) Lines(ctx context.Context, id string, after int64) ([]Line, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT seq, stream, line, ts FROM job_logs WHERE job_id=? AND seq>? ORDER BY seq ASC`, id, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Line
	for rows.Next() {
		var ln Line
		var ts string
		if err := rows.Scan(&ln.Seq, &ln.Stream, &ln.Text, &ts); err != nil {
			return nil, err
		}
		ln.TS, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, ln)
	}
	return out, rows.Err()
}

func (m *Manager) getStream(id string) *stream {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.streams == nil {
		m.streams = map[string]*stream{}
	}
	st := m.streams[id]
	if st == nil {
		st = &stream{}
		m.streams[id] = st
	}
	return st
}

func (m *Manager) Subscribe(id string) (<-chan Line, func()) {
	return m.getStream(id).subscribe()
}

func (m *Manager) publish(id string, ln Line) {
	m.getStream(id).publish(ln)
}

// FailInterrupted marks jobs left queued/running by a previous process as
// failed; nothing else can ever finish them, and they block new jobs of the
// same type. Call once at startup before serving.
func (m *Manager) FailInterrupted(ctx context.Context) (int64, error) {
	now := m.now().UTC().Format(time.RFC3339Nano)
	res, err := m.DB.ExecContext(ctx, `UPDATE jobs SET status='failed', finished_at=?, error=? WHERE status IN ('queued','running')`,
		now, "terputus: proses yasuradns berhenti sebelum job selesai")
	if err != nil {
		return 0, err
	}
	if _, err := m.DB.ExecContext(ctx, `UPDATE blocklist_runs SET status='failed', finished_at=?, health='failed' WHERE status='running'`, now); err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (m *Manager) ActiveApply(ctx context.Context) (bool, error) {
	var n int
	err := m.DB.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE type='apply' AND status IN ('queued','running')`).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (m *Manager) Active(ctx context.Context, typ string) (bool, error) {
	var n int
	err := m.DB.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE type=? AND status IN ('queued','running')`, typ).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
