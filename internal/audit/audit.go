package audit

import (
	"context"
	"database/sql"
	"time"
)

type Entry struct {
	ID       int64     `json:"id"`
	TS       time.Time `json:"ts"`
	ActorID  int64     `json:"actor_id"`
	Actor    string    `json:"actor,omitempty"`
	IP       string    `json:"ip"`
	Action   string    `json:"action"`
	Entity   string    `json:"entity,omitempty"`
	EntityID string    `json:"entity_id,omitempty"`
	Summary  string    `json:"summary,omitempty"`
	Before   string    `json:"before_json,omitempty"`
	After    string    `json:"after_json,omitempty"`
	JobID    string    `json:"job_id,omitempty"`
	Result   string    `json:"result,omitempty"`
}

// Execer is *sql.DB or *sql.Tx.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func Write(ctx context.Context, db Execer, e Entry) error {
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	_, err := db.ExecContext(ctx, `INSERT INTO audit(ts, actor_id, ip, action, entity, entity_id, summary, before_json, after_json, job_id, result)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		e.TS.UTC().Format(time.RFC3339Nano), e.ActorID, e.IP, e.Action, e.Entity, e.EntityID, e.Summary, e.Before, e.After, e.JobID, e.Result)
	return err
}

func List(ctx context.Context, db *sql.DB, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := db.QueryContext(ctx, `SELECT a.id, a.ts, a.actor_id, COALESCE(u.username, ''), a.ip, a.action, a.entity, a.entity_id, a.summary,
		a.before_json, a.after_json, a.job_id, a.result
		FROM audit a LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		var ts string
		if err := rows.Scan(&e.ID, &ts, &e.ActorID, &e.Actor, &e.IP, &e.Action, &e.Entity, &e.EntityID, &e.Summary, &e.Before, &e.After, &e.JobID, &e.Result); err != nil {
			return nil, err
		}
		e.TS, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, e)
	}
	return out, rows.Err()
}
