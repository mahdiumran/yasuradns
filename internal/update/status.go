package update

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const (
	EventKind = "panel.update"

	StateRunning   = "running"
	StateSucceeded = "succeeded"
	StateFailed    = "failed"

	// StaleAfter matches TimeoutStartSec in yasuradns-update@.service.
	StaleAfter = time.Hour
)

// Status is the last update attempt, kept as an event so it survives the restart.
type Status struct {
	State   string `json:"state,omitempty"` // empty: never updated
	Version string `json:"version,omitempty"`
	Message string `json:"message,omitempty"`
	TS      string `json:"ts,omitempty"`
}

func (s Status) Title() string {
	switch s.State {
	case StateRunning:
		return "Pembaruan panel ke v" + s.Version + " dimulai"
	case StateSucceeded:
		return "Panel diperbarui ke v" + s.Version
	}
	return "Pembaruan panel ke v" + s.Version + " gagal: " + s.Message
}

func WriteStatus(ctx context.Context, d *sql.DB, now time.Time, s Status) error {
	severity := "info"
	if s.State == StateFailed {
		severity = "warning"
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
		now.UTC().Format(time.RFC3339Nano), EventKind, severity, s.Title(), string(b))
	return err
}

func ReadStatus(ctx context.Context, d *sql.DB, now time.Time) (Status, error) {
	var s Status
	var raw, ts string
	err := d.QueryRowContext(ctx, `SELECT ts, detail_json FROM events WHERE kind=? ORDER BY id DESC LIMIT 1`, EventKind).Scan(&ts, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return s, err
	}
	s.TS = ts
	if t, err := time.Parse(time.RFC3339Nano, ts); s.State == StateRunning && (err != nil || now.Sub(t) > StaleAfter) {
		s.State, s.Message = StateFailed, "tidak ada kabar dari proses pembaruan; periksa journalctl -u 'yasuradns-update@*'"
	}
	return s, nil
}
