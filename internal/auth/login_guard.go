package auth

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type Guard struct {
	DB     *sql.DB
	Now    func() time.Time
	Max    int
	Window time.Duration
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}
func (g *Guard) max() int {
	if g.Max > 0 {
		return g.Max
	}
	return 5
}
func (g *Guard) window() time.Duration {
	if g.Window > 0 {
		return g.Window
	}
	return 15 * time.Minute
}

func (g *Guard) since(now time.Time) string {
	return now.Add(-g.window()).UTC().Format(time.RFC3339Nano)
}

func (g *Guard) Locked(ctx context.Context, ip string) (bool, error) {
	var n int
	err := g.DB.QueryRowContext(ctx, `SELECT count(*) FROM login_attempts WHERE ip=? AND ok=0 AND ts>=?`, ip, g.since(g.now())).Scan(&n)
	if err != nil {
		return false, err
	}
	return n >= g.max(), nil
}

func (g *Guard) Record(ctx context.Context, ip string, ok bool) error {
	_, err := g.DB.ExecContext(ctx, `INSERT INTO login_attempts(ip, username, ts, ok) VALUES(?,?,?,?)`, ip, "", g.now().UTC().Format(time.RFC3339Nano), boolInt(ok))
	return err
}

func (g *Guard) RecordUsername(ctx context.Context, ip, username string, ok bool) error {
	_, err := g.DB.ExecContext(ctx, `INSERT INTO login_attempts(ip, username, ts, ok) VALUES(?,?,?,?)`, ip, username, g.now().UTC().Format(time.RFC3339Nano), boolInt(ok))
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// LockoutRow describes an IP currently locked out.
type LockoutRow struct {
	IP               string    `json:"ip"`
	Failures         int       `json:"failures"`
	LastAttempt      time.Time `json:"last_attempt"`
	LockedUntil      time.Time `json:"locked_until"`
	RemainingSeconds int       `json:"remaining_seconds"`
	Locked           bool      `json:"locked"`
}

func (g *Guard) ListLocked(ctx context.Context, now time.Time) ([]LockoutRow, error) {
	rows, err := g.DB.QueryContext(ctx, `SELECT ip, count(*) as n, max(ts) as last FROM login_attempts
		WHERE ok=0 AND ts>=? GROUP BY ip HAVING n>=? ORDER BY last DESC`, g.since(now), g.max())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LockoutRow
	for rows.Next() {
		var ip, lastStr string
		var n int
		if err := rows.Scan(&ip, &n, &lastStr); err != nil {
			return nil, err
		}
		last, _ := time.Parse(time.RFC3339Nano, lastStr)
		until := last.Add(g.window())
		rem := int(until.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		out = append(out, LockoutRow{IP: ip, Failures: n, LastAttempt: last, LockedUntil: until, RemainingSeconds: rem, Locked: rem > 0})
	}
	return out, rows.Err()
}

func (g *Guard) Unlock(ctx context.Context, ip string) error {
	_, err := g.DB.ExecContext(ctx, `DELETE FROM login_attempts WHERE ip=? AND ok=0`, ip)
	return err
}

func (g *Guard) ResetAll(ctx context.Context) error {
	_, err := g.DB.ExecContext(ctx, `DELETE FROM login_attempts`)
	return err
}

var _ = fmt.Sprintf
