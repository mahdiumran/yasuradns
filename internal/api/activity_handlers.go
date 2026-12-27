package api

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/httpx"
)

const (
	activityDefault = 50
	activityMax     = 200
)

type activityItem struct {
	ID       string    `json:"id"` // "<kind>:<row id>", unique and the tie-breaker
	Kind     string    `json:"kind"`
	TS       time.Time `json:"ts"`
	ActorID  *int64    `json:"actor_id,omitempty"`
	Actor    string    `json:"actor,omitempty"`
	Title    string    `json:"title"`
	Summary  string    `json:"summary,omitempty"`
	Status   string    `json:"status,omitempty"` // audit result / job status / event severity
	JobID    string    `json:"job_id,omitempty"` // link target when set
	Severity string    `json:"severity,omitempty"`
}

func activityBefore(a, b activityItem) bool { // a sorts before b (newer first)
	if !a.TS.Equal(b.TS) {
		return a.TS.After(b.TS)
	}
	return a.ID > b.ID
}

func parseActivityTS(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// cursor is "<RFC3339Nano ts>|<item id>"; items strictly after it are returned.
func parseActivityCursor(c string) (activityItem, bool) {
	i := strings.LastIndex(c, "|")
	if i < 0 {
		return activityItem{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, c[:i])
	if err != nil || c[i+1:] == "" {
		return activityItem{}, false
	}
	return activityItem{TS: ts.UTC(), ID: c[i+1:]}, true
}

// GET /api/activity?limit=&before=&kind=event,audit,job
// Audit before/after JSON, IP, job params/results and event detail are never
// included: this is a viewer-level feed of who/what/when only.
func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	q := r.URL.Query()
	limit := activityDefault
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = min(n, activityMax)
		}
	}
	kinds := map[string]bool{"event": true, "audit": true, "job": true}
	if v := q.Get("kind"); v != "" {
		kinds = map[string]bool{}
		for _, k := range strings.Split(v, ",") {
			k = strings.TrimSpace(k)
			if k != "event" && k != "audit" && k != "job" {
				httpx.WriteProblem(w, http.StatusBadRequest, "invalid_kind", "kind harus event, audit, atau job")
				return
			}
			kinds[k] = true
		}
	}
	var cur *activityItem
	secPrefix := "9999"
	if v := q.Get("before"); v != "" {
		c, ok := parseActivityCursor(v)
		if !ok {
			httpx.WriteProblem(w, http.StatusBadRequest, "invalid_cursor", "cursor before tidak valid")
			return
		}
		cur, secPrefix = &c, c.TS.Format("2006-01-02T15:04:05")
	}
	// shortcut: SQL pre-filters on the second prefix (stored ts formats vary in
	// sub-second width); the exact cursor cut happens in Go. More than `limit`
	// rows of one kind inside a single second could stall paging.
	all, err := s.activityRows(r.Context(), kinds, secPrefix, limit+1)
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat aktivitas")
		return
	}
	items := all[:0]
	for _, it := range all {
		if cur == nil || activityBefore(*cur, it) {
			items = append(items, it)
		}
	}
	sort.Slice(items, func(i, j int) bool { return activityBefore(items[i], items[j]) })
	next := ""
	if len(items) > limit {
		items = items[:limit]
		last := items[limit-1]
		next = last.TS.Format(time.RFC3339Nano) + "|" + last.ID
	}
	httpx.WriteData(w, http.StatusOK, items, map[string]any{"next_cursor": next, "limit": limit})
}

func (s *Server) activityRows(ctx context.Context, kinds map[string]bool, secPrefix string, n int) ([]activityItem, error) {
	var out []activityItem
	if kinds["event"] {
		rows, err := s.DB.QueryContext(ctx, `SELECT id, ts, kind, severity, title FROM events WHERE substr(ts,1,19) <= ? ORDER BY ts DESC, id DESC LIMIT ?`, secPrefix, n)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var ts, kind, sev, title string
			if err := rows.Scan(&id, &ts, &kind, &sev, &title); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, activityItem{ID: "event:" + strconv.FormatInt(id, 10), Kind: "event", TS: parseActivityTS(ts), Title: title, Summary: kind, Status: sev, Severity: sev})
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	if kinds["audit"] {
		rows, err := s.DB.QueryContext(ctx, `SELECT a.id, a.ts, a.actor_id, COALESCE(u.username,''), a.action, a.summary, a.result, a.job_id
			FROM audit a LEFT JOIN users u ON u.id=a.actor_id WHERE substr(a.ts,1,19) <= ? ORDER BY a.ts DESC, a.id DESC LIMIT ?`, secPrefix, n)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, actor int64
			var ts, user, action, sum, res, job string
			if err := rows.Scan(&id, &ts, &actor, &user, &action, &sum, &res, &job); err != nil {
				rows.Close()
				return nil, err
			}
			a := actor
			out = append(out, activityItem{ID: "audit:" + strconv.FormatInt(id, 10), Kind: "audit", TS: parseActivityTS(ts), ActorID: &a, Actor: user, Title: action, Summary: sum, Status: res, JobID: job})
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	if kinds["job"] {
		rows, err := s.DB.QueryContext(ctx, `SELECT j.id, j.created_at, j.actor_id, COALESCE(u.username,''), j.type, j.status
			FROM jobs j LEFT JOIN users u ON u.id=j.actor_id WHERE substr(j.created_at,1,19) <= ? ORDER BY j.created_at DESC, j.id DESC LIMIT ?`, secPrefix, n)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, ts, user, typ, status string
			var actor int64
			if err := rows.Scan(&id, &ts, &actor, &user, &typ, &status); err != nil {
				rows.Close()
				return nil, err
			}
			a := actor
			out = append(out, activityItem{ID: "job:" + id, Kind: "job", TS: parseActivityTS(ts), ActorID: &a, Actor: user, Title: typ, Status: status, JobID: id})
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
