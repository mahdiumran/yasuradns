package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"yasuradns/internal/auth"
)

func TestUsersWorkflows(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	st, env := e.do(t, "POST", "/api/users", map[string]any{"username": "operator", "password": "long-password-123", "role": "noc"}, nil)
	if st != 201 {
		t.Fatalf("create %d %v", st, env)
	}
	id := int64(env["data"].(map[string]any)["id"].(float64))
	st, env = e.do(t, "GET", "/api/users", nil, nil)
	if st != 200 || len(env["data"].([]any)) != 2 {
		t.Fatalf("list %d %v", st, env)
	}
	if strings.Contains(e.lastRaw, "password_hash") || strings.Contains(e.lastRaw, "totp_secret") {
		t.Fatalf("secret leaked: %s", e.lastRaw)
	}
	_, _ = e.db.Exec(`INSERT INTO sessions(user_id,token_hash,created_at,last_seen_at,expires_at) VALUES(?, 'tokentest','x','x','x')`, id)
	st, _ = e.do(t, "PATCH", fmt.Sprintf("/api/users/%d", id), map[string]any{"role": "viewer"}, nil)
	if st != 200 {
		t.Fatalf("patch %d", st)
	}
	st, _ = e.do(t, "POST", fmt.Sprintf("/api/users/%d/reset-password", id), map[string]any{"password": "new-password-123"}, nil)
	if st != 200 {
		t.Fatalf("reset %d", st)
	}
	var version int
	_ = e.db.QueryRow(`SELECT pw_version FROM users WHERE id=?`, id).Scan(&version)
	if version != 2 {
		t.Fatalf("pw_version=%d", version)
	}
	var sessions int
	_ = e.db.QueryRow(`SELECT count(*) FROM sessions WHERE user_id=?`, id).Scan(&sessions)
	if sessions != 0 {
		t.Fatalf("reset left sessions=%d", sessions)
	}
	st, _ = e.do(t, "DELETE", fmt.Sprintf("/api/users/%d/sessions", id), nil, nil)
	if st != 200 {
		t.Fatalf("revoke %d", st)
	}
	_, _ = e.db.Exec(`INSERT INTO sessions(user_id,token_hash,created_at,last_seen_at,expires_at) VALUES(?, 'disabletest','x','x','x')`, id)
	st, _ = e.do(t, "PATCH", fmt.Sprintf("/api/users/%d", id), map[string]any{"disabled": true}, nil)
	if st != 200 {
		t.Fatalf("disable %d", st)
	}
	_ = e.db.QueryRow(`SELECT count(*) FROM sessions WHERE user_id=?`, id).Scan(&sessions)
	if sessions != 0 {
		t.Fatalf("disable left sessions=%d", sessions)
	}
	// Last active superuser protections and self-protection.
	st, _ = e.do(t, "PATCH", "/api/users/1", map[string]any{"disabled": true}, nil)
	if st != 409 {
		t.Fatalf("disable last superuser=%d", st)
	}
	st, _ = e.do(t, "PATCH", "/api/users/1", map[string]any{"role": "noc"}, nil)
	if st != 409 {
		t.Fatalf("demote actor=%d", st)
	}
	st, _ = e.do(t, "DELETE", "/api/users/1", nil, nil)
	if st != 409 {
		t.Fatalf("delete actor=%d", st)
	}
	st, _ = e.do(t, "DELETE", fmt.Sprintf("/api/users/%d", id), nil, nil)
	if st != 200 {
		t.Fatalf("delete %d", st)
	}
	var auditN int
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action LIKE 'user.%'`).Scan(&auditN)
	if auditN < 5 {
		t.Fatalf("audit rows=%d", auditN)
	}
}
func TestUsersConcurrentDemotionsPreserveLastSuperuser(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	pw, _ := auth.Hash("long-password-123")
	now := e.srv.now().UTC().Format("2006-01-02T15:04:05Z07:00")
	if _, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('admin2',?,'superuser',?,?)`, pw, now, now); err != nil {
		t.Fatal(err)
	}
	results := make(chan int, 2)
	for _, id := range []string{"1", "2"} {
		go func(id string) {
			req, err := http.NewRequest("PATCH", e.ts.URL+"/api/users/"+id, strings.NewReader(`{"disabled":true}`))
			if err != nil {
				results <- 0
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(e.cookie)
			req.Header.Set("X-CSRF-Token", e.csrf)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				results <- 0
				return
			}
			resp.Body.Close()
			results <- resp.StatusCode
		}(id)
	}
	a, b := <-results, <-results
	if !((a == 200 && b == 409) || (a == 409 && b == 200)) {
		t.Fatalf("concurrent demotion statuses=(%d,%d), want one 200 and one 409", a, b)
	}
	var active int
	if err := e.db.QueryRow(`SELECT count(*) FROM users WHERE role='superuser' AND disabled=0`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("active superusers=%d, want 1", active)
	}
}

func TestUsersRejectsNonCanonicalIDsAndMissingSessionUser(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")
	for _, id := range []string{"1x", "1.0", "+1"} {
		for _, suffix := range []string{"", "/reset-password", "/sessions"} {
			method := "PATCH"
			body := any(map[string]any{"disabled": true})
			if suffix == "/reset-password" {
				method = "POST"
				body = map[string]any{"password": "long-password-123"}
			} else if suffix == "/sessions" {
				method = "DELETE"
				body = nil
			} else if suffix != "" {
				continue
			}
			st, _ := e.do(t, method, "/api/users/"+id+suffix, body, nil)
			if st != 400 {
				t.Errorf("%s %s status=%d, want 400", method, id+suffix, st)
			}
		}
	}
	st, _ := e.do(t, "DELETE", "/api/users/999999/sessions", nil, nil)
	if st != 404 {
		t.Fatalf("revoke missing user status=%d, want 404", st)
	}
}

func TestUsersSuperuserOnly(t *testing.T) {
	e := newTestEnv(t, true, true)
	pw, _ := auth.Hash("long-password-123")
	now := e.srv.now().UTC().Format("2006-01-02T15:04:05Z07:00")
	_, err := e.db.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('noc',?,'noc',?,?)`, pw, now, now)
	if err != nil {
		t.Fatal(err)
	}
	e.mustLogin(t, "noc", "long-password-123")
	for _, tc := range []struct {
		method, path string
		body         any
	}{{"GET", "/api/users", nil}, {"POST", "/api/users", map[string]any{"username": "xuser", "password": "long-password-123", "role": "viewer"}}, {"PATCH", "/api/users/1", map[string]any{"disabled": true}}, {"DELETE", "/api/users/1", nil}, {"POST", "/api/users/1/reset-password", map[string]any{"password": "long-password-123"}}, {"DELETE", "/api/users/1/sessions", nil}} {
		st, _ := e.do(t, tc.method, tc.path, tc.body, nil)
		if st != 403 {
			t.Errorf("%s %s status=%d", tc.method, tc.path, st)
		}
	}
}
