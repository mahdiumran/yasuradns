package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
)

// Lowest role per route, written down here on purpose instead of derived from
// server.go. Not listed: GET is open to every role, other methods need noc.
var (
	publicRoutes = map[string]bool{"GET /api/health": true, "POST /api/login": true, "POST /api/login/2fa": true}
	anyRole      = regexp.MustCompile(`^(POST /api/logout|POST /api/account/.*|DELETE /api/(account/)?sessions/\{id\}|POST /api/inspector)$`)
	superuser    = regexp.MustCompile(`^(\w+ /api/(users|security|import|update)(/.*)?|POST /api/config/versions/\{id\}/apply|POST /api/maintenance/(clear-data|reset|reboot))$`)
)

// TestEveryRouteEnforcesRole calls every registered API route as nobody, viewer,
// noc and superuser, and once without a CSRF token.
func TestEveryRouteEnforcesRole(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) (/api/[^"]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 100 {
		t.Fatalf("only %d routes found", len(routes))
	}
	e := newTestEnv(t, true, true)
	h := e.srv.Routes()
	roles := []string{"", "viewer", "noc", "superuser"}
	users := map[string]int64{}
	for _, role := range roles[1:] {
		insertClientUser(t, e, "u-"+role, "long-password-123", role)
		var id int64
		if err := e.db.QueryRow(`SELECT id FROM users WHERE username=?`, "u-"+role).Scan(&id); err != nil {
			t.Fatal(err)
		}
		users[role] = id
	}
	call := func(method, path, role string, csrf bool) (int, string) {
		// Only streams need ending; a short limit elsewhere fails on a busy machine.
		limit := 30 * time.Second
		if strings.Contains(path, "stream") {
			limit = time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		// Broken JSON: enough to pass the guards, not enough to change anything.
		req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader("{"))
		if role != "" {
			sess, err := e.srv.Sessions.Create(context.Background(), users[role], "192.0.2.1", "test")
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(&http.Cookie{Name: "yasuradns_session", Value: sess.Token})
			if csrf {
				req.Header.Set("X-CSRF-Token", auth.CSRFToken(sess.Token, e.srv.CSRFSecret))
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	for _, r := range routes {
		route, method := r[1]+" "+r[2], r[1]
		if publicRoutes[route] {
			continue
		}
		path := regexp.MustCompile(`\{\w+\}`).ReplaceAllString(r[2], "999999")
		need := 1
		switch {
		case superuser.MatchString(route):
			need = 3
		case method != "GET" && !anyRole.MatchString(route):
			need = 2
		}
		for i, role := range roles {
			code, body := call(method, path, role, true)
			denied := code == 403 && strings.Contains(body, `"forbidden"`)
			switch {
			case role == "" && code != 401:
				t.Errorf("%s without a session = %d", route, code)
			case role != "" && i < need && !denied:
				t.Errorf("%s as %s = %d, want forbidden", route, role, code)
			case role != "" && i >= need && (code == 401 || denied || strings.Contains(body, "csrf_invalid")):
				t.Errorf("%s as %s = %d %s, want access", route, role, code, body)
			}
		}
		if method != "GET" && route != "POST /api/inspector" {
			if code, body := call(method, path, "superuser", false); code != 403 || !strings.Contains(body, "csrf_invalid") {
				t.Errorf("%s without CSRF token = %d", route, code)
			}
		}
	}
	t.Logf("%d routes", len(routes))
}
