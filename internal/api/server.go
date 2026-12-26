package api

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"dnsku/internal/apply"
	"dnsku/internal/audit"
	"dnsku/internal/auth"
	"dnsku/internal/blocklist"
	"dnsku/internal/httpx"
	"dnsku/internal/jobs"
	"dnsku/internal/render"
	"dnsku/internal/webui"
)

type Deps struct {
	DB            *sql.DB
	Sessions      *auth.Store
	Guard         *auth.Guard
	Jobs          *jobs.Manager
	Applier       apply.Runner
	CSRFSecret    []byte
	Dev           bool
	AllowTakeover bool
	Version       string
	Now           func() time.Time
	Paths         render.Paths
	// BlocklistFetcher optionally overrides the production-scoped source
	// fetcher (used by tests); nil uses blocklist.DefaultFetcher().
	BlocklistFetcher *blocklist.Fetcher
	// BlocklistRunner optionally overrides the in-process blocklist pipeline
	// (production uses helper.Client; tests may inject failures).
	BlocklistRunner blocklist.Executor
	// BlocklistProbe optionally overrides the post-swap probe of the
	// in-process pipeline (used by tests).
	BlocklistProbe func(context.Context) error
}

type Server struct {
	Deps
	now func() time.Time
}

func New(d Deps) *Server {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Guard == nil {
		d.Guard = &auth.Guard{DB: d.DB, Now: d.Now}
	}
	if d.Sessions == nil {
		d.Sessions = &auth.Store{DB: d.DB, Now: d.Now}
	}
	if d.Jobs == nil {
		d.Jobs = &jobs.Manager{DB: d.DB, Now: d.Now}
	}
	if len(d.CSRFSecret) == 0 {
		d.CSRFSecret = make([]byte, 32)
		_, _ = rand.Read(d.CSRFSecret)
	}
	if d.Version == "" {
		d.Version = "2.0.0"
	}
	s := &Server{Deps: d, now: d.Now}
	if d.Dev {
		if err := s.seedDevAdmin(context.Background()); err != nil {
			slog.Error("seed dev admin", "err", err)
		}
	}
	return s
}

func (s *Server) seedDevAdmin(ctx context.Context) error {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	h, err := auth.Hash("admin")
	if err != nil {
		return err
	}
	now := s.now().UTC().Format(time.RFC3339Nano)
	_, err = s.DB.ExecContext(ctx, `INSERT INTO users(username,password_hash,role,pw_version,disabled,totp_enabled,totp_secret_enc,created_at,updated_at)
		VALUES('admin',?,'superuser',1,0,0,'',?,?)`, h, now, now)
	if err == nil {
		slog.Warn("dev admin account seeded", "username", "admin", "password", "admin")
	}
	return err
}

type ctxKey int

const sessionKey ctxKey = 1

func sessionFrom(ctx context.Context) auth.Session {
	v, _ := ctx.Value(sessionKey).(auth.Session)
	return v
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteData(w, http.StatusOK, map[string]any{"ok": true, "version": s.Version}, nil)
	})
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.protectedMutation(s.handleLogout))
	mux.HandleFunc("GET /api/session", s.protected(s.handleSession))
	mux.HandleFunc("GET /api/sessions", s.protected(s.handleListSessions))
	mux.HandleFunc("DELETE /api/sessions/{id}", s.protectedMutation(s.handleDeleteSession))
	mux.HandleFunc("POST /api/account/password", s.protectedMutation(s.handleChangePassword))

	mux.HandleFunc("GET /api/overview", s.protected(s.handleOverview))
	mux.HandleFunc("GET /api/config/status", s.protected(s.handleConfigStatus))
	mux.HandleFunc("GET /api/config/diff", s.protected(s.handleConfigDiff))
	mux.HandleFunc("POST /api/config/apply", s.protectedMutation(s.handleConfigApply))
	mux.HandleFunc("POST /api/config/discard", s.protectedMutation(s.handleConfigDiscard))
	mux.HandleFunc("GET /api/config/versions", s.protected(s.handleListVersions))
	mux.HandleFunc("GET /api/config/versions/{id}", s.protected(s.handleGetVersion))
	mux.HandleFunc("POST /api/config/versions/{id}/apply", s.protectedMutation(s.handleApplyVersion))
	mux.HandleFunc("GET /api/lamanlabuh", s.protected(s.handleGetLamanlabuh))
	mux.HandleFunc("PUT /api/lamanlabuh", s.protectedMutation(s.handlePutLamanlabuh))
	mux.HandleFunc("GET /api/whitelist", s.protected(s.handleGetWhitelist))
	mux.HandleFunc("POST /api/whitelist", s.protectedMutation(s.handleCreateWhitelist))
	mux.HandleFunc("POST /api/whitelist/bulk", s.protectedMutation(s.handleBulkWhitelist))
	mux.HandleFunc("PATCH /api/whitelist/{id}", s.protectedMutation(s.handlePatchWhitelist))
	mux.HandleFunc("DELETE /api/whitelist/{id}", s.protectedMutation(s.handleDeleteWhitelist))
	mux.HandleFunc("GET /api/blacklist", s.protected(s.handleGetBlacklist))
	mux.HandleFunc("POST /api/blacklist", s.protectedMutation(s.handleCreateBlacklist))
	mux.HandleFunc("POST /api/blacklist/bulk", s.protectedMutation(s.handleBulkBlacklist))
	mux.HandleFunc("PATCH /api/blacklist/{id}", s.protectedMutation(s.handlePatchBlacklist))
	mux.HandleFunc("DELETE /api/blacklist/{id}", s.protectedMutation(s.handleDeleteBlacklist))
	mux.HandleFunc("GET /api/blocklist/sources", s.protected(s.handleGetBlocklistSources))
	mux.HandleFunc("POST /api/blocklist/sources", s.protectedMutation(s.handleCreateBlocklistSource))
	mux.HandleFunc("PATCH /api/blocklist/sources/{id}", s.protectedMutation(s.handlePatchBlocklistSource))
	mux.HandleFunc("DELETE /api/blocklist/sources/{id}", s.protectedMutation(s.handleDeleteBlocklistSource))
	mux.HandleFunc("POST /api/blocklist/sources/{id}/test", s.protectedMutation(s.handleTestBlocklistSource))
	mux.HandleFunc("POST /api/blocklist/update", s.protectedMutation(s.handleBlocklistUpdate))
	mux.HandleFunc("GET /api/blocklist/runs", s.protected(s.handleListBlocklistRuns))
	mux.HandleFunc("GET /api/blocklist/runs/{id}", s.protected(s.handleGetBlocklistRun))
	mux.HandleFunc("GET /api/trust/lookup", s.protected(s.handleTrustLookup))
	mux.HandleFunc("POST /api/trust/search", s.protectedMutation(s.handleTrustSearch))
	mux.HandleFunc("GET /api/jobs/{id}", s.protected(s.handleGetJob))
	mux.HandleFunc("GET /api/jobs/{id}/stream", s.protected(s.handleJobStream))
	mux.HandleFunc("GET /api/audit", s.protected(s.handleAudit))

	mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "endpoint tidak ditemukan")
	}))
	mux.Handle("/", s.staticHandler())

	return httpx.Middleware(mux)
}

func (s *Server) protected(h func(http.ResponseWriter, *http.Request, auth.Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("dnsku_session")
		if err != nil || c.Value == "" {
			httpx.WriteProblem(w, http.StatusUnauthorized, "unauthorized", "sesi tidak valid")
			return
		}
		sess, err := s.Sessions.Lookup(r.Context(), c.Value)
		if err != nil {
			httpx.WriteProblem(w, http.StatusUnauthorized, "unauthorized", "sesi tidak valid")
			return
		}
		ctx := context.WithValue(r.Context(), sessionKey, sess)
		h(w, r.WithContext(ctx), sess)
	}
}

func (s *Server) protectedMutation(h func(http.ResponseWriter, *http.Request, auth.Session)) http.HandlerFunc {
	return s.protected(func(w http.ResponseWriter, r *http.Request, sess auth.Session) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			got := r.Header.Get("X-CSRF-Token")
			if !auth.ValidCSRF(sess.Token, got, s.CSRFSecret) {
				httpx.WriteProblem(w, http.StatusForbidden, "csrf_invalid", "token CSRF tidak valid")
				return
			}
			if sess.Role == "viewer" {
				httpx.WriteProblem(w, http.StatusForbidden, "forbidden", "peran viewer hanya dapat membaca data")
				return
			}
		}
		h(w, r, sess)
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if net.ParseIP(first) != nil {
				return first
			}
		}
		if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(xr) != nil {
			return xr
		}
	}
	if host == "" {
		return "127.0.0.1"
	}
	return host
}

func decodeOptionalJSON(r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && mt != "application/json" {
			return &json.UnsupportedValueError{Str: "content type must be application/json"}
		}
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (s *Server) staticHandler() http.Handler {
	dist := webui.Dist()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" || name == "." {
			name = "index.html"
		}
		if strings.Contains(name, "..") {
			http.NotFound(w, r)
			return
		}
		f, err := dist.Open(name)
		if err == nil {
			st, serr := f.Stat()
			if serr == nil && !st.IsDir() {
				b, rerr := io.ReadAll(f)
				f.Close()
				if rerr == nil {
					if ext := path.Ext(name); ext != "" {
						if ct := mime.TypeByExtension(ext); ct != "" {
							w.Header().Set("Content-Type", ct)
						}
					}
					if strings.HasPrefix(name, "assets/") {
						w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					}
					_, _ = w.Write(b)
					return
				}
			} else {
				f.Close()
			}
		}
		// SPA fallback
		b, err := webui.ReadIndex()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})
}

func (s *Server) audit(r *http.Request, sess auth.Session, action, entity, entityID, summary, jobID, result string) {
	_ = audit.Write(r.Context(), s.DB, audit.Entry{
		TS: s.now().UTC(), ActorID: sess.UserID, IP: clientIP(r), Action: action,
		Entity: entity, EntityID: entityID, Summary: summary, JobID: jobID, Result: result,
	})
}
