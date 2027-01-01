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
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"yasuradns/docs"
	"yasuradns/internal/apply"
	"yasuradns/internal/audit"
	"yasuradns/internal/auth"
	"yasuradns/internal/authz"
	"yasuradns/internal/blocklist"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
	"yasuradns/internal/inspector"
	"yasuradns/internal/jobs"
	"yasuradns/internal/render"
	"yasuradns/internal/webui"
)

type HelperCaller interface {
	Call(ctx context.Context, op string, in, out any) error
}

type Deps struct {
	DB                  *sql.DB
	Helper              HelperCaller
	Engine              apply.EngineChecker
	SafeSearchSupported func() bool
	Sessions            *auth.Store
	Guard               *auth.Guard
	Jobs                *jobs.Manager
	Applier             apply.Runner
	CSRFSecret          []byte
	// SecretKey is the 32-byte AES key that encrypts TOTP secrets at rest
	// (main loads it from a 0600 key file next to the DB); nil uses a random per-process key.
	SecretKey     []byte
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
	// InspectorExchanger optionally overrides the DNS exchanger used by the
	// inspector (tests inject a fake; nil uses the local resolver client).
	InspectorExchanger inspector.Exchanger
	// InspectorTimeout bounds each inspector query; zero uses 3s.
	InspectorTimeout time.Duration
	// StatsInterval / StatsHeartbeat set the SSE stats poll and heartbeat
	// periods; zero uses 2s / 15s (tests shorten them).
	StatsInterval, StatsHeartbeat time.Duration
}

type Server struct {
	Deps
	now  func() time.Time
	live liveCache
	reqs reqLog
	// One credential check at a time: parallel guesses would all pass the lockout
	// count before any is recorded, and each argon2 hash takes 64 MB.
	loginMu sync.Mutex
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
	if len(d.SecretKey) != 32 {
		d.SecretKey = make([]byte, 32)
		_, _ = rand.Read(d.SecretKey)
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
	password := os.Getenv("YASURADNS_DEV_ADMIN_PASSWORD")
	if password == "" {
		password = "admin"
	}
	h, err := auth.Hash(password)
	if err != nil {
		return err
	}
	now := s.now().UTC().Format(time.RFC3339Nano)
	_, err = s.DB.ExecContext(ctx, `INSERT INTO users(username,password_hash,role,pw_version,disabled,totp_enabled,totp_secret_enc,created_at,updated_at)
		VALUES('admin',?,'superuser',1,0,0,'',?,?)`, h, now, now)
	if err == nil {
		slog.Info("dev admin account seeded", "username", "admin")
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
	mux.HandleFunc("POST /api/logout", s.protectedSelf(s.handleLogout))
	mux.HandleFunc("GET /api/session", s.protected(s.handleSession))
	mux.HandleFunc("GET /api/users", s.protectedPermission(authz.PermUsersManage, s.listUsers))
	mux.HandleFunc("POST /api/users", s.protectedMutationPermission(authz.PermUsersManage, s.createUser))
	mux.HandleFunc("PATCH /api/users/{id}", s.protectedMutationPermission(authz.PermUsersManage, s.patchUser))
	mux.HandleFunc("DELETE /api/users/{id}", s.protectedMutationPermission(authz.PermUsersManage, s.deleteUser))
	mux.HandleFunc("POST /api/users/{id}/reset-password", s.protectedMutationPermission(authz.PermUsersManage, s.resetUserPassword))
	mux.HandleFunc("DELETE /api/users/{id}/sessions", s.protectedMutationPermission(authz.PermUsersManage, s.revokeUserSessions))
	mux.HandleFunc("GET /api/security/lockouts", s.protectedPermission(authz.PermSecurityManage, s.listLockouts))
	mux.HandleFunc("POST /api/security/lockouts/{ip}/unlock", s.protectedMutationPermission(authz.PermSecurityManage, s.unlockIP))
	mux.HandleFunc("POST /api/security/fail2ban/whitelist", s.protectedMutationPermission(authz.PermSecurityManage, s.addFail2banWhitelist))
	mux.HandleFunc("GET /api/security/fail2ban/banned", s.protectedPermission(authz.PermSecurityManage, s.getFail2banBanned))
	mux.HandleFunc("POST /api/security/fail2ban/unban", s.protectedMutationPermission(authz.PermSecurityManage, s.unbanFail2ban))
	mux.HandleFunc("GET /api/security/fail2ban/whitelist", s.protectedPermission(authz.PermSecurityManage, s.listFail2banWhitelist))
	mux.HandleFunc("DELETE /api/security/fail2ban/whitelist/{id}", s.protectedMutationPermission(authz.PermSecurityManage, s.deleteFail2banWhitelist))
	mux.HandleFunc("GET /api/security/fail2ban/ssh-jail-settings", s.protectedPermission(authz.PermSecurityManage, s.getFail2banSettings))
	mux.HandleFunc("PUT /api/security/fail2ban/ssh-jail-settings", s.protectedMutationPermission(authz.PermSecurityManage, s.putFail2banSettings))
	mux.HandleFunc("GET /api/security/ports", s.protectedPermission(authz.PermSecurityManage, s.getSecurityPorts))
	mux.HandleFunc("PUT /api/security/web-port", s.protectedMutationPermission(authz.PermSecurityManage, s.putWebPort))
	mux.HandleFunc("PUT /api/security/ssh-port", s.protectedMutationPermission(authz.PermSecurityManage, s.putSSHPort))
	mux.HandleFunc("POST /api/login/2fa", s.handleLogin2FA)
	mux.HandleFunc("POST /api/account/2fa/setup", s.protectedSelf(s.handle2FASetup))
	mux.HandleFunc("POST /api/account/2fa/verify", s.protectedSelf(s.handle2FAVerify))
	mux.HandleFunc("POST /api/account/2fa/disable", s.protectedSelf(s.handle2FADisable))
	mux.HandleFunc("POST /api/account/2fa/recovery-codes", s.protectedSelf(s.handleRecoveryCodes))
	mux.HandleFunc("GET /api/account/sessions", s.protected(s.handleListSessions))
	mux.HandleFunc("DELETE /api/account/sessions/{id}", s.protectedSelf(s.handleDeleteSession))
	mux.HandleFunc("GET /api/sessions", s.protected(s.handleListSessions))
	mux.HandleFunc("DELETE /api/sessions/{id}", s.protectedSelf(s.handleDeleteSession))
	mux.HandleFunc("POST /api/account/password", s.protectedSelf(s.handleChangePassword))

	mux.HandleFunc("GET /api/overview", s.protected(s.handleOverview))
	mux.HandleFunc("GET /api/stats", s.protectedPermission(authz.PermView, s.handleStats))
	mux.HandleFunc("GET /api/stats/stream", s.protectedPermission(authz.PermView, s.handleStatsStream))
	mux.HandleFunc("GET /api/stats/clients", s.protectedPermission(authz.PermView, s.handleStatsClients))
	mux.HandleFunc("GET /api/stats/export", s.protectedPermission(authz.PermView, s.handleStatsExport))
	mux.HandleFunc("POST /api/stats/reset", s.protectedMutationPermission(authz.PermMaintenanceRoutine, s.handleStatsReset))
	mux.HandleFunc("GET /api/metrics", s.protectedPermission(authz.PermView, s.handleMetrics))
	mux.HandleFunc("GET /api/resources", s.protectedPermission(authz.PermView, s.handleResources))
	mux.HandleFunc("GET /api/config/status", s.protected(s.handleConfigStatus))
	mux.HandleFunc("GET /api/config/diff", s.protected(s.handleConfigDiff))
	mux.HandleFunc("POST /api/config/apply", s.protectedMutation(s.handleConfigApply))
	mux.HandleFunc("POST /api/config/discard", s.protectedMutation(s.handleConfigDiscard))
	mux.HandleFunc("GET /api/config/versions", s.protected(s.handleListVersions))
	mux.HandleFunc("GET /api/config/versions/{id}", s.protected(s.handleGetVersion))
	mux.HandleFunc("POST /api/config/versions/{id}/apply", s.protectedMutationPermission(authz.PermRollbackImport, s.handleApplyVersion))
	mux.HandleFunc("GET /api/options", s.protected(s.handleGetOptions))
	mux.HandleFunc("PUT /api/options", s.protectedMutation(s.handlePutOptions))
	mux.HandleFunc("GET /api/smartdns/upstreams", s.protectedPermission(authz.PermView, s.handleSmartDNSUpstreams))
	mux.HandleFunc("GET /api/smartdns/directives", s.protected(s.handleSmartDNSDirectives))
	mux.HandleFunc("POST /api/smartdns/preview", s.protectedMutation(s.handlePreviewSmartDNS))
	mux.HandleFunc("POST /api/smartdns/test", s.protectedMutation(s.handleTestSmartDNS))
	mux.HandleFunc("GET /api/tproxy/status", s.protected(s.handleTProxyStatus))
	mux.HandleFunc("GET /api/bloomfilter/zones", s.protected(s.handleGetBloomfilterZones))
	mux.HandleFunc("POST /api/bloomfilter/zones", s.protectedMutation(s.handleCreateBloomfilterZone))
	mux.HandleFunc("PATCH /api/bloomfilter/zones/{id}", s.protectedMutation(s.handlePatchBloomfilterZone))
	mux.HandleFunc("DELETE /api/bloomfilter/zones/{id}", s.protectedMutation(s.handleDeleteBloomfilterZone))
	mux.HandleFunc("GET /api/bloomfilter/runtime", s.protected(s.handleBloomfilterRuntime))
	mux.HandleFunc("POST /api/bloomfilter/zones/{zone}/remove-auto", s.protectedMutation(s.handleRemoveAutoBloomfilterZone))
	mux.HandleFunc("GET /api/clients", s.protected(s.handleGetClients))
	mux.HandleFunc("PUT /api/clients", s.protectedMutation(s.handlePutClients))
	mux.HandleFunc("GET /api/lamanlabuh", s.protected(s.handleGetLamanlabuh))
	mux.HandleFunc("PUT /api/lamanlabuh", s.protectedMutation(s.handlePutLamanlabuh))
	mux.HandleFunc("GET /api/forwarders", s.protected(s.handleGetForwarders))
	mux.HandleFunc("POST /api/forwarders", s.protectedMutation(s.handleCreateForwarder))
	mux.HandleFunc("POST /api/forwarders/test", s.protectedMutation(s.handleTestForwarder))
	mux.HandleFunc("PATCH /api/forwarders/{id}", s.protectedMutation(s.handlePatchForwarder))
	mux.HandleFunc("DELETE /api/forwarders/{id}", s.protectedMutation(s.handleDeleteForwarder))
	mux.HandleFunc("GET /api/resolvers", s.protected(s.handleGetResolvers))
	mux.HandleFunc("PUT /api/resolvers", s.protectedMutation(s.handlePutResolvers))
	mux.HandleFunc("GET /api/hosts", s.protected(s.handleGetHosts))
	mux.HandleFunc("POST /api/hosts", s.protectedMutation(s.handleCreateHost))
	mux.HandleFunc("PATCH /api/hosts/{id}", s.protectedMutation(s.handlePatchHost))
	mux.HandleFunc("DELETE /api/hosts/{id}", s.protectedMutation(s.handleDeleteHost))
	mux.HandleFunc("POST /api/inspector", s.protected(s.handleInspector))
	mux.HandleFunc("GET /api/inspector/favorites", s.protected(s.handleGetInspectorFavorites))
	mux.HandleFunc("POST /api/inspector/favorites", s.protectedMutation(s.handleCreateInspectorFavorite))
	mux.HandleFunc("DELETE /api/inspector/favorites/{id}", s.protectedMutation(s.handleDeleteInspectorFavorite))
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
	mux.HandleFunc("POST /api/actions/reload", s.protectedMutationPermission(authz.PermMaintenanceRoutine, s.serviceAction(helper.OpServiceReload, "maintenance.reload", "Reload Unbound")))
	mux.HandleFunc("POST /api/actions/restart", s.protectedMutationPermission(authz.PermMaintenanceRoutine, s.serviceAction(helper.OpServiceRestart, "maintenance.restart", "Restart Unbound")))
	mux.HandleFunc("POST /api/maintenance/update-blocklist", s.protectedMutationPermission(authz.PermMaintenanceRoutine, s.handleBlocklistUpdate))
	mux.HandleFunc("POST /api/maintenance/smartdns/restart", s.protectedMutationPermission(authz.PermMaintenanceRoutine, s.smartDNSAction("restart", "Restart SmartDNS")))
	mux.HandleFunc("POST /api/maintenance/smartdns/clear-cache", s.protectedMutationPermission(authz.PermMaintenanceRoutine, s.smartDNSAction("clear-cache", "Hapus cache SmartDNS")))
	mux.HandleFunc("POST /api/maintenance/smartdns/clear-log", s.protectedMutationPermission(authz.PermMaintenanceRoutine, s.smartDNSAction("clear-log", "Hapus log SmartDNS")))
	mux.HandleFunc("POST /api/maintenance/clear-data", s.protectedMutationPermission(authz.PermMaintenanceDestructive, s.handleClearData))
	mux.HandleFunc("POST /api/maintenance/reset", s.protectedMutationPermission(authz.PermMaintenanceDestructive, s.handleReset))
	mux.HandleFunc("POST /api/maintenance/reboot", s.protectedMutationPermission(authz.PermMaintenanceDestructive, s.handleReboot))
	mux.HandleFunc("GET /api/update", s.protectedPermission(authz.PermMaintenanceDestructive, s.handleUpdateCheck))
	mux.HandleFunc("GET /api/update/status", s.protectedPermission(authz.PermMaintenanceDestructive, s.handleUpdateStatus))
	mux.HandleFunc("POST /api/update", s.protectedMutationPermission(authz.PermMaintenanceDestructive, s.handleUpdateStart))
	mux.HandleFunc("GET /api/import/status", s.protectedPermission(authz.PermRollbackImport, s.handleImportStatus))
	mux.HandleFunc("GET /api/import/scan", s.protectedPermission(authz.PermRollbackImport, s.handleImportScan))
	mux.HandleFunc("POST /api/import/apply", s.protectedMutationPermission(authz.PermRollbackImport, s.handleImportApply))
	mux.HandleFunc("POST /api/import/migrate", s.protectedMutationPermission(authz.PermRollbackImport, s.handleImportMigrate))
	mux.HandleFunc("GET /api/jobs/{id}", s.protected(s.handleGetJob))
	mux.HandleFunc("GET /api/jobs/{id}/stream", s.protected(s.handleJobStream))
	mux.HandleFunc("GET /api/audit", s.protected(s.handleAudit))
	mux.HandleFunc("GET /api/requests/snapshot", s.protectedPermission(authz.PermView, s.handleRequestsSnapshot))
	mux.HandleFunc("GET /api/requests/stream", s.protectedPermission(authz.PermView, s.handleRequestsStream))
	mux.HandleFunc("GET /api/docs", s.protectedPermission(authz.PermView, func(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
		httpx.WriteData(w, http.StatusOK, map[string]string{"markdown": docs.Guide}, nil)
	}))
	mux.HandleFunc("GET /api/activity", s.protectedPermission(authz.PermView, s.handleActivity))

	mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "endpoint tidak ditemukan")
	}))
	mux.Handle("/", s.staticHandler())

	h := httpx.Middleware(mux)
	if !s.Dev {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			r = r.WithContext(TrustProxy(r.Context()))
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) protected(h func(http.ResponseWriter, *http.Request, auth.Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("yasuradns_session")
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

func (s *Server) protectedPermission(p authz.Permission, h func(http.ResponseWriter, *http.Request, auth.Session)) http.HandlerFunc {
	return s.protected(func(w http.ResponseWriter, r *http.Request, sess auth.Session) {
		if !authz.Require(sess.Role, p) {
			httpx.WriteProblem(w, http.StatusForbidden, "forbidden", "izin tidak mencukupi")
			return
		}
		h(w, r, sess)
	})
}

func (s *Server) protectedMutationPermission(p authz.Permission, h func(http.ResponseWriter, *http.Request, auth.Session)) http.HandlerFunc {
	return s.protectedMutation(func(w http.ResponseWriter, r *http.Request, sess auth.Session) {
		if !authz.Require(sess.Role, p) {
			httpx.WriteProblem(w, http.StatusForbidden, "forbidden", "izin tidak mencukupi")
			return
		}
		h(w, r, sess)
	})
}

// protectedMutation is for changes to the server: CSRF plus a role that may write.
func (s *Server) protectedMutation(h func(http.ResponseWriter, *http.Request, auth.Session)) http.HandlerFunc {
	return s.protectedSelf(func(w http.ResponseWriter, r *http.Request, sess auth.Session) {
		if !authz.Require(sess.Role, authz.PermDNSWrite) {
			httpx.WriteProblem(w, http.StatusForbidden, "forbidden", "peran viewer hanya dapat membaca data")
			return
		}
		h(w, r, sess)
	})
}

// protectedSelf is for actions on the caller's own account, open to every role.
func (s *Server) protectedSelf(h func(http.ResponseWriter, *http.Request, auth.Session)) http.HandlerFunc {
	return s.protected(func(w http.ResponseWriter, r *http.Request, sess auth.Session) {
		if !auth.ValidCSRF(sess.Token, r.Header.Get("X-CSRF-Token"), s.CSRFSecret) {
			httpx.WriteProblem(w, http.StatusForbidden, "csrf_invalid", "token CSRF tidak valid")
			return
		}
		h(w, r, sess)
	})
}

type proxyKey struct{}

// TrustProxy marks a connection whose X-Forwarded-For is believed: nginx over
// the unix socket (checked by peer uid), or loopback in dev mode.
func TrustProxy(ctx context.Context) context.Context { return context.WithValue(ctx, proxyKey{}, true) }

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// Any local user can reach a loopback TCP port, so its headers prove nothing.
	if trusted, _ := r.Context().Value(proxyKey{}).(bool); trusted {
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
	if net.ParseIP(host) == nil { // unix socket peers have no address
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
