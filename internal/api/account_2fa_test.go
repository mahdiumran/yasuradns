package api

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strconv"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/auth"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// setup2FA logs in as tester, enrolls TOTP, and returns (secret, recovery codes, clock).
func setup2FA(t *testing.T, e *testEnv) (string, []string, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Now().UTC()}
	e.srv.now = clk.now
	e.mustLogin(t, "tester", "secret123")
	st, env := e.do(t, "POST", "/api/account/2fa/setup", map[string]string{}, nil)
	if st != 200 {
		t.Fatalf("setup %d %v", st, env)
	}
	d := env["data"].(map[string]any)
	secret := d["secret"].(string)
	qr, _ := base64.StdEncoding.DecodeString(d["qr_png_base64"].(string))
	if _, err := png.Decode(bytes.NewReader(qr)); err != nil {
		t.Fatalf("qr not png: %v", err)
	}
	if !strings.HasPrefix(d["otpauth_uri"].(string), "otpauth://totp/") {
		t.Fatal("uri")
	}
	var enabled int
	_ = e.db.QueryRow(`SELECT totp_enabled FROM users WHERE username='tester'`).Scan(&enabled)
	if enabled != 0 {
		t.Fatal("setup must not enable 2FA")
	}
	// reopening the setup keeps the secret, so an already scanned app stays valid
	if _, again := e.do(t, "POST", "/api/account/2fa/setup", map[string]string{}, nil); again["data"].(map[string]any)["secret"] != secret {
		t.Fatal("pending secret replaced")
	}
	// wrong code does not enable
	if st, _ := e.do(t, "POST", "/api/account/2fa/verify", map[string]string{"code": "000000"}, nil); st != 422 {
		t.Fatalf("bad verify %d", st)
	}
	code, _ := auth.TOTPCode(secret, clk.t)
	// typed the way Google Authenticator and Bitwarden show it
	st, env = e.do(t, "POST", "/api/account/2fa/verify", map[string]string{"code": code[:3] + " " + code[3:]}, nil)
	if st != 200 {
		t.Fatalf("verify %d %v", st, env)
	}
	var codes []string
	for _, c := range env["data"].(map[string]any)["recovery_codes"].([]any) {
		codes = append(codes, c.(string))
	}
	if len(codes) != 10 {
		t.Fatal("codes", len(codes))
	}
	// the verified step is burned; move on so login codes are fresh
	clk.t = clk.t.Add(60 * time.Second)
	e.cookie, e.csrf = nil, ""
	return secret, codes, clk
}

func (e *testEnv) mfaLogin(t *testing.T) string {
	t.Helper()
	st, env := e.rawRequest(t, "POST", "/api/login", map[string]string{"username": "tester", "password": "secret123"}, false, nil)
	if st != 200 || e.lastCookie != nil {
		t.Fatalf("login st=%d cookie=%v", st, e.lastCookie)
	}
	d := env["data"].(map[string]any)
	if d["mfa_required"] != true || d["csrf_token"] != nil {
		t.Fatalf("expected mfa_required only: %v", d)
	}
	return d["mfa_token"].(string)
}

func (e *testEnv) sessionCount() int {
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n)
	return n
}

func TestTwoFactorFlowReplayAndNoSessionBeforeSecondFactor(t *testing.T) {
	e := newTestEnv(t, false, false)
	secret, _, clk := setup2FA(t, e)

	var enc string
	_ = e.db.QueryRow(`SELECT totp_secret_enc FROM users WHERE username='tester'`).Scan(&enc)
	if enc == "" || strings.Contains(enc, secret) {
		t.Fatal("secret must be stored encrypted")
	}

	before := e.sessionCount()
	tok := e.mfaLogin(t)
	if e.sessionCount() != before {
		t.Fatal("session created before second factor")
	}
	code, _ := auth.TOTPCode(secret, clk.t)
	// wrong challenge token
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": "nope", "code": code}, false, nil); st != 401 {
		t.Fatalf("bad token %d", st)
	}
	st, env := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": code}, false, nil)
	if st != 200 || e.lastCookie == nil || env["data"].(map[string]any)["csrf_token"] == nil {
		t.Fatalf("2fa login %d %v", st, env)
	}
	if strings.Contains(e.lastRaw, secret) {
		t.Fatal("secret leaked")
	}
	// challenge is single-use
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": code}, false, nil); st != 401 {
		t.Fatalf("challenge reuse %d", st)
	}
	// replayed TOTP code with a new challenge is rejected
	tok2 := e.mfaLogin(t)
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok2, "code": code}, false, nil); st != 401 {
		t.Fatalf("replay accepted %d", st)
	}
	// next step (+-1 window) is accepted: code for the following step
	clk.t = clk.t.Add(30 * time.Second)
	next, _ := auth.TOTPCode(secret, clk.t)
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok2, "code": next}, false, nil); st != 200 {
		t.Fatalf("next step %d", st)
	}
	e.cookie = e.lastCookie
	// secret never returned by session/users endpoints
	if _, _ = e.do(t, "GET", "/api/session", nil, nil); strings.Contains(e.lastRaw, secret) {
		t.Fatal("secret in session")
	}
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='account.2fa.enable'`).Scan(&n)
	if n != 1 {
		t.Fatalf("enable audit=%d", n)
	}
}

func TestMFAChallengeExpiryDisabledUserAndLockout(t *testing.T) {
	e := newTestEnv(t, false, false)
	secret, _, clk := setup2FA(t, e)
	code, _ := auth.TOTPCode(secret, clk.t)

	tok := e.mfaLogin(t)
	clk.t = clk.t.Add(6 * time.Minute)
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": code}, false, nil); st != 401 {
		t.Fatalf("expired challenge accepted %d", st)
	}

	tok = e.mfaLogin(t)
	_, _ = e.db.Exec(`UPDATE users SET disabled=1 WHERE username='tester'`)
	code, _ = auth.TOTPCode(secret, clk.t)
	before := e.sessionCount()
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": code}, false, nil); st != 401 || e.sessionCount() != before {
		t.Fatalf("disabled user got in %d", st)
	}
	_, _ = e.db.Exec(`UPDATE users SET disabled=0 WHERE username='tester'`)

	// failed second factors feed the lockout guard
	tok = e.mfaLogin(t)
	for i := 0; i < 3; i++ { // 2 earlier failures + 3 = 5
		if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": "111111"}, false, nil); st != 401 {
			t.Fatalf("attempt %d status %d", i, st)
		}
	}
	good, _ := auth.TOTPCode(secret, clk.t)
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": good}, false, nil); st != 429 {
		t.Fatalf("expected lockout, got %d", st)
	}
}

func TestRecoveryCodeSingleUseDisableAndRegenerate(t *testing.T) {
	e := newTestEnv(t, false, false)
	secret, codes, _ := setup2FA(t, e)

	tok := e.mfaLogin(t)
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": codes[0]}, false, nil); st != 200 {
		t.Fatalf("recovery login %d", st)
	}
	e.cookie = e.lastCookie
	_, env := e.do(t, "GET", "/api/session", nil, nil)
	e.csrf = env["data"].(map[string]any)["csrf_token"].(string)
	var stored string
	_ = e.db.QueryRow(`SELECT group_concat(code_hash) FROM recovery_codes`).Scan(&stored)
	if strings.Contains(stored, codes[1]) {
		t.Fatal("recovery codes stored in plaintext")
	}
	tok = e.mfaLogin(t)
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": codes[0]}, false, nil); st != 401 {
		t.Fatalf("recovery code reuse %d", st)
	}

	// regenerate requires the current password and invalidates old codes
	if st, _ := e.do(t, "POST", "/api/account/2fa/recovery-codes", map[string]string{"password": "wrong"}, nil); st != 422 {
		t.Fatalf("regen wrong pw %d", st)
	}
	st, env := e.do(t, "POST", "/api/account/2fa/recovery-codes", map[string]string{"password": "secret123"}, nil)
	if st != 200 {
		t.Fatalf("regen %d", st)
	}
	newCodes := env["data"].(map[string]any)["recovery_codes"].([]any)
	if len(newCodes) != 10 || newCodes[1].(string) == codes[1] {
		t.Fatal("not regenerated")
	}
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": codes[1]}, false, nil); st != 401 {
		t.Fatalf("old code accepted %d", st)
	}

	// CSRF enforced
	if st, _ := e.do(t, "POST", "/api/account/2fa/disable", map[string]string{"password": "secret123"}, map[string]string{"X-CSRF-Token": "bad"}); st != 403 {
		t.Fatalf("csrf %d", st)
	}
	// disable requires password
	if st, _ := e.do(t, "POST", "/api/account/2fa/disable", map[string]string{"password": "wrong"}, nil); st != 422 {
		t.Fatalf("disable wrong pw %d", st)
	}
	if st, _ := e.do(t, "POST", "/api/account/2fa/disable", map[string]string{"password": "secret123"}, nil); st != 200 {
		t.Fatalf("disable %d", st)
	}
	var enabled, nrec int
	var enc string
	_ = e.db.QueryRow(`SELECT totp_enabled, totp_secret_enc FROM users WHERE username='tester'`).Scan(&enabled, &enc)
	_ = e.db.QueryRow(`SELECT count(*) FROM recovery_codes`).Scan(&nrec)
	if enabled != 0 || enc != "" || nrec != 0 {
		t.Fatal("disable did not clear state")
	}
	for _, a := range []string{"account.2fa.disable", "account.2fa.recovery-codes"} {
		var n int
		_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action=?`, a).Scan(&n)
		if n != 1 {
			t.Fatalf("audit %s=%d", a, n)
		}
	}
	_ = secret
	// password login works again without a second factor
	e.cookie, e.csrf = nil, ""
	e.mustLogin(t, "tester", "secret123")
}

func TestAccountSessionsEndpoints(t *testing.T) {
	e := newTestEnv(t, false, false)
	e.mustLogin(t, "tester", "secret123")
	st, env := e.do(t, "GET", "/api/account/sessions", nil, nil)
	rows, _ := env["data"].([]any)
	if st != 200 || len(rows) != 1 {
		t.Fatalf("list %d %v", st, env)
	}
	// end a second session via the account route and verify it is audited
	e2 := *e
	e2.cookie, e2.csrf = nil, ""
	e2.mustLogin(t, "tester", "secret123")
	other := rows[0].(map[string]any)["id"]
	if st, _ := e2.do(t, "DELETE", "/api/account/sessions/"+strconv.FormatInt(int64(other.(float64)), 10), nil, nil); st != 200 {
		t.Fatalf("delete %d", st)
	}
	var n int
	_ = e.db.QueryRow(`SELECT count(*) FROM audit WHERE action='account.session.delete'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit %d", n)
	}
}

func TestLogin2FAAcceptsSpacedCodeAndOldSetupExpires(t *testing.T) {
	e := newTestEnv(t, false, false)
	secret, _, clk := setup2FA(t, e)
	tok := e.mfaLogin(t)
	code, _ := auth.TOTPCode(secret, clk.t)
	if st, _ := e.rawRequest(t, "POST", "/api/login/2fa", map[string]string{"mfa_token": tok, "code": code[:3] + " " + code[3:]}, false, nil); st != 200 {
		t.Fatalf("spaced login code %d %s", st, e.lastRaw)
	}

	e = newTestEnv(t, false, false)
	clk = &fakeClock{t: time.Now().UTC()}
	e.srv.now = clk.now
	e.mustLogin(t, "tester", "secret123")
	get := func() any {
		_, env := e.do(t, "POST", "/api/account/2fa/setup", map[string]string{}, nil)
		return env["data"].(map[string]any)["secret"]
	}
	first := get()
	clk.t = clk.t.Add(pendingTOTPReuse + time.Minute)
	if get() == first {
		t.Fatal("abandoned setup must get a new secret")
	}
}
