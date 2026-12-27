package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/blocklist"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

func wantCode(t *testing.T, what, code string, err error) {
	t.Helper()
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != code {
		t.Fatalf("%s: want %s, got %v", what, code, err)
	}
}

// The web process may only ask for typed operations; it must not reach root
// through the raw snippet, the engine updater or planted symlinks.
func TestWebUserCannotEscalateThroughHelper(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	paths := render.Paths{Root: root}
	env := &apply.SimulatedEnv{}
	c, stop := testServer(t, Deps{Env: env, Paths: paths, Updater: &engine.Updater{Runner: env},
		Applier: apply.New(env, apply.Options{StagingDir: filepath.Join(root, "staging"), AllowTakeover: true})})
	defer stop()

	st := helperTestState("9.9.9.9")
	st.Settings["panel_custom_conf"] = "username: \"\"\n"
	req := apply.Request{Revision: 1, State: st, PreviousState: helperTestState(), RestartConfirmed: true}
	_, err := c.Apply(ctx, req, nil)
	wantCode(t, "snippet", "custom_conf_unapproved", err)
	if err := ApproveSnippet(paths, st.Settings["panel_custom_conf"]); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Apply(ctx, req, nil); err != nil {
		t.Fatal("approved snippet refused", err)
	}

	cand := filepath.Join(root, "cand")
	if err := os.MkdirAll(cand, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cand, 0o777); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "engine", "invalid_candidate", c.Call(ctx, OpEngineUpdate, engine.UpdateRequest{CandidateDir: cand}, nil))
	if len(env.Commands) > 0 && strings.HasPrefix(env.Commands[len(env.Commands)-1][0], cand) {
		t.Fatal("untrusted candidate was executed")
	}

	secret := filepath.Join(root, "shadow")
	state, db := filepath.Join(root, "var/lib/yasuradns"), filepath.Join(root, "etc/unbound/db")
	for _, d := range []string{state, db} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(secret, []byte("root:hash"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{filepath.Join(state, "link"): root, filepath.Join(db, "blacklist.db"): secret, filepath.Join(db, "blacklist.db.prev"): secret} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	wantCode(t, "staging symlink", "bad_request", c.Call(ctx, OpBlocklistUpd, BlocklistUpdateInput{StagingDir: filepath.Join(state, "link/x")}, nil))
	wantCode(t, "validate", "bad_request", c.Call(ctx, OpCDBValidate, CDBValidateInput{Path: secret}, nil))
	wantCode(t, "rollback", "bad_request", c.Call(ctx, OpCDBRollback, CDBRollbackInput{}, nil))
	if _, err := blocklist.RestorePrev(filepath.Join(db, "out"), filepath.Join(db, "blacklist.db.prev")); err == nil {
		t.Fatal("copied through a symlink")
	}
	wantCode(t, "unban", "bad_request", c.Call(ctx, OpFail2banUnban, Fail2banUnbanInput{IP: "fe80::1%$(id)"}, nil))
}
