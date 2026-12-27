package maintenance

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/configstate"
	"yasuradns/internal/db"
	"yasuradns/internal/render"
)

type fixture struct {
	d   Deps
	sim *apply.SimulatedEnv
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	sqlDB, err := db.OpenAndMigrate(context.Background(), filepath.Join(root, "var/lib/yasuradns/yasuradns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	sim := &apply.SimulatedEnv{}
	ap := apply.New(sim, apply.Options{StagingDir: filepath.Join(root, "var/lib/yasuradns/staging"), AllowTakeover: true})
	f := &fixture{d: Deps{DB: sqlDB, Applier: ap, Paths: render.Paths{Root: root}}, sim: sim}

	// Customised state: DNS config that reset must wipe, plus data it must keep.
	st := configstate.Defaults()
	st.Settings["dnssec"] = "no"
	st.Settings["web_port"] = "40500"
	st.Settings["ssh_port"] = "2222"
	st.Settings["fail2ban_ssh_enabled"] = "yes"
	st.Settings["fail2ban_ssh_maxretry"] = "9"
	st.Settings["panel_custom_conf"] = "# custom"
	st.Whitelist = []configstate.WhitelistEntry{{Domain: "ok.example"}}
	st.Hosts = []configstate.HostEntry{{IP: "10.0.0.5", Family: "v4", Names: []string{"nas.local"}}}
	st.Clients = []configstate.Client{{CIDR: "192.0.2.0/24", Family: "v4"}}
	st.Fail2banWhitelist = []configstate.Fail2banWhitelist{{CIDR: "198.51.100.7"}}
	if err := configstate.Restore(context.Background(), sqlDB, st); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := sqlDB.Exec(`INSERT INTO users(username,password_hash,role,pw_version,totp_enabled,totp_secret_enc,created_at,updated_at) VALUES('root','HASH-123','superuser',7,1,'ENC-SECRET',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.Exec(`INSERT INTO sessions(user_id,token_hash,created_at,last_seen_at,expires_at) VALUES(1,'tok',?,?,?)`, now, now, now); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) userRow(t *testing.T) string {
	var h, secret, role string
	var pw, totp, sess int
	if err := f.d.DB.QueryRow(`SELECT password_hash,totp_secret_enc,role,pw_version,totp_enabled,(SELECT count(*) FROM sessions) FROM users WHERE username='root'`).Scan(&h, &secret, &role, &pw, &totp, &sess); err != nil {
		t.Fatal(err)
	}
	return strings.Join([]string{h, secret, role, string(rune('0' + pw)), string(rune('0' + totp)), string(rune('0' + sess))}, "|")
}

func noop(string, ...any) {}

func TestResetAppliesDefaultsAndPreserves(t *testing.T) {
	f := newFixture(t)
	before := f.userRow(t)
	res, err := Reset(context.Background(), f.d, 1, "192.0.2.10", noop)
	if err != nil {
		t.Fatal(err)
	}
	if after := f.userRow(t); after != before || after != "HASH-123|ENC-SECRET|superuser|7|1|1" {
		t.Fatalf("users/sessions changed: %q -> %q", before, after)
	}
	st, _ := configstate.Load(context.Background(), f.d.DB)
	for k, want := range map[string]string{"web_port": "40500", "ssh_port": "2222", "fail2ban_ssh_enabled": "yes", "fail2ban_ssh_maxretry": "9", "dnssec": "yes", "panel_custom_conf": ""} {
		if st.Settings[k] != want {
			t.Errorf("%s=%q want %q", k, st.Settings[k], want)
		}
	}
	if len(st.Whitelist) != 0 || len(st.Hosts) != 0 {
		t.Errorf("DNS config not reset: %+v %+v", st.Whitelist, st.Hosts)
	}
	if len(st.Clients) != 1 || st.Clients[0].CIDR != "192.0.2.0/24" || len(st.Fail2banWhitelist) != 1 {
		t.Errorf("clients/f2b whitelist not preserved: %+v %+v", st.Clients, st.Fail2banWhitelist)
	}
	var h string
	_ = f.d.DB.QueryRow(`SELECT password_hash FROM users`).Scan(&h)
	if h == "admin" || h == "trust-ng" || h != "HASH-123" {
		t.Fatalf("admin password changed: %q", h)
	}
	// Snapshot exists, was created before the applied revision, and holds the old state.
	snap, err := configstate.GetRevision(context.Background(), f.d.DB, res.SnapshotID)
	if err != nil || res.SnapshotID >= res.RevisionID {
		t.Fatalf("snapshot %d revision %d err=%v", res.SnapshotID, res.RevisionID, err)
	}
	old, _ := configstate.StateFromRevision(snap)
	if old.Settings["dnssec"] != "no" || len(old.Hosts) != 1 || snap.Status == "applied" {
		t.Fatalf("snapshot content wrong: %+v status=%s", old.Settings, snap.Status)
	}
	if rev, _ := configstate.LatestApplied(context.Background(), f.d.DB); rev.ID != res.RevisionID {
		t.Fatalf("applied revision not recorded")
	}
	if res.Health == "" || res.Health == "failed" {
		t.Fatalf("health=%q", res.Health)
	}
}

func TestResetFailureKeepsPriorState(t *testing.T) {
	f := newFixture(t)
	before := f.userRow(t)
	prior, _ := configstate.Load(context.Background(), f.d.DB)
	f.sim.FailRun = func(name string, args ...string) error {
		if strings.HasSuffix(name, "unbound-checkconf") {
			return errors.New("config rejected")
		}
		return nil
	}
	_, err := Reset(context.Background(), f.d, 1, "192.0.2.10", noop)
	if err == nil {
		t.Fatal("expected failure")
	}
	now, _ := configstate.Load(context.Background(), f.d.DB)
	if now.Settings["dnssec"] != "no" || now.Settings["panel_custom_conf"] != "# custom" || len(now.Hosts) != 1 || len(now.Whitelist) != len(prior.Whitelist) {
		t.Fatalf("prior draft not restored: %+v", now)
	}
	if f.userRow(t) != before {
		t.Fatal("users changed on failed reset")
	}
	if _, err := configstate.LatestApplied(context.Background(), f.d.DB); err == nil {
		t.Fatal("failed reset must not record an applied revision")
	}
}

func TestResetKeepsAppliedTProxyNotDraft(t *testing.T) {
	f := newFixture(t)
	if _, err := f.d.DB.Exec(`UPDATE settings SET v='yes' WHERE k='tproxy_enabled'`); err != nil {
		t.Fatal(err)
	}
	if _, err := Reset(context.Background(), f.d, 1, "192.0.2.10", noop); err != nil {
		t.Fatal(err)
	}
	st, _ := configstate.Load(context.Background(), f.d.DB)
	if st.Settings["tproxy_enabled"] != configstate.Defaults().Settings["tproxy_enabled"] {
		t.Fatalf("unapplied draft tproxy toggle survived reset: %q", st.Settings["tproxy_enabled"])
	}
}
