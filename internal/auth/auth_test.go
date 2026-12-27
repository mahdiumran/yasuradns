package auth

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"yasuradns/internal/db"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	p := filepath.Join(t.TempDir(), "t.db")
	d, err := db.OpenAndMigrate(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func seedUser(t *testing.T, d *sql.DB) int64 {
	t.Helper()
	h, _ := Hash("pw")
	res, err := d.Exec(`INSERT INTO users(username,password_hash,role,created_at,updated_at) VALUES('u',?,'superuser',?,?)`, h, time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestCreateLookupSession(t *testing.T) {
	d := testDB(t)
	s := &Store{DB: d}
	uid := seedUser(t, d)
	sess, err := s.Create(context.Background(), uid, "1.1.1.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Lookup(context.Background(), sess.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.UserID != uid || got.Username != "u" || got.Role != "superuser" {
		t.Fatalf("%+v", got)
	}
}

func TestLookupExpiredSessionFails(t *testing.T) {
	d := testDB(t)
	now := time.Now()
	s := &Store{DB: d, Now: func() time.Time { return now }, TTL: time.Minute}
	uid := seedUser(t, d)
	sess, _ := s.Create(context.Background(), uid, "ip", "ua")
	now = now.Add(2 * time.Minute)
	if _, err := s.Lookup(context.Background(), sess.Token); err == nil {
		t.Fatal("expired session accepted")
	}
}

func TestRevokeSessionAndUser(t *testing.T) {
	d := testDB(t)
	s := &Store{DB: d}
	uid := seedUser(t, d)
	a, _ := s.Create(context.Background(), uid, "ip", "ua")
	b, _ := s.Create(context.Background(), uid, "ip", "ua")
	if err := s.Revoke(context.Background(), a.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup(context.Background(), a.Token); err == nil {
		t.Fatal("revoked session accepted")
	}
	if err := s.RevokeUser(context.Background(), uid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup(context.Background(), b.Token); err == nil {
		t.Fatal("user sessions not revoked")
	}
}

func TestCSRFRoundTripAndMismatch(t *testing.T) {
	secret := []byte("secret")
	tok := CSRFToken("session", secret)
	if !ValidCSRF("session", tok, secret) {
		t.Fatal("valid csrf rejected")
	}
	if ValidCSRF("other", tok, secret) || ValidCSRF("session", tok+"x", secret) {
		t.Fatal("invalid csrf accepted")
	}
}

func TestGuardLocksAfterFiveFailures(t *testing.T) {
	d := testDB(t)
	now := time.Now()
	g := &Guard{DB: d, Now: func() time.Time { return now }}
	for i := 0; i < 4; i++ {
		if err := g.RecordUsername(context.Background(), "9.9.9.9", "u", false); err != nil {
			t.Fatal(err)
		}
	}
	if locked, _ := g.Locked(context.Background(), "9.9.9.9"); locked {
		t.Fatal("locked too early")
	}
	_ = g.RecordUserName(context.Background(), "9.9.9.9", false)
	if locked, _ := g.Locked(context.Background(), "9.9.9.9"); !locked {
		t.Fatal("not locked after 5 failures")
	}
	rows, err := g.ListLocked(context.Background(), now)
	if err != nil || len(rows) != 1 || rows[0].IP != "9.9.9.9" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	if err := g.Unlock(context.Background(), "9.9.9.9"); err != nil {
		t.Fatal(err)
	}
	if locked, _ := g.Locked(context.Background(), "9.9.9.9"); locked {
		t.Fatal("still locked after unlock")
	}
}

func TestGuardResetsWindow(t *testing.T) {
	d := testDB(t)
	now := time.Now()
	g := &Guard{DB: d, Now: func() time.Time { return now }}
	for i := 0; i < 5; i++ {
		_ = g.Record(context.Background(), "2.2.2.2", false)
	}
	now = now.Add(16 * time.Minute)
	if locked, _ := g.Locked(context.Background(), "2.2.2.2"); locked {
		t.Fatal("lock persisted past window")
	}
	_ = g.Record(context.Background(), "2.2.2.2", true)
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

// helper used by test above (typo-free alias)
func (g *Guard) RecordUserName(ctx context.Context, ip string, ok bool) error {
	return g.Record(ctx, ip, ok)
}
