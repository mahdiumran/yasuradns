package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

type Session struct {
	ID        int64
	UserID    int64
	Username  string
	Role      string
	Token     string
	ExpiresAt time.Time
}

type Store struct {
	DB  *sql.DB
	Now func() time.Time
	TTL time.Duration
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) ttl() time.Duration {
	if s.TTL > 0 {
		return s.TTL
	}
	return 12 * time.Hour
}

func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) Create(ctx context.Context, userID int64, ip, ua string) (Session, error) {
	token, err := RandomToken(32)
	if err != nil {
		return Session{}, err
	}
	now := s.now().UTC()
	exp := now.Add(s.ttl())
	res, err := s.DB.ExecContext(ctx, `INSERT INTO sessions(user_id, token_hash, created_at, last_seen_at, expires_at, ip, user_agent) VALUES(?,?,?,?,?,?,?)`,
		userID, HashToken(token), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano), ip, ua)
	if err != nil {
		return Session{}, err
	}
	id, _ := res.LastInsertId()
	var username, role string
	_ = s.DB.QueryRowContext(ctx, `SELECT username, role FROM users WHERE id=?`, userID).Scan(&username, &role)
	return Session{ID: id, UserID: userID, Username: username, Role: role, Token: token, ExpiresAt: exp}, nil
}

func (s *Store) Lookup(ctx context.Context, token string) (Session, error) {
	var sess Session
	var expStr, lastStr string
	err := s.DB.QueryRowContext(ctx, `SELECT s.id, s.user_id, u.username, u.role, s.expires_at, s.last_seen_at
		FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND u.disabled=0`, HashToken(token)).
		Scan(&sess.ID, &sess.UserID, &sess.Username, &sess.Role, &expStr, &lastStr)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, sql.ErrNoRows
	}
	if err != nil {
		return Session{}, err
	}
	exp, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil {
		return Session{}, err
	}
	now := s.now().UTC()
	if !now.Before(exp) {
		_, _ = s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, sess.ID)
		return Session{}, sql.ErrNoRows
	}
	sess.Token = token
	sess.ExpiresAt = exp
	// Sliding expiry: extend when less than half TTL remains.
	if exp.Sub(now) < s.ttl()/2 {
		newExp := now.Add(s.ttl())
		_, _ = s.DB.ExecContext(ctx, `UPDATE sessions SET last_seen_at=?, expires_at=? WHERE id=?`, now.Format(time.RFC3339Nano), newExp.Format(time.RFC3339Nano), sess.ID)
		sess.ExpiresAt = newExp
	} else {
		_, _ = s.DB.ExecContext(ctx, `UPDATE sessions SET last_seen_at=? WHERE id=?`, now.Format(time.RFC3339Nano), sess.ID)
	}
	return sess, nil
}

func (s *Store) Revoke(ctx context.Context, token string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, HashToken(token))
	return err
}

func (s *Store) RevokeUser(ctx context.Context, userID int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

func (s *Store) RevokeOther(ctx context.Context, userID int64, keepID int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id<>?`, userID, keepID)
	return err
}
