package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const totpPeriod = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret creates a fresh base32 TOTP secret, its otpauth URI and a locally rendered QR PNG.
func GenerateSecret(issuer, account string) (secret, otpauthURI string, qrPNG []byte, err error) {
	raw := make([]byte, 20)
	if _, err = rand.Read(raw); err != nil {
		return
	}
	secret = b32.EncodeToString(raw)
	otpauthURI, qrPNG, err = RenderSecret(issuer, account, secret)
	return
}

// RenderSecret builds the otpauth URI and QR PNG for an existing secret.
func RenderSecret(issuer, account, secret string) (otpauthURI string, qrPNG []byte, err error) {
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	otpauthURI = "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
	qrPNG, err = qrcode.Encode(otpauthURI, qrcode.Medium, 256)
	return
}

// totpCode computes the RFC 6238 (HMAC-SHA1, 6 digits) code for a time-step.
func totpCode(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000), nil
}

// VerifyTOTP accepts a code within +-1 step of now, but only for a step strictly greater than
// lastStep (replay protection). It returns the matched step; the caller must persist it atomically.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.Join(strings.Fields(code), "") // authenticator apps display "123 456"
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for _, st := range []int64{cur - 1, cur, cur + 1} {
		if st <= lastStep {
			continue
		}
		want, err := totpCode(secret, st)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return st, true
		}
	}
	return 0, false
}

// LoadOrCreateKey reads the 32-byte AES key used to encrypt TOTP secrets at rest, creating it (0600) if missing.
func LoadOrCreateKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("secret key %s must be 32 bytes", path)
		}
		return b, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, k, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Seal encrypts plaintext with AES-256-GCM; output is base64(nonce||ciphertext).
func Seal(key []byte, plain string) (string, error) {
	g, err := gcm(key)
	if err != nil {
		return "", err
	}
	n := make([]byte, g.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(g.Seal(n, n, []byte(plain), nil)), nil
}

func Open(key []byte, enc string) (string, error) {
	g, err := gcm(key)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(raw) < g.NonceSize() {
		return "", errors.New("invalid ciphertext")
	}
	p, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
	return string(p), err
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// TOTPCode returns the current code for secret at t (used by tests and tooling).
func TOTPCode(secret string, t time.Time) (string, error) {
	return totpCode(secret, t.Unix()/totpPeriod)
}
