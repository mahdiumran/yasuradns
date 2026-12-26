package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

func CSRFToken(sessionToken string, secret []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("csrf:"))
	m.Write([]byte(sessionToken))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func ValidCSRF(sessionToken, got string, secret []byte) bool {
	want := CSRFToken(sessionToken, secret)
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}
