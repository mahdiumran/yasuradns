package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"time"
)

func normalizeRecovery(c string) string {
	return strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(c)))
}

func hashRecovery(c string) string {
	sum := sha256.Sum256([]byte(normalizeRecovery(c)))
	return hex.EncodeToString(sum[:])
}

// GenerateRecoveryCodes returns n random 10-char codes (xxxxx-xxxxx) and their SHA-256 hashes.
// Codes carry 50 bits of entropy, so an unsalted fast hash is adequate.
func GenerateRecoveryCodes(n int) (plain []string, hashes []string) {
	for i := 0; i < n; i++ {
		b := make([]byte, 7)
		_, _ = rand.Read(b)
		s := strings.ToLower(b32.EncodeToString(b))[:10]
		c := s[:5] + "-" + s[5:]
		plain = append(plain, c)
		hashes = append(hashes, hashRecovery(c))
	}
	return
}

// VerifyRecoveryCode reports whether code matches hash and has not been used.
func VerifyRecoveryCode(hash, code string, usedAt *time.Time) bool {
	return usedAt == nil && subtle.ConstantTimeCompare([]byte(hash), []byte(hashRecovery(code))) == 1
}
