package auth

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
)

func Hash(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum)), nil
}

func Verify(hash, password string) (bool, error) {
	if strings.HasPrefix(hash, "$argon2id$") {
		return verifyArgon2(hash, password)
	}
	if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil, nil
	}
	if strings.HasPrefix(hash, "$apr1$") {
		return verifyAPR1(hash, password), nil
	}
	return false, nil
}

func verifyArgon2(hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, nil
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, nil
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, nil
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, nil
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

func NeedsRehash(hash string) bool {
	prefix := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$", argonMemory, argonTime, argonThreads)
	return !strings.HasPrefix(hash, prefix)
}

// verifyAPR1 implements Apache's md5crypt ($apr1$).
func verifyAPR1(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[1] != "apr1" {
		return false
	}
	salt := parts[2]
	got := apr1(password, salt)
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
}

func apr1(password, salt string) string {
	const magic = "$apr1$"
	// Limit salt to 8 chars like Apache.
	if len(salt) > 8 {
		salt = salt[:8]
	}
	h := md5.New()
	h.Write([]byte(password))
	h.Write([]byte(magic))
	h.Write([]byte(salt))

	// Alternate digest (password + salt + password) mixed into the final hash.
	altHash := md5.New()
	altHash.Write([]byte(password))
	altHash.Write([]byte(salt))
	altHash.Write([]byte(password))
	alt2 := altHash.Sum(nil)

	for i := len(password); i > 0; i -= 16 {
		n := i
		if n > 16 {
			n = 16
		}
		h.Write(alt2[:n])
	}
	for i := len(password); i > 0; i >>= 1 {
		if i&1 != 0 {
			h.Write([]byte{0})
		} else {
			h.Write([]byte(password[:1]))
		}
	}
	final := h.Sum(nil)

	for i := 0; i < 1000; i++ {
		h.Reset()
		if i&1 != 0 {
			h.Write([]byte(password))
		} else {
			h.Write(final)
		}
		if i%3 != 0 {
			h.Write([]byte(salt))
		}
		if i%7 != 0 {
			h.Write([]byte(password))
		}
		if i&1 != 0 {
			h.Write(final)
		} else {
			h.Write([]byte(password))
		}
		final = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString(magic)
	out.WriteString(salt)
	out.WriteByte('$')
	order := [][2]int{{0, 6}, {12, 1}, {6, 12}, {18, 1}, {24, 1}, {0, 1}}
	_ = order
	// Apache's to64 encoding of the final 16 bytes.
	b64 := func(b []byte, n int) string {
		const chars = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		var s strings.Builder
		for i := 0; i < n; i++ {
			c := uint(b[0])
			b = b[1:]
			s.WriteByte(chars[c&0x3f])
			if len(b) == 0 {
				b = []byte{0, 0}
			}
			_ = c
		}
		return s.String()
	}
	_ = b64
	// Standard Apache ordering: (0,6,12),(1,7,13),(2,8,14),(3,9,15),(4,10,5),(11,...)
	// Using the canonical md5crypt byte permutation.
	enc := func(a, b, c byte, n int) string {
		const chars = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		v := uint(a)<<16 | uint(b)<<8 | uint(c)
		var s strings.Builder
		for i := 0; i < n; i++ {
			s.WriteByte(chars[v&0x3f])
			v >>= 6
		}
		return s.String()
	}
	out.WriteString(enc(final[0], final[6], final[12], 4))
	out.WriteString(enc(final[1], final[7], final[13], 4))
	out.WriteString(enc(final[2], final[8], final[14], 4))
	out.WriteString(enc(final[3], final[9], final[15], 4))
	out.WriteString(enc(final[4], final[10], final[5], 4))
	out.WriteString(enc(0, 0, final[11], 2))
	return out.String()
}

func ParsePWVersion(v string) (int, error) {
	return strconv.Atoi(v)
}

var ErrInvalidCredentials = errors.New("invalid credentials")
