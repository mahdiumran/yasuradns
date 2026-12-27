package auth

import (
	"bytes"
	"image/png"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"

func TestTOTPRFC6238Vectors(t *testing.T) {
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, err := TOTPCode(rfcSecret, time.Unix(ts, 0))
		if err != nil || got != want {
			t.Fatalf("t=%d got %q err %v want %q", ts, got, err, want)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	now := time.Unix(1234567890, 0)
	cur := now.Unix() / 30
	for _, d := range []int64{-1, 0, 1} {
		c, _ := totpCode(rfcSecret, cur+d)
		if step, ok := VerifyTOTP(rfcSecret, c, now, 0); !ok || step != cur+d {
			t.Fatalf("delta %d not accepted", d)
		}
	}
	for _, d := range []int64{-2, 2} {
		c, _ := totpCode(rfcSecret, cur+d)
		if _, ok := VerifyTOTP(rfcSecret, c, now, 0); ok {
			t.Fatalf("delta %d accepted", d)
		}
	}
	c, _ := totpCode(rfcSecret, cur)
	if _, ok := VerifyTOTP(rfcSecret, c, now, cur); ok {
		t.Fatal("replay of used step accepted")
	}
}

func TestGenerateSecretQRLocalPNG(t *testing.T) {
	secret, uri, qr, err := GenerateSecret("YasuraDNS", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("uri %s", uri)
	}
	if _, err := png.Decode(bytes.NewReader(qr)); err != nil {
		t.Fatal(err)
	}
}

func TestSealOpenAndKeyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "secret.key")
	k, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := LoadOrCreateKey(p)
	if !bytes.Equal(k, k2) {
		t.Fatal("key not stable")
	}
	enc, _ := Seal(k, "SECRET")
	if strings.Contains(enc, "SECRET") {
		t.Fatal("plaintext leaked")
	}
	if got, err := Open(k, enc); err != nil || got != "SECRET" {
		t.Fatal(got, err)
	}
	bad := make([]byte, 32)
	if _, err := Open(bad, enc); err == nil {
		t.Fatal("opened with wrong key")
	}
}

func TestRecoveryCodes(t *testing.T) {
	plain, hashes := GenerateRecoveryCodes(10)
	if len(plain) != 10 || plain[0] == hashes[0] {
		t.Fatal("bad codes")
	}
	if !VerifyRecoveryCode(hashes[0], strings.ToUpper(plain[0]), nil) {
		t.Fatal("valid code rejected")
	}
	now := time.Now()
	if VerifyRecoveryCode(hashes[0], plain[0], &now) || VerifyRecoveryCode(hashes[0], plain[1], nil) {
		t.Fatal("used/wrong code accepted")
	}
}
