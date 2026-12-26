package auth

import (
	"encoding/json"
	"testing"
)

func TestHashVerifyRoundTrip(t *testing.T) {
	h, err := Hash("test123")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := Verify(h, "test123")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	ok, _ = Verify(h, "wrong")
	if ok {
		t.Fatal("wrong password accepted")
	}
}

func TestHashIsSalted(t *testing.T) {
	a, _ := Hash("test123")
	b, _ := Hash("test123")
	if a == b {
		t.Fatal("hashes identical")
	}
	for _, h := range []string{a, b} {
		if ok, _ := Verify(h, "test123"); !ok {
			t.Fatal("verify failed")
		}
	}
}

func TestVerifyBcryptLegacy(t *testing.T) {
	ok, err := Verify("$2y$10$jh/wiePbOJqKmRkjgmHmTusZCcX2PjaFlzmky6hJQlMt3S84VVwsO", "test123")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestVerifyAPR1Legacy(t *testing.T) {
	if ok, _ := Verify("$apr1$testsalt$oT0WiKlKsNskB.axCAhIP0", "test123"); !ok {
		t.Fatal("apr1 verify failed")
	}
	if ok, _ := Verify("$apr1$testsalt$oT0WiKlKsNskB.axCAhIP0", "wrong"); ok {
		t.Fatal("wrong accepted")
	}
}

func TestNeedsRehash(t *testing.T) {
	h, _ := Hash("x")
	if NeedsRehash(h) {
		t.Fatal("current argon2 flagged")
	}
	if !NeedsRehash("$2y$10$jh/wiePbOJqKmRkjgmHmTusZCcX2PjaFlzmky6hJQlMt3S84VVwsO") {
		t.Fatal("bcrypt not flagged")
	}
	if !NeedsRehash("$apr1$testsalt$oT0WiKlKsNskB.axCAhIP0") {
		t.Fatal("apr1 not flagged")
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	for _, h := range []string{"", "nope", "$argon2id$broken"} {
		if ok, err := Verify(h, "x"); ok || err != nil {
			t.Fatalf("hash=%q ok=%v err=%v", h, ok, err)
		}
	}
}

var _ = json.Marshal
