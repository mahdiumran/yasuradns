package cdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeCDB(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := NewWriter(&buf)
	for k, v := range entries {
		if err := w.Add([]byte(k), []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestWriterReaderRoundTrip(t *testing.T) {
	entries := map[string]string{
		"example.com": "1", "a.example.com": "", "b.example.com": "blacklist",
		"xn--bcher-kva.example": "punycode", "example.net": "last",
	}
	raw := writeCDB(t, entries)
	if len(raw) < headerSize {
		t.Fatalf("too short: %d", len(raw))
	}
	p := filepath.Join(t.TempDir(), "test.cdb")
	if err := os.WriteFile(p, raw, 0644); err != nil {
		t.Fatal(err)
	}
	r, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Count() != len(entries) {
		t.Fatalf("count=%d want %d", r.Count(), len(entries))
	}
	for k, v := range entries {
		got, ok, err := r.Get([]byte(k))
		if err != nil || !ok || string(got) != v {
			t.Fatalf("get %q = %q ok=%v err=%v", k, got, ok, err)
		}
	}
	if _, ok, err := r.Get([]byte("missing.example")); err != nil || ok {
		t.Fatalf("missing: ok=%v err=%v", ok, err)
	}
}

func TestDuplicateKeyLastWins(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	_ = w.Add([]byte("example.com"), []byte("one"))
	_ = w.Add([]byte("example.com"), []byte("two"))
	_ = w.Close()
	p := filepath.Join(t.TempDir(), "d.cdb")
	_ = os.WriteFile(p, buf.Bytes(), 0644)
	r, _ := Open(p)
	val, ok, err := r.Get([]byte("example.com"))
	if err != nil || !ok || string(val) != "two" || r.Count() != 1 {
		t.Fatalf("val=%q ok=%v err=%v count=%d", val, ok, err, r.Count())
	}
}

func TestCorruptAndTruncatedFiles(t *testing.T) {
	raw := writeCDB(t, map[string]string{"example.com": "x"})
	dir := t.TempDir()
	short := filepath.Join(dir, "short.cdb")
	_ = os.WriteFile(short, raw[:100], 0644)
	if _, err := Open(short); err == nil {
		t.Fatal("expected short file error")
	}
	trunc := filepath.Join(dir, "trunc.cdb")
	_ = os.WriteFile(trunc, raw[:len(raw)-4], 0644)
	if _, err := Open(trunc); err == nil {
		t.Fatal("expected truncated file error")
	}
	bad := append([]byte(nil), raw...)
	// corrupt a hash in the first non-empty table
	for tIdx := 0; tIdx < tableCount; tIdx++ {
		off := tIdx * 8
		pos := binary.LittleEndian.Uint32(bad[off : off+4])
		slots := binary.LittleEndian.Uint32(bad[off+4 : off+8])
		if slots > 0 && pos > 0 {
			ent := int(pos) + 4 + 4
			_ = ent
			bad[int(pos)+4] ^= 0xff
			break
		}
	}
	badp := filepath.Join(dir, "bad.cdb")
	_ = os.WriteFile(badp, bad, 0644)
	if _, err := Open(badp); err == nil {
		t.Fatal("expected corruption error")
	}
}

func TestEmptyCDBIsValid(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "empty.cdb")
	_ = os.WriteFile(p, buf.Bytes(), 0644)
	r, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if r.Count() != 0 {
		t.Fatalf("count=%d", r.Count())
	}
	if _, ok, err := r.Get([]byte("x")); err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestWireKeyAndParentWalk(t *testing.T) {
	key, err := WireKey("WWW.Example.COM.")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	if !bytes.Equal(key, want) {
		t.Fatalf("wire=%v want=%v", key, want)
	}
	dom, err := DomainFromWire(key)
	if err != nil || dom != "www.example.com" {
		t.Fatalf("dom=%q err=%v", dom, err)
	}
	raw := writeCDB(t, map[string]string{string(mustWire(t, "example.com")): "x"})
	p := filepath.Join(t.TempDir(), "w.cdb")
	_ = os.WriteFile(p, raw, 0644)
	r, _ := Open(p)
	match, _, ok, err := r.LookupDomain("sub.example.com")
	if err != nil || !ok || match != "example.com" {
		t.Fatalf("match=%q ok=%v err=%v", match, ok, err)
	}
	if _, _, ok, err := r.LookupDomain("example.org"); err != nil || ok {
		t.Fatalf("unexpected hit ok=%v err=%v", ok, err)
	}
	if _, err := WireKey("bad..example"); err == nil {
		t.Fatal("expected invalid domain")
	}
	if _, err := ReadAt("nope"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err=%v", err)
	}
}

func mustWire(t *testing.T, d string) []byte {
	t.Helper()
	b, err := WireKey(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ReadAt is a tiny helper to exercise non-cdb path errors in tests.
func ReadAt(path string) ([]byte, error) { return os.ReadFile(path) }

func TestOpenFastMatchesReaderWithoutFullScan(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	for domain, val := range map[string]string{"example.com": "", "deep.other.test": "v", "a.example.com": "x"} {
		k, err := WireKey(domain)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Add(k, []byte(val)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "fast.cdb")
	if err := os.WriteFile(p, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	r, err := OpenFast(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		query string
		match string
		ok    bool
	}{
		{"example.com", "example.com", true},
		{"x.deep.other.test", "deep.other.test", true},
		{"a.example.com", "a.example.com", true},
		{"missing.test", "", false},
	} {
		match, _, ok, lerr := r.LookupDomain(tc.query)
		if lerr != nil || ok != tc.ok || match != tc.match {
			t.Fatalf("LookupDomain(%q)=%q ok=%v err=%v", tc.query, match, ok, lerr)
		}
	}
	key := mustWire(t, "a.example.com")
	val, ok, err := r.Get(key)
	if err != nil || !ok || string(val) != "x" {
		t.Fatalf("Get=%q ok=%v err=%v", val, ok, err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Get(key); err == nil {
		t.Fatal("expected closed error")
	}
	short := filepath.Join(dir, "short.cdb")
	_ = os.WriteFile(short, buf.Bytes()[:100], 0644)
	if _, err := OpenFast(short); err == nil {
		t.Fatal("expected short file error")
	}
}
