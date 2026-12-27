package api

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/cdb"
)

func TestTrustLookupMalformedActiveCDBReportsLookupError(t *testing.T) {
	e := newTestEnv(t, true, true)
	e.mustLogin(t, "admin", "dev-test-admin-password")

	path := filepath.Join(e.root, "etc/unbound/db/blacklist.db")
	raw := writeAPICDB(t, path, "broken.example")
	key, err := cdb.WireKey("broken.example")
	if err != nil {
		t.Fatal(err)
	}
	hash := cdbHashForTest(key)
	tableOffset := int(hash%256) * 8
	tablePos := binary.LittleEndian.Uint32(raw[tableOffset : tableOffset+4])
	slots := binary.LittleEndian.Uint32(raw[tableOffset+4 : tableOffset+8])
	if tablePos == 0 || slots == 0 {
		t.Fatalf("writer did not create hash table for matching key")
	}

	// Keep the header and hash table in bounds, but point the matching slot to
	// an existing record header whose declared key/value extends beyond EOF.
	slotIndex := (hash >> 8) % slots
	slotOffset := int(tablePos) + int(slotIndex)*8
	recordPos := binary.LittleEndian.Uint32(raw[slotOffset+4 : slotOffset+8])
	if recordPos == 0 {
		t.Fatalf("writer left initial matching slot empty")
	}
	binary.LittleEndian.PutUint32(raw[int(recordPos)+4:int(recordPos)+8], ^uint32(0))
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}

	reader, err := cdb.OpenFast(path)
	if err != nil {
		t.Fatalf("OpenFast should accept header-valid malformed record: %v", err)
	}
	defer reader.Close()
	if _, _, ok, err := reader.LookupDomain("broken.example"); err == nil || ok {
		t.Fatalf("LookupDomain should expose truncated matching record, ok=%v err=%v", ok, err)
	}

	status, env := e.do(t, "GET", "/api/trust/lookup?domain=broken.example", nil, nil)
	if status != 200 {
		t.Fatalf("status=%d env=%v", status, env)
	}
	data := env["data"].(map[string]any)
	if data["verdict"] != "allowed" || data["blacklisted_cdb"] != false {
		t.Fatalf("malformed active CDB must not yield a blacklist hit: %v", data)
	}
	cdbData := data["cdb"].(map[string]any)
	if cdbData["available"] != false || cdbData["error"] == "" {
		t.Fatalf("lookup failure should report unavailable CDB and its error: %v", cdbData)
	}
	chain := trustChain(data["chain"])
	if strings.Contains(chain, "tidak ada di CDB Komdigi") || !strings.Contains(chain, "CDB Komdigi:") {
		t.Fatalf("lookup failure must not be described as an ordinary CDB miss: %q", chain)
	}
}

// cdbHashForTest mirrors the CDB hash only to locate the generated matching
// slot without depending on internal package symbols.
func cdbHashForTest(key []byte) uint32 {
	h := uint32(5381)
	for _, b := range key {
		h = (h * 33) ^ uint32(b)
	}
	return h
}
