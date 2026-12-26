package configstate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
)

// FilesJSON is the stored files_json/sha256 form of a rendered revision.
func FilesJSON(files map[string][]byte) ([]byte, string, error) {
	h := sha256.New()
	m := make(map[string]string, len(files))
	for _, k := range slices.Sorted(maps.Keys(files)) {
		m[k] = string(files[k])
		fmt.Fprintf(h, "%s\x00%s\x00", k, files[k])
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, "", err
	}
	return raw, hex.EncodeToString(h.Sum(nil)), nil
}
