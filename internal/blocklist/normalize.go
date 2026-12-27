package blocklist

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"yasuradns/internal/protection"
)

// RejectedLine records a source line that could not be normalized.
type RejectedLine struct {
	Line   int    `json:"line"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// NormalizeSource parses a source list: lowercase, trim, strip trailing dot,
// skip blanks/comments, reduce URLs to hostnames, reject invalid lines and
// dedupe/sort deterministically.
func NormalizeSource(data []byte) ([]string, []RejectedLine, error) {
	if LooksLikeHTMLOrErrorPage(data) {
		return nil, nil, errors.New("sumber terdeteksi sebagai halaman HTML/error")
	}
	// No dedupe map: sort+compact keeps 10M-domain sources within memory.
	var domains []string
	var rejected []RejectedLine
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimSpace(sc.Text())
		if lineNo == 1 {
			raw = strings.TrimPrefix(raw, "\ufeff")
		}
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		norm, err := normalizeHostLine(raw)
		if err != nil {
			rejected = append(rejected, RejectedLine{Line: lineNo, Value: raw, Reason: err.Error()})
			continue
		}
		domains = append(domains, norm)
	}
	if err := sc.Err(); err != nil {
		return nil, rejected, fmt.Errorf("membaca sumber gagal: %w", err)
	}
	sort.Strings(domains)
	domains = slices.Compact(domains)
	if domains == nil {
		domains = []string{}
	}
	if rejected == nil {
		rejected = []RejectedLine{}
	}
	return domains, rejected, nil
}

func normalizeHostLine(raw string) (string, error) {
	if strings.Contains(raw, "://") {
		kind, _, host, err := protection.NormalizeURLOrDomain(raw)
		if err != nil {
			return "", err
		}
		if kind != "url" {
			return "", errors.New("host tidak valid")
		}
		return host, nil
	}
	if strings.ContainsAny(raw, "/?#@") {
		return "", errors.New("domain tidak valid")
	}
	d, err := protection.NormalizeDomain(raw)
	if err != nil {
		return "", err
	}
	return d, nil
}

// RenderSourceSnapshot returns deterministic newline-terminated sorted unique
// domains for the cached upstream source snapshot.
func RenderSourceSnapshot(domains []string) []byte {
	list := make([]string, 0, len(domains))
	size := 0
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
		if d != "" {
			list = append(list, d)
			size += len(d) + 1
		}
	}
	sort.Strings(list)
	list = slices.Compact(list)
	b := make([]byte, 0, size)
	for _, d := range list {
		b = append(b, d...)
		b = append(b, '\n')
	}
	return b
}

// SaveSourceSnapshot atomically writes the normalized source snapshot.
func SaveSourceSnapshot(path string, domains []string) error {
	if path == "" {
		return errors.New("path snapshot sumber kosong")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".source-norm-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		tmp.Close()
		_ = os.Remove(name)
	}
	if _, err := tmp.Write(RenderSourceSnapshot(domains)); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return fsyncDir(filepath.Dir(path))
}

// LoadSourceSnapshot reads a cached source snapshot, ignoring malformed lines.
func LoadSourceSnapshot(path string) ([]string, []RejectedLine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return NormalizeSource(data)
}
