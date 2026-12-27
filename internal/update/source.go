// Package update installs signed yasuradns releases published on GitHub.
package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	sumsName = "SHA256SUMS"
	sigName  = "SHA256SUMS.sig"
	maxAsset = 200 << 20
)

// Repo is "owner/name". Only release builds set it (-ldflags); others cannot update themselves.
var Repo string

//go:embed release.pub
var releasePub []byte

var ErrNotConfigured = errors.New("build ini bukan rilis GitHub yang ditandatangani; pembaruan dari panel nonaktif")

var versionRe = regexp.MustCompile(`^\d{1,6}\.\d{1,6}\.\d{1,6}$`)

// ValidVersion accepts plain X.Y.Z only; the value ends up in a unit name and a URL.
func ValidVersion(v string) bool { return versionRe.MatchString(v) }

// Newer reports whether version a is newer than b; malformed versions never are.
func Newer(a, b string) bool {
	if !ValidVersion(a) || !ValidVersion(b) {
		return false
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range as {
		x, _ := strconv.Atoi(as[i])
		y, _ := strconv.Atoi(bs[i])
		if x != y {
			return x > y
		}
	}
	return false
}

type Release struct {
	Version     string `json:"version"`
	Notes       string `json:"notes"`
	PublishedAt string `json:"published_at"`
	assets      map[string]string
}

// Source reads releases of one repository and trusts only files signed by Key.
type Source struct {
	API, Repo string
	Key       ed25519.PublicKey
	TokenFile string // optional read-only token for a private repository
	HTTP      *http.Client
}

// DefaultSource returns ErrNotConfigured for builds without a repository or key.
func DefaultSource() (Source, error) {
	block, _ := pem.Decode(releasePub)
	if Repo == "" || block == nil {
		return Source{}, ErrNotConfigured
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Source{}, fmt.Errorf("release.pub: %w", err)
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return Source{}, errors.New("release.pub bukan kunci ed25519")
	}
	return Source{
		API: "https://api.github.com", Repo: Repo, Key: key, TokenFile: "/etc/yasuradns/github.token",
		HTTP: &http.Client{Timeout: 10 * time.Minute},
	}, nil
}

func (s Source) get(ctx context.Context, url, accept string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "yasuradns")
	tok, err := os.ReadFile(s.TokenFile)
	if err == nil {
		// net/http drops this header when GitHub redirects to its storage host.
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("baca token GitHub: %w", err)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("menghubungi GitHub: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("rilis tidak ditemukan di GitHub (belum ada rilis, atau repo privat tanpa token)")
	default:
		return nil, fmt.Errorf("GitHub menjawab %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("mengunduh dari GitHub: %w", err)
	}
	if int64(len(b)) > limit {
		return nil, errors.New("berkas rilis terlalu besar")
	}
	return b, nil
}

func (s Source) release(ctx context.Context, which string) (Release, error) {
	b, err := s.get(ctx, s.API+"/repos/"+s.Repo+"/releases/"+which, "application/vnd.github+json", 4<<20)
	if err != nil {
		return Release{}, err
	}
	var raw struct {
		TagName     string `json:"tag_name"`
		Body        string `json:"body"`
		PublishedAt string `json:"published_at"`
		Assets      []struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return Release{}, fmt.Errorf("jawaban GitHub: %w", err)
	}
	r := Release{Version: strings.TrimPrefix(raw.TagName, "v"), Notes: raw.Body, PublishedAt: raw.PublishedAt, assets: map[string]string{}}
	if !ValidVersion(r.Version) {
		return Release{}, fmt.Errorf("tag rilis bukan vX.Y.Z: %q", raw.TagName)
	}
	for _, a := range raw.Assets {
		r.assets[a.Name] = a.URL
	}
	return r, nil
}

// Latest returns the newest published release (GitHub skips drafts and pre-releases).
func (s Source) Latest(ctx context.Context) (Release, error) { return s.release(ctx, "latest") }

// Download fetches one release package into dir after checking its signature.
// The signed list names the file, so an old package cannot pose as a new version.
func (s Source) Download(ctx context.Context, version, dir string) (string, error) {
	if !ValidVersion(version) {
		return "", fmt.Errorf("versi tidak valid: %q", version)
	}
	r, err := s.release(ctx, "tags/v"+version)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("yasuradns-v%s-linux-%s.tar.gz", version, runtime.GOARCH)
	files := map[string][]byte{}
	for _, f := range []string{sumsName, sigName, name} {
		url, ok := r.assets[f]
		if !ok {
			return "", fmt.Errorf("rilis v%s tidak memuat %s", version, f)
		}
		if files[f], err = s.get(ctx, url, "application/octet-stream", maxAsset); err != nil {
			return "", fmt.Errorf("%s: %w", f, err)
		}
	}
	if len(s.Key) != ed25519.PublicKeySize || !ed25519.Verify(s.Key, files[sumsName], files[sigName]) {
		return "", errors.New("tanda tangan rilis tidak valid; pembaruan ditolak")
	}
	sum := sha256.Sum256(files[name])
	if !bytes.Contains(append([]byte("\n"), files[sumsName]...), []byte("\n"+hex.EncodeToString(sum[:])+"  "+name+"\n")) {
		return "", errors.New("checksum paket tidak cocok dengan daftar bertanda tangan; pembaruan ditolak")
	}
	path := filepath.Join(dir, name)
	return path, os.WriteFile(path, files[name], 0o600)
}
