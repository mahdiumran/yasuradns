package blocklist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// KomdigiSourceHost is the default allowlisted host for blocklist sources.
	KomdigiSourceHost = "trustpositif.komdigi.go.id"
	// DefaultMaxBytes caps a fetched source response when limit <= 0.
	DefaultMaxBytes int64 = 512 << 20
)

// FetchResult is the bounded response of one successful source fetch.
type FetchResult struct {
	URL        string    `json:"url"`
	FinalURL   string    `json:"final_url"`
	Body       []byte    `json:"-"`
	Bytes      int       `json:"bytes"`
	FetchedAt  time.Time `json:"fetched_at"`
	LatencyMS  int64     `json:"latency_ms"`
	HTTPStatus int       `json:"http_status"`
}

// Fetcher is a scoped HTTP client: HTTPS only, allowlisted hosts, bounded body
// size, timeout, bounded retries and redirect re-validation.
type Fetcher struct {
	Client       *http.Client
	AllowedHosts map[string]bool
	Timeout      time.Duration
	Retries      int
	RetryDelay   time.Duration
	MaxRedirects int
	// Limit caps the response body size when callers pass limit <= 0.
	Limit int64
	Now   func() time.Time
}

func envAllowedHosts() map[string]bool {
	out := map[string]bool{KomdigiSourceHost: true}
	if v := strings.TrimSpace(os.Getenv("YASURADNS_BLOCKLIST_ALLOWED_HOSTS")); v != "" {
		for _, h := range strings.Split(v, ",") {
			h = strings.ToLower(strings.TrimSpace(h))
			if h != "" {
				out[h] = true
			}
		}
	}
	return out
}

// DefaultFetcher returns the production-scoped fetcher.
func DefaultFetcher() *Fetcher {
	return &Fetcher{
		AllowedHosts: envAllowedHosts(),
		Timeout:      30 * time.Second,
		Retries:      2,
		RetryDelay:   3 * time.Second,
		MaxRedirects: 3,
		Limit:        DefaultMaxBytes,
	}
}

// Fetch performs a bounded source fetch using the production allowlist.
func Fetch(ctx context.Context, rawURL string, limit int64) (FetchResult, error) {
	return DefaultFetcher().Fetch(ctx, rawURL, limit)
}

func (f *Fetcher) timeout() time.Duration {
	if f != nil && f.Timeout > 0 {
		return f.Timeout
	}
	return 30 * time.Second
}

func (f *Fetcher) retries() int {
	if f != nil {
		if f.Retries < 0 {
			return 0
		}
		return f.Retries
	}
	return 2
}

func (f *Fetcher) retryDelay() time.Duration {
	if f != nil && f.RetryDelay > 0 {
		return f.RetryDelay
	}
	if f != nil && f.RetryDelay < 0 {
		return 0
	}
	return 3 * time.Second
}

func (f *Fetcher) maxRedirects() int {
	if f != nil && f.MaxRedirects > 0 {
		return f.MaxRedirects
	}
	return 3
}

func (f *Fetcher) bodyLimit() int64 {
	if f != nil && f.Limit > 0 {
		return f.Limit
	}
	return DefaultMaxBytes
}

func (f *Fetcher) now() time.Time {
	if f != nil && f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f *Fetcher) hostAllowed(host string) bool {
	allowed := map[string]bool{}
	if f != nil && f.AllowedHosts != nil {
		allowed = f.AllowedHosts
	} else {
		allowed = envAllowedHosts()
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for entry, ok := range allowed {
		if !ok {
			continue
		}
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == host {
			return true
		}
		if strings.HasPrefix(entry, "*.") {
			suffix := entry[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// ValidateURL checks scheme, credentials, port and allowlisted host, returning
// a canonical www-less-preserving URL string.
func (f *Fetcher) ValidateURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("URL sumber kosong")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("URL sumber tidak valid: %q", raw)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("URL sumber harus menggunakan HTTPS: %q", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("URL sumber tidak boleh memuat kredensial: %q", raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("host URL sumber kosong: %q", raw)
	}
	if p := u.Port(); p != "" {
		var n int
		if _, serr := fmt.Sscanf(p, "%d", &n); serr != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("port URL sumber tidak valid: %q", raw)
		}
	}
	if !f.hostAllowed(host) {
		return "", fmt.Errorf("host sumber tidak diizinkan: %s", host)
	}
	if u.Fragment != "" {
		return "", fmt.Errorf("URL sumber tidak boleh memuat fragmen: %q", raw)
	}
	u.Scheme = "https"
	if p := u.Port(); p != "" {
		u.Host = host + ":" + p
	} else {
		u.Host = host
	}
	return u.String(), nil
}

// LooksLikeHTMLOrErrorPage detects HTML pages and common error responses that
// some sources return with HTTP 200.
func LooksLikeHTMLOrErrorPage(data []byte) bool {
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	trimmed := bytes.TrimSpace(head)
	if len(trimmed) == 0 {
		return false
	}
	lower := bytes.ToLower(trimmed)
	if bytes.HasPrefix(lower, []byte("<!doctype html")) || bytes.HasPrefix(lower, []byte("<html")) || bytes.HasPrefix(lower, []byte("<head")) || bytes.HasPrefix(lower, []byte("<body")) || bytes.HasPrefix(lower, []byte("<?xml")) {
		return true
	}
	if bytes.Contains(lower, []byte("<html")) || bytes.Contains(lower, []byte("<!doctype html")) {
		return true
	}
	for _, marker := range [][]byte{
		[]byte("access denied"), []byte("403 forbidden"), []byte("404 not found"),
		[]byte("502 bad gateway"), []byte("503 service unavailable"),
		[]byte("halaman ini"), []byte("error page"),
	} {
		if bytes.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusRequestTimeout ||
		code == http.StatusInternalServerError || code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

type fetchAttemptError struct {
	retryable bool
	err       error
}

func (e *fetchAttemptError) Error() string { return e.err.Error() }
func (e *fetchAttemptError) Unwrap() error { return e.err }

func (f *Fetcher) fetchOnce(ctx context.Context, rawURL string, limit int64) (FetchResult, error) {
	canonical, err := f.ValidateURL(rawURL)
	if err != nil {
		return FetchResult{}, &fetchAttemptError{retryable: false, err: err}
	}
	base := http.Client{}
	if f != nil && f.Client != nil {
		base = *f.Client
	}
	maxRedirects := f.maxRedirects()
	base.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return fmt.Errorf("terlalu banyak redirect (maksimal %d)", maxRedirects)
		}
		target := req.URL.String()
		if _, verr := f.ValidateURL(target); verr != nil {
			return fmt.Errorf("redirect ditolak: %w", verr)
		}
		return nil
	}

	attemptCtx, cancel := context.WithTimeout(ctx, f.timeout())
	defer cancel()
	start := time.Now()
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, canonical, nil)
	if err != nil {
		return FetchResult{}, &fetchAttemptError{retryable: false, err: fmt.Errorf("gagal membuat permintaan: %w", err)}
	}
	req.Header.Set("User-Agent", "YasuraDNS-Control-Plane/2.0")
	req.Header.Set("Accept", "text/plain, application/octet-stream;q=0.9, */*;q=0.1")
	resp, err := base.Do(req)
	if err != nil {
		// network errors/timeouts are retryable unless the parent context ended.
		retry := ctx.Err() == nil
		return FetchResult{}, &fetchAttemptError{retryable: retry, err: fmt.Errorf("fetch gagal: %w", err)}
	}
	defer resp.Body.Close()
	latency := time.Since(start).Milliseconds()
	if resp.StatusCode != http.StatusOK {
		retry := retryableStatus(resp.StatusCode)
		return FetchResult{}, &fetchAttemptError{retryable: retry, err: fmt.Errorf("status HTTP %d untuk %s", resp.StatusCode, canonical)}
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") {
		return FetchResult{}, &fetchAttemptError{retryable: false, err: errors.New("respons sumber berupa HTML, bukan daftar domain")}
	}
	if limit <= 0 {
		limit = f.bodyLimit()
	}
	if resp.ContentLength > limit {
		return FetchResult{}, &fetchAttemptError{retryable: false, err: fmt.Errorf("ukuran respons melebihi batas %d byte", limit)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		retry := ctx.Err() == nil
		return FetchResult{}, &fetchAttemptError{retryable: retry, err: fmt.Errorf("gagal membaca respons: %w", err)}
	}
	if int64(len(body)) > limit {
		return FetchResult{}, &fetchAttemptError{retryable: false, err: fmt.Errorf("respons terpotong: melebihi batas %d byte", limit)}
	}
	if LooksLikeHTMLOrErrorPage(body) {
		return FetchResult{}, &fetchAttemptError{retryable: false, err: errors.New("respons sumber terdeteksi sebagai halaman HTML/error")}
	}
	final := canonical
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL.String()
	}
	return FetchResult{
		URL:        rawURL,
		FinalURL:   final,
		Body:       body,
		Bytes:      len(body),
		FetchedAt:  f.now().UTC(),
		LatencyMS:  latency,
		HTTPStatus: resp.StatusCode,
	}, nil
}

// Fetch fetches rawURL with bounded retries. Each attempt has a fresh timeout.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string, limit int64) (FetchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return FetchResult{}, err
	}
	// Validate once up front so allowlist/scheme rejections do not retry.
	if _, err := f.ValidateURL(rawURL); err != nil {
		return FetchResult{}, err
	}
	attempts := f.retries() + 1
	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return FetchResult{}, err
		}
		res, err := f.fetchOnce(ctx, rawURL, limit)
		if err == nil {
			return res, nil
		}
		lastErr = err
		var ae *fetchAttemptError
		if !errors.As(err, &ae) || !ae.retryable {
			break
		}
		if i+1 >= attempts {
			break
		}
		delay := f.retryDelay()
		if delay > 0 {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return FetchResult{}, ctx.Err()
			case <-t.C:
			}
		}
	}
	return FetchResult{}, lastErr
}
