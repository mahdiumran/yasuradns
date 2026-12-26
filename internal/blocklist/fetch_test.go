package blocklist

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testFetcher(ts *httptest.Server) *Fetcher {
	host := strings.TrimPrefix(ts.URL, "https://")
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	client := *ts.Client()
	client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &Fetcher{
		Client:       &client,
		AllowedHosts: map[string]bool{host: true},
		Timeout:      2 * time.Second,
		Retries:      0,
		RetryDelay:   0,
		MaxRedirects: 3,
	}
}

func TestFetcherValidateURLAllowlist(t *testing.T) {
	f := &Fetcher{AllowedHosts: map[string]bool{KomdigiSourceHost: true, "*.trust.example": true}}
	good := []string{
		"https://trustpositif.komdigi.go.id/list",
		"https://TRUSTPOSITIF.KOMDIGI.GO.ID:443/list?x=1",
		"https://a.trust.example/data.txt",
	}
	for _, raw := range good {
		if _, err := f.ValidateURL(raw); err != nil {
			t.Fatalf("expected valid %q: %v", raw, err)
		}
	}
	bad := []string{
		"",
		"http://trustpositif.komdigi.go.id/list",
		"ftp://trustpositif.komdigi.go.id/list",
		"https://evil.example/list",
		"https://trustpositif.komdigi.go.id.evil.example/list",
		"https://trust.example/data.txt", // wildcard requires subdomain
		"https://user:pass@trustpositif.komdigi.go.id/list",
		"https://trustpositif.komdigi.go.id/list#frag",
		"https://trustpositif.komdigi.go.id:99999/list",
	}
	for _, raw := range bad {
		if _, err := f.ValidateURL(raw); err == nil {
			t.Fatalf("expected reject %q", raw)
		}
	}
}

func TestFetchRejectsNonAllowlistedWithoutRequest(t *testing.T) {
	hit := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit++
	}))
	defer ts.Close()
	f := &Fetcher{AllowedHosts: map[string]bool{KomdigiSourceHost: true}, Client: ts.Client(), Retries: 0}
	host := strings.TrimPrefix(ts.URL, "https://")
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	_, err := f.Fetch(context.Background(), "https://"+host+"/list", 1024)
	if err == nil || !strings.Contains(err.Error(), "host sumber tidak diizinkan") {
		t.Fatalf("err=%v", err)
	}
	if hit != 0 {
		t.Fatalf("request was sent %d times", hit)
	}
}

func TestFetchSizeCapAndTruncationRejected(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(strings.Repeat("a.example\n", 100)))
	}))
	defer ts.Close()
	f := testFetcher(ts)
	_, err := f.Fetch(context.Background(), ts.URL+"/list", 50)
	if err == nil || !strings.Contains(err.Error(), "melebihi batas") {
		t.Fatalf("err=%v", err)
	}
	// Content-Length known and above limit follows the same rejection path.
	res, err := f.Fetch(context.Background(), ts.URL+"/list", 4096)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.Bytes != len(res.Body) || res.HTTPStatus != 200 || res.FinalURL != ts.URL+"/list" {
		t.Fatalf("res=%+v", res)
	}
}

func TestFetchRetriesOnRetryableStatusAndTimeout(t *testing.T) {
	hits := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok.example\n"))
	}))
	defer ts.Close()
	f := testFetcher(ts)
	f.Retries = 2
	f.RetryDelay = 5 * time.Millisecond
	res, err := f.Fetch(context.Background(), ts.URL+"/list", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 3 || string(res.Body) != "ok.example\n" {
		t.Fatalf("hits=%d res=%+v", hits, res)
	}

	// Non-retryable 404 stops immediately.
	hits = 0
	ts404 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts404.Close()
	f404 := testFetcher(ts404)
	f404.Retries = 3
	f404.RetryDelay = time.Millisecond
	if _, err := f404.Fetch(context.Background(), ts404.URL+"/list", 1024); err == nil {
		t.Fatal("expected error")
	}
	if hits != 1 {
		t.Fatalf("non-retryable 404 hit %d times", hits)
	}

	// Timeout aborts the attempt and returns promptly.
	tsSlow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("late.example\n"))
	}))
	defer tsSlow.Close()
	fs := testFetcher(tsSlow)
	fs.Timeout = 40 * time.Millisecond
	start := time.Now()
	if _, err := fs.Fetch(context.Background(), tsSlow.URL+"/list", 1024); err == nil {
		t.Fatal("expected timeout")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

func TestFetchDetectsHTMLAndErrorPages(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/html-header":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><body>blocked</body></html>"))
		case "/html-body":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("  <!DOCTYPE html><html><body>oops</body></html>"))
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("fine.example\n"))
		}
	}))
	defer ts.Close()
	f := testFetcher(ts)
	for _, path := range []string{"/html-header", "/html-body"} {
		_, err := f.Fetch(context.Background(), ts.URL+path, 1024)
		if err == nil || !strings.Contains(err.Error(), "HTML") {
			t.Fatalf("%s err=%v", path, err)
		}
	}
	res, err := f.Fetch(context.Background(), ts.URL+"/ok", 1024)
	if err != nil || res.LatencyMS < 0 {
		t.Fatalf("ok res=%+v err=%v", res, err)
	}
}

func TestFetchRedirectRevalidatedAgainstAllowlist(t *testing.T) {
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/x", http.StatusFound)
	}))
	defer redirector.Close()
	f := testFetcher(redirector)
	if _, err := f.Fetch(context.Background(), redirector.URL+"/r", 1024); err == nil || !strings.Contains(err.Error(), "redirect ditolak") {
		t.Fatalf("err=%v", err)
	}

	httpRedirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/list", http.StatusFound)
	}))
	defer httpRedirect.Close()
	f2 := testFetcher(httpRedirect)
	if _, err := f2.Fetch(context.Background(), httpRedirect.URL+"/r", 1024); err == nil || !strings.Contains(err.Error(), "redirect ditolak") {
		t.Fatalf("http redirect err=%v", err)
	}
}

func TestNormalizeSourceParsingAndSnapshot(t *testing.T) {
	data := "\ufeff# komentar\n\nExample.COM.\nhttps://Sub.Example.ORG/path?q=1\nexample.com\nbad..domain\nhttp://ok.example/a\n"
	domains, rejected, err := NormalizeSource([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "ok.example", "sub.example.org"}
	if strings.Join(domains, ",") != strings.Join(want, ",") {
		t.Fatalf("domains=%v want=%v", domains, want)
	}
	if len(rejected) != 1 || rejected[0].Line != 6 || rejected[0].Value != "bad..domain" {
		t.Fatalf("rejected=%+v", rejected)
	}
	if _, _, err := NormalizeSource([]byte("<html><body>not a list</body></html>")); err == nil {
		t.Fatal("expected HTML source rejection")
	}

	path := t.TempDir() + "/nested/source.norm"
	if err := SaveSourceSnapshot(path, domains); err != nil {
		t.Fatal(err)
	}
	loaded, rej, err := LoadSourceSnapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rej) != 0 || strings.Join(loaded, ",") != strings.Join(want, ",") {
		t.Fatalf("loaded=%v rej=%+v", loaded, rej)
	}
}
